#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Scoped cargo-audit ignores (supply-chain/cargo-audit-baseline.txt).
 *
 * Each baseline line is `RUSTSEC-YYYY-NNNN <lockfile> [<lockfile> ...]`: the
 * advisory is ignored only while auditing the lockfiles it names. A lockfile
 * may also carry a `cargo-audit-ignore.txt` beside it whose IDs apply to that
 * lockfile alone. This script is the single parser for both, used by the
 * supply-chain job in .github/workflows/ci.yml:
 *
 *   ignore-args <lockfile>         print `--ignore <ID>` for that lockfile
 *   check <lockfile> <report.json> read an UNIGNORED `cargo audit --json`
 *                                  report and fail if a scoped ID is stale
 *                                  (no longer reported) or a reported
 *                                  vulnerability is not scoped to this lockfile
 *   lint                           validate the baseline against the tracked
 *                                  lockfiles (run by `pnpm tooling:check`)
 *
 * `check` is what keeps the baseline honest: an ignore that stops matching
 * has to be removed in the same change, so it cannot pre-ignore the crate's
 * return, and an ID scoped to one lockfile never silences another.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
export const BASELINE = "supply-chain/cargo-audit-baseline.txt";
export const SCOPED_FILE = "cargo-audit-ignore.txt";

const ADVISORY_ID = /^RUSTSEC-\d{4}-\d{4}$/;

const contentLines = (text) =>
  text
    .split(/\r?\n/)
    .map((line, index) => ({ line: line.trim(), number: index + 1 }))
    .filter(({ line }) => line !== "" && !line.startsWith("#"));

/**
 * Parse the baseline into `Map<advisoryId, Set<lockfile>>`. Throws on any
 * malformed line: an unscoped ID would otherwise fall back to ignoring nothing
 * or, worse, everything, depending on the reader.
 */
export const parseBaseline = (text) => {
  const scopes = new Map();
  const errors = [];
  for (const { line, number } of contentLines(text)) {
    const [id, ...locks] = line.split(/\s+/);
    if (!ADVISORY_ID.test(id)) {
      errors.push(`line ${number}: "${id}" is not a RUSTSEC advisory ID`);
      continue;
    }
    if (locks.length === 0) {
      errors.push(`line ${number}: ${id} names no lockfile; every ignore must be scoped`);
      continue;
    }
    if (scopes.has(id)) {
      errors.push(`line ${number}: ${id} is listed twice; keep one line per advisory`);
      continue;
    }
    for (const lock of locks) {
      if (path.posix.basename(lock) !== "Cargo.lock" || lock.includes("\\")) {
        errors.push(`line ${number}: ${id} scope "${lock}" is not a repo-relative Cargo.lock path`);
      }
    }
    const unique = new Set(locks);
    if (unique.size !== locks.length) {
      errors.push(`line ${number}: ${id} names a lockfile twice`);
    }
    scopes.set(id, unique);
  }
  if (errors.length > 0) {
    throw new Error(`${BASELINE} is malformed:\n  ${errors.join("\n  ")}`);
  }
  return scopes;
};

/** IDs in a per-lockfile `cargo-audit-ignore.txt` (first token of each line). */
export const parseScopedFile = (text) => {
  const ids = new Set();
  for (const { line, number } of contentLines(text)) {
    const id = line.split(/\s+/)[0];
    if (!ADVISORY_ID.test(id)) {
      throw new Error(`${SCOPED_FILE} line ${number}: "${id}" is not a RUSTSEC advisory ID`);
    }
    ids.add(id);
  }
  return ids;
};

/** Every advisory ID ignored for `lock`, sorted. */
export const ignoresFor = (lock, scopes, scopedIds = new Set()) => {
  const ids = new Set(scopedIds);
  for (const [id, locks] of scopes) {
    if (locks.has(lock)) ids.add(id);
  }
  return [...ids].sort();
};

/**
 * Advisory IDs an unignored `cargo audit --json` reported, split into
 * vulnerabilities (which fail cargo-audit) and informational warnings
 * (unmaintained / unsound / notice; yanked warnings carry no advisory).
 * Fails closed on anything that is not a cargo-audit report, so an audit run
 * that crashed cannot read as "nothing found".
 */
export const findingsFromReport = (report) => {
  const list = report?.vulnerabilities?.list;
  if (!Array.isArray(list)) {
    throw new Error("not a cargo-audit JSON report: vulnerabilities.list is missing");
  }
  const vulnerabilities = new Set();
  for (const entry of list) {
    const id = entry?.advisory?.id;
    if (typeof id !== "string") throw new Error("vulnerability entry without an advisory id");
    vulnerabilities.add(id);
  }
  const warnings = new Set();
  for (const entries of Object.values(report.warnings ?? {})) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      const id = entry?.advisory?.id;
      if (typeof id === "string") warnings.add(id);
    }
  }
  return { vulnerabilities, warnings };
};

/**
 * Compare one lockfile's unignored findings with its ignores. Returns a list
 * of human-readable errors; empty means the scope is exact.
 */
export const checkLock = ({ lock, ignores, report }) => {
  const { vulnerabilities, warnings } = findingsFromReport(report);
  const ignored = new Set(ignores);
  const errors = [];
  for (const id of [...vulnerabilities].sort()) {
    if (!ignored.has(id)) {
      errors.push(
        `${lock}: ${id} is reported but not ignored for this lockfile. Fix it, or add ` +
          `${lock} to its ${BASELINE} line with a rationale if it is truly unfixable here.`,
      );
    }
  }
  for (const id of [...ignored].sort()) {
    if (!vulnerabilities.has(id) && !warnings.has(id)) {
      errors.push(
        `${lock}: ${id} is ignored for this lockfile but cargo-audit no longer reports it. ` +
          `Remove ${lock} from its ignore entry (and the entry if no lockfile is left) ` +
          `so a return of the vulnerable crate fails instead of being pre-ignored.`,
      );
    }
  }
  return errors;
};

const trackedLockfiles = (root) =>
  execFileSync("git", ["ls-files", "-z", "*Cargo.lock"], { cwd: root, encoding: "utf8" })
    .split("\0")
    .filter(Boolean)
    .sort();

/** Static validation of the baseline against the tracked lockfiles. */
export const lintBaseline = ({ scopes, lockfiles }) => {
  const tracked = new Set(lockfiles);
  const errors = [];
  for (const [id, locks] of scopes) {
    for (const lock of locks) {
      if (!tracked.has(lock)) {
        errors.push(`${id} is scoped to ${lock}, which is not a tracked Cargo.lock`);
      }
    }
  }
  return errors;
};

const readScopedIds = (root, lock) => {
  const file = path.join(root, path.dirname(lock), SCOPED_FILE);
  return existsSync(file) ? parseScopedFile(readFileSync(file, "utf8")) : new Set();
};

const readScopes = (root) => parseBaseline(readFileSync(path.join(root, BASELINE), "utf8"));

const main = (argv) => {
  const [command, ...args] = argv;
  if (command === "ignore-args" && args.length === 1) {
    const [lock] = args;
    const ids = ignoresFor(lock, readScopes(REPO_ROOT), readScopedIds(REPO_ROOT, lock));
    process.stdout.write(ids.map((id) => `--ignore ${id}`).join(" "));
    return 0;
  }
  if (command === "check" && args.length === 2) {
    const [lock, reportPath] = args;
    let report;
    try {
      report = JSON.parse(readFileSync(reportPath, "utf8"));
    } catch (error) {
      console.error(`${lock}: cannot read the cargo-audit JSON report: ${error.message}`);
      return 1;
    }
    const ignores = ignoresFor(lock, readScopes(REPO_ROOT), readScopedIds(REPO_ROOT, lock));
    const errors = checkLock({ lock, ignores, report });
    for (const error of errors) console.error(`::error::${error}`);
    if (errors.length === 0) {
      console.log(`${lock}: ignore scope exact (${ignores.length} ignored, all still reported)`);
    }
    return errors.length === 0 ? 0 : 1;
  }
  if (command === "lint" && args.length === 0) {
    const errors = lintBaseline({
      scopes: readScopes(REPO_ROOT),
      lockfiles: trackedLockfiles(REPO_ROOT),
    });
    for (const error of errors) console.error(error);
    if (errors.length === 0)
      console.log(`${BASELINE}: every ignore is scoped to a tracked lockfile`);
    return errors.length === 0 ? 0 : 1;
  }
  console.error(
    "usage: cargo-audit-scope.mjs ignore-args <lockfile> | check <lockfile> <report.json> | lint",
  );
  return 2;
};

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
