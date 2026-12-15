#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  BASELINE,
  checkLock,
  findingsFromReport,
  ignoresFor,
  lintBaseline,
  parseBaseline,
  parseScopedFile,
} from "./cargo-audit-scope.mjs";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const ROOT_LOCK = "Cargo.lock";
const CLI_LOCK = "clients/cli/Cargo.lock";
const GUEST_LOCK = "proofs/zkvm/canonicalization/guest/Cargo.lock";

/** The smallest cargo-audit 0.22 `--json` report shape the checker reads. */
const report = ({ vulns = [], unmaintained = [], unsound = [], yanked = 0 } = {}) => ({
  database: {},
  lockfile: { "dependency-count": 1 },
  vulnerabilities: {
    found: vulns.length > 0,
    count: vulns.length,
    list: vulns.map((id) => ({ advisory: { id }, package: { name: "x", version: "1.0.0" } })),
  },
  warnings: {
    unmaintained: unmaintained.map((id) => ({ kind: "unmaintained", advisory: { id } })),
    unsound: unsound.map((id) => ({ kind: "unsound", advisory: { id } })),
    yanked: Array.from({ length: yanked }, () => ({ kind: "yanked", advisory: null })),
  },
});

const realScopes = () =>
  parseBaseline(readFileSync(new URL(`../${BASELINE}`, import.meta.url), "utf8"));

test("the real baseline parses and every scope is a tracked lockfile", () => {
  const lockfiles = execFileSync("git", ["ls-files", "-z", "*Cargo.lock"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  })
    .split("\0")
    .filter(Boolean);
  assert.deepEqual(lintBaseline({ scopes: realScopes(), lockfiles }), []);
});

test("an ignore applies only to the lockfiles on its line", () => {
  const scopes = realScopes();
  // rsa (RUSTSEC-2023-0071) is scoped to the root and host-tools lockfiles.
  assert.ok(ignoresFor(ROOT_LOCK, scopes).includes("RUSTSEC-2023-0071"));
  assert.ok(!ignoresFor(CLI_LOCK, scopes).includes("RUSTSEC-2023-0071"));
  // crypto-bigint (RUSTSEC-2026-0387) is scoped to the root lockfile only.
  assert.ok(ignoresFor(ROOT_LOCK, scopes).includes("RUSTSEC-2026-0387"));
  assert.ok(!ignoresFor(CLI_LOCK, scopes).includes("RUSTSEC-2026-0387"));
  assert.ok(!ignoresFor(GUEST_LOCK, scopes).includes("RUSTSEC-2026-0387"));
});

test("a vulnerable crate entering another lockfile is not pre-ignored", () => {
  // Under the old global baseline, RUSTSEC-2023-0071 was ignored for every
  // lockfile. rsa appearing in the CLI's graph must now fail, and so must
  // crypto-bigint coming back after the CLI dropped Baby Jubjub.
  const scopes = realScopes();
  const errors = checkLock({
    lock: CLI_LOCK,
    ignores: ignoresFor(CLI_LOCK, scopes),
    report: report({ vulns: ["RUSTSEC-2023-0071", "RUSTSEC-2026-0387"] }),
  });
  assert.equal(errors.length, 2, errors.join("\n"));
  assert.match(errors[0], /RUSTSEC-2023-0071 is reported but not ignored for this lockfile/);
  assert.match(errors[1], /RUSTSEC-2026-0387 is reported but not ignored for this lockfile/);
});

test("a pruned advisory coming back fails in every lockfile", () => {
  // RUSTSEC-2026-0620 (curve25519-dalek < 5.1.0) was removed from the baseline.
  const scopes = realScopes();
  assert.ok(![...scopes.keys()].includes("RUSTSEC-2026-0620"));
  const errors = checkLock({
    lock: ROOT_LOCK,
    ignores: ignoresFor(ROOT_LOCK, scopes),
    report: report({
      vulns: ["RUSTSEC-2023-0071", "RUSTSEC-2025-0055", "RUSTSEC-2026-0344"].concat([
        "RUSTSEC-2026-0387",
        "RUSTSEC-2026-0459",
        "RUSTSEC-2026-0620",
      ]),
      unmaintained: ["RUSTSEC-2024-0388", "RUSTSEC-2024-0436"],
    }),
  });
  assert.equal(errors.length, 1, errors.join("\n"));
  assert.match(errors[0], /RUSTSEC-2026-0620 is reported but not ignored/);
});

test("an ignore that no longer matches is reported as stale", () => {
  const errors = checkLock({
    lock: ROOT_LOCK,
    ignores: ["RUSTSEC-2026-0459"],
    report: report(),
  });
  assert.equal(errors.length, 1);
  assert.match(
    errors[0],
    /RUSTSEC-2026-0459 is ignored for this lockfile but cargo-audit no longer reports it/,
  );
});

test("informational warnings keep an ignore live; yanked warnings carry no ID", () => {
  const errors = checkLock({
    lock: GUEST_LOCK,
    ignores: ["RUSTSEC-2024-0388", "RUSTSEC-2024-0429"],
    report: report({
      unmaintained: ["RUSTSEC-2024-0388"],
      unsound: ["RUSTSEC-2024-0429"],
      yanked: 2,
    }),
  });
  assert.deepEqual(errors, []);
});

test("an exact scope passes", () => {
  const errors = checkLock({
    lock: CLI_LOCK,
    ignores: ["RUSTSEC-2026-0387"],
    report: report({ vulns: ["RUSTSEC-2026-0387"] }),
  });
  assert.deepEqual(errors, []);
});

test("a per-lockfile cargo-audit-ignore.txt adds to that lockfile only", () => {
  const scopedIds = parseScopedFile("# reason\nRUSTSEC-2026-0664\n");
  const scopes = parseBaseline("RUSTSEC-2024-0388 a/Cargo.lock\n");
  assert.deepEqual(ignoresFor("a/Cargo.lock", scopes, scopedIds), [
    "RUSTSEC-2024-0388",
    "RUSTSEC-2026-0664",
  ]);
  assert.deepEqual(ignoresFor("b/Cargo.lock", scopes), []);
});

test("an unscoped, duplicated or malformed baseline line is refused", () => {
  assert.throws(() => parseBaseline("RUSTSEC-2023-0071\n"), /names no lockfile/);
  assert.throws(
    () => parseBaseline("RUSTSEC-2023-0071 Cargo.lock\nRUSTSEC-2023-0071 fuzz/Cargo.lock\n"),
    /listed twice/,
  );
  assert.throws(() => parseBaseline("GHSA-xxxx Cargo.lock\n"), /not a RUSTSEC advisory ID/);
  assert.throws(
    () => parseBaseline("RUSTSEC-2023-0071 Cargo.toml\n"),
    /not a repo-relative Cargo.lock/,
  );
  assert.throws(
    () => parseBaseline("RUSTSEC-2023-0071 Cargo.lock Cargo.lock\n"),
    /names a lockfile twice/,
  );
});

test("lint refuses a scope that is not a tracked lockfile", () => {
  const errors = lintBaseline({
    scopes: parseBaseline("RUSTSEC-2023-0071 gone/Cargo.lock\n"),
    lockfiles: [ROOT_LOCK],
  });
  assert.deepEqual(errors, [
    "RUSTSEC-2023-0071 is scoped to gone/Cargo.lock, which is not a tracked Cargo.lock",
  ]);
});

test("anything that is not a cargo-audit report fails closed", () => {
  assert.throws(() => findingsFromReport({}), /not a cargo-audit JSON report/);
  assert.throws(() => findingsFromReport(null), /not a cargo-audit JSON report/);
  assert.throws(
    () => findingsFromReport({ vulnerabilities: { list: [{ advisory: null }] } }),
    /without an advisory id/,
  );
});
