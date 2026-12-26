#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Gate-integrity check: a PR must not be able to weaken the gate that evaluates
// it.
//
// The scope-drift workflow runs under `pull_request_target` and loads both this
// file and the workflow definition from the *base* commit, so a PR cannot
// change the code that judges it. Any change under GATE_PATHS requires an
// approving review from a repository owner (admin) at the PR's current head
// commit. The workflow resolves "who approved, and are they an admin?" through
// the GitHub API and passes the already-verified logins in; this file stays
// pure, offline, and imports only `node:` builtins so no install step is
// needed.
//
// The approval is deliberately not a label: a label can be applied by anyone
// with triage access, while an admin review is an authority statement. It is
// also distinct from `scope-override`, which excuses an out-of-scope path, not
// a change to the gate itself.

import { appendFileSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

// An entry ending in `/` protects everything under it. The workflows and
// local actions are covered whole because five of the six required checks run
// from a PR's own copy of `ci.yml`: without this, a PR could neuter the job
// that judges it. The scanner configs, baselines and supply-chain audits are
// what those jobs read, so loosening them is a gate change too (V8 audit).
export const GATE_PATHS = [
  ".github/CODEOWNERS",
  ".github/workflows/",
  ".github/actions/",
  ".gitleaks.toml",
  ".gitleaks-baseline.json",
  "deny.toml",
  "supply-chain/",
  "scripts/check-gate-integrity.mjs",
  "scripts/check-gate-integrity.test.mjs",
  "scripts/check-pr-scope.mjs",
  "scripts/check-pr-scope.test.mjs",
  "scripts/check-merge-group-scope.mjs",
  "scripts/check-merge-group-scope.test.mjs",
  "scripts/check-ci-path-filters.test.mjs",
  "scripts/check-dco.mjs",
  "scripts/check-dco.test.mjs",
  "tools/agent-policy/policy.json",
];

/** Files in `changedFiles` that are part of the gate itself. */
export function changedGatePaths(changedFiles, gatePaths = GATE_PATHS) {
  return changedFiles.filter((file) =>
    gatePaths.some((gate) => (gate.endsWith("/") ? file.startsWith(gate) : file === gate)),
  );
}

/**
 * Decide whether a diff may proceed.
 *
 * @param {{changedFiles: string[], ownerApprovals?: string[], gatePaths?: string[]}} input
 * @returns {{ok: boolean, touched: string[], reason: string}}
 */
export function evaluateGateIntegrity({
  changedFiles,
  ownerApprovals = [],
  gatePaths = GATE_PATHS,
}) {
  const touched = changedGatePaths(changedFiles, gatePaths);
  if (touched.length === 0) {
    return { ok: true, touched, reason: "no gate files changed" };
  }
  const approvals = ownerApprovals.filter(
    (login) => typeof login === "string" && login.trim().length > 0,
  );
  if (approvals.length > 0) {
    return {
      ok: true,
      touched,
      reason: `gate change approved by repository owner @${approvals[0]}`,
    };
  }
  return {
    ok: false,
    touched,
    reason:
      `the scope gate's own files changed without an approving review from a ` +
      `repository owner (admin): ` +
      touched.join(", "),
  };
}

function parseArgs(argv) {
  const options = {
    changedFilesFile: null,
    ownerApprovalsFile: null,
    summaryFile: null,
    listTouched: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) throw new Error(`${arg} needs a value`);
      return argv[i];
    };
    switch (arg) {
      case "--changed-files-file":
        options.changedFilesFile = next();
        break;
      case "--owner-approvals-file":
        options.ownerApprovalsFile = next();
        break;
      case "--list-touched":
        options.listTouched = true;
        break;
      case "--summary-file":
        options.summaryFile = next();
        break;
      case "--help":
      case "-h":
        options.help = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  return options;
}

function readOwnerApprovals(file) {
  if (!file) return [];
  const raw = readFileSync(file, "utf8").trim();
  if (raw.length === 0) return [];
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("--owner-approvals-file is not valid JSON");
  }
  if (!Array.isArray(parsed) || parsed.some((label) => typeof label !== "string")) {
    throw new Error("--owner-approvals-file must be a JSON array of strings");
  }
  return parsed;
}

export function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv);
  if (options.help) {
    process.stdout.write(
      "usage: check-gate-integrity.mjs --changed-files-file <path> " +
        "[--owner-approvals-file <path>] [--list-touched] [--summary-file <path>]\n",
    );
    return 0;
  }
  if (!options.changedFilesFile) {
    process.stderr.write("error: --changed-files-file is required\n");
    return 2;
  }

  const changedFiles = readFileSync(options.changedFilesFile, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  // Listing is a separate mode so the workflow can decide whether it needs to
  // ask GitHub for approvals at all. It never fails: an empty list means "no
  // gate files touched", which is the pass case.
  if (options.listTouched) {
    for (const file of changedGatePaths(changedFiles)) {
      process.stdout.write(`${file}\n`);
    }
    return 0;
  }

  const ownerApprovals = readOwnerApprovals(options.ownerApprovalsFile);
  const result = evaluateGateIntegrity({
    changedFiles,
    ownerApprovals,
  });

  const record = JSON.stringify({
    ok: result.ok,
    touched: result.touched,
    owner_approvals: ownerApprovals.length,
  });
  process.stdout.write(`gate-integrity-record ${record}\n`);
  process.stdout.write(`${result.ok ? "PASS" : "FAIL"}: ${result.reason}\n`);

  if (options.summaryFile) {
    appendFileSync(
      options.summaryFile,
      `### Gate integrity\n\n${result.ok ? "PASS" : "FAIL"}: ${result.reason}\n\n`,
    );
  }

  return result.ok ? 0 : 1;
}

const invokedDirectly =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (invokedDirectly) {
  try {
    process.exitCode = main();
  } catch (error) {
    process.stderr.write(`error: ${error.message}\n`);
    process.exitCode = 2;
  }
}
