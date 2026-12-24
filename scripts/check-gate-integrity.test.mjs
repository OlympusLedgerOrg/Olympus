// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { GATE_PATHS, changedGatePaths, evaluateGateIntegrity } from "./check-gate-integrity.mjs";

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), "check-gate-integrity.mjs");

function runCli({ changedFiles, ownerApprovals, extraArgs = [] }) {
  const dir = mkdtempSync(path.join(tmpdir(), "gate-integrity-"));
  const changed = path.join(dir, "changed.txt");
  writeFileSync(changed, changedFiles.join("\n"));
  const args = [SCRIPT, "--changed-files-file", changed, ...extraArgs];
  if (ownerApprovals !== undefined) {
    const approvals = path.join(dir, "approvals.json");
    writeFileSync(approvals, JSON.stringify(ownerApprovals));
    args.push("--owner-approvals-file", approvals);
  }
  return spawnSync(process.execPath, args, { encoding: "utf8" });
}

test("an unrelated diff passes", () => {
  const result = evaluateGateIntegrity({
    changedFiles: ["app/public-ui/src/App.tsx", "README.md"],
    ownerApprovals: [],
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.touched, []);
  assert.equal(runCli({ changedFiles: ["README.md"], ownerApprovals: [] }).status, 0);
});

test("editing the scope checker without an owner approval fails", () => {
  const result = evaluateGateIntegrity({
    changedFiles: ["scripts/check-pr-scope.mjs"],
    ownerApprovals: [],
  });
  assert.equal(result.ok, false);
  assert.deepEqual(result.touched, ["scripts/check-pr-scope.mjs"]);

  const cli = runCli({
    changedFiles: ["scripts/check-pr-scope.mjs"],
    ownerApprovals: [],
  });
  assert.equal(cli.status, 1);
  assert.match(cli.stdout, /FAIL/);
  assert.match(cli.stdout, /repository owner/);
});

test("an owner approval allows an intentional gate edit", () => {
  const result = evaluateGateIntegrity({
    changedFiles: ["scripts/check-pr-scope.mjs", "scripts/check-pr-scope.test.mjs"],
    ownerApprovals: ["OlympusLedgerOrg"],
  });
  assert.equal(result.ok, true);
  assert.equal(result.touched.length, 2);
  assert.match(result.reason, /@OlympusLedgerOrg/);
  assert.equal(
    runCli({
      changedFiles: ["scripts/check-pr-scope.mjs"],
      ownerApprovals: ["OlympusLedgerOrg"],
    }).status,
    0,
  );
});

test("editing the workflow definition itself needs approval too", () => {
  // This is the file that used to be able to delete the enforcing step.
  const result = evaluateGateIntegrity({
    changedFiles: [".github/workflows/pr-scope-drift.yml"],
    ownerApprovals: [],
  });
  assert.equal(result.ok, false);
  assert.deepEqual(result.touched, [".github/workflows/pr-scope-drift.yml"]);
});

test("blank approvals do not count as an owner approval", () => {
  const result = evaluateGateIntegrity({
    changedFiles: ["scripts/check-gate-integrity.mjs"],
    ownerApprovals: ["", "   "],
  });
  assert.equal(result.ok, false);
});

test("every protected gate file is actually protected", () => {
  for (const gatePath of GATE_PATHS) {
    assert.deepEqual(changedGatePaths([gatePath]), [gatePath]);
    assert.equal(
      evaluateGateIntegrity({ changedFiles: [gatePath], ownerApprovals: [] }).ok,
      false,
      `${gatePath} must require an owner approval`,
    );
  }
});

test("directory entries protect every file under them, and only those", () => {
  const changed = [
    ".github/workflows/ci.yml",
    ".github/actions/setup-build-toolchain/action.yml",
    "supply-chain/config.toml",
    "deny.toml",
    ".gitleaks.toml",
    "supply-chain/cargo-audit-baseline.txt",
    ".github/dependabot.yml",
    "docs/supply-chain/notes.md",
    "src-tauri/deny.toml",
  ];
  assert.deepEqual(changedGatePaths(changed), changed.slice(0, 6));
  const result = evaluateGateIntegrity({ changedFiles: [".github/workflows/ci.yml"] });
  assert.equal(result.ok, false);
});

test("path prefixes do not fool exact matching", () => {
  assert.deepEqual(changedGatePaths(["scripts/check-pr-scope.mjs.bak"]), []);
  assert.deepEqual(changedGatePaths(["nested/.github/CODEOWNERS"]), []);
});

test("--list-touched reports gate files and never fails", () => {
  const cli = runCli({
    changedFiles: ["README.md", "scripts/check-pr-scope.mjs", ".github/CODEOWNERS"],
    extraArgs: ["--list-touched"],
  });
  assert.equal(cli.status, 0);
  assert.deepEqual(cli.stdout.trim().split("\n"), [
    "scripts/check-pr-scope.mjs",
    ".github/CODEOWNERS",
  ]);
});

test("--list-touched prints nothing when no gate file changed", () => {
  const cli = runCli({
    changedFiles: ["docs/architecture.md"],
    extraArgs: ["--list-touched"],
  });
  assert.equal(cli.status, 0);
  assert.equal(cli.stdout, "");
});

test("a malformed approvals file is an invocation error, not a pass", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "gate-integrity-"));
  const changed = path.join(dir, "changed.txt");
  writeFileSync(changed, "scripts/check-pr-scope.mjs");
  const approvals = path.join(dir, "approvals.json");
  writeFileSync(approvals, "{}");
  const cli = spawnSync(
    process.execPath,
    [SCRIPT, "--changed-files-file", changed, "--owner-approvals-file", approvals],
    { encoding: "utf8" },
  );
  assert.equal(cli.status, 2);
  assert.match(cli.stderr, /array of strings/);
});
