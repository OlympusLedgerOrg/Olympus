// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { load } from "js-yaml";

function workflow(name) {
  return load(readFileSync(new URL("../.github/workflows/" + name, import.meta.url), "utf8"));
}
function filter(job) {
  const step = job.steps.find((item) => item.id === "filter");
  return { quantifier: step.with["predicate-quantifier"], paths: load(step.with.filters) };
}

test("optional scope excludes only known independent inputs and otherwise matches everything", () => {
  const { quantifier, paths } = filter(workflow("ci-optional-scope.yml").jobs.changes);
  assert.equal(quantifier, "every");
  assert.deepEqual(paths.codeql, ["**", "!**/*.md"]);
  assert.deepEqual(paths.desktop, [
    "**",
    "!**/*.md",
    "!verifiers/rust/src/bin/**",
    "!verifiers/rust/tests/**",
    "!verifiers/rust/examples/**",
    "!verifiers/rust/benches/**",
    "!verifiers/rust/fuzz/**",
    "!verifiers/rust/Cargo.lock",
    "!verifiers/samples/**",
    "!clients/cli/**",
    "!scripts/check_adr_index.mjs",
    "!scripts/check-pr-scope.test.mjs",
    "!scripts/check-gate-integrity.test.mjs",
    "!scripts/check-merge-group-scope.test.mjs",
    "!scripts/check-ci-path-filters.test.mjs",
    "!scripts/check-dco.test.mjs",
  ]);
});

test("all optional callers run on missing, failed or potentially truncated detection", () => {
  for (const [name, jobId, output] of [
    ["windows-ci.yml", "windows", "desktop"],
    ["macos-ci.yml", "setup", "desktop"],
    ["codeql.yml", "analyze", "codeql"],
  ]) {
    const { jobs, on } = workflow(name);
    assert.equal(jobs.scope.uses, "./.github/workflows/ci-optional-scope.yml");
    const condition = jobs[jobId].if;
    assert.match(condition, /^always\(\)\s*&&/);
    assert.ok(condition.includes("needs.scope.result != 'success'"));
    assert.ok(condition.includes("github.event.pull_request.changed_files >= 3000"));
    assert.ok(condition.includes("github.event.pull_request.changed_files == null"));
    assert.ok(condition.includes("github.event_name == 'workflow_dispatch'"));
    assert.ok(condition.includes("needs.scope.outputs." + output + " != 'false'"));
    assert.equal(on.pull_request["paths-ignore"], undefined);
    assert.equal(on.push["paths-ignore"], undefined);
  }
  const mac = workflow("macos-ci.yml");
  assert.ok(mac.on.pull_request.types.includes("ready_for_review"));
  const codeql = workflow("codeql.yml");
  assert.ok(codeql.jobs.analyze.if.includes("github.event_name == 'schedule'"));
  assert.ok(codeql.jobs.analyze.if.includes("github.event_name == 'push'"));
  assert.deepEqual(
    codeql.jobs.analyze.strategy.matrix.include.map((item) => item.language),
    ["javascript-typescript", "rust", "python"],
  );
});

test("shared verifier library, guest artifacts and vector changes select dependent tests", () => {
  const { quantifier, paths } = filter(workflow("ci.yml").jobs.changes);
  assert.equal(quantifier, "some-with-excludes");
  for (const path of [
    "verifiers/rust/src/**",
    "verifiers/rust/Cargo.toml",
    "proofs/zkvm/canonicalization/**",
    "rust-toolchain.toml",
    "verifiers/test_vectors/**",
  ])
    assert.ok(paths["rust-app"].includes(path), path);
  assert.ok(paths["rust-app"].includes("!verifiers/rust/src/bin/**"));
  assert.ok(paths.frontend.includes("verifiers/test_vectors/**"));
  assert.ok(paths["rust-verifier"].includes("verifiers/rust/**"));
  const coverage = filter(workflow("coverage.yml").jobs.changes).paths;
  assert.ok(coverage.rust.includes("verifiers/rust/Cargo.toml"));
  assert.ok(coverage.rust.includes("verifiers/rust/src/**"));
  assert.ok(!coverage.rust.includes("**/Cargo.lock"));
  assert.ok(coverage.frontend.includes("verifiers/test_vectors/**"));
  assert.ok(
    workflow("react-compiler-smoke.yml").on.pull_request.paths.includes(
      "verifiers/test_vectors/**",
    ),
  );
});

test("incremental main runs cannot cancel different main commits", () => {
  for (const name of ["ci.yml", "coverage.yml", "windows-ci.yml", "macos-ci.yml"]) {
    const { concurrency } = workflow(name);
    assert.ok(concurrency.group.includes("github.event_name == 'push' && github.sha"));
    assert.ok(concurrency["cancel-in-progress"].includes("github.event_name == 'pull_request'"));
  }
});

test("parsed job conditions execute the full suite on missing evidence", () => {
  for (const [file, job, field] of [
    ["windows-ci.yml", "windows", "desktop"],
    ["macos-ci.yml", "setup", "desktop"],
    ["codeql.yml", "analyze", "codeql"],
    ["coverage.yml", "rust-coverage", "rust"],
    ["coverage.yml", "frontend-coverage", "frontend"],
  ]) {
    // These expressions use JS-compatible boolean and comparison operators.
    // Evaluate the real parsed condition, not a comment or a substring.
    const condition = workflow(file).jobs[job].if.replaceAll("always()", "true");
    const predicate = new Function("github", "needs", "return (" + condition + ")");
    for (const [event, count, output, result, expected] of [
      ["pull_request", 2, "false", "success", false],
      ["pull_request", 2, "true", "success", true],
      ["pull_request", 2, "", "success", true],
      ["pull_request", 2, "false", "failure", true],
      ["pull_request", 3000, "false", "success", true],
      ["pull_request", null, "false", "success", true],
      ["workflow_dispatch", null, "false", "skipped", true],
      ["push", null, "false", "success", file === "codeql.yml"],
    ]) {
      const github = {
        event_name: event,
        event: { pull_request: { changed_files: count, draft: false } },
      };
      const dependency = { result, outputs: { [field]: output } };
      assert.equal(
        predicate(github, { scope: dependency, changes: dependency }),
        expected,
        [file, event, count, output, result].join(":"),
      );
    }
  }
});
