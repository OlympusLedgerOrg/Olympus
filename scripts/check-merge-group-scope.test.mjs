// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { load as loadYaml } from "js-yaml";
import {
  collectQueue,
  currentHeadApprovers,
  needsDeclaredScope,
  verifyGeneratedChain,
  prSnapshot,
  selectGroupEntries,
  verifyGroupRef,
} from "./check-merge-group-scope.mjs";

const sha = (digit) => digit.repeat(40);
const group = {
  base_ref: "refs/heads/main",
  base_sha: sha("a"),
  head_sha: sha("c"),
  head_ref: "refs/heads/gh-readonly-queue/main/pr-42-" + sha("d"),
};
const entry = (position, number, digit) => ({
  position,
  headCommit: { oid: sha(digit) },
  baseCommit: { oid: group.base_sha },
  pullRequest: { number, state: "OPEN", isDraft: false, baseRefName: "main", headRefOid: sha("d") },
});
const queue = (...nodes) => ({ nodes, totalCount: nodes.length, pageInfo: { hasNextPage: false } });

test("checks all preceding PRs, not later ones", () => {
  const rows = queue(entry(1, 41, "b"), entry(2, 42, "c"), entry(3, 43, "e"));
  assert.deepEqual(
    selectGroupEntries(group, rows).map((pr) => pr.number),
    [41, 42],
  );
});
test("fails closed on absent or wrong group", () => {
  assert.throws(() => selectGroupEntries(group, queue(entry(1, 41, "c"))), /exact merge group/);
});
test("rejects partial queues and missing predecessors", () => {
  assert.throws(
    () =>
      selectGroupEntries(group, { ...queue(entry(1, 42, "c")), pageInfo: { hasNextPage: true } }),
    /incomplete/,
  );
  assert.throws(
    () => selectGroupEntries(group, queue(entry(1, 41, "b"), entry(3, 42, "c"))),
    /position gap/,
  );
});
test("rejects malformed ref, target and PRs", () => {
  assert.throws(
    () =>
      selectGroupEntries({ ...group, head_ref: "refs/heads/user/pr-42" }, queue(entry(1, 42, "c"))),
    /queue ref/,
  );
  assert.throws(
    () => selectGroupEntries({ ...group, base_ref: "refs/heads/other" }, queue(entry(1, 42, "c"))),
    /queue target/,
  );
  const row = entry(1, 42, "c");
  row.pullRequest.isDraft = true;
  assert.throws(() => selectGroupEntries(group, queue(row)), /draft/);
});

test("requires the exact temporary merge ref and commit", () => {
  verifyGroupRef(group, [group.head_sha, group.head_ref].join("\t") + "\n");
  assert.throws(() => verifyGroupRef(group, [sha("e"), group.head_ref].join("\t")), /ref moved/);
  assert.throws(() => verifyGroupRef(group, ""), /ref moved/);
});
test("rejects duplicate PRs and stale or malformed heads", () => {
  assert.throws(
    () => selectGroupEntries(group, queue(entry(1, 41, "b"), entry(2, 41, "b"), entry(3, 42, "c"))),
    /duplicate PR/,
  );
  const row = entry(1, 42, "c");
  row.pullRequest.headRefOid = "not-a-sha";
  assert.throws(() => selectGroupEntries(group, queue(row)), /invalid PR head SHA/);
});

test("rejects queue entries that do not bind the exact generated head/base", () => {
  assert.throws(() => selectGroupEntries(group, queue(entry(1, 42, "b"))), /exact merge-group SHA/);
  const row = entry(1, 42, "c");
  row.baseCommit.oid = sha("b");
  assert.throws(() => selectGroupEntries(group, queue(row)), /exact group base/);
});
test("collects complete pagination and rejects truncation, churn and repeated cursors", () => {
  const first = entry(1, 41, "b");
  const second = entry(2, 42, "c");
  const page1 = {
    totalCount: 2,
    nodes: [first],
    pageInfo: { hasNextPage: true, endCursor: "next" },
  };
  const page2 = { totalCount: 2, nodes: [second], pageInfo: { hasNextPage: false } };
  assert.deepEqual(collectQueue((cursor) => (cursor === null ? page1 : page2)).nodes, [
    first,
    second,
  ]);
  assert.throws(
    () => collectQueue(() => ({ ...page1, pageInfo: { hasNextPage: false } })),
    /incomplete/,
  );
  assert.throws(
    () => collectQueue((cursor) => (cursor === null ? page1 : { ...page2, totalCount: 3 })),
    /count changed/,
  );
  assert.throws(() => collectQueue(() => ({ ...page1, totalCount: 4 })), /repeated queue cursor/);
  assert.throws(() => collectQueue(() => null), /missing queue page/);
  assert.throws(() => collectQueue(() => ({ ...page1, totalCount: 501 })), /supported 500-entry/);
});
test("an eviction, reorder or stale generated group cannot reuse the old scope result", () => {
  const first = entry(1, 41, "b");
  const second = entry(2, 42, "c");
  const before = selectGroupEntries(group, queue(first, second));
  assert.throws(() => selectGroupEntries(group, queue(first)), /exact merge group/);
  assert.throws(
    () => selectGroupEntries(group, queue(first, { ...second, headCommit: { oid: sha("e") } })),
    /exact merge-group SHA/,
  );
  const moved = selectGroupEntries(group, queue(entry(1, 43, "e"), second));
  assert.notDeepEqual(before, moved);
});
test("PR snapshot refuses malformed or moved PR data and reflects scope or label edits", () => {
  const pr = entry(1, 42, "c").pullRequest;
  const detail = {
    number: 42,
    head: { sha: pr.headRefOid },
    base: { ref: "main" },
    state: "open",
    draft: false,
    user: { login: "example-user" },
    body: "## Scope",
    labels: [{ name: "scope-override" }],
  };
  const before = prSnapshot(detail, pr);
  assert.notDeepEqual(prSnapshot({ ...detail, labels: [] }, pr), before);
  assert.notDeepEqual(prSnapshot({ ...detail, body: "different scope" }, pr), before);
  assert.throws(() => prSnapshot({ ...detail, head: { sha: sha("e") } }, pr), /head moved/);
  assert.throws(() => prSnapshot({ ...detail, labels: null }, pr), /invalid PR labels/);
  assert.throws(() => prSnapshot({ ...detail, draft: true }, pr), /became draft/);
});

test("a later changes-requested or dismissed review withdraws an exact-head approval", () => {
  const head = sha("d");
  const review = (id, login, state, commit = head) => ({
    id,
    user: { login },
    state,
    commit_id: commit,
  });
  assert.deepEqual(
    currentHeadApprovers(
      [
        review(1, "owner-a", "APPROVED"),
        review(2, "owner-a", "CHANGES_REQUESTED"),
        review(3, "owner-b", "APPROVED"),
        review(4, "owner-b", "DISMISSED"),
        review(5, "owner-c", "APPROVED"),
        review(6, "owner-c", "COMMENTED"),
        review(7, "owner-d", "CHANGES_REQUESTED"),
        review(8, "owner-d", "APPROVED"),
        review(9, "owner-e", "APPROVED", sha("e")),
        review(10, "author", "APPROVED"),
        review(11, "bad login", "APPROVED"),
      ],
      head,
      "author",
    ),
    ["owner-c", "owner-d"],
  );
  // Order by review id, not by array position across pages.
  assert.deepEqual(
    currentHeadApprovers(
      [review(2, "owner-a", "CHANGES_REQUESTED"), review(1, "owner-a", "APPROVED")],
      head,
      "author",
    ),
    [],
  );
  const scope = readFileSync(
    new URL("../.github/workflows/pr-scope-drift.yml", import.meta.url),
    "utf8",
  );
  assert.match(scope, /--paginate --slurp "repos\/\$REPO\/pulls\/\$PR_NUMBER\/reviews"/);
  assert.match(scope, /group_by\(\.user\.login\) \| map\(max_by\(\.id\)\)/);
});

test("the generated prefix must have actual commit ancestry", () => {
  const prefix = selectGroupEntries(group, queue(entry(1, 41, "b"), entry(2, 42, "c")));
  const edges = new Set([sha("a") + sha("b"), sha("b") + sha("c"), sha("a") + sha("c")]);
  verifyGeneratedChain(group, prefix, (a, b) => edges.has(a + b));
  edges.delete(sha("b") + sha("c"));
  assert.throws(
    () => verifyGeneratedChain(group, prefix, (a, b) => edges.has(a + b)),
    /commit ancestry/,
  );
});
test("bot declaration exemptions are exact and do not exempt gate integrity", () => {
  assert.equal(needsDeclaredScope("dependabot[bot]"), false);
  assert.equal(needsDeclaredScope("github-actions[bot]"), false);
  assert.equal(needsDeclaredScope("dependabot"), true);
  assert.equal(needsDeclaredScope("github-actions-bot"), true);
  const scope = readFileSync(
    new URL("../.github/workflows/pr-scope-drift.yml", import.meta.url),
    "utf8",
  );
  assert.match(
    scope,
    /Require an owner's approval for a gate change\s+if: github.event_name == 'pull_request_target'/,
  );
  assert.match(
    scope,
    /Check the diff against the declared scope[\s\S]*?github.event.pull_request.user.login != 'dependabot\[bot\]'/,
  );
});
test("all six rule contexts remain named and required path-detection failures cannot skip green", () => {
  const ci = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const scope = readFileSync(
    new URL("../.github/workflows/pr-scope-drift.yml", import.meta.url),
    "utf8",
  );
  assert.match(ci, /merge_group:\s+types: \[checks_requested\]\s+branches: \[main\]/);
  assert.match(scope, /merge_group:\s+types: \[checks_requested\]\s+branches: \[main\]/);
  const { jobs } = loadYaml(ci);
  for (const [id, name] of [
    ["rust-lint", "rustfmt + clippy"],
    ["tauri-unit", "tauri desktop unit tests"],
    ["frontend-build", "frontend type-check + build"],
    ["supply-chain", "supply-chain (sbom + audit)"],
  ]) {
    // Assert on the parsed job, so a comment or another key holding the same
    // text cannot satisfy the guard.
    const job = jobs[id];
    assert.ok(job, id);
    assert.equal(job.name, name);
    assert.equal(typeof job.if, "string", id);
    assert.match(job.if, /^always\(\) && \(/, id);
    assert.ok(job.if.includes("needs.changes.result != 'success'"), id);
    const [reject] = job.steps;
    assert.equal(reject.name, "Reject failed or missing change detection", id);
    assert.ok(reject.if.includes("needs.changes.result != 'success'"), id);
    assert.match(reject.run, /^exit 1$/m, id);
  }
  assert.ok(ci.includes("name: secret scan (gitleaks)"));
  assert.ok(scope.includes("name: declared scope vs changed files"));
  assert.ok(
    scope.includes("github.event.merge_group.base_sha || github.event.pull_request.base.sha"),
  );
});
