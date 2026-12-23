// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { selectGroupEntries, verifyGroupRef } from "./check-merge-group-scope.mjs";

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
  pullRequest: { number, state: "OPEN", isDraft: false, baseRefName: "main", headRefOid: sha("d") },
});
const queue = (...nodes) => ({ nodes, pageInfo: { hasNextPage: false } });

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
