// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Recheck every PR in a GitHub merge-group prefix using the trusted base's
// existing scope and gate-integrity checkers. Never execute group/head code.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const SHA = /^[0-9a-f]{40}$/;
const LOGIN = /^[A-Za-z0-9-]+$/;
const BOT_AUTHORS = new Set(["dependabot[bot]", "github-actions[bot]"]);

export function selectGroupEntries(group, queue) {
  assert.equal(group.base_ref, "refs/heads/main", "unexpected queue target");
  assert.match(group.base_sha, SHA, "invalid base SHA");
  assert.match(group.head_sha, SHA, "invalid group SHA");
  const ref = /^refs\/heads\/gh-readonly-queue\/main\/pr-([1-9][0-9]*)(?:-[0-9a-f]+)?$/.exec(
    group.head_ref,
  );
  assert.ok(ref, "unexpected queue ref");
  assert.ok(queue && queue.pageInfo?.hasNextPage === false, "incomplete queue membership");
  assert.ok(Array.isArray(queue.nodes) && queue.nodes.length > 0, "empty queue");
  const entries = [...queue.nodes].sort((a, b) => a.position - b.position);
  assert.ok(entries[0].position === 0 || entries[0].position === 1, "invalid queue start");
  const last = entries.findIndex((entry) => entry.pullRequest?.number === Number(ref[1]));
  assert.ok(last >= 0, "exact merge group is not present in queue");
  const prefix = entries.slice(0, last + 1);
  const seen = new Set();
  for (const [index, entry] of prefix.entries()) {
    assert.equal(entry.position, entries[0].position + index, "queue position gap or duplicate");
    const pr = entry.pullRequest;
    assert.ok(pr && Number.isSafeInteger(pr.number) && pr.number > 0, "invalid PR number");
    assert.ok(!seen.has(pr.number), "duplicate PR");
    seen.add(pr.number);
    assert.equal(pr.state, "OPEN", "queue contains a non-open PR");
    assert.equal(pr.baseRefName, "main", "wrong PR target");
    assert.equal(pr.isDraft, false, "queue contains a draft");
    assert.match(pr.headRefOid, SHA, "invalid PR head SHA");
  }
  return prefix.map((entry) => entry.pullRequest);
}

const run = (file, args) =>
  execFileSync(file, args, { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
const gh = (...args) => JSON.parse(run("gh", ["api", ...args]));
const git = (...args) => run("git", args);
export function verifyGroupRef(group, result) {
  assert.equal(result.trim(), [group.head_sha, group.head_ref].join("\t"), "merge-group ref moved");
}
function assertGroupRef(group) {
  verifyGroupRef(group, git("ls-remote", "--exit-code", "origin", group.head_ref));
}

function readQueue(repository) {
  const [owner, name] = repository.split("/");
  const query = `query($owner:String!, $name:String!) {
    repository(owner:$owner,name:$name) {
      mergeQueue(branch:"main") { entries(first:100) {
        pageInfo { hasNextPage }
        nodes { position pullRequest {
          number state isDraft baseRefName headRefOid
        } }
      } }
    }
  }`;
  const result = gh(
    "graphql",
    "-f",
    "query=" + query,
    "-f",
    "owner=" + owner,
    "-f",
    "name=" + name,
  );
  assert.ok(!result.errors, "queue query failed");
  return result.data?.repository?.mergeQueue?.entries;
}

function checkPr(repository, base, pr, checkers, dir) {
  const detail = gh(`repos/${repository}/pulls/${pr.number}`);
  assert.equal(detail.head.sha, pr.headRefOid, "PR head moved during queue verification");
  assert.equal(detail.base.ref, "main", "PR target changed");
  assert.equal(detail.state, "open", "PR closed during queue verification");
  assert.equal(detail.draft, false, "PR became draft");
  if (BOT_AUTHORS.has(detail.user.login)) {
    console.log(`PR #${pr.number}: existing bot scope exemption`);
    return;
  }
  // Use exact commit identity, not the potentially moved PR merge ref.
  const ref = `refs/remotes/pr/queue-${pr.number}`;
  git("fetch", "--no-tags", "origin", `+refs/pull/${pr.number}/head:${ref}`);
  assert.equal(git("rev-parse", ref).trim(), pr.headRefOid, "PR ref changed while fetching");
  const changes = git("diff", "--name-only", "--no-renames", `${base}...${pr.headRefOid}`);
  const changed = path.join(dir, `changed-${pr.number}.txt`);
  const body = path.join(dir, `body-${pr.number}.md`);
  const approvals = path.join(dir, `approvals-${pr.number}.json`);
  writeFileSync(changed, changes);
  writeFileSync(body, detail.body ?? "");
  const touched = run(process.execPath, [
    checkers.integrity,
    "--changed-files-file",
    changed,
    "--list-touched",
  ]);
  const owners = [];
  if (touched.trim()) {
    const pages = gh(`repos/${repository}/pulls/${pr.number}/reviews`, "--paginate", "--slurp");
    assert.ok(Array.isArray(pages) && pages.every(Array.isArray), "incomplete reviews");
    for (const review of pages.flat()) {
      const login = review.user?.login;
      if (
        review.state !== "APPROVED" ||
        review.commit_id !== pr.headRefOid ||
        !LOGIN.test(login ?? "")
      )
        continue;
      const permission = gh(`repos/${repository}/collaborators/${login}/permission`).permission;
      if (permission === "admin") owners.push(login);
    }
  }
  writeFileSync(approvals, JSON.stringify(owners));
  for (const [checker, args] of [
    [checkers.integrity, ["--changed-files-file", changed, "--owner-approvals-file", approvals]],
    [
      checkers.scope,
      [
        "--body-file",
        body,
        "--changed-files-file",
        changed,
        "--labels-json",
        JSON.stringify(detail.labels.map((label) => label.name)),
        "--require-scope",
      ],
    ],
  ]) {
    console.log(
      run(process.execPath, [checker, ...args, "--summary-file", process.env.GITHUB_STEP_SUMMARY]),
    );
  }
  // An edit/label change after the first read cannot silently reuse the result.
  const after = gh(`repos/${repository}/pulls/${pr.number}`);
  assert.equal(after.head.sha, detail.head.sha, "PR head changed");
  assert.equal(after.body, detail.body, "PR scope changed");
  assert.deepEqual(
    after.labels.map((label) => label.name).sort(),
    detail.labels.map((label) => label.name).sort(),
    "PR labels changed",
  );
}

function main() {
  assert.equal(process.env.GITHUB_EVENT_NAME, "merge_group");
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
  const repository = process.env.GITHUB_REPOSITORY;
  assert.match(repository, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
  assert.equal(event.repository.full_name, repository);
  const group = event.merge_group;
  assert.equal(event.action, "checks_requested");
  assert.equal(group.head_sha, process.env.GITHUB_SHA);
  assert.equal(git("rev-parse", "HEAD").trim(), group.base_sha, "checkout is not trusted base");
  const prefix = selectGroupEntries(group, readQueue(repository));
  assertGroupRef(group);
  const dir = mkdtempSync(path.join(tmpdir(), "merge-group-scope-"));
  const checkers = {
    integrity: path.join(dir, "check-gate-integrity.mjs"),
    scope: path.join(dir, "check-pr-scope.mjs"),
  };
  // Load the base's checker bytes into an isolated directory, not group files.
  writeFileSync(
    checkers.integrity,
    git("show", `${group.base_sha}:scripts/check-gate-integrity.mjs`),
  );
  writeFileSync(checkers.scope, git("show", `${group.base_sha}:scripts/check-pr-scope.mjs`));
  for (const pr of prefix) checkPr(repository, group.base_sha, pr, checkers, dir);
  assert.deepEqual(
    selectGroupEntries(group, readQueue(repository)),
    prefix,
    "queue membership changed",
  );
  assertGroupRef(group);
  console.log(`Checked ${prefix.length} queued PR(s) against the trusted base.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
