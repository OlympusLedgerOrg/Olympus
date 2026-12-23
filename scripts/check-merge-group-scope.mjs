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
export const needsDeclaredScope = (author) => !BOT_AUTHORS.has(author);

// Bounded pagination. Never interpret a first page or a partial response as
// the whole queue. Re-read the relevant prefix after checking its PRs.
export function collectQueue(fetchPage) {
  let cursor = null;
  let total = null;
  const nodes = [];
  const cursors = new Set();
  do {
    const page = fetchPage(cursor);
    assert.ok(page && Array.isArray(page.nodes), "missing queue page");
    assert.ok(Number.isSafeInteger(page.totalCount) && page.totalCount >= 0, "invalid queue count");
    assert.ok(page.totalCount <= 500, "queue exceeds supported 500-entry audit bound");
    if (total === null) total = page.totalCount;
    assert.equal(page.totalCount, total, "queue count changed during pagination");
    assert.ok(page.nodes.length <= 100, "invalid queue page size");
    assert.ok(typeof page.pageInfo?.hasNextPage === "boolean", "missing queue page info");
    nodes.push(...page.nodes);
    assert.ok(nodes.length <= total, "queue count mismatch");
    if (!page.pageInfo.hasNextPage) {
      assert.equal(nodes.length, total, "incomplete queue membership");
      return { nodes, totalCount: total, pageInfo: { hasNextPage: false } };
    }
    cursor = page.pageInfo.endCursor;
    assert.ok(
      page.nodes.length && typeof cursor === "string" && cursor && !cursors.has(cursor),
      "invalid or repeated queue cursor",
    );
    cursors.add(cursor);
  } while (true);
}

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
  assert.equal(queue.nodes.length, queue.totalCount, "incomplete queue membership");
  const entries = [...queue.nodes].sort((a, b) => a.position - b.position);
  assert.ok(entries[0].position === 0 || entries[0].position === 1, "invalid queue start");
  const seen = new Set();
  for (const [index, entry] of entries.entries()) {
    assert.equal(entry.position, entries[0].position + index, "queue position gap or duplicate");
    const pr = entry.pullRequest;
    assert.ok(pr && Number.isSafeInteger(pr.number) && pr.number > 0, "invalid PR number");
    assert.ok(!seen.has(pr.number), "duplicate PR");
    seen.add(pr.number);
  }
  const last = entries.findIndex((entry) => entry.pullRequest.number === Number(ref[1]));
  assert.ok(last >= 0, "exact merge group is not present in queue");
  const prefix = entries.slice(0, last + 1);
  assert.equal(
    prefix.at(-1).headCommit?.oid,
    group.head_sha,
    "queue entry does not identify exact merge-group SHA",
  );
  assert.equal(
    prefix[0].baseCommit?.oid,
    group.base_sha,
    "queue base does not identify exact group base",
  );
  for (const entry of prefix) {
    const pr = entry.pullRequest;
    assert.equal(pr.state, "OPEN", "queue contains a non-open PR");
    assert.equal(pr.baseRefName, "main", "wrong PR target");
    assert.equal(pr.isDraft, false, "queue contains a draft");
    assert.match(pr.headRefOid, SHA, "invalid PR head SHA");
    assert.match(entry.headCommit.oid, SHA, "missing generated queue head");
    assert.match(entry.baseCommit.oid, SHA, "missing generated queue base");
  }
  return prefix.map((entry) => ({
    ...entry.pullRequest,
    queueHead: entry.headCommit.oid,
    queueBase: entry.baseCommit.oid,
  }));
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
  const query = `query($owner:String!, $name:String!, $after:String) {
    repository(owner:$owner,name:$name) {
      mergeQueue(branch:"main") { entries(first:100,after:$after) {
        totalCount pageInfo { hasNextPage endCursor }
        nodes { position baseCommit { oid } headCommit { oid } pullRequest {
          number state isDraft baseRefName headRefOid
        } }
      } }
    }
  }`;
  return collectQueue((cursor) => {
    const args = ["graphql", "-f", "query=" + query, "-f", "owner=" + owner, "-f", "name=" + name];
    if (cursor !== null) args.push("-f", "after=" + cursor);
    const result = gh(...args);
    assert.ok(!result.errors, "queue query failed");
    return result.data?.repository?.mergeQueue?.entries;
  });
}

// Fetch only Git objects; do not check out or execute the generated tree.
// Each earlier queue head must be an ancestor of the next one, and the
// final entry must be the exact SHA that GitHub requested a check for.
function assertGeneratedChain(group, prefix) {
  const ref = "refs/remotes/queue/checked";
  git("fetch", "--no-tags", "origin", `+${group.head_ref}:${ref}`);
  assert.equal(git("rev-parse", ref).trim(), group.head_sha, "group ref moved during fetch");
  verifyGeneratedChain(group, prefix, (ancestor, descendant) => {
    try {
      git("merge-base", "--is-ancestor", ancestor, descendant);
      return true;
    } catch {
      return false;
    }
  });
}

export function verifyGeneratedChain(group, prefix, isAncestor) {
  let predecessor = group.base_sha;
  for (const entry of prefix) {
    assert.ok(
      isAncestor(predecessor, entry.queueHead) && isAncestor(entry.queueBase, entry.queueHead),
      "queue membership does not match generated commit ancestry",
    );
    predecessor = entry.queueHead;
  }
  assert.equal(predecessor, group.head_sha, "wrong generated group tip");
}

export function prSnapshot(detail, pr) {
  assert.equal(detail.number, pr.number, "wrong PR response");
  assert.equal(detail.head.sha, pr.headRefOid, "PR head moved during queue verification");
  assert.equal(detail.base.ref, "main", "PR target changed");
  assert.equal(detail.state, "open", "PR closed during queue verification");
  assert.equal(detail.draft, false, "PR became draft");
  assert.ok(
    typeof detail.user?.login === "string" && detail.user.login.length,
    "missing PR author",
  );
  assert.ok(detail.body === null || typeof detail.body === "string", "invalid PR body");
  assert.ok(
    Array.isArray(detail.labels) && detail.labels.every((label) => typeof label.name === "string"),
    "invalid PR labels",
  );
  return {
    author: detail.user.login,
    body: detail.body,
    labels: detail.labels.map((label) => label.name).sort(),
    head: detail.head.sha,
  };
}

const DECISIVE = new Set(["APPROVED", "CHANGES_REQUESTED", "DISMISSED"]);

/**
 * Logins whose latest decisive review approves the exact head. A later
 * CHANGES_REQUESTED or DISMISSED review withdraws an earlier approval;
 * COMMENTED reviews are ignored. Mirrors dependabot-review-gate.yml.
 */
export function currentHeadApprovers(reviews, head, author) {
  const latest = new Map();
  for (const review of reviews) {
    const login = review.user?.login;
    if (!DECISIVE.has(review.state) || typeof login !== "string") continue;
    const previous = latest.get(login);
    if (!previous || review.id > previous.id) latest.set(login, review);
  }
  return [...latest.values()]
    .filter(
      (review) =>
        review.state === "APPROVED" &&
        review.commit_id === head &&
        review.user.login !== author &&
        LOGIN.test(review.user.login),
    )
    .map((review) => review.user.login)
    .sort();
}

function readApprovingOwners(repository, pr, author) {
  const pages = gh(`repos/${repository}/pulls/${pr.number}/reviews`, "--paginate", "--slurp");
  assert.ok(Array.isArray(pages) && pages.every(Array.isArray), "incomplete reviews");
  return currentHeadApprovers(pages.flat(), pr.headRefOid, author).filter(
    (login) => gh(`repos/${repository}/collaborators/${login}/permission`).permission === "admin",
  );
}

function checkPr(repository, base, pr, checkers, dir) {
  const detail = gh(`repos/${repository}/pulls/${pr.number}`);
  const snapshot = prSnapshot(detail, pr);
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
  const owners = touched.trim() ? readApprovingOwners(repository, pr, snapshot.author) : [];
  writeFileSync(approvals, JSON.stringify(owners));
  console.log(
    run(process.execPath, [
      checkers.integrity,
      "--changed-files-file",
      changed,
      "--owner-approvals-file",
      approvals,
      "--summary-file",
      process.env.GITHUB_STEP_SUMMARY,
    ]),
  );
  if (!needsDeclaredScope(snapshot.author)) {
    console.log(`PR #${pr.number}: existing bot declared-scope exemption; gate integrity checked`);
  } else {
    console.log(
      run(process.execPath, [
        checkers.scope,
        "--body-file",
        body,
        "--changed-files-file",
        changed,
        "--labels-json",
        JSON.stringify(snapshot.labels),
        "--require-scope",
        "--summary-file",
        process.env.GITHUB_STEP_SUMMARY,
      ]),
    );
  }
  return { pr, snapshot, touched: Boolean(touched.trim()), owners };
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
  assertGeneratedChain(group, prefix);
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
  const checked = prefix.map((pr) => checkPr(repository, group.base_sha, pr, checkers, dir));
  // Recheck every member only after all members have been evaluated. A
  // withdrawn scope override or lost owner approval must not pass on a stale
  // earlier observation.
  for (const { pr, snapshot, touched, owners } of checked) {
    assert.deepEqual(
      prSnapshot(gh(`repos/${repository}/pulls/${pr.number}`), pr),
      snapshot,
      "PR scope, author or labels changed",
    );
    if (touched) {
      assert.deepEqual(
        readApprovingOwners(repository, pr, snapshot.author),
        owners,
        "gate approvals changed",
      );
    }
  }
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
