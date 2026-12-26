// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AI_AUTHOR_EMAILS,
  DEPENDABOT_AUTHOR_EMAIL,
  LOCKFILE_REFRESH,
  MAINTAINER_SIGN_OFFS,
  collectCommits,
  escapeAnnotation,
  evaluateCommit,
  parseSignOff,
} from "./check-dco.mjs";

const commit = (overrides = {}) => ({
  parents: ["a".repeat(40)],
  authorName: "Jane Doe",
  authorEmail: "jane@example.com",
  signOffs: ["Jane Doe <jane@example.com>"],
  ...overrides,
});

test("parses a well-formed sign-off and rejects malformed ones", () => {
  assert.deepEqual(parseSignOff("Jane Doe <jane@example.com>"), {
    name: "Jane Doe",
    email: "jane@example.com",
  });
  assert.equal(parseSignOff("<jane@example.com>"), null);
  assert.equal(parseSignOff("Jane Doe"), null);
  assert.equal(parseSignOff("Jane Doe <not-an-email>"), null);
  assert.equal(parseSignOff("Jane Doe <jane@example.com> trailing"), null);
});

test("accepts a sign-off that names the author", () => {
  assert.equal(evaluateCommit(commit()).ok, true);
  // Email case and name case or spacing do not matter.
  assert.equal(evaluateCommit(commit({ signOffs: ["jane   DOE <Jane@Example.COM>"] })).ok, true);
  // One matching trailer among several is enough.
  assert.equal(
    evaluateCommit(
      commit({ signOffs: ["Someone Else <else@example.com>", "Jane Doe <jane@example.com>"] }),
    ).ok,
    true,
  );
});

test("rejects a commit with no sign-off, and says why", () => {
  const result = evaluateCommit(commit({ signOffs: [] }));
  assert.equal(result.ok, false);
  assert.match(result.reason, /no Signed-off-by trailer \(author Jane Doe <jane@example.com>\)/);
});

test("rejects a sign-off by someone other than the author", () => {
  for (const signOffs of [
    ["Someone Else <else@example.com>"],
    ["Jane Doe <other@example.com>"],
    ["Other Name <jane@example.com>"],
    ["Jane Doe"],
  ]) {
    const result = evaluateCommit(commit({ signOffs }));
    assert.equal(result.ok, false, JSON.stringify(signOffs));
    assert.match(result.reason, /no Signed-off-by trailer names the author/);
  }
});

test("skips merge commits", () => {
  const result = evaluateCommit(
    commit({ parents: ["a".repeat(40), "b".repeat(40)], signOffs: [] }),
  );
  assert.deepEqual(result, { ok: true, checked: false, reason: "merge commit, not checked" });
});

test("exempts Dependabot's own commits only inside a Dependabot pull request", () => {
  const refresh = { subject: LOCKFILE_REFRESH.subject, files: [LOCKFILE_REFRESH.file] };
  for (const [authorEmail, fields] of [
    [DEPENDABOT_AUTHOR_EMAIL, {}],
    [LOCKFILE_REFRESH.authorEmail, refresh],
  ]) {
    const bot = commit({ authorName: "dependabot[bot]", authorEmail, signOffs: [], ...fields });
    assert.equal(evaluateCommit(bot, { prAuthor: "dependabot[bot]" }).ok, true);
    // A human PR cannot claim the exemption by spoofing a bot author.
    for (const context of [{ prAuthor: "someone" }, undefined]) {
      const result = evaluateCommit(bot, context);
      assert.equal(result.ok, false);
      assert.equal(
        result.reason,
        `no Signed-off-by trailer (author dependabot[bot] <${authorEmail}>)`,
      );
    }
  }
  // A human commit pushed to a Dependabot branch is still checked.
  const human = evaluateCommit(commit({ signOffs: [] }), { prAuthor: "dependabot[bot]" });
  assert.equal(human.ok, false);
  assert.match(human.reason, /no Signed-off-by trailer \(author Jane Doe <jane@example\.com>\)/);
});

test("exempts the Actions identity only for the lockfile refresh itself", () => {
  const { authorEmail, subject, file } = LOCKFILE_REFRESH;
  for (const fields of [
    { subject: "chore: something else", files: [file] },
    { subject, files: ["package.json"] },
    { subject, files: [file, "package.json"] },
    { subject, files: [] },
    { subject },
  ]) {
    const actions = commit({ authorName: "bot", authorEmail, signOffs: [], ...fields });
    const result = evaluateCommit(actions, { prAuthor: "dependabot[bot]" });
    assert.equal(result.ok, false, JSON.stringify(fields));
    assert.match(result.reason, /no Signed-off-by trailer \(author bot </);
  }
});

test("matches the commit the lockfile workflow makes", () => {
  const workflow = readFileSync(
    new URL("../.github/workflows/dependabot-pnpm-lockfile.yml", import.meta.url),
    "utf8",
  );
  assert.ok(workflow.includes(`git config user.email "${LOCKFILE_REFRESH.authorEmail}"`));
  assert.ok(workflow.includes(`git commit -m "${LOCKFILE_REFRESH.subject}"`));
  assert.ok(workflow.includes(`LOCKFILES="${LOCKFILE_REFRESH.file}"`));
});

test("escapes annotation text so it cannot end the workflow command", () => {
  assert.equal(escapeAnnotation("100%\r\n::warning::x"), "100%25%0D%0A::warning::x");
});

test("reads commits, parents and trailers from git", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "check-dco-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (...args) =>
    execFileSync("git", args, {
      cwd: dir,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Jane Doe",
        GIT_AUTHOR_EMAIL: "jane@example.com",
        GIT_COMMITTER_NAME: "Jane Doe",
        GIT_COMMITTER_EMAIL: "jane@example.com",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_CONFIG_NOSYSTEM: "1",
      },
    }).trim();
  const commitFile = (name, message) => {
    writeFileSync(path.join(dir, name), name);
    run("add", name);
    run("commit", "-q", "-m", message);
    return run("rev-parse", "HEAD");
  };

  run("init", "-q", "-b", "main");
  const base = commitFile("base", "base\n\nSigned-off-by: Jane Doe <jane@example.com>");
  const signed = commitFile(
    "signed",
    "signed\n\nBody text.\n\nCo-authored-by: Pat <pat@example.com>\nSigned-off-by: Jane Doe <jane@example.com>",
  );
  // A sign-off in the body, not the trailer block, is not a trailer.
  const unsigned = commitFile(
    "unsigned",
    "unsigned\n\nSigned-off-by: Jane Doe <jane@example.com>\n\nmore prose after it",
  );

  const commits = collectCommits({ cwd: dir, head: unsigned, exclude: [base] });
  assert.deepEqual(
    commits.map((c) => c.sha),
    [signed, unsigned],
  );
  assert.deepEqual(commits[0].signOffs, ["Jane Doe <jane@example.com>"]);
  assert.deepEqual(commits[0].parents, [base]);
  assert.equal(commits[0].authorName, "Jane Doe");
  assert.equal(commits[0].authorEmail, "jane@example.com");
  assert.equal(commits[0].subject, "signed");
  assert.deepEqual(commits[0].files, ["signed"]);
  assert.equal(evaluateCommit(commits[0]).ok, true);
  assert.deepEqual(commits[1].signOffs, []);
  const rejected = evaluateCommit(commits[1]);
  assert.equal(rejected.ok, false);
  assert.match(rejected.reason, /no Signed-off-by trailer \(author Jane Doe <jane@example\.com>\)/);
});

test("accepts a maintainer's sign-off on a commit an AI tool authored", () => {
  const [maintainer] = MAINTAINER_SIGN_OFFS;
  const maintainerSignOff = `${maintainer.name} <${maintainer.email}>`;
  for (const authorEmail of AI_AUTHOR_EMAILS) {
    const ai = commit({ authorName: "AI tool", authorEmail, signOffs: [maintainerSignOff] });
    const result = evaluateCommit(ai);
    assert.equal(result.ok, true, authorEmail);
    assert.match(result.reason, /AI-authored, has a Signed-off-by trailer naming maintainer/);
    // Email case in the author does not matter.
    assert.equal(evaluateCommit({ ...ai, authorEmail: authorEmail.toUpperCase() }).ok, true);
  }
});

test("rejects an AI-authored commit signed off by anyone but a maintainer", () => {
  const authorEmail = AI_AUTHOR_EMAILS[0];
  const noMaintainer =
    /AI-authored commit \(author Claude <.*>\) has no Signed-off-by trailer naming a maintainer/;
  for (const [signOffs, reason] of [
    [[], /no Signed-off-by trailer \(author Claude </],
    // An AI tool signing off its own commit certifies nothing, so even an
    // exact author match fails.
    [["Claude <noreply@anthropic.com>"], noMaintainer],
    [["Someone Else <else@example.com>"], noMaintainer],
    [[`Someone Else <${MAINTAINER_SIGN_OFFS[0].email}>`], noMaintainer],
  ]) {
    const result = evaluateCommit(commit({ authorName: "Claude", authorEmail, signOffs }));
    assert.equal(result.ok, false, JSON.stringify(signOffs));
    assert.match(result.reason, reason);
  }
});

test("a maintainer's sign-off does not cover a human author's commit", () => {
  const [maintainer] = MAINTAINER_SIGN_OFFS;
  const result = evaluateCommit(commit({ signOffs: [`${maintainer.name} <${maintainer.email}>`] }));
  assert.equal(result.ok, false);
  assert.match(result.reason, /no Signed-off-by trailer names the author Jane Doe/);
});
