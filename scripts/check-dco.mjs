#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// DCO check: every commit a pull request adds must carry a
// `Signed-off-by: Name <email>` trailer naming that commit's author, as
// CONTRIBUTING.md ("Developer Certificate of Origin (DCO)") requires.
//
// The trailer is the contributor's own certification under DCO 1.1, so this
// check only reads it. Nothing here, and nothing in the workflow that runs it,
// adds a sign-off to a commit. The trailer is text whoever made the commit
// wrote, so a pass says the right name is there, not that the person it names
// was authenticated.
//
// What counts as signed off:
//   - git's own trailer parser finds a `Signed-off-by` trailer in the commit
//     message (the block `git commit -s` writes), and
//   - one of those trailers names the commit's author: the email matches
//     case-insensitively and the name matches ignoring case and runs of
//     whitespace, or
//   - the commit's author is an AI tool (AI_AUTHOR_EMAILS) and one of those
//     trailers names a maintainer in MAINTAINER_SIGN_OFFS. An AI tool cannot
//     make the DCO certification, so the maintainer who submits its work makes
//     it instead (DCO 1.1 clause (b) or (c)). The owner chose this on
//     2026-12-26 over re-authoring every agent commit or exempting them.
//
// Not checked:
//   - merge commits (two or more parents), such as the ones GitHub's
//     "Update branch" button makes;
//   - in a pull request opened by Dependabot, commits authored by Dependabot
//     itself, and `dependabot-pnpm-lockfile.yml`'s lockfile refresh: its bot
//     identity, its exact subject, and `pnpm-lock.yaml` as the only file. A bot
//     cannot make the DCO certification, and the PR author is GitHub's own
//     login, not commit metadata, so a human PR cannot claim the exemption.
//     Any other commit pushed to a Dependabot branch is still checked.
//
// Commit names, emails and subjects are attacker-influenced: they are read with
// one `git` call per field group on a hex SHA, never parsed out of a shared
// delimited stream, and escaped before they reach a workflow annotation.
//
// Imports only `node:` builtins, so the workflow needs no install step.

import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import process from "node:process";
import { pathToFileURL } from "node:url";

export const DEPENDABOT_LOGIN = "dependabot[bot]";

/** Dependabot's author email, exempt inside its own pull request, lower-cased. */
export const DEPENDABOT_AUTHOR_EMAIL = "49699333+dependabot[bot]@users.noreply.github.com";

/**
 * The commit `.github/workflows/dependabot-pnpm-lockfile.yml` makes. Any
 * workflow can commit as this identity, so the subject and files must match too.
 */
export const LOCKFILE_REFRESH = {
  authorEmail: "41898282+github-actions[bot]@users.noreply.github.com",
  subject: "chore(deps): refresh pnpm-lock.yaml",
  file: "pnpm-lock.yaml",
};

/**
 * Author emails of AI tools that commit here, lower-cased. A commit authored
 * by one of these passes with a maintainer's sign-off. Add a tool only from a
 * commit it actually authored, never from its display name.
 */
export const AI_AUTHOR_EMAILS = [
  // Claude Code.
  "noreply@anthropic.com",
  // GitHub Copilot coding agent, as recorded in this repository's history.
  "198982749+copilot@users.noreply.github.com",
];

/** Maintainers whose sign-off trailer a commit an AI tool authored must carry. */
export const MAINTAINER_SIGN_OFFS = [
  { name: "Anthony Smith", email: "olympusledgerorg@gmail.com" },
];

const SHA = /^[0-9a-f]{40}$/;
const BRANCH = /^[A-Za-z0-9._/-]+$/;

const normalizeName = (name) => name.trim().replace(/\s+/g, " ").toLowerCase();
const normalizeEmail = (email) => email.trim().toLowerCase();

/** Parse a `Signed-off-by` value (`Name <email>`), or `null` if malformed. */
export function parseSignOff(value) {
  const match = /^(.*?)\s*<([^<>\s]+@[^<>\s]+)>$/.exec(String(value).trim());
  if (!match || match[1].trim() === "") return null;
  return { name: match[1].trim(), email: match[2] };
}

/** Whether a commit is the lockfile refresh and changes nothing else. */
const isLockfileRefresh = ({ authorEmail, subject, files = [] }) =>
  normalizeEmail(authorEmail) === LOCKFILE_REFRESH.authorEmail &&
  subject === LOCKFILE_REFRESH.subject &&
  files.length === 1 &&
  files[0] === LOCKFILE_REFRESH.file;

/**
 * Decide whether one commit satisfies the DCO policy.
 *
 * @param {{parents: string[], authorName: string, authorEmail: string, signOffs: string[], subject?: string, files?: string[]}} commit
 * @param {{prAuthor?: string}} [context]
 * @returns {{ok: boolean, checked: boolean, reason: string}}
 */
export function evaluateCommit(commit, { prAuthor = "" } = {}) {
  if (commit.parents.length > 1) {
    return { ok: true, checked: false, reason: "merge commit, not checked" };
  }
  if (
    prAuthor === DEPENDABOT_LOGIN &&
    (normalizeEmail(commit.authorEmail) === DEPENDABOT_AUTHOR_EMAIL || isLockfileRefresh(commit))
  ) {
    return { ok: true, checked: false, reason: "Dependabot commit in a Dependabot pull request" };
  }
  const author = `${commit.authorName} <${commit.authorEmail}>`;
  const parsed = commit.signOffs.map(parseSignOff).filter((signOff) => signOff !== null);
  if (commit.signOffs.length === 0) {
    return { ok: false, checked: true, reason: `no Signed-off-by trailer (author ${author})` };
  }
  const names = (signOff, person) =>
    normalizeEmail(signOff.email) === normalizeEmail(person.email) &&
    normalizeName(signOff.name) === normalizeName(person.name);
  // Checked before the author match: an AI tool signing off its own commit
  // (`git commit -s` run by an agent) certifies nothing.
  if (AI_AUTHOR_EMAILS.includes(normalizeEmail(commit.authorEmail))) {
    const maintainer = MAINTAINER_SIGN_OFFS.find((person) =>
      parsed.some((signOff) => names(signOff, person)),
    );
    if (maintainer) {
      return {
        ok: true,
        checked: true,
        reason: `AI-authored, has a Signed-off-by trailer naming maintainer ${maintainer.name}`,
      };
    }
    return {
      ok: false,
      checked: true,
      reason: `AI-authored commit (author ${author}) has no Signed-off-by trailer naming a maintainer`,
    };
  }
  if (
    parsed.some((signOff) => names(signOff, { name: commit.authorName, email: commit.authorEmail }))
  ) {
    return { ok: true, checked: true, reason: "signed off by the author" };
  }
  return {
    ok: false,
    checked: true,
    reason: `no Signed-off-by trailer names the author ${author}`,
  };
}

const git = (cwd, args) => execFileSync("git", args, { cwd, encoding: "utf8" });

/**
 * Read the commits reachable from `head` but not from any of `exclude`,
 * oldest first.
 */
export function collectCommits({ cwd = process.cwd(), head, exclude }) {
  // Every revision is a validated hex SHA or a `refs/remotes/origin/...` name,
  // so none can be read as an option.
  const shas = git(cwd, ["rev-list", "--reverse", head, "--not", ...exclude])
    .split("\n")
    .filter(Boolean);
  return shas.map((sha) => {
    if (!SHA.test(sha)) throw new Error(`unexpected rev-list output: ${JSON.stringify(sha)}`);
    // Git refuses `<`, `>` and newlines in author identities, so the first
    // three lines are fixed. Unfolded trailer values hold no newline either;
    // NUL separates them.
    const raw = git(cwd, [
      "show",
      "-s",
      "--format=%P%n%an%n%ae%n%(trailers:key=Signed-off-by,valueonly,unfold,separator=%x00)",
      sha,
    ]);
    const [parents, authorName, authorEmail, ...rest] = raw.split("\n");
    const trailers = rest.join("\n").replace(/\n+$/, "");
    const subject = git(cwd, ["show", "-s", "--format=%s", sha]).trimEnd();
    const files = git(cwd, [
      "diff-tree",
      "--root",
      "--no-commit-id",
      "--name-only",
      "--no-renames",
      "-r",
      "-z",
      sha,
    ])
      .split("\0")
      .filter(Boolean);
    return {
      sha,
      subject,
      files,
      parents: parents.split(" ").filter(Boolean),
      authorName,
      authorEmail,
      signOffs: trailers === "" ? [] : trailers.split("\0").filter((value) => value.trim() !== ""),
    };
  });
}

/** Escape text for a `::error` workflow-command message. */
export const escapeAnnotation = (text) =>
  String(text).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

// Strip control characters so a crafted subject cannot open a new log line.
const printable = (text) => String(text).replace(/[\u0000-\u001f\u007f]/g, " ");

// The step summary is Markdown that GitHub renders with inline HTML, so the
// `<email>` in a reason would otherwise vanish as an unknown tag.
const markdown = (text) =>
  printable(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function main() {
  const { HEAD_SHA = "", BASE_SHA = "", BASE_REF = "", PR_AUTHOR = "" } = process.env;
  if (!SHA.test(HEAD_SHA) || !SHA.test(BASE_SHA)) {
    console.error("::error::HEAD_SHA and BASE_SHA must be 40-character hex SHAs");
    process.exit(2);
  }
  if (!BRANCH.test(BASE_REF) || BASE_REF.includes("..")) {
    console.error("::error::BASE_REF is not a plain branch name");
    process.exit(2);
  }
  // The base branch's current tip as well as the event's base SHA: if the PR
  // merged a newer main, those main commits are not this PR's to sign.
  const commits = collectCommits({
    head: HEAD_SHA,
    exclude: [BASE_SHA, `refs/remotes/origin/${BASE_REF}`],
  });
  const results = commits.map((commit) => ({
    commit,
    ...evaluateCommit(commit, { prAuthor: PR_AUTHOR }),
  }));
  const failures = results.filter((result) => !result.ok);

  for (const { commit, ok, reason } of results) {
    console.log(
      `${ok ? "ok  " : "FAIL"} ${commit.sha.slice(0, 12)} ${printable(commit.subject)} — ${printable(reason)}`,
    );
  }
  for (const { commit, reason } of failures) {
    console.log(
      `::error title=DCO sign-off missing::${escapeAnnotation(`${commit.sha.slice(0, 12)}: ${reason}`)}`,
    );
  }

  const summary = [
    "## DCO sign-off",
    "",
    failures.length === 0
      ? `All ${results.filter((r) => r.checked).length} checked commit(s) carry the required Signed-off-by trailer.`
      : `${failures.length} of ${commits.length} commit(s) lack the required Signed-off-by trailer.`,
  ];
  if (failures.length > 0) {
    summary.push(
      "",
      ...failures.map(
        ({ commit, reason }) => `- \`${commit.sha.slice(0, 12)}\`: ${markdown(reason)}`,
      ),
      "",
      "Only the commit's author, or a maintainer for a commit an AI tool authored,",
      "can add the sign-off: it certifies the Developer Certificate of Origin (see",
      "CONTRIBUTING.md). To sign off every commit on the branch with your own",
      "identity, run `git rebase --signoff origin/main` and force-push.",
    );
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join("\n") + "\n");
  }
  if (failures.length > 0) process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
