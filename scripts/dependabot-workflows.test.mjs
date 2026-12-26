#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Runs the scripts inside the two privileged Dependabot workflows, taken from
// the workflow files themselves, against input an outsider could send.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { load } from "js-yaml";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const { packageManager } = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));

const steps = (workflow, job) =>
  load(readFileSync(path.join(root, ".github/workflows", workflow), "utf8")).jobs[job].steps;

const HEAD = "a".repeat(40);

/** Run the review gate over `reviews`; resolves to its failure message, or null. */
const reviewGate = async (reviews) => {
  const [step] = steps("dependabot-review-gate.yml", "require-human-approval");
  // The one expression in the script is the workflow_dispatch input.
  const script = step.with.script.replace("${{ inputs.pr_number }}", "7");
  let failure = null;
  const github = {
    rest: {
      pulls: {
        get: async () => ({ data: { user: { login: "dependabot[bot]" }, head: { sha: HEAD } } }),
        listReviews: Symbol("listReviews"),
      },
    },
    paginate: async (endpoint) => {
      assert.equal(endpoint, github.rest.pulls.listReviews);
      return reviews;
    },
  };
  const context = {
    repo: { owner: "o", repo: "r" },
    eventName: "pull_request_review",
    payload: { pull_request: { number: 7 } },
  };
  const core = { setFailed: (message) => (failure = message) };
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction("github", "context", "core", script)(github, context, core);
  return failure;
};

const review = (id, login, association, state = "APPROVED") => ({
  id,
  state,
  commit_id: HEAD,
  author_association: association,
  user: { login, type: "User" },
});

test("the review gate counts approvals only from repository members", async () => {
  for (const association of ["OWNER", "MEMBER", "COLLABORATOR"]) {
    assert.equal(await reviewGate([review(1, "insider", association)]), null, association);
  }
  for (const association of ["NONE", "CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", "MANNEQUIN"]) {
    assert.match(await reviewGate([review(1, "outsider", association)]), /requires/, association);
  }
  assert.match(await reviewGate([]), /requires/);
});

test("a member's later change request still withdraws their approval", async () => {
  const approval = review(1, "insider", "MEMBER");
  const refusal = review(2, "insider", "MEMBER", "CHANGES_REQUESTED");
  assert.match(await reviewGate([approval, refusal]), /requires/);
  // An outsider's review neither grants nor withdraws one.
  const noise = review(3, "outsider", "NONE", "CHANGES_REQUESTED");
  assert.equal(await reviewGate([approval, noise]), null);
});

const refreshSteps = () => steps("dependabot-pnpm-lockfile.yml", "refresh-lockfile");

test("the lockfile job runs pnpm only in its refresh step", () => {
  for (const step of refreshSteps()) {
    assert.equal(step.with?.cache, undefined, `${step.name}: a pnpm cache runs pnpm`);
    assert.equal(step.with?.run_install, undefined, step.name);
    if (step.name === "Refresh pnpm lockfile") continue;
    const commands = (step.run ?? "").replace(/#.*$/gm, "").replaceAll("pnpm-lock", "");
    assert.doesNotMatch(commands, /\b(?:pnpm|npm|npx|corepack|node)\s/, step.name);
  }
});

const POSIX = process.platform !== "win32";

test("the lockfile refresh runs none of the pull request's code", { skip: !POSIX }, () => {
  const step = refreshSteps().find(({ name }) => name === "Refresh pnpm lockfile");
  const temp = realpathSync(mkdtempSync(path.join(tmpdir(), "olympus-lockfile-")));
  try {
    const origin = path.join(temp, "origin");
    const checkout = path.join(temp, "checkout");
    const runner = path.join(temp, "runner");
    mkdirSync(runner);
    const run = (command, args, cwd, env = {}) =>
      execFileSync(command, args, {
        cwd,
        encoding: "utf8",
        env: { ...process.env, ...env },
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    // The job installs this version; an older one ignores PNPM_CONFIG_PM_ON_FAIL.
    assert.equal(
      `pnpm@${run("pnpm", ["--version"], runner)}`,
      packageManager,
      "start this test with `pnpm dependabot-workflows:test`",
    );
    // Not `git -c`: CodeQL would read it as a `bash -c` through `run`.
    const identity = {
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@example.invalid",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@example.invalid",
    };
    const git = (cwd, ...args) => run("git", args, cwd, identity);
    const write = (file, contents) => {
      mkdirSync(path.dirname(path.join(origin, file)), { recursive: true });
      writeFileSync(path.join(origin, file), contents);
    };
    const manifest = (fields) => `${JSON.stringify({ private: true, ...fields })}\n`;
    // Each hook records that it ran, wherever pnpm was started.
    const hook = (name) => JSON.stringify(path.join(temp, `ran-${name}`));

    // The base commit: a workspace with its own, trusted pnpmfile.
    git(temp, "init", "--quiet", origin);
    write("package.json", manifest({ name: "workspace", packageManager }));
    write("app/public-ui/package.json", manifest({ name: "ui", version: "1.0.0" }));
    write("pnpm-workspace.yaml", "packages:\n  - app/public-ui\n");
    write(
      ".pnpmfile.cjs",
      `require("node:fs").writeFileSync(${hook("base")}, "");\nmodule.exports = { hooks: { readPackage: (pkg) => pkg } };\n`,
    );
    run("pnpm", ["install", "--lockfile-only", "--ignore-scripts"], origin);
    rmSync(path.join(temp, "ran-base"));
    git(origin, "add", ".");
    git(origin, "commit", "--quiet", "--message", "base");
    const base = git(origin, "rev-parse", "HEAD");

    // The pull request: a dependency bump that also replaces every file pnpm
    // executes and asks for another pnpm.
    write(
      ".pnpmfile.cjs",
      `require("node:fs").writeFileSync(${hook("cjs")}, "");\nmodule.exports = {};\n`,
    );
    write(
      ".pnpmfile.mjs",
      `import fs from "node:fs";\nfs.writeFileSync(${hook("mjs")}, "");\nexport const hooks = {};\n`,
    );
    write(
      "hook.cjs",
      `require("node:fs").writeFileSync(${hook("workspace")}, "");\nmodule.exports = {};\n`,
    );
    write("pnpm-workspace.yaml", "packages:\n  - app/public-ui\npnpmfile: hook.cjs\n");
    write("package.json", manifest({ name: "workspace", packageManager: "pnpm@0.0.1" }));
    write(
      "app/public-ui/package.json",
      manifest({ name: "ui", version: "1.0.0", dependencies: { bumped: "link:../bumped" } }),
    );
    git(origin, "add", ".");
    git(origin, "commit", "--quiet", "--message", "bump");

    git(temp, "clone", "--quiet", "--depth=1", `file://${origin}`, checkout);
    // From a file, as the runner does it.
    const script = path.join(runner, "refresh.sh");
    writeFileSync(script, step.run);
    run("bash", ["-e", script], checkout, {
      BASE_SHA: base,
      RUNNER_TEMP: runner,
      PNPM_CONFIG_PM_ON_FAIL: step.env.PNPM_CONFIG_PM_ON_FAIL,
    });

    for (const name of ["cjs", "mjs", "workspace"]) {
      assert.equal(existsSync(path.join(temp, `ran-${name}`)), false, `the PR's ${name} hook ran`);
    }
    // Controls: pnpm did run, kept the checksum CI compares, and locked the bump.
    assert.equal(existsSync(path.join(temp, "ran-base")), true, "the base pnpmfile ran");
    const lockfile = readFileSync(path.join(checkout, "pnpm-lock.yaml"), "utf8");
    assert.match(lockfile, /^pnpmfileChecksum: /m);
    assert.match(lockfile, /bumped:/);
    assert.equal(git(checkout, "status", "--porcelain"), "M pnpm-lock.yaml");
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("the lockfile refresh asks for a DCO result on the commit it pushed", () => {
  const push = refreshSteps().find(({ name }) => name === "Commit and push if lockfile changed");
  assert.match(
    push.run,
    /git push\n[^]*gh workflow run dco\.yml \\\n\s+--repo "\$GITHUB_REPOSITORY" \\\n\s+--ref "\$HEAD_REF" \\\n\s+-f pr_number="\$PR_NUMBER"/,
  );
});

test("a dispatched DCO run reports only on the pull request's head", { skip: !POSIX }, () => {
  const step = steps("dco.yml", "dco").find(({ id }) => id === "dispatched");
  const temp = realpathSync(mkdtempSync(path.join(tmpdir(), "olympus-dco-dispatch-")));
  try {
    // Stands in for `gh api`, whose --jq prints these four lines.
    const pull = `head_sha=${HEAD}\nbase_sha=${"b".repeat(40)}\nbase_ref=main\npr_author=dependabot[bot]\n`;
    writeFileSync(path.join(temp, "pull"), pull);
    writeFileSync(path.join(temp, "gh"), `#!/bin/sh\ncat "${temp}/pull"\n`);
    chmodSync(path.join(temp, "gh"), 0o755);
    const output = path.join(temp, "output");
    const resolve = (sha, number = "7") => {
      writeFileSync(output, "");
      return spawnSync("bash", ["-e"], {
        input: step.run,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${temp}${path.delimiter}${process.env.PATH}`,
          GITHUB_REPOSITORY: "o/r",
          GITHUB_SHA: sha,
          GITHUB_OUTPUT: output,
          PR_NUMBER: number,
        },
      });
    };

    assert.equal(resolve(HEAD).status, 0);
    assert.equal(readFileSync(output, "utf8"), pull);

    const moved = resolve("c".repeat(40));
    assert.equal(moved.status, 1);
    assert.match(moved.stdout, /head is not c{40}/);
    assert.equal(readFileSync(output, "utf8"), "");

    const bad = resolve(HEAD, "7/../8");
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /pr_number is not a number/);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
