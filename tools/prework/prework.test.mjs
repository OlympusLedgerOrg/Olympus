#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

import {
  buildCommandIn,
  buildDigest,
  claim,
  planFor,
  preworkCli,
  pruneDir,
  relativize,
  sessionKeyFor,
} from "./prework.mjs";

const CONTEXT = {
  data: {
    project: "Olympus",
    version: "v0.10.0",
    critical_constants: {
      LAZY_DEPTH: 72,
      CANOPY_RECOMPUTE_CAP: 1024,
      node_prefix: "OLY:NODE:V1|",
      empty_leaf_prefix: "OLY:EMPTY-LEAF:V1",
    },
    leaf_hash_implementations: [{}, {}, {}, {}],
  },
};

const CIRCUITS = {
  circuits: {
    document_existence: { ready: false },
    unified_canonicalization_inclusion_root_sign: { ready: false },
  },
  summary: {
    total: 2,
    ready: 0,
    setup_needed: true,
    setup_command: "cd proofs && bash setup_circuits.sh",
  },
};

const ROUTE = {
  tier: "mid",
  agent: "codex",
  model: "GPT-6.2 Astra",
  allowed: false,
  policyReason: "not a local-capable task class",
};

const tempDirs = [];

function tempDir() {
  const dir = mkdtempSync(path.join(tmpdir(), "prework-"));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

/** An exec that answers the three known commands and records the argv it saw. */
function stubExec({ fail = false } = {}) {
  const calls = [];
  const exec = (file, argv, options) => {
    calls.push({ file, argv, options });
    if (fail) throw new Error("spawn failed");
    const joined = argv.join(" ");
    if (joined.includes("wiserepo.mjs context")) return JSON.stringify(CONTEXT);
    if (joined.includes("wiserepo.mjs circuits")) return JSON.stringify(CIRCUITS);
    if (joined.includes("route.mjs")) return JSON.stringify(ROUTE);
    throw new Error(`unexpected command: ${joined}`);
  };
  exec.calls = calls;
  return exec;
}

/** The single run log the CLI wrote, so a test does not have to guess its timestamp. */
function runLog(cwd) {
  const dir = path.join(cwd, ".olympus-logs", "prework", "runs");
  const [name] = readdirSync(dir);
  return readFileSync(path.join(dir, name), "utf8");
}

describe("planFor", () => {
  const cwd = path.resolve("/repo");

  it("orients before an edit and keeps the repo-relative path", () => {
    const payload = {
      tool_name: "Edit",
      tool_input: { file_path: path.join(cwd, "app/public-ui/src/App.tsx") },
    };
    const plan = planFor(payload, cwd);
    assert.equal(plan.run, true);
    assert.deepEqual(plan.paths, ["app/public-ui/src/App.tsx"]);
    assert.equal(plan.task, "pre-work: edit app/public-ui/src/App.tsx");
  });

  it("recognises the chat app's own tool names", () => {
    const strReplace = planFor(
      { tool_name: "str_replace", tool_input: { path: "app/public-ui/src/App.tsx" } },
      cwd,
    );
    assert.equal(strReplace.run, true);
    assert.deepEqual(strReplace.paths, ["app/public-ui/src/App.tsx"]);

    const writeFile = planFor(
      { tool_name: "write_file", tool_input: { path: "tools/prework/README.md" } },
      cwd,
    );
    assert.equal(writeFile.run, true);
    assert.deepEqual(writeFile.paths, ["tools/prework/README.md"]);

    const patch = planFor(
      { tool_name: "apply_patch", tool_input: { operation: { path: "app/public-ui/src/a.ts" } } },
      cwd,
    );
    assert.equal(patch.run, true);
    assert.deepEqual(patch.paths, ["app/public-ui/src/a.ts"]);

    const shell = planFor(
      { tool_name: "run_terminal_command", tool_input: { command: "cargo check --workspace" } },
      cwd,
    );
    assert.equal(shell.run, true);
    assert.equal(shell.task, "pre-work: cargo check --workspace");
  });

  it("does not name a path outside the checkout", () => {
    const plan = planFor({ tool_name: "Write", tool_input: { file_path: "/elsewhere/a.ts" } }, cwd);
    assert.equal(plan.run, true);
    assert.deepEqual(plan.paths, []);
    assert.equal(plan.task, "pre-work: edit a.ts (outside the checkout)");
  });

  it("accepts the other payload shapes a host may send", () => {
    const short = planFor({ tool: "write_file", input: { path: "app/public-ui/src/a.ts" } }, cwd);
    assert.equal(short.run, true);
    assert.deepEqual(short.paths, ["app/public-ui/src/a.ts"]);

    const args = planFor(
      { tool_name: "Edit", arguments: { file_path: "app/public-ui/src/b.ts" } },
      cwd,
    );
    assert.equal(args.run, true);
    assert.deepEqual(args.paths, ["app/public-ui/src/b.ts"]);
  });

  it("orients before a build or test command", () => {
    const commands = [
      "cargo check --workspace",
      "pnpm --filter public-ui build",
      "git commit -m x",
    ];
    for (const command of commands) {
      const plan = planFor({ tool_name: "Bash", tool_input: { command } }, cwd);
      assert.equal(plan.run, true, command);
      assert.match(plan.task, /^pre-work: /);
    }
  });

  it("finds the build behind a cd, an env prefix or a chained command", () => {
    const cases = [
      ["cd app/public-ui && pnpm build", "pnpm build"],
      ["API_KEY=x cargo build", "cargo build"],
      ["git add -A && git commit -m x", "git commit -m x"],
    ];
    for (const [command, expected] of cases) {
      const plan = planFor({ tool_name: "Bash", tool_input: { command } }, cwd);
      assert.equal(plan.run, true, command);
      assert.equal(plan.task, `pre-work: ${expected}`);
    }
    assert.equal(buildCommandIn("cd app && ls"), "");
  });

  it("ignores commands that change nothing", () => {
    for (const command of ["ls -la", "git status", "rg leaf_hash"]) {
      assert.deepEqual(planFor({ tool_name: "Bash", tool_input: { command } }, cwd), {
        run: false,
      });
    }
  });

  it("ignores read-only tools", () => {
    assert.deepEqual(planFor({ tool_name: "Read", tool_input: {} }, cwd), { run: false });
  });

  it("orients when the host sends no payload at all", () => {
    const plan = planFor({}, cwd);
    assert.equal(plan.run, true);
    assert.equal(plan.task, "pre-work: orientation");
  });
});

describe("relativize", () => {
  it("returns a repo-relative path or nothing", () => {
    const cwd = path.resolve("/repo");
    assert.equal(relativize(cwd, "/repo/a/b.ts"), "a/b.ts");
    assert.equal(relativize(cwd, "/other/b.ts"), "");
    assert.equal(relativize(cwd, ""), "");
  });
});

describe("buildDigest", () => {
  it("compresses the three outputs into one digest", () => {
    const text = buildDigest({
      context: CONTEXT.data,
      circuits: CIRCUITS,
      route: ROUTE,
      task: "pre-work: edit app/public-ui/src/App.tsx",
      logPath: ".olympus-logs/prework/runs/s.log",
    });
    assert.match(text, /no model was called/);
    assert.match(text, /project: Olympus v0\.10\.0/);
    assert.match(text, /LAZY_DEPTH=72/);
    assert.match(text, /CANOPY_RECOMPUTE_CAP=1024/);
    assert.match(text, /circuits: 0\/2 ready/);
    assert.match(text, /pending: document_existence, unified_canonicalization_inclusion_root_sign/);
    assert.match(text, /cd proofs && bash setup_circuits\.sh/);
    assert.match(text, /tier mid \(codex, GPT-6\.2 Astra\)/);
    assert.match(text, /local model not used: not a local-capable task class/);
    assert.match(text, /outputs: \.olympus-logs\/prework\/runs\/s\.log/);
  });

  it("says what is missing instead of inventing a fact", () => {
    const text = buildDigest({ task: "pre-work: orientation", failures: ["context: boom"] });
    assert.match(text, /project: unavailable/);
    assert.match(text, /circuits: unavailable/);
    assert.match(text, /route: unavailable/);
    assert.match(text, /skipped: context: boom/);
  });

  it("still reads the facts after a rename in the producing files", () => {
    // The fixtures above are hand-written, so a rename in context.json (or in
    // the wiserepo command that serves it) would leave every other test green
    // while the hook printed "facts: 0 constants". Read the real file once.
    const root = path.resolve(import.meta.dirname, "../..");
    const data = JSON.parse(readFileSync(path.join(root, "context.json"), "utf8"));
    const text = buildDigest({ context: data, circuits: CIRCUITS, route: ROUTE, task: "x" });
    assert.match(text, /project: Olympus v\d/);
    assert.match(text, /LAZY_DEPTH=72/);
    assert.doesNotMatch(text, /facts: 0 constants/);
  });
});

describe("preworkCli", () => {
  // A controlled environment: an inherited PREWORK_DISABLE (a developer's shell
  // or CI runner can set it) would silence every run and turn these output
  // assertions into vacuous passes. The disable test supplies its own env.
  const cli = (options) => preworkCli({ env: {}, ...options });

  it("runs the three commands in order and passes the touched path to the router", () => {
    const cwd = tempDir();
    const exec = stubExec();
    const payload = {
      session_id: "s1",
      tool_name: "Edit",
      tool_input: { file_path: path.join(cwd, "app/public-ui/src/pager.js") },
    };
    const result = cli({ stdinText: JSON.stringify(payload), cwd, exec });
    assert.equal(result.code, 0);
    assert.match(result.stdout, /\[prework\]/);

    const commands = exec.calls.map((call) => call.argv.join(" "));
    assert.match(commands[0], /wiserepo\.mjs context$/);
    assert.match(commands[1], /wiserepo\.mjs circuits$/);
    assert.match(
      commands[2],
      /route\.mjs pre-work: edit app\/public-ui\/src\/pager\.js --paths app\/public-ui\/src\/pager\.js$/,
    );
    assert.match(runLog(cwd), /\$ node tools\/model-router\/route\.mjs/);
  });

  it("runs once per session and again on --force", () => {
    const cwd = tempDir();
    const exec = stubExec();
    const payload = JSON.stringify({ session_id: "s2", tool_name: "Write" });
    assert.match(cli({ stdinText: payload, cwd, exec }).stdout, /\[prework\]/);
    assert.equal(cli({ stdinText: payload, cwd, exec }).stdout, "");
    assert.match(
      cli({ stdinText: payload, cwd, exec, argv: ["--force"] }).stdout,
      /\[prework\]/,
    );
  });

  it("re-runs after the session window expires", () => {
    const cwd = tempDir();
    const exec = stubExec();
    const payload = JSON.stringify({ session_id: "s3", tool_name: "Write" });
    const start = new Date("2026-01-01T00:00:00Z");
    const later = new Date("2026-01-02T00:00:00Z");
    const first = cli({ stdinText: payload, cwd, exec, now: () => start });
    const second = cli({ stdinText: payload, cwd, exec, now: () => start });
    const third = cli({ stdinText: payload, cwd, exec, now: () => later });
    assert.match(first.stdout, /\[prework\]/);
    assert.equal(second.stdout, "");
    assert.match(third.stdout, /\[prework\]/);
  });

  it("re-runs when the session mark is unreadable", () => {
    const cwd = tempDir();
    const marker = path.join(cwd, ".olympus-logs", "prework", "state", "broken.json");
    mkdirSync(path.dirname(marker), { recursive: true });
    writeFileSync(marker, "{not json", "utf8");
    const payload = JSON.stringify({ session_id: "broken", tool_name: "Write" });
    assert.match(cli({ stdinText: payload, cwd, exec: stubExec() }).stdout, /\[prework\]/);
  });

  it("emits the Claude Code hook envelope on --claude-json", () => {
    const cwd = tempDir();
    const result = cli({
      argv: ["--claude-json", "--task", "fix the pager", "--paths", "app/public-ui/src/pager.js"],
      cwd,
      exec: stubExec(),
    });
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.hookSpecificOutput.hookEventName, "PreToolUse");
    assert.match(parsed.hookSpecificOutput.additionalContext, /\[prework\]/);
  });

  it("stays silent for a read-only command", () => {
    const exec = stubExec();
    const result = cli({
      stdinText: JSON.stringify({ tool_name: "Bash", tool_input: { command: "ls" } }),
      cwd: tempDir(),
      exec,
    });
    assert.deepEqual(result, { code: 0, stdout: "", stderr: "" });
    assert.equal(exec.calls.length, 0);
  });

  it("names the cause instead of the first stack frame", () => {
    const exec = () => {
      const error = new Error("Command failed");
      error.stderr =
        "node:internal/modules/cjs/loader:1607\nError: Cannot find module 'x'\n    at Module._resolveFilename";
      throw error;
    };
    const result = cli({ stdinText: "", cwd: tempDir(), exec });
    assert.match(result.stdout, /skipped: context: Cannot find module 'x'/);
    assert.doesNotMatch(result.stdout, /node:internal/);
  });

  it("fails open when the tooling does not answer", () => {
    const result = cli({ stdinText: "", cwd: tempDir(), exec: stubExec({ fail: true }) });
    assert.equal(result.code, 0);
    assert.match(result.stdout, /project: unavailable/);
    assert.match(result.stdout, /skipped: context: spawn failed/);
  });

  it("honours PREWORK_DISABLE", () => {
    const result = cli({
      cwd: tempDir(),
      exec: stubExec(),
      env: { PREWORK_DISABLE: "1" },
    });
    assert.deepEqual(result, { code: 0, stdout: "", stderr: "" });
  });
});

describe("the session claim", () => {
  it("lets the first caller win and the second wait", () => {
    const stateDir = path.join(tempDir(), ".olympus-logs", "prework");
    const ttl = 12 * 60 * 60 * 1000;
    const first = new Date("2026-01-01T00:00:00Z");
    const stale = new Date("2026-01-03T00:00:00Z");
    assert.equal(claim(stateDir, "k", first, ttl), true);
    assert.equal(claim(stateDir, "k", first, ttl), false);
    assert.equal(claim(stateDir, "k", stale, ttl), true);
  });
});

describe("pruneDir", () => {
  it("drops old files and keeps fresh ones", () => {
    const dir = tempDir();
    const old = path.join(dir, "old.log");
    const fresh = path.join(dir, "fresh.log");
    writeFileSync(old, "x");
    writeFileSync(fresh, "x");
    utimesSync(old, new Date("2026-01-01T00:00:00Z"), new Date("2026-01-01T00:00:00Z"));
    const now = new Date("2026-02-01T00:00:00Z");
    pruneDir(dir, now, ".log");
    assert.deepEqual(readdirSync(dir), ["fresh.log"]);
  });
});

describe("sessionKeyFor", () => {
  it("sanitises the session id and falls back to anonymous", () => {
    assert.equal(sessionKeyFor({ session_id: "abc/../def" }, {}), "abc-def");
    assert.equal(sessionKeyFor({}, {}), "anonymous");
    assert.equal(sessionKeyFor({}, { CLAUDE_SESSION_ID: "env-1" }), "env-1");
  });
});
