// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// `.mcp.scout.json` narrows the scout's reach to Serena's fixed read-tool
// allowlist. The failure pinned here actually happened: without
// `--project-from-cwd` the server still starts, still answers, and serves its
// own menu (25 tools, editing included) while the client looks correctly
// configured. So this asserts the file's shape AND counts the real menu.
//
// The handshake builds its own project (a `.git` marker plus `.serena/
// project.yml`) and points the launcher at it with SERENA_PROJECT_ROOT, so it
// runs in CI too — where `.serena/` is gitignored and therefore absent. The
// last test compares the checkout's real config to the pinned allowlist when
// that file exists.
//
// The handshake test is skipped unless SERENA_BIN points at an installed
// executable; SERENA_REQUIRE_HANDSHAKE turns that skip into a failure, exactly
// as `mcp-launcher.test.mjs` does.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const LAUNCHER = fileURLToPath(new URL("../bin/mcp-launcher.mjs", import.meta.url));
const PROFILE = path.join(REPO_ROOT, ".mcp.scout.json");
const CHECKOUT_CONFIG = path.join(REPO_ROOT, ".serena", "project.yml");
const SERENA_BIN = process.env.SERENA_BIN;

// The allowlist, sorted for comparison.
const READ_TOOLS = [
  "find_declaration",
  "find_file",
  "find_implementations",
  "find_referencing_symbols",
  "find_symbol",
  "get_symbols_overview",
  "initial_instructions",
  "list_dir",
  "list_memories",
  "read_memory",
].sort();

// The tools that must never reach the scout: the file readers `ignored_paths`
// does not restrain, and everything that writes.
const FORBIDDEN = [
  "delete_memory",
  "edit_memory",
  "get_diagnostics_for_file",
  "insert_after_symbol",
  "insert_before_symbol",
  "read_file",
  "rename_memory",
  "rename_symbol",
  "replace_content",
  "replace_in_files",
  "replace_symbol_body",
  "safe_delete_symbol",
  "search_for_pattern",
  "write_memory",
];

// Same dashboard/GUI teardown workaround as the launcher suite: on Windows the
// dashboard's window can outlive the kill and hold the runner's pipes open.
const HANDSHAKE_ARGS = ["--enable-web-dashboard", "false", "--enable-gui-log-window", "false"];
const HANDSHAKE_REQUIRED = !["", "0", "false"].includes(
  (process.env.SERENA_REQUIRE_HANDSHAKE ?? "").trim().toLowerCase(),
);

const profile = () => JSON.parse(readFileSync(PROFILE, "utf8"));

/** The `- ` entries under a top-level `key:` in a flat Serena project file. */
const listUnder = (text, key) => {
  const head = text.match(new RegExp(`^${key}:[ \\t]*(.*)$`, "m"));
  assert.ok(head, `no top-level ${key}: entry`);
  // Serena writes an unset list as `key: []` rather than omitting it.
  if (/^\[\s*\]$/.test(head[1].trim())) return [];
  const after = text.slice(head.index + head[0].length);
  return after
    .split(new RegExp("^\\S", "m"))[0]
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("- "))
    .map((line) => line.slice(2).trim())
    .sort();
};

const openSession = (child) => {
  const pending = new Map();
  let buffer = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    let newline;
    while ((newline = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (!line) continue;
      const message = JSON.parse(line);
      const resolve = pending.get(message.id);
      if (resolve) {
        pending.delete(message.id);
        resolve(message);
      }
    }
  });

  let nextId = 1;
  return (method, params) => {
    const id = nextId++;
    const reply = new Promise((resolve) => pending.set(id, resolve));
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return reply;
  };
};

test("the scout profile names only the intended servers", () => {
  const servers = Object.keys(profile().mcpServers).sort();
  // `--strict-mcp-config` means the repo's `.mcp.json` is not loaded, so the
  // scout's servers are exactly what this file names.
  assert.deepEqual(servers, ["serena", "wiserepo"]);
});

test("wiserepo reaches the scout through .mcp.json's two-tool subset", () => {
  const committed = JSON.parse(readFileSync(path.join(REPO_ROOT, ".mcp.json"), "utf8"));
  // Same launcher, model and tool subset: a second, wider wiserepo entry here
  // would hand the scout tools the project deliberately withholds.
  assert.deepEqual(profile().mcpServers.wiserepo, committed.mcpServers.wiserepo);
});

test("serena runs through the repo launcher and carries no machine paths", () => {
  const serena = profile().mcpServers.serena;
  assert.equal(serena.command, "${SERENA_NODE:-node}");
  assert.deepEqual(serena.args, ["tools/serena/bin/mcp-launcher.mjs"]);

  // The launcher owns these flags. Repeating them here would be a second place
  // for the pinned context to drift out of agreement with the tested one.
  for (const flag of ["--context", "--project-from-cwd", "--agent-interface"]) {
    assert.ok(!serena.args.includes(flag), `${flag} belongs to the launcher, not the profile`);
  }

  // A committed profile must not pin one contributor's install directory; the
  // binary is located through SERENA_BIN.
  assert.doesNotMatch(readFileSync(PROFILE, "utf8"), /[A-Za-z]:[\\/]/);
});

test(
  "the scout menu is exactly the fixed read-tool allowlist",
  {
    timeout: 180_000,
    skip:
      !SERENA_BIN || !existsSync(SERENA_BIN)
        ? HANDSHAKE_REQUIRED
          ? false
          : "SERENA_BIN is not set to an installed Serena executable"
        : !existsSync(CHECKOUT_CONFIG)
          ? "no .serena/project.yml in this checkout, so there is no allowlist to measure"
          : false,
  },
  async () => {
    assert.ok(
      SERENA_BIN && existsSync(SERENA_BIN),
      "SERENA_REQUIRE_HANDSHAKE is set but SERENA_BIN does not name an installed Serena executable",
    );

    // Measured against this checkout's own `.serena/project.yml`, through the
    // launcher, from a foreign cwd: that combination IS the scout's launch, so
    // a menu that differs here is the regression this test exists for. CI has
    // no `.serena/` (gitignored) and skips; a synthetic project fixture was
    // tried and hung Serena on a repo it had to index from scratch.
    const child = spawn(process.execPath, [LAUNCHER, ...HANDSHAKE_ARGS], {
      // Foreign cwd on purpose: the launcher pins the project root, so the menu
      // must not depend on where the client started.
      cwd: os.tmpdir(),
      env: {
        ...process.env,
        SERENA_BIN,
        SERENA_USAGE_REPORTING: "false",
      },
      stdio: ["pipe", "pipe", "ignore"],
    });
    const request = openSession(child);

    try {
      const init = await request("initialize", {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "serena-scout-profile-test", version: "0.0.0" },
      });
      assert.equal(init.result?.serverInfo?.name, "Serena", JSON.stringify(init));

      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} })}\n`,
      );

      const listed = await request("tools/list", {});
      const names = (listed.result?.tools ?? []).map((tool) => tool.name).sort();

      assert.deepEqual(
        names,
        READ_TOOLS,
        `expected the 10-tool allowlist, got ${names.length}: ${names.join(", ")}`,
      );
      for (const forbidden of FORBIDDEN) {
        assert.ok(!names.includes(forbidden), `forbidden tool reached the scout: ${forbidden}`);
      }
    } finally {
      child.stdin.destroy();
      child.kill();
      child.stdout.destroy();
    }
  },
);

test(
  "the checkout's .serena config pins the same allowlist",
  {
    // Machine-local by design (`.serena/` is gitignored), so this is the one
    // check that can only run where the lockdown was actually applied.
    skip: existsSync(CHECKOUT_CONFIG)
      ? false
      : ".serena/project.yml is absent (gitignored; apply section 1 to create it)",
  },
  () => {
    const text = readFileSync(CHECKOUT_CONFIG, "utf8");
    assert.deepEqual(listUnder(text, "fixed_tools"), READ_TOOLS);
    assert.match(text, /^read_only:[ \t]*true[ \t]*$/m, "read_only must stay on");
    // `fixed_tools` and `excluded_tools` cannot both be set: Serena refuses to
    // start, so an empty list here is part of the contract.
    assert.deepEqual(listUnder(text, "excluded_tools"), []);
  },
);
