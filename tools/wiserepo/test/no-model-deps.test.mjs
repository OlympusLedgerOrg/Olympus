// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// AGENTS.md's "First job on this repo" tells a newcomer to orient by running
// `wiserepo context` / `circuits` / `invariants` before reading anything. None
// of the three calls a model, but both of wiserepo's runtime dependencies used
// to be loaded on that path anyway — `@modelcontextprotocol/sdk` by a
// top-level import in `src/mcp-server.mjs`, `undici` by a top-level
// `new Agent(...)` in `src/backend.mjs`. On any checkout without
// `npm install` in this directory the first documented command therefore died
// with a bare ERR_MODULE_NOT_FOUND stack trace naming a package it never uses.
//
// These tests pin the fix by running the real CLI with exactly those two
// packages made unresolvable. They fail if either import moves back to module
// top level, which a passing `cli.test.mjs` would not catch: there the
// packages are installed, so a static import is invisible.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const CLI = fileURLToPath(new URL("../bin/wiserepo.mjs", import.meta.url));
const BLOCKER = fileURLToPath(new URL("./fixtures/block-model-deps.mjs", import.meta.url));
const MAX_BUFFER = 16 * 1024 * 1024;

function runWithoutModelDeps(args) {
  return execFileAsync(process.execPath, ["--import", BLOCKER, CLI, ...args], {
    maxBuffer: MAX_BUFFER,
  });
}

// Guards the guard: if the hooks stopped blocking anything, every assertion
// below would pass for the wrong reason.
test("the fixture really does make the two packages unresolvable", async () => {
  await assert.rejects(
    () =>
      execFileAsync(process.execPath, ["--import", BLOCKER, "-e", "import('undici')"], {
        maxBuffer: MAX_BUFFER,
      }),
    /ERR_MODULE_NOT_FOUND|blocked by block-model-deps-hooks/,
  );
});

test("cli context works without @modelcontextprotocol/sdk or undici installed", async () => {
  const { stdout } = await runWithoutModelDeps(["context"]);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.source, "context.json");
  assert.equal(parsed.data.project, "Olympus");
});

test("cli circuits works without @modelcontextprotocol/sdk or undici installed", async () => {
  const { stdout } = await runWithoutModelDeps(["circuits"]);
  assert.ok(JSON.parse(stdout).circuits, "expected a circuits report");
});

test("cli invariants works without @modelcontextprotocol/sdk or undici installed", async () => {
  const { stdout } = await runWithoutModelDeps(["invariants"]);
  assert.ok(Array.isArray(JSON.parse(stdout).invariants), "expected an invariants array");
});

test("cli tools works without @modelcontextprotocol/sdk or undici installed", async () => {
  const { stdout } = await runWithoutModelDeps(["tools"]);
  assert.match(stdout, /olympus_context/);
});
