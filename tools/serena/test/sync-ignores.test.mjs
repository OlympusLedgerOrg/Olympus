// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The writer's own edge cases (CRLF, idempotency, a missing key) live in
// tools/agent-policy/policy.test.mjs; this file pins the data-level contract:
// what ends up in the list, and that a new file under a closed root joins it.
import { ignoredRepoPaths, rewriteIgnoredPaths } from "../bin/sync-ignores.mjs";
import { loadCryptoPaths } from "../../agent-policy/policy.mjs";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const FIXTURE = fileURLToPath(new URL("./fixtures/project.yml", import.meta.url));

describe("ignored_paths written from crypto-paths.json", () => {
  it("keeps the committed fixture in step with the shared list", () => {
    const text = readFileSync(FIXTURE, "utf8");
    const paths = ignoredRepoPaths(loadCryptoPaths(), REPO_ROOT);
    const { changed } = rewriteIgnoredPaths(text, paths);
    assert.equal(
      changed,
      false,
      "tools/serena/test/fixtures/project.yml is stale — run: node tools/serena/bin/sync-ignores.mjs --project tools/serena/test/fixtures/project.yml",
    );
  });

  it("writes every shared path once, and leaves other keys alone", () => {
    const paths = ignoredRepoPaths(loadCryptoPaths(), REPO_ROOT);
    const text = readFileSync(FIXTURE, "utf8");
    const { updated } = rewriteIgnoredPaths(text, paths);
    assert.equal(new Set(paths).size, paths.length, "the written list repeats an entry");
    for (const entry of paths) {
      assert.ok(updated.includes(`  - "${entry}"`), `missing ignored path ${entry}`);
    }
    assert.match(updated, /^read_only: true$/m);
    assert.match(updated, /^fixed_tools:\n {2}- read_memory$/m);
    assert.ok(
      updated.includes(`\n\nfixed_tools:`),
      "the blank line before the next key was dropped",
    );
  });

  it("covers the app lib files the closed root denies", () => {
    const { paths, closedRoots } = loadCryptoPaths();
    const written = ignoredRepoPaths({ paths, closedRoots }, REPO_ROOT);
    for (const file of [
      "app/public-ui/src/lib/blake3.ts",
      "app/public-ui/src/lib/redactionBinding.ts",
      "app/public-ui/src/lib/api/zk.ts",
    ]) {
      assert.ok(
        written.includes(file),
        `${file} is denied by the policy but not ignored by Serena`,
      );
    }
    assert.ok(!written.includes("app/public-ui/src/lib/storage.ts"));
  });
});

describe("closed roots are structural, not name-based", () => {
  it("ignores a new file in a closed directory without being told its name", () => {
    const repo = mkdtempSync(path.join(tmpdir(), "serena-closed-root-"));
    try {
      mkdirSync(path.join(repo, "app", "lib", "nested"), { recursive: true });
      writeFileSync(path.join(repo, "app", "lib", "keep.ts"), "");
      writeFileSync(path.join(repo, "app", "lib", "nested", "brand-new-thing.ts"), "");
      const written = ignoredRepoPaths(
        { paths: [], closedRoots: [{ root: "app/lib", allow: ["keep.ts"] }] },
        repo,
      );
      assert.deepEqual(written, ["app/lib/nested/brand-new-thing.ts"]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("does not fail when a closed root is absent from the checkout", () => {
    const repo = mkdtempSync(path.join(tmpdir(), "serena-closed-root-"));
    try {
      assert.deepEqual(
        ignoredRepoPaths({ paths: ["docs/"], closedRoots: [{ root: "gone", allow: [] }] }, repo),
        ["docs/"],
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
