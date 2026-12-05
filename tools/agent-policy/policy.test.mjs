// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  POLICY_PATH,
  PolicyError,
  assertPathsAllowed,
  compileGlob,
  decidePath,
  decidePaths,
  decideTask,
  extractDiffPaths,
  extractGrepPaths,
  extractPathMentions,
  isCriticalPath,
  loadCryptoPaths,
  loadPolicy,
  modelFor,
  normalizeRepoPath,
} from "./policy.mjs";
import { rewriteIgnoredPaths } from "../serena/bin/sync-ignores.mjs";

const fixtureDirs = [];
/** Write a throwaway JSON file for the lifetime of the run. */
const writeFixture = (name, value) => {
  const dir = mkdtempSync(path.join(tmpdir(), `agent-policy-${name}-`));
  fixtureDirs.push(dir);
  const file = path.join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify(value));
  return file;
};

process.on("exit", () => {
  for (const dir of fixtureDirs) rmSync(dir, { recursive: true, force: true });
});

describe("normalizeRepoPath", () => {
  it("normalizes separators, leading ./ and case", () => {
    assert.equal(normalizeRepoPath(".\\app\\public-ui\\src\\App.tsx"), "app/public-ui/src/app.tsx");
    assert.equal(normalizeRepoPath("docs//a.md"), "docs/a.md");
    assert.equal(normalizeRepoPath("SRC-TAURI/src/main.rs"), "src-tauri/src/main.rs");
  });

  it("refuses anything that cannot be resolved as a plain repo path", () => {
    for (const value of [
      "",
      "   ",
      "/etc/passwd",
      "C:/Windows/win.ini",
      "a/../../b",
      "..",
      "docs/..",
    ]) {
      assert.equal(normalizeRepoPath(value), null, `expected null for ${JSON.stringify(value)}`);
    }
    assert.equal(normalizeRepoPath(undefined), null);
  });
});

describe("compileGlob", () => {
  it("supports ** across segments", () => {
    const re = compileGlob("**/*.pem");
    assert.ok(re.test("server.pem"));
    assert.ok(re.test("a/b/server.pem"));
    assert.ok(!re.test("server.pemx"));
  });

  it("keeps * inside one segment", () => {
    const re = compileGlob("docs/*.md");
    assert.ok(re.test("docs/a.md"));
    assert.ok(!re.test("docs/adr/a.md"));
  });

  it("matches a substring pattern in a file name", () => {
    const re = compileGlob("app/**/*verify*");
    assert.ok(re.test("app/public-ui/src/verify/verifypanel.tsx"));
    assert.ok(re.test("app/public-ui/src/components/verifybadge.tsx"));
    assert.ok(!re.test("docs/verify.md"));
  });

  it("folds the pattern so capitalized entries still match normalized paths", () => {
    assert.ok(compileGlob("README.md").test("readme.md"));
    assert.ok(compileGlob("**/Dockerfile").test("docker/dockerfile"));
    assert.ok(compileGlob("AGENTS.md").test("agents.md"));
  });
});

describe("decidePath", () => {
  it("denies protected trees even though they are never allowlisted", () => {
    for (const path of [
      "src-tauri/src/api/zk/mod.rs",
      "crates/olympus-core/src/lib.rs",
      "proofs/leaf.circom",
      "tools/wiserepo/src/mcp-server.mjs",
      "scripts/check-pr-scope.mjs",
      "AGENTS.md",
      ".claude/settings.json",
      ".github/workflows/ci.yml",
      "Cargo.toml",
      "app/public-ui/package.json",
      "docs/adr/ADR-0030-redaction.md",
      "docs/audits/2025-audit.md",
      "secrets/keys.json",
      "app/public-ui/src/components/VerifyPanel.tsx",
    ]) {
      const decision = decidePath(path, "summarize");
      assert.equal(decision.allowed, false, `expected ${path} to be denied`);
      assert.match(decision.reason, /denied path|not on the allowlist/);
    }
  });

  it("allows only prose and non-protected app UI sources", () => {
    for (const path of [
      "docs/architecture.md",
      "docs/engines/vault/README.md",
      "README.md",
      "app/public-ui/src/App.tsx",
      "app/public-ui/src/components/SettingsPanel.tsx",
      "app/public-ui/index.html",
    ]) {
      assert.equal(decidePath(path, "summarize").allowed, true, `expected ${path} to be allowed`);
    }
  });

  it("refuses unknown paths and unknown task classes", () => {
    assert.equal(decidePath("src/main.rs", "summarize").allowed, false);
    assert.match(decidePath("docs/a.md", "not-a-class").reason, /unknown task class/);
    assert.equal(decidePath("docs/a.md", undefined).allowed, false);
  });

  it("applies a class allowlist on top of the global one", () => {
    assert.equal(decidePath("app/public-ui/src/App.tsx", "docstring").allowed, true);
    assert.equal(decidePath("docs/architecture.md", "docstring").allowed, false);
  });

  it("folds case so a Windows path cannot dodge a deny prefix", () => {
    assert.equal(decidePath("SRC-TAURI/src/main.rs", "summarize").allowed, false);
    assert.equal(decidePath("DOCS/ADR/ADR-0030-redaction.md", "summarize").allowed, false);
  });
});

describe("decidePaths and assertPathsAllowed", () => {
  it("refuses the whole request when one path is denied", () => {
    const result = decidePaths(["docs/a.md", "src-tauri/src/main.rs"], "summarize");
    assert.equal(result.ok, false);
    assert.deepEqual(result.allowed, ["docs/a.md"]);
    assert.deepEqual(
      result.denied.map((entry) => entry.path),
      ["src-tauri/src/main.rs"],
    );
  });

  it("throws a message that tells the agent what to do instead", () => {
    assert.throws(
      () => assertPathsAllowed(["crates/olympus-core/src/lib.rs"], "review"),
      (error) => {
        assert.ok(error instanceof PolicyError);
        assert.match(error.message, /may not see crates\/olympus-core\/src\/lib\.rs/);
        assert.match(error.message, /Read the file directly/);
        assert.match(error.message, /do not retry, rephrase/);
        assert.equal(error.denied.length, 1);
        return true;
      },
    );
  });

  it("does not throw when every path is allowed", () => {
    assert.doesNotThrow(() => assertPathsAllowed(["docs/a.md"], "qa"));
  });
});

describe("extractDiffPaths", () => {
  it("collects both sides of a rename out of a protected tree", () => {
    const diff = [
      "diff --git a/crates/core/src/a.rs b/app/public-ui/src/a.ts",
      "similarity index 90%",
      "rename from crates/core/src/a.rs",
      "rename to app/public-ui/src/a.ts",
      "diff --git a/docs/b.md b/docs/b.md",
      "--- a/docs/b.md",
      "+++ b/docs/b.md",
    ].join("\n");
    assert.deepEqual(extractDiffPaths(diff).sort(), [
      "app/public-ui/src/a.ts",
      "crates/core/src/a.rs",
      "docs/b.md",
    ]);
  });

  it("ignores /dev/null and empty input", () => {
    const diff = ["diff --git a/new.md b/new.md", "--- /dev/null", "+++ b/new.md"].join("\n");
    assert.deepEqual(extractDiffPaths(diff), ["new.md"]);
    assert.deepEqual(extractDiffPaths(""), []);
    assert.deepEqual(extractDiffPaths(undefined), []);
  });
});

describe("extractGrepPaths", () => {
  it("reads path:line:text hits and skips prose", () => {
    const hits = [
      "crates/core/src/merkle.rs:42:pub fn hash_leaf() {}",
      "docs/architecture.md:7:the merkle tree",
      "",
      "Binary file crates/core/logo.png matches",
    ].join("\n");
    assert.deepEqual(extractGrepPaths(hits), ["crates/core/src/merkle.rs", "docs/architecture.md"]);
  });
});

describe("extractPathMentions", () => {
  it("only treats real top-level entries as paths", () => {
    assert.deepEqual(extractPathMentions("fix and/or src-tauri/src/api/zk/mod.rs, thanks."), [
      "src-tauri/src/api/zk/mod.rs",
    ]);
    assert.deepEqual(extractPathMentions("read app/public-ui/src/App.tsx"), [
      "app/public-ui/src/App.tsx",
    ]);
  });
});

describe("decideTask", () => {
  const policy = loadPolicy();

  it("runs allowlisted prose work locally", () => {
    const decision = decideTask({
      taskClass: "summarize",
      text: "summarize docs/architecture.md",
      policy,
    });
    assert.equal(decision.qwenAllowed, true);
    assert.equal(decision.tier, "local");
    assert.deepEqual(decision.deniedPaths, []);
  });

  it("refuses a protected path named only in the prose", () => {
    const decision = decideTask({
      taskClass: "summarize",
      text: "summarize src-tauri/src/api/zk/mod.rs",
      policy,
    });
    assert.equal(decision.qwenAllowed, false);
    assert.equal(decision.tier, "top");
    assert.equal(decision.deniedPaths.length, 1);
  });

  it("sends a denied non-critical path to the mid tier", () => {
    const decision = decideTask({
      taskClass: "qa",
      paths: ["docs/adr/ADR-0030-redaction.md"],
      policy,
    });
    assert.equal(decision.qwenAllowed, false);
    assert.equal(decision.tier, "mid");
  });

  it("escalates on a protected concern even with allowed paths", () => {
    const decision = decideTask({
      taskClass: "qa",
      paths: ["docs/architecture.md"],
      text: "explain the hash chain",
      policy,
    });
    assert.equal(decision.qwenAllowed, false);
    assert.equal(decision.tier, "top");
  });

  it("treats implementation work as paid work, not local work", () => {
    const decision = decideTask({ text: "add a settings page to the UI", policy });
    assert.equal(decision.qwenAllowed, false);
    assert.equal(decision.tier, "mid");
  });

  it("never lets prose grant local access to an unknown class", () => {
    const decision = decideTask({
      taskClass: "made-up",
      text: "summarize docs/architecture.md",
      policy,
    });
    assert.equal(decision.qwenAllowed, false);
    assert.equal(decision.tier, "mid");
  });

  it("names critical prefixes once, for both the refusal and the gate", () => {
    assert.equal(isCriticalPath("crates/olympus-crypto/src/lib.rs"), true);
    assert.equal(isCriticalPath("SRC-TAURI/src/main.rs"), true);
    assert.equal(isCriticalPath("app/public-ui/src/App.tsx"), false);
    assert.equal(isCriticalPath("../../etc/passwd"), false);
  });

  it("maps capability labels to model ids per client", () => {
    assert.equal(modelFor("claude-code", "top", policy), "claude-opus-5-5");
    assert.equal(modelFor("codex", "mid", policy), "GPT-6.2 Astra");
    assert.equal(modelFor("unknown-client", "local", policy), "qwen2.5-coder:7b-instruct");
    assert.equal(modelFor("cli", "deterministic", policy), null);
  });
});

describe("the crypto boundary has one source of truth", () => {
  // `crypto-paths.json` is read by this policy and written into Serena's
  // ignored_paths by tools/serena/bin/sync-ignores.mjs. One list, two
  // consumers; a path added there is denied here without a second edit.
  const crypto = loadCryptoPaths();

  for (const denied of crypto.paths) {
    it(`denies ${denied} even for the qa task class`, () => {
      assert.throws(() => assertPathsAllowed([denied], "qa"), PolicyError);
    });
  }

  it("catches new app-side crypto files by name, not by filename list", () => {
    // The structural half: a sibling, a test, or a worker added next year is
    // denied without touching either list. Naming three files was the old
    // approach, and it only held until the next file appeared.
    for (const candidate of [
      "app/public-ui/src/lib/blake3.test.ts",
      "app/public-ui/src/features/crypto/blake3Worker.ts",
      "app/public-ui/src/lib/babyJubjubV2.ts",
      "app/public-ui/src/lib/poseidon/rounds.ts",
      "app/public-ui/src/lib/merkleCache.ts",
    ]) {
      assert.throws(() => assertPathsAllowed([candidate], "qa"), PolicyError, candidate);
    }
  });

  it("still allows ordinary frontend source", () => {
    // The app lib folder is a closed root, so these are the files it names as
    // safe; everything else in that folder is denied for being unlisted.
    for (const allowed of [
      "app/public-ui/src/main.tsx",
      "app/public-ui/src/lib/audio.ts",
      "app/public-ui/src/lib/safeJson.ts",
      "app/public-ui/src/lib/api/core.ts",
    ]) {
      assert.doesNotThrow(() => assertPathsAllowed([allowed], "qa"), allowed);
    }
  });

  it("denies a file in a closed directory because it is unlisted, not because of its name", () => {
    const closed = loadCryptoPaths().closedRoots[0].root;
    const decision = decidePath(`${closed}/formatMoney.ts`, "qa");
    assert.equal(decision.allowed, false);
    assert.match(decision.reason, /closed directory/);
    // A name-based list cannot promise this: the file was never named anywhere.
    assert.ok(!loadCryptoPaths().paths.includes(`${closed}/formatMoney.ts`));
  });

  it("keeps a narrow marker list, so frontend code with a crypto-ish word survives", () => {
    // Dropping `hash` from the marker list is deliberate: `hashRouter.ts` is a
    // router, and denying it cost the local model ordinary UI work.
    assert.doesNotThrow(() => assertPathsAllowed(["app/public-ui/src/hashRouter.ts"], "qa"));
    assert.throws(
      () => assertPathsAllowed(["app/public-ui/src/poseidonRounds.ts"], "qa"),
      PolicyError,
    );
  });

  it("merges the shared list into a policy loaded from any path", () => {
    // The merge used to be keyed on `path === POLICY_PATH`, so a second policy
    // file (a fixture today, a per-agent policy tomorrow) loaded with no crypto
    // deny at all. It now follows the policy wherever it lives...
    const fixture = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
    fixture.deny = [];
    fixture.allow = ["**"];
    const loaded = loadPolicy(writeFixture("policy", fixture));
    assert.throws(
      () => assertPathsAllowed(["crates/olympus-crypto/src/lib.rs"], "qa", loaded),
      PolicyError,
    );
  });

  it("lets a caller pin the list, so a test sees exactly what it asked for", () => {
    const policy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
    policy.deny = [];
    policy.allow = ["**"];
    const list = writeFixture("crypto", {
      paths: ["docs/secret.md"],
      appNameMarkers: [],
      closedRoots: [],
    });
    const loaded = loadPolicy(writeFixture("policy", policy), { cryptoPathsPath: list });
    assert.throws(() => assertPathsAllowed(["docs/secret.md"], "qa", loaded), PolicyError);
    assert.doesNotThrow(() =>
      assertPathsAllowed(["crates/olympus-crypto/src/lib.rs"], "qa", loaded),
    );
  });
});

describe("serialise the shared list into Serena's project file", () => {
  // `sync-ignores.mjs` is the writer half of the single source. These pin the
  // parts that broke on the first attempt: the anchor failed on CRLF files and
  // a rewrite had to leave every unrelated line untouched.
  const sample = [
    "project_name: demo",
    "read_only: true",
    "ignored_paths:",
    '  - "old/"',
    "",
    "fixed_tools:",
    "  - find_symbol",
    "",
  ].join("\n");

  it("replaces the block and keeps the rest byte-for-byte", () => {
    const { updated, changed } = rewriteIgnoredPaths(sample, ["a/", "b.rs"]);
    assert.equal(changed, true);
    assert.match(updated, /ignored_paths:\n  - "a\/"\n  - "b\.rs"\n\nfixed_tools:/);
    assert.match(updated, /^read_only: true$/m);
    assert.match(updated, /  - find_symbol/);
  });

  it("is idempotent, so --check can trust it", () => {
    const once = rewriteIgnoredPaths(sample, ["a/"]).updated;
    const twice = rewriteIgnoredPaths(once, ["a/"]);
    assert.equal(twice.changed, false);
    assert.equal(twice.updated, once);
  });

  it("handles a CRLF file without touching the line endings", () => {
    const crlf = sample.replace(/\n/g, "\r\n");
    const { updated, changed } = rewriteIgnoredPaths(crlf, ["a/"]);
    assert.equal(changed, true);
    assert.ok(updated.includes('\r\n  - "a/"\r\n'));
    assert.ok(!updated.replace(/\r\n/g, "").includes("\n"), "no bare LF may remain");
  });

  it("refuses a file with no ignored_paths block", () => {
    assert.throws(() => rewriteIgnoredPaths("read_only: true\n", ["a/"]), /no top-level/);
  });
});
