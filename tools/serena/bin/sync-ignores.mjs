#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Serena reads `.serena/project.yml`; the agent policy reads
// `tools/agent-policy/crypto-paths.json`. They are different formats owned by
// different tools, so the list used to be maintained twice and drifted.
//
// `crypto-paths.json` is now the only copy. This script writes it into the
// project file, and `--check` fails when the two disagree — which is what CI
// and the serena tests run.
//
//   node tools/serena/bin/sync-ignores.mjs          # rewrite ignored_paths
//   node tools/serena/bin/sync-ignores.mjs --check  # exit 1 if it is stale

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { CRYPTO_PATHS_PATH, loadCryptoPaths } from "../../agent-policy/policy.mjs";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));

/** The YAML block that replaces the existing one, newline-terminated. */
export const ignoredPathsBlock = (paths) =>
  ["ignored_paths:", ...paths.map((entry) => `  - "${entry}"`), ""].join("\n");

/**
 * Replace the `ignored_paths` block in a project file, keeping every other
 * line byte-for-byte. Returns the new text; `changed` is false when it already
 * matched, so --check can distinguish "stale" from "unparseable".
 *
 * Throws when the file has no top-level `ignored_paths:` at all: inserting one
 * blind would silently depend on file ordering, and Serena accepts the file
 * either way.
 */
export function rewriteIgnoredPaths(text, paths) {
  // Serena writes this file on Windows with CRLF endings; splitting on "\n"
  // alone leaves a trailing "\r" that defeats every `$`-anchored match here.
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.split(eol);
  const start = lines.findIndex((line) => /^ignored_paths:[ \t]*$/.test(line));
  if (start === -1) {
    throw new Error("no top-level `ignored_paths:` line in .serena/project.yml");
  }
  let end = start + 1;
  while (end < lines.length && (lines[end].trim() === "" || /^\s/.test(lines[end]))) {
    end += 1;
  }
  // `ignoredPathsBlock` ends with "" so the blank line before the next key is
  // preserved; dropping it (as an earlier version did) glued two keys together.
  const block = ignoredPathsBlock(paths).split("\n");
  const next = [...lines.slice(0, start), ...block, ...lines.slice(end)];
  const updated = next.join(eol);
  return { updated, changed: updated !== text };
}

const main = () => {
  const check = process.argv.includes("--check");
  const projectPath = path.join(REPO_ROOT, ".serena", "project.yml");

  let text;
  try {
    text = readFileSync(projectPath, "utf8");
  } catch {
    // Machine-local by design: a checkout without the lockdown has nothing to
    // compare, so this is not a failure.
    console.log("serena: no .serena/project.yml in this checkout — nothing to sync");
    return 0;
  }

  const { paths } = loadCryptoPaths();
  const { updated, changed } = rewriteIgnoredPaths(text, paths);

  if (!changed) {
    console.log(
      `serena: ignored_paths already matches ${path.relative(REPO_ROOT, CRYPTO_PATHS_PATH)} (${paths.length} entries)`,
    );
    return 0;
  }
  if (check) {
    console.error(
      `serena: .serena/project.yml ignored_paths is stale — run: node ${path.relative(REPO_ROOT, fileURLToPath(import.meta.url))}`,
    );
    return 1;
  }
  writeFileSync(projectPath, updated);
  console.log(`serena: wrote ${paths.length} ignored_paths entries into .serena/project.yml`);
  return 0;
};

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  process.exitCode = main();
}
