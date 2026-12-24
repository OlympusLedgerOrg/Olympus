#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

const repo = process.cwd();
const baselinePath = path.join(repo, ".license-header-baseline");
const updateBaseline = process.argv.includes("--update-baseline");
const sourceExtensions = new Set([
  ".circom",
  ".css",
  ".js",
  ".mjs",
  ".cjs",
  ".ps1",
  ".py",
  ".rs",
  ".sh",
  ".sql",
  ".ts",
  ".tsx",
]);

const ignoredPrefixes = [
  ".git/",
  ".github/actions/",
  "app/public-ui/dist/",
  "app/public-ui/coverage/",
  "vendor/ppv-lite86-patched/",
  "node_modules/",
  "vendor/pg-embed-local/",
  "proofs/build/",
  "proofs/keys/",
  "proofs/vendor/",
  "target/",
  "verifiers/rust/target/",
];

const ignoredSegments = ["/node_modules/", "/target/", "/dist/"];
const headerScanBytes = 2048;
const headerPattern = /^SPDX-License-Identifier:\s*Apache-2\.0$/;
const lineCommentPrefixes = ["//", "#", "--"];

const toRepoPath = (file) => file.replace(/\\/g, "/");

const listGitFiles = (args) => {
  const output = execFileSync("git", args, { cwd: repo, encoding: "utf8" });
  return output.split("\0").filter(Boolean).map(toRepoPath);
};

const uniqueSorted = (values) => [...new Set(values)].sort((a, b) => a.localeCompare(b));

const lineCommentText = (line) => {
  const trimmed = line.trim();
  for (const prefix of lineCommentPrefixes) {
    if (trimmed.startsWith(prefix) && !trimmed.startsWith("#!")) {
      return trimmed.slice(prefix.length).trim();
    }
  }
  return null;
};

const blockCommentTexts = (lines, startIndex) => {
  if (!lines[startIndex].trim().startsWith("/*")) {
    return null;
  }

  const contents = [];
  for (let index = startIndex; index < lines.length; index += 1) {
    let line = lines[index].trim();
    if (index === startIndex) {
      line = line.slice(2);
    }
    const end = line.indexOf("*/");
    if (end !== -1) {
      line = line.slice(0, end);
    }
    const normalized = line.replace(/^\*\s?/, "").trim();
    if (normalized.length > 0) {
      contents.push(normalized);
    }
    if (end !== -1) {
      return { contents, nextIndex: index + 1 };
    }
  }

  return { contents, nextIndex: lines.length };
};

export const hasSpdxLicenseHeader = (text) => {
  const lines = text
    .slice(0, headerScanBytes)
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/);
  let index = 0;
  if (lines[index]?.startsWith("#!")) {
    index += 1;
  }

  while (index < lines.length) {
    if (lines[index].trim() === "") {
      index += 1;
      continue;
    }

    const block = blockCommentTexts(lines, index);
    if (block !== null) {
      if (block.contents.some((line) => headerPattern.test(line))) {
        return true;
      }
      index = block.nextIndex;
      continue;
    }

    const commentText = lineCommentText(lines[index]);
    if (commentText === null) {
      return false;
    }
    if (headerPattern.test(commentText)) {
      return true;
    }
    index += 1;
  }

  return false;
};

// These copies are consumed by Tauri's existing LICENSES/* resource glob.
// Preserve upstream notices verbatim; permit only checkout line-ending changes.
const bundledLicenseCopies = [
  ["LICENSE", "LICENSES/LICENSE-APACHE-2.0"],
  ["NOTICE", "LICENSES/NOTICE-Olympus"],
  ["vendor/pg-embed-local/LICENSE", "LICENSES/LICENSE-pg-embed-MIT"],
  ["vendor/ppv-lite86-patched/LICENSE-MIT", "LICENSES/LICENSE-ppv-lite86-MIT"],
];

// Upstream texts with no in-repo original to compare against: pin their content.
const pinnedNotices = [
  [
    "sigstore/root-signing@c9bda74ad2221f938f7d2e0295ca3aad2da710a8",
    "LICENSES/LICENSE-sigstore-root-signing-APACHE-2.0",
    "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
  ],
  [
    "postgres/postgres@78bc85dd4455c302c345c550e0628a1522df108d",
    "LICENSES/LICENSE-POSTGRESQL-15.16",
    "3d6af92ff8a4c2cdf69afb1cf44edea727922f5cd0cf8b5f72b11cdecac8fdfd",
  ],
  [
    "SIL Open Font License 1.1",
    "LICENSES/LICENSE-OFL-1.1",
    "9983e557098a1b51ab3aae729390b1bdda4e1cfb4d3841f886d8d54a1b658fd0",
  ],
];

export const bundledLicenseMismatches = (root) => {
  const mismatches = bundledLicenseCopies.filter(([source, destination]) => {
    const original = path.join(root, source);
    const copy = path.join(root, destination);
    return (
      !existsSync(original) ||
      !existsSync(copy) ||
      readFileSync(original, "utf8").replace(/\r\n/g, "\n") !==
        readFileSync(copy, "utf8").replace(/\r\n/g, "\n")
    );
  });
  for (const [source, notice, sha256] of pinnedNotices) {
    const noticePath = path.join(root, notice);
    if (
      !existsSync(noticePath) ||
      createHash("sha256")
        .update(readFileSync(noticePath, "utf8").replace(/\r\n/g, "\n"))
        .digest("hex") !== sha256
    ) {
      mismatches.push([source, notice]);
    }
  }
  return mismatches;
};

const readBaseline = () => {
  if (!existsSync(baselinePath)) {
    return new Set();
  }
  const entries = readFileSync(baselinePath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
  return new Set(entries);
};

const isCandidate = (file) => {
  const repoPath = toRepoPath(file);
  if (!sourceExtensions.has(path.extname(repoPath))) {
    return false;
  }
  if (ignoredPrefixes.some((prefix) => repoPath.startsWith(prefix))) {
    return false;
  }
  return !ignoredSegments.some((segment) => repoPath.includes(segment));
};

const hasHeader = (file) => {
  const text = readFileSync(path.join(repo, file), "utf8");
  return hasSpdxLicenseHeader(text);
};

const main = () => {
  const files = uniqueSorted([
    ...listGitFiles(["ls-files", "-z"]),
    ...listGitFiles(["ls-files", "--others", "--exclude-standard", "-z"]),
  ]).filter(isCandidate);

  const missing = files.filter((file) => !hasHeader(file));
  const baseline = readBaseline();

  if (updateBaseline) {
    const legacyMissing = missing.filter((file) => baseline.has(file));
    const body = [
      "# First-party source files that predate the SPDX-header gate.",
      "# Remove entries as files receive an SPDX-License-Identifier header.",
      ...legacyMissing,
      "",
    ].join("\n");
    writeFileSync(baselinePath, body, "utf8");
    console.log(`Updated .license-header-baseline (${legacyMissing.length} legacy files).`);
    process.exit(0);
  }

  const mismatchedNotices = bundledLicenseMismatches(repo);
  if (mismatchedNotices.length > 0) {
    for (const [source, copy] of mismatchedNotices) {
      console.error(`Bundled license notice missing or changed: ${copy} (source: ${source})`);
    }
    process.exit(1);
  }

  const missingWithoutBaseline = missing.filter((file) => !baseline.has(file));
  const staleBaselineEntries = [...baseline].filter(
    (file) => !files.includes(file) || !missing.includes(file),
  );

  if (missingWithoutBaseline.length > 0 || staleBaselineEntries.length > 0) {
    console.error("License header check failed.");
    if (missingWithoutBaseline.length > 0) {
      console.error("\nMissing SPDX-License-Identifier: Apache-2.0 header:");
      for (const file of missingWithoutBaseline) {
        console.error(`  - ${file}`);
      }
    }
    if (staleBaselineEntries.length > 0) {
      console.error("\nStale .license-header-baseline entries:");
      for (const file of staleBaselineEntries) {
        console.error(`  - ${file}`);
      }
    }
    console.error(
      "\nRun `pnpm license:headers:update-baseline` after intentional baseline changes.",
    );
    process.exit(1);
  }

  console.log(
    `License header check passed (${files.length - missing.length} headered, ${missing.length} baseline entries).`,
  );
};

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
