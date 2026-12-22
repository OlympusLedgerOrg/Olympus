// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Exercise a *packed* package outside the source tree. The consumer installs
// the exact lockfile runtime dependencies from npm's cache; no new resolution,
// network request, or consumer dev dependency is necessary.
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const temp = fs.mkdtempSync(path.join(os.tmpdir(), "olympus-package-"));

function npm(args, cwd) {
  // npm test sets npm_execpath to the npm CLI's JavaScript entry point. Use
  // that path directly to avoid shell quoting issues on Windows.
  assert.ok(process.env.npm_execpath, "run the packed-consumer test through npm test");
  return execFileSync(process.execPath, [process.env.npm_execpath, ...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
}

function runNode(args) {
  execFileSync(process.execPath, args, { cwd: temp, stdio: "inherit" });
}

try {
  const [packed] = JSON.parse(
    npm(["pack", "--ignore-scripts", "--json", "--pack-destination", temp], __dirname),
  );
  const files = new Set(packed.files.map((f) => f.path));
  for (const file of [
    "LICENSE",
    "NOTICE",
    "verifier.d.ts",
    "client.d.ts",
    "slh_dsa.d.ts",
    "checkpoint_v6.d.ts",
  ]) {
    assert.ok(files.has(file), `missing from package: ${file}`);
  }

  const locked = require("./package-lock.json");
  const manifest = require("./package.json");
  const dependency = `file:${packed.filename}`;
  const consumer = { name: "olympus-package-consumer", version: "1.0.0", private: true };
  const dependencies = { [manifest.name]: dependency };
  fs.writeFileSync(path.join(temp, "package.json"), JSON.stringify({ ...consumer, dependencies }));
  const runtimeEntries = Object.fromEntries(
    Object.entries(locked.packages).filter(([location, entry]) => location && !entry.dev),
  );
  fs.writeFileSync(
    path.join(temp, "package-lock.json"),
    JSON.stringify({
      name: consumer.name,
      version: consumer.version,
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { ...consumer, dependencies },
        [`node_modules/${manifest.name}`]: {
          version: manifest.version,
          resolved: dependency,
          integrity: packed.integrity,
          license: manifest.license,
          dependencies: manifest.dependencies,
        },
        ...runtimeEntries,
      },
    }),
  );
  npm(["ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund"], temp);

  // Check CommonJS runtime import, public export boundaries, and a genuine
  // signed record vector using the tarball implementation rather than source.
  fs.writeFileSync(
    path.join(temp, "runtime.cjs"),
    `
const assert = require("node:assert/strict");
const root = require("@olympus/verifier");
const client = require("@olympus/verifier/client");
const cpApi = require("@olympus/verifier/checkpoint-v6");
assert.equal(require("@olympus/verifier/checkpoint_v6.js"), cpApi);
assert.equal(typeof require("@olympus/verifier/slh-dsa").verifyCheckpointPq, "function");
const data = new TextEncoder().encode("Hello, Olympus!");
assert.equal(root.verifyBlake3Hash(data, root.toHex(root.computeBlake3(data))), true);
assert.equal(root.computeMerkleRoot([data]).length, 64);
assert.equal(root.canonicalJsonEncode({z: 1, a: true}), '{"a":true,"z":1}');
assert.equal(typeof client.OlympusClient, "function");
assert.equal(client.computeBlake3, undefined);
const fixture = require(process.argv[2]).base;
const b = root.fromHex;
const cp = {
  shardId: fixture.shard_id, snapshotRoot: b(fixture.snapshot_root),
  size: fixture.size, signedAtUnix: fixture.signed_at_unix,
  priorRoot: b(fixture.prior_root), blake3SmtRoot: b(fixture.blake3_smt_root),
};
function verify(key) {
  cpApi.verifyRecord(cp, b(fixture.record_leaf), fixture.record_siblings.map(b),
    fixture.record_bits, fixture.record_index, key, b(fixture.key_id), b(fixture.signature));
}
verify(b(fixture.trusted_public_key));
assert.throws(() => verify(new Uint8Array(64)), /key_id_mismatch/);
`,
  );
  runNode(["runtime.cjs", path.join(__dirname, "../test_vectors/checkpoint_v6_vectors.json")]);

  // Node's ESM entry point interoperates with the same CJS package.
  fs.writeFileSync(
    path.join(temp, "runtime.mjs"),
    `
import assert from "node:assert/strict";
import { computeBlake3, toHex } from "@olympus/verifier";
import { OlympusClient } from "@olympus/verifier/client";
import { verifyRecord } from "@olympus/verifier/checkpoint-v6";
import { verifyCheckpointPq } from "@olympus/verifier/slh-dsa";
assert.equal(toHex(computeBlake3(new Uint8Array())).length, 64);
assert.equal(typeof OlympusClient, "function");
assert.equal(typeof verifyRecord, "function");
assert.equal(typeof verifyCheckpointPq, "function");
`,
  );
  runNode(["runtime.mjs"]);

  const consumerSource = `
import { verifyBlake3Hash, computeBlake3, toHex, fromHex, merkleParentHash,
  merkleLeafHash, computeMerkleRoot, verifyMerkleProof, computeLedgerEntryHash,
  canonicalJsonEncode, canonicalJsonEncodeBytes, getSmtEmptyLeaf, SMT_EMPTY_LEAF_HEX,
  smtLeafHash, shardRecordKey, verifySmtInclusion, verifySmtNonInclusion,
  verifySmtInclusionAgainstShardRoot, verifySmtNonInclusionAgainstShardRoot,
  type SmtInclusionProof, type SmtNonInclusionProof } from "@olympus/verifier";
import { OlympusClient, OlympusApiError } from "@olympus/verifier/client";
import { verifyCheckpointPq } from "@olympus/verifier/slh-dsa";
import { verifyRecord, type CheckpointStatement } from "@olympus/verifier/checkpoint-v6";
import { verifyCheckpoint } from "@olympus/verifier/checkpoint_v6.js";
// @ts-expect-error Crypto functions are not REST SDK runtime exports.
import { computeBlake3 as invalidClientImport } from "@olympus/verifier/client";

const bytes = new Uint8Array(32);
const hash: string = toHex(computeBlake3(bytes));
const valid: boolean = verifyBlake3Hash(bytes, hash);
declare const inclusion: SmtInclusionProof;
declare const exclusion: SmtNonInclusionProof;
declare const checkpoint: CheckpointStatement;
const key = new Uint8Array(64);
const signature = new Uint8Array(29792);
verifyRecord(checkpoint, bytes, [bytes], [0], 0n, key, bytes, signature);
verifyCheckpoint(checkpoint, bytes, [bytes], [0], key, bytes, signature);
verifySmtInclusion(inclusion, hash);
verifySmtNonInclusion(exclusion, bytes);
// @ts-expect-error A caller-pinned root is mandatory.
verifySmtInclusion(inclusion);
const client = new OlympusClient({ baseUrl: "http://127.0.0.1:3737" });
void client.getInclusion(hash);
const error = new OlympusApiError(503, "/inclusion", null);
`;
  fs.writeFileSync(path.join(temp, "consumer.cts"), consumerSource);
  fs.writeFileSync(path.join(temp, "consumer.mts"), consumerSource);
  // TypeScript 7 no longer exports the CLI as a module subpath. Resolve its
  // public package manifest and use the declared executable, as npm does.
  const tscManifestPath = require.resolve("typescript/package.json");
  const tscBin = require(tscManifestPath).bin.tsc;
  assert.equal(typeof tscBin, "string", "TypeScript must declare its tsc executable");
  const tsc = path.resolve(path.dirname(tscManifestPath), tscBin);
  runNode([
    tsc,
    "--strict",
    "--noEmit",
    "--target",
    "ES2022",
    "--module",
    "NodeNext",
    "--moduleResolution",
    "NodeNext",
    "consumer.cts",
    "consumer.mts",
  ]);

  console.log(
    "test_package: packed CommonJS, ESM, signed record and strict TypeScript checks passed",
  );
} finally {
  fs.rmSync(temp, { force: true, recursive: true });
}
