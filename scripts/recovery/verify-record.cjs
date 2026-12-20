// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
const assert = require("node:assert/strict");
const fs = require("node:fs");
const v6 = require("../../verifiers/javascript/checkpoint_v6.js");
const tree = require("../../verifiers/javascript/snapshot_tree.js");
const { blake3 } = require("../../verifiers/javascript/node_modules/@noble/hashes/blake3.js");
const [input, pinPath, document] = process.argv.slice(2);
const proof = JSON.parse(fs.readFileSync(input));
const publicKeyHex = fs.readFileSync(pinPath, "utf8").trim();
function bytes(hex, count) {
  assert.equal(typeof hex, "string");
  assert.equal(hex.length, 2 * count);
  assert.match(hex, /^[a-f0-9]+$/);
  return Buffer.from(hex, "hex");
}
const c = proof.checkpoint;
assert.equal(c.formatVersion, "3");
assert.equal(c.shardId, "files");
assert.equal(proof.shardId, c.shardId);
const digest = Buffer.from(blake3(fs.readFileSync(document)));
assert.deepEqual(digest, bytes(proof.contentHash, 32));
const leaf = bytes(proof.recordLeaf, 32);
assert.deepEqual(Buffer.from(tree.leafHash(digest, bytes(proof.originalRoot, 32))), leaf);
for (const n of [c.size, c.signedAtUnix, proof.recordIndex]) assert.match(n, /^(0|[1-9][0-9]*)$/);
const checkpoint = {
  shardId: c.shardId,
  size: BigInt(c.size),
  signedAtUnix: BigInt(c.signedAtUnix),
  priorRoot: bytes(c.priorRoot, 32),
  snapshotRoot: bytes(c.snapshotRoot, 32),
  blake3SmtRoot: bytes(c.blake3SmtRoot, 32),
};
v6.verifyRecord(
  checkpoint,
  leaf,
  proof.recordSiblings.map((s) => bytes(s, 32)),
  proof.recordBits,
  BigInt(proof.recordIndex),
  bytes(publicKeyHex, 64),
  bytes(c.keyIdHex, 32),
  bytes(c.signatureHex, v6.SIGNATURE_LEN),
);
