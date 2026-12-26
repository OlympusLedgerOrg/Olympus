// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * `verify-record`: check one record's existence evidence offline.
 *
 * The evidence is the JSON body of `GET /monitor/proof/{content_hash}`
 * (`MonitorProofResponse` in src-tauri/src/api/monitor/proof.rs). In order:
 *
 *   1. document     (only with a document) BLAKE3(document bytes) equals
 *                   `contentHash`: the file you hold is the committed bytes.
 *   2. leaf         BLAKE3("OLY:SNAP:LEAF:V1" || lp(contentHash) ||
 *                   lp(originalRoot)) equals `recordLeaf`; the served leaf
 *                   is recomputed, never trusted.
 *   3. inclusion    the leaf's path folds to the checkpoint's
 *                   `snapshotRoot` at `recordIndex`.
 *   4. signature    the checkpoint's SLH-DSA-SHA2-256s signature verifies
 *                   under the caller's pinned key (checkpoint_v6.verifyRecord
 *                   runs 3 and 4).
 *   5. checkpoint   (only with a pin) the checkpoint's size and root equal
 *                   the caller's `<size>:<root>` pin.
 *
 * Success is `INCLUDED_AS_OF`, naming the checkpoint it holds under, never
 * plain VALID: a signed checkpoint proves the node committed to the record
 * in that tree, not that the tree is the one everyone else was shown. A
 * reader ties it to history they trust by verifying that checkpoint's bundle
 * (`verify-checkpoint`, VALID) and passing its size and root as `--checkpoint`.
 *
 * `serverReportsValid` and `anchoring` are the server's own hints; they are
 * type-checked and otherwise ignored.
 */

"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");
const { bytesToHex, hexToBytes } = require("@noble/hashes/utils.js");
const v6 = require("./checkpoint_v6.js");
const tree = require("./snapshot_tree.js");

const FORMAT_VERSION = "3";
const PQ_SUITE = "slh-dsa-sha2-256s";
const SIGNATURE_HEX_LEN = 2 * 29_792;
const U64_MAX = (1n << 64n) - 1n;

const EVIDENCE_KEYS = [
  "anchoring",
  "checkpoint",
  "contentHash",
  "originalRoot",
  "proofId",
  "recordBits",
  "recordIndex",
  "recordLeaf",
  "recordSiblings",
  "serverReportsValid",
  "shardId",
];
const CHECKPOINT_KEYS = [
  "blake3SmtRoot",
  "checkpointId",
  "formatVersion",
  "keyIdHex",
  "pqSuite",
  "priorRoot",
  "shardId",
  "signatureHex",
  "signedAtUnix",
  "size",
  "snapshotRoot",
];

class RecordMalformed extends Error {
  constructor(message) {
    super(message);
    this.name = "RecordMalformed";
  }
}

class RecordInvalid extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "RecordInvalid";
    this.code = code;
  }
}

const malformed = (message) => {
  throw new RecordMalformed(message);
};

function exactKeys(value, name, keys) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    malformed(`${name} must be a JSON object`);
  }
  const got = Object.keys(value).sort();
  if (got.length !== keys.length || got.some((k, i) => k !== keys[i])) {
    malformed(`${name} must have exactly the keys ${keys.join(", ")}`);
  }
}

function lowerHex(value, name, chars) {
  if (typeof value !== "string" || value.length !== chars || !/^[0-9a-f]+$/.test(value)) {
    malformed(`${name} must be ${chars} lowercase hexadecimal characters`);
  }
  return hexToBytes(value);
}

const hex32 = (value, name) => lowerHex(value, name, 64);

function u64(value, name) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || BigInt(value) > U64_MAX) {
    malformed(`${name} must be a canonical decimal string of an unsigned 64-bit integer`);
  }
  return BigInt(value);
}

// Same rule as the Rust CLI's monitor parser: 1-128 ASCII alphanumerics or `:._-`.
function shardId(value, name) {
  if (typeof value !== "string" || !/^[A-Za-z0-9:._-]{1,128}$/.test(value)) {
    malformed(`${name} must be 1-128 characters of A-Z a-z 0-9 : . _ -`);
  }
  return value;
}

/** Parse and type-check the evidence object. Throws RecordMalformed. */
function parseEvidence(ev) {
  exactKeys(ev, "evidence", EVIDENCE_KEYS);
  const c = ev.checkpoint;
  exactKeys(c, "checkpoint", CHECKPOINT_KEYS);
  if (c.formatVersion !== FORMAT_VERSION) {
    malformed(`checkpoint.formatVersion must be "${FORMAT_VERSION}"`);
  }
  if (c.pqSuite !== PQ_SUITE) malformed(`checkpoint.pqSuite must be "${PQ_SUITE}"`);
  if (typeof ev.proofId !== "string" || typeof c.checkpointId !== "string") {
    malformed("proofId and checkpoint.checkpointId must be strings");
  }
  if (typeof ev.serverReportsValid !== "boolean" || typeof ev.anchoring !== "string") {
    malformed("serverReportsValid must be a boolean and anchoring a string");
  }
  const shard = shardId(ev.shardId, "shardId");
  if (shardId(c.shardId, "checkpoint.shardId") !== shard) {
    malformed("checkpoint.shardId must equal shardId");
  }
  if (!Array.isArray(ev.recordSiblings) || ev.recordSiblings.length !== tree.SNAPSHOT_DEPTH) {
    malformed(`recordSiblings must be an array of ${tree.SNAPSHOT_DEPTH} hashes`);
  }
  if (
    !Array.isArray(ev.recordBits) ||
    ev.recordBits.length !== tree.SNAPSHOT_DEPTH ||
    ev.recordBits.some((b) => b !== 0 && b !== 1)
  ) {
    malformed(`recordBits must be an array of ${tree.SNAPSHOT_DEPTH} values, each 0 or 1`);
  }
  return {
    contentHash: hex32(ev.contentHash, "contentHash"),
    originalRoot: hex32(ev.originalRoot, "originalRoot"),
    recordLeaf: hex32(ev.recordLeaf, "recordLeaf"),
    recordIndex: u64(ev.recordIndex, "recordIndex"),
    recordSiblings: ev.recordSiblings.map((s, i) => hex32(s, `recordSiblings[${i}]`)),
    recordBits: ev.recordBits.slice(),
    checkpoint: {
      shardId: shard,
      snapshotRoot: hex32(c.snapshotRoot, "checkpoint.snapshotRoot"),
      size: u64(c.size, "checkpoint.size"),
      signedAtUnix: u64(c.signedAtUnix, "checkpoint.signedAtUnix"),
      priorRoot: hex32(c.priorRoot, "checkpoint.priorRoot"),
      blake3SmtRoot: hex32(c.blake3SmtRoot, "checkpoint.blake3SmtRoot"),
    },
    keyId: hex32(c.keyIdHex, "checkpoint.keyIdHex"),
    signature: lowerHex(c.signatureHex, "checkpoint.signatureHex", SIGNATURE_HEX_LEN),
  };
}

const hx = (b) => bytesToHex(b);
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Verify parsed-JSON evidence under `pinnedPublicKey` (64-byte Uint8Array).
 * `options.document`: the document's bytes, checked against contentHash.
 * `options.checkpointPin`: `{size: BigInt, root: Uint8Array}`.
 * Returns `{verdict: "INCLUDED_AS_OF", lines}`; throws RecordMalformed or
 * RecordInvalid.
 */
function verifyRecordEvidence(evidence, pinnedPublicKey, options = {}) {
  const p = parseEvidence(evidence);
  const cp = p.checkpoint;
  const lines = [];

  if (options.document !== undefined && options.document !== null) {
    if (!same(blake3(options.document), p.contentHash)) {
      throw new RecordInvalid(
        "document_mismatch",
        `[1/5 document] BLAKE3 of the document is ${hx(blake3(options.document))}, the evidence is for ${hx(p.contentHash)}`,
      );
    }
    lines.push(`OK   [1/5 document]   BLAKE3 ${hx(p.contentHash)}`);
  } else {
    lines.push(
      `--   [1/5 document]   not checked (no --document); the evidence is for content hash ${hx(p.contentHash)}`,
    );
  }

  const leaf = tree.leafHash(p.contentHash, p.originalRoot);
  if (!same(leaf, p.recordLeaf)) {
    throw new RecordInvalid(
      "record_leaf_mismatch",
      "[2/5 leaf] recordLeaf is not the leaf hash of contentHash and originalRoot",
    );
  }
  lines.push(`OK   [2/5 leaf]       ${hx(leaf)}`);

  try {
    v6.verifyRecord(
      cp,
      leaf,
      p.recordSiblings,
      p.recordBits,
      p.recordIndex,
      pinnedPublicKey,
      p.keyId,
      p.signature,
    );
  } catch (e) {
    if (e instanceof v6.CheckpointV6Error) {
      const step = e.code.startsWith("signature:") ? "[4/5 signature]" : "[3/5 inclusion]";
      throw new RecordInvalid(e.code, `${step} ${e.message}`);
    }
    throw e;
  }
  lines.push(`OK   [3/5 inclusion]  index ${p.recordIndex} under root ${hx(cp.snapshotRoot)}`);
  lines.push(`OK   [4/5 signature]  SLH-DSA-SHA2-256s under the pinned key ${hx(p.keyId)}`);

  const pin = options.checkpointPin;
  if (pin) {
    if (pin.size !== cp.size || !same(pin.root, cp.snapshotRoot)) {
      throw new RecordInvalid(
        "checkpoint_mismatch",
        `[5/5 checkpoint] the evidence's checkpoint is size ${cp.size} root ${hx(cp.snapshotRoot)}, not the pinned size ${pin.size} root ${hx(pin.root)}`,
      );
    }
    lines.push(`OK   [5/5 checkpoint] matches the pinned checkpoint`);
  } else {
    lines.push(`--   [5/5 checkpoint] not pinned (no --checkpoint)`);
  }

  lines.push(
    `INCLUDED_AS_OF (shard ${cp.shardId}, checkpoint size ${cp.size} root ${hx(cp.snapshotRoot)}, ` +
      `signed_at_unix ${cp.signedAtUnix} (claimed-time); ` +
      `document ${options.document ? "matches" : "not checked"}; ` +
      `checkpoint ${pin ? "pinned" : "not pinned"})`,
  );
  return { verdict: "INCLUDED_AS_OF", lines };
}

/** Parse `<size>:<64 lowercase hex>`; null if malformed. */
function parseCheckpointPin(text) {
  const m = /^(0|[1-9][0-9]*):([0-9a-f]{64})$/.exec(text ?? "");
  if (!m || BigInt(m[1]) > U64_MAX) return null;
  return { size: BigInt(m[1]), root: hexToBytes(m[2]) };
}

module.exports = {
  RecordInvalid,
  RecordMalformed,
  parseCheckpointPin,
  parseEvidence,
  verifyRecordEvidence,
};
