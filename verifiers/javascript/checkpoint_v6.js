// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// ADR-0048 step 4 checkpoint statements (checkpoint bundle v6): an
// independent JavaScript re-derivation of `olympus_crypto::checkpoint_v6`.
//
//   statement  = snapshot_tree.rootStatement(shard_id, snapshot_root, size, signed_at_unix)
//   transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
//                       || lp(snapshot_root) || u64be(size))
//   smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
//                       || u64be(size) || lp(blake3_smt_root))
//   pq_message = BLAKE3("OLY:CHECKPOINT:PQ:V1" || lp("slh-dsa-sha2-256s") || key_id
//                       || statement || transition || smt_root)
//   anchor     = BLAKE3("OLY:CHECKPOINT_ANCHOR:V3" || pq_message || lp(signature))
//
// One SLH-DSA-SHA2-256s signature (FIPS 205 context "OLY:CHECKPOINT:PQ:V1")
// over pq_message covers all three digests; nothing else is signed. The
// trusted public key always comes from the caller's own pin, never from the
// artifact.
//
// Failures throw CheckpointV6Error whose `code` matches the producer crate's
// `CheckpointV6Error::code()`: `empty_checkpoint`, or `append:`, `record:` or
// `signature:` followed by the reason. Tree checks run before the signature.
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");
const tree = require("./snapshot_tree.js");

const utf8 = (s) => new TextEncoder().encode(s);
const TRANSITION_DOMAIN_V2 = utf8("OLY:SNAPSHOT:PERSIST:V2");
const SMT_ROOT_DOMAIN_V2 = utf8("OLY:SMT:ROOT:V2");
const ANCHOR_DOMAIN_V3 = utf8("OLY:CHECKPOINT_ANCHOR:V3");
const PQ_DOMAIN_V1 = utf8("OLY:CHECKPOINT:PQ:V1");
const PQ_KEY_DOMAIN_V1 = utf8("OLY:CHECKPOINT:PQ:KEY:V1");
const PQ_SUITE = "slh-dsa-sha2-256s";
const PUBLIC_KEY_LEN = 64;
const SIGNATURE_LEN = 29_792;

class CheckpointV6Error extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "CheckpointV6Error";
    this.code = code;
  }
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function lp(bytes) {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length, false);
  return concat(len, bytes);
}

function u64be(value) {
  const v = BigInt(value);
  if (v < 0n || v >= 1n << 64n) throw new RangeError(`not a u64: ${value}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

function hash32(value, name) {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new TypeError(`${name} must be a 32-byte Uint8Array`);
  }
  return value;
}

function equal(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function transitionMessage(shardId, priorRoot, snapshotRoot, size) {
  return blake3(
    concat(
      TRANSITION_DOMAIN_V2,
      lp(utf8(shardId)),
      lp(hash32(priorRoot, "priorRoot")),
      lp(hash32(snapshotRoot, "snapshotRoot")),
      u64be(size),
    ),
  );
}

function smtRootMessage(shardId, snapshotRoot, size, blake3SmtRoot) {
  return blake3(
    concat(
      SMT_ROOT_DOMAIN_V2,
      lp(utf8(shardId)),
      lp(hash32(snapshotRoot, "snapshotRoot")),
      u64be(size),
      lp(hash32(blake3SmtRoot, "blake3SmtRoot")),
    ),
  );
}

/**
 * The three digests a v6 checkpoint's signature covers. `cp` holds
 * `shardId`, `snapshotRoot`, `size`, `signedAtUnix`, `priorRoot` and
 * `blake3SmtRoot`; hashes are 32-byte Uint8Arrays, integers are numbers or
 * BigInts.
 */
function digests(cp) {
  return {
    statement: tree.rootStatement(cp.shardId, cp.snapshotRoot, cp.size, cp.signedAtUnix),
    transition: transitionMessage(cp.shardId, cp.priorRoot, cp.snapshotRoot, cp.size),
    smtRoot: smtRootMessage(cp.shardId, cp.snapshotRoot, cp.size, cp.blake3SmtRoot),
  };
}

function keyId(publicKey) {
  return blake3(concat(PQ_KEY_DOMAIN_V1, publicKey));
}

/** The 32-byte message the SLH-DSA signature signs. */
function pqMessage(signerKeyId, d) {
  return blake3(
    concat(
      PQ_DOMAIN_V1,
      lp(utf8(PQ_SUITE)),
      hash32(signerKeyId, "keyId"),
      hash32(d.statement, "statement"),
      hash32(d.transition, "transition"),
      hash32(d.smtRoot, "smtRoot"),
    ),
  );
}

/** External-anchor digest of a signed v6 checkpoint. */
function anchorHash(cp, signerKeyId, signature) {
  return blake3(concat(ANCHOR_DOMAIN_V3, pqMessage(signerKeyId, digests(cp)), lp(signature)));
}

// Same check order as `checkpoint_pq::verify_checkpoint_pq`: key length, key
// ID, signature length, then the FIPS 205 verification.
function checkSignature(cp, trustedPublicKey, signerKeyId, signature) {
  const fail = (code, message) => {
    throw new CheckpointV6Error(`signature:${code}`, message);
  };
  if (!(trustedPublicKey instanceof Uint8Array) || trustedPublicKey.length !== PUBLIC_KEY_LEN) {
    fail("malformed_public_key", `the pinned key must be ${PUBLIC_KEY_LEN} bytes`);
  }
  if (!equal(keyId(trustedPublicKey), hash32(signerKeyId, "keyId"))) {
    fail("key_id_mismatch", "the signature names a key other than the pinned one");
  }
  if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LEN) {
    fail("malformed_signature", `the signature must be ${SIGNATURE_LEN} bytes`);
  }
  // Compute the signed message outside the try: a digest-construction
  // failure (for example a negative signed_at_unix, which u64be refuses)
  // is a malformed checkpoint, not an invalid signature, and must not be
  // swallowed into `invalid_signature`. Only the verification itself is
  // mapped to a boolean verdict.
  const message = pqMessage(signerKeyId, digests(cp));
  let ok;
  try {
    ok = slh_dsa_sha2_256s.verify(signature, message, trustedPublicKey, {
      context: PQ_DOMAIN_V1,
    });
  } catch {
    ok = false;
  }
  if (!ok) fail("invalid_signature", "SLH-DSA-SHA2-256s verification failed");
}

function treeStep(prefix, run) {
  try {
    run();
  } catch (e) {
    if (e instanceof tree.SnapshotTreeError) {
      throw new CheckpointV6Error(`${prefix}:${e.code}`, e.message);
    }
    throw e;
  }
}

// Keep the size exact (number, BigInt or decimal string): Number(cp.size)
// rounds a u64 size before the tree checks see it. A size outside the u64
// domain (negative, or 2^64 and above) is a malformed checkpoint, refused
// with a RangeError the way the Rust verifier refuses it at u64 decode, never
// a tree verdict: `append:index_mismatch` and `record:size_too_large` are
// reserved for in-domain sizes. Any other value is passed through for the
// tree checks to refuse.
function exactSize(value) {
  const size =
    typeof value === "bigint" ||
    Number.isInteger(value) ||
    (typeof value === "string" && /^-?[0-9]+$/.test(value))
      ? BigInt(value)
      : value;
  if (typeof size === "bigint" && (size < 0n || size >= 1n << 64n)) {
    throw new RangeError(`checkpoint size is not a u64: ${value}`);
  }
  return size;
}

/**
 * Throw unless `appendLeaf` with its path turns `priorRoot` into
 * `snapshotRoot` at index `size - 1`, and the signature verifies under
 * `trustedPublicKey`.
 */
function verifyCheckpoint(
  cp,
  appendLeaf,
  siblings,
  bits,
  trustedPublicKey,
  signerKeyId,
  signature,
) {
  const size = exactSize(cp.size);
  if (size === 0n) throw new CheckpointV6Error("empty_checkpoint", "checkpoint covers no records");
  const index = typeof size === "bigint" ? size - 1n : size - 1;
  treeStep("append", () =>
    tree.verifyAppend(appendLeaf, siblings, bits, index, cp.size, cp.priorRoot, cp.snapshotRoot),
  );
  checkSignature(cp, trustedPublicKey, signerKeyId, signature);
}

/**
 * Throw unless `recordLeaf` sits at `index` under the signed `snapshotRoot`
 * and the signature verifies under `trustedPublicKey`.
 */
function verifyRecord(
  cp,
  recordLeaf,
  siblings,
  bits,
  index,
  trustedPublicKey,
  signerKeyId,
  signature,
) {
  exactSize(cp.size);
  treeStep("record", () =>
    tree.verifyInclusion(recordLeaf, siblings, bits, index, cp.size, cp.snapshotRoot),
  );
  checkSignature(cp, trustedPublicKey, signerKeyId, signature);
}

module.exports = {
  PQ_SUITE,
  PUBLIC_KEY_LEN,
  SIGNATURE_LEN,
  CheckpointV6Error,
  transitionMessage,
  smtRootMessage,
  digests,
  keyId,
  pqMessage,
  anchorHash,
  verifyCheckpoint,
  verifyRecord,
};
