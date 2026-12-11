// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// OLY:CHECKPOINT:QUORUM:V3 checkpoint co-signatures (ADR-0033 on ADR-0048
// step 4): an independent JavaScript re-derivation of
// `olympus_crypto::checkpoint_quorum`.
//
//   signed   = checkpoint_v6.pqMessage(origin_key_id, digests(checkpoint))
//   approval = BLAKE3("OLY:CHECKPOINT:QUORUM:V3" || signed || u32be(M) || u32be(N)
//                     || Σ over the sorted, deduplicated roster:
//                        lp("slh-dsa-sha2-256s") || lp(public_key))
//
// Each approval is one SLH-DSA-SHA2-256s signature over `approval`, with the
// domain as the FIPS 205 context, by a roster member named by its checkpoint
// key ID (checkpoint_v6.keyId). `signed` is the origin's own checkpoint
// message, so an approval is never a checkpoint signature and vice versa.
//
// The threshold and roster must come from the caller's pin, never from the
// approvals. `2 <= M <= N` and `N >= 2` (after deduplication) are enforced:
// a violation throws CheckpointQuorumV3Error with the producer's code
// (`roster_too_small` or `threshold_out_of_range`). Malformed or invalid
// approvals are not counted rather than thrown, as in the producer.
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");
const v6 = require("./checkpoint_v6.js");

const QUORUM_DOMAIN_V3 = new TextEncoder().encode("OLY:CHECKPOINT:QUORUM:V3");
const SUITE = new TextEncoder().encode(v6.PQ_SUITE);

class CheckpointQuorumV3Error extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "CheckpointQuorumV3Error";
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

function u32be(n) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

function lp(bytes) {
  return concat(u32be(bytes.length), bytes);
}

function equal(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

const toHex = (bytes) => Buffer.from(bytes).toString("hex");

/** Sorted (bytewise), deduplicated roster; every key must be 64 bytes. */
function canonicalRoster(roster) {
  for (const key of roster) {
    if (!(key instanceof Uint8Array) || key.length !== v6.PUBLIC_KEY_LEN) {
      throw new TypeError(`roster keys must be ${v6.PUBLIC_KEY_LEN}-byte Uint8Arrays`);
    }
  }
  const unique = new Map(roster.map((key) => [toHex(key), key]));
  return [...unique.keys()].sort().map((h) => unique.get(h));
}

// Same order as the producer's `check_bounds`: roster size, then threshold.
function checkBounds(threshold, rosterSize) {
  if (rosterSize < 2) {
    throw new CheckpointQuorumV3Error(
      "roster_too_small",
      `checkpoint quorum roster needs at least two distinct members, got ${rosterSize}`,
    );
  }
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > rosterSize) {
    throw new CheckpointQuorumV3Error(
      "threshold_out_of_range",
      `checkpoint quorum threshold ${threshold} is outside 2..=${rosterSize}`,
    );
  }
}

/**
 * The 32-byte approval message. `cp` is a checkpoint as checkpoint_v6.digests
 * takes it; `originKeyId` is the checkpoint signer's 32-byte key ID.
 */
function quorumV3Message(cp, originKeyId, threshold, roster) {
  const members = canonicalRoster(roster);
  checkBounds(threshold, members.length);
  const signed = v6.pqMessage(originKeyId, v6.digests(cp));
  const entries = members.map((key) => concat(lp(SUITE), lp(key)));
  return blake3(
    concat(QUORUM_DOMAIN_V3, signed, u32be(threshold), u32be(members.length), ...entries),
  );
}

function approvalVerifies(member, message, signature) {
  if (!(signature instanceof Uint8Array) || signature.length !== v6.SIGNATURE_LEN) return false;
  try {
    return slh_dsa_sha2_256s.verify(signature, message, member, { context: QUORUM_DOMAIN_V3 });
  } catch {
    return false;
  }
}

/**
 * Count distinct roster members whose approval verifies. `approvals` is a
 * list of `{ keyId, signature }` (Uint8Arrays). Returns
 * `{ validApprovals, threshold, rosterSize, satisfied }`.
 */
function verifyQuorumV3(cp, originKeyId, threshold, roster, approvals) {
  const message = quorumV3Message(cp, originKeyId, threshold, roster);
  const members = canonicalRoster(roster);
  const ids = members.map((key) => v6.keyId(key));
  const counted = new Set();
  for (const { keyId, signature } of approvals) {
    const at = ids.findIndex((id) => keyId instanceof Uint8Array && equal(id, keyId));
    if (at < 0) continue;
    const hex = toHex(members[at]);
    if (counted.has(hex)) continue;
    if (approvalVerifies(members[at], message, signature)) counted.add(hex);
  }
  return {
    validApprovals: counted.size,
    threshold,
    rosterSize: members.length,
    satisfied: counted.size >= threshold,
  };
}

module.exports = {
  QUORUM_DOMAIN_V3,
  CheckpointQuorumV3Error,
  quorumV3Message,
  verifyQuorumV3,
};
