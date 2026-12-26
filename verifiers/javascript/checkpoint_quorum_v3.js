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
// approvals. `2 <= M <= N <= 16` and `N >= 2` (after deduplication) are
// enforced: a violation throws CheckpointQuorumV3Error with the producer's
// code. More approvals than roster members is refused before any signature
// is checked. Each member gets one attempt, the origin is attempted first,
// then trusted non-origin members, then the rest, and verification stops
// at the threshold, reporting duplicates and the unexamined remainder.
// Malformed or invalid approvals are not counted rather than thrown, as in
// the producer.
//
// Counting is not acceptance: verifyQuorumV3 (offline, roster a subset of
// trusted + origin) and verifyQuorumV3Federation (roster exactly the pin)
// require an explicit non-empty trusted-witness set, the origin on the
// roster with a counted approval, and a counted non-origin trusted
// witness. The bare count is countQuorumV3ApprovalsUnanchored, named
// non-authoritative.
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");
const { bytesToHex } = require("@noble/hashes/utils.js");
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");
const v6 = require("./checkpoint_v6.js");

const QUORUM_DOMAIN_V3 = new TextEncoder().encode("OLY:CHECKPOINT:QUORUM:V3");
const SUITE = new TextEncoder().encode(v6.PQ_SUITE);
const MAX_ROSTER = 16;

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

const toHex = (bytes) => bytesToHex(bytes);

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
  if (rosterSize > MAX_ROSTER) {
    throw new CheckpointQuorumV3Error(
      "roster_too_large",
      `checkpoint quorum roster has ${rosterSize} distinct members, over the maximum of ${MAX_ROSTER}`,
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

// Counting core: origin first, then trusted non-origin members, then the
// rest, so early exit at the threshold never skips an anchor-relevant
// approval. `trusted` is empty only on the unanchored counting path.
function countApprovals(cp, originKeyId, threshold, roster, approvals, trusted) {
  const members = canonicalRoster(roster);
  checkBounds(threshold, members.length);
  if (approvals.length > members.length) {
    throw new CheckpointQuorumV3Error(
      "too_many_approvals",
      `checkpoint quorum presents ${approvals.length} approvals for a roster of ${members.length}`,
    );
  }
  const message = quorumV3Message(cp, originKeyId, threshold, members);
  const ids = members.map((key) => v6.keyId(key));
  const memberAt = (a) =>
    ids.findIndex((id) => a.keyId instanceof Uint8Array && equal(id, a.keyId));
  const trustedHex = new Set(trusted.map(toHex));
  const group = (a) => {
    if (a.keyId instanceof Uint8Array && equal(a.keyId, originKeyId)) return 0;
    const at = memberAt(a);
    return at >= 0 && trustedHex.has(toHex(members[at])) ? 1 : 2;
  };
  const ordered = approvals
    .map((a, i) => [group(a), i, a])
    .sort((x, y) => x[0] - y[0] || x[1] - y[1])
    .map(([, , a]) => a);
  const attempted = new Set();
  const counted = new Set();
  let duplicateApprovals = 0;
  let notChecked = 0;
  for (let index = 0; index < ordered.length; index += 1) {
    if (counted.size >= threshold) {
      notChecked = ordered.length - index;
      break;
    }
    const at = memberAt(ordered[index]);
    if (at < 0) continue;
    const hex = toHex(members[at]);
    if (attempted.has(hex)) {
      duplicateApprovals += 1;
      continue;
    }
    attempted.add(hex);
    if (approvalVerifies(members[at], message, ordered[index].signature)) counted.add(hex);
  }
  return { members, counted, duplicateApprovals, notChecked };
}

/**
 * Count distinct roster approvals WITHOUT any witness-anchor check. Not a
 * verdict; never accept a checkpoint as witnessed on it. Returns
 * `{ validApprovals, threshold, rosterSize, duplicateApprovals,
 * notChecked, thresholdMet }`.
 */
function countQuorumV3ApprovalsUnanchored(cp, originKeyId, threshold, roster, approvals) {
  const { members, counted, duplicateApprovals, notChecked } = countApprovals(
    cp,
    originKeyId,
    threshold,
    roster,
    approvals,
    [],
  );
  return {
    validApprovals: counted.size,
    threshold,
    rosterSize: members.length,
    duplicateApprovals,
    notChecked,
    thresholdMet: counted.size >= threshold,
  };
}

function anchoredOutcome(
  cp,
  originKeyId,
  threshold,
  roster,
  approvals,
  trustedWitnesses,
  rosterRejection,
) {
  if (!trustedWitnesses || trustedWitnesses.length === 0) {
    throw new CheckpointQuorumV3Error(
      "empty_trusted_witness_set",
      "checkpoint quorum verification requires a non-empty trusted-witness set",
    );
  }
  const trusted = canonicalRoster(trustedWitnesses);
  const { members, counted, duplicateApprovals, notChecked } = countApprovals(
    cp,
    originKeyId,
    threshold,
    roster,
    approvals,
    trusted,
  );
  const originMember = members.find((key) => equal(v6.keyId(key), originKeyId));
  const originApproved = originMember !== undefined && counted.has(toHex(originMember));
  const trustedHex = new Set(trusted.map(toHex));
  const trustedCounted = [...counted].filter(
    (hex) => hex !== (originMember && toHex(originMember)) && trustedHex.has(hex),
  ).length;
  let rejection = null;
  if (originMember === undefined) rejection = "origin_not_on_roster";
  else if (rosterRejection) rejection = rosterRejection;
  else if (!originApproved) rejection = "origin_approval_missing";
  else if (trustedCounted === 0) rejection = "no_trusted_witness_counted";
  const thresholdMet = counted.size >= threshold;
  const anchored = rejection === null;
  return {
    validApprovals: counted.size,
    threshold,
    rosterSize: members.length,
    duplicateApprovals,
    notChecked,
    thresholdMet,
    originApproved,
    trustedCounted,
    anchored,
    accepts: thresholdMet && anchored,
    rejection,
  };
}

/**
 * Verify offline: explicit non-empty trusted-witness set, origin on the
 * roster with a counted approval, a counted non-origin trusted witness,
 * and every non-origin roster member trusted — a grafted roster counts
 * but does not anchor. `accepts` is the only accepting judgement.
 */
function verifyQuorumV3(cp, originKeyId, threshold, roster, approvals, trustedWitnesses) {
  const trusted = trustedWitnesses ? canonicalRoster(trustedWitnesses) : [];
  const trustedHex = new Set(trusted.map(toHex));
  const subset = canonicalRoster(roster).every(
    (key) => equal(v6.keyId(key), originKeyId) || trustedHex.has(toHex(key)),
  );
  return anchoredOutcome(
    cp,
    originKeyId,
    threshold,
    roster,
    approvals,
    trustedWitnesses,
    subset ? null : "roster_not_subset_of_trusted",
  );
}

/** Verify for federation: roster must exactly match `pinnedRoster`. */
function verifyQuorumV3Federation(
  cp,
  originKeyId,
  threshold,
  roster,
  approvals,
  trustedWitnesses,
  pinnedRoster,
) {
  const exact =
    canonicalRoster(roster).map(toHex).join() === canonicalRoster(pinnedRoster).map(toHex).join();
  return anchoredOutcome(
    cp,
    originKeyId,
    threshold,
    roster,
    approvals,
    trustedWitnesses,
    exact ? null : "roster_pin_mismatch",
  );
}

module.exports = {
  QUORUM_DOMAIN_V3,
  MAX_ROSTER,
  CheckpointQuorumV3Error,
  quorumV3Message,
  countQuorumV3ApprovalsUnanchored,
  verifyQuorumV3,
  verifyQuorumV3Federation,
};
