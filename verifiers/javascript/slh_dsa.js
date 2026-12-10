// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

const { blake3 } = require("@noble/hashes/blake3.js");
const { concatBytes } = require("@noble/hashes/utils.js");
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");

const encoder = new TextEncoder();
const checkpointContext = encoder.encode("OLY:CHECKPOINT:PQ:V1");
const checkpointKeyDomain = encoder.encode("OLY:CHECKPOINT:PQ:KEY:V1");
const checkpointSuite = encoder.encode("slh-dsa-sha2-256s");

/**
 * Verify a pure FIPS 205 SLH-DSA-SHA2-256s signature against a trusted public key.
 * For a hybrid envelope this checks only the SLH-DSA leg. The caller supplies
 * the expected message and protocol context and verifies the Ed25519 leg.
 */
function verifySlhDsaSha2_256s(publicKey, message, signature, context) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 64) {
    throw new TypeError("SLH-DSA-SHA2-256s public key must be 64 bytes");
  }
  if (!(message instanceof Uint8Array)) {
    throw new TypeError("SLH-DSA message must be bytes");
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 29_792) {
    throw new TypeError("SLH-DSA-SHA2-256s signature must be 29792 bytes");
  }
  if (!(context instanceof Uint8Array) || context.length > 255) {
    throw new TypeError("SLH-DSA context must be at most 255 bytes");
  }
  return slh_dsa_sha2_256s.verify(signature, message, publicKey, { context });
}

/**
 * Verify the SLH-DSA leg of a checkpoint under an independently trusted key.
 * The caller reconstructs the unreduced digests and verifies the BJJ legs.
 */
function verifyCheckpointPq(trustedKey, { statement, transition, smtRoot }, keyId, signature) {
  if (!(trustedKey instanceof Uint8Array) || trustedKey.length !== 64) {
    throw new TypeError("SLH-DSA-SHA2-256s public key must be 64 bytes");
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 29_792) {
    throw new TypeError("SLH-DSA-SHA2-256s signature must be 29792 bytes");
  }
  for (const value of [statement, transition, smtRoot, keyId]) {
    if (!(value instanceof Uint8Array) || value.length !== 32) {
      throw new TypeError("Checkpoint digests and key ID must be 32 bytes");
    }
  }
  const expectedKeyId = blake3(concatBytes(checkpointKeyDomain, trustedKey));
  if (!expectedKeyId.every((byte, index) => keyId[index] === byte)) return false;

  const message = blake3(
    concatBytes(
      checkpointContext,
      Uint8Array.of(0, 0, 0, checkpointSuite.length),
      checkpointSuite,
      expectedKeyId,
      statement,
      transition,
      smtRoot,
    ),
  );
  return verifySlhDsaSha2_256s(trustedKey, message, signature, checkpointContext);
}

const sbtKeyDomain = encoder.encode("OLY:SBT:PQ:KEY:V1");
const sbtIssueContext = encoder.encode("OLY:SBT:PQ:ISSUE:V1");
const sbtRevokeContext = encoder.encode("OLY:SBT:PQ:REVOKE:V1");
const sbtQuorumContext = encoder.encode("OLY:SBT:QUORUM:V3");

function u32be(n) {
  return Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

function lp(bytes) {
  return concatBytes(u32be(bytes.length), bytes);
}

function i64be(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, BigInt(value));
  return out;
}

function requireBytes(value, length, what) {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new TypeError(`${what} must be ${length} bytes`);
  }
}

function bytesEqual(a, b) {
  return a.length === b.length && a.every((byte, index) => b[index] === byte);
}

/** BLAKE3("OLY:SBT:PQ:KEY:V1" || public key): the key ID a credential names. */
function sbtPqKeyId(publicKey) {
  requireBytes(publicKey, 64, "SLH-DSA-SHA2-256s public key");
  return blake3(concatBytes(sbtKeyDomain, publicKey));
}

/** The ADR-0048 step 3 issuer-signature digest over a raw 32-byte commit_id. */
function sbtPqIssueMessage(keyId, commitId) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(commitId, 32, "commit_id");
  return blake3(concatBytes(sbtIssueContext, lp(checkpointSuite), keyId, commitId));
}

/** The revocation-signature digest; `revokedAtUnix` is a signed 64-bit integer. */
function sbtPqRevokeMessage(keyId, commitId, revokedAtUnix) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(commitId, 32, "commit_id");
  return blake3(
    concatBytes(sbtRevokeContext, lp(checkpointSuite), keyId, commitId, i64be(revokedAtUnix)),
  );
}

function verifySbtLeg(trustedKey, keyId, signature, message, context) {
  requireBytes(signature, 29_792, "SLH-DSA-SHA2-256s signature");
  if (!bytesEqual(sbtPqKeyId(trustedKey), keyId)) return false;
  return verifySlhDsaSha2_256s(trustedKey, message, signature, context);
}

/** Verify a credential's SLH-DSA issuer signature under an independently pinned key. */
function verifySbtIssuePq(trustedKey, commitId, keyId, signature) {
  requireBytes(keyId, 32, "Key ID");
  return verifySbtLeg(
    trustedKey,
    keyId,
    signature,
    sbtPqIssueMessage(keyId, commitId),
    sbtIssueContext,
  );
}

/** Verify a credential's SLH-DSA revocation signature under an independently pinned key. */
function verifySbtRevokePq(trustedKey, commitId, revokedAtUnix, keyId, signature) {
  requireBytes(keyId, 32, "Key ID");
  return verifySbtLeg(
    trustedKey,
    keyId,
    signature,
    sbtPqRevokeMessage(keyId, commitId, revokedAtUnix),
    sbtRevokeContext,
  );
}

function canonicalRoster(roster) {
  for (const key of roster) requireBytes(key, 64, "Roster key");
  const unique = new Map(roster.map((key) => [Buffer.from(key).toString("hex"), key]));
  return [...unique.keys()].sort().map((hex) => unique.get(hex));
}

/**
 * The OLY:SBT:QUORUM:V3 approval message (ADR-0048 Quorum approvals). The
 * roster is deduplicated and sorted; a threshold outside 2..=N or a roster of
 * fewer than two distinct keys throws, as the producer refuses it.
 */
function sbtQuorumV3Message(claimId, threshold, roster) {
  requireBytes(claimId, 32, "claim_id");
  const members = canonicalRoster(roster);
  if (members.length < 2) throw new RangeError("SBT quorum roster needs two distinct members");
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > members.length) {
    throw new RangeError(`SBT quorum threshold ${threshold} is outside 2..=${members.length}`);
  }
  const entries = members.map((key) => concatBytes(lp(checkpointSuite), lp(key)));
  return blake3(
    concatBytes(sbtQuorumContext, lp(claimId), u32be(threshold), u32be(members.length), ...entries),
  );
}

/**
 * Count distinct roster members whose approval verifies. `threshold` and
 * `roster` must come from the pinned credential, never from the approvals.
 * Returns `{ validApprovals, rosterSize, satisfied }`.
 */
function verifySbtQuorumV3(claimId, threshold, roster, approvals) {
  const message = sbtQuorumV3Message(claimId, threshold, roster);
  const members = canonicalRoster(roster);
  const counted = new Set();
  for (const { keyId, signature } of approvals) {
    const member = members.find((key) => bytesEqual(sbtPqKeyId(key), keyId));
    if (!member) continue;
    const hex = Buffer.from(member).toString("hex");
    if (counted.has(hex)) continue;
    if (signature.length !== 29_792) continue;
    if (verifySlhDsaSha2_256s(member, message, signature, sbtQuorumContext)) counted.add(hex);
  }
  return {
    validApprovals: counted.size,
    rosterSize: members.length,
    satisfied: counted.size >= threshold,
  };
}

module.exports = {
  verifySlhDsaSha2_256s,
  verifyCheckpointPq,
  sbtPqKeyId,
  sbtPqIssueMessage,
  sbtPqRevokeMessage,
  verifySbtIssuePq,
  verifySbtRevokePq,
  sbtQuorumV3Message,
  verifySbtQuorumV3,
};
