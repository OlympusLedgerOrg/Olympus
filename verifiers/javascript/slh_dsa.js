// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

const { blake3 } = require("@noble/hashes/blake3.js");
const { concatBytes } = require("@noble/hashes/utils.js");
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");

const encoder = new TextEncoder();
const {
  shardRecordKey,
  verifySmtInclusionAgainstShardRoot,
  verifySmtNonInclusionAgainstShardRoot,
} = require("./verifier.js");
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
 * The caller reconstructs the unreduced digests.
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
const sbtIssueContext = encoder.encode("OLY:SBT:PQ:ISSUE:V2");
const sbtRevokeContext = encoder.encode("OLY:SBT:PQ:REVOKE:V2");
const sbtQuorumContext = encoder.encode("OLY:SBT:QUORUM:V3");
/** Largest SBT quorum roster (distinct members) accepted; bounds bundle size. */
const SBT_QUORUM_V3_MAX_ROSTER = 10;

function u32be(n) {
  return Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

function lp(bytes) {
  return concatBytes(u32be(bytes.length), bytes);
}

// DataView's BigInt setters wrap modulo 2^64, so a value outside the
// field's range would encode as a different statement. Reject instead:
// numbers must be safe integers and bigints must fit the field.
function checkedBigInt(value, min, max, what) {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RangeError(`${what} must be a safe integer`);
    }
  } else if (typeof value !== "bigint") {
    throw new TypeError(`${what} must be an integer`);
  }
  const big = BigInt(value);
  if (big < min || big > max) {
    throw new RangeError(`${what} is out of range`);
  }
  return big;
}

const I64_MIN = -(2n ** 63n);
const I64_MAX = 2n ** 63n - 1n;
const U64_MAX = 2n ** 64n - 1n;

function i64be(value, what = "timestamp") {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, checkedBigInt(value, I64_MIN, I64_MAX, what));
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

/**
 * The quorum-policy tail the V2 issue/revoke statements bind (audit M8):
 * `u8(quorum_required) || u32be(threshold_or_0) || u32be(roster_size) ||
 * Σ lp(suite) || lp(public_key)` over the canonical roster. The policy
 * must be stated explicitly — `{ quorumRequired: false }` or
 * `{ quorumRequired: true, threshold, roster }` — never defaulted, so a
 * caller cannot silently verify a quorum credential as non-quorum (the
 * downgrade a database write nulling the quorum columns attempted).
 * Out-of-bounds required policies throw, as the producer refuses them.
 */
function sbtQuorumPolicyTail(policy) {
  if (!policy || typeof policy.quorumRequired !== "boolean") {
    throw new TypeError(
      "quorum policy must be stated explicitly: { quorumRequired: false } or " +
        "{ quorumRequired: true, threshold, roster }",
    );
  }
  if (!policy.quorumRequired) {
    return concatBytes(Uint8Array.of(0), u32be(0), u32be(0));
  }
  const members = canonicalRoster(policy.roster);
  if (members.length < 2) throw new RangeError("SBT quorum roster needs two distinct members");
  if (members.length > SBT_QUORUM_V3_MAX_ROSTER) {
    throw new RangeError(
      `SBT quorum roster has ${members.length} distinct members, over the maximum of ${SBT_QUORUM_V3_MAX_ROSTER}`,
    );
  }
  if (
    !Number.isInteger(policy.threshold) ||
    policy.threshold < 2 ||
    policy.threshold > members.length
  ) {
    throw new RangeError(
      `SBT quorum threshold ${policy.threshold} is outside 2..=${members.length}`,
    );
  }
  const entries = members.map((key) => concatBytes(lp(checkpointSuite), lp(key)));
  return concatBytes(Uint8Array.of(1), u32be(policy.threshold), u32be(members.length), ...entries);
}

/** The V2 issuer-signature digest over commit_id and the quorum policy. */
function sbtPqIssueMessage(keyId, commitId, policy) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(commitId, 32, "commit_id");
  return blake3(
    concatBytes(sbtIssueContext, lp(checkpointSuite), keyId, commitId, sbtQuorumPolicyTail(policy)),
  );
}

/** The V2 revocation digest; `revokedAtUnix` is a signed 64-bit integer. */
function sbtPqRevokeMessage(keyId, commitId, revokedAtUnix, policy) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(commitId, 32, "commit_id");
  return blake3(
    concatBytes(
      sbtRevokeContext,
      lp(checkpointSuite),
      keyId,
      commitId,
      i64be(revokedAtUnix, "revoked_at_unix"),
      sbtQuorumPolicyTail(policy),
    ),
  );
}

function verifySbtLeg(trustedKey, keyId, signature, message, context) {
  requireBytes(signature, 29_792, "SLH-DSA-SHA2-256s signature");
  if (!bytesEqual(sbtPqKeyId(trustedKey), keyId)) return false;
  return verifySlhDsaSha2_256s(trustedKey, message, signature, context);
}

/**
 * Verify a credential's SLH-DSA issuer signature under an independently
 * pinned key, over the quorum policy reconstructed from the credential.
 */
function verifySbtIssuePq(trustedKey, commitId, policy, keyId, signature) {
  requireBytes(keyId, 32, "Key ID");
  return verifySbtLeg(
    trustedKey,
    keyId,
    signature,
    sbtPqIssueMessage(keyId, commitId, policy),
    sbtIssueContext,
  );
}

/** Verify a revocation signature under a pinned key, over the same policy. */
function verifySbtRevokePq(trustedKey, commitId, revokedAtUnix, policy, keyId, signature) {
  requireBytes(keyId, 32, "Key ID");
  return verifySbtLeg(
    trustedKey,
    keyId,
    signature,
    sbtPqRevokeMessage(keyId, commitId, revokedAtUnix, policy),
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
 * roster is deduplicated and sorted; a threshold outside 2..=N, a roster of
 * fewer than two distinct keys, or a roster over the cap of
 * SBT_QUORUM_V3_MAX_ROSTER distinct keys throws, as the producer refuses it.
 */
function sbtQuorumV3Message(claimId, threshold, roster) {
  requireBytes(claimId, 32, "claim_id");
  const members = canonicalRoster(roster);
  if (members.length < 2) throw new RangeError("SBT quorum roster needs two distinct members");
  if (members.length > SBT_QUORUM_V3_MAX_ROSTER) {
    throw new RangeError(
      `SBT quorum roster has ${members.length} distinct members, over the maximum of ${SBT_QUORUM_V3_MAX_ROSTER}`,
    );
  }
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > members.length) {
    throw new RangeError(`SBT quorum threshold ${threshold} is outside 2..=${members.length}`);
  }
  const entries = members.map((key) => concatBytes(lp(checkpointSuite), lp(key)));
  return blake3(
    concatBytes(sbtQuorumContext, lp(claimId), u32be(threshold), u32be(members.length), ...entries),
  );
}

/**
 * Count distinct roster members whose approval verifies, returning the
 * counted members. Internal: a bare count is not a verdict, because a
 * grafted roster can meet threshold with no trusted issuer behind it.
 * More approvals presented than roster members throws before any
 * signature is checked.
 */
function countSbtQuorumV3Approvals(claimId, threshold, roster, approvals) {
  const message = sbtQuorumV3Message(claimId, threshold, roster);
  const members = canonicalRoster(roster);
  if (approvals.length > members.length) {
    throw new RangeError(
      `SBT quorum presents ${approvals.length} approvals for a roster of ${members.length}`,
    );
  }
  const counted = new Map();
  for (const { keyId, signature } of approvals) {
    const member = members.find((key) => bytesEqual(sbtPqKeyId(key), keyId));
    if (!member) continue;
    const hex = Buffer.from(member).toString("hex");
    if (counted.has(hex)) continue;
    if (signature.length !== 29_792) continue;
    if (verifySlhDsaSha2_256s(member, message, signature, sbtQuorumContext)) {
      counted.set(hex, member);
    }
  }
  return { counted: [...counted.values()], rosterSize: members.length };
}

/**
 * Verify a quorum credential: count distinct roster approvals and require
 * the issuer anchor. `threshold` and `roster` must come from the pinned
 * credential, never from the approvals. `trustedIssuers` is the caller's
 * independently pinned set of public keys trusted to issue (already role-
 * and time-filtered by the caller); it is required and must be non-empty —
 * an absent trust set throws rather than reporting an unanchored count a
 * caller might accept. Returns `{ validApprovals, rosterSize, satisfied,
 * issuerAnchored, accepted }`; accept only when `accepted` is true.
 */
function verifySbtQuorumV3(claimId, threshold, roster, approvals, trustedIssuers) {
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError("SBT quorum verification requires a non-empty trusted-issuer set");
  }
  for (const key of trustedIssuers) requireBytes(key, 64, "Trusted issuer key");
  const { counted, rosterSize } = countSbtQuorumV3Approvals(claimId, threshold, roster, approvals);
  const issuerAnchored = counted.some((member) =>
    trustedIssuers.some((key) => bytesEqual(key, member)),
  );
  const satisfied = counted.length >= threshold;
  return {
    validApprovals: counted.length,
    rosterSize,
    satisfied,
    issuerAnchored,
    accepted: satisfied && issuerAnchored,
  };
}

const revocationEpochContext = encoder.encode("OLY:SBT:REVOCATION-EPOCH:V1");
/** SMT shard holding the revoked set (ADR-0052); part of the format. */
const REVOCATION_SHARD_ID = "sbt-revocations";
const REVOCATION_LEAF_PARSER_ID = "olympus-revocation-epoch-v1";
const REVOCATION_LEAF_PARSER_VERSION = "v1";
const REVOCATION_LEAF_MODEL_HASH = "none";

function u64be(value, what) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, checkedBigInt(value, 0n, U64_MAX, what));
  return out;
}

/**
 * The ADR-0052 revocation-epoch statement digest:
 * BLAKE3(domain || lp(suite) || key_id || u64be(epoch) || prev_epoch_digest
 *        || set_root || u64be(revoked_count) || i64be(issued_at_unix)).
 */
function sbtRevocationEpochMessage(keyId, epoch) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(epoch.prevEpochDigest, 32, "prev_epoch_digest");
  requireBytes(epoch.setRoot, 32, "set_root");
  return blake3(
    concatBytes(
      revocationEpochContext,
      lp(checkpointSuite),
      keyId,
      u64be(epoch.epoch, "epoch"),
      epoch.prevEpochDigest,
      epoch.setRoot,
      u64be(epoch.revokedCount, "revoked_count"),
      i64be(epoch.issuedAtUnix, "issued_at_unix"),
    ),
  );
}

/**
 * Judge a credential against a signed revocation epoch (ADR-0052).
 * `trustedKey` is the caller's pinned authority key; `pin` is the newest
 * { epoch, epochDigest } the caller has retained, or null. Returns
 * { verdict, epoch, setRoot, reason } where verdict is
 * "NOT_REVOKED_AS_OF" | "REVOKED" | "UNANCHORED" | "MALFORMED" — never
 * plain VALID. Missing epoch/proof is UNANCHORED; rollback below the pin
 * and equivocation at the pin refuse by name.
 */
function judgeSbtRevocation(trustedKey, commitId, epoch, keyId, signature, pin, proof) {
  requireBytes(commitId, 32, "commit_id");
  const unanchored = (reason) => ({ verdict: "UNANCHORED", epoch: null, setRoot: null, reason });
  const malformed = (reason) => ({ verdict: "MALFORMED", epoch: null, setRoot: null, reason });
  if (!epoch || !signature) return unanchored("revocation_epoch_missing");
  requireBytes(keyId, 32, "Key ID");
  const digest = sbtRevocationEpochMessage(keyId, epoch);
  if (!verifySbtLeg(trustedKey, keyId, signature, digest, revocationEpochContext)) {
    return malformed("revocation_epoch_signature_invalid");
  }
  if (pin) {
    if (BigInt(epoch.epoch) < BigInt(pin.epoch)) {
      return unanchored("revocation_epoch_rollback_below_pin");
    }
    if (BigInt(epoch.epoch) === BigInt(pin.epoch) && !bytesEqual(digest, pin.epochDigest)) {
      return malformed("revocation_epoch_equivocation_at_pin");
    }
  }
  if (!proof) return unanchored("revocation_absence_proof_missing");
  const expectedKey = shardRecordKey(REVOCATION_SHARD_ID, commitId);
  if (!proof.key || !bytesEqual(proof.key, expectedKey)) {
    return malformed("revocation_proof_for_other_credential");
  }
  if (proof.kind === "existence") {
    if (
      proof.shardId !== REVOCATION_SHARD_ID ||
      proof.parserId !== REVOCATION_LEAF_PARSER_ID ||
      proof.canonicalParserVersion !== REVOCATION_LEAF_PARSER_VERSION ||
      proof.modelHash !== REVOCATION_LEAF_MODEL_HASH
    ) {
      return malformed("revocation_proof_malformed");
    }
    if (!verifySmtInclusionAgainstShardRoot(proof, REVOCATION_SHARD_ID, epoch.setRoot)) {
      return malformed("revocation_proof_root_mismatch");
    }
    return { verdict: "REVOKED", epoch: epoch.epoch, setRoot: epoch.setRoot, reason: null };
  }
  if (proof.kind === "non_existence") {
    if (!verifySmtNonInclusionAgainstShardRoot(proof, REVOCATION_SHARD_ID, epoch.setRoot)) {
      return malformed("revocation_proof_root_mismatch");
    }
    return {
      verdict: "NOT_REVOKED_AS_OF",
      epoch: epoch.epoch,
      setRoot: epoch.setRoot,
      reason: null,
    };
  }
  return malformed("revocation_proof_malformed");
}

const ARCHIVE_ENTRY_SCHEMA_V1 = "olympus-revocation-epoch-archive-entry/v1";
const MAX_ARCHIVE_ANCESTRY = 32;
const EPOCH_FIELDS = [
  "epoch",
  "prevEpochDigest",
  "setRoot",
  "revokedCount",
  "issuedAtUnix",
  "keyId",
  "signature",
  "epochDigest",
];

function archiveFail(reason) {
  throw new Error(reason);
}

function archiveDecimal(value, min, max, what) {
  if (typeof value !== "string" || !/^-?(0|[1-9][0-9]*)$/.test(value)) {
    archiveFail(`revocation_epoch_archive_entry_malformed: ${what}`);
  }
  const parsed = BigInt(value);
  if (parsed < min || parsed > max) {
    archiveFail(`revocation_epoch_archive_entry_malformed: ${what}`);
  }
  return parsed;
}

function archiveHex(value, bytes, what) {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-f]+$/.test(value)) {
    archiveFail(`revocation_epoch_archive_entry_malformed: ${what}`);
  }
  const out = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function archiveStatement(wire, what) {
  if (!wire || typeof wire !== "object" || Array.isArray(wire)) {
    archiveFail(`revocation_epoch_archive_entry_malformed: ${what}`);
  }
  for (const field of Object.keys(wire)) {
    if (
      !EPOCH_FIELDS.includes(field) &&
      !(what === "head" && ["schema", "ancestry"].includes(field))
    ) {
      archiveFail(`revocation_epoch_archive_entry_malformed: unknown field ${field}`);
    }
  }
  for (const field of EPOCH_FIELDS) {
    if (!(field in wire)) {
      archiveFail(`revocation_epoch_archive_entry_malformed: missing ${field}`);
    }
  }
  return {
    epoch: archiveDecimal(wire.epoch, 0n, U64_MAX, `${what} epoch`),
    prevEpochDigest: archiveHex(wire.prevEpochDigest, 32, `${what} prevEpochDigest`),
    setRoot: archiveHex(wire.setRoot, 32, `${what} setRoot`),
    revokedCount: archiveDecimal(wire.revokedCount, 0n, U64_MAX, `${what} revokedCount`),
    issuedAtUnix: archiveDecimal(wire.issuedAtUnix, I64_MIN, I64_MAX, `${what} issuedAtUnix`),
    keyId: archiveHex(wire.keyId, 32, `${what} keyId`),
    signature: archiveHex(wire.signature, 29_792, `${what} signature`),
    epochDigest: archiveHex(wire.epochDigest, 32, `${what} epochDigest`),
  };
}

/**
 * Verify one published revocation-epoch archive entry (ADR-0052) under the
 * caller's pinned key and return the { epoch, epochDigest } pin it earns
 * for judgeSbtRevocation. Every ancestry and head signature verifies and
 * every stated digest recomputes before any pin is returned; with an
 * `anchor` pin ({ epoch, epochDigest }) ancestry must be exactly the
 * epochs strictly between anchor and head. Throws an Error naming the
 * refusal reason. Takes the parsed JSON object; duplicate-key rejection
 * is the strict text parser's job (the Rust CLI), not this mirror's.
 */
function revocationEpochPinFromArchiveEntry(trustedKey, entry, anchor = null) {
  requireBytes(trustedKey, 64, "SLH-DSA-SHA2-256s public key");
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    archiveFail("revocation_epoch_archive_entry_malformed: entry");
  }
  if (entry.schema !== ARCHIVE_ENTRY_SCHEMA_V1) {
    archiveFail("revocation_epoch_archive_entry_schema_unsupported");
  }
  if (!Array.isArray(entry.ancestry)) {
    archiveFail("revocation_epoch_archive_entry_malformed: ancestry");
  }
  if (entry.ancestry.length > MAX_ARCHIVE_ANCESTRY) {
    archiveFail("revocation_epoch_archive_ancestry_too_large");
  }
  const chain = entry.ancestry.map((wire, i) => archiveStatement(wire, `ancestry[${i}]`));
  chain.push(archiveStatement(entry, "head"));
  for (const statement of chain) {
    const digest = sbtRevocationEpochMessage(statement.keyId, statement);
    if (!bytesEqual(digest, statement.epochDigest)) {
      archiveFail("revocation_epoch_digest_mismatch");
    }
    if (
      !verifySbtLeg(
        trustedKey,
        statement.keyId,
        statement.signature,
        digest,
        revocationEpochContext,
      )
    ) {
      archiveFail("revocation_epoch_signature_invalid");
    }
  }
  for (let i = 1; i < chain.length; i++) {
    if (chain[i].epoch !== chain[i - 1].epoch + 1n) {
      archiveFail("revocation_epoch_ancestry_not_contiguous");
    }
    if (!bytesEqual(chain[i].prevEpochDigest, chain[i - 1].epochDigest)) {
      archiveFail("revocation_epoch_ancestry_prev_digest_mismatch");
    }
  }
  const head = chain[chain.length - 1];
  if (anchor) {
    const anchorEpoch = BigInt(anchor.epoch);
    requireBytes(anchor.epochDigest, 32, "anchor epochDigest");
    if (head.epoch < anchorEpoch) archiveFail("revocation_epoch_rollback_below_pin");
    if (head.epoch === anchorEpoch) {
      if (chain.length !== 1) archiveFail("revocation_epoch_ancestry_not_contiguous");
      if (!bytesEqual(head.epochDigest, anchor.epochDigest)) {
        archiveFail("revocation_epoch_equivocation_at_pin");
      }
    } else {
      if (BigInt(chain.length - 1) !== head.epoch - anchorEpoch - 1n) {
        archiveFail("revocation_epoch_ancestry_not_contiguous");
      }
      if (!bytesEqual(chain[0].prevEpochDigest, anchor.epochDigest)) {
        archiveFail("revocation_epoch_ancestry_prev_digest_mismatch");
      }
    }
  } else if (head && chain[0].epoch === 0n && !chain[0].prevEpochDigest.every((b) => b === 0)) {
    archiveFail("revocation_epoch_genesis_prev_digest_nonzero");
  }
  return { epoch: head.epoch, epochDigest: head.epochDigest };
}

const redactionKeyDomain = encoder.encode("OLY:REDACTION:PQ:KEY:V1");
const redactionContext = encoder.encode("OLY:REDACTION:PQ:V1");

/** BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public key): a redaction issuer's key ID. */
function redactionPqKeyId(publicKey) {
  requireBytes(publicKey, 64, "SLH-DSA-SHA2-256s public key");
  return blake3(concatBytes(redactionKeyDomain, publicKey));
}

/** BLAKE3("OLY:REDACTION:PQ:V1" || lp(key_id) || BLAKE3(payload)): what a V5 issuer signs. */
function redactionPqDigest(keyId, payload) {
  requireBytes(keyId, 32, "Key ID");
  if (!(payload instanceof Uint8Array)) throw new TypeError("V5 payload must be bytes");
  return blake3(concatBytes(redactionContext, lp(keyId), blake3(payload)));
}

/**
 * Why a V5 redaction issuer signature fails under an independently pinned
 * key, or `null` when it verifies. The reasons mirror the Rust
 * `RedactionPqVerificationError` variants; malformed lengths throw.
 */
function redactionV5Rejection(trustedKey, payload, keyId, signature) {
  requireBytes(keyId, 32, "Key ID");
  requireBytes(signature, 29_792, "SLH-DSA-SHA2-256s signature");
  if (!bytesEqual(redactionPqKeyId(trustedKey), keyId)) return "KeyIdMismatch";
  const ok = verifySlhDsaSha2_256s(
    trustedKey,
    redactionPqDigest(keyId, payload),
    signature,
    redactionContext,
  );
  return ok ? null : "InvalidSignature";
}

/**
 * Verify a V5 redaction bundle's SLH-DSA issuer signature over its signed
 * payload (`signingMessageV5`) under an independently pinned key.
 */
function verifyRedactionV5(trustedKey, payload, keyId, signature) {
  return redactionV5Rejection(trustedKey, payload, keyId, signature) === null;
}

module.exports = {
  redactionPqKeyId,
  redactionPqDigest,
  redactionV5Rejection,
  verifyRedactionV5,
  verifySlhDsaSha2_256s,
  verifyCheckpointPq,
  sbtPqKeyId,
  sbtPqIssueMessage,
  sbtPqRevokeMessage,
  verifySbtIssuePq,
  verifySbtRevokePq,
  sbtQuorumV3Message,
  verifySbtQuorumV3,
  SBT_QUORUM_V3_MAX_ROSTER,
  REVOCATION_SHARD_ID,
  sbtRevocationEpochMessage,
  judgeSbtRevocation,
  revocationEpochPinFromArchiveEntry,
};
