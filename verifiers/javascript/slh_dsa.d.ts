// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Verify a pure FIPS 205 SLH-DSA-SHA2-256s signature using a trusted key.
 * Throws TypeError on malformed arguments. For a hybrid envelope the caller
 * supplies the expected message and context and verifies the Ed25519 leg.
 */
export function verifySlhDsaSha2_256s(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array,
): boolean;

/** Verify the SLH-DSA leg of a checkpoint using an independently trusted key. */
export function verifyCheckpointPq(
  trustedKey: Uint8Array,
  digests: { statement: Uint8Array; transition: Uint8Array; smtRoot: Uint8Array },
  keyId: Uint8Array,
  signature: Uint8Array,
): boolean;

/** BLAKE3("OLY:SBT:PQ:KEY:V1" || public key). */
export function sbtPqKeyId(publicKey: Uint8Array): Uint8Array;

/**
 * The quorum policy a V2 issuer/revoker signature binds (audit M8).
 * Must be stated explicitly; there is no non-quorum default.
 */
export type SbtQuorumPolicy =
  { quorumRequired: false } | { quorumRequired: true; threshold: number; roster: Uint8Array[] };

/** V2 issuer-signature digest over commit_id and the quorum policy. */
export function sbtPqIssueMessage(
  keyId: Uint8Array,
  commitId: Uint8Array,
  policy: SbtQuorumPolicy,
): Uint8Array;

/** V2 revocation-signature digest, binding the same policy. */
export function sbtPqRevokeMessage(
  keyId: Uint8Array,
  commitId: Uint8Array,
  revokedAtUnix: number | bigint,
  policy: SbtQuorumPolicy,
): Uint8Array;

/** Verify an issuer signature under a pinned key, over the stated policy. */
export function verifySbtIssuePq(
  trustedKey: Uint8Array,
  commitId: Uint8Array,
  policy: SbtQuorumPolicy,
  keyId: Uint8Array,
  signature: Uint8Array,
): boolean;

/** Verify a revocation signature under a pinned key, over the same policy. */
export function verifySbtRevokePq(
  trustedKey: Uint8Array,
  commitId: Uint8Array,
  revokedAtUnix: number | bigint,
  policy: SbtQuorumPolicy,
  keyId: Uint8Array,
  signature: Uint8Array,
): boolean;

/** Largest SBT quorum roster (distinct members) accepted. */
export const SBT_QUORUM_V3_MAX_ROSTER: number;

/** The OLY:SBT:QUORUM:V3 approval message. Throws RangeError outside 2 <= M <= N <= 10, N >= 2. */
export function sbtQuorumV3Message(
  claimId: Uint8Array,
  threshold: number,
  roster: Uint8Array[],
): Uint8Array;

/**
 * Verify a quorum credential and require the issuer anchor. `trustedIssuers`
 * (public keys trusted to issue) is required and must be non-empty; an absent
 * trust set throws. Accept only when `accepted` is true.
 */
export function verifySbtQuorumV3(
  claimId: Uint8Array,
  threshold: number,
  roster: Uint8Array[],
  approvals: { keyId: Uint8Array; signature: Uint8Array }[],
  trustedIssuers: Uint8Array[],
): {
  validApprovals: number;
  rosterSize: number;
  satisfied: boolean;
  issuerAnchored: boolean;
  accepted: boolean;
};

/** BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public key): a redaction issuer's key ID. */
export function redactionPqKeyId(publicKey: Uint8Array): Uint8Array;

/** BLAKE3("OLY:REDACTION:PQ:V1" || lp(key_id) || BLAKE3(payload)): what a V5 issuer signs. */
export function redactionPqDigest(keyId: Uint8Array, payload: Uint8Array): Uint8Array;

/** Why a V5 redaction issuer signature fails under a pinned key, or null when it verifies. */
export function redactionV5Rejection(
  trustedKey: Uint8Array,
  payload: Uint8Array,
  keyId: Uint8Array,
  signature: Uint8Array,
): "KeyIdMismatch" | "InvalidSignature" | null;

/** Verify a V5 redaction issuer signature over its signed payload under a pinned key. */
export function verifyRedactionV5(
  trustedKey: Uint8Array,
  payload: Uint8Array,
  keyId: Uint8Array,
  signature: Uint8Array,
): boolean;

/** SMT shard holding the revoked set (ADR-0052); part of the format. */
export const REVOCATION_SHARD_ID: string;

export type SbtRevocationEpoch = {
  epoch: number | bigint;
  prevEpochDigest: Uint8Array;
  setRoot: Uint8Array;
  revokedCount: number | bigint;
  issuedAtUnix: number | bigint;
};

/** ADR-0052 revocation-epoch statement digest. */
export function sbtRevocationEpochMessage(keyId: Uint8Array, epoch: SbtRevocationEpoch): Uint8Array;

/**
 * Judge a credential against a signed revocation epoch (ADR-0052). Never
 * plain VALID: not-revoked is NOT_REVOKED_AS_OF a named epoch/root;
 * missing epoch/proof is UNANCHORED; rollback below `pin` and
 * equivocation at `pin` refuse by name in `reason`.
 */
export function judgeSbtRevocation(
  trustedKey: Uint8Array,
  commitId: Uint8Array,
  epoch: SbtRevocationEpoch | null,
  keyId: Uint8Array,
  signature: Uint8Array | null,
  pin: { epoch: number | bigint; epochDigest: Uint8Array } | null,
  proof: object | null,
): {
  verdict: "NOT_REVOKED_AS_OF" | "REVOKED" | "UNANCHORED" | "MALFORMED";
  epoch: number | bigint | null;
  setRoot: Uint8Array | null;
  reason: string | null;
};

/**
 * Verify one published revocation-epoch archive entry (ADR-0052) under
 * the caller's pinned key and return the pin it earns for
 * judgeSbtRevocation. Every ancestry and head signature verifies and
 * every stated digest recomputes first; throws an Error naming the
 * refusal reason. Takes the parsed JSON object.
 */
export function revocationEpochPinFromArchiveEntry(
  trustedKey: Uint8Array,
  entry: object,
  anchor?: { epoch: number | bigint; epochDigest: Uint8Array } | null,
): { epoch: bigint; epochDigest: Uint8Array };
