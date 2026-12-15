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

/** ADR-0048 step 3 issuer-signature digest over a raw 32-byte commit_id. */
export function sbtPqIssueMessage(keyId: Uint8Array, commitId: Uint8Array): Uint8Array;

/** ADR-0048 step 3 revocation-signature digest. */
export function sbtPqRevokeMessage(
  keyId: Uint8Array,
  commitId: Uint8Array,
  revokedAtUnix: number | bigint,
): Uint8Array;

/** Verify a credential's SLH-DSA issuer signature under an independently pinned key. */
export function verifySbtIssuePq(
  trustedKey: Uint8Array,
  commitId: Uint8Array,
  keyId: Uint8Array,
  signature: Uint8Array,
): boolean;

/** Verify a credential's SLH-DSA revocation signature under an independently pinned key. */
export function verifySbtRevokePq(
  trustedKey: Uint8Array,
  commitId: Uint8Array,
  revokedAtUnix: number | bigint,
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
