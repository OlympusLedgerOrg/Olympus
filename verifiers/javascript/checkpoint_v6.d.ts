// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** Exact wire integers; use bigint or decimal strings outside Number's safe range. */
export type ExactInteger = number | bigint | string;

export interface CheckpointStatement {
  shardId: string;
  snapshotRoot: Uint8Array;
  size: ExactInteger;
  signedAtUnix: ExactInteger;
  priorRoot: Uint8Array;
  blake3SmtRoot: Uint8Array;
}

export interface CheckpointDigests {
  statement: Uint8Array;
  transition: Uint8Array;
  smtRoot: Uint8Array;
}

export const PQ_SUITE: "slh-dsa-sha2-256s";
export const PUBLIC_KEY_LEN: 64;
export const SIGNATURE_LEN: 29792;

export class CheckpointV6Error extends Error {
  constructor(code: string, message: string);
  readonly code: string;
}

export function transitionMessage(
  shardId: string,
  priorRoot: Uint8Array,
  snapshotRoot: Uint8Array,
  size: ExactInteger,
): Uint8Array;

export function smtRootMessage(
  shardId: string,
  snapshotRoot: Uint8Array,
  size: ExactInteger,
  blake3SmtRoot: Uint8Array,
): Uint8Array;

export function digests(cp: CheckpointStatement): CheckpointDigests;
export function keyId(publicKey: Uint8Array): Uint8Array;
export function pqMessage(signerKeyId: Uint8Array, d: CheckpointDigests): Uint8Array;
export function anchorHash(
  cp: CheckpointStatement,
  signerKeyId: Uint8Array,
  signature: Uint8Array,
): Uint8Array;

/**
 * Verify the append transition and signature under an independently pinned key.
 * Throws on failure; a successful return does not verify checkpoint history,
 * witness quorum, external timestamp or signer authorization.
 */
export function verifyCheckpoint(
  cp: CheckpointStatement,
  appendLeaf: Uint8Array,
  siblings: Uint8Array[],
  bits: number[] | Uint8Array,
  trustedPublicKey: Uint8Array,
  signerKeyId: Uint8Array,
  signature: Uint8Array,
): void;

/**
 * Verify a record leaf's path and checkpoint signature under an independently pinned key.
 * Throws on failure. This does not verify the original content-to-leaf binding,
 * checkpoint history, witness quorum, external timestamp or signer authorization.
 */
export function verifyRecord(
  cp: CheckpointStatement,
  recordLeaf: Uint8Array,
  siblings: Uint8Array[],
  bits: number[] | Uint8Array,
  index: ExactInteger,
  trustedPublicKey: Uint8Array,
  signerKeyId: Uint8Array,
  signature: Uint8Array,
): void;
