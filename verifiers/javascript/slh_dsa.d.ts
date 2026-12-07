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
