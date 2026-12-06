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

module.exports = { verifySlhDsaSha2_256s, verifyCheckpointPq };
