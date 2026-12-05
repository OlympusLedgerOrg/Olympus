// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");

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

module.exports = { verifySlhDsaSha2_256s };
