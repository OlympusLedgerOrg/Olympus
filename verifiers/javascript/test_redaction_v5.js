// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Independent reader for verifiers/test_vectors/redaction_v5_pq_vectors.json
// (ADR-0048 step 5): rebuilds the V5 payload and the signed digest from their
// framing, verifies the SLH-DSA issuer signature, then mutates each bound field.

"use strict";

const assert = require("node:assert/strict");
const { blake3 } = require("@noble/hashes/blake3.js");
const { BUNDLE_V5_DOMAIN, signingMessageV5 } = require("./redaction_commitment.js");
const {
  redactionPqKeyId,
  redactionPqDigest,
  redactionV5Rejection,
  verifyRedactionV5,
} = require("@olympus/verifier/slh-dsa");
const v = require("../test_vectors/redaction_v5_pq_vectors.json");

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const flip = (bytes, index = 0) => {
  const out = Uint8Array.from(bytes);
  out[index] ^= 1;
  return out;
};

assert.equal(v.suite, "slh-dsa-sha2-256s");
assert.equal(v.context, "OLY:REDACTION:PQ:V1");
const key = hex(v.issuer_public_key_hex);
const keyId = hex(v.issuer_key_id_hex);
assert.deepEqual(redactionPqKeyId(key), keyId);

const tableHash = hex(v.table_hash_hex);
const payload = signingMessageV5(
  v.original_root_hex,
  v.format,
  v.segment_count,
  v.recipient_id,
  tableHash,
);
assert.deepEqual(payload, hex(v.payload_hex));
const v5Domain = Uint8Array.from(Buffer.from(BUNDLE_V5_DOMAIN));
assert.deepEqual(payload.subarray(0, v5Domain.length), v5Domain);
// The same payload under the retired V4 bundle domain must not verify.
const v4 = Uint8Array.from(
  Buffer.concat([Buffer.from("OLY:REDACTION_BUNDLE:V4"), payload.subarray(v5Domain.length)]),
);
assert.notDeepEqual(v4, payload, "V4 and V5 payloads differ by domain");

assert.deepEqual(blake3(hex(v.digest_preimage_hex)), hex(v.digest_hex));
assert.deepEqual(redactionPqDigest(keyId, payload), hex(v.digest_hex));

const signature = hex(v.signature_hex);
assert.equal(verifyRedactionV5(key, payload, keyId, signature), true);
assert.equal(redactionV5Rejection(key, payload, keyId, signature), null);
const rejects = [
  ["binds the pinned key", flip(key), payload, keyId, signature, "KeyIdMismatch"],
  ["binds the key ID", key, payload, flip(keyId), signature, "KeyIdMismatch"],
  [
    "binds the payload",
    key,
    flip(payload, payload.length - 1),
    keyId,
    signature,
    "InvalidSignature",
  ],
  ["a V4 payload is not V5", key, v4, keyId, signature, "InvalidSignature"],
  ["binds the signature", key, payload, keyId, flip(signature, 100), "InvalidSignature"],
];
for (const [label, k, p, id, sig, reason] of rejects) {
  assert.equal(redactionV5Rejection(k, p, id, sig), reason, label);
  assert.equal(verifyRedactionV5(k, p, id, sig), false, label);
}
assert.throws(() => verifyRedactionV5(key, payload, keyId, signature.subarray(1)), {
  name: "TypeError",
  message: /signature must be 29792 bytes/,
});

console.log("redaction_v5_pq vectors: ok");
