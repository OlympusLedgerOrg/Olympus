// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Independent reader for verifiers/test_vectors/redaction_v5_pq_vectors.json
// (ADR-0048 step 5): rebuilds the V5 payload and the signed digest from their
// framing, verifies the SLH-DSA issuer signature, then mutates each bound field.

"use strict";

const assert = require("node:assert/strict");
const { blake3 } = require("@noble/hashes/blake3.js");
const { signingMessageV5, signingMessageV4 } = require("./redaction_v4.js");
const {
  redactionPqKeyId,
  redactionPqDigest,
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
const v4 = signingMessageV4(
  v.original_root_hex,
  v.format,
  v.segment_count,
  v.recipient_id,
  tableHash,
);
assert.notDeepEqual(v4, payload, "V4 and V5 payloads differ by domain");

assert.deepEqual(blake3(hex(v.digest_preimage_hex)), hex(v.digest_hex));
assert.deepEqual(redactionPqDigest(keyId, payload), hex(v.digest_hex));

const signature = hex(v.signature_hex);
assert.equal(verifyRedactionV5(key, payload, keyId, signature), true);
assert.equal(
  verifyRedactionV5(flip(key), payload, keyId, signature),
  false,
  "binds the pinned key",
);
assert.equal(
  verifyRedactionV5(key, flip(payload, payload.length - 1), keyId, signature),
  false,
  "binds the payload",
);
assert.equal(verifyRedactionV5(key, v4, keyId, signature), false, "a V4 payload is not V5");
assert.equal(verifyRedactionV5(key, payload, flip(keyId), signature), false, "binds the key ID");
assert.equal(
  verifyRedactionV5(key, payload, keyId, flip(signature, 100)),
  false,
  "binds the signature",
);
assert.throws(() => verifyRedactionV5(key, payload, keyId, signature.subarray(1)), {
  name: "TypeError",
  message: /signature must be 29792 bytes/,
});

console.log("redaction_v5_pq vectors: ok");
