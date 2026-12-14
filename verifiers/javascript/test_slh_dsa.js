// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

const assert = require("node:assert/strict");
const { verifyCheckpointPq, verifySlhDsaSha2_256s } = require("@olympus/verifier/slh-dsa");
const checkpoint = require("../test_vectors/checkpoint_pq_v1.json");
const { hybrid, nist, pq_only } = require("../test_vectors/slh_dsa_sha2_256s_vectors.json");

function flipFirstByte(bytes) {
  const mutated = Buffer.from(bytes);
  mutated[0] ^= 1;
  return mutated;
}

const hybridLeg = hybrid.envelope.signatures.find((leg) => leg.algorithm === "slh-dsa-sha2-256s");
assert.ok(hybridLeg);
assert.equal(Buffer.from(hybrid.context, "hex").toString(), "OLY:SIGNATURE-ENVELOPE:V3");
assert.equal(pq_only.envelope.suite, "slh-dsa-sha2-256s");
assert.equal(pq_only.envelope.signatures.length, 1);
const pqOnlyLeg = pq_only.envelope.signatures[0];
assert.equal(pqOnlyLeg.algorithm, "slh-dsa-sha2-256s");
assert.equal(pq_only.context, hybrid.context);

for (const [name, vector, leg] of [
  ["NIST ACVP tg23/tc309", nist, nist],
  ["Olympus hybrid envelope", hybrid, hybridLeg],
  ["Olympus SLH-DSA-only envelope", pq_only, pqOnlyLeg],
]) {
  const key = Buffer.from(leg.public_key, "hex");
  const message = Buffer.from(vector.message, "hex");
  const signature = Buffer.from(leg.signature, "hex");
  const context = Buffer.from(vector.context, "hex");
  assert.equal(verifySlhDsaSha2_256s(key, message, signature, context), true, name);

  for (const [field, args] of [
    ["public key", [flipFirstByte(key), message, signature, context]],
    ["message", [key, flipFirstByte(message), signature, context]],
    ["signature", [key, message, flipFirstByte(signature), context]],
    ["context", [key, message, signature, flipFirstByte(context)]],
  ]) {
    assert.equal(verifySlhDsaSha2_256s(...args), false, name + " must bind " + field);
  }

  assert.throws(() => verifySlhDsaSha2_256s(key.subarray(1), message, signature, context), {
    name: "TypeError",
    message: "SLH-DSA-SHA2-256s public key must be 64 bytes",
  });
  for (const malformed of [signature.subarray(1), Buffer.concat([signature, Buffer.alloc(1)])]) {
    assert.throws(() => verifySlhDsaSha2_256s(key, message, malformed, context), {
      name: "TypeError",
      message: "SLH-DSA-SHA2-256s signature must be 29792 bytes",
    });
  }
  assert.throws(() => verifySlhDsaSha2_256s(key, message, signature, Buffer.alloc(256)), {
    name: "TypeError",
    message: "SLH-DSA context must be at most 255 bytes",
  });
}
const key = Buffer.from(checkpoint.public_key_hex, "hex");
const keyId = Buffer.from(checkpoint.key_id_hex, "hex");
const signature = Buffer.from(checkpoint.signature_hex, "hex");
const digests = {
  statement: Buffer.from(checkpoint.statement_v2_digest_hex, "hex"),
  transition: Buffer.from(checkpoint.transition_digest_hex, "hex"),
  smtRoot: Buffer.from(checkpoint.smt_root_digest_hex, "hex"),
};
assert.equal(verifyCheckpointPq(key, digests, keyId, signature), true);
assert.equal(
  verifyCheckpointPq(flipFirstByte(key), digests, keyId, signature),
  false,
  "must bind the public key",
);
assert.equal(
  verifyCheckpointPq(key, digests, flipFirstByte(keyId), signature),
  false,
  "must reject a key ID that is not the hash of the public key",
);
assert.equal(
  verifyCheckpointPq(key, digests, keyId, flipFirstByte(signature)),
  false,
  "must bind the signature",
);
assert.equal(
  verifyCheckpointPq(
    key,
    { ...digests, smtRoot: flipFirstByte(digests.smtRoot) },
    keyId,
    signature,
  ),
  false,
  "must bind the SMT root digest",
);
assert.throws(() => verifyCheckpointPq(key, digests, keyId, Buffer.alloc(0)), /29792 bytes/);
console.log("SLH-DSA-SHA2-256s vectors passed");
