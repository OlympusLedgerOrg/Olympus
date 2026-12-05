// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

const assert = require("node:assert/strict");
const { verifySlhDsaSha2_256s } = require("@olympus/verifier/slh-dsa");
const { hybrid, nist } = require("../test_vectors/slh_dsa_sha2_256s_vectors.json");

function flipFirstByte(bytes) {
  const mutated = Buffer.from(bytes);
  mutated[0] ^= 1;
  return mutated;
}

const hybridLeg = hybrid.envelope.signatures.find((leg) => leg.algorithm === "slh-dsa-sha2-256s");
assert.ok(hybridLeg);
assert.equal(Buffer.from(hybrid.context, "hex").toString(), "OLY:SIGNATURE-ENVELOPE:V3");

for (const [name, vector, leg] of [
  ["NIST ACVP tg23/tc309", nist, nist],
  ["Olympus hybrid envelope", hybrid, hybridLeg],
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
console.log("SLH-DSA-SHA2-256s vectors passed");
