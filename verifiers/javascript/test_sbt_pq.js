// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Independent reader for verifiers/test_vectors/sbt_pq_v1.json (ADR-0048
// step 3): rebuilds every preimage from its framing and verifies every
// signature with @noble/post-quantum, then mutates each bound field.

"use strict";

const assert = require("node:assert/strict");
const { blake3 } = require("@noble/hashes/blake3.js");
const {
  sbtPqKeyId,
  sbtPqIssueMessage,
  sbtPqRevokeMessage,
  verifySbtIssuePq,
  verifySbtRevokePq,
  sbtQuorumV3Message,
  verifySbtQuorumV3,
} = require("@olympus/verifier/slh-dsa");
const v = require("../test_vectors/sbt_pq_v1.json");

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const flip = (bytes, index = 0) => {
  const out = Uint8Array.from(bytes);
  out[index] ^= 1;
  return out;
};

assert.equal(v.suite, "slh-dsa-sha2-256s");
const key = hex(v.issuer_public_key_hex);
const keyId = hex(v.issuer_key_id_hex);
const commitId = hex(v.commit_id_hex);
assert.deepEqual(sbtPqKeyId(key), keyId);

// Issue: preimage framing, digest, signature, and every rejection.
assert.deepEqual(blake3(hex(v.issue.preimage_hex)), hex(v.issue.digest_hex));
assert.deepEqual(sbtPqIssueMessage(keyId, commitId), hex(v.issue.digest_hex));
const issued = hex(v.issue.signature_hex);
assert.equal(verifySbtIssuePq(key, commitId, keyId, issued), true);
assert.equal(verifySbtIssuePq(flip(key), commitId, keyId, issued), false, "binds the pinned key");
assert.equal(verifySbtIssuePq(key, flip(commitId, 31), keyId, issued), false, "binds commit_id");
assert.equal(verifySbtIssuePq(key, commitId, flip(keyId), issued), false, "binds the key ID");
assert.equal(
  verifySbtIssuePq(key, commitId, keyId, flip(issued, 100)),
  false,
  "binds the signature",
);
assert.throws(() => verifySbtIssuePq(key, commitId, keyId, issued.subarray(1)), {
  name: "TypeError",
  message: /signature must be 29792 bytes/,
});

// Revoke: binds its time, and is not interchangeable with the issue leg.
const at = v.revoke.revoked_at_unix;
assert.deepEqual(blake3(hex(v.revoke.preimage_hex)), hex(v.revoke.digest_hex));
assert.deepEqual(sbtPqRevokeMessage(keyId, commitId, at), hex(v.revoke.digest_hex));
const revoked = hex(v.revoke.signature_hex);
assert.equal(verifySbtRevokePq(key, commitId, at, keyId, revoked), true);
assert.equal(verifySbtRevokePq(key, commitId, at + 1, keyId, revoked), false, "binds the time");
assert.equal(verifySbtRevokePq(key, commitId, at, keyId, issued), false, "issue is not revoke");
assert.equal(verifySbtIssuePq(key, commitId, keyId, revoked), false, "revoke is not issue");

// Quorum V3: canonical roster, message, distinct-member counting, bounds.
const q = v.quorum;
const roster = q.canonical_roster_hex.map(hex);
assert.deepEqual(blake3(hex(q.preimage_hex)), hex(q.digest_hex));
assert.deepEqual(sbtQuorumV3Message(commitId, q.threshold, roster), hex(q.digest_hex));
const reordered = [...roster].reverse().concat([roster[0]]);
assert.deepEqual(sbtQuorumV3Message(commitId, q.threshold, reordered), hex(q.digest_hex));
const approvals = q.approvals.map((a) => ({
  keyId: hex(a.key_id_hex),
  signature: hex(a.signature_hex),
}));
const issuer = roster.find((member) =>
  approvals.some((a) => Buffer.from(sbtPqKeyId(member)).equals(Buffer.from(a.keyId))),
);
const nonApprover = roster.find(
  (member) => !approvals.some((a) => Buffer.from(sbtPqKeyId(member)).equals(Buffer.from(a.keyId))),
);
assert.deepEqual(verifySbtQuorumV3(commitId, q.threshold, roster, approvals, [issuer]), {
  validApprovals: 2,
  rosterSize: 3,
  satisfied: true,
  issuerAnchored: true,
  accepted: true,
});
// Threshold met but no counted approval from a trusted issuer: the
// grafted-roster shape. It must not accept.
const unanchored = verifySbtQuorumV3(commitId, q.threshold, roster, approvals, [nonApprover]);
assert.equal(unanchored.satisfied, true);
assert.equal(unanchored.issuerAnchored, false);
assert.equal(unanchored.accepted, false, "unanchored quorum does not accept");
// No trust set at all fails closed, never an unanchored verdict.
for (const missing of [undefined, null, []]) {
  assert.throws(() => verifySbtQuorumV3(commitId, q.threshold, roster, approvals, missing), {
    name: "TypeError",
    message: /requires a non-empty trusted-issuer set/,
  });
}
assert.equal(
  verifySbtQuorumV3(commitId, q.threshold, roster, [approvals[0], approvals[0]], [issuer])
    .validApprovals,
  1,
  "a repeated approval counts once",
);
assert.equal(
  verifySbtQuorumV3(commitId, q.threshold + 1, roster, approvals, [issuer]).validApprovals,
  0,
  "approvals bind the threshold",
);
const swapped = [roster[0], roster[1], flip(roster[2])];
assert.equal(
  verifySbtQuorumV3(commitId, q.threshold, swapped, approvals, [issuer]).validApprovals,
  0,
  "approvals bind the roster",
);
// Caps: roster of 11 distinct members refused; more approvals than roster
// members refused; exactly 10 members / 10 approvals is in bounds (here
// malformed approvals, so none count, but the bundle is not cap-rejected).
const roster10 = Array.from({ length: 10 }, (_, i) => new Uint8Array(64).fill(i));
assert.ok(sbtQuorumV3Message(commitId, 10, roster10));
assert.throws(() => sbtQuorumV3Message(commitId, 2, [...roster10, new Uint8Array(64).fill(10)]), {
  name: "RangeError",
  message: /over the maximum of 10/,
});
assert.throws(
  () =>
    verifySbtQuorumV3(commitId, 2, roster, [...approvals, approvals[0], approvals[1]], [issuer]),
  { name: "RangeError", message: /presents 4 approvals for a roster of 3/ },
);
const malformed = { keyId: new Uint8Array(32), signature: new Uint8Array(0) };
const atCap = verifySbtQuorumV3(
  commitId,
  10,
  roster10,
  Array.from({ length: 10 }, () => malformed),
  [roster10[0]],
);
assert.equal(atCap.rosterSize, 10);
assert.equal(atCap.validApprovals, 0);
assert.equal(atCap.accepted, false);
assert.throws(() => sbtQuorumV3Message(commitId, 1, roster), {
  name: "RangeError",
  message: /threshold 1 is outside 2\.\.=3/,
});
assert.throws(() => sbtQuorumV3Message(commitId, 2, [roster[0], roster[0]]), {
  name: "RangeError",
  message: /needs two distinct members/,
});

console.log("sbt_pq_v1 vectors: ok");
