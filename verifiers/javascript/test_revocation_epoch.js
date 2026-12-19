// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Independent reader for verifiers/test_vectors/sbt_revocation_epoch_v1.json
// (ADR-0052): anchored absence/membership verdicts, rollback below a
// retained pin, equivocation, and forged-absence refusals by name.

"use strict";

const assert = require("node:assert/strict");
const {
  sbtRevocationEpochMessage,
  judgeSbtRevocation,
  revocationEpochPinFromArchiveEntry,
} = require("@olympus/verifier/slh-dsa");
const v = require("../test_vectors/sbt_revocation_epoch_v1.json");

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const key = hex(v.issuer_public_key_hex);
const keyId = hex(v.issuer_key_id_hex);
const revokedId = hex(v.revoked_commit_id_hex);
const liveId = hex(v.live_commit_id_hex);

const epochOf = (e) => ({
  epoch: e.epoch,
  prevEpochDigest: hex(e.prev_epoch_digest_hex),
  setRoot: hex(e.set_root_hex),
  revokedCount: e.revoked_count,
  issuedAtUnix: e.issued_at_unix,
});
const genesis = epochOf(v.genesis);
const epoch1 = epochOf(v.epoch1);
assert.deepEqual(sbtRevocationEpochMessage(keyId, genesis), hex(v.genesis.digest_hex));
assert.deepEqual(sbtRevocationEpochMessage(keyId, epoch1), hex(v.epoch1.digest_hex));
assert.deepEqual(epoch1.prevEpochDigest, hex(v.genesis.digest_hex));

const proofOf = (p) => ({
  kind: p.kind,
  key: hex(p.leaf_position_hex),
  valueHash: p.value_hash_hex ? hex(p.value_hash_hex) : undefined,
  shardId: p.shard_id,
  parserId: p.parser_id,
  canonicalParserVersion: p.canonical_parser_version,
  modelHash: p.model_hash,
  siblings: p.siblings_hex.map(hex),
  rootHash: hex(p.root_hash_hex),
});
const absence = proofOf(v.absence_proof);
const membership = proofOf(v.membership_proof);
const sig1 = hex(v.epoch1.signature_hex);

// Positive controls: absence is as-of the named epoch/root, never VALID.
let verdict = judgeSbtRevocation(key, liveId, epoch1, keyId, sig1, null, absence);
assert.equal(verdict.verdict, "NOT_REVOKED_AS_OF");
assert.equal(verdict.epoch, 1);
assert.deepEqual(verdict.setRoot, epoch1.setRoot);
verdict = judgeSbtRevocation(key, revokedId, epoch1, keyId, sig1, null, membership);
assert.equal(verdict.verdict, "REVOKED");

// Rollback: genesis replayed against a pin at epoch 1 refuses by name.
const pin1 = { epoch: 1, epochDigest: hex(v.epoch1.digest_hex) };
verdict = judgeSbtRevocation(
  key,
  liveId,
  genesis,
  keyId,
  hex(v.genesis.signature_hex),
  pin1,
  absence,
);
assert.deepEqual(
  [verdict.verdict, verdict.reason],
  ["UNANCHORED", "revocation_epoch_rollback_below_pin"],
);
// Equivocation: different digest at the pinned epoch.
verdict = judgeSbtRevocation(
  key,
  liveId,
  epoch1,
  keyId,
  sig1,
  { epoch: 1, epochDigest: new Uint8Array(32) },
  absence,
);
assert.deepEqual(
  [verdict.verdict, verdict.reason],
  ["MALFORMED", "revocation_epoch_equivocation_at_pin"],
);
// Matching pin accepts (control).
verdict = judgeSbtRevocation(key, liveId, epoch1, keyId, sig1, pin1, absence);
assert.equal(verdict.verdict, "NOT_REVOKED_AS_OF");

// Missing epoch/proof is UNANCHORED, never not-revoked.
assert.equal(
  judgeSbtRevocation(key, liveId, null, keyId, null, null, absence).reason,
  "revocation_epoch_missing",
);
assert.equal(
  judgeSbtRevocation(key, liveId, epoch1, keyId, sig1, null, null).reason,
  "revocation_absence_proof_missing",
);
// Proof for a different credential.
assert.equal(
  judgeSbtRevocation(key, revokedId, epoch1, keyId, sig1, null, absence).reason,
  "revocation_proof_for_other_credential",
);
// Tampered sibling: forged absence fails the root fold.
const forged = { ...absence, siblings: absence.siblings.map((s, i) => (i === 0 ? flip(s) : s)) };
function flip(bytes) {
  const out = Uint8Array.from(bytes);
  out[0] ^= 1;
  return out;
}
assert.equal(
  judgeSbtRevocation(key, liveId, epoch1, keyId, sig1, null, forged).reason,
  "revocation_proof_root_mismatch",
);
// Tampered epoch field breaks the signature.
assert.equal(
  judgeSbtRevocation(key, liveId, { ...epoch1, revokedCount: 0 }, keyId, sig1, null, absence)
    .reason,
  "revocation_epoch_signature_invalid",
);

// Out-of-range integers refuse rather than wrap into another statement:
// epoch 2^64 + 1 would otherwise encode as epoch 1.
assert.throws(
  () => sbtRevocationEpochMessage(keyId, { ...epoch1, epoch: 2n ** 64n + 1n }),
  RangeError,
);
assert.throws(() => sbtRevocationEpochMessage(keyId, { ...epoch1, revokedCount: -1 }), RangeError);
assert.throws(
  () => sbtRevocationEpochMessage(keyId, { ...epoch1, epoch: 2 ** 64 + 1 }),
  RangeError,
);
assert.throws(
  () => sbtRevocationEpochMessage(keyId, { ...epoch1, issuedAtUnix: 2n ** 63n }),
  RangeError,
);
assert.deepEqual(
  sbtRevocationEpochMessage(keyId, { ...epoch1, epoch: BigInt(epoch1.epoch) }),
  hex(v.epoch1.digest_hex),
);

// Published archive entries: the pin is earned only after every ancestry
// and head signature verifies and the chain reaches the caller's anchor.
const archive = require("../test_vectors/revocation_epoch_archive_entry_v1.json");
const archiveKey = hex(archive.issuer_public_key_hex);
const genesisPin = { epoch: 0n, epochDigest: hex(archive.genesis_entry.epochDigest) };
let earned = revocationEpochPinFromArchiveEntry(archiveKey, archive.adjacent_entry, genesisPin);
assert.equal(earned.epoch, 1n);
assert.deepEqual(earned.epochDigest, hex(archive.adjacent_entry.epochDigest));
earned = revocationEpochPinFromArchiveEntry(archiveKey, archive.gap_entry, genesisPin);
assert.equal(earned.epoch, 2n);
assert.deepEqual(earned.epochDigest, hex(archive.gap_entry.epochDigest));
// The earned pin drives the judge: genesis replayed against it is rollback.
assert.equal(
  judgeSbtRevocation(key, liveId, genesis, keyId, hex(v.genesis.signature_hex), earned, absence)
    .reason,
  "revocation_epoch_rollback_below_pin",
);
const archiveRefusal = (entry, anchor, reason) =>
  assert.throws(
    () => revocationEpochPinFromArchiveEntry(archiveKey, entry, anchor),
    new RegExp(reason),
  );
archiveRefusal(
  archive.adjacent_entry,
  { epoch: 1n, epochDigest: new Uint8Array(32) },
  "revocation_epoch_equivocation_at_pin",
);
archiveRefusal(
  archive.gap_entry,
  { epoch: 0n, epochDigest: new Uint8Array(32) },
  "revocation_epoch_ancestry_prev_digest_mismatch",
);
archiveRefusal(
  { ...archive.gap_entry, ancestry: [] },
  genesisPin,
  "revocation_epoch_ancestry_not_contiguous",
);
archiveRefusal({ ...archive.adjacent_entry, extra: true }, null, "unknown field");
archiveRefusal(
  { ...archive.adjacent_entry, epoch: "01" },
  null,
  "revocation_epoch_archive_entry_malformed",
);
archiveRefusal(
  { ...archive.adjacent_entry, epochDigest: "00".repeat(32) },
  null,
  "revocation_epoch_digest_mismatch",
);
const badSig = archive.adjacent_entry.signature.replace(/^../, (m) => (m === "00" ? "01" : "00"));
archiveRefusal(
  { ...archive.adjacent_entry, signature: badSig },
  null,
  "revocation_epoch_signature_invalid",
);
archiveRefusal(
  { ...archive.gap_entry, ancestry: Array(33).fill(archive.gap_entry.ancestry[0]) },
  null,
  "revocation_epoch_archive_ancestry_too_large",
);

console.log("revocation epoch: all checks passed");
