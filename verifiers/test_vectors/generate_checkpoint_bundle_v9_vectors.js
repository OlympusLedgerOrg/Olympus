#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Generate checkpoint_bundle_v9_vectors.json: shared differential bundle
 * fixtures consumed identically by the JS, Rust and Python bundle
 * verifiers. Schema v9 is v8 minus the `ed25519` block (ADR-0048 step 5
 * item 2); the superseded v8/v7/v6 fixtures below carry the old block
 * (sealed with the fixed test secret fill(9)) and must be refused by
 * name as UNANCHORED, and a v9 bundle with an injected `ed25519` block
 * must be refused as an unknown field. The checkpoint, append path and
 * SLH-DSA signature come from checkpoint_v6_vectors.json (producer
 * crate). The consistency proof
 * anchors at size 4: frontier cover of [0, 4) is append_siblings[2] (the
 * subtree root of leaves 0..3) and the suffix cover of [4, 5) is the
 * append leaf, folding to prior_root and snapshot_root respectively.
 *
 * Witness approvals are real OLY:CHECKPOINT:QUORUM:V3 signatures from
 * deterministic SLH-DSA-SHA2-256s test keys: seed byte s means the
 * 96-byte keygen seed [s, s+1, s+2], each repeated 32 times. The origin
 * is seed 1, whose public key is the vectors' trusted_public_key;
 * witnesses are seeds 11 and 21, and the grafted roster uses seeds 31
 * and 41. Signing runs with extraEntropy off, so regeneration is
 * byte-identical.
 *
 *   node verifiers/test_vectors/generate_checkpoint_bundle_v9_vectors.js
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { createRequire } = require("module");
const jsRequire = createRequire(path.join(__dirname, "../javascript/package.json"));
const { ed25519 } = jsRequire("@noble/curves/ed25519.js");
const { slh_dsa_sha2_256s } = jsRequire("@noble/post-quantum/slh-dsa.js");
const v6 = require("../javascript/checkpoint_v6.js");
const { QUORUM_DOMAIN_V3, quorumV3Message } = require("../javascript/checkpoint_quorum_v3.js");
const { consistencyDigest } = require("../javascript/snapshot_tree.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "checkpoint_v6_vectors.json"), "utf8"),
);
const base = v.base;
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");
const edSecret = new Uint8Array(32).fill(9);

function sealAnchor(bundle) {
  const c = bundle.checkpoint;
  const anchor = v6.anchorHash(
    {
      shardId: c.shard_id,
      snapshotRoot: b(c.snapshot_root),
      size: BigInt(c.size),
      signedAtUnix: BigInt(c.signed_at_unix),
      priorRoot: b(c.prior_root),
      blake3SmtRoot: b(c.blake3_smt_root),
    },
    b(bundle.pq_signature.key_id_hex),
    b(bundle.pq_signature.signature_hex),
  );
  bundle.anchor_hash.value_hex = hx(anchor);
  if (bundle.ed25519) {
    bundle.ed25519.message_hex = hx(anchor);
    bundle.ed25519.signature_hex = hx(ed25519.sign(anchor, edSecret));
  }
  return bundle;
}

function baseBundle(schema) {
  const superseded = schema !== "olympus-checkpoint-bundle/v9";
  return sealAnchor({
    schema,
    checkpoint: {
      id: "00000000-0000-4000-8000-000000000001",
      format_version: "3",
      checkpoint_scope: "shard",
      shard_id: base.shard_id,
      snapshot_root: base.snapshot_root,
      size: String(base.size),
      signed_at_unix: String(base.signed_at_unix),
      prior_root: base.prior_root,
      blake3_smt_root: base.blake3_smt_root,
    },
    append: {
      append_leaf: base.append_leaf,
      append_siblings: base.append_siblings,
      append_bits: base.append_bits,
    },
    digests: {
      statement: v.digests.statement,
      transition: v.digests.transition,
      smt_root: v.digests.smt_root,
      doc: "documentation only",
    },
    pq_signature: {
      suite: "slh-dsa-sha2-256s",
      key_id_hex: base.key_id,
      signature_hex: base.signature,
      doc: "documentation only",
    },
    ...(superseded
      ? {
          ed25519: {
            scheme: "Ed25519 (RFC 8032)",
            pubkey_hex: hx(ed25519.getPublicKey(edSecret)),
            signature_hex: "",
            message_hex: "",
            message_doc: "documentation only",
          },
        }
      : {}),
    anchor_hash: {
      algorithm: "BLAKE3",
      domain: "OLY:CHECKPOINT_ANCHOR:V3",
      value_hex: "",
      recompute_doc: "documentation only",
    },
  });
}

const anchorSize = base.size - 1;
const anchorRoot = base.prior_root;
const nodes = [base.append_siblings[2], base.append_leaf];
const digest = hx(
  consistencyDigest(
    base.shard_id,
    anchorSize,
    b(anchorRoot),
    base.size,
    b(base.snapshot_root),
    nodes.map(b),
  ),
);
const consistency = {
  anchor_size: String(anchorSize),
  anchor_root: anchorRoot,
  nodes,
  digest,
};
const anchorPin = `${anchorSize}:${anchorRoot}`;
const wrongPin = `${anchorSize}:${"00".repeat(32)}`;

function orderedBundle(schema, anchoring, block, witness) {
  const bundle = baseBundle(schema);
  // Producer field order: schema, anchoring, checkpoint, ..., consistency,
  // witness (v9/v8; v7 carries no witness field, v9 no ed25519 block).
  const ordered = { schema: bundle.schema, anchoring };
  for (const k of ["checkpoint", "append", "digests", "pq_signature", "ed25519", "anchor_hash"]) {
    if (k in bundle) ordered[k] = bundle[k];
  }
  ordered.consistency = block;
  if (witness !== undefined) ordered.witness = witness;
  return ordered;
}

const v9 = (anchoring, block, witness) =>
  orderedBundle("olympus-checkpoint-bundle/v9", anchoring, block, witness);
const v8 = (anchoring, block, witness) =>
  orderedBundle("olympus-checkpoint-bundle/v8", anchoring, block, witness);
const v7 = (anchoring, block) => orderedBundle("olympus-checkpoint-bundle/v7", anchoring, block);

const tamperedNodes = structuredClone(consistency);
{
  const node = b(tamperedNodes.nodes[0]);
  node[0] ^= 0x01;
  tamperedNodes.nodes[0] = hx(node);
  // Restate the digest over the tampered nodes so the fold, not the
  // envelope digest, is what refuses.
  tamperedNodes.digest = hx(
    consistencyDigest(
      base.shard_id,
      anchorSize,
      b(anchorRoot),
      base.size,
      b(base.snapshot_root),
      tamperedNodes.nodes.map(b),
    ),
  );
}

// Deterministic test keys. Seed byte s: keygen seed [s, s+1, s+2], each
// 32 bytes. The origin (seed 1) must reproduce the producer vectors' key.
function keypair(seedByte) {
  const seed = new Uint8Array(96);
  seed.fill(seedByte, 0, 32);
  seed.fill(seedByte + 1, 32, 64);
  seed.fill(seedByte + 2, 64, 96);
  return slh_dsa_sha2_256s.keygen(seed);
}
const origin = keypair(1);
if (hx(origin.publicKey) !== base.trusted_public_key || hx(v6.keyId(origin.publicKey)) !== base.key_id) {
  throw new Error("seed 1 does not reproduce the checkpoint vectors' origin key");
}
const witness11 = keypair(11);
const witness21 = keypair(21);
const graft31 = keypair(31);
const graft41 = keypair(41);
const witnessPin = [hx(witness11.publicKey), hx(witness21.publicKey)];

const checkpoint = {
  shardId: base.shard_id,
  snapshotRoot: b(base.snapshot_root),
  size: BigInt(base.size),
  signedAtUnix: BigInt(base.signed_at_unix),
  priorRoot: b(base.prior_root),
  blake3SmtRoot: b(base.blake3_smt_root),
};

/** One roster member's approval over the quorum message for this roster. */
function approval(member, rosterKeys, threshold) {
  const message = quorumV3Message(checkpoint, b(base.key_id), threshold, rosterKeys);
  const signature = slh_dsa_sha2_256s.sign(message, member.secretKey, {
    context: QUORUM_DOMAIN_V3,
    extraEntropy: false,
  });
  return { key_id_hex: hx(v6.keyId(member.publicKey)), signature_hex: hx(signature) };
}

function witnessBlock(rosterKeys, approvals, witnessStatus, threshold = 2) {
  return {
    threshold: String(threshold),
    roster: rosterKeys.map(hx).sort(),
    approvals,
    witness_status: witnessStatus,
  };
}

// Witnessed roster [origin, 11, 21], threshold 2, approvals origin + 11.
const witnessedRoster = [origin.publicKey, witness11.publicKey, witness21.publicKey];
const originApproval = approval(origin, witnessedRoster, 2);
const witnessed = witnessBlock(
  witnessedRoster,
  [originApproval, approval(witness11, witnessedRoster, 2)],
  "satisfied",
);
// The same roster with only the origin approval carried, still claiming
// satisfied: the label overstates the evidence (witness_status_mismatch).
const overstated = witnessBlock(witnessedRoster, [originApproval], "satisfied");
// Grafted roster [origin, 31, 41], approvals origin + 31: counts to the
// threshold, but no member is in the caller's witness pin, so it never
// anchors. The producer honestly labels it unsatisfied.
const graftedRoster = [origin.publicKey, graft31.publicKey, graft41.publicKey];
const grafted = witnessBlock(
  graftedRoster,
  [approval(origin, graftedRoster, 2), approval(graft31, graftedRoster, 2)],
  "unsatisfied",
);
// Legacy oversized roster: 17 real keys (the five above plus seeds
// 51..161), threshold 2, no approvals carried. Evidence only.
const legacyRoster = [
  origin.publicKey,
  witness11.publicKey,
  witness21.publicKey,
  graft31.publicKey,
  graft41.publicKey,
];
for (let s = 51; legacyRoster.length < 17; s += 10) {
  legacyRoster.push(keypair(s).publicKey);
}
const legacyWitness = witnessBlock(legacyRoster, [], "legacy_oversized_roster");
// Evidence mode configured, no pin yet: empty roster, no approvals.
const emptyWitness = witnessBlock([], [], "unsatisfied");

function fixture(name, bundle, pins, verdict, exit, reason, witnessStatus) {
  return {
    name,
    bundle,
    anchor_pin: pins.anchor ?? null,
    witness_pin: pins.witness ?? null,
    require_witness: pins.require ?? false,
    expect_verdict: verdict,
    expect_exit: exit,
    expect_reason: reason,
    expect_witness_status: witnessStatus,
  };
}

const cases = [
  // Anchored/unanchored with witness null (quorum off).
  fixture(
    "v9 anchored, witness off, pin matches carried anchor",
    v9("anchored", consistency, null),
    { anchor: anchorPin },
    "VALID",
    0,
    null,
    "off",
  ),
  fixture(
    "v9 anchored, witness off, no anchor pin supplied",
    v9("anchored", consistency, null),
    {},
    "UNANCHORED",
    3,
    "no_anchor_pin",
    "off",
  ),
  fixture(
    "v9 anchored, witness off, pin differs from carried anchor",
    v9("anchored", consistency, null),
    { anchor: wrongPin },
    "INVALID",
    1,
    "anchor_mismatch",
    "off",
  ),
  fixture(
    "v9 anchored, witness off, proof node tampered (digest restated)",
    v9("anchored", tamperedNodes, null),
    { anchor: anchorPin },
    "INVALID",
    1,
    "prior_root_mismatch",
    "off",
  ),
  fixture(
    "v9 unanchored, witness off, pin supplied but no proof carried",
    v9("unanchored", null, null),
    { anchor: anchorPin },
    "UNANCHORED",
    3,
    "no_consistency_proof",
    "off",
  ),
  // Superseded schemas: refused by name as UNANCHORED (exit 3), never
  // verified under the superseded rules, never VALID — even anchored
  // with a matching pin.
  fixture(
    "v8 superseded schema refused by name, anchored with matching pin",
    v8("anchored", consistency, null),
    { anchor: anchorPin },
    "UNANCHORED",
    3,
    "superseded_schema_v8",
    "superseded",
  ),
  fixture(
    "v7 superseded schema refused by name, anchored with matching pin",
    v7("anchored", consistency),
    { anchor: anchorPin },
    "UNANCHORED",
    3,
    "superseded_schema_v7",
    "superseded",
  ),
  fixture(
    "v6 superseded schema refused by name",
    baseBundle("olympus-checkpoint-bundle/v6"),
    { anchor: anchorPin },
    "UNANCHORED",
    3,
    "superseded_schema_v6",
    "superseded",
  ),
  // An ed25519 block injected into a v9 bundle is an unknown field.
  fixture(
    "v9 with injected ed25519 block rejected as unknown field",
    (() => {
      const bundle = v9("anchored", consistency, null);
      bundle.ed25519 = {
        scheme: "Ed25519 (RFC 8032)",
        pubkey_hex: hx(ed25519.getPublicKey(edSecret)),
        signature_hex: "00".repeat(64),
        message_hex: bundle.anchor_hash.value_hex,
        message_doc: "documentation only",
      };
      return bundle;
    })(),
    { anchor: anchorPin },
    "MALFORMED",
    2,
    "exactly the keys",
    null,
  ),
  // Tampered PQ signature: step 2 refuses before anchoring is judged.
  fixture(
    "v9 tampered PQ signature",
    (() => {
      const bundle = v9("anchored", consistency, null);
      const sig = b(bundle.pq_signature.signature_hex);
      sig[100] ^= 0x01;
      bundle.pq_signature.signature_hex = hx(sig);
      return bundle;
    })(),
    { anchor: anchorPin },
    "INVALID",
    1,
    "signature:invalid_signature",
    "off",
  ),
  // Witnessed: roster [origin, 11, 21], threshold 2, approvals origin + 11.
  fixture(
    "v9 witnessed, pin accepts roster and approvals",
    v9("anchored", consistency, witnessed),
    { anchor: anchorPin, witness: witnessPin },
    "VALID_WITNESSED",
    0,
    null,
    "satisfied",
  ),
  fixture(
    "v9 witnessed, no witness pin supplied",
    v9("anchored", consistency, witnessed),
    { anchor: anchorPin },
    "VALID",
    0,
    null,
    "unanchored",
  ),
  fixture(
    "v9 witnessed, required but no witness pin supplied",
    v9("anchored", consistency, witnessed),
    { anchor: anchorPin, require: true },
    "WITNESS_UNSATISFIED",
    3,
    "witness_required_no_pin",
    "unanchored",
  ),
  // Grafted roster [origin, 31, 41], approvals origin + 31, pin [11, 21].
  fixture(
    "v9 grafted roster counts but does not anchor against the pin",
    v9("anchored", consistency, grafted),
    { anchor: anchorPin, witness: witnessPin },
    "VALID",
    0,
    null,
    "unsatisfied",
  ),
  fixture(
    "v9 grafted roster, witness required",
    v9("anchored", consistency, grafted),
    { anchor: anchorPin, witness: witnessPin, require: true },
    "WITNESS_UNSATISFIED",
    3,
    "witness_required_unsatisfied",
    "unsatisfied",
  ),
  // Witness satisfaction never substitutes for consistency anchoring.
  fixture(
    "v9 unanchored consistency, satisfied witness",
    v9("unanchored", null, witnessed),
    { anchor: anchorPin, witness: witnessPin },
    "UNANCHORED",
    3,
    "no_consistency_proof",
    "satisfied",
  ),
  // Producer label overstating the carried approvals is INVALID.
  fixture(
    "v9 producer claims satisfied below the threshold",
    v9("anchored", consistency, overstated),
    { anchor: anchorPin, witness: witnessPin },
    "INVALID",
    1,
    "witness_status_mismatch",
    "unsatisfied",
  ),
  // Retained evidence that can never satisfy.
  fixture(
    "v9 legacy oversized roster is evidence only",
    v9("anchored", consistency, legacyWitness),
    { anchor: anchorPin },
    "VALID",
    0,
    null,
    "legacy_oversized_roster",
  ),
  fixture(
    "v9 empty roster, evidence mode without a pin yet",
    v9("anchored", consistency, emptyWitness),
    { anchor: anchorPin, witness: witnessPin },
    "VALID",
    0,
    null,
    "unsatisfied",
  ),
];

const out = {
  description:
    "Checkpoint bundle v9 differential fixtures (v8 minus the ed25519 " +
    "block; superseded v8/v7/v6 refused by name as UNANCHORED). " +
    "Each case is verified under pq_public_key, the optional anchor pin " +
    "(<size>:<root hex>), the optional witness pin (array of 128-hex " +
    "witness public keys, or null) and require_witness; verdict, exit " +
    "code, reason and witness status must agree across the JS, Rust and " +
    "Python bundle verifiers.",
  generator: "verifiers/test_vectors/generate_checkpoint_bundle_v9_vectors.js",
  pq_public_key: base.trusted_public_key,
  cases,
};
const target = path.join(__dirname, "checkpoint_bundle_v9_vectors.json");
fs.writeFileSync(target, JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${target} (${cases.length} cases)`);
