#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Generate checkpoint_bundle_v7_vectors.json: shared differential bundle
 * fixtures consumed identically by the JS, Rust and Python bundle
 * verifiers (Phase 3 PR-5). The checkpoint, append path and SLH-DSA
 * signature come from checkpoint_v6_vectors.json (producer crate); the
 * Ed25519 seal uses the same fixed test secret as
 * verifiers/javascript/test_verify_checkpoint.js. The consistency proof
 * anchors at size 4: frontier cover of [0, 4) is append_siblings[2] (the
 * subtree root of leaves 0..3) and the suffix cover of [4, 5) is the
 * append leaf, folding to prior_root and snapshot_root respectively.
 *
 *   node verifiers/test_vectors/generate_checkpoint_bundle_v7_vectors.js
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { createRequire } = require("module");
const jsRequire = createRequire(path.join(__dirname, "../javascript/package.json"));
const { ed25519 } = jsRequire("@noble/curves/ed25519.js");
const v6 = require("../javascript/checkpoint_v6.js");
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
  bundle.ed25519.message_hex = hx(anchor);
  bundle.ed25519.signature_hex = hx(ed25519.sign(anchor, edSecret));
  return bundle;
}

function baseBundle(schema) {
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
    ed25519: {
      scheme: "Ed25519 (RFC 8032)",
      pubkey_hex: hx(ed25519.getPublicKey(edSecret)),
      signature_hex: "",
      message_hex: "",
      message_doc: "documentation only",
    },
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

function v7(anchoring, block) {
  const bundle = baseBundle("olympus-checkpoint-bundle/v7");
  // Producer field order: schema, anchoring, checkpoint, ..., consistency.
  const ordered = { schema: bundle.schema, anchoring };
  for (const k of ["checkpoint", "append", "digests", "pq_signature", "ed25519", "anchor_hash"]) {
    ordered[k] = bundle[k];
  }
  ordered.consistency = block;
  return ordered;
}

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

const cases = [
  {
    name: "v7 anchored, pin matches carried anchor",
    bundle: v7("anchored", consistency),
    anchor_pin: anchorPin,
    expect_verdict: "VALID",
    expect_exit: 0,
    expect_reason: null,
  },
  {
    name: "v7 anchored, no anchor pin supplied",
    bundle: v7("anchored", consistency),
    anchor_pin: null,
    expect_verdict: "UNANCHORED",
    expect_exit: 3,
    expect_reason: "no_anchor_pin",
  },
  {
    name: "v7 anchored, pin differs from carried anchor",
    bundle: v7("anchored", consistency),
    anchor_pin: wrongPin,
    expect_verdict: "INVALID",
    expect_exit: 1,
    expect_reason: "anchor_mismatch",
  },
  {
    name: "v7 anchored, proof node tampered (digest restated)",
    bundle: v7("anchored", tamperedNodes),
    anchor_pin: anchorPin,
    expect_verdict: "INVALID",
    expect_exit: 1,
    expect_reason: "prior_root_mismatch",
  },
  {
    name: "v7 unanchored, pin supplied but no proof carried",
    bundle: v7("unanchored", null),
    anchor_pin: anchorPin,
    expect_verdict: "UNANCHORED",
    expect_exit: 3,
    expect_reason: "no_consistency_proof",
  },
  {
    name: "v6 legacy bundle verifies as UNANCHORED",
    bundle: baseBundle("olympus-checkpoint-bundle/v6"),
    anchor_pin: anchorPin,
    expect_verdict: "UNANCHORED",
    expect_exit: 3,
    expect_reason: "legacy_v6_no_consistency_proof",
  },
];

const out = {
  description:
    "Checkpoint bundle v7 differential fixtures (Phase 3 PR-5). Each case is " +
    "verified under pq_public_key and the optional anchor pin " +
    "(<size>:<root hex>); verdict, exit code and reason must agree across " +
    "the JS, Rust and Python bundle verifiers.",
  generator: "verifiers/test_vectors/generate_checkpoint_bundle_v7_vectors.js",
  pq_public_key: base.trusted_public_key,
  cases,
};
const target = path.join(__dirname, "checkpoint_bundle_v7_vectors.json");
fs.writeFileSync(target, JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${target} (${cases.length} cases)`);
