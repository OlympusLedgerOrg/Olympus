// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// The JavaScript redaction commitment port must reproduce every opening, fold,
// table and nullifier in the shared ADR-0048 step 7 vectors, and reject the
// tampered ones.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const r = require("./redaction_v4.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../test_vectors/redaction_v4_vectors.json"), "utf8"),
);
const hx = (u) => Buffer.from(u).toString("hex");
const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));

// The vectors still list the retired Ed25519 V4 bundle domain; nothing here
// encodes a V4 payload any more.
const { bundle: retiredV4Bundle, ...domains } = v.domains;
assert.strictEqual(retiredV4Bundle, "OLY:REDACTION_BUNDLE:V4");
assert.deepStrictEqual(domains, r.DOMAINS);
assert.strictEqual(v.min_segments, r.MIN_SEGMENTS);
assert.strictEqual(v.max_segments, r.MAX_SEGMENTS);

const secret = bytes(v.blind_secret);
const doc = bytes(v.content_hash);
const scope = { formatTag: v.blinding_format, shardId: v.shard_id, contentHash: doc };
for (const o of v.openings) {
  const content = r.contentDigest(o.segment_id, bytes(o.bytes_hex));
  assert.strictEqual(hx(content), o.content, `content ${o.segment_id}`);
  const blinding = r.deriveBlinding(secret, scope, o.segment_id);
  assert.strictEqual(hx(blinding), o.blinding, `blinding ${o.segment_id}`);
  const c = r.commitment(content, blinding);
  assert.strictEqual(hx(c), o.commitment, `commitment ${o.segment_id}`);
  assert.strictEqual(hx(r.leaf(c)), o.leaf, `leaf ${o.segment_id}`);
}

for (const f of v.folds) {
  assert.strictEqual(r.treeDepth(f.n), f.depth, `depth ${f.n}`);
  assert.strictEqual(hx(r.foldRoot(f.leaves.map(bytes))), f.root, `root ${f.n}`);
}
// C1-P3-4: the root binds N, so a leaf set for one count never folds to another's root.
assert.strictEqual(v.count_forgeries.length, 2);
for (const f of v.count_forgeries) {
  assert.notStrictEqual(hx(r.foldRoot(f.leaves.map(bytes))), f.anchored_root, f.note);
}
assert.throws(() => r.foldRoot([]), { name: "RangeError", message: /need at least 2/ });
assert.throws(() => r.foldRoot([new Uint8Array(32)]), {
  name: "RangeError",
  message: /1 segment\(s\); need at least 2/,
});
assert.throws(() => r.foldRoot(new Array(r.MAX_SEGMENTS + 1).fill(new Uint8Array(32))), {
  name: "RangeError",
  message: /65537 segments exceed 65536/,
});

function replay(b) {
  const leaves = [];
  const rows = [];
  for (const s of b.segments) {
    const value = s.redacted ? s.leaf : s.blinding;
    leaves.push(
      s.redacted
        ? bytes(s.leaf)
        : r.revealedLeaf(s.segment_id, bytes(s.bytes_hex), bytes(s.blinding)),
    );
    rows.push({
      segmentId: s.segment_id,
      redacted: s.redacted,
      artifactOffset: s.artifact_offset,
      artifactLength: s.artifact_length,
      label: new TextEncoder().encode(s.label),
      valueHex: value,
    });
  }
  return { root: r.foldRoot(leaves), table: r.tableHash(rows) };
}

for (const b of v.bundles) {
  const { root, table } = replay(b);
  assert.strictEqual(hx(root), b.original_root, b.note);
  assert.strictEqual(hx(table), b.table_hash, b.note);
  assert.strictEqual(hx(r.redactionNullifier(root, table, b.recipient_id)), b.nullifier, b.note);
}

for (const b of v.negative_bundles) {
  assert.strictEqual(b.expect, "root_mismatch");
  assert.notStrictEqual(hx(replay(b).root), b.original_root, b.note);
}

console.log(
  `redaction v4 vectors: ${v.openings.length} openings, ${v.folds.length} folds, ` +
    `${v.bundles.length} bundles, ${v.negative_bundles.length} negatives ok`,
);
