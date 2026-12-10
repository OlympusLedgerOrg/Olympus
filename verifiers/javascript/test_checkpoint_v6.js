// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// The JavaScript v6 checkpoint verifier must reproduce every digest in the
// shared ADR-0048 step 4 vectors and reach each case's verdict for exactly
// its pinned reason code.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const v6 = require("./checkpoint_v6.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../test_vectors/checkpoint_v6_vectors.json"), "utf8"),
);
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");

assert.strictEqual(v.suite, v6.PQ_SUITE);
assert.deepStrictEqual(v.domains, {
  smt_root: "OLY:SMT:ROOT:V2",
  transition: "OLY:SNAPSHOT:PERSIST:V2",
});

function checkpointOf(f) {
  return {
    shardId: f.shard_id,
    snapshotRoot: b(f.snapshot_root),
    size: f.size,
    signedAtUnix: f.signed_at_unix,
    priorRoot: b(f.prior_root),
    blake3SmtRoot: b(f.blake3_smt_root),
  };
}

// The base digests, the signed message and the anchor.
const base = checkpointOf(v.base);
const d = v6.digests(base);
assert.strictEqual(hx(d.statement), v.digests.statement);
assert.strictEqual(hx(d.transition), v.digests.transition);
assert.strictEqual(hx(d.smtRoot), v.digests.smt_root);
assert.strictEqual(hx(v6.keyId(b(v.base.trusted_public_key))), v.base.key_id);
assert.strictEqual(hx(v6.pqMessage(b(v.base.key_id), d)), v.digests.pq_message);
assert.strictEqual(
  hx(v6.anchorHash(base, b(v.base.key_id), b(v.base.signature))),
  v.digests.anchor_hash,
);

function mutate(fields, m) {
  const out = structuredClone(fields);
  if ("set" in m) {
    out[m.set] = m.value;
  } else if ("flip" in m) {
    const bytes = b(out[m.flip]);
    bytes[m.byte] ^= 0x01;
    out[m.flip] = hx(bytes);
  } else if ("truncate" in m) {
    out[m.truncate] = out[m.truncate].slice(0, 2 * m.bytes);
  } else {
    throw new Error(`unknown mutation ${JSON.stringify(m)}`);
  }
  return out;
}

function run(kind, f) {
  const cp = checkpointOf(f);
  const pk = b(f.trusted_public_key);
  if (kind === "checkpoint") {
    v6.verifyCheckpoint(
      cp,
      b(f.append_leaf),
      f.append_siblings.map(b),
      f.append_bits,
      pk,
      b(f.key_id),
      b(f.signature),
    );
  } else if (kind === "record") {
    v6.verifyRecord(
      cp,
      b(f.record_leaf),
      f.record_siblings.map(b),
      f.record_bits,
      f.record_index,
      pk,
      b(f.key_id),
      b(f.signature),
    );
  } else {
    throw new Error(`unknown case kind ${kind}`);
  }
}

for (const c of v.cases) {
  const fields = c.mutations.reduce(mutate, v.base);
  if (c.expect_valid) {
    assert.strictEqual(c.expect_error, null, c.note);
    run(c.kind, fields);
  } else {
    assert.throws(
      () => run(c.kind, fields),
      (e) => e instanceof v6.CheckpointV6Error && e.code === c.expect_error,
      `${c.note}: expected ${c.expect_error}`,
    );
  }
}

console.log(`checkpoint v6: digests, anchor and ${v.cases.length} cases OK`);
