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

// `TextEncoder` would write a lone surrogate as U+FFFD, so two different shard
// names would share one signed digest.
{
  const h = new Uint8Array(32);
  assert.throws(() => v6.transitionMessage("\ud800", h, h, 1), /lone surrogate/);
  assert.throws(() => v6.smtRootMessage("\ud800", h, 1, h), /lone surrogate/);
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

// Integer width (differential corpus N13/N15): a u64 size must stay exact
// until the capacity check, and a digest-construction failure must not be
// reported as an invalid signature.
function expectCode(name, fn, code) {
  assert.throws(
    fn,
    (e) => e instanceof v6.CheckpointV6Error && e.code === code,
    `${name}: expected ${code}`,
  );
  console.log(`PASS  ${name}`);
}
const U64_MAX = "18446744073709551615";
expectCode(
  "record size u64 max is record:size_too_large, not a rounded malformed size",
  () =>
    v6.verifyRecord(
      { ...base, size: U64_MAX },
      b(v.base.record_leaf),
      v.base.record_siblings.map(b),
      v.base.record_bits,
      v.base.record_index,
      b(v.base.trusted_public_key),
      b(v.base.key_id),
      b(v.base.signature),
    ),
  "record:size_too_large",
);
expectCode(
  "append size u64 max is append:index_mismatch",
  () =>
    v6.verifyCheckpoint(
      { ...base, size: U64_MAX },
      b(v.base.append_leaf),
      v.base.append_siblings.map(b),
      v.base.append_bits,
      b(v.base.trusted_public_key),
      b(v.base.key_id),
      b(v.base.signature),
    ),
  "append:index_mismatch",
);
// Out-of-domain size (corpus N13-size-negative / N13-size-over-u64): a
// negative size or one of 2^64 and above is malformed, refused with a
// RangeError before any tree check, never a tree verdict.
function expectMalformedSize(name, fn) {
  assert.throws(
    fn,
    (e) => e instanceof RangeError && /not a u64/.test(e.message),
    `${name}: expected RangeError, not a CheckpointV6Error`,
  );
  console.log(`PASS  ${name}`);
}
const appendWithSize = (size) => () =>
  v6.verifyCheckpoint(
    { ...base, size },
    b(v.base.append_leaf),
    v.base.append_siblings.map(b),
    v.base.append_bits,
    b(v.base.trusted_public_key),
    b(v.base.key_id),
    b(v.base.signature),
  );
const recordWithSize = (size) => () =>
  v6.verifyRecord(
    { ...base, size },
    b(v.base.record_leaf),
    v.base.record_siblings.map(b),
    v.base.record_bits,
    v.base.record_index,
    b(v.base.trusted_public_key),
    b(v.base.key_id),
    b(v.base.signature),
  );
const U64_OVER = "18446744073709551616";
expectMalformedSize("append size -1 (number) is malformed", appendWithSize(-1));
expectMalformedSize("append size -1 (string) is malformed", appendWithSize("-1"));
expectMalformedSize("append size -1 (BigInt) is malformed", appendWithSize(-1n));
expectMalformedSize("append size 2^64 is malformed", appendWithSize(U64_OVER));
expectMalformedSize("record size -1 is malformed", recordWithSize("-1"));
expectMalformedSize("record size 2^64 is malformed", recordWithSize(U64_OVER));
assert.throws(
  () =>
    v6.verifyCheckpoint(
      { ...base, signedAtUnix: -1 },
      b(v.base.append_leaf),
      v.base.append_siblings.map(b),
      v.base.append_bits,
      b(v.base.trusted_public_key),
      b(v.base.key_id),
      b(v.base.signature),
    ),
  (e) => e instanceof RangeError && /not a u64/.test(e.message),
  "negative signed_at_unix: expected RangeError, not signature:invalid_signature",
);
console.log("PASS  negative signed_at_unix is malformed, not invalid_signature");

console.log(`checkpoint v6: digests, anchor and ${v.cases.length} cases OK`);
