#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Build a checkpoint bundle (v9 shape, unanchored) from the shared
 * checkpoint vectors (the checkpoint, append path and SLH-DSA signature
 * all come from the producer crate) and exercise verify.js: the CLI exit
 * codes, and every check rejecting a tampered bundle for its own reason.
 * The shared v9 differential fixtures cover the witness ladder
 * (VALID_WITNESSED, WITNESS_UNSATISFIED, grafted and legacy rosters),
 * superseded v8/v7/v6 refusal by name, and injected-`ed25519` rejection.
 */
"use strict";

const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const v6 = require("./checkpoint_v6.js");
const {
  verifyBundle,
  parseBundleJson,
  MalformedBundle,
  VerificationFailure,
} = require("./verify.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../test_vectors/checkpoint_v6_vectors.json"), "utf8"),
);
const base = v.base;
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");
const pinned = b(base.trusted_public_key);

/** Recompute the anchor digest, as the producer does. */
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
  return bundle;
}

/** Restate the convenience digests block from the checkpoint fields. */
function restateDigests(bundle) {
  const c = bundle.checkpoint;
  const d = v6.digests({
    shardId: c.shard_id,
    snapshotRoot: b(c.snapshot_root),
    size: BigInt(c.size),
    signedAtUnix: BigInt(c.signed_at_unix),
    priorRoot: b(c.prior_root),
    blake3SmtRoot: b(c.blake3_smt_root),
  });
  bundle.digests.statement = hx(d.statement);
  bundle.digests.transition = hx(d.transition);
  bundle.digests.smt_root = hx(d.smtRoot);
  return bundle;
}

// Field names and layout mirror src-tauri/src/api/checkpoint_bundle.rs.
const bundle = sealAnchor({
  schema: "olympus-checkpoint-bundle/v9",
  anchoring: "unanchored",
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
  anchor_hash: {
    algorithm: "BLAKE3",
    domain: "OLY:CHECKPOINT_ANCHOR:V3",
    value_hex: "",
    recompute_doc: "documentation only",
  },
  consistency: null,
  witness: null,
});

// The vectors' anchor digest is the one the producer would stamp.
assert.equal(bundle.anchor_hash.value_hex, v.digests.anchor_hash);

const unanchored = verifyBundle(bundle, pinned);
assert.equal(unanchored.verdict, "UNANCHORED");
assert.equal(unanchored.reason, "no_consistency_proof");
assert.equal(unanchored.witness_status, "off");
console.log("PASS  v9 bundle without a proof is UNANCHORED, never VALID");
// Superseded schemas are refused by name as UNANCHORED, never VALID,
// without checking their cryptography.
for (const [schema, reason] of [
  ["olympus-checkpoint-bundle/v8", "superseded_schema_v8"],
  ["olympus-checkpoint-bundle/v7", "superseded_schema_v7"],
  ["olympus-checkpoint-bundle/v6", "superseded_schema_v6"],
]) {
  const r = verifyBundle({ ...bundle, schema }, pinned);
  assert.equal(r.verdict, "UNANCHORED", schema);
  assert.equal(r.reason, reason, schema);
  assert.equal(r.witness_status, "superseded", schema);
  assert.match(r.lines[0], /superseded schema .* refused by name/);
}
console.log("PASS  superseded v8/v7/v6 refused by name as UNANCHORED");

// The object entry point must classify like the text parser: a
// superseded bundle carrying a value JSON text cannot represent is
// MALFORMED, never UNANCHORED by name. Positive control: the clean
// superseded bundle above still returns UNANCHORED.
for (const [name, extra, needle] of [
  ["lone-surrogate value", { extra: "\ud800" }, "lone-surrogate string escape"],
  ["lone-surrogate key", { ["\udc00"]: null }, "lone-surrogate string escape"],
  ["nested lone surrogate", { extra: [{ deep: "x\ud800y" }] }, "lone-surrogate string escape"],
  ["non-finite number", { number: Infinity }, "number is not finite"],
  ["NaN", { number: NaN }, "number is not finite"],
]) {
  assert.throws(
    () => verifyBundle({ schema: "olympus-checkpoint-bundle/v8", ...extra }, pinned),
    (e) => e instanceof MalformedBundle && e.message.includes(needle),
    `superseded bundle with ${name}: expected MalformedBundle mentioning ${needle}`,
  );
}
const cyclic = { schema: "olympus-checkpoint-bundle/v8" };
cyclic.self = cyclic;
assert.throws(
  () => verifyBundle(cyclic, pinned),
  (e) => e instanceof MalformedBundle && e.message.includes("cycle"),
  "cyclic bundle object: expected MalformedBundle mentioning cycle",
);
console.log("PASS  unrepresentable values are malformed before superseded refusal (object entry)");

function expectRejection(name, tamper, kind, needle, key = pinned) {
  const t = tamper(structuredClone(bundle));
  assert.throws(
    () => verifyBundle(t, key),
    (e) => e instanceof kind && e.message.includes(needle),
    `${name}: expected ${kind.name} mentioning ${JSON.stringify(needle)}`,
  );
  console.log(`PASS  ${name}`);
}

const flipHex = (h, i) => {
  const bytes = b(h);
  bytes[i] ^= 0x01;
  return hx(bytes);
};

// Schema and encoding (exit 2).
expectRejection(
  "array that coerces to a superseded schema",
  (t) => ({ ...t, schema: ["olympus-checkpoint-bundle/v8"] }),
  MalformedBundle,
  "unsupported bundle schema",
);
expectRejection(
  "v5 bundle refused as pre-BLAKE3",
  (t) => ({ ...t, schema: "olympus-checkpoint-bundle/v5" }),
  MalformedBundle,
  "predates the BLAKE3 snapshot tree",
);
expectRejection(
  "unknown schema",
  (t) => ({ ...t, schema: "olympus-checkpoint-bundle/v10" }),
  MalformedBundle,
  "unsupported bundle schema",
);
expectRejection(
  "a leftover Baby Jubjub block",
  (t) => ({ ...t, bjj_eddsa_poseidon: {} }),
  MalformedBundle,
  "exactly the keys",
);
expectRejection(
  "format 2 checkpoint",
  (t) => ((t.checkpoint.format_version = "2"), t),
  MalformedBundle,
  "format_version",
);
expectRejection(
  "path-like shard id",
  (t) => ((t.checkpoint.shard_id = "../files"), t),
  MalformedBundle,
  "shard identifier",
);
expectRejection(
  "size with a leading zero",
  (t) => ((t.checkpoint.size = `0${t.checkpoint.size}`), t),
  MalformedBundle,
  "checkpoint.size",
);
expectRejection(
  "size as a JSON number",
  (t) => ((t.checkpoint.size = Number(t.checkpoint.size)), t),
  MalformedBundle,
  "checkpoint.size",
);
expectRejection(
  "uppercase root hex",
  (t) => ((t.checkpoint.snapshot_root = t.checkpoint.snapshot_root.toUpperCase()), t),
  MalformedBundle,
  "checkpoint.snapshot_root",
);
expectRejection(
  "append path one sibling short",
  (t) => (t.append.append_siblings.pop(), t),
  MalformedBundle,
  "append.append_siblings",
);
expectRejection(
  "missing PQ signature",
  (t) => {
    delete t.pq_signature;
    return t;
  },
  MalformedBundle,
  "exactly the keys",
);
expectRejection(
  "other PQ suite",
  (t) => ((t.pq_signature.suite = "slh-dsa-sha2-192s"), t),
  MalformedBundle,
  "pq_signature.suite",
);

// Cryptographic checks (exit 1), each failing at its own step.
expectRejection(
  "stated digest that the fields do not produce",
  (t) => ((t.digests.statement = "00".repeat(32)), t),
  VerificationFailure,
  "[1/5 digests] digests.statement",
);
expectRejection(
  "relabelled shard with restated digests and a resealed anchor",
  (t) => sealAnchor(restateDigests(((t.checkpoint.shard_id = "other"), t))),
  VerificationFailure,
  "[2/5 checkpoint] signature:invalid_signature",
);
expectRejection(
  "moved signing time",
  (t) =>
    sealAnchor(
      restateDigests(((t.checkpoint.signed_at_unix = String(base.signed_at_unix + 1)), t)),
    ),
  VerificationFailure,
  "[2/5 checkpoint] signature:invalid_signature",
);
expectRejection(
  "SMT root swapped",
  (t) =>
    sealAnchor(
      restateDigests(
        ((t.checkpoint.blake3_smt_root = flipHex(t.checkpoint.blake3_smt_root, 0)), t),
      ),
    ),
  VerificationFailure,
  "[2/5 checkpoint] signature:invalid_signature",
);
expectRejection(
  "append path direction flipped",
  (t) => ((t.append.append_bits[0] ^= 1), t),
  VerificationFailure,
  "[2/5 checkpoint] append:index_mismatch",
);
expectRejection(
  "prior root changed",
  (t) =>
    sealAnchor(
      restateDigests(((t.checkpoint.prior_root = flipHex(t.checkpoint.prior_root, 31)), t)),
    ),
  VerificationFailure,
  "[2/5 checkpoint] append:prior_root_mismatch",
);
expectRejection(
  "size zero",
  (t) => sealAnchor(restateDigests(((t.checkpoint.size = "0"), t))),
  VerificationFailure,
  "[2/5 checkpoint] empty_checkpoint",
);
expectRejection(
  "PQ signature byte flipped",
  (t) =>
    sealAnchor(((t.pq_signature.signature_hex = flipHex(t.pq_signature.signature_hex, 100)), t)),
  VerificationFailure,
  "[2/5 checkpoint] signature:invalid_signature",
);
expectRejection(
  "pinned key is another key",
  (t) => t,
  VerificationFailure,
  "[2/5 checkpoint] signature:key_id_mismatch",
  new Uint8Array(64).fill(1),
);
expectRejection(
  "anchor digest changed",
  (t) => ((t.anchor_hash.value_hex = "00".repeat(32)), t),
  VerificationFailure,
  "[3/5 anchor]",
);
expectRejection(
  "injected ed25519 block is an unknown field",
  (t) => ((t.ed25519 = { scheme: "Ed25519 (RFC 8032)" }), t),
  MalformedBundle,
  "exactly the keys",
);

// The CLI maps the verdicts to exit codes.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "olympus-bundle-v9-"));
function cli(b_, key = base.trusted_public_key, extra = []) {
  const file = path.join(tmp, `b${Math.random().toString(16).slice(2)}.json`);
  fs.writeFileSync(file, JSON.stringify(b_));
  try {
    const out = execFileSync(
      "node",
      [
        path.join(__dirname, "verify.js"),
        "verify-checkpoint",
        "--bundle",
        file,
        "--pq-public-key",
        key,
        ...extra,
      ],
      { stdio: "pipe" },
    );
    return { status: 0, out: out.toString(), err: "" };
  } catch (e) {
    if (typeof e.status !== "number") throw e;
    return { status: e.status, out: e.stdout.toString(), err: e.stderr.toString() };
  }
}
assert.equal(cli(bundle).status, 3); // v9 without a proof: UNANCHORED
assert.equal(cli({ ...bundle, schema: "olympus-checkpoint-bundle/v8" }).status, 3); // superseded: UNANCHORED
const wrongKey = cli(bundle, "01".repeat(64));
assert.equal(wrongKey.status, 1);
assert.match(wrongKey.err, /key_id_mismatch/);
const v5 = cli({ ...bundle, schema: "olympus-checkpoint-bundle/v5" });
assert.equal(v5.status, 2);
assert.match(v5.err, /predates the BLAKE3 snapshot tree/);
const upper = cli(bundle, "AB".repeat(64));
assert.equal(upper.status, 2);
assert.match(upper.err, /--pq-public-key must be 128 lowercase hexadecimal characters/);
// Duplicate JSON keys are malformed, never last-wins: a bundle whose bytes
// state two schemas or two sizes must not verify against whichever value
// came last (differential corpus N28b/N28d accepted before this check; the
// Rust verifier's serde parser refuses the same bytes as a duplicate field).
function cliRaw(text) {
  const file = path.join(tmp, `raw${Math.random().toString(16).slice(2)}.json`);
  fs.writeFileSync(file, text);
  try {
    execFileSync(
      "node",
      [
        path.join(__dirname, "verify.js"),
        "verify-checkpoint",
        "--bundle",
        file,
        "--pq-public-key",
        base.trusted_public_key,
      ],
      { stdio: "pipe" },
    );
    return { status: 0 };
  } catch (e) {
    if (typeof e.status !== "number") throw e;
    return { status: e.status, out: e.stdout.toString(), err: e.stderr.toString() };
  }
}
const bundleText = JSON.stringify(bundle);
for (const spelling of ["0.0", "1e0", "-0"]) {
  const raw = bundleText.replace(/"append_bits":\[[01]/, `"append_bits":[${spelling}`);
  assert.notEqual(raw, bundleText);
  const bad = cliRaw(raw);
  assert.equal(bad.status, 2);
  assert.match(bad.err, /append_bits entries must be literal/);
}
for (const [block, field] of [
  ["digests", "doc"],
  ["pq_signature", "doc"],
  ["anchor_hash", "recompute_doc"],
]) {
  const copy = structuredClone(bundle);
  copy[block][field] = null;
  assert.throws(
    () => verifyBundle(copy, pinned),
    (e) => e instanceof MalformedBundle && e.message.includes(`${block}.${field}`),
  );
}
const padded = bundleText + " ".repeat(2 * 1024 * 1024 - Buffer.byteLength(bundleText));
assert.equal(cliRaw(padded).status, 3);
assert.equal(cliRaw(padded + " ").status, 2);
const invalidUtf8 = Buffer.from(bundleText);
const docOffset = invalidUtf8.indexOf('"doc":"');
assert.ok(docOffset >= 0);
invalidUtf8[docOffset + 7] = 0xff;
assert.equal(cliRaw(invalidUtf8).status, 2);
console.log("PASS  strict append bits, text fields and CLI bundle limit");
const dupSchema = cliRaw(
  bundleText.replace(
    '"schema":"olympus-checkpoint-bundle/v9"',
    '"schema":"olympus-checkpoint-bundle/v5","schema":"olympus-checkpoint-bundle/v9"',
  ),
);
assert.equal(dupSchema.status, 2);
assert.match(dupSchema.err, /MALFORMED: duplicate JSON object key "schema"/);
console.log("PASS  duplicate top-level schema key refused as malformed");
const dupSize = cliRaw(
  bundleText.replace(`"size":"${base.size}"`, `"size":"999","size":"${base.size}"`),
);
assert.equal(dupSize.status, 2);
assert.match(dupSize.err, /MALFORMED: duplicate JSON object key "size"/);
console.log("PASS  duplicate nested size key refused as malformed");
const legacy = cliRaw(
  String.raw`{"schema":"olympus-checkpoint-bundle/v8","extra":"\ud83d\ude00","number":1e10}`,
);
assert.equal(legacy.status, 3);
assert.match(legacy.out, /superseded schema .* refused by name/);
for (const [field, reason] of [
  [String.raw`"\ud800":null`, /lone-surrogate string escape/],
  [String.raw`"extra":"\udc00"`, /lone-surrogate string escape/],
  ['"number":1e999', /number is not finite/],
]) {
  const malformedLegacy = cliRaw(`{"schema":"olympus-checkpoint-bundle/v8",${field}}`);
  assert.equal(malformedLegacy.status, 2);
  assert.match(malformedLegacy.err, reason);
}
console.log("PASS  lexical JSON errors are malformed before superseded-schema refusal");
assert.throws(
  () => parseBundleJson('{"a":[{"b":1,"b":2}]}'),
  (e) => e instanceof MalformedBundle && e.message.includes('duplicate JSON object key "b"'),
);
assert.deepStrictEqual(parseBundleJson('{"a":"x\\"y","b":[1,-2.5e3,true,null]}'), {
  a: 'x"y',
  b: [1, -2500, true, null],
});
console.log("PASS  strict bundle JSON parser (duplicates at any depth)");

// Shared differential fixtures: verdict, exit code, reason and witness
// status must agree across the JS, Rust and Python bundle verifiers
// (checkpoint-quorum PR-4).
const fixtures = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, "../test_vectors/checkpoint_bundle_v9_vectors.json"),
    "utf8",
  ),
);
for (const c of fixtures.cases) {
  const pin =
    c.anchor_pin === null
      ? null
      : {
          size: BigInt(c.anchor_pin.split(":")[0]),
          root: b(c.anchor_pin.split(":")[1]),
        };
  const witnessOptions = {
    pin: c.witness_pin === null ? null : c.witness_pin.map(b),
    require: c.require_witness,
  };
  if (c.expect_verdict === "MALFORMED") {
    assert.throws(
      () => verifyBundle(c.bundle, b(fixtures.pq_public_key), pin, witnessOptions),
      (e) => e instanceof MalformedBundle && e.message.includes(c.expect_reason),
      c.name,
    );
  } else if (c.expect_verdict === "INVALID") {
    assert.throws(
      () => verifyBundle(c.bundle, b(fixtures.pq_public_key), pin, witnessOptions),
      (e) => e instanceof VerificationFailure && e.message.includes(c.expect_reason),
      c.name,
    );
  } else {
    const r = verifyBundle(c.bundle, b(fixtures.pq_public_key), pin, witnessOptions);
    assert.equal(r.verdict, c.expect_verdict, c.name);
    assert.equal(r.reason, c.expect_reason, c.name);
    assert.equal(r.witness_status, c.expect_witness_status, c.name);
    // The witness line travels with every verdict, UNANCHORED included.
    assert.ok(
      r.lines.some((line) => line.includes("witness")),
      `${c.name}: witness line missing`,
    );
  }
  console.log(`PASS  differential fixture: ${c.name}`);
}
// The anchoring label must agree with the consistency block.
{
  const anchored = fixtures.cases[0].bundle;
  const lying = structuredClone(anchored);
  lying.anchoring = "unanchored";
  assert.throws(
    () => verifyBundle(lying, pinned),
    (e) => e instanceof MalformedBundle && e.message.includes("anchoring label disagrees"),
  );
  console.log("PASS  anchoring label disagreeing with consistency block is malformed");
}
// consistency.nodes is capped at 2 * SNAPSHOT_DEPTH (64): 64 get past the
// count check (and fail later, on the proof), 65 are malformed.
{
  const c = fixtures.cases[0];
  const key = b(fixtures.pq_public_key);
  const pin = {
    size: BigInt(c.anchor_pin.split(":")[0]),
    root: b(c.anchor_pin.split(":")[1]),
  };
  const withNodes = (n) => {
    const bundle = structuredClone(c.bundle);
    bundle.consistency.nodes = Array(n).fill(c.bundle.consistency.nodes[0]);
    return bundle;
  };
  try {
    verifyBundle(withNodes(64), key, pin);
  } catch (e) {
    assert.ok(!e.message.includes("at most"), `64 nodes refused: ${e.message}`);
  }
  assert.throws(
    () => verifyBundle(withNodes(65), key, pin),
    (e) => e instanceof MalformedBundle && e.message.includes("at most 64 entries"),
  );
  console.log("PASS  consistency.nodes capped at 64");
}

// Witness block shape: the producer label must agree with the roster, and
// the roster is canonical. Each mutation is malformed before any
// signature is checked.
{
  const witnessed = fixtures.cases.find((c) => c.expect_verdict === "VALID_WITNESSED");
  const anchorPin = {
    size: BigInt(witnessed.anchor_pin.split(":")[0]),
    root: b(witnessed.anchor_pin.split(":")[1]),
  };
  const witnessPin = witnessed.witness_pin.map(b);
  for (const require of [false, true]) {
    assert.throws(
      () => verifyBundle(witnessed.bundle, pinned, anchorPin, { pin: [], require }),
      TypeError,
    );
    const omitted = verifyBundle(witnessed.bundle, pinned, anchorPin, { require });
    assert.equal(omitted.verdict, require ? "WITNESS_UNSATISFIED" : "VALID");
    assert.equal(omitted.reason, require ? "witness_required_no_pin" : null);
  }
  const expectWitnessMalformed = (name, mutate, needle) => {
    const t = structuredClone(witnessed.bundle);
    mutate(t.witness);
    assert.throws(
      () => verifyBundle(t, pinned, anchorPin, { pin: witnessPin }),
      (e) => e instanceof MalformedBundle && e.message.includes(needle),
      name,
    );
    console.log(`PASS  ${name}`);
  };
  expectWitnessMalformed(
    "witness roster out of canonical order",
    (w) => w.roster.reverse(),
    "sorted and deduplicated",
  );
  expectWitnessMalformed(
    "witness roster of one",
    (w) => {
      w.roster = w.roster.slice(0, 1);
      w.approvals = w.approvals.slice(0, 1);
    },
    "at least two members",
  );
  expectWitnessMalformed(
    "witness threshold of one",
    (w) => (w.threshold = "1"),
    "witness.threshold",
  );
  expectWitnessMalformed(
    "witness threshold above the roster",
    (w) => (w.threshold = "4"),
    "witness.threshold",
  );
  expectWitnessMalformed(
    "legacy label on a roster within the cap",
    (w) => (w.witness_status = "legacy_oversized_roster"),
    "requires a roster over the cap",
  );
  expectWitnessMalformed(
    "more approvals than roster members",
    (w) => w.approvals.push(w.approvals[0], w.approvals[0]),
    "must not outnumber roster members",
  );
  expectWitnessMalformed(
    "empty roster claiming satisfied",
    (w) => {
      w.roster = [];
      w.approvals = [];
    },
    "empty witness roster",
  );
  // A v9 bundle without the witness key is malformed, not witness absent.
  const noWitness = structuredClone(witnessed.bundle);
  delete noWitness.witness;
  assert.throws(
    () => verifyBundle(noWitness, pinned, anchorPin),
    (e) => e instanceof MalformedBundle && e.message.includes("exactly the keys"),
  );
  console.log("PASS  v9 bundle without a witness key is malformed");
  // Consistency unanchored outranks a required witness: UNANCHORED, with
  // the satisfied witness line included, never WITNESS_UNSATISFIED.
  const unanchored = fixtures.cases.find(
    (c) => c.name === "v9 unanchored consistency, satisfied witness",
  );
  const r = verifyBundle(unanchored.bundle, pinned, anchorPin, {
    pin: witnessPin,
    require: true,
  });
  assert.equal(r.verdict, "UNANCHORED");
  assert.equal(r.witness_status, "satisfied");
  console.log("PASS  unanchored consistency outranks a required witness");

  // The CLI witness pin file: VALID_WITNESSED names both anchors, a
  // required witness without a pin exits 3, and a malformed or empty pin
  // file fails closed with exit 2.
  const pinFile = path.join(tmp, "witnesses.json");
  fs.writeFileSync(pinFile, JSON.stringify({ witnesses: witnessed.witness_pin }));
  const witnessedCli = cli(witnessed.bundle, base.trusted_public_key, [
    "--anchor",
    witnessed.anchor_pin,
    "--witness-pin",
    pinFile,
  ]);
  assert.equal(witnessedCli.status, 0);
  assert.match(
    witnessedCli.out,
    /VALID_WITNESSED \(anchored: .*anchor size 4 root [0-9a-f]{64}; witness: roster pin [0-9a-f]{64}, threshold 2, trusted counted 1\)/,
  );
  console.log("PASS  CLI --witness-pin prints VALID_WITNESSED naming both anchors");
  const requiredNoPin = cli(witnessed.bundle, base.trusted_public_key, [
    "--anchor",
    witnessed.anchor_pin,
    "--require-witness",
  ]);
  assert.equal(requiredNoPin.status, 3);
  assert.match(requiredNoPin.out, /WITNESS_UNSATISFIED .*witness_required_no_pin/);
  console.log("PASS  CLI --require-witness without a pin exits 3");
  for (const [name, contents] of [
    ["empty witness pin file", JSON.stringify({ witnesses: [] })],
    [
      "oversized witness pin file",
      JSON.stringify({ witnesses: witnessed.witness_pin }).padEnd(65537),
    ],
    ["witness pin file with a short key", JSON.stringify({ witnesses: ["ab".repeat(32)] })],
    ["witness pin file that is not JSON", "not json"],
  ]) {
    fs.writeFileSync(pinFile, contents);
    const bad = cli(witnessed.bundle, base.trusted_public_key, [
      "--anchor",
      witnessed.anchor_pin,
      "--witness-pin",
      pinFile,
    ]);
    assert.equal(bad.status, 2, name);
    assert.match(bad.err, /--witness-pin|cannot read witness pin/, name);
    console.log(`PASS  CLI ${name} fails closed with exit 2`);
  }
}

fs.rmSync(tmp, { recursive: true, force: true });
console.log("PASS  CLI exit codes 0 / 1 / 2 / 3");

console.log("\nAll verify.js bundle tests passed.");
