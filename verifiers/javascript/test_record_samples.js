#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * verify-record: unit checks of verify_record.js plus the reviewer sample in
 * verifiers/samples/record-evidence/.
 *
 * The sample is built here from the signed `checkpoint_v6_vectors.json`
 * base (record index 1, whose leaf is leafHash(BLAKE3("content-1"),
 * BLAKE3("original-1")) in gen_checkpoint_v6_vectors), in the exact field
 * order of `MonitorProofResponse`. A plain run fails if any sample file
 * drifts from what this builds, or if a command the sample README shows
 * stops giving its documented result; `--write` regenerates the files.
 */

"use strict";

const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const { blake3 } = require("@noble/hashes/blake3.js");

const tree = require("./snapshot_tree.js");
const record = require("./verify_record.js");

const SAMPLES = path.join(__dirname, "..", "samples", "record-evidence");
const vectors = require("../test_vectors/checkpoint_v6_vectors.json");
const base = vectors.base;
const utf8 = (s) => new TextEncoder().encode(s);
const hx = (b) => Buffer.from(b).toString("hex");

const DOCUMENT = "content-1";
const OTHER_DOCUMENT = "content-2";

function evidenceFor(contentHashHex, recordLeafHex) {
  return {
    contentHash: contentHashHex,
    proofId: "00000000-0000-4000-8000-000000000001",
    shardId: base.shard_id,
    originalRoot: hx(blake3(utf8("original-1"))),
    recordLeaf: recordLeafHex,
    recordIndex: String(base.record_index),
    recordSiblings: base.record_siblings,
    recordBits: base.record_bits,
    checkpoint: {
      checkpointId: "00000000-0000-4000-8000-000000000005",
      formatVersion: "3",
      shardId: base.shard_id,
      snapshotRoot: base.snapshot_root,
      size: String(base.size),
      signedAtUnix: String(base.signed_at_unix),
      priorRoot: base.prior_root,
      blake3SmtRoot: base.blake3_smt_root,
      pqSuite: vectors.suite,
      keyIdHex: base.key_id,
      signatureHex: base.signature,
    },
    serverReportsValid: true,
    anchoring: "unanchored",
  };
}

// Genuine evidence for DOCUMENT.
const genuine = evidenceFor(hx(blake3(utf8(DOCUMENT))), base.record_leaf);
assert.equal(
  hx(tree.leafHash(blake3(utf8(DOCUMENT)), blake3(utf8("original-1")))),
  base.record_leaf,
  "the vector's record leaf must be the leaf of the sample document",
);
// The evidence rewritten to claim OTHER_DOCUMENT, leaf recomputed to match:
// only the signed tree can catch it.
const otherHash = blake3(utf8(OTHER_DOCUMENT));
const swapped = evidenceFor(
  hx(otherHash),
  hx(tree.leafHash(otherHash, blake3(utf8("original-1")))),
);

const FILES = {
  "evidence.json": JSON.stringify(genuine, null, 2) + "\n",
  "tampered-evidence.json": JSON.stringify(swapped, null, 2) + "\n",
  "document.bin": DOCUMENT,
  "other-document.bin": OTHER_DOCUMENT,
  "checkpoint-public-key.hex": base.trusted_public_key + "\n",
  "checkpoint.pin": `${base.size}:${base.snapshot_root}\n`,
};

if (process.argv.includes("--write")) {
  for (const [name, body] of Object.entries(FILES)) {
    fs.writeFileSync(path.join(SAMPLES, name), body);
  }
  console.log(
    `wrote ${Object.keys(FILES).length} files to ${SAMPLES}; run prettier --write on the JSON`,
  );
  process.exit(0);
}

// (1) Unit checks against the library.
const key = Uint8Array.from(Buffer.from(base.trusted_public_key, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const ok = record.verifyRecordEvidence(genuine, key, { document: utf8(DOCUMENT) });
assert.equal(ok.verdict, "INCLUDED_AS_OF");

const invalid = (ev, options, code) =>
  assert.throws(
    () => record.verifyRecordEvidence(ev, options.key || key, options),
    (e) => e instanceof record.RecordInvalid && e.code === code,
    code,
  );
// Each malformed case names the reason it must be refused for, so a case
// that starts failing for some other reason (an earlier check firing) fails.
const malformedCase = (ev, reason, why) =>
  assert.throws(
    () => record.verifyRecordEvidence(ev, key),
    (e) => e instanceof record.RecordMalformed && reason.test(e.message),
    why,
  );

invalid(genuine, { document: utf8(OTHER_DOCUMENT) }, "document_mismatch");
{
  const ev = clone(genuine);
  ev.recordLeaf = "00".repeat(32);
  invalid(ev, {}, "record_leaf_mismatch");
}
invalid(swapped, {}, "record:root_mismatch");
{
  const ev = clone(genuine);
  ev.recordIndex = "2";
  invalid(ev, {}, "record:index_mismatch");
}
{
  const ev = clone(genuine);
  ev.checkpoint.signedAtUnix = String(base.signed_at_unix + 1);
  invalid(ev, {}, "signature:invalid_signature");
}
{
  const other = Uint8Array.from(key);
  other[0] ^= 1;
  invalid(genuine, { key: other }, "signature:key_id_mismatch");
}
invalid(
  genuine,
  { checkpointPin: record.parseCheckpointPin(`${base.size - 1}:${base.prior_root}`) },
  "checkpoint_mismatch",
);
assert.equal(
  record.verifyRecordEvidence(genuine, key, {
    checkpointPin: record.parseCheckpointPin(`${base.size}:${base.snapshot_root}`),
  }).verdict,
  "INCLUDED_AS_OF",
);

{
  const ev = clone(genuine);
  ev.extra = 1;
  malformedCase(ev, /^evidence must have exactly the keys /, "unknown top-level field");
}
{
  const ev = clone(genuine);
  delete ev.checkpoint.priorRoot;
  malformedCase(ev, /^checkpoint must have exactly the keys /, "missing checkpoint field");
}
{
  const ev = clone(genuine);
  ev.checkpoint.formatVersion = "2";
  malformedCase(ev, /^checkpoint\.formatVersion must be \"3\"$/, "legacy checkpoint format");
}
{
  const ev = clone(genuine);
  ev.checkpoint.shardId = "other";
  malformedCase(ev, /^checkpoint\.shardId must equal shardId$/, "checkpoint for another shard");
}
{
  const ev = clone(genuine);
  ev.contentHash = ev.contentHash.toUpperCase();
  malformedCase(ev, /^contentHash must be 64 lowercase hexadecimal/, "uppercase hex");
}
{
  const ev = clone(genuine);
  ev.recordIndex = "01";
  malformedCase(ev, /^recordIndex must be a canonical decimal/, "noncanonical decimal");
}
{
  const ev = clone(genuine);
  ev.recordBits[0] = 2;
  malformedCase(
    ev,
    /^recordBits must be an array of 32 values, each 0 or 1$/,
    "direction bit out of range",
  );
}
assert.equal(record.parseCheckpointPin("5:" + "A".repeat(64)), null);
assert.equal(record.parseCheckpointPin(`18446744073709551616:${"0".repeat(64)}`), null);

// (2) The sample files are what this test builds. JSON is compared by
// content: the repository's prettier reflows it after `--write`.
for (const [name, body] of Object.entries(FILES)) {
  const onDisk = fs.readFileSync(path.join(SAMPLES, name), "utf8");
  const hint = `${name} drifted; run node test_record_samples.js --write, then prettier --write it`;
  if (name.endsWith(".json")) assert.deepEqual(JSON.parse(onDisk), JSON.parse(body), hint);
  else assert.equal(onDisk, body, hint);
}

// (3) The README's commands give their documented results.
function cli(args) {
  const r = spawnSync(
    process.execPath,
    [path.join(__dirname, "verify.js"), "verify-record", ...args],
    {
      encoding: "utf8",
    },
  );
  const all = (r.stdout + r.stderr).trim();
  const lines = all.split("\n");
  return { status: r.status, last: lines[lines.length - 1], all };
}
const s = (name) => path.join(SAMPLES, name);
const KEY = ["--pq-public-key", base.trusted_public_key];
const expectations = [
  [
    ["--evidence", s("evidence.json"), ...KEY, "--document", s("document.bin")],
    0,
    /^INCLUDED_AS_OF \(shard files, checkpoint size 5 /,
  ],
  [
    ["--evidence", s("evidence.json"), ...KEY, "--document", s("other-document.bin")],
    1,
    /^INVALID document_mismatch: \[1\/5 document\]/,
  ],
  [
    ["--evidence", s("tampered-evidence.json"), ...KEY, "--document", s("other-document.bin")],
    1,
    /^INVALID record:root_mismatch: \[3\/5 inclusion\]/,
  ],
  [
    [
      "--evidence",
      s("evidence.json"),
      ...KEY,
      "--document",
      s("document.bin"),
      "--checkpoint",
      `${base.size}:${base.snapshot_root}`,
    ],
    0,
    /checkpoint pinned\)$/,
  ],
  [["--evidence", s("evidence.json"), ...KEY, "--checkpoint", "nope"], 2, /^--checkpoint must be/m],
];
for (const [args, status, line] of expectations) {
  const r = cli(args);
  assert.equal(r.status, status, `${args.join(" ")}: exit status`);
  // A usage error prints the usage text last, so match it anywhere.
  assert.match(status === 2 ? r.all : r.last, line, `${args.join(" ")}: output`);
}

console.log("verify-record: library checks, sample files and README commands all pass");
