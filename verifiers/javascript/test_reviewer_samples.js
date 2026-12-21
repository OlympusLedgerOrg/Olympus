#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Keep verifiers/samples/checkpoint-bundle/ honest. Its README tells a
 * reviewer which verdict and exit status each command gives, so this test
 * (1) requires every sample file to equal the shared v9 vector it was copied
 * from, so a regenerated vector set cannot leave stale samples behind, and
 * (2) runs the exact CLI invocations the README shows and checks each verdict
 * and exit status.
 */

"use strict";

const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const SAMPLES = path.join(__dirname, "..", "samples", "checkpoint-bundle");
const VECTORS = path.join(__dirname, "..", "test_vectors", "checkpoint_bundle_v9_vectors.json");

const vectors = JSON.parse(fs.readFileSync(VECTORS, "utf8"));
const byName = new Map(vectors.cases.map((c) => [c.name, c]));
const caseFor = (name) => {
  const c = byName.get(name);
  assert.ok(c, `vector case missing: ${name}`);
  return c;
};

const VALID_CASE = caseFor("v9 anchored, witness off, pin matches carried anchor");
const SOURCES = {
  "valid-bundle.json": VALID_CASE,
  "tampered-signature.json": caseFor("v9 tampered PQ signature"),
  "tampered-history.json": caseFor(
    "v9 anchored, witness off, proof node tampered (digest restated)",
  ),
};

// (1) Samples are byte-for-byte copies of their vectors.
for (const [file, c] of Object.entries(SOURCES)) {
  const raw = fs.readFileSync(path.join(SAMPLES, file), "utf8");
  assert.equal(raw, JSON.stringify(c.bundle, null, 2) + "\n", `${file} drifted from its vector`);
}
const key = fs.readFileSync(path.join(SAMPLES, "checkpoint-public-key.hex"), "utf8");
assert.equal(key, vectors.pq_public_key + "\n", "checkpoint-public-key.hex drifted");
const anchor = fs.readFileSync(path.join(SAMPLES, "anchor.pin"), "utf8");
assert.equal(anchor, VALID_CASE.anchor_pin + "\n", "anchor.pin drifted");

// (2) The README's four commands give the verdicts it promises.
function run(file, withAnchor) {
  const args = [
    path.join(__dirname, "verify.js"),
    "verify-checkpoint",
    "--bundle",
    path.join(SAMPLES, file),
    "--pq-public-key",
    key.trim(),
  ];
  if (withAnchor) args.push("--anchor", anchor.trim());
  const r = spawnSync(process.execPath, args, { encoding: "utf8" });
  const lines = (r.stdout + r.stderr).trim().split("\n");
  return { status: r.status, last: lines[lines.length - 1] };
}

const expectations = [
  ["valid-bundle.json", true, 0, /^VALID \(anchored: /],
  ["tampered-signature.json", true, 1, /^INVALID \[2\/5 checkpoint\] signature:invalid_signature/],
  ["tampered-history.json", true, 1, /^INVALID \[4\/5 consistency\] prior_root_mismatch/],
  ["valid-bundle.json", false, 3, /^UNANCHORED \(signature valid; no anchor pin supplied/],
];
for (const [file, withAnchor, status, verdict] of expectations) {
  const r = run(file, withAnchor);
  const label = `${file}${withAnchor ? "" : " (no anchor)"}`;
  assert.equal(r.status, status, `${label}: exit status`);
  assert.match(r.last, verdict, `${label}: verdict line`);
}

console.log(
  "reviewer samples: 5 files match their vectors; 4 README commands give their documented verdicts",
);
