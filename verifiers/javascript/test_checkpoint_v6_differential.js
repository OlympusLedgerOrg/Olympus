// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Checkpoint v6 differential corpus, JavaScript leg.
//
// Regenerates the corpus (deterministic generators under
// ../test_vectors/checkpoint_v6_differential/), asserts the SHA-256 values
// pinned in that directory's manifest.json, then asserts every locked
// Layer A verdict/reason code in-process and every locked Layer B verdict
// through the verify.js CLI. Fixtures whose manifest status is
// "pending-js-fix" encode the behaviour expected after the parallel JS
// fixes PR (duplicate-JSON-key rejection, integer width); they are skipped
// with a loud report -- never silently -- and must flip to "locked" when
// that PR merges. Layer C is Rust-only. The Rust and Python Layer A legs are
// verifiers/rust/tests/checkpoint_v6_differential.rs and
// clients/python/tests/test_checkpoint_v6_differential.py; CI's
// checkpoint-differential job runs all three on one generated corpus.
//
// Set OLYMPUS_DIFFERENTIAL_CORPUS_DIR to a pre-generated directory
// (corpus_a.json + corpus_raw/) to skip regeneration; hashes still assert.
"use strict";

const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const v6 = require("./checkpoint_v6.js");

const CORPUS_DIR = path.resolve(__dirname, "../test_vectors/checkpoint_v6_differential");
const manifest = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, "manifest.json"), "utf8"));
const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));

// --- Obtain the generated corpus (regenerate unless pre-generated) ---
let workDir = process.env.OLYMPUS_DIFFERENTIAL_CORPUS_DIR;
let cleanup = null;
if (!workDir) {
  workDir = fs.mkdtempSync(path.join(os.tmpdir(), "olympus-differential-"));
  cleanup = workDir;
  for (const [script, out] of [
    ["generate_corpus_a.js", path.join(workDir, "corpus_a.json")],
    ["generate_raw_corpus.js", path.join(workDir, "corpus_raw")],
  ]) {
    const r = spawnSync("node", [path.join(CORPUS_DIR, script), out], {
      encoding: "utf8",
    });
    assert.strictEqual(r.status, 0, `${script} failed:\n${r.stdout}\n${r.stderr}`);
  }
}

try {
  // --- Hash pinning: regeneration must reproduce the manifest exactly ---
  const corpusABytes = fs.readFileSync(path.join(workDir, "corpus_a.json"));
  assert.strictEqual(
    sha256(corpusABytes),
    manifest.generated_corpus.corpus_a.sha256,
    "regenerated corpus_a.json does not match the manifest SHA-256",
  );
  const corpusA = JSON.parse(corpusABytes.toString("utf8"));
  const byId = new Map(manifest.fixtures.map((f) => [f.id, f]));
  assert.strictEqual(corpusA.fixtures.length, 69, "Layer A fixture count");

  const pending = [];
  let asserted = 0;

  // --- Layer A: in-process verdicts ---
  for (const fx of corpusA.fixtures) {
    const exp = byId.get(fx.id);
    assert(exp && exp.layer === "A", `manifest entry for ${fx.id}`);
    const f = fx.fields;
    const cp = {
      shardId: f.shard_id,
      snapshotRoot: b(f.snapshot_root),
      size: BigInt(f.size),
      signedAtUnix: BigInt(f.signed_at_unix),
      priorRoot: b(f.prior_root),
      blake3SmtRoot: b(f.blake3_smt_root),
    };
    let verdict,
      code = null;
    try {
      if (fx.kind === "record") {
        v6.verifyRecord(
          cp,
          b(f.record_leaf),
          f.record_siblings.map(b),
          f.record_bits,
          Number(f.record_index),
          b(f.trusted_public_key),
          b(f.key_id),
          b(f.signature),
        );
      } else {
        v6.verifyCheckpoint(
          cp,
          b(f.append_leaf),
          f.append_siblings.map(b),
          f.append_bits,
          b(f.trusted_public_key),
          b(f.key_id),
          b(f.signature),
        );
      }
      verdict = "ACCEPT";
    } catch (e) {
      if (e instanceof v6.CheckpointV6Error) {
        verdict = "REJECT";
        code = e.code;
      } else {
        verdict = "MALFORMED";
        code = `${e.constructor.name}: ${e.message}`;
      }
    }
    if (exp.status === "pending-js-fix") {
      pending.push({ id: fx.id, expect: exp.expect, got: { verdict, code } });
      continue;
    }
    assert.strictEqual(exp.status, "locked", `${fx.id} status`);
    assert.strictEqual(
      verdict,
      exp.expect.verdict,
      `${fx.id}: verdict ${verdict} (${code}) != expected ${exp.expect.verdict}`,
    );
    if (exp.expect.code) {
      assert.strictEqual(code, exp.expect.code, `${fx.id}: reason code`);
    }
    asserted++;
  }

  // --- Layer B: verify.js CLI verdicts (exit 0/1/2/3) ---
  const verdictOf = (status) =>
    status === 0
      ? "ACCEPT"
      : status === 1
        ? "REJECT"
        : status === 2
          ? "MALFORMED"
          : status === 3
            ? "UNANCHORED"
            : "ERROR";
  for (const exp of manifest.fixtures.filter((f) => f.layer === "B")) {
    const file = path.join(workDir, "corpus_raw", exp.file);
    const bytes = fs.readFileSync(file);
    assert.strictEqual(sha256(bytes), exp.sha256, `${exp.id}: raw fixture hash`);
    assert.strictEqual(bytes.length, exp.bytes, `${exp.id}: raw fixture size`);
    const r = spawnSync(
      "node",
      [
        path.join(__dirname, "verify.js"),
        "verify-checkpoint",
        "--bundle",
        file,
        "--pq-public-key",
        exp.pin_hex,
      ],
      { encoding: "utf8" },
    );
    const verdict = verdictOf(r.status);
    if (exp.status === "pending-js-fix") {
      pending.push({ id: exp.id, expect: exp.expect, got: { verdict, code: null } });
      continue;
    }
    assert.strictEqual(exp.status, "locked", `${exp.id} status`);
    assert.strictEqual(
      verdict,
      exp.expect.verdict,
      `${exp.id}: CLI verdict ${verdict} (exit ${r.status}) != expected ${exp.expect.verdict}\n${r.stdout}\n${r.stderr}`,
    );
    asserted++;
  }

  // --- Layer C hashes are pinned here even though the Rust harness is a
  // follow-up, so corpus drift is caught by this leg too. ---
  let layerCHashed = 0;
  for (const exp of manifest.fixtures.filter((f) => f.layer === "C")) {
    const bytes = fs.readFileSync(path.join(workDir, "corpus_raw", exp.file));
    assert.strictEqual(sha256(bytes), exp.sha256, `${exp.id}: raw fixture hash`);
    layerCHashed++;
  }

  console.log(
    `checkpoint v6 differential (JS leg): ${asserted} locked fixtures asserted, ` +
      `${layerCHashed} Layer C fixtures hash-checked (Rust harness follow-up)`,
  );
  if (pending.length > 0) {
    console.log(
      `PENDING JS FIXES: ${pending.length} fixture(s) skipped, not asserted ` +
        `(expectations assume the parallel JS fixes PR; flip status to "locked" when it merges):`,
    );
    for (const p of pending) {
      const nowPasses = p.got.verdict === p.expect.verdict;
      console.log(
        `  ${p.id}: expected ${p.expect.verdict}` +
          `${p.expect.code ? ` ${p.expect.code}` : ""}, currently ${p.got.verdict}` +
          `${p.got.code ? ` (${p.got.code})` : ""}` +
          (nowPasses ? " -- NOW PASSES: manifest status is stale, flip to locked" : ""),
      );
    }
  }
} finally {
  if (cleanup) fs.rmSync(cleanup, { recursive: true, force: true });
}
