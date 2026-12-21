#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Verify an Olympus checkpoint bundle (schema v9 only) under an
 * SLH-DSA public key the caller pinned out
 * of band, and — for a VALID verdict — an anchor (size + root) the caller
 * pinned out of band.
 *
 *   node verify.js verify-checkpoint --bundle <bundle.json> \
 *       --pq-public-key <128 hex> [--anchor <size>:<64 hex>] \
 *       [--witness-pin <witnesses.json>] [--require-witness]
 *
 * Exit 0: VALID (anchored: the carried consistency proof folds from the
 * caller's pinned anchor to the signed root) or VALID_WITNESSED (anchored
 * and the carried quorum approvals satisfy the caller's witness pin; both
 * anchors are named). Exit 3: UNANCHORED (no anchor pin / no
 * consistency proof anchors it, or a superseded v8/v7/v6 schema
 * refused by name — never read as VALID,
 * however many witnesses signed) or WITNESS_UNSATISFIED (anchored, but
 * --require-witness was given and the witness evidence does not satisfy
 * the caller's pin). Exit 1: INVALID, a check failed. Exit 2: the bundle
 * is malformed, of another schema version, or the arguments are wrong
 * (including a malformed or empty witness pin file: fail closed).
 *
 *   node verify.js verify-record --evidence <evidence.json> \
 *       --pq-public-key <128 hex> [--document <file>] \
 *       [--checkpoint <size>:<64 hex>]
 *
 * checks one record's existence evidence (the body of
 * GET /monitor/proof/{content_hash}); see verify_record.js. Exit 0:
 * INCLUDED_AS_OF, naming the checkpoint it holds under. Exit 1: INVALID.
 * Exit 2: malformed evidence or arguments.
 *
 * A checkpoint carries one signature, SLH-DSA-SHA2-256s over the
 * statement, append-transition and SMT-root digests. Schema v9 is v8
 * minus the `ed25519` block (ADR-0048 step 5 item 2): an optional
 * consistency proof from a carried anchor (evidence, not trust,
 * compared against the caller's pin before folding) and a witness
 * block: the stored
 * OLY:CHECKPOINT:QUORUM:V3 approvals and the producer's witness status
 * (`null` when quorum is off). The carried roster and approvals are
 * evidence, not trust: witness-satisfied is judged only against the
 * caller's own witness pin, and a producer `satisfied` label whose
 * approvals do not even count to the threshold is INVALID. Superseded
 * v8/v7/v6 bundles are refused by name as UNANCHORED
 * (`superseded_schema_v8` / `_v7` / `_v6`), never verified under the
 * superseded rules and never VALID; an `ed25519` block injected into a
 * v9 bundle is an unknown field (MALFORMED, exit 2). Bundles of schema
 * v5 or older bound a Poseidon
 * snapshot root and Baby Jubjub signatures; this verifier refuses them
 * by name instead of guessing. `signed_at_unix` is signer-claimed time
 * (Slice 3 H2): no verdict here shows the key was authorised at that
 * time.
 */
"use strict";

const fs = require("fs");
const { blake3 } = require("@noble/hashes/blake3.js");
const v6 = require("./checkpoint_v6.js");
const {
  MAX_ROSTER,
  countQuorumV3ApprovalsUnanchored,
  verifyQuorumV3,
} = require("./checkpoint_quorum_v3.js");
const { SNAPSHOT_DEPTH, SnapshotTreeError, verifyConsistency } = require("./snapshot_tree.js");

const SCHEMA = "olympus-checkpoint-bundle/v9";
const SUPERSEDED_SCHEMAS = {
  "olympus-checkpoint-bundle/v8": "superseded_schema_v8",
  "olympus-checkpoint-bundle/v7": "superseded_schema_v7",
  "olympus-checkpoint-bundle/v6": "superseded_schema_v6",
};
const ROSTER_PIN_DOMAIN = new TextEncoder().encode("OLY:CHECKPOINT:QUORUM:PIN:V1");
const FORMAT_VERSION = "3";
const U64_MAX = (1n << 64n) - 1n;
const SHARD_ID = /^[A-Za-z0-9:._-]{1,128}$/;

/** A bundle that cannot be checked at all (exit 2). */
class MalformedBundle extends Error {}
/** A bundle whose cryptography does not verify (exit 1). */
class VerificationFailure extends Error {}

const malformed = (msg) => {
  throw new MalformedBundle(msg);
};

/**
 * Parse bundle JSON, refusing duplicate keys, lone surrogates and overflowing floats.
 *
 * JSON.parse is last-wins, so a bundle whose bytes state two schemas or
 * two sizes would verify against whichever value came last while another
 * reader (the Rust verifier's serde parser) refuses the same bytes as a
 * duplicate field. A checkpoint bundle is evidence: its bytes must mean
 * one thing, so duplicates are malformed here too, not a coin flip.
 */
function parseBundleJson(text) {
  let pos = 0;
  const fail = (msg) => {
    throw new SyntaxError(`${msg} at position ${pos}`);
  };
  const skipWhitespace = () => {
    while (pos < text.length && " \t\n\r".includes(text[pos])) pos++;
  };
  function parseString() {
    // text[pos] is the opening quote.
    pos++;
    let out = "";
    while (pos < text.length) {
      const ch = text[pos++];
      if (ch === '"') {
        // In Unicode mode a valid pair is one code point outside this range.
        if (/[\uD800-\uDFFF]/u.test(out)) {
          malformed("bundle JSON contains a lone-surrogate string escape");
        }
        return out;
      }
      if (ch === "\\") {
        const esc = text[pos++];
        const simple = {
          '"': '"',
          "\\": "\\",
          "/": "/",
          b: "\b",
          f: "\f",
          n: "\n",
          r: "\r",
          t: "\t",
        };
        if (esc === "u") {
          const hex = text.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid \\u escape in string");
          out += String.fromCharCode(parseInt(hex, 16));
          pos += 4;
        } else if (Object.hasOwn(simple, esc)) {
          out += simple[esc];
        } else {
          fail(`invalid escape \\${esc} in string`);
        }
      } else if (ch < " ") {
        fail("unescaped control character in string");
      } else {
        out += ch;
      }
    }
    fail("unterminated string");
  }
  function parseValue(depth, appendBits = false) {
    if (depth > 128) fail("JSON nesting too deep");
    skipWhitespace();
    const ch = text[pos];
    if (ch === "{") {
      pos++;
      const obj = {};
      const seen = new Set();
      skipWhitespace();
      if (text[pos] === "}") {
        pos++;
        return obj;
      }
      for (;;) {
        skipWhitespace();
        if (text[pos] !== '"') fail("object key must be a string");
        const key = parseString();
        if (seen.has(key)) malformed(`duplicate JSON object key ${JSON.stringify(key)}`);
        seen.add(key);
        skipWhitespace();
        if (text[pos] !== ":") fail("expected ':' after object key");
        pos++;
        const value = parseValue(depth + 1, key === "append_bits");
        // defineProperty so a "__proto__" key is data, not a prototype set.
        Object.defineProperty(obj, key, {
          value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        skipWhitespace();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "}") {
          pos++;
          return obj;
        }
        fail("expected ',' or '}' in object");
      }
    }
    if (ch === "[") {
      pos++;
      const arr = [];
      skipWhitespace();
      if (text[pos] === "]") {
        pos++;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1, appendBits));
        skipWhitespace();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "]") {
          pos++;
          return arr;
        }
        fail("expected ',' or ']' in array");
      }
    }
    if (ch === '"') return parseString();
    for (const [literal, value] of [
      ["true", true],
      ["false", false],
      ["null", null],
    ]) {
      if (text.startsWith(literal, pos)) {
        pos += literal.length;
        return value;
      }
    }
    const number = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(pos));
    if (number) {
      pos += number[0].length;
      // Preserve the wire distinction before Number collapses 0.0, -0 or 1e0.
      if (appendBits && number[0] !== "0" && number[0] !== "1") {
        malformed("append.append_bits entries must be literal 0 or 1");
      }
      const value = Number(number[0]);
      // Match Python's parse_float check without reclassifying integer tokens.
      if ((number[2] || number[3]) && !Number.isFinite(value)) {
        malformed("bundle JSON number is not finite");
      }
      return value;
    }
    fail(`unexpected token ${JSON.stringify(ch)}`);
  }
  const value = parseValue(0);
  skipWhitespace();
  if (pos !== text.length) fail("trailing characters after JSON value");
  return value;
}

function requireObject(value, name, keys) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    malformed(`${name} must be an object`);
  }
  const got = Object.keys(value).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    malformed(`${name} must have exactly the keys ${want.join(", ")}; got ${got.join(", ")}`);
  }
  return value;
}

function requireText(value, name) {
  if (typeof value !== "string") malformed(`${name} must be a string`);
}

function requireLowerHex(value, name, chars) {
  if (typeof value !== "string" || value.length !== chars || !/^[0-9a-f]*$/.test(value)) {
    malformed(`${name} must be ${chars} lowercase hexadecimal characters`);
  }
  return Uint8Array.from(Buffer.from(value, "hex"));
}

function requireU64String(value, name) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || BigInt(value) > U64_MAX) {
    malformed(`${name} must be a canonical decimal string of an unsigned 64-bit integer`);
  }
  return BigInt(value);
}

/**
 * Refuse values JSON text cannot represent, anywhere in the bundle.
 *
 * `parseBundleJson` refuses lone-surrogate escapes and non-finite
 * numbers before any schema classification, so a superseded bundle
 * carrying one is MALFORMED, never UNANCHORED by name. A caller who
 * hands `verifyBundle` an already-parsed object bypasses that text
 * parser, so the same refusal runs here: the verdict must not depend
 * on which entry point the bundle arrived through. Cycles and
 * nesting past the text parser's depth cap are malformed for the
 * same reason — no JSON text encodes them.
 */
function rejectUnrepresentable(value, depth = 0, ancestors = new Set()) {
  if (depth > 128) malformed("bundle JSON nesting too deep");
  if (typeof value === "string") {
    // In Unicode mode a valid pair is one code point outside this range.
    if (/[\uD800-\uDFFF]/u.test(value)) {
      malformed("bundle JSON contains a lone-surrogate string escape");
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) malformed("bundle JSON number is not finite");
    return;
  }
  if (typeof value !== "object" || value === null) return;
  if (ancestors.has(value)) malformed("bundle JSON contains a cycle");
  ancestors.add(value);
  if (Array.isArray(value)) {
    for (const item of value) rejectUnrepresentable(item, depth + 1, ancestors);
  } else {
    for (const [key, item] of Object.entries(value)) {
      rejectUnrepresentable(key, depth + 1, ancestors);
      rejectUnrepresentable(item, depth + 1, ancestors);
    }
  }
  ancestors.delete(value);
}

/** Check the encoding of every field and return the parsed values. */
function parseBundle(bundle) {
  if (typeof bundle !== "object" || bundle === null) malformed("bundle must be a JSON object");
  rejectUnrepresentable(bundle);
  const schema = bundle.schema;
  const old = typeof schema === "string" && /^olympus-checkpoint-bundle\/v([1-5])$/.exec(schema);
  if (old) {
    malformed(
      `${schema} predates the BLAKE3 snapshot tree (ADR-0048 step 4): it binds a Poseidon ` +
        `root and Baby Jubjub signatures, which this verifier no longer checks`,
    );
  }
  // Hard cutover (pre-v1, no dual-acceptance window): superseded
  // schemas are refused by name as UNANCHORED, exit 3 class, without
  // checking their cryptography under the superseded rules.
  if (typeof schema === "string" && Object.hasOwn(SUPERSEDED_SCHEMAS, schema)) {
    return { superseded: { schema, reason: SUPERSEDED_SCHEMAS[schema] } };
  }
  if (schema !== SCHEMA) {
    malformed(`unsupported bundle schema: ${JSON.stringify(schema)}`);
  }
  // Exact top-level keys: v9 carries a witness block or explicit null
  // and no `ed25519` block — an injected one is an unknown field.
  requireObject(bundle, "bundle", [
    "schema",
    "anchoring",
    "checkpoint",
    "append",
    "digests",
    "pq_signature",
    "anchor_hash",
    "consistency",
    "witness",
  ]);

  const c = requireObject(bundle.checkpoint, "checkpoint", [
    "id",
    "format_version",
    "checkpoint_scope",
    "shard_id",
    "snapshot_root",
    "size",
    "signed_at_unix",
    "prior_root",
    "blake3_smt_root",
  ]);
  if (typeof c.id !== "string") malformed("checkpoint.id must be a string");
  if (c.format_version !== FORMAT_VERSION) {
    malformed(`checkpoint.format_version must be "${FORMAT_VERSION}"`);
  }
  if (c.checkpoint_scope !== "shard") malformed('checkpoint.checkpoint_scope must be "shard"');
  if (typeof c.shard_id !== "string" || !SHARD_ID.test(c.shard_id)) {
    malformed("checkpoint.shard_id is not a valid shard identifier");
  }
  const checkpoint = {
    shardId: c.shard_id,
    snapshotRoot: requireLowerHex(c.snapshot_root, "checkpoint.snapshot_root", 64),
    size: requireU64String(c.size, "checkpoint.size"),
    signedAtUnix: requireU64String(c.signed_at_unix, "checkpoint.signed_at_unix"),
    priorRoot: requireLowerHex(c.prior_root, "checkpoint.prior_root", 64),
    blake3SmtRoot: requireLowerHex(c.blake3_smt_root, "checkpoint.blake3_smt_root", 64),
  };

  const a = requireObject(bundle.append, "append", [
    "append_leaf",
    "append_siblings",
    "append_bits",
  ]);
  if (!Array.isArray(a.append_siblings) || a.append_siblings.length !== SNAPSHOT_DEPTH) {
    malformed(`append.append_siblings must hold ${SNAPSHOT_DEPTH} entries`);
  }
  if (
    !Array.isArray(a.append_bits) ||
    a.append_bits.length !== SNAPSHOT_DEPTH ||
    a.append_bits.some((bit) => bit !== 0 && bit !== 1)
  ) {
    malformed(`append.append_bits must hold ${SNAPSHOT_DEPTH} entries, each 0 or 1`);
  }
  const append = {
    leaf: requireLowerHex(a.append_leaf, "append.append_leaf", 64),
    siblings: a.append_siblings.map((s, i) =>
      requireLowerHex(s, `append.append_siblings[${i}]`, 64),
    ),
    bits: a.append_bits,
  };

  const d = requireObject(bundle.digests, "digests", [
    "statement",
    "transition",
    "smt_root",
    "doc",
  ]);
  requireText(d.doc, "digests.doc");
  const stated = {
    statement: requireLowerHex(d.statement, "digests.statement", 64),
    transition: requireLowerHex(d.transition, "digests.transition", 64),
    smtRoot: requireLowerHex(d.smt_root, "digests.smt_root", 64),
  };

  const pq = requireObject(bundle.pq_signature, "pq_signature", [
    "suite",
    "key_id_hex",
    "signature_hex",
    "doc",
  ]);
  if (pq.suite !== v6.PQ_SUITE) malformed(`pq_signature.suite must be "${v6.PQ_SUITE}"`);
  requireText(pq.doc, "pq_signature.doc");
  const pqSignature = {
    keyId: requireLowerHex(pq.key_id_hex, "pq_signature.key_id_hex", 64),
    signature: requireLowerHex(
      pq.signature_hex,
      "pq_signature.signature_hex",
      2 * v6.SIGNATURE_LEN,
    ),
  };

  const h = requireObject(bundle.anchor_hash, "anchor_hash", [
    "algorithm",
    "domain",
    "value_hex",
    "recompute_doc",
  ]);
  if (h.algorithm !== "BLAKE3" || h.domain !== "OLY:CHECKPOINT_ANCHOR:V3") {
    malformed('anchor_hash must be algorithm "BLAKE3", domain "OLY:CHECKPOINT_ANCHOR:V3"');
  }
  requireText(h.recompute_doc, "anchor_hash.recompute_doc");
  const anchorHash = requireLowerHex(h.value_hex, "anchor_hash.value_hex", 64);

  // Consistency block. The label travels with the artifact and
  // must agree with the block's presence; a disagreement is malformed,
  // not a verdict either way.
  let consistency = null;
  if (bundle.anchoring !== "anchored" && bundle.anchoring !== "unanchored") {
    malformed('anchoring must be "anchored" or "unanchored"');
  }
  if ((bundle.anchoring === "anchored") !== (bundle.consistency !== null)) {
    malformed("anchoring label disagrees with the consistency block's presence");
  }
  if (bundle.consistency !== null) {
    const k = requireObject(bundle.consistency, "consistency", [
      "anchor_size",
      "anchor_root",
      "nodes",
      "digest",
    ]);
    if (!Array.isArray(k.nodes) || k.nodes.length > 2 * SNAPSHOT_DEPTH) {
      malformed(`consistency.nodes must hold at most ${2 * SNAPSHOT_DEPTH} entries`);
    }
    consistency = {
      anchorSize: requireU64String(k.anchor_size, "consistency.anchor_size"),
      anchorRoot: requireLowerHex(k.anchor_root, "consistency.anchor_root", 64),
      nodes: k.nodes.map((n, i) => requireLowerHex(n, `consistency.nodes[${i}]`, 64)),
      digest: requireLowerHex(k.digest, "consistency.digest", 64),
    };
  }

  // Schema v9 witness block. `null` is quorum off, and an object is carried
  // evidence whose producer label must at least agree with its shape:
  // `legacy_oversized_roster` holds exactly when the roster exceeds the
  // cap, and an empty roster appears only as unsatisfied evidence with no
  // approvals (evidence mode configured, no pin yet). Anything else is
  // malformed, not a verdict either way.
  const witness = bundle.witness === null ? null : parseWitness(bundle.witness);

  return { checkpoint, append, stated, pqSignature, anchorHash, consistency, witness };
}

/** Check the encoding and shape of a v9 witness block. */
function parseWitness(w) {
  requireObject(w, "witness", ["threshold", "roster", "approvals", "witness_status"]);
  if (
    typeof w.threshold !== "string" ||
    !/^(0|[1-9][0-9]*)$/.test(w.threshold) ||
    w.threshold.length > 10 ||
    Number(w.threshold) > 0xffffffff
  ) {
    malformed("witness.threshold must be a canonical decimal string of an unsigned 32-bit integer");
  }
  const threshold = Number(w.threshold);
  if (!Array.isArray(w.roster)) malformed("witness.roster must be an array");
  const rosterHex = w.roster.map((k, i) => {
    requireLowerHex(k, `witness.roster[${i}]`, 128);
    return k;
  });
  for (let i = 1; i < rosterHex.length; i++) {
    if (rosterHex[i] <= rosterHex[i - 1]) {
      malformed("witness.roster must be sorted and deduplicated (canonical order)");
    }
  }
  const roster = rosterHex.map((k) => Uint8Array.from(Buffer.from(k, "hex")));
  if (!Array.isArray(w.approvals)) malformed("witness.approvals must be an array");
  const approvals = w.approvals.map((a, i) => {
    requireObject(a, `witness.approvals[${i}]`, ["key_id_hex", "signature_hex"]);
    return {
      keyId: requireLowerHex(a.key_id_hex, `witness.approvals[${i}].key_id_hex`, 64),
      signature: requireLowerHex(
        a.signature_hex,
        `witness.approvals[${i}].signature_hex`,
        2 * v6.SIGNATURE_LEN,
      ),
    };
  });
  const producerStatus = w.witness_status;
  if (
    producerStatus !== "satisfied" &&
    producerStatus !== "unsatisfied" &&
    producerStatus !== "legacy_oversized_roster"
  ) {
    malformed(
      'witness.witness_status must be "satisfied", "unsatisfied" or "legacy_oversized_roster"',
    );
  }
  if (roster.length === 0) {
    // Evidence mode configured but no pin exists yet: the configured
    // threshold is named, nothing is carried, nothing can satisfy.
    if (producerStatus !== "unsatisfied" || approvals.length !== 0 || threshold < 2) {
      malformed(
        "an empty witness roster is only unsatisfied evidence with no approvals and a threshold of at least 2",
      );
    }
  } else if (roster.length > MAX_ROSTER) {
    // A retained pin over the cap: evidence only, never satisfiable, and
    // the approvals carried stay within the cap the store enforces.
    if (producerStatus !== "legacy_oversized_roster") {
      malformed(
        `a witness roster over the cap of ${MAX_ROSTER} must be labelled legacy_oversized_roster`,
      );
    }
    if (threshold < 2 || threshold > roster.length) {
      malformed("witness.threshold must be at least 2 and no more than the roster size");
    }
    if (approvals.length > MAX_ROSTER) {
      malformed(`a legacy witness block carries at most ${MAX_ROSTER} approvals`);
    }
  } else {
    if (producerStatus === "legacy_oversized_roster") {
      malformed(
        `witness.witness_status legacy_oversized_roster requires a roster over the cap of ${MAX_ROSTER}`,
      );
    }
    if (roster.length < 2) {
      malformed("a non-empty witness roster needs at least two members");
    }
    if (threshold < 2 || threshold > roster.length) {
      malformed("witness.threshold must be at least 2 and no more than the roster size");
    }
    if (approvals.length > roster.length) {
      malformed("witness.approvals must not outnumber roster members");
    }
  }
  return { threshold, roster, approvals, producerStatus };
}

/**
 * Identity of a pinned (threshold, roster) pair, named in verdicts:
 * BLAKE3("OLY:CHECKPOINT:QUORUM:PIN:V1" || u32be(threshold) ||
 * Σ lp(roster_key)) over the canonical (sorted, deduplicated) roster.
 * Not a signature domain.
 */
function rosterPinId(threshold, roster) {
  const unique = [...new Map(roster.map((k) => [hx(k), k])).keys()].sort();
  const parts = [ROSTER_PIN_DOMAIN];
  const u32be = (n) => {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n, false);
    return out;
  };
  parts.push(u32be(threshold));
  for (const hex of unique) {
    const key = Uint8Array.from(Buffer.from(hex, "hex"));
    parts.push(u32be(key.length), key);
  }
  const preimage = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    preimage.set(p, off);
    off += p.length;
  }
  return hx(blake3(preimage));
}

const hx = (u) => Buffer.from(u).toString("hex");
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Judge the witness evidence against the caller's pin. The computed
 * status is "off" (witness: null),
 * "legacy_oversized_roster" (retained evidence over the cap, never
 * satisfiable), "satisfied" (a pin was supplied and the anchored quorum
 * verdict accepts: threshold met, origin counted, a counted non-origin
 * trusted witness, roster a subset of pin ∪ {origin}), "unsatisfied" (a
 * pin was supplied and does not accept, or the approvals do not even
 * count to the threshold), or "unanchored" (no pin, and the approvals
 * count to the threshold — counting is not acceptance). A producer
 * `satisfied` label whose approvals count below the threshold is
 * INVALID (witness_status_mismatch): the label travels with the
 * artifact and must not overstate what the artifact carries, whoever
 * the producer trusted.
 */
function evaluateWitness(p, pin) {
  if (p.witness === null) {
    return { status: "off", line: "witness off (quorum not configured; witness: null)" };
  }
  const w = p.witness;
  const pinId = rosterPinId(w.threshold, w.roster);
  if (w.roster.length > MAX_ROSTER) {
    return {
      status: "legacy_oversized_roster",
      threshold: w.threshold,
      pinId,
      line:
        `witness legacy_oversized_roster (roster of ${w.roster.length} over the cap of ` +
        `${MAX_ROSTER}, threshold ${w.threshold}, ${w.approvals.length} approval(s) carried ` +
        `as evidence, never satisfiable; roster pin ${pinId})`,
    };
  }
  if (w.roster.length === 0) {
    return {
      status: "unsatisfied",
      threshold: w.threshold,
      pinId,
      counted: 0,
      line:
        `witness unsatisfied (evidence mode configured at threshold ${w.threshold}, ` +
        `no roster pinned yet; roster pin ${pinId})`,
    };
  }
  // The origin is named by the checkpoint signer's key ID, the one the
  // pinned public key already proved in step 2.
  const counted = countQuorumV3ApprovalsUnanchored(
    p.checkpoint,
    p.pqSignature.keyId,
    w.threshold,
    w.roster,
    w.approvals,
  ).validApprovals;
  if (w.producerStatus === "satisfied" && counted < w.threshold) {
    throw new VerificationFailure(
      `[5/5 witness] witness_status_mismatch: producer claims satisfied but only ` +
        `${counted} of ${w.threshold} approvals count`,
    );
  }
  if (pin === null) {
    if (counted >= w.threshold) {
      return {
        status: "unanchored",
        threshold: w.threshold,
        pinId,
        counted,
        line:
          `witness unanchored (counted ${counted}/${w.threshold} approvals, producer ` +
          `status ${w.producerStatus}, but no witness pin supplied; roster pin ${pinId})`,
      };
    }
    return {
      status: "unsatisfied",
      threshold: w.threshold,
      pinId,
      counted,
      line:
        `witness unsatisfied (counted ${counted}/${w.threshold} approvals; ` +
        `roster pin ${pinId})`,
    };
  }
  const outcome = verifyQuorumV3(
    p.checkpoint,
    p.pqSignature.keyId,
    w.threshold,
    w.roster,
    w.approvals,
    pin,
  );
  if (outcome.accepts) {
    return {
      status: "satisfied",
      threshold: w.threshold,
      pinId,
      counted: outcome.validApprovals,
      trustedCounted: outcome.trustedCounted,
      line:
        `OK   [5/5 witness] satisfied against the caller's witness pin: counted ` +
        `${outcome.validApprovals}/${w.threshold} approvals, ${outcome.trustedCounted} ` +
        `trusted witness(es) counted; roster pin ${pinId}`,
    };
  }
  const why = outcome.rejection ?? "threshold_not_met";
  return {
    status: "unsatisfied",
    threshold: w.threshold,
    pinId,
    counted: outcome.validApprovals,
    trustedCounted: outcome.trustedCounted,
    line:
      `witness unsatisfied against the caller's witness pin (${why}: counted ` +
      `${outcome.validApprovals}/${w.threshold} approvals, ${outcome.trustedCounted} ` +
      `trusted witness(es) counted; roster pin ${pinId})`,
  };
}

/**
 * Verify a parsed bundle object under `pinnedPublicKey` (64 bytes), an
 * optional pinned anchor `{ size: BigInt, root: Uint8Array }`, and
 * witness options `{ pin, require }`: `pin` is null or a non-empty array
 * of 64-byte witness public keys the caller trusts, `require` demands
 * witness-satisfied for an accepting verdict. Returns
 * `{ verdict, reason, witness_status, lines }` where verdict is "VALID"
 * (anchored), "VALID_WITNESSED" (anchored and witness-satisfied),
 * "UNANCHORED" (anchoring absent or superseded schema — witness
 * satisfaction never substitutes), or "WITNESS_UNSATISFIED" (anchored,
 * witness required but not satisfied); throws MalformedBundle or
 * VerificationFailure (INVALID).
 */
function verifyBundle(bundle, pinnedPublicKey, anchorPin = null, witnessOptions = {}) {
  const witnessPin = witnessOptions.pin ?? null;
  const requireWitness = Boolean(witnessOptions.require);
  if (
    witnessPin !== null &&
    (!Array.isArray(witnessPin) ||
      witnessPin.length === 0 ||
      witnessPin.some((k) => !(k instanceof Uint8Array) || k.length !== v6.PUBLIC_KEY_LEN))
  ) {
    throw new TypeError(
      `witness pin must be null or a non-empty array of ${v6.PUBLIC_KEY_LEN}-byte public keys`,
    );
  }
  const p = parseBundle(bundle);
  if (p.superseded) {
    const { schema, reason } = p.superseded;
    return {
      verdict: "UNANCHORED",
      reason,
      witness_status: "superseded",
      lines: [
        `UNANCHORED (superseded schema ${schema}: refused by name, not verified ` +
          `under superseded rules; witness superseded; ${reason})`,
      ],
    };
  }
  const lines = [];
  const fail = (msg) => {
    throw new VerificationFailure(msg);
  };

  // 1. The digests the signature covers, recomputed from the signed fields.
  //    The bundle's own `digests` block is a convenience; a disagreement means
  //    the bundle misstates what was signed.
  const d = v6.digests(p.checkpoint);
  for (const [name, key] of [
    ["statement", "statement"],
    ["transition", "transition"],
    ["smt_root", "smtRoot"],
  ]) {
    if (!same(d[key], p.stated[key])) {
      fail(`[1/5 digests] digests.${name} is not the digest of the checkpoint fields`);
    }
  }
  lines.push(`OK   [1/5 digests]    statement ${hx(d.statement)}`);

  // 2. The append path from prior_root to snapshot_root at index size - 1,
  //    then the one SLH-DSA signature under the caller's pin.
  try {
    v6.verifyCheckpoint(
      p.checkpoint,
      p.append.leaf,
      p.append.siblings,
      p.append.bits,
      pinnedPublicKey,
      p.pqSignature.keyId,
      p.pqSignature.signature,
    );
  } catch (e) {
    if (e instanceof v6.CheckpointV6Error) fail(`[2/5 checkpoint] ${e.code}: ${e.message}`);
    throw e;
  }
  lines.push(
    `OK   [2/5 checkpoint] append path and SLH-DSA-SHA2-256s signature under the pinned key ${hx(p.pqSignature.keyId)}`,
  );

  // 3. The external-anchor digest commits to the signed message and the
  //    signature itself.
  const anchor = v6.anchorHash(p.checkpoint, p.pqSignature.keyId, p.pqSignature.signature);
  if (!same(anchor, p.anchorHash)) {
    fail(`[3/5 anchor] recomputed ${hx(anchor)}, bundle states ${hx(p.anchorHash)}`);
  }
  lines.push(`OK   [3/5 anchor]     BLAKE3 ${hx(anchor)}`);

  lines.push(
    `shard ${p.checkpoint.shardId}, size ${p.checkpoint.size}, root ${hx(p.checkpoint.snapshotRoot)}, signed_at_unix ${p.checkpoint.signedAtUnix} (claimed-time)`,
  );

  // 4. Anchoring. The carried anchor is evidence, not trust: VALID needs
  //    the caller's own pin, an exact match with the carried anchor, and
  //    a proof that folds from the pinned anchor to the signed root.
  let anchored = false;
  let unanchoredReason = null;
  let unanchoredNote = null;
  if (p.consistency === null) {
    unanchoredReason = "no_consistency_proof";
    unanchoredNote = "bundle carries no consistency proof";
  } else if (anchorPin === null) {
    unanchoredReason = "no_anchor_pin";
    unanchoredNote = "no anchor pin supplied";
  } else {
    if (
      anchorPin.size !== p.consistency.anchorSize ||
      !same(anchorPin.root, p.consistency.anchorRoot)
    ) {
      fail(
        `[4/5 consistency] anchor_mismatch: carried anchor size ${p.consistency.anchorSize} ` +
          `root ${hx(p.consistency.anchorRoot)} is not the pinned anchor size ${anchorPin.size} ` +
          `root ${hx(anchorPin.root)}`,
      );
    }
    try {
      verifyConsistency(
        p.checkpoint.shardId,
        anchorPin.size,
        anchorPin.root,
        p.checkpoint.size,
        p.checkpoint.snapshotRoot,
        p.consistency.nodes,
        p.consistency.digest,
      );
    } catch (e) {
      if (e instanceof SnapshotTreeError) fail(`[4/5 consistency] ${e.code}: ${e.message}`);
      throw e;
    }
    anchored = true;
    lines.push(
      `OK   [4/5 consistency] proof folds from pinned anchor size ${anchorPin.size} root ${hx(anchorPin.root)}`,
    );
  }

  // 5. Witness. Evaluated even when unanchored — the witness line travels
  //    with the UNANCHORED verdict, and a producer label that overstates
  //    the carried approvals is INVALID either way — but witness
  //    satisfaction never substitutes for consistency anchoring.
  const witness = evaluateWitness(p, witnessPin);
  lines.push(witness.line);

  if (!anchored) {
    lines.push(
      `UNANCHORED (signature valid; ${unanchoredNote}; witness ${witness.status}; ${unanchoredReason})`,
    );
    return {
      verdict: "UNANCHORED",
      reason: unanchoredReason,
      witness_status: witness.status,
      lines,
    };
  }
  if (witness.status === "satisfied") {
    lines.push(
      `VALID_WITNESSED (anchored: signer ${hx(p.pqSignature.keyId)}, shard ` +
        `${p.checkpoint.shardId}, anchor size ${anchorPin.size} root ${hx(anchorPin.root)}; ` +
        `witness: roster pin ${witness.pinId}, threshold ${witness.threshold}, ` +
        `trusted counted ${witness.trustedCounted})`,
    );
    return { verdict: "VALID_WITNESSED", reason: null, witness_status: witness.status, lines };
  }
  if (requireWitness) {
    const reason = witnessPin === null ? "witness_required_no_pin" : "witness_required_unsatisfied";
    lines.push(
      `WITNESS_UNSATISFIED (anchored: signer ${hx(p.pqSignature.keyId)}, shard ` +
        `${p.checkpoint.shardId}, anchor size ${anchorPin.size} root ${hx(anchorPin.root)}; ` +
        `witness ${witness.status}; ${reason})`,
    );
    return {
      verdict: "WITNESS_UNSATISFIED",
      reason,
      witness_status: witness.status,
      lines,
    };
  }
  lines.push(
    `VALID (anchored: signer ${hx(p.pqSignature.keyId)}, shard ${p.checkpoint.shardId}, ` +
      `anchor size ${anchorPin.size} root ${hx(anchorPin.root)}; witness ${witness.status})`,
  );
  return { verdict: "VALID", reason: null, witness_status: witness.status, lines };
}

// Match the Rust CLI limits even for pipes and files that grow during a read.
function readBoundedUtf8(path, limit) {
  const fd = fs.openSync(path, "r");
  try {
    const buf = Buffer.alloc(limit + 1);
    let used = 0;
    while (used <= limit) {
      const n = fs.readSync(fd, buf, used, buf.length - used, null);
      if (n === 0) break;
      used += n;
    }
    if (used > limit) malformed(`file exceeds the ${limit}-byte encoded limit`);
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buf.subarray(0, used));
  } finally {
    fs.closeSync(fd);
  }
}

function usage(msg) {
  console.error(
    `${msg}\nusage: node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128 lowercase hex> [--anchor <size>:<64 lowercase hex>] [--witness-pin <witnesses.json>] [--require-witness]` +
      `\n       node verify.js verify-record --evidence <evidence.json> --pq-public-key <128 lowercase hex> [--document <file>] [--checkpoint <size>:<64 lowercase hex>]`,
  );
  process.exit(2);
}

/**
 * `verify-record`: one record's existence evidence (the body of
 * GET /monitor/proof/{content_hash}); see verify_record.js. Exits 0 for
 * INCLUDED_AS_OF, 1 for INVALID, 2 for malformed input or usage.
 */
function mainVerifyRecord(argv) {
  const record = require("./verify_record.js");
  let evidencePath = null;
  let key = null;
  let documentPath = null;
  let checkpoint = null;
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === "--evidence") evidencePath = argv[++i];
    else if (argv[i] === "--pq-public-key") key = argv[++i];
    else if (argv[i] === "--document") documentPath = argv[++i];
    else if (argv[i] === "--checkpoint") checkpoint = argv[++i];
    else usage(`unknown argument: ${argv[i]}`);
  }
  if (!evidencePath) usage("missing --evidence");
  if (typeof key !== "string" || !/^[0-9a-f]{128}$/.test(key)) {
    usage("--pq-public-key must be 128 lowercase hexadecimal characters");
  }
  let checkpointPin = null;
  if (checkpoint !== null) {
    checkpointPin = record.parseCheckpointPin(checkpoint);
    if (!checkpointPin) usage("--checkpoint must be <size>:<64 lowercase hex>");
  }
  let evidence;
  try {
    // 1 MiB, the Rust CLI's MAX_EVIDENCE_BYTES.
    evidence = parseBundleJson(readBoundedUtf8(evidencePath, 1024 * 1024));
  } catch (e) {
    console.error(`MALFORMED: cannot read evidence ${evidencePath}: ${e.message}`);
    process.exit(2);
  }
  let document = null;
  if (documentPath !== null) {
    try {
      document = new Uint8Array(fs.readFileSync(documentPath));
    } catch (e) {
      usage(`cannot read document ${documentPath}: ${e.message}`);
    }
  }
  try {
    const result = record.verifyRecordEvidence(evidence, Uint8Array.from(Buffer.from(key, "hex")), {
      document,
      checkpointPin,
    });
    for (const line of result.lines) console.log(line);
  } catch (e) {
    if (e instanceof record.RecordMalformed) {
      console.error(`MALFORMED: ${e.message}`);
      process.exit(2);
    }
    if (e instanceof record.RecordInvalid) {
      console.error(`INVALID ${e.message}`);
      process.exit(1);
    }
    throw e;
  }
}

/**
 * Read the caller's witness pin file: `{"witnesses": ["<128 hex>", ...]}`.
 * Fail closed — a malformed or empty pin is a usage error (exit 2), never
 * a silently unanchored witness judgement.
 */
function readWitnessPin(path) {
  let parsed;
  try {
    parsed = parseBundleJson(readBoundedUtf8(path, 64 * 1024));
  } catch (e) {
    usage(`cannot read witness pin ${path}: ${e.message}`);
  }
  const keys = parsed && typeof parsed === "object" ? Object.keys(parsed) : [];
  if (
    keys.length !== 1 ||
    keys[0] !== "witnesses" ||
    !Array.isArray(parsed.witnesses) ||
    parsed.witnesses.length === 0 ||
    parsed.witnesses.some((k) => typeof k !== "string" || !/^[0-9a-f]{128}$/.test(k))
  ) {
    usage(
      '--witness-pin must name a JSON file {"witnesses": ["<128 lowercase hex>", ...]} with at least one witness',
    );
  }
  return parsed.witnesses.map((k) => Uint8Array.from(Buffer.from(k, "hex")));
}

function main(argv) {
  if (argv[0] === "verify-record") return mainVerifyRecord(argv);
  if (argv[0] !== "verify-checkpoint") usage(`unknown subcommand: ${argv[0] || "(none)"}`);
  let bundlePath = null;
  let key = null;
  let anchor = null;
  let witnessPinPath = null;
  let requireWitness = false;
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === "--bundle") bundlePath = argv[++i];
    else if (argv[i] === "--pq-public-key") key = argv[++i];
    else if (argv[i] === "--anchor") anchor = argv[++i];
    else if (argv[i] === "--witness-pin") witnessPinPath = argv[++i];
    else if (argv[i] === "--require-witness") requireWitness = true;
    else usage(`unknown argument: ${argv[i]}`);
  }
  let anchorPin = null;
  if (anchor !== null) {
    const m = /^(0|[1-9][0-9]*):([0-9a-f]{64})$/.exec(anchor ?? "");
    if (!m || BigInt(m[1]) > U64_MAX) {
      usage("--anchor must be <size>:<64 lowercase hex>");
    }
    anchorPin = { size: BigInt(m[1]), root: Uint8Array.from(Buffer.from(m[2], "hex")) };
  }
  if (!bundlePath) usage("missing --bundle");
  if (typeof key !== "string" || !/^[0-9a-f]{128}$/.test(key)) {
    usage("--pq-public-key must be 128 lowercase hexadecimal characters");
  }
  let bundle;
  try {
    bundle = parseBundleJson(readBoundedUtf8(bundlePath, 2 * 1024 * 1024));
  } catch (e) {
    if (e instanceof MalformedBundle) {
      console.error(`MALFORMED: ${e.message}`);
      process.exit(2);
    }
    console.error(`cannot read bundle ${bundlePath}: ${e.message}`);
    process.exit(2);
  }
  const witnessPin = witnessPinPath === null ? null : readWitnessPin(witnessPinPath);
  try {
    const result = verifyBundle(bundle, Uint8Array.from(Buffer.from(key, "hex")), anchorPin, {
      pin: witnessPin,
      require: requireWitness,
    });
    for (const line of result.lines) console.log(line);
    if (result.verdict === "UNANCHORED" || result.verdict === "WITNESS_UNSATISFIED") {
      process.exit(3);
    }
  } catch (e) {
    if (e instanceof MalformedBundle) {
      console.error(`MALFORMED: ${e.message}`);
      process.exit(2);
    }
    if (e instanceof VerificationFailure) {
      console.error(`INVALID ${e.message}`);
      process.exit(1);
    }
    throw e;
  }
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`ERROR: ${e.stack || e.message || e}`);
    process.exit(2);
  }
}

module.exports = {
  SCHEMA,
  SUPERSEDED_SCHEMAS,
  MalformedBundle,
  VerificationFailure,
  parseBundle,
  parseBundleJson,
  rosterPinId,
  verifyBundle,
};
