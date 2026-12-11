#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Verify an Olympus checkpoint bundle v6 (ADR-0048 step 4) under an SLH-DSA
 * public key the caller pinned out of band.
 *
 *   node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128 hex>
 *
 * Exit 0: every check passed. Exit 1: a check failed. Exit 2: the bundle is
 * malformed, of another schema version, or the arguments are wrong.
 *
 * A v6 checkpoint carries one signature, SLH-DSA-SHA2-256s over the
 * statement, append-transition and SMT-root digests. Bundles of schema v5 or
 * older bound a Poseidon snapshot root and Baby Jubjub signatures; this
 * verifier refuses them by name instead of guessing.
 */
"use strict";

const fs = require("fs");
const { ed25519 } = require("@noble/curves/ed25519.js");
const v6 = require("./checkpoint_v6.js");
const { SNAPSHOT_DEPTH } = require("./snapshot_tree.js");

const SCHEMA = "olympus-checkpoint-bundle/v6";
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
 * Parse bundle JSON, refusing duplicate object keys at any depth.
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
      if (ch === '"') return out;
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
  function parseValue(depth) {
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
        const value = parseValue(depth + 1);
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
        arr.push(parseValue(depth + 1));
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
      return Number(number[0]);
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

/** Check the encoding of every field and return the parsed values. */
function parseBundle(bundle) {
  if (typeof bundle !== "object" || bundle === null) malformed("bundle must be a JSON object");
  const schema = bundle.schema;
  const old = typeof schema === "string" && /^olympus-checkpoint-bundle\/v([1-5])$/.exec(schema);
  if (old) {
    malformed(
      `${schema} predates the BLAKE3 snapshot tree (ADR-0048 step 4): it binds a Poseidon ` +
        `root and Baby Jubjub signatures, which this verifier no longer checks`,
    );
  }
  if (schema !== SCHEMA) malformed(`unsupported bundle schema: ${JSON.stringify(schema)}`);
  requireObject(bundle, "bundle", [
    "schema",
    "checkpoint",
    "append",
    "digests",
    "pq_signature",
    "ed25519",
    "anchor_hash",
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
  const pqSignature = {
    keyId: requireLowerHex(pq.key_id_hex, "pq_signature.key_id_hex", 64),
    signature: requireLowerHex(
      pq.signature_hex,
      "pq_signature.signature_hex",
      2 * v6.SIGNATURE_LEN,
    ),
  };

  const e = requireObject(bundle.ed25519, "ed25519", [
    "scheme",
    "pubkey_hex",
    "signature_hex",
    "message_hex",
    "message_doc",
  ]);
  const ed = {
    pubkey: requireLowerHex(e.pubkey_hex, "ed25519.pubkey_hex", 64),
    signature: requireLowerHex(e.signature_hex, "ed25519.signature_hex", 128),
    message: requireLowerHex(e.message_hex, "ed25519.message_hex", 64),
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
  const anchorHash = requireLowerHex(h.value_hex, "anchor_hash.value_hex", 64);

  return { checkpoint, append, stated, pqSignature, ed, anchorHash };
}

const hx = (u) => Buffer.from(u).toString("hex");
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Verify a parsed bundle object under `pinnedPublicKey` (64 bytes). Returns
 * the lines to print on success; throws MalformedBundle or
 * VerificationFailure.
 */
function verifyBundle(bundle, pinnedPublicKey) {
  const p = parseBundle(bundle);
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
      fail(`[1/4 digests] digests.${name} is not the digest of the checkpoint fields`);
    }
  }
  lines.push(`OK   [1/4 digests]    statement ${hx(d.statement)}`);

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
    if (e instanceof v6.CheckpointV6Error) fail(`[2/4 checkpoint] ${e.code}: ${e.message}`);
    throw e;
  }
  lines.push(
    `OK   [2/4 checkpoint] append path and SLH-DSA-SHA2-256s signature under the pinned key ${hx(p.pqSignature.keyId)}`,
  );

  // 3. The external-anchor digest commits to the signed message and the
  //    signature itself.
  const anchor = v6.anchorHash(p.checkpoint, p.pqSignature.keyId, p.pqSignature.signature);
  if (!same(anchor, p.anchorHash)) {
    fail(`[3/4 anchor] recomputed ${hx(anchor)}, bundle states ${hx(p.anchorHash)}`);
  }
  lines.push(`OK   [3/4 anchor]     BLAKE3 ${hx(anchor)}`);

  // 4. Ed25519 over the anchor digest (strict RFC 8032, as the producer's
  //    verify_strict). The key is the one the bundle names: this proves which
  //    Ed25519 key signed the anchor, not that the key is trusted.
  if (!same(p.ed.message, anchor))
    fail("[4/4 Ed25519] ed25519.message_hex is not the anchor digest");
  let edOk;
  try {
    edOk = ed25519.verify(p.ed.signature, anchor, p.ed.pubkey, { zip215: false });
  } catch {
    edOk = false;
  }
  if (!edOk) fail("[4/4 Ed25519] signature does not verify over the anchor digest");
  lines.push(`OK   [4/4 Ed25519]    signer ${hx(p.ed.pubkey)}`);

  lines.push(
    `shard ${p.checkpoint.shardId}, size ${p.checkpoint.size}, root ${hx(p.checkpoint.snapshotRoot)}, signed_at_unix ${p.checkpoint.signedAtUnix}`,
  );
  return lines;
}

function usage(msg) {
  console.error(
    `${msg}\nusage: node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128 lowercase hex>`,
  );
  process.exit(2);
}

function main(argv) {
  if (argv[0] !== "verify-checkpoint") usage(`unknown subcommand: ${argv[0] || "(none)"}`);
  let bundlePath = null;
  let key = null;
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === "--bundle") bundlePath = argv[++i];
    else if (argv[i] === "--pq-public-key") key = argv[++i];
    else usage(`unknown argument: ${argv[i]}`);
  }
  if (!bundlePath) usage("missing --bundle");
  if (typeof key !== "string" || !/^[0-9a-f]{128}$/.test(key)) {
    usage("--pq-public-key must be 128 lowercase hexadecimal characters");
  }
  let bundle;
  try {
    bundle = parseBundleJson(fs.readFileSync(bundlePath, "utf8"));
  } catch (e) {
    if (e instanceof MalformedBundle) {
      console.error(`MALFORMED: ${e.message}`);
      process.exit(2);
    }
    console.error(`cannot read bundle ${bundlePath}: ${e.message}`);
    process.exit(2);
  }
  try {
    for (const line of verifyBundle(bundle, Uint8Array.from(Buffer.from(key, "hex")))) {
      console.log(line);
    }
  } catch (e) {
    if (e instanceof MalformedBundle) {
      console.error(`MALFORMED: ${e.message}`);
      process.exit(2);
    }
    if (e instanceof VerificationFailure) {
      console.error(`FAIL ${e.message}`);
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
  MalformedBundle,
  VerificationFailure,
  parseBundle,
  parseBundleJson,
  verifyBundle,
};
