// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// ADR-0048 step 7: the BLAKE3 redaction commitment and V4 bundle encoders, an
// independent port of `olympus_crypto::redaction_v4`.
//
//   content  = BLAKE3("OLY:REDACT:CONTENT:V1" || lp(u32be(segment_id)) || lp(bytes))
//   key      = BLAKE3.derive_key("OLY:REDACT:BLIND:V2", blind_secret)
//   blinding = BLAKE3.keyed(key, lp(format) || lp(shard_id) || lp(content_hash) || lp(u32be(segment_id)))
//   C        = BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content) || lp(blinding))
//   leaf     = BLAKE3("OLY:REDACT:LEAF:V1" || C)
//   node     = BLAKE3("OLY:REDACT:NODE:V1" || left || right)
//   root     = BLAKE3("OLY:REDACT:ROOT:V1" || u32be(N) || top)
//
// The fold pads to 2^ceil(log2 N) with 32 zero bytes, for 2 <= N <= 65536, and
// the root binds N over the top node, so a zero pad leaf cannot pose as an
// extra hidden segment, nor parent nodes as a shallower tree's leaves.
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");
const { utf8 } = require("./utf8.js");

const CONTENT_DOMAIN = utf8("OLY:REDACT:CONTENT:V1");
const BLIND_CONTEXT = utf8("OLY:REDACT:BLIND:V2");
const COMMIT_DOMAIN = utf8("OLY:REDACT:COMMIT:V1");
const LEAF_DOMAIN = utf8("OLY:REDACT:LEAF:V1");
const NODE_DOMAIN = utf8("OLY:REDACT:NODE:V1");
const ROOT_DOMAIN = utf8("OLY:REDACT:ROOT:V1");
const TABLE_DOMAIN = utf8("OLY:REDACTION:TABLE:V4");
const BUNDLE_DOMAIN = utf8("OLY:REDACTION_BUNDLE:V4");
const BUNDLE_V5_DOMAIN = utf8("OLY:REDACTION_BUNDLE:V5");
const NULLIFIER_DOMAIN = utf8("OLY:REDACTION:NULLIFIER:V1");
const MIN_SEGMENTS = 2;
const MAX_SEGMENTS = 1 << 16;
const PAD_LEAF = new Uint8Array(32);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u32be(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function u64be(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

const lp = (bytes) => concat(u32be(bytes.length), bytes);

function contentDigest(segmentId, bytes) {
  return blake3(concat(CONTENT_DOMAIN, lp(u32be(segmentId)), lp(bytes)));
}

// `scope` is `{ formatTag, shardId, contentHash }`: the manifest's format tag
// and shard (UTF-8 strings) and the document's raw 32-byte content hash. A
// verifier never derives a blinding; this port exists to pin the producer's
// derivation against the shared vectors.
function deriveBlinding(blindSecret, scope, segmentId) {
  const key = blake3(blindSecret, { context: BLIND_CONTEXT });
  try {
    return blake3(
      concat(
        lp(utf8(scope.formatTag)),
        lp(utf8(scope.shardId)),
        lp(scope.contentHash),
        lp(u32be(segmentId)),
      ),
      { key },
    );
  } finally {
    key.fill(0);
  }
}

function commitment(content, blinding) {
  return blake3(concat(COMMIT_DOMAIN, lp(content), lp(blinding)));
}

const leaf = (c) => blake3(concat(LEAF_DOMAIN, c));
const node = (left, right) => blake3(concat(NODE_DOMAIN, left, right));

function revealedLeaf(segmentId, bytes, blinding) {
  return leaf(commitment(contentDigest(segmentId, bytes), blinding));
}

function treeDepth(n) {
  let depth = 0;
  while (1 << depth < n) depth++;
  return depth;
}

function foldRoot(leaves) {
  const n = leaves.length;
  if (n < MIN_SEGMENTS) throw new RangeError(`${n} segment(s); need at least ${MIN_SEGMENTS}`);
  if (n > MAX_SEGMENTS) throw new RangeError(`${n} segments exceed ${MAX_SEGMENTS}`);
  let level = leaves.slice();
  while (level.length < 1 << treeDepth(n)) level.push(PAD_LEAF);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(node(level[i], level[i + 1]));
    level = next;
  }
  return blake3(concat(ROOT_DOMAIN, u32be(n), level[0]));
}

// rows: [{ segmentId, redacted, artifactOffset, artifactLength, label (bytes), valueHex }]
function tableHashV4(rows) {
  const parts = [TABLE_DOMAIN];
  for (const r of rows) {
    parts.push(
      u32be(r.segmentId),
      Uint8Array.of(r.redacted ? 1 : 0),
      u64be(r.artifactOffset),
      u64be(r.artifactLength),
      lp(r.label),
      lp(utf8(r.valueHex)),
    );
  }
  return blake3(concat(...parts));
}

function signingMessageV4(originalRootHex, format, segmentCount, recipientId, tableHash) {
  return signingMessage(
    BUNDLE_DOMAIN,
    originalRootHex,
    format,
    segmentCount,
    recipientId,
    tableHash,
  );
}

// ADR-0048 step 5: the V5 payload is the V4 layout under its own domain.
function signingMessageV5(originalRootHex, format, segmentCount, recipientId, tableHash) {
  return signingMessage(
    BUNDLE_V5_DOMAIN,
    originalRootHex,
    format,
    segmentCount,
    recipientId,
    tableHash,
  );
}

function signingMessage(domain, originalRootHex, format, segmentCount, recipientId, tableHash) {
  return concat(
    domain,
    lp(utf8(originalRootHex)),
    lp(utf8(format)),
    u32be(segmentCount),
    lp(utf8(recipientId)),
    tableHash,
  );
}

function redactionNullifier(originalRoot, tableHash, recipientId) {
  return blake3(concat(NULLIFIER_DOMAIN, originalRoot, tableHash, lp(utf8(recipientId))));
}

module.exports = {
  MIN_SEGMENTS,
  MAX_SEGMENTS,
  DOMAINS: {
    content: "OLY:REDACT:CONTENT:V1",
    blind_context: "OLY:REDACT:BLIND:V2",
    commit: "OLY:REDACT:COMMIT:V1",
    leaf: "OLY:REDACT:LEAF:V1",
    node: "OLY:REDACT:NODE:V1",
    root: "OLY:REDACT:ROOT:V1",
    table: "OLY:REDACTION:TABLE:V4",
    bundle: "OLY:REDACTION_BUNDLE:V4",
    nullifier: "OLY:REDACTION:NULLIFIER:V1",
  },
  // ADR-0048 step 5. Kept out of DOMAINS, which mirrors the V4 vectors.
  BUNDLE_V5_DOMAIN: "OLY:REDACTION_BUNDLE:V5",
  contentDigest,
  deriveBlinding,
  commitment,
  leaf,
  node,
  revealedLeaf,
  treeDepth,
  foldRoot,
  tableHashV4,
  signingMessageV4,
  signingMessageV5,
  redactionNullifier,
};
