// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// ADR-0048 step 4 BLAKE3 snapshot tree: an independent JavaScript
// re-derivation of `olympus_crypto::snapshot_tree`.
//
//   leaf           = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
//   node           = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
//   empty[0]       = BLAKE3("OLY:SNAP:EMPTY:V1"), empty[d+1] = node(empty[d], empty[d])
//   root_statement = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
//                           || u64be(size) || u64be(signed_at_unix))
//
// Hashes are 32-byte Uint8Arrays. Failures throw SnapshotTreeError whose
// `code` matches the producer crate's, in the check order the shared vectors
// pin: path length, direction bits, index, size, root.
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");

const SNAPSHOT_DEPTH = 20;
const SNAPSHOT_CAPACITY = 2 ** SNAPSHOT_DEPTH;
const utf8 = (s) => new TextEncoder().encode(s);
const LEAF_DOMAIN = utf8("OLY:SNAP:LEAF:V1");
const NODE_DOMAIN = utf8("OLY:SNAP:NODE:V1");
const EMPTY_DOMAIN = utf8("OLY:SNAP:EMPTY:V1");
const ROOT_DOMAIN_V3 = utf8("OLY:SNAP:ROOT:V3");

class SnapshotTreeError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "SnapshotTreeError";
    this.code = code;
  }
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function lp(bytes) {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length, false);
  return concat(len, bytes);
}

function u64be(value) {
  const v = BigInt(value);
  if (v < 0n || v >= 1n << 64n) throw new RangeError(`not a u64: ${value}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

function hash32(value, name) {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new TypeError(`${name} must be a 32-byte Uint8Array`);
  }
  return value;
}

function leafHash(contentHash, originalRoot) {
  return blake3(
    concat(
      LEAF_DOMAIN,
      lp(hash32(contentHash, "contentHash")),
      lp(hash32(originalRoot, "originalRoot")),
    ),
  );
}

function nodeHash(left, right) {
  return blake3(concat(NODE_DOMAIN, hash32(left, "left"), hash32(right, "right")));
}

function emptyHashes() {
  const out = [blake3(EMPTY_DOMAIN)];
  for (let d = 0; d < SNAPSHOT_DEPTH; d++) out.push(nodeHash(out[d], out[d]));
  return out;
}

function rootStatement(shardId, snapshotRoot, size, signedAtUnix) {
  return blake3(
    concat(
      ROOT_DOMAIN_V3,
      lp(utf8(shardId)),
      lp(hash32(snapshotRoot, "snapshotRoot")),
      u64be(size),
      u64be(signedAtUnix),
    ),
  );
}

function checkShape(siblings, bits, index) {
  if (siblings.length !== SNAPSHOT_DEPTH || bits.length !== SNAPSHOT_DEPTH) {
    throw new SnapshotTreeError(
      "path_length",
      `${siblings.length} siblings and ${bits.length} bits; both must be ${SNAPSHOT_DEPTH}`,
    );
  }
  let derived = 0;
  bits.forEach((bit, level) => {
    if (bit !== 0 && bit !== 1) {
      throw new SnapshotTreeError("invalid_direction_bit", `level ${level}`);
    }
    derived += bit * 2 ** level;
  });
  // The index may arrive as a BigInt or decimal string so that values past
  // the safe-integer range are compared exactly instead of being rounded
  // through Number first. Only an index the bits can encode can match.
  const claimed = typeof index === "bigint" || typeof index === "string" ? String(index) : index;
  if (String(derived) !== String(claimed)) {
    throw new SnapshotTreeError("index_mismatch", `bits encode ${derived}, claimed ${index}`);
  }
  return derived;
}

// Canonical empty padding where this path proves it: a sibling subtree
// whose slot range starts at or after `size` must be empty[level].
// Straddling sibling ranges cannot be decomposed from one path.
function checkCanonicalPadding(siblings, index, size) {
  const empty = emptyHashes();
  siblings.forEach((sibling, level) => {
    const siblingStart = ((index >> level) ^ 1) << level;
    if (siblingStart >= size && !equal(hash32(sibling, "sibling"), empty[level])) {
      throw new SnapshotTreeError(
        "non_canonical_padding",
        `sibling at level ${level} covers only slots at or after size ${size}`,
      );
    }
  });
}

function fold(leaf, siblings, bits) {
  let acc = hash32(leaf, "leaf");
  siblings.forEach((sib, level) => {
    acc = bits[level] === 0 ? nodeHash(acc, sib) : nodeHash(sib, acc);
  });
  return acc;
}

function equal(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function checkSize(size) {
  // Keep the size exact until the capacity check: routing a u64 size
  // through Number rounds it (u64 max becomes 18446744073709552000) and
  // the safe-integer check then misreports a too-large tree as a malformed
  // size instead of `size_too_large`, diverging from the Rust and Python
  // verifiers. BigInt and decimal-string sizes compare exactly; a plain
  // number must still be a safe integer.
  let exact;
  if (typeof size === "bigint") {
    exact = size;
  } else if (typeof size === "string" && /^-?[0-9]+$/.test(size)) {
    exact = BigInt(size);
  } else if (Number.isSafeInteger(size)) {
    exact = BigInt(size);
  } else {
    throw new TypeError(`bad size: ${size}`);
  }
  if (exact < 0n) throw new TypeError(`bad size: ${size}`);
  if (exact > BigInt(SNAPSHOT_CAPACITY)) {
    throw new SnapshotTreeError("size_too_large", `size ${size}`);
  }
  return Number(exact);
}

/** Throw unless `leaf` sits at `index` in the size-`size` tree with root `root`. */
function verifyInclusion(leaf, siblings, bits, index, size, root) {
  const derivedIndex = checkShape(siblings, bits, index);
  const sizeNumber = checkSize(size);
  if (derivedIndex >= sizeNumber) {
    throw new SnapshotTreeError("index_out_of_range", `index ${index}, size ${size}`);
  }
  checkCanonicalPadding(siblings, derivedIndex, sizeNumber);
  if (!equal(fold(leaf, siblings, bits), hash32(root, "root"))) {
    throw new SnapshotTreeError("root_mismatch", "path does not fold to the signed root");
  }
}

/** Throw unless appending `leaf` turns `priorRoot` (size - 1) into `newRoot` (size). */
function verifyAppend(leaf, siblings, bits, index, size, priorRoot, newRoot) {
  const derivedIndex = checkShape(siblings, bits, index);
  const sizeNumber = checkSize(size);
  if (sizeNumber === 0 || derivedIndex !== sizeNumber - 1) {
    throw new SnapshotTreeError("not_append_position", `index ${index}, size ${size}`);
  }
  checkCanonicalPadding(siblings, derivedIndex, sizeNumber);
  if (!equal(fold(emptyHashes()[0], siblings, bits), hash32(priorRoot, "priorRoot"))) {
    throw new SnapshotTreeError("prior_root_mismatch", "empty-leaf fold is not the prior root");
  }
  if (!equal(fold(leaf, siblings, bits), hash32(newRoot, "newRoot"))) {
    throw new SnapshotTreeError("root_mismatch", "path does not fold to the new root");
  }
}

module.exports = {
  SNAPSHOT_DEPTH,
  SNAPSHOT_CAPACITY,
  SnapshotTreeError,
  leafHash,
  nodeHash,
  emptyHashes,
  rootStatement,
  verifyInclusion,
  verifyAppend,
};
