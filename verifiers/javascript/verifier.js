/**
 * Olympus Verifier for JavaScript/TypeScript
 *
 * Standalone verifier for Olympus commitments. Can be used in Node.js or browsers.
 *
 * Checkpoint bundles are verified in `verify.js`: one SLH-DSA-SHA2-256s
 * signature covers the statement, append-transition and SMT-root digests.
 */

// Use @noble/hashes for BLAKE3 (production) or fallback to simple implementation
const { blake3 } = require("@noble/hashes/blake3.js");
const { utf8 } = require("./utf8.js");

/**
 * Compute BLAKE3 hash of data
 * @param {Uint8Array} data - Data to hash
 * @returns {Uint8Array} - 32-byte BLAKE3 hash
 */
function computeBlake3(data) {
  return blake3(data);
}

/**
 * Convert bytes to hex string
 * @param {Uint8Array} bytes - Bytes to convert
 * @returns {string} - Hex string
 */
function toHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Convert hex string to bytes. Strict: an even-length string of hex digits
 * only — anything else throws instead of silently decoding to zero bytes
 * (`"zz"` must not become `00`, `"-1"` must not become `ff`).
 * @param {string} hex - Hex string
 * @returns {Uint8Array} - Bytes
 */
function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("fromHex: expected an even-length hex string");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

/**
 * Verify a BLAKE3 hash
 * @param {Uint8Array} data - Original data
 * @param {string} expectedHash - Expected hash (hex string)
 * @returns {boolean} - True if hash matches
 */
function verifyBlake3Hash(data, expectedHash) {
  const actualHash = computeBlake3(data);
  const actualHex = toHex(actualHash);
  return actualHex === expectedHash.toLowerCase();
}

/**
 * Compute Merkle parent hash (BLAKE3)
 * @param {Uint8Array} leftHash - Left child hash
 * @param {Uint8Array} rightHash - Right child hash
 * @returns {Uint8Array} - Parent hash
 */
function merkleParentHash(leftHash, rightHash) {
  // Fixed-width children only: variable lengths would let a `|` separator
  // shift across the field boundary and alias distinct (left, right) pairs.
  // Mirrors olympus_crypto::node_hash, which asserts 32-byte inputs.
  if (!(leftHash instanceof Uint8Array) || leftHash.length !== 32) {
    throw new Error("merkleParentHash: leftHash must be a 32-byte Uint8Array");
  }
  if (!(rightHash instanceof Uint8Array) || rightHash.length !== 32) {
    throw new Error("merkleParentHash: rightHash must be a 32-byte Uint8Array");
  }
  // Concatenate: NODE_PREFIX || HASH_SEPARATOR || left || HASH_SEPARATOR || right
  // Prefixes must match olympus_crypto (crates/olympus-crypto/src/lib.rs::NODE_PREFIX): OLY:NODE:V1
  const NODE_PREFIX = new TextEncoder().encode("OLY:NODE:V1");
  const HASH_SEPARATOR = new TextEncoder().encode("|");

  const combined = new Uint8Array(
    NODE_PREFIX.length +
      HASH_SEPARATOR.length +
      leftHash.length +
      HASH_SEPARATOR.length +
      rightHash.length,
  );

  let offset = 0;
  combined.set(NODE_PREFIX, offset);
  offset += NODE_PREFIX.length;
  combined.set(HASH_SEPARATOR, offset);
  offset += HASH_SEPARATOR.length;
  combined.set(leftHash, offset);
  offset += leftHash.length;
  combined.set(HASH_SEPARATOR, offset);
  offset += HASH_SEPARATOR.length;
  combined.set(rightHash, offset);

  return computeBlake3(combined);
}

/**
 * @deprecated Legacy pre-SMT binary-Merkle helper, kept hardened for the
 * committed conformance vectors. Current inclusion goes through the SMT /
 * snapshot-tree verifiers.
 * Compute Merkle leaf hash (BLAKE3 with LEAF_PREFIX)
 * @param {Uint8Array} leafData - Leaf data
 * @returns {Uint8Array} - Leaf hash
 */
function merkleLeafHash(leafData) {
  // Hash with LEAF_PREFIX domain separation
  // LEGACY binary-Merkle leaf domain (pre-SMT pipeline only). The current
  // leaf domain is the ADR-0005 structured prefix in olympus_crypto::leaf_hash;
  // olympus-crypto pins OLY:LEAF:V1 as a legacy marker.
  const LEAF_PREFIX = new TextEncoder().encode("OLY:LEAF:V1");
  const HASH_SEPARATOR = new TextEncoder().encode("|");

  const combined = new Uint8Array(LEAF_PREFIX.length + HASH_SEPARATOR.length + leafData.length);

  let offset = 0;
  combined.set(LEAF_PREFIX, offset);
  offset += LEAF_PREFIX.length;
  combined.set(HASH_SEPARATOR, offset);
  offset += HASH_SEPARATOR.length;
  combined.set(leafData, offset);

  return computeBlake3(combined);
}

/**
 * @deprecated Legacy pre-SMT binary-Merkle helper (see merkleLeafHash).
 * Compute Merkle tree root from leaves
 * @param {Uint8Array[]} leaves - Array of leaf data
 * @returns {string} - Merkle root (hex string)
 */
function computeMerkleRoot(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("Cannot compute Merkle root of empty tree");
  }
  for (const leaf of leaves) {
    if (!(leaf instanceof Uint8Array)) {
      throw new Error("computeMerkleRoot: leaves must be Uint8Arrays");
    }
  }

  // Hash all leaves with domain separation
  let level = leaves.map((leaf) => merkleLeafHash(leaf));

  // Build tree bottom-up using CT-style promotion
  while (level.length > 1) {
    const nextLevel = [];

    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      if (i + 1 < level.length) {
        // Pair exists: hash left and right
        const right = level[i + 1];
        nextLevel.push(merkleParentHash(left, right));
      } else {
        // CT-style promotion: lone node is promoted without hashing
        nextLevel.push(left);
      }
    }

    level = nextLevel;
  }

  return toHex(level[0]);
}

/**
 * @deprecated Legacy pre-SMT binary-Merkle helper (see merkleLeafHash),
 * with up to 256 siblings. A singleton has no siblings and its leaf hash
 * must equal the expected root. Callers must authenticate the expected root
 * independently and compute the leaf hash from the record being verified.
 * Hashes must be exactly 32 bytes, and malformed input returns false.
 * Verify a Merkle inclusion proof
 * @param {Object} proof - Merkle proof object
 * @param {Uint8Array} proof.leafHash - 32-byte hash of the leaf
 * @param {Array<{hash: string, position: string}>} proof.siblings - Sibling hashes (64-char hex) and positions
 * @param {string} proof.rootHash - Expected root hash (64-char hex)
 * @returns {boolean} - True if proof is valid
 */
const MAX_MERKLE_SIBLINGS = 256;

function verifyMerkleProof(proof) {
  if (!proof || typeof proof !== "object") return false;
  const { leafHash, siblings, rootHash } = proof;
  if (!(leafHash instanceof Uint8Array) || leafHash.length !== 32) return false;
  if (!Array.isArray(siblings) || siblings.length > MAX_MERKLE_SIBLINGS) {
    return false;
  }
  if (typeof rootHash !== "string" || !/^[0-9a-fA-F]{64}$/.test(rootHash)) return false;

  let currentHash = leafHash;
  for (const sibling of siblings) {
    if (!sibling || typeof sibling !== "object") return false;
    if (typeof sibling.hash !== "string" || !/^[0-9a-fA-F]{64}$/.test(sibling.hash)) return false;
    const siblingBytes = fromHex(sibling.hash);
    if (sibling.position === "left") {
      currentHash = merkleParentHash(siblingBytes, currentHash);
    } else if (sibling.position === "right") {
      currentHash = merkleParentHash(currentHash, siblingBytes);
    } else {
      return false;
    }
  }

  return toHex(currentHash) === rootHash.toLowerCase();
}

/**
 * Compute the ledger entry hash from pre-canonicalized payload bytes.
 * Formula: BLAKE3(OLY:LEDGER:V1 || canonical_json_bytes(payload))
 * @deprecated LEGACY binary-Merkle entry chain (pre-SMT pipeline only) —
 * current ledger inclusion goes through the ADR-0005 SMT path. The retired
 * V2 dual-root commitment that also used OLY:LEDGER:V1 was removed: nothing
 * produces a Poseidon root to bind.
 * The canonical_json_bytes must be produced by the Olympus canonical JSON encoder
 * (JCS / RFC 8785 with the Olympus divergences, including exact-decimal
 * numeric rules — the authoritative implementation is
 * olympus_crypto::canonical, crates/olympus-crypto/src/canonical.rs).
 * @param {Uint8Array} canonicalPayloadBytes - Pre-canonicalized JSON payload bytes
 * @returns {Uint8Array} - 32-byte entry hash
 */
function computeLedgerEntryHash(canonicalPayloadBytes) {
  const LEDGER_PREFIX = new TextEncoder().encode("OLY:LEDGER:V1");
  const combined = new Uint8Array(LEDGER_PREFIX.length + canonicalPayloadBytes.length);
  combined.set(LEDGER_PREFIX, 0);
  combined.set(canonicalPayloadBytes, LEDGER_PREFIX.length);
  return computeBlake3(combined);
}

// ---------------------------------------------------------------------------
// Sparse Merkle Tree (SSMF) cross-language verifier — ADR-0003
//
// Mirrors the canonical `olympus_crypto::smt` verify path
// (`verify_existence_proof` / `verify_nonexistence_proof`). Wire format:
// siblings are leaf-to-root (siblings[0] = leaf-adjacent, siblings[255] =
// root-adjacent), matching `verifiers/test_vectors/vectors.json`. (The Python
// `protocol/` reference this once mirrored was retired with the FastAPI
// server in v0.9.0; `olympus_crypto` is now the sole canonical source.)
// ---------------------------------------------------------------------------

/**
 * SMT empty-leaf sentinel: BLAKE3(b"OLY:EMPTY-LEAF:V1"). Must match
 * olympus_crypto::empty_leaf() (crates/olympus-crypto/src/lib.rs::EMPTY_LEAF_PREFIX).
 * Hardcoded here for clarity; recomputed by the conformance test to guard
 * against drift.
 * Value: 0c51a9c6fd8dd8847ba1053a17f62943c59052f4e311ab4e93867c4280579f29
 * @type {Uint8Array}
 */
const SMT_EMPTY_LEAF = new Uint8Array([
  0x0c, 0x51, 0xa9, 0xc6, 0xfd, 0x8d, 0xd8, 0x84, 0x7b, 0xa1, 0x05, 0x3a, 0x17, 0xf6, 0x29, 0x43,
  0xc5, 0x90, 0x52, 0xf4, 0xe3, 0x11, 0xab, 0x4e, 0x93, 0x86, 0x7c, 0x42, 0x80, 0x57, 0x9f, 0x29,
]);

/**
 * Compute the SMT leaf hash. Mirrors the canonical olympus_crypto::leaf_hash:
 * an ADR-0005 structured binary prefix (marker / namespace / object-type /
 * version, then the length-prefixed shard) followed by a count-framed body
 * binding parser provenance (ADR-0003) and the model hash (ADR-0004).
 *
 *   BLAKE3(
 *     0x01 || "OLY" || 0x01 || 0x01 ||   // structured prefix: marker, namespace, type=LEAF, version=V1
 *     lp(shard_id) ||
 *     0x05 ||                              // body field count
 *     lp(key) || value_hash ||            // value_hash raw (fixed 32 bytes)
 *     lp(parser_id) || lp(canonical_parser_version) || lp(model_hash))
 *
 * where lp(x) is a 4-byte big-endian length prefix followed by x.
 *
 * @param {string} shardId - Shard identifier (must be non-empty)
 * @param {Uint8Array} key - 32-byte key
 * @param {Uint8Array} valueHash - 32-byte value hash
 * @param {string} parserId - Parser identity (must be non-empty)
 * @param {string} canonicalParserVersion - Canonical parser version (must be non-empty)
 * @param {string} modelHash - Parser model-artifact hash (must be non-empty)
 * @returns {Uint8Array} - 32-byte leaf hash
 */
function smtLeafHash(shardId, key, valueHash, parserId, canonicalParserVersion, modelHash) {
  // Refuse inputs the canonical Rust `leaf_hash` would reject (key/value_hash
  // are fixed-width 32 bytes; the provenance fields are non-empty), so a misuse
  // fails loudly here rather than producing a digest Rust will never match.
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    throw new Error("smtLeafHash: key must be a 32-byte Uint8Array");
  }
  if (!(valueHash instanceof Uint8Array) || valueHash.length !== 32) {
    throw new Error("smtLeafHash: valueHash must be a 32-byte Uint8Array");
  }
  for (const [name, v] of [
    ["shardId", shardId],
    ["parserId", parserId],
    ["canonicalParserVersion", canonicalParserVersion],
    ["modelHash", modelHash],
  ]) {
    if (typeof v !== "string" || v === "") {
      throw new Error(`smtLeafHash: ${name} must be a non-empty string`);
    }
  }
  const u32be = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  const out = [];
  const pushLp = (bytes) => {
    out.push(...u32be(bytes.length));
    out.push(...bytes);
  };

  // ADR-0005 structured prefix.
  out.push(0x01); // marker
  out.push(...utf8("OLY")); // namespace
  out.push(0x01); // object type = LEAF
  out.push(0x01); // version = V1
  pushLp(utf8(shardId));
  // Count-framed body.
  out.push(0x05);
  pushLp(key);
  out.push(...valueHash);
  pushLp(utf8(parserId));
  pushLp(utf8(canonicalParserVersion));
  pushLp(utf8(modelHash));
  return computeBlake3(new Uint8Array(out));
}

/**
 * Convert a 32-byte key to a 256-bit MSB-first path.
 * pathBits[0] = MSB of key[0]; pathBits[255] = LSB of key[31].
 * @param {Uint8Array} key
 * @returns {Uint8Array} - 256 bytes each containing 0 or 1
 */
function keyToPathBits(key) {
  const path = new Uint8Array(256);
  for (let byteIdx = 0; byteIdx < 32; byteIdx++) {
    const b = key[byteIdx];
    for (let bitInByte = 0; bitInByte < 8; bitInByte++) {
      path[byteIdx * 8 + bitInByte] = (b >>> (7 - bitInByte)) & 1;
    }
  }
  return path;
}

/** Fixed-iteration equality check for same-length Uint8Arrays. */
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Normalise a caller-pinned expected SMT root to 32 bytes, or return null.
 *
 * The expected root is the anchor: it MUST come from a source the caller
 * authenticated independently of the proof (e.g. a pinned checkpoint or
 * manifest root), never from `proof.rootHash` itself — a proof that is only
 * checked against its own root is self-anchoring and proves nothing.
 * Accepts a 32-byte Uint8Array or a 64-character hex string (either case,
 * no `0x` prefix). Anything else — missing, null, wrong type, wrong
 * length, non-hex — returns null so callers fail closed.
 *
 * @param {Uint8Array|string} expectedRoot
 * @returns {Uint8Array|null}
 */
function parseExpectedRoot(expectedRoot) {
  if (expectedRoot instanceof Uint8Array) {
    return expectedRoot.length === 32 ? expectedRoot : null;
  }
  if (typeof expectedRoot === "string" && /^[0-9a-fA-F]{64}$/.test(expectedRoot)) {
    return fromHex(expectedRoot);
  }
  return null;
}

/**
 * Walk siblings from leaf to root starting at `start`; return whether the
 * computed root matches `root`.
 *
 * @param {Uint8Array} pathBits - 256 path bits (MSB-first)
 * @param {Uint8Array[]} siblings - exactly 256 siblings, leaf-to-root
 * @param {Uint8Array} start - 32-byte starting hash (leaf hash or empty-leaf sentinel)
 * @param {Uint8Array} root - 32-byte expected root
 * @returns {boolean}
 */
function smtWalkAndCheck(pathBits, siblings, start, root) {
  let current = start;
  for (let i = 0; i < 256; i++) {
    const bit = pathBits[255 - i];
    const sib = siblings[i];
    current = bit === 0 ? merkleParentHash(current, sib) : merkleParentHash(sib, current);
  }
  return bytesEqual(current, root);
}

/**
 * Verify an SMT inclusion proof against a caller-pinned expected root.
 *
 * `expectedRoot` is required: a 32-byte Uint8Array or a 64-character hex
 * string naming the root the caller authenticated independently of the
 * proof. A missing/malformed expected root, or a `proof.rootHash` that does
 * not equal it, returns false — the proof is never checked against its own
 * root alone (that would be self-anchoring).
 *
 * Returns false for any input-validation failure (matches the Python
 * reference: never throws).
 *
 * @param {Object} proof
 * @param {Uint8Array} proof.key - 32-byte key
 * @param {Uint8Array} proof.valueHash - 32-byte value hash
 * @param {string} proof.shardId - Non-empty shard identifier (ADR-0005)
 * @param {string} proof.parserId - Non-empty parser identity
 * @param {string} proof.canonicalParserVersion - Non-empty canonical parser version
 * @param {string} proof.modelHash - Non-empty parser model-artifact hash (ADR-0004)
 * @param {Uint8Array[]} proof.siblings - Exactly 256 32-byte siblings, leaf-to-root
 * @param {Uint8Array} proof.rootHash - 32-byte root; must equal `expectedRoot`
 * @param {Uint8Array|string} expectedRoot - Required pinned root: 32 bytes or 64 hex chars
 * @returns {boolean}
 */
function verifySmtInclusion(proof, expectedRoot) {
  const expected = parseExpectedRoot(expectedRoot);
  if (!expected) return false;
  if (!proof) return false;
  const {
    key,
    valueHash,
    shardId,
    parserId,
    canonicalParserVersion,
    modelHash,
    siblings,
    rootHash,
  } = proof;
  if (!(key instanceof Uint8Array) || key.length !== 32) return false;
  if (!(valueHash instanceof Uint8Array) || valueHash.length !== 32) return false;
  if (!(rootHash instanceof Uint8Array) || rootHash.length !== 32) return false;
  if (!bytesEqual(rootHash, expected)) return false;
  if (typeof shardId !== "string" || shardId === "") return false;
  if (typeof parserId !== "string" || parserId === "") return false;
  if (typeof canonicalParserVersion !== "string" || canonicalParserVersion === "") return false;
  if (typeof modelHash !== "string" || modelHash === "") return false;
  if (!Array.isArray(siblings) || siblings.length !== 256) return false;
  for (const sib of siblings) {
    if (!(sib instanceof Uint8Array) || sib.length !== 32) return false;
  }
  // ADR-0005 authority: the in-leaf shardId must hash to the key's 64-bit prefix.
  if (!shardIdMatchesKey(shardId, key)) return false;
  const pathBits = keyToPathBits(key);
  const leaf = smtLeafHash(shardId, key, valueHash, parserId, canonicalParserVersion, modelHash);
  return smtWalkAndCheck(pathBits, siblings, leaf, expected);
}

/**
 * The 64-bit shard prefix = first 8 bytes of BLAKE3("OLY:SHARD-PREFIX:V1" || shardId).
 * Mirrors olympus_crypto::smt::shard_prefix.
 * @param {string} shardId
 * @returns {Uint8Array} 8 bytes
 */
function shardPrefix(shardId) {
  const tag = utf8("OLY:SHARD-PREFIX:V1");
  const sid = utf8(shardId);
  const buf = new Uint8Array(tag.length + sid.length);
  buf.set(tag, 0);
  buf.set(sid, tag.length);
  return computeBlake3(buf).slice(0, 8);
}

/** 64-bit shard prefix || low 192 bits of recordKey. Mirrors shard_record_key. */
function shardRecordKey(shardId, recordKey) {
  if (!(recordKey instanceof Uint8Array) || recordKey.length !== 32) {
    throw new Error("shardRecordKey: recordKey must be a 32-byte Uint8Array");
  }
  const key = new Uint8Array(32);
  key.set(shardPrefix(shardId), 0);
  key.set(recordKey.slice(0, 24), 8);
  return key;
}

/** ADR-0005 authority link: key's high 64 bits must be shardPrefix(shardId). */
function shardIdMatchesKey(shardId, key) {
  return bytesEqual(shardPrefix(shardId), key.slice(0, 8));
}

/**
 * Verify an SMT non-inclusion proof against a caller-pinned expected root.
 *
 * `expectedRoot` is required, with the same contract as
 * {@link verifySmtInclusion}: a 32-byte Uint8Array or a 64-character hex
 * string naming the root the caller authenticated independently of the
 * proof. A missing/malformed expected root, or a `proof.rootHash` that does
 * not equal it, returns false — never self-anchoring.
 *
 * Returns false for any input-validation failure.
 *
 * @param {Object} proof
 * @param {Uint8Array} proof.key - 32-byte key
 * @param {Uint8Array[]} proof.siblings - Exactly 256 32-byte siblings, leaf-to-root
 * @param {Uint8Array} proof.rootHash - 32-byte root; must equal `expectedRoot`
 * @param {Uint8Array|string} expectedRoot - Required pinned root: 32 bytes or 64 hex chars
 * @returns {boolean}
 */
function verifySmtNonInclusion(proof, expectedRoot) {
  const expected = parseExpectedRoot(expectedRoot);
  if (!expected) return false;
  if (!proof) return false;
  const { key, siblings, rootHash } = proof;
  if (!(key instanceof Uint8Array) || key.length !== 32) return false;
  if (!(rootHash instanceof Uint8Array) || rootHash.length !== 32) return false;
  if (!bytesEqual(rootHash, expected)) return false;
  if (!Array.isArray(siblings) || siblings.length !== 256) return false;
  for (const sib of siblings) {
    if (!(sib instanceof Uint8Array) || sib.length !== 32) return false;
  }
  const pathBits = keyToPathBits(key);
  // Use a copy of SMT_EMPTY_LEAF to prevent callers from mutating the constant
  return smtWalkAndCheck(pathBits, siblings, new Uint8Array(SMT_EMPTY_LEAF), expected);
}

/** Bits of the shard prefix at the top of every SMT key (ADR-0005). */
const SMT_SHARD_PREFIX_BITS = 64;

/** Fold only the leaf-side 256 - 64 = 192 siblings: the steps below a shard root. */
function smtFoldToShardRoot(pathBits, siblings, start) {
  let current = start;
  for (let i = 0; i < 256 - SMT_SHARD_PREFIX_BITS; i++) {
    const sib = siblings[i];
    current =
      pathBits[255 - i] === 0 ? merkleParentHash(current, sib) : merkleParentHash(sib, current);
  }
  return current;
}

function validSiblings(siblings) {
  return (
    Array.isArray(siblings) &&
    siblings.length === 256 &&
    siblings.every((sib) => sib instanceof Uint8Array && sib.length === 32)
  );
}

/**
 * Verify an SMT inclusion proof against a signed **shard subtree** root
 * (a format-3 checkpoint signs that node, not the global root). Mirrors
 * `olympus_crypto::smt::verify_existence_proof_against_shard_root`: only the
 * leaf-side 192 siblings are folded. `shardId` must equal the leaf's own
 * `shardId` and hash to the key's prefix, so a proof cannot be relabelled to
 * another shard's root. Returns false for any input-validation failure.
 *
 * @param {Object} proof - same shape as for {@link verifySmtInclusion}
 * @param {string} shardId - the shard whose signed root is `shardRoot`
 * @param {Uint8Array|string} shardRoot - 32 bytes or 64 hex chars
 * @returns {boolean}
 */
function verifySmtInclusionAgainstShardRoot(proof, shardId, shardRoot) {
  const root = parseExpectedRoot(shardRoot);
  if (!root || !proof) return false;
  const { key, valueHash, parserId, canonicalParserVersion, modelHash, siblings } = proof;
  if (!(key instanceof Uint8Array) || key.length !== 32) return false;
  if (!(valueHash instanceof Uint8Array) || valueHash.length !== 32) return false;
  for (const field of [proof.shardId, parserId, canonicalParserVersion, modelHash]) {
    if (typeof field !== "string" || field === "") return false;
  }
  if (proof.shardId !== shardId || !shardIdMatchesKey(shardId, key)) return false;
  if (!validSiblings(siblings)) return false;
  const leaf = smtLeafHash(shardId, key, valueHash, parserId, canonicalParserVersion, modelHash);
  return bytesEqual(smtFoldToShardRoot(keyToPathBits(key), siblings, leaf), root);
}

/**
 * Verify an SMT non-inclusion proof against a signed **shard subtree** root.
 * Mirrors `olympus_crypto::smt::verify_nonexistence_proof_against_shard_root`.
 * A non-inclusion proof carries no in-leaf shard id, so `shardId` must hash to
 * the key's 64-bit prefix: that is what keeps an absence proof for one shard
 * from being shown against another shard's root. Returns false for any
 * input-validation failure.
 *
 * @param {Object} proof - same shape as for {@link verifySmtNonInclusion}
 * @param {string} shardId
 * @param {Uint8Array|string} shardRoot - 32 bytes or 64 hex chars
 * @returns {boolean}
 */
function verifySmtNonInclusionAgainstShardRoot(proof, shardId, shardRoot) {
  const root = parseExpectedRoot(shardRoot);
  if (!root || !proof) return false;
  const { key, siblings } = proof;
  if (!(key instanceof Uint8Array) || key.length !== 32) return false;
  if (typeof shardId !== "string" || shardId === "" || !shardIdMatchesKey(shardId, key)) {
    return false;
  }
  if (!validSiblings(siblings)) return false;
  const start = new Uint8Array(SMT_EMPTY_LEAF);
  return bytesEqual(smtFoldToShardRoot(keyToPathBits(key), siblings, start), root);
}

/**
 * Get a copy of the SMT empty-leaf sentinel.
 * Returns a new Uint8Array to prevent external mutation of the internal constant.
 * @returns {Uint8Array} - 32-byte copy of SMT_EMPTY_LEAF
 */
function getSmtEmptyLeaf() {
  return new Uint8Array(SMT_EMPTY_LEAF);
}

/**
 * SMT empty-leaf sentinel as an immutable hex string.
 * Primitives are immutable, so callers cannot corrupt the verifier's state.
 * Value: BLAKE3(b"OLY:EMPTY-LEAF:V1")
 * @type {string}
 */
const SMT_EMPTY_LEAF_HEX = toHex(SMT_EMPTY_LEAF);

/**
 * Canonical JSON encoder (JCS / RFC 8785 subset).
 *
 * Produces deterministic, byte-identical output matching the authoritative
 * Rust implementation, ``olympus_crypto::canonical``
 * (crates/olympus-crypto/src/canonical.rs):
 *
 * - Object keys are sorted by UTF-16 code units (native JS sort).
 * - Strings are NFC-normalized before encoding.
 * - Non-ASCII characters are emitted as raw UTF-8, not ``\uXXXX`` escapes.
 * - ``null``, ``true``, ``false``, safe integers, and arrays are handled
 *   identically to the Rust encoder.
 * - Only JSON-shaped values are accepted (audit M7): unsafe integers,
 *   non-plain objects (``Date``, ``Map``, class instances, typed arrays,
 *   boxed primitives, …), lone surrogates in string values or object keys,
 *   symbol-keyed or non-enumerable properties, extra properties on arrays,
 *   and sparse-array holes all reject instead of silently colliding with a
 *   different document's encoding. Plain objects must have
 *   ``Object.prototype`` or a null prototype.
 *
 * **⚠ NON-AUTHORITATIVE FOR THE NUMBER DOMAIN (audit M-1).**
 * The authoritative canonicalizer is the Rust ``olympus_crypto::canonical``
 * implementation, which normalizes every number as an *exact decimal* over the
 * raw JSON token stream and never goes through a float. This JS function instead
 * emits numbers via ``JSON.stringify`` over values that JavaScript has *already*
 * parsed into IEEE-754 doubles, so for any value that does not round-trip
 * through a double — integers beyond 2^53, high-precision decimals, or literals
 * whose shortest-double form differs from their exact-decimal normal form — it
 * can produce different canonical bytes (hence a different BLAKE3 commitment)
 * than the Rust producer. Unsafe integers (integer-valued doubles beyond
 * ``Number.MAX_SAFE_INTEGER``) now reject outright rather than colliding, but
 * that cannot recover precision already lost before this function runs: a
 * high-precision decimal parsed via ``JSON.parse`` can collapse onto a
 * neighbouring value at the parse stage, before the encoder ever sees it.
 * **Do not use this function to derive or re-derive a
 * ledger/SBT commitment from a raw document; consume the Rust-produced
 * pre-canonicalized bytes instead.** It remains safe for structural/string
 * canonicalization and for the safe-integer fixtures in the conformance suite,
 * which the cross-language test pins byte-for-byte. Closing the gap fully
 * requires porting the exact-decimal token-stream algorithm into JS (tracked).
 *
 * **⚠ NFC FOLLOWS THE RUNTIME'S UNICODE VERSION.** The Rust encoder pins
 * Unicode 17 tables; ``String.prototype.normalize`` uses whatever this runtime
 * ships (``process.versions.unicode`` in Node.js). The two can differ for text
 * with a combining character that only one of the versions assigns.
 *
 * **Known behavioral difference from the Python encoder:**
 * The Python ``canonical_json_encode()`` function rejects native Python
 * ``float`` objects and requires callers to use ``decimal.Decimal`` for
 * non-integer numbers. JavaScript has no separate ``Decimal`` type, so this
 * encoder accepts JS ``number`` values (finite only). ``NaN`` and ``±Infinity``
 * are rejected with an error, matching Python's rejection of ``float('nan')``
 * and ``float('inf')``, and unsafe integers reject as described above.  All
 * positive test vectors were generated from the Python encoder using
 * ``Decimal`` inputs; round-trip output is byte-identical for every vector in
 * ``canonicalizer_vectors.tsv`` except the vectors carrying an unsafe integer
 * (``1e20``), which this encoder now rejects by design.
 *
 * @param {*} val - Value to encode. Must be null, boolean, finite number
 *   (safe integer if integer-valued), string, Array, or plain Object.
 *   Other types throw TypeError.
 * @returns {string} Canonical JSON string.
 * @throws {Error} If val contains NaN, Infinity, an unsafe integer, a lone
 *   surrogate, a non-plain object, symbol-keyed/non-enumerable/extra
 *   properties, a sparse-array hole, or an unsupported type.
 */
// Maximum nesting depth — matches src/canonical.rs MAX_DEPTH (64).
const _CANONICAL_JSON_MAX_DEPTH = 64;

function canonicalJsonEncode(val) {
  return _canonicalJsonEncodeInner(val, 0);
}

// Reject lone (unpaired) UTF-16 surrogates — they produce malformed JSON and
// distinct lone-surrogate strings would collide once encoded as UTF-8.
// ``context`` names where the string appeared ("string" / "object key") so the
// rejection reason is unambiguous.
function _assertNoLoneSurrogates(s, context) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      // charCodeAt past the end is NaN, and every NaN comparison is false —
      // a trailing lone high surrogate must be checked by bounds, not range.
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : NaN;
      if (!(next >= 0xdc00 && next <= 0xdfff))
        throw new Error(
          "canonicalJsonEncode: lone high surrogate in " + context + " at index " + i,
        );
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new Error("canonicalJsonEncode: lone low surrogate in " + context + " at index " + i);
    }
  }
}

// Symbol-keyed and non-enumerable own properties carry data the canonical
// form cannot represent; dropping them silently would collide distinct
// documents, so reject. ``exempt`` names own properties that are part of the
// container itself (an array's ``length``).
function _assertNoHiddenProperties(val, exempt) {
  if (Object.getOwnPropertySymbols(val).length > 0) {
    throw new Error("canonicalJsonEncode: symbol-keyed properties are not allowed");
  }
  for (const name of Object.getOwnPropertyNames(val)) {
    if (exempt !== undefined && exempt.has(name)) continue;
    const descriptor = Object.getOwnPropertyDescriptor(val, name);
    if (descriptor !== undefined && !descriptor.enumerable) {
      throw new Error(
        "canonicalJsonEncode: non-enumerable property is not allowed: " + JSON.stringify(name),
      );
    }
  }
}

function _canonicalJsonEncodeInner(val, depth) {
  if (depth > _CANONICAL_JSON_MAX_DEPTH) {
    throw new Error(
      "canonicalJsonEncode: nesting depth " +
        depth +
        " exceeds maximum of " +
        _CANONICAL_JSON_MAX_DEPTH,
    );
  }
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") {
    if (Number.isNaN(val) || !Number.isFinite(val)) {
      const description = Number.isNaN(val) ? "NaN" : val > 0 ? "Infinity" : "-Infinity";
      throw new Error("canonicalJsonEncode: non-finite number not allowed: " + description);
    }
    // An integer-valued double beyond MAX_SAFE_INTEGER has already lost the
    // distinction between neighbouring integers (9007199254740992 and the
    // literal 9007199254740993 are the same double), so encoding it would
    // collide distinct documents. The Rust encoder keeps such integers exact;
    // this encoder cannot, so it rejects them instead (audit M7).
    if (Number.isInteger(val) && !Number.isSafeInteger(val)) {
      throw new Error("canonicalJsonEncode: unsafe integer not allowed: " + JSON.stringify(val));
    }
    return JSON.stringify(val);
  }
  if (typeof val === "string") {
    const s = val.normalize("NFC");
    _assertNoLoneSurrogates(s, "string");
    return JSON.stringify(s);
  }
  if (Array.isArray(val)) {
    // An Array subclass instance can carry state (private fields, methods)
    // the canonical form cannot represent; only plain arrays encode.
    if (Object.getPrototypeOf(val) !== Array.prototype) {
      throw new TypeError("canonicalJsonEncode: non-plain array not allowed");
    }
    _assertNoHiddenProperties(val, new Set(["length"]));
    // Extra (non-index) properties would be dropped silently, colliding
    // e.g. [1] with [1] carrying an own "extra" property.
    for (const name of Object.getOwnPropertyNames(val)) {
      if (name === "length") continue;
      const isIndex =
        /^(0|[1-9][0-9]*)$/.test(name) && Number(name) < val.length && Number(name) < 4294967295;
      if (!isIndex) {
        throw new Error(
          "canonicalJsonEncode: extra array property is not allowed: " + JSON.stringify(name),
        );
      }
    }
    const items = [];
    for (let i = 0; i < val.length; i++) {
      // A hole has no JSON value; Array.prototype.map would skip it and emit
      // invalid JSON ("[1,,3]") or collide "[,]" with "[]".
      if (!Object.prototype.hasOwnProperty.call(val, i)) {
        throw new Error("canonicalJsonEncode: sparse array hole at index " + i);
      }
      items.push(_canonicalJsonEncodeInner(val[i], depth + 1));
    }
    return "[" + items.join(",") + "]";
  }
  if (typeof val === "object") {
    // Only plain objects encode. Date/Map/Set/RegExp/Promise/Error, boxed
    // primitives, typed arrays, and class instances carry state outside
    // their own enumerable properties and would collide with "{}" or with a
    // plain object holding the same own properties.
    const proto = Object.getPrototypeOf(val);
    if (proto !== Object.prototype && proto !== null) {
      const tag = Object.prototype.toString.call(val).slice(8, -1);
      throw new TypeError("canonicalJsonEncode: non-plain object not allowed: " + tag);
    }
    _assertNoHiddenProperties(val, undefined);
    // NFC-normalise keys first, then sort by normalised form (UTF-16 code-unit
    // order, which is JS default string sort). Sorting on the raw key before
    // normalising would diverge from src/canonical.rs for supplementary-plane
    // characters whose NFC form changes their sort position.
    const nfcPairs = Object.keys(val).map(function (k) {
      // Keys get the same lone-surrogate rejection as string values; NFC
      // normalization leaves a lone surrogate untouched, so check the raw key.
      _assertNoLoneSurrogates(k, "object key");
      return { raw: k, nfc: k.normalize("NFC") };
    });
    nfcPairs.sort(function (a, b) {
      return a.nfc < b.nfc ? -1 : a.nfc > b.nfc ? 1 : 0;
    });
    for (let i = 1; i < nfcPairs.length; i++) {
      if (nfcPairs[i].nfc === nfcPairs[i - 1].nfc) {
        throw new Error(
          "canonicalJsonEncode: duplicate object key after NFC normalization: " +
            JSON.stringify(nfcPairs[i].nfc),
        );
      }
    }
    const pairs = nfcPairs.map(function (p) {
      return JSON.stringify(p.nfc) + ":" + _canonicalJsonEncodeInner(val[p.raw], depth + 1);
    });
    return "{" + pairs.join(",") + "}";
  }
  throw new TypeError("canonicalJsonEncode: unsupported type: " + typeof val);
}

/**
 * Encode val to canonical JSON and return the UTF-8 bytes.
 *
 * @param {*} val - Value to encode.
 * @returns {Uint8Array} UTF-8 bytes of the canonical JSON string.
 */
function canonicalJsonEncodeBytes(val) {
  return new TextEncoder().encode(canonicalJsonEncode(val));
}

// Export functions
module.exports = {
  computeBlake3,
  toHex,
  fromHex,
  verifyBlake3Hash,
  merkleParentHash,
  merkleLeafHash,
  computeMerkleRoot,
  verifyMerkleProof,
  computeLedgerEntryHash,
  // Canonical JSON encoder (JCS / RFC 8785 subset)
  canonicalJsonEncode,
  canonicalJsonEncodeBytes,
  // SMT (SSMF) cross-language verifier — ADR-0003
  SMT_EMPTY_LEAF_HEX,
  getSmtEmptyLeaf,
  smtLeafHash,
  verifySmtInclusion,
  verifySmtNonInclusion,
  shardRecordKey,
  verifySmtInclusionAgainstShardRoot,
  verifySmtNonInclusionAgainstShardRoot,
};
