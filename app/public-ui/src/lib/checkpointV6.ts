// SPDX-License-Identifier: Apache-2.0

/**
 * In-browser verifier for a record's format-3 checkpoint evidence (ADR-0048
 * step 4): the BLAKE3 snapshot-tree path of `GET /monitor/proof/{hash}` and
 * the one SLH-DSA-SHA2-256s signature of the checkpoint covering it.
 *
 * A TypeScript port of `olympus_crypto::snapshot_tree` (inclusion only) and
 * `olympus_crypto::checkpoint_v6::verify_record`, following the reference
 * JavaScript port in `verifiers/javascript/{snapshot_tree,checkpoint_v6}.js`:
 *
 *   leaf       = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
 *   node       = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
 *   empty[0]   = BLAKE3("OLY:SNAP:EMPTY:V1"), empty[d+1] = node(empty[d], empty[d])
 *   statement  = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
 *                       || u64be(size) || u64be(signed_at_unix))
 *   transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
 *                       || lp(snapshot_root) || u64be(size))
 *   smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
 *                       || u64be(size) || lp(blake3_smt_root))
 *   pq_message = BLAKE3("OLY:CHECKPOINT:PQ:V1" || lp("slh-dsa-sha2-256s") || key_id
 *                       || statement || transition || smt_root)
 *
 * The signature is verified under FIPS 205 context "OLY:CHECKPOINT:PQ:V1"
 * with `@noble/post-quantum` (self-audited by its author, not independently
 * audited). The public key always comes from the caller, never from the
 * evidence.
 *
 * Failures throw `CheckpointV6Error` whose `code` matches the producer's
 * `CheckpointV6Error::code()` (`record:<tree code>` or `signature:<code>`), in
 * the producer's check order. `checkpointV6.conformance.test.ts` pins every
 * step to `verifiers/test_vectors/{snapshot_tree,checkpoint_v6}_vectors.json`;
 * a change here must keep both passing.
 */
import { blake3 } from "@noble/hashes/blake3.js";
import { slh_dsa_sha2_256s } from "@noble/post-quantum/slh-dsa.js";
import { utf8 } from "./bytes";

/** Snapshot tree depth (ADR-0050). */
export const SNAPSHOT_DEPTH = 32;
/** Leaves the tree can hold. */
export const SNAPSHOT_CAPACITY = 2n ** BigInt(SNAPSHOT_DEPTH);
/** The checkpoint signature suite. */
export const PQ_SUITE = "slh-dsa-sha2-256s";
export const PUBLIC_KEY_LEN = 64;
export const SIGNATURE_LEN = 29_792;

const LEAF_DOMAIN = utf8("OLY:SNAP:LEAF:V1");
const NODE_DOMAIN = utf8("OLY:SNAP:NODE:V1");
const EMPTY_DOMAIN = utf8("OLY:SNAP:EMPTY:V1");
const ROOT_DOMAIN_V3 = utf8("OLY:SNAP:ROOT:V3");
const TRANSITION_DOMAIN_V2 = utf8("OLY:SNAPSHOT:PERSIST:V2");
const SMT_ROOT_DOMAIN_V2 = utf8("OLY:SMT:ROOT:V2");
const PQ_DOMAIN_V1 = utf8("OLY:CHECKPOINT:PQ:V1");
const PQ_KEY_DOMAIN_V1 = utf8("OLY:CHECKPOINT:PQ:KEY:V1");

/** A snapshot-tree check failed; `code` is the producer crate's. */
export class SnapshotTreeError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "SnapshotTreeError";
    this.code = code;
  }
}

/** A record or signature check failed; `code` is the producer crate's. */
export class CheckpointV6Error extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "CheckpointV6Error";
    this.code = code;
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function lp(bytes: Uint8Array): Uint8Array {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length, false);
  return concat(len, bytes);
}

function u64be(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 64n) throw new RangeError(`not a u64: ${value}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, false);
  return out;
}

function hash32<T extends Uint8Array>(value: T, name: string): T {
  if (value.length !== 32) throw new TypeError(`${name} must be 32 bytes`);
  return value;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Strict lowercase hex of exactly `bytes` bytes (or any even length when
 * `bytes` is omitted); `null` on any other shape, so two spellings can never
 * decode to one value.
 */
export function hexToBytes(hex: string, bytes?: number): Uint8Array | null {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) return null;
  if (bytes !== undefined && hex.length !== bytes * 2) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** A record's snapshot leaf. */
export function leafHash(contentHash: Uint8Array, originalRoot: Uint8Array): Uint8Array {
  return blake3(
    concat(
      LEAF_DOMAIN,
      lp(hash32(contentHash, "contentHash")),
      lp(hash32(originalRoot, "originalRoot")),
    ),
  );
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return blake3(concat(NODE_DOMAIN, hash32(left, "left"), hash32(right, "right")));
}

let emptyCache: Uint8Array[] | null = null;

/** `empty[0..=SNAPSHOT_DEPTH]`: the root of an empty subtree of each height. */
export function emptyHashes(): Uint8Array[] {
  if (!emptyCache) {
    const out: Uint8Array[] = [blake3(EMPTY_DOMAIN)];
    for (let d = 0; d < SNAPSHOT_DEPTH; d += 1) out.push(nodeHash(out[d], out[d]));
    emptyCache = out;
  }
  return emptyCache;
}

export function rootStatement(
  shardId: string,
  snapshotRoot: Uint8Array,
  size: bigint,
  signedAtUnix: bigint,
): Uint8Array {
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

/**
 * Throw unless `leaf` sits at `index` in the size-`size` tree with root
 * `root`. Check order matches the producer: path length, direction bits,
 * index, size, index range, canonical padding, root, then no empty value at
 * an occupied position (the leaf, then siblings).
 */
export function verifyInclusion(
  leaf: Uint8Array,
  siblings: Uint8Array[],
  bits: number[],
  index: bigint,
  size: bigint,
  root: Uint8Array,
): void {
  if (siblings.length !== SNAPSHOT_DEPTH || bits.length !== SNAPSHOT_DEPTH) {
    throw new SnapshotTreeError(
      "path_length",
      `${siblings.length} siblings and ${bits.length} bits; both must be ${SNAPSHOT_DEPTH}`,
    );
  }
  let derived = 0n;
  bits.forEach((bit, level) => {
    if (bit !== 0 && bit !== 1) {
      throw new SnapshotTreeError("invalid_direction_bit", `level ${level}`);
    }
    derived += BigInt(bit) << BigInt(level);
  });
  if (derived !== index) {
    throw new SnapshotTreeError("index_mismatch", `bits encode ${derived}, claimed ${index}`);
  }
  if (size < 0n) throw new TypeError(`bad size: ${size}`);
  if (size > SNAPSHOT_CAPACITY) throw new SnapshotTreeError("size_too_large", `size ${size}`);
  if (derived >= size) {
    throw new SnapshotTreeError("index_out_of_range", `index ${index}, size ${size}`);
  }
  // A sibling subtree whose slot range starts at or after `size` holds no
  // record, so it must be the canonical empty root of its height.
  const empty = emptyHashes();
  const siblingStart = (level: number): bigint => {
    const span = 1n << BigInt(level);
    const block = derived / span;
    return (block % 2n === 0n ? block + 1n : block - 1n) * span;
  };
  siblings.forEach((sibling, level) => {
    if (siblingStart(level) >= size && !equal(hash32(sibling, "sibling"), empty[level])) {
      throw new SnapshotTreeError(
        "non_canonical_padding",
        `sibling at level ${level} covers only slots at or after size ${size}`,
      );
    }
  });
  let acc = hash32(leaf, "leaf");
  siblings.forEach((sibling, level) => {
    acc = bits[level] === 0 ? nodeHash(acc, sibling) : nodeHash(sibling, acc);
  });
  if (!equal(acc, hash32(root, "root"))) {
    throw new SnapshotTreeError("root_mismatch", "path does not fold to the signed root");
  }
  // After the fold, the reverse rule: an occupied position never holds the
  // empty value. A real leaf never hashes to empty[0], and a subtree with a
  // real leaf in it never equals empty[level]. Without this rule one root
  // verifies at two sizes (deep audit C1-P3-2). It runs last, so a proof that
  // fails for another reason keeps that reason's code.
  if (equal(hash32(leaf, "leaf"), empty[0])) {
    throw new SnapshotTreeError("empty_leaf", "leaf is the empty-slot value");
  }
  siblings.forEach((sibling, level) => {
    if (siblingStart(level) < size && equal(hash32(sibling, "sibling"), empty[level])) {
      throw new SnapshotTreeError(
        "empty_occupied_node",
        `sibling at height ${level} covers occupied slots but is the empty subtree`,
      );
    }
  });
}

/** The signed fields of a format-3 checkpoint, decoded. */
export interface CheckpointV6 {
  shardId: string;
  snapshotRoot: Uint8Array;
  size: bigint;
  signedAtUnix: bigint;
  priorRoot: Uint8Array;
  blake3SmtRoot: Uint8Array;
}

export interface CheckpointDigests {
  statement: Uint8Array;
  transition: Uint8Array;
  smtRoot: Uint8Array;
}

/** The three digests the checkpoint signature covers. */
export function digests(cp: CheckpointV6): CheckpointDigests {
  return {
    statement: rootStatement(cp.shardId, cp.snapshotRoot, cp.size, cp.signedAtUnix),
    transition: blake3(
      concat(
        TRANSITION_DOMAIN_V2,
        lp(utf8(cp.shardId)),
        lp(hash32(cp.priorRoot, "priorRoot")),
        lp(hash32(cp.snapshotRoot, "snapshotRoot")),
        u64be(cp.size),
      ),
    ),
    smtRoot: blake3(
      concat(
        SMT_ROOT_DOMAIN_V2,
        lp(utf8(cp.shardId)),
        lp(hash32(cp.snapshotRoot, "snapshotRoot")),
        u64be(cp.size),
        lp(hash32(cp.blake3SmtRoot, "blake3SmtRoot")),
      ),
    ),
  };
}

/** `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || publicKey)`. */
export function keyId(publicKey: Uint8Array): Uint8Array {
  return blake3(concat(PQ_KEY_DOMAIN_V1, publicKey));
}

/** The 32-byte message the SLH-DSA signature signs. */
export function pqMessage(signerKeyId: Uint8Array, d: CheckpointDigests): Uint8Array {
  return blake3(
    concat(
      PQ_DOMAIN_V1,
      lp(utf8(PQ_SUITE)),
      hash32(signerKeyId, "keyId"),
      hash32(d.statement, "statement"),
      hash32(d.transition, "transition"),
      hash32(d.smtRoot, "smtRoot"),
    ),
  );
}

// Same order as `checkpoint_pq::verify_checkpoint_pq`: key length, key ID,
// signature length, then FIPS 205 verification.
function checkSignature(
  cp: CheckpointV6,
  trustedPublicKey: Uint8Array,
  signerKeyId: Uint8Array,
  signature: Uint8Array,
): void {
  const fail = (code: string, message: string): never => {
    throw new CheckpointV6Error(`signature:${code}`, message);
  };
  if (trustedPublicKey.length !== PUBLIC_KEY_LEN) {
    fail("malformed_public_key", `the pinned key must be ${PUBLIC_KEY_LEN} bytes`);
  }
  if (!equal(keyId(trustedPublicKey), hash32(signerKeyId, "keyId"))) {
    fail("key_id_mismatch", "the signature names a key other than the pinned one");
  }
  if (signature.length !== SIGNATURE_LEN) {
    fail("malformed_signature", `the signature must be ${SIGNATURE_LEN} bytes`);
  }
  // Outside the try: a digest that cannot be built is a malformed
  // checkpoint, not an invalid signature.
  const message = pqMessage(signerKeyId, digests(cp));
  let ok: boolean;
  try {
    ok = slh_dsa_sha2_256s.verify(signature, message, trustedPublicKey, { context: PQ_DOMAIN_V1 });
  } catch {
    ok = false;
  }
  if (!ok) fail("invalid_signature", "SLH-DSA-SHA2-256s verification failed");
}

/**
 * Throw unless `recordLeaf` sits at `index` under the signed `snapshotRoot`
 * and the signature verifies under `trustedPublicKey`. Tree checks run first.
 */
export function verifyRecord(
  cp: CheckpointV6,
  recordLeaf: Uint8Array,
  siblings: Uint8Array[],
  bits: number[],
  index: bigint,
  trustedPublicKey: Uint8Array,
  signerKeyId: Uint8Array,
  signature: Uint8Array,
): void {
  try {
    verifyInclusion(recordLeaf, siblings, bits, index, cp.size, cp.snapshotRoot);
  } catch (e) {
    if (e instanceof SnapshotTreeError) throw new CheckpointV6Error(`record:${e.code}`, e.message);
    throw e;
  }
  checkSignature(cp, trustedPublicKey, signerKeyId, signature);
}
