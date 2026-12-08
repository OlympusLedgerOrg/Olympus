// SPDX-License-Identifier: Apache-2.0

/**
 * ADR-0045 record existence — in-browser offline verifier for the **signed
 * Poseidon ledger snapshot**.
 *
 * Browser-pure port of the authoritative Rust
 * `olympus_crypto::ledger_snapshot::verify_snapshot`
 * (`crates/olympus-crypto/src/ledger_snapshot.rs`). ADR-0045 retires the
 * `document_existence` Groth16 circuit and makes the depth-20 Poseidon path
 * plus the BJJ `snapshot_sig` the *only* record-existence evidence, so the
 * auditor has to do the whole check itself rather than ask the server for a
 * verdict:
 *
 *   1. the path's direction bits encode `snapshotIndex`, and
 *      `snapshotIndex < snapshotSize <= 2^20` — the index binding ADR-0045's
 *      "Required check" section adds, which Groth16 never closed;
 *   2. exactly 20 siblings fold the leaf (`originalRoot`) back to
 *      `snapshotRoot`, via `domainNode(2, l, r)`;
 *   3. the BJJ EdDSA-Poseidon signature is valid for the authority key over
 *      the canonical signing digest, which covers the root, the leaf, the
 *      index, the size, the content hash and (V2) the signing time.
 *
 * Trust: the caller must independently trust `authorityPubkeyX/Y` as the
 * ledger's signing authority — exactly as the Rust doc comment states. This
 * function proves the snapshot is the one that key signed; it says nothing
 * about whether that key is Olympus's.
 *
 * Conformance: every constant, domain tag and check here is pinned against
 * Rust-generated vectors in `verifiers/test_vectors/snapshot_vectors.json`
 * (produced by `cargo run -p olympus-crypto --example gen_snapshot_vectors
 * --features snapshot`) by `ledgerSnapshot.conformance.test.ts`. If you change
 * ANY step here you MUST regenerate those vectors from the Rust side and keep
 * `verifiers/javascript` in step, in the same commit — drift between the
 * desktop, web and reference verifiers would silently invalidate every record
 * audit.
 */
import { poseidon2, poseidon5 } from "poseidon-lite";

import {
  BJJ_B8,
  BJJ_L,
  BJJ_P,
  bjjAdd,
  bjjInPrimeSubgroup,
  bjjMulUnbounded,
  type BjjPoint,
} from "./babyJubjub";

/** Ledger-tree height. Mirrors Rust `SNAPSHOT_DEPTH`. */
export const SNAPSHOT_DEPTH = 20;

/** Poseidon node domain — mirrors Rust `domain_node`'s leading `Fr::from(2)`. */
const DOMAIN_NODE = 2n;

/** `"OLY_SNAP"` — the V1 signing domain. */
const SIGNING_DOMAIN_V1 = 0x4f4c595f534e4150n;
/** `"OLY_SNP2"` — the V2 (timestamped) signing domain, disjoint from V1. */
const SIGNING_DOMAIN_V2 = 0x4f4c595f534e5032n;

/**
 * The snapshot a record carries. Field names match the camelCase JSON of
 * `GET /monitor/proof/{contentHash}` (`MonitorProofResponse`), which is the
 * wire form this verifier consumes.
 */
export interface LedgerSnapshot {
  snapshotRoot: string;
  snapshotIndex: number;
  snapshotSize: number;
  /** `SNAPSHOT_DEPTH` sibling hashes, leaf-to-root order. */
  pathElementsHex: string[];
  /** `SNAPSHOT_DEPTH` direction bits (0 = this branch is the left child). */
  pathIndices: number[];
  signatureR8x: string;
  signatureR8y: string;
  signatureS: string;
  /** Present for a V2 snapshot; absent/null for a legacy V1 row. */
  signedAtUnix?: number | null;
}

/** Stable machine-readable failure reason; `null` when the snapshot verified. */
export type SnapshotFailureReason =
  | "path-index-mismatch"
  | "path-length"
  | "malformed-field"
  | "root-mismatch"
  | "signature-noncanonical"
  | "signature-invalid";

export interface SnapshotVerifyResult {
  valid: boolean;
  reason: SnapshotFailureReason | null;
  detail: string | null;
}

function ok(): SnapshotVerifyResult {
  return { valid: true, reason: null, detail: null };
}

function fail(reason: SnapshotFailureReason, detail: string): SnapshotVerifyResult {
  return { valid: false, reason, detail };
}

function modP(n: bigint): bigint {
  const r = n % BJJ_P;
  return r < 0n ? r + BJJ_P : r;
}

/**
 * Strict canonical hex to field element: exactly 64 **lowercase** hex chars,
 * big-endian. Mirrors Rust's audit-L-19 `hex_to_fr`, which rejects short and
 * uppercase input so two distinct on-wire strings cannot map to one `Fr`.
 * Returns `null` on any other shape.
 */
export function hexToFr(s: string): bigint | null {
  if (s.length !== 64) return null;
  for (let i = 0; i < 64; i += 1) {
    const c = s.charCodeAt(i);
    const isDigit = c >= 0x30 && c <= 0x39;
    const isLowerAF = c >= 0x61 && c <= 0x66;
    if (!isDigit && !isLowerAF) return null;
  }
  // Rust decodes 32 big-endian bytes then `from_be_bytes_mod_order`, so a
  // value at or above the modulus wraps rather than being rejected.
  return modP(BigInt("0x" + s));
}

/** 32-byte big-endian lowercase hex of a field element (Rust `fr_to_hex`). */
export function frToHex(v: bigint): string {
  return modP(v).toString(16).padStart(64, "0");
}

/** `DomainPoseidonNode(2, l, r)` = `Poseidon(Poseidon(2, l), r)`. */
function domainNode(left: bigint, right: bigint): bigint {
  return poseidon2([poseidon2([DOMAIN_NODE, left]), right]);
}

/**
 * The index binding. Level zero contributes the least significant bit.
 * Mirrors Rust `snapshot_path_matches_index`.
 */
export function snapshotPathMatchesIndex(
  indices: readonly number[],
  index: number,
  size: number,
): boolean {
  if (indices.length !== SNAPSHOT_DEPTH) return false;
  if (!Number.isInteger(index) || !Number.isInteger(size)) return false;
  if (index < 0 || size < 0) return false;
  if (index >= size) return false;
  if (size > 2 ** SNAPSHOT_DEPTH) return false;
  const idx = BigInt(index);
  return indices.every((bit, level) => BigInt(bit) === ((idx >> BigInt(level)) & 1n));
}

/** Fold leaf to root. `null` on a bad length or an out-of-domain direction bit. */
function reconstructRoot(
  leaf: bigint,
  pathElements: readonly bigint[],
  pathIndices: readonly number[],
): bigint | null {
  if (pathElements.length !== SNAPSHOT_DEPTH || pathIndices.length !== SNAPSHOT_DEPTH) {
    return null;
  }
  let current = leaf;
  for (let d = 0; d < SNAPSHOT_DEPTH; d += 1) {
    const sib = pathElements[d];
    if (pathIndices[d] === 0) current = domainNode(current, sib);
    else if (pathIndices[d] === 1) current = domainNode(sib, current);
    else return null;
  }
  return current;
}

/**
 * The single field element that gets BJJ-signed. `signedAtUnix === null`
 * selects the legacy V1 fold; a number selects V2, whose disjoint domain is
 * what stops a V2 row being downgraded by stripping the timestamp.
 * Mirrors Rust `signing_digest` / `signing_digest_v2`.
 */
export function signingDigest(
  snapshotRoot: string,
  leaf: string,
  leafIndex: number,
  treeSize: number,
  contentHash: string,
  originalRoot: string,
  signedAtUnix: number | null,
): bigint | null {
  const rootFr = hexToFr(snapshotRoot);
  const leafFr = hexToFr(leaf);
  const chFr = hexToFr(contentHash);
  const origFr = hexToFr(originalRoot);
  if (rootFr === null || leafFr === null || chFr === null || origFr === null) return null;
  if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize)) return null;
  if (leafIndex < 0 || treeSize < 0) return null;
  // Rust rejects a negative signing time rather than letting two distinct
  // i64s alias one field element through an `as u64` cast.
  if (signedAtUnix !== null && (!Number.isInteger(signedAtUnix) || signedAtUnix < 0)) {
    return null;
  }

  const domain = signedAtUnix === null ? SIGNING_DOMAIN_V1 : SIGNING_DOMAIN_V2;
  let acc = poseidon2([domain, rootFr]);
  acc = poseidon2([acc, leafFr]);
  acc = poseidon2([acc, BigInt(leafIndex)]);
  acc = poseidon2([acc, BigInt(treeSize)]);
  acc = poseidon2([acc, chFr]);
  acc = poseidon2([acc, origFr]);
  if (signedAtUnix !== null) acc = poseidon2([acc, BigInt(signedAtUnix)]);
  return acc;
}

/**
 * BJJ EdDSA-Poseidon verification: `s*B8 == R8 + 8*(hm*A)` where
 * `hm = Poseidon(R8x, R8y, Ax, Ay, msg)`.
 *
 * Mirrors `babyjubjub_permissive::verify`: the bare equation, nothing more.
 * The two hardening checks `verify_snapshot` imposes on top of it
 * (snapshot-01) — `s < l`, so `s` and `s + l` cannot both verify, and a
 * canonical non-identity in-subgroup `R8` — are enforced by the sole caller
 * below, which reports them as typed reasons; duplicating them here would
 * leave branches no input can reach.
 *
 * Like the Rust, this does **not** require the *public key* to be in the
 * prime-order subgroup — the key is a trust anchor the caller supplies, not
 * attacker-controlled wire data — which is why `hm*A` uses an unreduced
 * scalar multiply.
 */
function verifyBjjPoseidon(
  msg: bigint,
  r8x: bigint,
  r8y: bigint,
  s: bigint,
  ax: bigint,
  ay: bigint,
): boolean {
  const r8: BjjPoint = { x: r8x, y: r8y };
  const a: BjjPoint = { x: ax, y: ay };
  const hm = poseidon5([r8x, r8y, ax, ay, msg]);
  const lhs = bjjMulUnbounded(BJJ_B8, s);
  // 8*(hm*A), as three doublings — the Rust does the same to avoid a scratch
  // bigint, and the cofactor clearing must land on the same point.
  let hmA = bjjMulUnbounded(a, hm);
  hmA = bjjAdd(hmA, hmA);
  hmA = bjjAdd(hmA, hmA);
  hmA = bjjAdd(hmA, hmA);
  const rhs = bjjAdd(r8, hmA);
  return lhs.x === rhs.x && lhs.y === rhs.y;
}

/**
 * Verify a signed ledger snapshot for a record, fully offline.
 *
 * `originalRoot` is the record's own chunk-tree root — the snapshot leaf, in
 * canonical 64-char lowercase hex. `authorityPubkeyXHex`/`YHex` are the Baby
 * Jubjub authority public-key coordinates, as hex of the same form.
 *
 * Returns a structured verdict rather than a bare boolean so the auditor can
 * say *why* a record failed; `valid` is the only field that carries security
 * meaning, and it is true only when every check above passed.
 */
export function verifySnapshot(
  snapshot: LedgerSnapshot,
  contentHash: string,
  originalRoot: string,
  authorityPubkeyXHex: string,
  authorityPubkeyYHex: string,
): SnapshotVerifyResult {
  if (snapshot.pathElementsHex.length !== SNAPSHOT_DEPTH) {
    return fail(
      "path-length",
      `expected ${SNAPSHOT_DEPTH} path elements, got ${snapshot.pathElementsHex.length}`,
    );
  }
  if (
    !snapshotPathMatchesIndex(snapshot.pathIndices, snapshot.snapshotIndex, snapshot.snapshotSize)
  ) {
    return fail(
      "path-index-mismatch",
      `path direction bits do not encode index ${snapshot.snapshotIndex} within size ${snapshot.snapshotSize}`,
    );
  }

  const leaf = hexToFr(originalRoot);
  if (leaf === null) return fail("malformed-field", "originalRoot is not canonical 32-byte hex");

  const pathElements: bigint[] = [];
  for (const h of snapshot.pathElementsHex) {
    const v = hexToFr(h);
    if (v === null) {
      return fail("malformed-field", "a path element is not canonical 32-byte hex");
    }
    pathElements.push(v);
  }

  const root = reconstructRoot(leaf, pathElements, snapshot.pathIndices);
  if (root === null) return fail("path-length", "path could not be folded");
  if (frToHex(root) !== snapshot.snapshotRoot) {
    return fail(
      "root-mismatch",
      `folded root ${frToHex(root)} does not equal the signed snapshotRoot`,
    );
  }

  const signedAt = snapshot.signedAtUnix ?? null;
  const digest = signingDigest(
    snapshot.snapshotRoot,
    frToHex(leaf),
    snapshot.snapshotIndex,
    snapshot.snapshotSize,
    contentHash,
    originalRoot,
    signedAt,
  );
  if (digest === null) {
    return fail("malformed-field", "signing digest inputs are not canonical");
  }

  const r8x = hexToFr(snapshot.signatureR8x);
  const r8y = hexToFr(snapshot.signatureR8y);
  const s = hexToFr(snapshot.signatureS);
  const ax = hexToFr(authorityPubkeyXHex);
  const ay = hexToFr(authorityPubkeyYHex);
  if (r8x === null || r8y === null || s === null) {
    return fail("malformed-field", "signature components are not canonical 32-byte hex");
  }
  if (ax === null || ay === null) {
    return fail("malformed-field", "authority public key is not canonical 32-byte hex");
  }

  if (s >= BJJ_L) {
    return fail("signature-noncanonical", "signature scalar s is not below the subgroup order");
  }
  if (!bjjInPrimeSubgroup({ x: r8x, y: r8y })) {
    return fail(
      "signature-noncanonical",
      "signature R8 is off-curve, the identity, or outside the prime-order subgroup",
    );
  }

  if (!verifyBjjPoseidon(digest, r8x, r8y, s, ax, ay)) {
    return fail("signature-invalid", "BJJ EdDSA-Poseidon signature does not verify");
  }
  return ok();
}
