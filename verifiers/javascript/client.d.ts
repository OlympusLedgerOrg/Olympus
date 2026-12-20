/** Answer of `POST /ingest/files`. */
export interface OlympusCommitResult {
  proof_id: string;
  content_hash: string;
  record_id: string;
  shard_id: string;
  deduplicated: boolean;
  redaction_format: string | null;
  [field: string]: unknown;
}

/** A stored record (`GET /ingest/records/{proof_id}` and `.../hash/{hash}/verify`). */
export interface OlympusRecord {
  proof_id: string;
  record_id: string;
  shard_id: string;
  record_type: string;
  content_hash: string;
  original_root: string | null;
  ledger_entry_hash: string;
  timestamp: string;
  batch_id: string | null;
  canonicalization: Record<string, unknown> | null;
  issuer: string;
  /** Unsigned position at ingest; `null` for a Poseidon-era row. */
  snapshot_root: string | null;
  snapshot_index: number | null;
  snapshot_size: number | null;
  /** Path of the checkpoint-signed evidence route for this record. */
  evidence: string;
  original_hash?: string;
  is_redacted: boolean;
}

/**
 * Outcome of `POST /ingest/proofs/verify`. `status` is authoritative:
 * `pending` and `unknown` are not rejections.
 */
export type SnapshotVerifyStatus = "verified" | "pending" | "invalid" | "unknown";

export interface OlympusVerificationResponse {
  proof_id: string | null;
  content_hash: string;
  status: SnapshotVerifyStatus;
  detail: string;
  known_to_server: boolean;
  snapshot_root: string | null;
  snapshot_index: number | null;
  snapshot_size: number | null;
  checkpoint_interval_secs: number;
  checkpoint_production_enabled: boolean;
  checkpoint_disabled_reason: string | null;
}

/** Thrown for any non-2xx answer; `body` is the parsed error body when JSON. */
export declare class OlympusApiError extends Error {
  readonly status: number;
  readonly path: string;
  readonly body: unknown;
}

/**
 * REST client for a node's ingest and record routes. Every answer is the
 * node's own claim; verify `getInclusion` evidence offline against a pinned
 * checkpoint key to trust a record without trusting the node.
 */
export declare class OlympusClient {
  constructor(options?: { baseUrl?: string; apiKey?: string; fetchImpl?: typeof fetch });

  ingestFile(input: {
    fileBytes: ArrayBuffer | Uint8Array;
    fileName?: string;
    contentType?: string;
    shardId?: string;
    recordId?: string;
  }): Promise<OlympusCommitResult>;

  getRecord(proofId: string): Promise<OlympusRecord>;
  getRecordByHash(contentHash: string): Promise<OlympusRecord>;
  /** Checkpoint-signed evidence; rejects with status 503 while pending. */
  getInclusion(contentHash: string): Promise<Record<string, unknown>>;
  verifyContentHash(
    contentHash: string,
    options?: { proofId?: string },
  ): Promise<OlympusVerificationResponse>;
}

// ---------------------------------------------------------------------------
// SMT (SSMF) cross-language verifier — ADR-0003
// Mirrors verifiers/javascript/verifier.js exports. Siblings are wire-format
// leaf-to-root: siblings[0] is leaf-adjacent, siblings[255] is root-adjacent.
// ---------------------------------------------------------------------------

/**
 * SMT inclusion proof. All 32-byte fields are Uint8Array; callers convert
 * hex with the existing fromHex() helper.
 */
export interface SmtInclusionProof {
  key: Uint8Array;
  valueHash: Uint8Array;
  /** Non-empty shard identifier (ADR-0005); bound into the leaf and the key prefix. */
  shardId: string;
  parserId: string;
  canonicalParserVersion: string;
  /** Non-empty parser model-artifact hash (ADR-0004). */
  modelHash: string;
  /** Exactly 256 entries, each 32 bytes, leaf-to-root. */
  siblings: Uint8Array[];
  rootHash: Uint8Array;
}

/** SMT non-inclusion proof. */
export interface SmtNonInclusionProof {
  key: Uint8Array;
  /** Exactly 256 entries, each 32 bytes, leaf-to-root. */
  siblings: Uint8Array[];
  rootHash: Uint8Array;
}

/** BLAKE3(b"OLY:EMPTY-LEAF:V1") — SMT empty-leaf sentinel as an immutable hex string.
 * Primitives are immutable; use this for equality comparisons. */
export const SMT_EMPTY_LEAF_HEX: string;

/** BLAKE3(b"OLY:EMPTY-LEAF:V1") — 32-byte SMT empty-leaf sentinel.
 * Returns a new Uint8Array copy each call to prevent external mutation. */
export function getSmtEmptyLeaf(): Uint8Array;

/** Compute the SMT leaf hash with shard + parser-identity binding (ADR-0003/0004/0005). */
export function smtLeafHash(
  shardId: string,
  key: Uint8Array,
  valueHash: Uint8Array,
  parserId: string,
  canonicalParserVersion: string,
  modelHash: string,
): Uint8Array;

/**
 * Caller-pinned expected SMT root: 32 bytes, or a 64-character hex string
 * (either case, no `0x` prefix). It must name a root the caller authenticated
 * independently of the proof (e.g. a pinned checkpoint/manifest root) —
 * never the proof's own `rootHash`, which would be self-anchoring.
 */
export type SmtExpectedRoot = Uint8Array | string;

/**
 * Verify an SMT inclusion proof against the required caller-pinned
 * `expectedRoot`. Returns false (never throws) for a missing/malformed
 * expected root, a `proof.rootHash` that does not equal it, or any other
 * input-validation failure, matching the Python reference's behavior.
 */
export function verifySmtInclusion(
  proof: SmtInclusionProof,
  expectedRoot: SmtExpectedRoot,
): boolean;

/**
 * Verify an SMT non-inclusion proof against the required caller-pinned
 * `expectedRoot`. Returns false (never throws) for a missing/malformed
 * expected root, a `proof.rootHash` that does not equal it, or any other
 * input-validation failure.
 */
export function verifySmtNonInclusion(
  proof: SmtNonInclusionProof,
  expectedRoot: SmtExpectedRoot,
): boolean;

/**
 * Verify an SMT inclusion proof against a signed shard subtree root (the node
 * a format-3 checkpoint signs). Folds the leaf-side 192 siblings; `shardId`
 * must equal the proof's own shard and hash to the key's prefix.
 */
export function verifySmtInclusionAgainstShardRoot(
  proof: SmtInclusionProof,
  shardId: string,
  shardRoot: SmtExpectedRoot,
): boolean;

/**
 * Verify an SMT non-inclusion proof against a signed shard subtree root.
 * `shardId` must hash to the key's prefix.
 */
export function verifySmtNonInclusionAgainstShardRoot(
  proof: SmtNonInclusionProof,
  shardId: string,
  shardRoot: SmtExpectedRoot,
): boolean;

// ---------------------------------------------------------------------------
// Primitive crypto / Merkle helpers — mirrors verifier.js exports
// ---------------------------------------------------------------------------

/** Compute a BLAKE3 hash of the given bytes. */
export function computeBlake3(data: Uint8Array): Uint8Array;

/** Encode a byte array as a lowercase hex string. */
export function toHex(bytes: Uint8Array): string;

/** Decode a hex string into a Uint8Array. Strict: throws on non-hex or odd-length input. */
export function fromHex(hex: string): Uint8Array;

/** Return true iff BLAKE3(data) equals the given hex string (case-insensitive). */
export function verifyBlake3Hash(data: Uint8Array, expectedHex: string): boolean;

/** Compute the BLAKE3 Merkle parent hash of two 32-byte child hashes (throws otherwise). */
export function merkleParentHash(left: Uint8Array, right: Uint8Array): Uint8Array;

/** @deprecated Legacy pre-SMT helper, hardened. Compute the BLAKE3 Merkle leaf hash (OLY:LEAF:V1 domain separation). */
export function merkleLeafHash(data: Uint8Array): Uint8Array;

/** @deprecated Legacy pre-SMT helper, hardened. Build a Merkle tree from leaves and return the root as a hex string. */
export function computeMerkleRoot(leaves: Uint8Array[]): string;

/** One sibling entry in a Merkle inclusion proof. */
export interface MerkleSibling {
  /** Hex-encoded sibling hash. */
  hash: string;
  /** Whether this sibling is to the left or right of the current node. */
  position: "left" | "right";
}

/** Legacy binary-Merkle inclusion proof. */
export interface MerkleProof {
  /** Hash of the leaf being proved. */
  leafHash: Uint8Array;
  /** Ordered list of up to 256 sibling hashes from leaf to root; empty for a singleton. */
  siblings: MerkleSibling[];
  /** Independently authenticated expected root hash as a hex string. */
  rootHash: string;
}

/** @deprecated Legacy pre-SMT helper. Checks up to 256 siblings and 32-byte hashes. Malformed input returns false; an empty path verifies only when the leaf hash equals the expected root. */
export function verifyMerkleProof(proof: MerkleProof): boolean;

/**
 * @deprecated Legacy pre-SMT entry chain.
 * Compute the ledger entry hash from pre-canonicalized payload bytes.
 * Formula: BLAKE3(OLY:LEDGER:V1 || canonical_json_bytes)
 */
export function computeLedgerEntryHash(canonicalPayloadBytes: Uint8Array): Uint8Array;
