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
  /** The record the uploader says this file redacts. A claim, not a check. */
  original_hash?: string;
  /** Present with `original_hash`; always `false`, because ingest compares nothing. */
  original_hash_verified?: boolean;
  /** Whether the node verified a redaction. No ingest path does, so always `false`. */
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
  constructor(status: number, path: string, body: unknown);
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
  /** baseUrl defaults to the development API at http://127.0.0.1:3737. Set it explicitly for your node. */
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

/** Type-only compatibility exports; crypto functions are on the package root. */
export type {
  SmtInclusionProof,
  SmtNonInclusionProof,
  SmtExpectedRoot,
  MerkleSibling,
  MerkleProof,
} from "./verifier";
