/**
 * Shared TypeScript types for Olympus Public UI.
 *
 * These mirror the Axum handler request/response types in `src-tauri/src/api/`
 * so the frontend stays type-safe against the desktop HTTP contract without a
 * code-generation step. (The Python FastAPI schemas they originally mirrored
 * were retired with the server in v0.9.0.)
 */

// ─── Core domain types ────────────────────────────────────────────────────────

export type Verdict = "verified" | "failed" | "pending" | "unknown";

export type GlitchSoundType = "blip" | "noise" | "success" | "fail";

/** A single key/value row shown inside a VerdictCard. */
export interface VerdictDetail {
  key: string;
  value: string;
  /** Optional colour hint: ok=green, err=red, warn=amber, neutral=dim-green. */
  status?: "ok" | "err" | "warn" | "neutral";
  /** When true a copy-to-clipboard button is rendered next to the value. */
  copyable?: boolean;
}

// ─── API response types ───────────────────────────────────────────────────────

/**
 * A record's ingest receipt: GET /ingest/records/hash/{hash}/verify and
 * GET /ingest/records/{proof_id} serve the same shape.
 *
 * A receipt is not evidence: nothing in it is signed. The snapshot fields are
 * the record's BLAKE3 tree position at ingest (`null` for a Poseidon-era
 * row). The checkpoint-signed evidence is served at `evidence`
 * (`/ingest/records/hash/{hash}/inclusion`, the same object as
 * `/monitor/proof/{hash}`), which the Audit Proof tab verifies in the browser.
 */
export interface RecordReceipt {
  proof_id: string;
  record_id: string;
  shard_id: string;
  record_type: string;
  content_hash: string;
  original_root?: string | null;
  ledger_entry_hash: string;
  timestamp: string;
  batch_id?: string | null;
  canonicalization?: Record<string, unknown> | null;
  issuer: string;
  snapshot_root: string | null;
  snapshot_index: number | null;
  snapshot_size: number | null;
  evidence: string;
  /** The record the uploader says this file redacts. A claim, not a check. */
  original_hash?: string;
  /** Present with `original_hash`; always `false`, because ingest compares nothing. */
  original_hash_verified?: boolean;
  /** Whether the node verified a redaction. No ingest path does, so always `false`. */
  is_redacted: boolean;
}

/** Response from GET /ingest/records/hash/{hash}/verify. */
export type HashVerificationResponse = RecordReceipt;

/**
 * Request body for POST /ingest/proofs/verify. The server decides from its
 * own stored rows, so only the content hash (and an optional proof ID to
 * echo) is sent.
 */
export interface ProofVerificationRequest {
  proof_id?: string;
  content_hash: string;
}

/**
 * Outcome states for POST /ingest/proofs/verify.
 *
 * - `verified`: the record's path folds to the snapshot root its covering
 *   format-3 checkpoint signs, and the checkpoint's SLH-DSA signature verifies
 *   under the node's pinned (or own) checkpoint key.
 * - `pending`: the record is in the ledger but no checkpoint covers it yet,
 *   or it is a Poseidon-era row. NOT a rejection.
 * - `invalid`: the stored evidence contradicts the covering checkpoint, or its
 *   signature does not verify: the server is contradicting itself.
 * - `unknown`: content_hash is not in the ledger at all.
 */
export type SnapshotVerifyStatus = "verified" | "pending" | "invalid" | "unknown";

/**
 * Response from POST /ingest/proofs/verify. `status` is the verdict. The
 * snapshot fields are the covering checkpoint's root and size and the
 * record's index under it, set only when the evidence was built.
 */
export interface ProofVerificationResponse {
  proof_id?: string | null;
  content_hash: string;
  status: SnapshotVerifyStatus;
  detail: string;
  known_to_server: boolean;
  snapshot_root: string | null;
  snapshot_index: number | null;
  snapshot_size: number | null;
  /** Configured checkpoint attempt interval (s), not a publication deadline. */
  checkpoint_interval_secs?: number;
  checkpoint_production_enabled?: boolean;
  checkpoint_disabled_reason?: string | null;
}

/** Response from GET /ingest/records/{proof_id}. */
export type RecordProofResponse = RecordReceipt;

// ─── Local state types ────────────────────────────────────────────────────────

export type Tab = "hash" | "audit" | "redaction" | "redact";

export interface RecentVerificationEntry {
  hash: string;
  type: "hash" | "file" | "proof";
  verdict: Verdict;
  timestamp: number;
  /** Root of the checkpoint a `verified` entry rests on. Absent on older entries. */
  anchor?: string;
}

/** Shape of the shared verdictResult state. */
export interface VerdictState {
  verdict: Verdict;
  details: VerdictDetail[];
  displayHash?: string;
  /** Whether the user gave a file or a bare hash; only the wording depends on it. */
  source?: "hash" | "file";
  /** Raw API response used by proof result panels and receipt export. */
  raw?: unknown;
}
