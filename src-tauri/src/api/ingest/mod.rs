//! Ingest and hash-verification routes — port of `api/routers/ledger.py` ingest paths.
//!
//! Routes
//! ------
//! POST /ingest/files                            — commit a file (server hashes bytes)
//! GET  /ingest/records/hash/{hash}/verify       — look up a record by content hash
//! GET  /ingest/records/hash/{hash}/inclusion    — signed snapshot inclusion path (ADR-0045)
//! GET  /ingest/records/hash/{hash}/zk_bundle    — 410 Gone (ADR-0045); use /inclusion
//! GET  /ingest/records/{proof_id}               — fetch full record detail by proof_id
//!
//! Audit H-5: the JSON `POST /ingest/records` endpoint was removed in
//! this revision. That route accepted a client-supplied `content.blake3`
//! attestation without ever seeing the file bytes — a "verifiable
//! ledger" cannot have a front door that takes anyone's word for the
//! hash of the data they're attesting to. Clients that need to commit
//! a record now MUST upload bytes through `/ingest/files`, which hashes
//! them server-side and is the only ingress that produces a binding
//! between content and on-ledger commitment.
//! POST /ingest/proofs/verify                    — offline proof bundle verification

use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use time::PrimitiveDateTime;

use crate::state::AppState;

mod files;
mod inclusion;
mod proof_verify;
mod read;
/// `pub(crate)` (not just module-private) so `api::monitor::proof` (ADR-0021
/// Monitor API) can reuse the exact same stored-snapshot row-fetch and JSON
/// parsing this module's own `proof_verify` uses, instead of maintaining a
/// second copy that could drift from `files::snapshot`'s producer shape.
pub(crate) mod snapshot_evidence;
mod zk_bundle;

use files::ingest_file;
/// Retry parser-SMT commits a transient failure left unfinished; the anchor
/// cron runs one batch per tick (V8 audit, shard checkpoint stall).
pub use files::{backfill_pending_smt_commits, BackfillReport, BACKFILL_BATCH};
use inclusion::get_record_inclusion;
use proof_verify::{verify_proof_bundle, PROOF_VERIFY_BODY_LIMIT};
use read::{get_record, verify_by_hash};
use zk_bundle::retired_zk_bundle;
// ── Error helper ──────────────────────────────────────────────────────────────

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({"detail": detail})))
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("database error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
}

fn naive_utc() -> PrimitiveDateTime {
    crate::time_compat::now_naive_utc()
}

// ── DB row ────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct IngestRow {
    proof_id: String,
    record_id: String,
    shard_id: String,
    record_type: String,
    content_hash: String,
    ledger_entry_hash: String,
    ts: PrimitiveDateTime,
    batch_id: Option<String>,
    // The shard's BLAKE3 snapshot root right after this record was appended
    // (`files::snapshot`). No signature covers it on its own: a format-3
    // checkpoint signs a root, and the record's evidence is its path under
    // the newest checkpoint covering it (`snapshot_evidence`).
    snapshot_root: Option<String>,
    canonicalization: Option<String>,
    original_hash: Option<String>,
    original_root: Option<String>,
    snapshot_index: Option<i64>,
    snapshot_size: Option<i64>,
    // `3` for the BLAKE3 snapshot tree; `NULL` for a Poseidon-era row, whose
    // snapshot columns hold values no current verifier accepts.
    snapshot_suite: Option<i16>,
}

/// `SELECT <the columns IngestRow reads> FROM ingest_records ` followed by
/// the caller's clause, as one string literal (sqlx takes only static SQL).
macro_rules! select_ingest_row {
    ($clause:literal) => {
        concat!(
            "SELECT proof_id, record_id, shard_id, record_type, content_hash, \
             ledger_entry_hash, ts, batch_id, snapshot_root, canonicalization, \
             original_hash, original_root, snapshot_index, snapshot_size, snapshot_suite \
             FROM ingest_records ",
            $clause
        )
    };
}
pub(super) use select_ingest_row;

// ── Request / Response schemas ─────────────────────────────────────────────────
//
// Audit H-5: `RecordContent`, `IngestRecord`, `IngestRequest`, and
// `IngestResponse` were removed alongside the `POST /ingest/records`
// route — they only existed to deserialise client-attested blake3
// hashes, which is the exact pattern H-5 closes. The remaining
// `CommitResult` is reused by `POST /ingest/files` (server hashes the
// bytes), the only sanctioned commit ingress.

#[derive(Serialize)]
pub struct CommitResult {
    pub proof_id: String,
    pub content_hash: String,
    pub record_id: String,
    pub shard_id: String,
    pub deduplicated: bool,
    /// The redaction segmentation format **this request committed** —
    /// `pdf-object`, `pdf-xref-stream`, `pdf-textrun`, `text-line`,
    /// `ooxml-part`, `xml-word`, `ooxml-word`.
    ///
    /// Exists so a caller who asked for `granularity=word` learns what they
    /// actually got. The word path fails closed to the object ladder for a
    /// scanned PDF, a document past the segment cap, or an unparsable
    /// structure, and until now that demotion was invisible in the response:
    /// the only way to discover it was a separate
    /// `GET /redaction/manifest/{hash}`.
    ///
    /// `null` means **nothing was segmented on this request**, which is two
    /// distinct situations the caller separates with `deduplicated`:
    ///   * `deduplicated: true` — the content was already on the ledger, so no
    ///     new manifest was built. The record keeps the format its original
    ///     ingest committed (the ledger is insert-only — ADR-0031 §2 — so a
    ///     re-upload cannot re-segment it); fetch the manifest to read it.
    ///   * `deduplicated: false` — the document could not be segmented at all
    ///     and committed the chunk root instead, so it is not object-redactable.
    pub redaction_format: Option<String>,
    /// `true` when the **stored record** was committed in canonical JSON
    /// form, so `content_hash` is BLAKE3 of the canonical bytes, not of the
    /// file as sent. Derived from the stored row, never the request (audit
    /// Slice 6 M2): a deduplicated re-upload reports the stored record's
    /// property, and a re-upload whose identity or canonicalization claim
    /// diverges from the stored record is refused `409` instead. The raw
    /// file's hash is in the record's `canonicalization.source_content_hash`.
    pub canonicalized_json: bool,
}

/// Response for GET /ingest/records/hash/{hash}/verify and GET /ingest/records/{proof_id}:
/// the record's ingest receipt.
///
/// A receipt is not evidence. Nothing in it is signed: records carry no
/// signature of their own (ADR-0048 step 4), and the snapshot fields are the
/// tree position the record got at ingest. The offline-verifiable evidence is
/// the record's path under the newest format-3 checkpoint covering it, served
/// at `evidence` (`GET /ingest/records/hash/{hash}/inclusion`).
#[derive(Serialize)]
pub struct RecordProofResponse {
    pub proof_id: String,
    pub record_id: String,
    pub shard_id: String,
    pub record_type: String,
    pub content_hash: String,
    pub original_root: Option<String>,
    pub ledger_entry_hash: String,
    pub timestamp: String,
    pub batch_id: Option<String>,
    pub canonicalization: Option<serde_json::Value>,
    pub issuer: String,
    /// The BLAKE3 snapshot root right after this record was appended, its
    /// index and the tree size then. Unsigned; `null` for a Poseidon-era row.
    pub snapshot_root: Option<String>,
    pub snapshot_index: Option<u64>,
    pub snapshot_size: Option<u64>,
    /// Where this record's checkpoint-signed evidence is served. Present
    /// whatever the record's state: the route answers `503` while no
    /// checkpoint covers it and refuses a Poseidon-era row by name.
    pub evidence: String,
    /// The record the uploader says this file is a redaction of. Ingest
    /// checked only that the named record exists in the shard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_hash: Option<String>,
    /// Present with `original_hash`, and always `false`: this node has not
    /// compared the two files. A signed redaction bundle is what proves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_hash_verified: Option<bool>,
    /// Whether this node verified the record to be a redaction. No ingest path
    /// does, so it is always `false`; a claim is `original_hash`.
    pub is_redacted: bool,
}

/// POST /ingest/proofs/verify
///
/// The server decides from its own stored rows, so the request names only the
/// `content_hash` to decide for (and optionally echoes a `proof_id`). Other
/// fields, such as the retired `merkle_root`/`merkle_proof` bundle, are
/// ignored; the route's body cap still bounds them.
#[derive(Deserialize)]
pub struct ProofVerifyRequest {
    pub proof_id: Option<String>,
    pub content_hash: String,
}

/// Snapshot-verification outcome. Explicit enum so a client never has to
/// disambiguate "the snapshot proves nothing" (pending / unknown) from "the
/// snapshot is actively invalid" (tampered / wrong key) — the legacy flat
/// `merkle_proof_valid: false` conflated the two.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotVerifyStatus {
    /// The record's path folds to the snapshot root its newest covering
    /// format-3 checkpoint signs, and that checkpoint's SLH-DSA signature
    /// verifies under this node's pinned (or own) checkpoint key.
    Verified,
    /// The record is in the ledger but has no evidence yet: no checkpoint
    /// covers it, or it is a Poseidon-era row that no current checkpoint can
    /// cover. NOT a rejection.
    Pending,
    /// The stored evidence contradicts the covering checkpoint, or the
    /// checkpoint's signature does not verify. This is the only state a
    /// client should treat as "the server is contradicting itself".
    Invalid,
    /// `content_hash` is not in the ledger at all.
    Unknown,
}

#[derive(Serialize)]
pub struct ProofVerifyResponse {
    pub proof_id: Option<String>,
    pub content_hash: String,
    /// Authoritative state — see [`SnapshotVerifyStatus`].
    pub status: SnapshotVerifyStatus,
    /// Human-readable explanation for the status (UI display).
    pub detail: String,
    /// True iff a record with this `content_hash` exists in the ledger.
    pub known_to_server: bool,
    /// The covering checkpoint's snapshot root, the record's index under it
    /// and the checkpoint's tree size. All `None` unless the record's
    /// evidence was built (`verified` or a signature-level `invalid`).
    pub snapshot_root: Option<String>,
    pub snapshot_index: Option<u64>,
    pub snapshot_size: Option<u64>,
    /// Configured delay in seconds between checkpoint attempts when enabled.
    /// This is not a guarantee of publication.
    pub checkpoint_interval_secs: u64,
    /// Whether this node can currently produce checkpoints at all.
    pub checkpoint_production_enabled: bool,
    /// Named reason when production is disabled; never a silent pending.
    pub checkpoint_disabled_reason: Option<String>,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub fn sanitize_shard(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
}

fn row_to_proof_response(row: &IngestRow) -> RecordProofResponse {
    let canonicalization: Option<serde_json::Value> = row
        .canonicalization
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    // Only a BLAKE3 row's snapshot fields mean anything to a current reader;
    // a Poseidon-era row's columns hold a retired tree's values.
    let blake3 = row.snapshot_suite == Some(crate::zk::snapshot::SNAPSHOT_SUITE_BLAKE3);

    RecordProofResponse {
        proof_id: row.proof_id.clone(),
        record_id: row.record_id.clone(),
        shard_id: row.shard_id.clone(),
        record_type: row.record_type.clone(),
        content_hash: row.content_hash.clone(),
        original_root: row.original_root.clone(),
        ledger_entry_hash: row.ledger_entry_hash.clone(),
        timestamp: crate::time_compat::secs_z(row.ts),
        batch_id: row.batch_id.clone(),
        canonicalization,
        issuer: "Olympus".to_owned(),
        snapshot_root: row.snapshot_root.clone().filter(|_| blake3),
        snapshot_index: row
            .snapshot_index
            .filter(|_| blake3)
            .and_then(|v| u64::try_from(v).ok()),
        snapshot_size: row
            .snapshot_size
            .filter(|_| blake3)
            .and_then(|v| u64::try_from(v).ok()),
        evidence: format!("/ingest/records/hash/{}/inclusion", row.content_hash),
        original_hash: row.original_hash.clone(),
        original_hash_verified: row.original_hash.is_some().then_some(false),
        is_redacted: false,
    }
}

/// The `GET /ingest/records/{proof_id}` receipt.
pub(crate) async fn proof_response_for_id(
    pool: &sqlx::PgPool,
    proof_id: &str,
) -> Result<Option<RecordProofResponse>, sqlx::Error> {
    let row = sqlx::query_as::<_, IngestRow>(select_ingest_row!("WHERE proof_id = $1 LIMIT 1"))
        .bind(proof_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(row_to_proof_response))
}

// ── Route: POST /ingest/records (REMOVED — audit H-5) ───────────────────
//
// The JSON commit endpoint that accepted a client-supplied
// `content.blake3` attestation was removed. It violated the headline
// integrity claim of the system: the ledger committed to a hash that
// the server never saw the preimage of, so a malicious or buggy client
// could anchor "evidence" whose actual bytes never existed.
//
// Legitimate use cases:
//   * Committing a file → POST /ingest/files (server hashes the bytes).
//   * Re-anchoring an existing record → no API needed; the existing
//     row is already on-ledger.
//   * Proving non-membership of an arbitrary hash → GET
//     /monitor/proof/blake3/absence (no commit required; the
//     `non_existence` circuit was removed by ADR-0045).
//
// If a future workflow truly needs a "client-attests-to-bytes" path,
// it MUST come with an in-circuit proof-of-preimage (the existing
// chunk-tree + snapshot infrastructure provides ~80% of what's needed).
// Until then, keep this surface closed.
// ── Router ────────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    // Audit H-5: `/ingest/records` (POST, JSON-attestation commit) is
    // intentionally NOT registered. See the module docstring + the
    // `// ── Route: POST /ingest/records (REMOVED — audit H-5) ──` block
    // above for the rationale. Clients should use `/ingest/files`
    // (server-hashed bytes) instead.
    Router::new()
        .route("/ingest/files", post(ingest_file))
        // The hash routes MUST be registered before the /{proof_id} catch-all.
        .route("/ingest/records/hash/{hash}/verify", get(verify_by_hash))
        .route(
            "/ingest/records/hash/{hash}/inclusion",
            get(get_record_inclusion),
        )
        .route(
            "/ingest/records/hash/{hash}/zk_bundle",
            // ADR-0045 step 4: answers 410 Gone, pointing at /inclusion.
            get(retired_zk_bundle),
        )
        .route("/ingest/records/{proof_id}", get(get_record))
        .route(
            "/ingest/proofs/verify",
            post(verify_proof_bundle).layer(DefaultBodyLimit::max(PROOF_VERIFY_BODY_LIMIT)),
        )
}

/// Read/verify-only subset safe to expose over the federation Tor onion
/// service. Excludes writes (`/ingest/files`, `/ingest/records`) and the
/// retired `zk_bundle` route. The hash route stays registered before
/// the `/{proof_id}` catch-all.
#[cfg(feature = "federation")]
pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/ingest/records/hash/{hash}/verify", get(verify_by_hash))
        .route("/ingest/records/{proof_id}", get(get_record))
        .route(
            "/ingest/proofs/verify",
            post(verify_proof_bundle).layer(DefaultBodyLimit::max(PROOF_VERIFY_BODY_LIMIT)),
        )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_shard_accepts_valid() {
        assert!(sanitize_shard("files"));
        assert!(sanitize_shard("shard-1"));
        assert!(sanitize_shard("0x4F3A"));
        assert!(sanitize_shard("us:east.1"));
    }

    #[test]
    fn sanitize_shard_rejects_invalid() {
        assert!(!sanitize_shard(""));
        assert!(!sanitize_shard("has space"));
        assert!(!sanitize_shard("../escape"));
        assert!(!sanitize_shard(&"x".repeat(129)));
    }

    /// Audit Slice 10 M1: the proof-verify route must refuse an oversized
    /// body at the extractor (413, before JSON parse/DB/SLH-DSA work),
    /// while a legitimate body reaches the handler — here the poolless
    /// test state answers 503, which only a routed, admitted request gets.
    #[tokio::test]
    async fn proof_verify_route_caps_body_before_handler() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        async fn status_of(body: String) -> StatusCode {
            router()
                .with_state(AppState::new(None))
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/ingest/proofs/verify")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .expect("request builds"),
                )
                .await
                .expect("router is infallible")
                .status()
        }

        let legit = serde_json::json!({ "content_hash": "a".repeat(64) }).to_string();
        assert_eq!(status_of(legit).await, StatusCode::SERVICE_UNAVAILABLE);

        let oversized = serde_json::json!({
            "content_hash": "a".repeat(64),
            "merkle_proof": "x".repeat(PROOF_VERIFY_BODY_LIMIT),
        })
        .to_string();
        assert_eq!(
            status_of(oversized).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "oversized proof-verify body must be refused before the handler"
        );
    }

    // ── row_to_proof_response ───────────────────────────────────────────────

    /// A minimal non-redacted BLAKE3 "file" row.
    fn sample_row() -> IngestRow {
        IngestRow {
            proof_id: "proof-1".into(),
            record_id: "rec-1".into(),
            shard_id: "files".into(),
            record_type: "file".into(),
            content_hash: "ab".repeat(32),
            ledger_entry_hash: "leh".into(),
            ts: naive_utc(),
            batch_id: None,
            snapshot_root: Some("0c".repeat(32)),
            canonicalization: None,
            original_hash: None,
            original_root: Some("0d".repeat(32)),
            snapshot_index: Some(4),
            snapshot_size: Some(5),
            snapshot_suite: Some(crate::zk::snapshot::SNAPSHOT_SUITE_BLAKE3),
        }
    }

    #[test]
    fn receipt_carries_blake3_position_and_points_at_the_evidence() {
        let resp = row_to_proof_response(&sample_row());
        assert!(!resp.is_redacted);
        assert!(resp.canonicalization.is_none());
        assert_eq!(resp.snapshot_root, Some("0c".repeat(32)));
        assert_eq!(resp.snapshot_index, Some(4));
        assert_eq!(resp.snapshot_size, Some(5));
        assert_eq!(
            resp.evidence,
            format!("/ingest/records/hash/{}/inclusion", "ab".repeat(32))
        );
    }

    /// The receipt's wire field set is pinned: no Poseidon root, no
    /// per-record signature, no unsigned path posing as a proof.
    #[test]
    fn receipt_field_set_is_pinned() {
        let value = serde_json::to_value(row_to_proof_response(&sample_row())).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "batch_id",
                "canonicalization",
                "content_hash",
                "evidence",
                "is_redacted",
                "issuer",
                "ledger_entry_hash",
                "original_root",
                "proof_id",
                "record_id",
                "record_type",
                "shard_id",
                "snapshot_index",
                "snapshot_root",
                "snapshot_size",
                "timestamp",
            ]
        );
    }

    #[test]
    fn poseidon_era_row_reports_no_snapshot_position() {
        let mut row = sample_row();
        row.snapshot_suite = None; // a Poseidon-era row: its columns are a retired tree's
        row.snapshot_root = Some("1234567890".into());
        let resp = row_to_proof_response(&row);
        assert_eq!(resp.snapshot_root, None, "retired root must not be served");
        assert_eq!(resp.snapshot_index, None);
        assert_eq!(resp.snapshot_size, None);
        // The evidence route is still named: it refuses the row by name.
        assert!(resp.evidence.ends_with("/inclusion"));
    }

    #[test]
    fn a_claimed_original_is_reported_as_a_claim() {
        for record_type in ["redaction", "file"] {
            let mut row = sample_row();
            row.record_type = record_type.into();
            row.original_hash = Some("cd".repeat(32));
            let resp = serde_json::to_value(row_to_proof_response(&row)).unwrap();
            assert_eq!(resp["original_hash"], "cd".repeat(32), "{record_type}");
            assert_eq!(resp["original_hash_verified"], false, "{record_type}");
            assert_eq!(resp["is_redacted"], false, "{record_type}");
        }
    }

    #[test]
    fn row_to_proof_response_parses_canonicalization() {
        let mut row = sample_row();
        row.canonicalization = Some(r#"{"scheme":"jcs"}"#.into());
        assert_eq!(
            row_to_proof_response(&row).canonicalization,
            Some(serde_json::json!({"scheme": "jcs"}))
        );
    }

    #[test]
    fn row_to_proof_response_malformed_json_falls_back() {
        // Malformed stored JSON must not panic: canonicalization -> None.
        let mut row = sample_row();
        row.canonicalization = Some("not json".into());
        assert!(row_to_proof_response(&row).canonicalization.is_none());
    }
}
