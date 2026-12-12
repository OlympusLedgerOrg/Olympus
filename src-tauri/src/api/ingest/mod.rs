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
use chrono::{NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};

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

fn naive_utc() -> NaiveDateTime {
    Utc::now().naive_utc()
}

// ── DB row ────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct IngestRow {
    proof_id: String,
    record_id: String,
    shard_id: String,
    record_type: String,
    content_hash: String,
    merkle_root: Option<String>,
    ledger_entry_hash: String,
    ts: NaiveDateTime,
    batch_id: Option<String>,
    poseidon_root: Option<String>,
    // Canonical signed Poseidon ledger-snapshot root. The atomic-snapshot
    // writer (`files::build_snapshot_in_tx`) populates this; the legacy
    // `merkle_root`/`poseidon_root` columns are left NULL on current commits.
    snapshot_root: Option<String>,
    canonicalization: Option<String>,
    merkle_proof_json: Option<String>,
    original_hash: Option<String>,
    original_root: Option<String>,
    snapshot_path: Option<serde_json::Value>,
    snapshot_sig: Option<String>,
    snapshot_index: Option<i64>,
    snapshot_size: Option<i64>,
}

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
    /// `ooxml-part`.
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

/// Response for GET /ingest/records/hash/{hash}/verify and GET /ingest/records/{proof_id}
#[derive(Serialize)]
pub struct RecordProofResponse {
    pub proof_id: String,
    pub record_id: String,
    pub shard_id: String,
    pub record_type: String,
    pub content_hash: String,
    pub original_root: Option<String>,
    pub merkle_root: String,
    pub ledger_entry_hash: String,
    pub timestamp: String,
    pub batch_id: Option<String>,
    pub poseidon_root: Option<String>,
    pub canonicalization: Option<serde_json::Value>,
    pub merkle_proof: serde_json::Value,
    pub signature: Option<serde_json::Value>,
    pub issuer: String,
    pub signature_public_key: Option<serde_json::Value>,
    pub leaf_index: Option<u64>,
    pub snapshot_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_proof_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_hash: Option<String>,
    pub is_redacted: bool,
}

/// POST /ingest/proofs/verify
///
/// The legacy binary Merkle proof bundle (removed with the binary tree itself)
/// is no longer required in the request — clients only need to supply the
/// `content_hash` they want a snapshot decision for. `proof_id`,
/// `merkle_root`, and `merkle_proof` are accepted for backwards compatibility
/// and ignored.
#[derive(Deserialize)]
pub struct ProofVerifyRequest {
    pub proof_id: Option<String>,
    pub content_hash: String,
    #[serde(default)]
    pub merkle_root: Option<String>,
    #[serde(default)]
    pub merkle_proof: Option<serde_json::Value>,
}

/// Snapshot-verification outcome. Explicit enum so a client never has to
/// disambiguate "the snapshot proves nothing" (pending / unknown) from "the
/// snapshot is actively invalid" (tampered / wrong key) — the legacy flat
/// `merkle_proof_valid: false` conflated the two.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotVerifyStatus {
    /// Record has a snapshot, the path reconstructs `snapshot_root`, and the
    /// authority's Ed25519 signature over the canonical payload is valid.
    Verified,
    /// Record exists but has no Poseidon snapshot yet (JSON-record commits
    /// today have no chunkable bytes, and file commits where the snapshot
    /// build failed leave the columns NULL). The hash IS in the ledger; the
    /// inclusion witness just isn't anchored yet. NOT a rejection.
    Pending,
    /// Snapshot columns are present but `verify_snapshot` rejected: the
    /// reconstructed root didn't match, the signature didn't verify under
    /// the authority pubkey, or a field was malformed. This is the only
    /// state a client should treat as "the server is contradicting itself".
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
    /// Snapshot fields, when present. All `None` for `pending`/`unknown`.
    pub snapshot_root: Option<String>,
    pub snapshot_index: Option<u64>,
    pub snapshot_size: Option<u64>,
    /// Legacy compatibility:
    /// - `Some(true)`  → verified
    /// - `Some(false)` → invalid (server-stored snapshot fails verification)
    /// - `None`        → pending / unknown (NOT a rejection)
    ///
    /// New clients should read `status` instead.
    pub merkle_proof_valid: Option<bool>,
    /// Legacy mirror of `snapshot_root` (binary Merkle root is retired).
    pub merkle_root: String,
    /// Legacy alias for `snapshot_root`.
    pub poseidon_root: Option<String>,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub fn sanitize_shard(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
}

fn zero_root() -> String {
    "0000000000000000000000000000000000000000000000000000000000000000".to_owned()
}

fn row_to_proof_response(row: &IngestRow, _for_verify: bool) -> RecordProofResponse {
    let canon: Option<serde_json::Value> = row
        .canonicalization
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    let legacy_proof: serde_json::Value = row
        .merkle_proof_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::json!({}));
    // The authoritative proof is the stored Poseidon snapshot path. Export it
    // as an array so third parties can walk it without contacting Olympus.
    let proof_val = row.snapshot_path.clone().and_then(|path| {
        let elements = path.get("path_elements")?.as_array()?;
        let indices = path.get("path_indices")?.as_array()?;
        if elements.len() != indices.len() { return None; }
        Some(serde_json::Value::Array(elements.iter().zip(indices).map(|(hash, direction)| {
            serde_json::json!({ "hash": hash, "position": if direction.as_u64() == Some(0) { "left" } else { "right" } })
        }).collect()))
    }).unwrap_or(legacy_proof);
    let signature = row
        .snapshot_sig
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    // Prefer the canonical signed Poseidon snapshot root. Current commits
    // populate `snapshot_root` only; fall back to the legacy `merkle_root` /
    // `poseidon_root` columns for pre-snapshot rows, then to the zero
    // sentinel. Mirrors `proof_verify::verify_proof_bundle`, which already
    // sources both roots from the snapshot root.
    let root = row
        .snapshot_root
        .clone()
        .or_else(|| row.merkle_root.clone())
        .unwrap_or_else(zero_root);
    let poseidon_root = row
        .snapshot_root
        .clone()
        .or_else(|| row.poseidon_root.clone());

    let is_redacted = row.record_type == "redaction" || row.original_hash.is_some();

    RecordProofResponse {
        proof_id: row.proof_id.clone(),
        record_id: row.record_id.clone(),
        shard_id: row.shard_id.clone(),
        record_type: row.record_type.clone(),
        content_hash: row.content_hash.clone(),
        original_root: row.original_root.clone(),
        merkle_root: root,
        ledger_entry_hash: row.ledger_entry_hash.clone(),
        timestamp: row.ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        batch_id: row.batch_id.clone(),
        poseidon_root,
        canonicalization: canon,
        merkle_proof: proof_val,
        signature,
        issuer: "Olympus".to_owned(),
        signature_public_key: None,
        leaf_index: row.snapshot_index.map(|v| v as u64),
        snapshot_size: row.snapshot_size.map(|v| v as u64),
        // Binary Merkle proofs were removed; authoritative inclusion is now the
        // signed Poseidon ledger snapshot (zk::snapshot).
        merkle_proof_valid: None,
        original_hash: row.original_hash.clone(),
        is_redacted,
    }
}

/// The `GET /ingest/records/{proof_id}` receipt, shared with the
/// persistence-challenge answer (ADR-0031 §4) so the route embeds the same
/// object the ingest receipt endpoint serves, not a re-shaped copy.
pub(crate) async fn proof_response_for_id(
    pool: &sqlx::PgPool,
    proof_id: &str,
) -> Result<Option<RecordProofResponse>, sqlx::Error> {
    let row = sqlx::query_as::<_, IngestRow>(
        "SELECT proof_id, record_id, shard_id, record_type, content_hash, merkle_root,
                ledger_entry_hash, ts, batch_id, poseidon_root, snapshot_root, canonicalization,
                merkle_proof_json, original_hash, snapshot_path, snapshot_sig, snapshot_index,
                snapshot_size, original_root
         FROM ingest_records
         WHERE proof_id = $1
         LIMIT 1",
    )
    .bind(proof_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(|row| row_to_proof_response(row, false)))
}

pub(crate) fn authority_public_key_json(
    state: &crate::state::AppState,
) -> Option<serde_json::Value> {
    state.bjj_authority_pubkey.as_ref().map(|key| {
        serde_json::json!({
            "x": key.x.to_string(),
            "y": key.y.to_string(),
        })
    })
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

    #[test]
    fn zero_root_is_64_hex_zeros() {
        let r = zero_root();
        assert_eq!(r.len(), 64);
        assert!(r.chars().all(|c| c == '0'));
    }

    // ── row_to_proof_response ───────────────────────────────────────────────

    /// A minimal non-redacted "file" row with all optional columns NULL.
    fn sample_row() -> IngestRow {
        IngestRow {
            proof_id: "proof-1".into(),
            record_id: "rec-1".into(),
            shard_id: "files".into(),
            record_type: "file".into(),
            content_hash: "ab".repeat(32),
            merkle_root: None,
            ledger_entry_hash: "leh".into(),
            ts: naive_utc(),
            batch_id: None,
            poseidon_root: None,
            snapshot_root: None,
            canonicalization: None,
            merkle_proof_json: None,
            original_hash: None,
            original_root: None,
            snapshot_path: None,
            snapshot_sig: None,
            snapshot_index: None,
            snapshot_size: None,
        }
    }

    #[test]
    fn row_to_proof_response_defaults_and_non_redacted() {
        let resp = row_to_proof_response(&sample_row(), false);
        // NULL merkle_root falls back to the all-zero root sentinel.
        assert_eq!(resp.merkle_root, zero_root());
        // Plain "file" with no original_hash is not a redaction.
        assert!(!resp.is_redacted);
        // Binary Merkle proofs are retired -> validity is always None.
        assert_eq!(resp.merkle_proof_valid, None);
        // NULL canonicalization -> None; NULL proof JSON -> empty object.
        assert!(resp.canonicalization.is_none());
        assert_eq!(resp.merkle_proof, serde_json::json!({}));
    }

    #[test]
    fn row_to_proof_response_redaction_by_type() {
        let mut row = sample_row();
        row.record_type = "redaction".into();
        assert!(row_to_proof_response(&row, false).is_redacted);
    }

    #[test]
    fn row_to_proof_response_redaction_by_original_hash() {
        // A "file" row carrying an original_hash is still a redaction.
        let mut row = sample_row();
        row.original_hash = Some("cd".repeat(32));
        let resp = row_to_proof_response(&row, false);
        assert!(resp.is_redacted);
        assert_eq!(resp.original_hash, Some("cd".repeat(32)));
    }

    #[test]
    fn row_to_proof_response_parses_canonicalization_and_proof() {
        let mut row = sample_row();
        row.merkle_root = Some("ff".repeat(32));
        row.canonicalization = Some(r#"{"scheme":"jcs"}"#.into());
        row.merkle_proof_json = Some(r#"{"path":[]}"#.into());
        let resp = row_to_proof_response(&row, true);
        assert_eq!(resp.merkle_root, "ff".repeat(32));
        assert_eq!(
            resp.canonicalization,
            Some(serde_json::json!({"scheme": "jcs"}))
        );
        assert_eq!(resp.merkle_proof, serde_json::json!({"path": []}));
    }

    #[test]
    fn row_to_proof_response_prefers_snapshot_root() {
        // Current commits populate snapshot_root only; both surfaced roots must
        // reflect it, even when the legacy columns are also set (stale).
        let mut row = sample_row();
        row.snapshot_root = Some("0c".repeat(32));
        row.merkle_root = Some("ff".repeat(32)); // legacy/stale — must be ignored
        row.poseidon_root = Some("ee".repeat(32)); // legacy/stale — must be ignored
        let resp = row_to_proof_response(&row, true);
        assert_eq!(resp.merkle_root, "0c".repeat(32));
        assert_eq!(resp.poseidon_root, Some("0c".repeat(32)));
    }

    #[test]
    fn row_to_proof_response_malformed_json_falls_back() {
        // Malformed stored JSON must not panic: canonicalization -> None,
        // merkle_proof -> empty object.
        let mut row = sample_row();
        row.canonicalization = Some("not json".into());
        row.merkle_proof_json = Some("also not json".into());
        let resp = row_to_proof_response(&row, false);
        assert!(resp.canonicalization.is_none());
        assert_eq!(resp.merkle_proof, serde_json::json!({}));
    }
}
