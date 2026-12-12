//! `POST /ingest/proofs/verify` — offline snapshot proof-bundle verification.
//! Split out of the ingest module.

use axum::{extract::State, http::StatusCode, Json};

use super::snapshot_evidence::{evidence_for_row, fetch_snapshot_row, EvidenceError};
use super::*;
use crate::api::middleware::auth::RateLimit;
use crate::state::AppState;

/// Route body cap for `POST /ingest/proofs/verify` (audit Slice 10 M1).
///
/// The handler reads only `content_hash` (64 hex chars) and echoes
/// `proof_id`; `merkle_root`/`merkle_proof` are accepted for backwards
/// compatibility and ignored. The largest legitimate body is a client
/// echoing the record's snapshot path back in `merkle_proof`: depth 20,
/// each element a decimal field element (<= 77 digits) plus a position
/// tag, which serializes to roughly 2 KiB. 16 KiB leaves ~8x headroom
/// over that while refusing the 128 MiB global allowance this anonymous
/// Tor route previously inherited.
pub(super) const PROOF_VERIFY_BODY_LIMIT: usize = 16 * 1024;

/// Concurrent proof verifications (local and Tor share the handler, so
/// they share the budget). Each admitted request does a DB lookup plus
/// one SLH-DSA checkpoint-signature verification; the rate limit bounds
/// requests per minute, not how many run at once.
const MAX_CONCURRENT_PROOF_VERIFICATIONS: usize = 4;
static PROOF_VERIFY_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_PROOF_VERIFICATIONS);
const PROOF_VERIFY_QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

async fn acquire_verify_permit(
    permits: &tokio::sync::Semaphore,
    queue_timeout: std::time::Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    tokio::time::timeout(queue_timeout, permits.acquire())
        .await
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Proof verification queue is full; retry shortly.",
            )
        })?
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Proof verification is unavailable.",
            )
        })
}

// ── Route: POST /ingest/proofs/verify ────────────────────────────────────────

// Helper to assemble a response — keeps the legacy fields populated from
// the new authoritative ones so existing clients don't 500.
#[allow(clippy::too_many_arguments)] // wide ProofVerifyResponse shape; refactoring out of scope here
fn build(
    body_proof_id: Option<String>,
    row_proof_id: Option<String>,
    content_hash: String,
    status: SnapshotVerifyStatus,
    detail: &str,
    snapshot_root: Option<String>,
    snapshot_index: Option<u64>,
    snapshot_size: Option<u64>,
) -> ProofVerifyResponse {
    let merkle_proof_valid = match status {
        SnapshotVerifyStatus::Verified => Some(true),
        SnapshotVerifyStatus::Invalid => Some(false),
        SnapshotVerifyStatus::Pending | SnapshotVerifyStatus::Unknown => None,
    };
    let known_to_server = row_proof_id.is_some();
    let merkle_root = snapshot_root.clone().unwrap_or_else(zero_root);
    ProofVerifyResponse {
        proof_id: row_proof_id.or(body_proof_id),
        content_hash,
        status,
        detail: detail.to_owned(),
        known_to_server,
        snapshot_root: snapshot_root.clone(),
        snapshot_index,
        snapshot_size,
        merkle_proof_valid,
        merkle_root,
        poseidon_root: snapshot_root,
    }
}

pub(super) async fn verify_proof_bundle(
    State(state): State<AppState>,
    _rl: RateLimit,
    Json(body): Json<ProofVerifyRequest>,
) -> Result<Json<ProofVerifyResponse>, ApiError> {
    let content_hash = body.content_hash.trim().to_lowercase();
    if content_hash.len() != 64 || !content_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "content_hash must be a 64-character hex string.",
        ));
    }
    // Bound concurrent DB + SLH-DSA work before either starts. The permit
    // is held for the whole handler, so a request timeout dropping this
    // future is the only early release.
    let _permit = acquire_verify_permit(&PROOF_VERIFY_PERMITS, PROOF_VERIFY_QUEUE_TIMEOUT).await?;
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    // A known record without evidence (legacy row, retired Poseidon lineage,
    // or not yet covered by a checkpoint) is `Pending`, never `Invalid`.
    // One read: the verdict and the identity it reports come from the same row.
    let known = fetch_snapshot_row(pool, &content_hash)
        .await
        .map_err(db_err)?;
    let known_proof_id = known.as_ref().map(|r| r.proof_id.clone());
    let evidence = match known {
        Some(row) => evidence_for_row(pool, row).await,
        None => Err(EvidenceError::NotFound),
    };
    let response = match evidence {
        Ok(ev) => {
            let (status, detail) = if ev.server_reports_valid {
                (
                    SnapshotVerifyStatus::Verified,
                    "The record's path folds to the snapshot root its covering checkpoint \
                     signs, and the checkpoint's SLH-DSA signature verifies.",
                )
            } else {
                (
                    SnapshotVerifyStatus::Invalid,
                    "The covering checkpoint's signature does not verify under this node's \
                     pinned checkpoint key.",
                )
            };
            build(
                body.proof_id,
                Some(ev.row.proof_id),
                content_hash,
                status,
                detail,
                Some(ev.checkpoint.ledger_root.clone()),
                Some(ev.index),
                Some(ev.checkpoint.tree_size as u64),
            )
        }
        Err(EvidenceError::NotFound) => build(
            body.proof_id,
            None,
            content_hash,
            SnapshotVerifyStatus::Unknown,
            "content_hash is not present in the ledger.",
            None,
            None,
            None,
        ),
        Err(EvidenceError::Pending(detail)) => build(
            body.proof_id,
            known_proof_id,
            content_hash,
            SnapshotVerifyStatus::Pending,
            detail,
            None,
            None,
            None,
        ),
        Err(EvidenceError::Invalid(detail)) => {
            tracing::error!(content_hash = %content_hash, "verify_proof_bundle: {detail}");
            build(
                body.proof_id,
                known_proof_id,
                content_hash,
                SnapshotVerifyStatus::Invalid,
                "Stored snapshot evidence is inconsistent with the covering checkpoint.",
                None,
                None,
                None,
            )
        }
        Err(EvidenceError::Database(e)) => {
            tracing::error!("verify_proof_bundle: {e}");
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "Database error."));
        }
    };
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_prefers_authoritative_row_proof_id() {
        let resp = build(
            Some("caller-supplied".to_owned()),
            Some("row-proof".to_owned()),
            "a".repeat(64),
            SnapshotVerifyStatus::Verified,
            "ok",
            Some("b".repeat(64)),
            Some(0),
            Some(1),
        );

        assert_eq!(resp.proof_id.as_deref(), Some("row-proof"));
        assert!(resp.known_to_server);
        assert_eq!(resp.merkle_proof_valid, Some(true));
    }

    #[test]
    fn build_echoes_body_proof_id_only_for_unknown_content() {
        let resp = build(
            Some("caller-supplied".to_owned()),
            None,
            "a".repeat(64),
            SnapshotVerifyStatus::Unknown,
            "missing",
            None,
            None,
            None,
        );

        assert_eq!(resp.proof_id.as_deref(), Some("caller-supplied"));
        assert!(!resp.known_to_server);
        assert_eq!(resp.merkle_proof_valid, None);
    }

    #[test]
    fn largest_legitimate_body_fits_well_under_the_cap() {
        // Worst legitimate echo: a depth-20 snapshot path of maximal
        // decimal field elements (77 digits) with position tags, plus
        // UUID proof_id and 64-hex hashes.
        let path: Vec<serde_json::Value> = (0..20)
            .map(|i| {
                serde_json::json!({
                    "hash": "9".repeat(77),
                    "position": if i % 2 == 0 { "left" } else { "right" },
                })
            })
            .collect();
        let body = serde_json::json!({
            "proof_id": "00000000-0000-4000-8000-000000000000",
            "content_hash": "a".repeat(64),
            "merkle_root": "b".repeat(64),
            "merkle_proof": path,
        });
        let serialized = serde_json::to_vec(&body).expect("serializes");
        assert!(
            serialized.len() * 4 < PROOF_VERIFY_BODY_LIMIT,
            "legitimate body is {} bytes, cap is {PROOF_VERIFY_BODY_LIMIT}",
            serialized.len()
        );
    }

    #[tokio::test]
    async fn verify_permit_bounds_concurrency_and_times_out() {
        let permits = tokio::sync::Semaphore::new(2);
        let _first = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("first permit");
        let second = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("second permit");
        let refused = acquire_verify_permit(&permits, std::time::Duration::from_millis(10)).await;
        assert_eq!(
            refused
                .expect_err("third concurrent verify must queue out")
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(second);
        let _third = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("permit frees when a verification finishes");
    }
}
