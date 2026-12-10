//! `POST /ingest/proofs/verify` — offline snapshot proof-bundle verification.
//! Split out of the ingest module.

use axum::{extract::State, http::StatusCode, Json};

use super::snapshot_evidence::{evidence_for_row, fetch_snapshot_row, EvidenceError};
use super::*;
use crate::api::middleware::auth::RateLimit;
use crate::state::AppState;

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
}
