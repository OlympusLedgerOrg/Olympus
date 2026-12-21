// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /monitor/proof/{content_hash}`: ADR-0021 Monitor API
//! "get-proof-by-hash": a committed record's offline-verifiable BLAKE3
//! snapshot-tree evidence (ADR-0048 step 4). The record's leaf, its path under
//! the newest checkpoint that covers it, and that checkpoint's signed fields
//! and SLH-DSA signature; `olympus_crypto::checkpoint_v6::verify_record` (or
//! the `verifiers/` ports) checks all of it under a key the caller pinned.
//!
//! Built by `api::ingest::snapshot_evidence::load_record_evidence`, shared
//! with `POST /ingest/proofs/verify`, so the two can never disagree.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Serialize;

use crate::anchoring::own_checkpoint::CheckpointEvidence;
use crate::api::ingest::snapshot_evidence::{load_record_evidence, EvidenceError};
use crate::api::middleware::auth::RateLimit;
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

/// One committed record's evidence, ready for offline verification; a caller
/// needs nothing else from this server.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorProofResponse {
    pub content_hash: String,
    pub proof_id: String,
    pub shard_id: String,
    /// The record's own root (segment or chunk root): with `content_hash`,
    /// the input to the `OLY:SNAP:LEAF:V1` leaf hash.
    pub original_root: String,
    pub record_leaf: String,
    pub record_index: String,
    /// `SNAPSHOT_DEPTH` (32) sibling hashes, leaf to root.
    pub record_siblings: Vec<String>,
    /// `SNAPSHOT_DEPTH` (32) direction bits (1 = this branch is the right child at that level).
    pub record_bits: Vec<u8>,
    /// The checkpoint whose signature covers the root the path folds to.
    pub checkpoint: CheckpointEvidence,
    /// Whether this server verifies the path and the checkpoint signature
    /// under its own pinned (or local) checkpoint key. A fast-path hint only:
    /// recompute it.
    pub server_reports_valid: bool,
    /// `"unanchored"`: the checkpoint is verified before serving, but
    /// anchoring is established only by the caller's pin plus a
    /// consistency proof (Phase 3 PR-6). Never `"anchored"` from here.
    pub anchoring: &'static str,
}

pub(super) async fn get_proof(
    State(state): State<AppState>,
    _rl: RateLimit,
    Path(content_hash): Path<String>,
) -> Result<Json<MonitorProofResponse>, ApiError> {
    load_existence_witness(&state, &content_hash)
        .await
        .map(Json)
}

/// Shared by `GET /monitor/proof/{content_hash}` and
/// `GET /ingest/records/hash/{hash}/inclusion` (ADR-0045 step 4).
pub(crate) async fn load_existence_witness(
    state: &AppState,
    content_hash: &str,
) -> Result<MonitorProofResponse, ApiError> {
    let content_hash = content_hash.trim().to_lowercase();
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

    let ev = load_record_evidence(pool, &content_hash)
        .await
        .map_err(|e| match e {
            EvidenceError::NotFound => err(
                StatusCode::NOT_FOUND,
                "content_hash is not present in the ledger.",
            ),
            EvidenceError::Pending(detail) | EvidenceError::Busy(detail) => {
                err(StatusCode::SERVICE_UNAVAILABLE, detail)
            }
            EvidenceError::Invalid(detail) => {
                tracing::error!(content_hash = %content_hash, "monitor: get_proof: {detail}");
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Stored snapshot evidence is inconsistent; refusing to serve a broken witness.",
                )
            }
            EvidenceError::Database(e) => {
                tracing::error!("monitor: get_proof: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
            }
        })?;

    Ok(MonitorProofResponse {
        content_hash,
        proof_id: ev.row.proof_id,
        shard_id: ev.row.shard_id,
        original_root: ev.original_root,
        record_leaf: hex::encode(ev.leaf),
        record_index: ev.index.to_string(),
        record_siblings: ev.siblings.iter().map(hex::encode).collect(),
        record_bits: ev.bits,
        checkpoint: ev.checkpoint.evidence(),
        server_reports_valid: ev.server_reports_valid,
        anchoring: "unanchored",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The offline `verify-record` parsers (`verifiers/javascript/verify_record.js`,
    /// `verifiers/rust/src/record_evidence.rs`) accept exactly these keys and
    /// refuse anything else, so a field added, renamed or dropped here must
    /// land in both of them in the same change.
    #[test]
    fn evidence_keys_match_the_offline_verifiers() {
        let response = MonitorProofResponse {
            content_hash: String::new(),
            proof_id: String::new(),
            shard_id: String::new(),
            original_root: String::new(),
            record_leaf: String::new(),
            record_index: String::new(),
            record_siblings: Vec::new(),
            record_bits: Vec::new(),
            checkpoint: CheckpointEvidence {
                checkpoint_id: String::new(),
                format_version: String::new(),
                shard_id: String::new(),
                snapshot_root: String::new(),
                size: String::new(),
                signed_at_unix: String::new(),
                prior_root: String::new(),
                blake3_smt_root: String::new(),
                pq_suite: "",
                key_id_hex: String::new(),
                signature_hex: String::new(),
            },
            server_reports_valid: false,
            anchoring: "unanchored",
        };
        let value = serde_json::to_value(&response).unwrap();
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(
            keys(&value),
            [
                "anchoring",
                "checkpoint",
                "contentHash",
                "originalRoot",
                "proofId",
                "recordBits",
                "recordIndex",
                "recordLeaf",
                "recordSiblings",
                "serverReportsValid",
                "shardId",
            ]
        );
        assert_eq!(
            keys(&value["checkpoint"]),
            [
                "blake3SmtRoot",
                "checkpointId",
                "formatVersion",
                "keyIdHex",
                "pqSuite",
                "priorRoot",
                "shardId",
                "signatureHex",
                "signedAtUnix",
                "size",
                "snapshotRoot",
            ]
        );
        assert_eq!(
            crate::anchoring::own_checkpoint::FORMAT_VERSION,
            3,
            "the offline verifiers accept formatVersion \"3\" only"
        );
    }
}
