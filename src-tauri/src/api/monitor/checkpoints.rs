// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /monitor/checkpoints` and `GET /monitor/checkpoints/latest` —
//! ADR-0021 Monitor API "get-sth" / "get-sth-history" equivalents.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Extension, Json,
};
use serde::{Deserialize, Serialize};

use crate::anchoring::consistency_serving::{
    serve_consistency_proof, ConsistencyEnvelope, ProofServingError,
};
use crate::anchoring::own_checkpoint::{
    latest_verified_for_shard, list_recent_verified_for_shard, OwnCheckpointRow,
};
use crate::anchoring::CHECKPOINT_SCOPE_SHARD;
use crate::api::ingest::sanitize_shard;
use crate::api::middleware::auth::RateLimit;
use crate::quorum::evidence::{witness_labels, WitnessLabel};
use crate::state::{AppState, RateLimitOrigin};

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

/// Default page size for `GET /monitor/checkpoints` when `limit` is omitted.
const DEFAULT_LIMIT: i64 = 20;
/// Hard cap on `limit`, regardless of what the caller requests — an
/// unauthenticated, rate-limited-only endpoint must not let a single request
/// force an unbounded result set.
const MAX_LIMIT: i64 = 200;

/// One signed checkpoint, as served to a monitor: the signed fields, the
/// SLH-DSA signature, the append witness and the anchor digest, so a third
/// party can recompute the three `checkpoint_v6` digests, verify the signature
/// under a key it pinned itself, check the append path and recompute
/// `anchor_hash`, without trusting this server.
///
/// It carries the same signed values as a v6 checkpoint bundle
/// (`docs/checkpoint-bundle-schema.md`) in a different layout: here the
/// checkpoint fields are flattened camelCase and the append witness is
/// `appendLeaf` plus `appendPath` (`{path_elements, path_indices}`), where the
/// bundle nests snake_case objects (`checkpoint.*`, `append.append_siblings`,
/// `append.append_bits`). A consumer cannot read one with the other's field
/// paths.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointSummary {
    #[serde(flatten)]
    pub checkpoint: crate::anchoring::own_checkpoint::CheckpointEvidence,
    pub append_leaf: String,
    pub append_path: serde_json::Value,
    /// 64-char lowercase hex: `OLY:CHECKPOINT_ANCHOR:V3`, the digest this node
    /// submits for external anchoring (RFC 3161 / Rekor / OTS) when anchor
    /// backends are configured. Its presence does not mean any anchor
    /// receipt exists.
    pub anchor_hash: String,
    pub ed25519_pubkey_hex: Option<String>,
    pub ed25519_signature_hex: Option<String>,
}

impl From<OwnCheckpointRow> for CheckpointSummary {
    fn from(r: OwnCheckpointRow) -> Self {
        Self {
            checkpoint: r.evidence(),
            append_leaf: r.appended_leaf,
            append_path: r.append_path,
            anchor_hash: hex::encode(r.anchor_hash),
            ed25519_pubkey_hex: r.ed25519_pubkey_hex,
            ed25519_signature_hex: r.ed25519_signature_hex,
        }
    }
}

/// One monitor-served checkpoint plus its anchoring label. The label is
/// always `"unanchored"` on list/MMD rows: the checkpoint is verified
/// before serving (Phase 3 PR-6), but verification under this node's key
/// is not anchoring — only the caller's own pin, checked against a
/// consistency proof, establishes that. The label travels in the body so
/// a client that ignores it has been told.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorCheckpoint {
    #[serde(flatten)]
    pub checkpoint: CheckpointSummary,
    pub anchoring: &'static str,
    /// Stored checkpoint-quorum witness evidence for this row
    /// (checkpoint-quorum PR-4, evidence mode): pin threshold, stored
    /// approval count and roster pin identity. The monitor asserts no
    /// witness satisfaction — it has no caller witness pin to check
    /// against; the caller verifies from the bundle.
    pub witness: WitnessLabel,
}

impl MonitorCheckpoint {
    pub fn from_row(r: OwnCheckpointRow, witness: WitnessLabel) -> Self {
        Self {
            checkpoint: CheckpointSummary::from(r),
            anchoring: "unanchored",
            witness,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointsResponse {
    pub shard_id: String,
    pub checkpoints: Vec<MonitorCheckpoint>,
}

#[derive(Deserialize)]
pub(super) struct ShardQuery {
    shard_id: String,
    /// Phase 3 PR-2: when supplied, the response carries the consistency
    /// proof from this size to the latest checkpoint's size, served
    /// through the shared proof budget. `i64` so negative values reach
    /// handler validation (422), not a query-parse rejection.
    #[serde(default)]
    anchor_size: Option<i64>,
}

/// Latest-checkpoint response: the checkpoint summary plus its
/// anchoring label. `anchoring` is `"unanchored"` when no `anchor_size`
/// was supplied — the checkpoint's size/root are there for the caller
/// to pin, and nothing in the response claims more. With `anchor_size`
/// it is `"consistency-proof"` and `consistency` carries the envelope
/// `{prior_size, nodes, digest}` (snake_case, verbatim the federation
/// envelope; `prior_root` absent by design — the caller's pin supplies
/// it). The server does not claim "anchored": it cannot know the
/// caller's pinned root, only that it served a proof from that size.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestCheckpointResponse {
    #[serde(flatten)]
    pub checkpoint: CheckpointSummary,
    pub anchoring: &'static str,
    /// Stored witness evidence label, as on list rows: counted/threshold
    /// and roster pin identity, never a satisfaction assertion.
    pub witness: WitnessLabel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistency: Option<ConsistencyEnvelope>,
}

#[derive(Deserialize)]
pub(super) struct ListQuery {
    shard_id: String,
    #[serde(default)]
    limit: Option<i64>,
}

fn validate_shard(shard_id: &str) -> Result<(), ApiError> {
    if !sanitize_shard(shard_id) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "shard_id must be 1-128 chars of [A-Za-z0-9:._-].",
        ));
    }
    Ok(())
}

pub(super) async fn list_checkpoints(
    State(state): State<AppState>,
    _rl: RateLimit,
    Query(query): Query<ListQuery>,
) -> Result<Json<CheckpointsResponse>, ApiError> {
    validate_shard(&query.shard_id)?;
    let limit = query
        .limit
        .filter(|&n| n > 0)
        .map(|n| n.min(MAX_LIMIT))
        .unwrap_or(DEFAULT_LIMIT);

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let rows = list_recent_verified_for_shard(pool, CHECKPOINT_SCOPE_SHARD, &query.shard_id, limit)
        .await
        .map_err(|e| {
            tracing::error!("monitor: list_checkpoints: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?;

    let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
    let mut labels = witness_labels(pool, &query.shard_id, &ids)
        .await
        .map_err(|e| {
            tracing::error!("monitor: list_checkpoints witness labels: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?;
    Ok(Json(CheckpointsResponse {
        shard_id: query.shard_id,
        checkpoints: rows
            .into_iter()
            .map(|r| {
                let label = labels.remove(&r.id).expect("label per row");
                MonitorCheckpoint::from_row(r, label)
            })
            .collect(),
    }))
}

#[derive(Deserialize)]
pub(super) struct ConsistencyQuery {
    shard_id: String,
    prior_size: u64,
    size: u64,
}

/// Serve a proof for an exact checkpoint pair, even if a newer checkpoint
/// appeared while the requested checkpoint's timestamp was pending.
pub(super) async fn checkpoint_consistency(
    State(state): State<AppState>,
    _rl: RateLimit,
    origin: Option<Extension<RateLimitOrigin>>,
    Query(query): Query<ConsistencyQuery>,
) -> Result<Json<ConsistencyEnvelope>, ApiError> {
    validate_shard(&query.shard_id)?;
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    let origin = origin
        .map(|Extension(o)| o)
        .unwrap_or(RateLimitOrigin::Local);
    monitor_consistency(pool, origin, &query.shard_id, query.prior_size, query.size)
        .await
        .map(Json)
}

async fn monitor_consistency(
    pool: &sqlx::PgPool,
    origin: RateLimitOrigin,
    shard_id: &str,
    prior_size: u64,
    size: u64,
) -> Result<ConsistencyEnvelope, ApiError> {
    serve_consistency_proof(pool, origin, shard_id, prior_size, size)
        .await
        .map_err(|e| {
            if matches!(e, ProofServingError::Internal(_)) {
                tracing::error!("monitor: checkpoint consistency: {e}");
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "consistency proof unavailable",
                )
            } else {
                err(e.status_code(), &e.to_string())
            }
        })
}

pub(super) async fn latest_checkpoint(
    State(state): State<AppState>,
    _rl: RateLimit,
    origin: Option<Extension<RateLimitOrigin>>,
    Query(query): Query<ShardQuery>,
) -> Result<Json<LatestCheckpointResponse>, ApiError> {
    validate_shard(&query.shard_id)?;

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let row = latest_verified_for_shard(pool, CHECKPOINT_SCOPE_SHARD, &query.shard_id)
        .await
        .map_err(|e| {
            tracing::error!("monitor: latest_checkpoint: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "No signed checkpoint has been published for this shard yet.",
            )
        })?;

    let witness = witness_labels(pool, &query.shard_id, &[row.id])
        .await
        .map_err(|e| {
            tracing::error!("monitor: latest_checkpoint witness label: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?
        .remove(&row.id)
        .expect("label per row");
    let size = u64::try_from(row.tree_size)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Database error."))?;
    let (anchoring, consistency) = match query.anchor_size {
        None => ("unanchored", None),
        Some(anchor_size) => {
            let prior_size = u64::try_from(anchor_size)
                .map_err(|_| err(StatusCode::UNPROCESSABLE_ENTITY, "anchor_size must be >= 0"))?;
            if prior_size > size {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "anchor_size exceeds the latest checkpoint size",
                ));
            }
            let origin = origin
                .map(|Extension(o)| o)
                .unwrap_or(RateLimitOrigin::Local);
            let envelope =
                monitor_consistency(pool, origin, &query.shard_id, prior_size, size).await?;
            ("consistency-proof", Some(envelope))
        }
    };

    Ok(Json(LatestCheckpointResponse {
        checkpoint: CheckpointSummary::from(row),
        anchoring,
        witness,
        consistency,
    }))
}
