// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /ingest/records/hash/{hash}/inclusion` — a committed record's signed
//! snapshot inclusion path (ADR-0045 step 4).
//!
//! The replacement ADR-0045 names for the retired Groth16 `zk_bundle`
//! route: the record's BLAKE3 snapshot-tree path (ADR-0048 step 4) under the
//! newest checkpoint that covers it, with that checkpoint's signed fields and
//! SLH-DSA signature. A caller verifies it offline with
//! `olympus_crypto::checkpoint_v6::verify_record` under a checkpoint key it
//! pinned; `serverReportsValid` is only a fast-path hint.
//!
//! The body is the same witness `GET /monitor/proof/{content_hash}` serves,
//! built by the same loader, so the two routes cannot drift. This route is
//! the record-scoped name: the retired `zk_bundle` route's 410 points here.
//! The Monitor route stays for monitors.
//!
//! Auth matches `/monitor/proof/{content_hash}`: none beyond the rate limit.
//! The witness carries no more than that public route already serves.

use axum::{
    extract::{Path, State},
    Json,
};

use super::ApiError;
use crate::api::middleware::auth::RateLimit;
use crate::api::monitor::{load_existence_witness, MonitorProofResponse};
use crate::state::AppState;

pub(super) async fn get_record_inclusion(
    State(state): State<AppState>,
    _rl: RateLimit,
    Path(hash): Path<String>,
) -> Result<Json<MonitorProofResponse>, ApiError> {
    load_existence_witness(&state, &hash).await.map(Json)
}
