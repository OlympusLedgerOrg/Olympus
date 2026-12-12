// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /monitor/proof/blake3/{content_hash}` — ADR-0044 follow-up: serves a
//! BLAKE3 CD-HS-ST parser-bound SMT membership proof against the shard's
//! signed `SmtRootAttestation`, closing the gap `monitor::proof` (the
//! Poseidon witness endpoint) explicitly left open — "nothing signs the
//! BLAKE3 tree's root" is no longer true as of ADR-0044, and
//! `PersistentSmt::prove` finally has a production caller.
//!
//! Serves the proof against the shard's **subtree** root
//! (`PersistentSmt::shard_subtree_root`), the root `SmtRootAttestation`
//! actually signs — not the tree's global 256-depth root `prove()`'s own
//! `root_hash` field carries. `server_reports_valid` is therefore computed
//! via `olympus_crypto::smt::verify_*_proof_against_shard_root`, which folds
//! only the leaf-side 192 siblings, not the full-depth verifiers
//! `monitor::proof` module doc still correctly uses for the Poseidon tree.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use olympus_crypto::smt::{
    verify_existence_proof_against_shard_root, verify_nonexistence_proof_against_shard_root, Proof,
};

use crate::anchoring::{self, own_checkpoint};
use crate::api::ingest::sanitize_shard;
use crate::api::ingest::snapshot_evidence::fetch_record_identity_row;
use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::smt::{PersistentSmt, PgBackend};
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

fn hex_to_bytes32(h: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(h).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored blake3_smt_root is not valid hex.",
        )
    })?;
    bytes.try_into().map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored blake3_smt_root is not 32 bytes.",
        )
    })
}

/// The raw evidence for one committed record's BLAKE3 SMT membership, ready
/// for fully offline verification against
/// `olympus_crypto::smt::verify_proof_against_shard_root` — a caller needs
/// nothing else from this server. `proof` is the *full* 256-sibling proof as
/// produced by `PersistentSmt::prove` (untruncated — truncation to the
/// shard-scoped 192 siblings happens at verify time, not here, so this stays
/// self-describing and directly reusable for other purposes).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorBlake3ProofResponse {
    pub content_hash: String,
    pub shard_id: String,
    pub proof: Proof,
    /// `"existence"` or `"non_existence"`, named in the body (Slice 4 M1):
    /// a non-existence proof on this membership door is never reported
    /// valid — absence is the authenticated route's claim, against its
    /// own signed root.
    pub proof_kind: &'static str,
    /// Tree size of the checkpoint whose signed root this proof folds to,
    /// as a decimal string (the checkpoint evidence carries it too; named
    /// at the top level so the proof's root is never anonymous).
    pub checkpoint_tree_size: String,
    /// `"unanchored"` — see `MonitorProofResponse::anchoring`.
    pub anchoring: &'static str,
    /// The `own_checkpoints.id` this proof is anchored to.
    pub checkpoint_id: String,
    /// The signed shard-subtree root the proof verifies against — NOT
    /// `proof`'s own embedded `root_hash` (the tree's global root).
    pub blake3_smt_root: String,
    /// The checkpoint whose SLH-DSA signature covers `blake3_smt_root`
    /// (through its `OLY:SMT:ROOT:V2` digest).
    pub checkpoint: own_checkpoint::CheckpointEvidence,
    /// Whether the checkpoint signature verifies under this node's pinned (or
    /// own) checkpoint key AND the proof folds to the signed shard root. A monitor
    /// should not need to trust this field — it can and should recompute it
    /// — but it lets a client fast-path the common case.
    pub server_reports_valid: bool,
}

pub(super) async fn get_blake3_proof(
    State(state): State<AppState>,
    _rl: RateLimit,
    Path(content_hash): Path<String>,
) -> Result<Json<MonitorBlake3ProofResponse>, ApiError> {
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

    let identity = fetch_record_identity_row(pool, &content_hash)
        .await
        .map_err(|e| {
            tracing::error!("monitor: get_blake3_proof: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "content_hash is not present in the ledger.",
            )
        })?;

    // Reject a negative version rather than coercing it — a data-integrity
    // impossibility (ingest already refuses these, `parser_smt.rs`), not a
    // client error, so this is a 500 rather than a 422.
    let version_u64 = u64::try_from(identity.version).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored record has a negative version; cannot address the parser-SMT tree.",
        )
    })?;
    let rk = olympus_crypto::record_key(&identity.record_type, &identity.record_id, version_u64);
    let key = olympus_crypto::smt::shard_record_key(&identity.shard_id, &rk);

    let tree = PersistentSmt::open_deferred(PgBackend::new(pool.clone()));
    let proof = tree.prove(&key).await.map_err(|e| {
        tracing::error!("monitor: get_blake3_proof: prove failed: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to build the SMT membership proof.",
        )
    })?;

    // Verified-only (Phase 3 PR-6): a planted unverifiable row cannot
    // shadow the signed checkpoint this proof folds to.
    let checkpoint = own_checkpoint::latest_verified_for_shard(
        pool,
        anchoring::CHECKPOINT_SCOPE_SHARD,
        &identity.shard_id,
    )
    .await
    .map_err(|e| {
        tracing::error!("monitor: get_blake3_proof: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
    })?
    .ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "No checkpoint has signed a BLAKE3 SMT root for this shard yet; retry after \
             the next checkpoint.",
        )
    })?;

    let shard_root_bytes = hex_to_bytes32(&checkpoint.blake3_smt_root)?;
    let proof_folds_to_shard_root = match &proof {
        Proof::Existence(p) => {
            verify_existence_proof_against_shard_root(p, &identity.shard_id, &shard_root_bytes)
        }
        Proof::NonExistence(p) => {
            verify_nonexistence_proof_against_shard_root(p, &identity.shard_id, &shard_root_bytes)
        }
    };
    let checkpoint_valid = checkpoint.verify_own().is_ok();
    let proof_kind = match &proof {
        Proof::Existence(_) => "existence",
        Proof::NonExistence(_) => "non_existence",
    };

    Ok(Json(MonitorBlake3ProofResponse {
        content_hash,
        shard_id: identity.shard_id,
        proof,
        proof_kind,
        checkpoint_tree_size: checkpoint.tree_size.to_string(),
        anchoring: "unanchored",
        checkpoint_id: checkpoint.id.to_string(),
        blake3_smt_root: checkpoint.blake3_smt_root.clone(),
        checkpoint: checkpoint.evidence(),
        // Slice 4 M1: a non-existence proof folding to the signed root
        // proves absence, not membership — never report it valid here.
        server_reports_valid: proof_kind == "existence"
            && proof_folds_to_shard_root
            && checkpoint_valid,
    }))
}

// ── Anchored non-existence (absence) proofs ─────────────────────────────────
//
// The retired `non_existence` Groth16 circuit (OLY-H2, removed by ADR-0045)
// took a caller-supplied root, so its proof said only "absent from a tree the
// prover chose". Absence is an authenticated claim only when the root it is proved
// against is signed. This route is that path for the BLAKE3 CD-HS-ST tree: the
// caller never supplies a root. The handler loads the shard's latest
// checkpoint, refuses unless its SLH-DSA signature verifies under this node's
// pinned (or own) checkpoint key, and then refuses again unless the generated
// proof folds to the shard root that signature covers.
//
// A 200 response therefore means all three hold at once. There is deliberately
// no "proof served but unverified" state.
//
// Unlike the membership route, this one requires `read`/`verify`/`admin` and is
// deliberately excluded from the Tor `public_router`: the input is a
// caller-chosen `(shard, type, id, version)` and the status distinguishes
// present from absent, so an anonymous listener would be an existence oracle
// for record IDs.

#[derive(Deserialize)]
pub struct Blake3AbsenceQuery {
    pub shard_id: String,
    pub record_type: String,
    pub record_id: String,
    #[serde(default)]
    pub version: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorBlake3AbsenceResponse {
    pub shard_id: String,
    pub record_type: String,
    pub record_id: String,
    pub version: u64,
    pub proof: Proof,
    /// Always `"non_existence"` on this route, named so the claim's kind
    /// travels with the body.
    pub proof_kind: &'static str,
    /// Tree size of the checkpoint whose signed root this absence folds to.
    pub checkpoint_tree_size: String,
    /// `"unanchored"` — see `MonitorProofResponse::anchoring`.
    pub anchoring: &'static str,
    /// The `own_checkpoints.id` whose signed root this absence is relative to.
    pub checkpoint_id: String,
    /// The signed shard-subtree root the proof folds to — never `proof`'s own
    /// embedded `root_hash` (the tree's global root).
    pub blake3_smt_root: String,
    /// The checkpoint whose SLH-DSA signature covers `blake3_smt_root`.
    pub checkpoint: own_checkpoint::CheckpointEvidence,
}

fn valid_record_component(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

pub(super) async fn get_blake3_absence_proof(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Query(query): Query<Blake3AbsenceQuery>,
) -> Result<Json<MonitorBlake3AbsenceResponse>, ApiError> {
    if !auth.has_scope("read") && !auth.has_scope("verify") && !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope: one of 'read', 'verify', or 'admin'",
        ));
    }
    if !sanitize_shard(&query.shard_id) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid shard_id."));
    }
    if !valid_record_component(&query.record_type, 128) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "record_type must be 1..=128 bytes and contain no control characters.",
        ));
    }
    if !valid_record_component(&query.record_id, 256) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "record_id must be 1..=256 bytes and contain no control characters.",
        ));
    }

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let checkpoint =
        own_checkpoint::latest_for_shard(pool, anchoring::CHECKPOINT_SCOPE_SHARD, &query.shard_id)
            .await
            .map_err(|e| {
                // A latest row that cannot be read is refused like one whose
                // signature fails: never a fallback to an older root.
                if e.starts_with(own_checkpoint::MALFORMED_ROW_REASON) {
                    tracing::warn!("monitor: get_blake3_absence_proof: {e}");
                    return err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "The shard's latest checkpoint row is malformed; refusing to \
                         serve absence against it.",
                    );
                }
                tracing::error!("monitor: get_blake3_absence_proof: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
            })?
            .ok_or_else(|| {
                err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "No checkpoint has signed a BLAKE3 SMT root for this shard yet; \
             absence is not servable without a signed root.",
                )
            })?;
    // Unlike membership, an unverifiable checkpoint is fatal here: there is
    // no honest absence to serve without a root a third party can authenticate.
    if let Err(e) = checkpoint.verify_own() {
        tracing::warn!("monitor: get_blake3_absence_proof: {e}");
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "The shard's latest checkpoint signature does not verify under a pinned \
             checkpoint key; refusing to serve absence against it.",
        ));
    }
    let shard_root_bytes = hex_to_bytes32(&checkpoint.blake3_smt_root)?;

    let record_key =
        olympus_crypto::record_key(&query.record_type, &query.record_id, query.version);
    let key = olympus_crypto::smt::shard_record_key(&query.shard_id, &record_key);

    let tree = PersistentSmt::open_deferred(PgBackend::new(pool.clone()));
    let proof = tree.prove(&key).await.map_err(|e| {
        tracing::error!("monitor: get_blake3_absence_proof: prove failed: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to build the SMT absence proof.",
        )
    })?;

    let folds_to_signed_root = match &proof {
        Proof::Existence(_) => {
            return Err(err(
                StatusCode::CONFLICT,
                "The record is present in the signed tree; use the membership \
                 proof endpoint instead.",
            ))
        }
        Proof::NonExistence(absence) => verify_nonexistence_proof_against_shard_root(
            absence,
            &query.shard_id,
            &shard_root_bytes,
        ),
    };
    if !folds_to_signed_root {
        return Err(err(
            StatusCode::CONFLICT,
            "The latest signed checkpoint does not cover the current tree state, \
             so the absence proof does not fold to its root; retry after the next \
             checkpoint.",
        ));
    }

    Ok(Json(MonitorBlake3AbsenceResponse {
        shard_id: query.shard_id,
        record_type: query.record_type,
        record_id: query.record_id,
        version: query.version,
        proof,
        proof_kind: "non_existence",
        checkpoint_tree_size: checkpoint.tree_size.to_string(),
        anchoring: "unanchored",
        checkpoint_id: checkpoint.id.to_string(),
        blake3_smt_root: checkpoint.blake3_smt_root.clone(),
        checkpoint: checkpoint.evidence(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_record_components_are_refused() {
        assert!(valid_record_component("contract", 128));
        assert!(!valid_record_component("   ", 128));
        assert!(!valid_record_component("a\nb", 128));
    }
}
