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
use olympus_crypto::trust_list::TrustRole;

use crate::anchoring::{self, own_checkpoint};
use crate::api::ingest::sanitize_shard;
use crate::api::ingest::snapshot_evidence::fetch_record_identity_row;
use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::api::trusted_issuers::issuers_for_role;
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
    /// The `own_checkpoints.id` this proof is anchored to.
    pub checkpoint_id: String,
    /// The signed shard-subtree root the proof verifies against — NOT
    /// `proof`'s own embedded `root_hash` (the tree's global root).
    pub blake3_smt_root: String,
    pub ledger_root: String,
    pub tree_size: i64,
    pub signature_r8x: String,
    pub signature_r8y: String,
    pub signature_s: String,
    /// Whether this server's own trusted-issuer set verifies the attestation
    /// signature AND the proof folds to the attested shard root. A monitor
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

    let checkpoint = own_checkpoint::latest_smt_attestation_for_shard(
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
            "No BLAKE3 SMT root attestation exists yet for this shard — the checkpoint \
             producer hasn't signed a root covering it. See GET /monitor/proof/{content_hash} \
             for the Poseidon witness in the meantime.",
        )
    })?;

    // `latest_smt_attestation_for_shard`'s WHERE clause requires all four of
    // these to be non-NULL, so this is unreachable in practice — fail closed
    // with a clear 500 rather than panic if that invariant is ever violated.
    let (Some(blake3_smt_root), Some(sig_r8x), Some(sig_r8y), Some(sig_s)) = (
        checkpoint.blake3_smt_root.as_deref(),
        checkpoint.blake3_smt_sig_r8x.as_deref(),
        checkpoint.blake3_smt_sig_r8y.as_deref(),
        checkpoint.blake3_smt_sig_s.as_deref(),
    ) else {
        tracing::error!(
            "monitor: get_blake3_proof: checkpoint {} matched the attestation query but is \
             missing an attestation field",
            checkpoint.id
        );
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Checkpoint attestation is unexpectedly incomplete.",
        ));
    };

    let shard_root_bytes = hex_to_bytes32(blake3_smt_root)?;
    let proof_folds_to_shard_root = match &proof {
        Proof::Existence(p) => {
            verify_existence_proof_against_shard_root(p, &identity.shard_id, &shard_root_bytes)
        }
        Proof::NonExistence(p) => {
            verify_nonexistence_proof_against_shard_root(p, &identity.shard_id, &shard_root_bytes)
        }
    };

    // Same trust-anchor policy as `monitor::proof`: every CheckpointAuthority-
    // role trusted issuer, window-checked at the checkpoint's own timestamp.
    let attestation_signature_valid = !state.bjj_trusted_issuers.is_empty()
        && issuers_for_role(&state.bjj_trusted_issuers, TrustRole::CheckpointAuthority)
            .filter(|issuer| issuer.covers(checkpoint.checkpoint_timestamp))
            .any(|issuer| {
                own_checkpoint::verify_smt_root_attestation(
                    &identity.shard_id,
                    &checkpoint.ledger_root,
                    checkpoint.tree_size,
                    blake3_smt_root,
                    &issuer.pubkey,
                    (sig_r8x, sig_r8y, sig_s),
                )
                .is_ok()
            });

    Ok(Json(MonitorBlake3ProofResponse {
        content_hash,
        shard_id: identity.shard_id,
        proof,
        checkpoint_id: checkpoint.id.to_string(),
        blake3_smt_root: blake3_smt_root.to_owned(),
        ledger_root: checkpoint.ledger_root,
        tree_size: checkpoint.tree_size,
        signature_r8x: sig_r8x.to_owned(),
        signature_r8y: sig_r8y.to_owned(),
        signature_s: sig_s.to_owned(),
        server_reports_valid: proof_folds_to_shard_root && attestation_signature_valid,
    }))
}

// ── Anchored non-existence (absence) proofs ─────────────────────────────────
//
// The retired `non_existence` Groth16 circuit (OLY-H2, removed by ADR-0045)
// took a caller-supplied root, so its proof said only "absent from a tree the
// prover chose". Absence is an authenticated claim only when the root it is proved
// against is signed. This route is that path for the BLAKE3 CD-HS-ST tree: the
// caller never supplies a root. The handler loads the shard's latest
// `SmtRootAttestation`, refuses unless the attestation verifies under a trusted
// `CheckpointAuthority` key, and then refuses again unless the generated proof
// folds to that attested shard root.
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
    /// The `own_checkpoints.id` whose signed root this absence is relative to.
    pub checkpoint_id: String,
    /// The signed shard-subtree root the proof folds to — never `proof`'s own
    /// embedded `root_hash` (the tree's global root).
    pub blake3_smt_root: String,
    pub ledger_root: String,
    pub tree_size: i64,
    pub signature_r8x: String,
    pub signature_r8y: String,
    pub signature_s: String,
}

#[derive(Debug, PartialEq, Eq)]
enum UnsignedRootError {
    MissingRoot,
    MissingSignature,
}

impl UnsignedRootError {
    fn detail(&self) -> &'static str {
        match self {
            Self::MissingRoot => {
                "The shard's latest checkpoint carries no BLAKE3 SMT root attestation; \
                 absence is not servable without a signed root."
            }
            Self::MissingSignature => {
                "The shard's latest checkpoint carries an SMT root but not a complete \
                 BJJ signature over it; an unsigned root is not an absence claim."
            }
        }
    }
}

/// Fail-closed gate over the four attestation fields. A root without a complete
/// signature is not a signed root, and this is the only place absence serving
/// is allowed to learn that.
fn require_signed_root(
    root_hex: Option<&str>,
    sig_r8x: Option<&str>,
    sig_r8y: Option<&str>,
    sig_s: Option<&str>,
) -> Result<(), UnsignedRootError> {
    if root_hex.is_none_or(str::is_empty) {
        return Err(UnsignedRootError::MissingRoot);
    }
    let present = |value: Option<&str>| value.is_some_and(|v| !v.is_empty());
    if !(present(sig_r8x) && present(sig_r8y) && present(sig_s)) {
        return Err(UnsignedRootError::MissingSignature);
    }
    Ok(())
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

    let checkpoint = own_checkpoint::latest_smt_attestation_for_shard(
        pool,
        anchoring::CHECKPOINT_SCOPE_SHARD,
        &query.shard_id,
    )
    .await
    .map_err(|e| {
        tracing::error!("monitor: get_blake3_absence_proof: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
    })?
    .ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "No signed BLAKE3 SMT root attestation exists yet for this shard; \
             absence is not servable without a signed root.",
        )
    })?;

    require_signed_root(
        checkpoint.blake3_smt_root.as_deref(),
        checkpoint.blake3_smt_sig_r8x.as_deref(),
        checkpoint.blake3_smt_sig_r8y.as_deref(),
        checkpoint.blake3_smt_sig_s.as_deref(),
    )
    .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e.detail()))?;

    // `latest_smt_attestation_for_shard` already filters on all four columns,
    // but copy them out here so the borrow of `checkpoint` ends before its
    // fields are moved into the response.
    let blake3_smt_root = checkpoint
        .blake3_smt_root
        .clone()
        .expect("require_signed_root checked root presence");
    let sig_r8x = checkpoint
        .blake3_smt_sig_r8x
        .clone()
        .expect("require_signed_root checked signature presence");
    let sig_r8y = checkpoint
        .blake3_smt_sig_r8y
        .clone()
        .expect("require_signed_root checked signature presence");
    let sig_s = checkpoint
        .blake3_smt_sig_s
        .clone()
        .expect("require_signed_root checked signature presence");

    let shard_root_bytes = hex_to_bytes32(&blake3_smt_root)?;

    // Same trust-anchor policy as the membership route: every
    // CheckpointAuthority-role trusted issuer, window-checked at the
    // checkpoint's own timestamp. Unlike membership, an unverifiable
    // attestation is fatal here — there is no honest absence to serve without
    // a root a third party can authenticate.
    let attestation_signature_valid = !state.bjj_trusted_issuers.is_empty()
        && issuers_for_role(&state.bjj_trusted_issuers, TrustRole::CheckpointAuthority)
            .filter(|issuer| issuer.covers(checkpoint.checkpoint_timestamp))
            .any(|issuer| {
                own_checkpoint::verify_smt_root_attestation(
                    &query.shard_id,
                    &checkpoint.ledger_root,
                    checkpoint.tree_size,
                    &blake3_smt_root,
                    &issuer.pubkey,
                    (&sig_r8x, &sig_r8y, &sig_s),
                )
                .is_ok()
            });
    if !attestation_signature_valid {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "The shard's SMT root attestation is not signed by a trusted \
             CheckpointAuthority key; refusing to serve absence against it.",
        ));
    }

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
        checkpoint_id: checkpoint.id.to_string(),
        blake3_smt_root,
        ledger_root: checkpoint.ledger_root,
        tree_size: checkpoint.tree_size,
        signature_r8x: sig_r8x,
        signature_r8y: sig_r8y,
        signature_s: sig_s,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsigned_root_is_rejected() {
        // A root with no signature at all is the case this endpoint exists to
        // refuse: an absence claim about a root nobody signed.
        assert_eq!(
            require_signed_root(Some("aa"), None, None, None),
            Err(UnsignedRootError::MissingSignature)
        );
    }

    #[test]
    fn a_partially_signed_root_is_rejected() {
        assert_eq!(
            require_signed_root(Some("aa"), Some("1"), Some("2"), None),
            Err(UnsignedRootError::MissingSignature)
        );
        assert_eq!(
            require_signed_root(Some("aa"), None, Some("2"), Some("3")),
            Err(UnsignedRootError::MissingSignature)
        );
        assert_eq!(
            require_signed_root(Some("aa"), Some(""), Some("2"), Some("3")),
            Err(UnsignedRootError::MissingSignature)
        );
    }

    #[test]
    fn a_root_that_is_absent_or_empty_is_rejected() {
        assert_eq!(
            require_signed_root(None, Some("1"), Some("2"), Some("3")),
            Err(UnsignedRootError::MissingRoot)
        );
        assert_eq!(
            require_signed_root(Some(""), Some("1"), Some("2"), Some("3")),
            Err(UnsignedRootError::MissingRoot)
        );
    }

    #[test]
    fn a_complete_attestation_passes_the_gate() {
        assert_eq!(
            require_signed_root(Some("aa"), Some("1"), Some("2"), Some("3")),
            Ok(())
        );
    }

    #[test]
    fn invalid_record_components_are_refused() {
        assert!(valid_record_component("contract", 128));
        assert!(!valid_record_component("   ", 128));
        assert!(!valid_record_component("a\nb", 128));
    }
}
