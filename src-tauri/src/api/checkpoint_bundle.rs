//! Admin-gated `GET /api/admin/checkpoints/{id}/bundle` — emit the
//! checkpoint bundle JSON documented in `docs/checkpoint-bundle-schema.md`
//! and referenced by `docs/court-evidence.md` §3.
//!
//! Red-team C1 closure: the documented `node verify.js verify-checkpoint
//! --bundle <bundle.json>` command had no producer. This route reads the
//! `own_checkpoints` row by id, validates its pinned historical signing key and
//! signatures, and returns a v5 bundle with an append-consistency witness and
//! a BLAKE3 CD-HS-ST SMT root attestation (ADR-0044).
//!
//! All cryptographic fields the JS verifier hashes/signs are returned as
//! strings (decimal Fr or lowercase hex). Numeric fields the cryptography
//! commits to are NEVER serialised as JSON numbers — IEEE-754 would
//! round-trip ledger_root or tree_size incorrectly through JS BigInt.
//!
//! The handler runs three private steps, each with one job:
//! [`authorize_checkpoint_bundle_request`] (pool availability, then the admin
//! gate), [`load_checkpoint_bundle`] (fetch the row and reject one that is not
//! exportable), and [`assemble_checkpoint_bundle`] (verify every signed layer,
//! then emit the bundle). The split repeats no check, drops none, and keeps the
//! original order, status codes and messages — a rejection happens for exactly
//! the same inputs as before.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use uuid::Uuid;

use crate::anchoring::own_checkpoint::OwnCheckpointRow;
use crate::state::AppState;
use crate::zk::proof::fr_to_decimal;
use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

// ── Response schema (v3) ──────────────────────────────────────────────────────
//
// Mirrors `docs/checkpoint-bundle-schema.md`. Field names are
// stable wire format — renaming any of them is a schema bump.

#[derive(Serialize)]
pub struct CheckpointBundle {
    pub schema: &'static str,
    pub checkpoint: CheckpointFields,
    pub bjj_eddsa_poseidon: BjjEddsa,
    pub append_transition: AppendTransitionBlock,
    pub smt_root_attestation: SmtRootAttestationBlock,
    pub ed25519: Ed25519Block,
    pub anchor_hash: AnchorHashBlock,
    pub pq_signature: crate::anchoring::checkpoint_pq::CheckpointPqWire,
}

#[derive(Serialize)]
pub struct AppendTransitionBlock {
    pub scheme: &'static str,
    pub previous_root_hex: String,
    pub current_root: String,
    pub previous_tree_size: String,
    pub current_tree_size: String,
    pub appended_leaf_hex: String,
    pub path: serde_json::Value,
    pub signature: BjjSig,
    pub message: String,
    pub message_doc: &'static str,
}

/// ADR-0044: the BJJ-signed attestation of the shard's BLAKE3 CD-HS-ST SMT
/// subtree root at this checkpoint's `(ledger_root, tree_size)`.
#[derive(Serialize)]
pub struct SmtRootAttestationBlock {
    pub scheme: &'static str,
    pub blake3_smt_root_hex: String,
    pub signature: BjjSig,
    pub message: String,
    pub message_doc: &'static str,
}

#[derive(Serialize)]
pub struct CheckpointFields {
    pub id: Uuid,
    pub format_version: String,
    pub checkpoint_scope: String,
    pub shard_id: String,
    pub ledger_root: String,
    pub tree_size: String,
    pub checkpoint_timestamp: String,
    pub authority_pubkey_hash: String,
}

#[derive(Serialize)]
pub struct BjjEddsa {
    pub scheme: &'static str,
    pub pubkey: BjjPubkey,
    pub signature: BjjSig,
    pub message: String,
    pub message_doc: &'static str,
}

#[derive(Serialize)]
pub struct BjjPubkey {
    pub x: String,
    pub y: String,
}

#[derive(Serialize)]
pub struct BjjSig {
    pub r8x: String,
    pub r8y: String,
    pub s: String,
}

#[derive(Serialize)]
pub struct Ed25519Block {
    pub scheme: &'static str,
    pub pubkey_hex: String,
    pub signature_hex: String,
    pub message_hex: String,
    pub message_doc: &'static str,
}

#[derive(Serialize)]
pub struct AnchorHashBlock {
    pub algorithm: &'static str,
    pub domain: &'static str,
    pub value_hex: String,
    pub recompute_doc: &'static str,
}

// ── Handler ───────────────────────────────────────────────────────────────────

async fn get_checkpoint_bundle(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<CheckpointBundle>, ApiError> {
    let pool = authorize_checkpoint_bundle_request(&state, &headers).await?;
    let loaded = load_checkpoint_bundle(pool, id).await?;
    Ok(Json(assemble_checkpoint_bundle(loaded)?))
}

// ── Step 1: authorization ─────────────────────────────────────────────────────

/// Pool availability (`503`) then the admin gate.
///
/// The pool check stays first: a node without a database must answer `503`
/// without examining any credential.
async fn authorize_checkpoint_bundle_request<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<&'a sqlx::PgPool, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    crate::api::middleware::auth::require_admin_auth(headers, pool, &state.bjj_trusted_issuers)
        .await?;

    Ok(pool)
}

// ── Step 2: load and row-shape checks ─────────────────────────────────────────

/// A row that passed every "is this exportable at all?" check, together with
/// owned copies of the columns the assembly step consumes.
///
/// The copies exist because the signed columns are `Option<String>`: the checks
/// in [`load_checkpoint_bundle`] prove they are present, and assembly must not
/// re-unwrap them (which would duplicate those rejection paths) or silently
/// skip them.
struct LoadedCheckpoint {
    row: OwnCheckpointRow,
    pk: BabyJubJubPubKey,
    checkpoint_scope: String,
    shard_id: String,
    authority_hash: String,
    signature_r8x: String,
    signature_r8y: String,
    signature_s: String,
    ed25519_pubkey_hex: String,
    ed25519_signature_hex: String,
}

async fn load_checkpoint_bundle(
    pool: &sqlx::PgPool,
    id: Uuid,
) -> Result<LoadedCheckpoint, ApiError> {
    let row = crate::anchoring::own_checkpoint::fetch_by_id(pool, id)
        .await
        .map_err(|e| {
            tracing::error!("checkpoint bundle: fetch_by_id {id}: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Checkpoint not found."))?;

    // Reject if any required signed-field is missing — court bundle
    // semantics require every layer; a partial bundle would silently
    // fail one of the JS verifier's four checks.
    let (Some(authority_hash), Some(r8x), Some(r8y), Some(s), Some(ed_pk), Some(ed_sig)) = (
        row.authority_pubkey_hash.as_deref(),
        row.sig_r8x.as_deref(),
        row.sig_r8y.as_deref(),
        row.sig_s.as_deref(),
        row.ed25519_pubkey_hex.as_deref(),
        row.ed25519_signature_hex.as_deref(),
    ) else {
        return Err(err(
            StatusCode::CONFLICT,
            "Checkpoint is incomplete (missing BJJ or Ed25519 signature). \
             Bundles require both signature layers; this row was emitted \
             before OLYMPUS_INGEST_SIGNING_KEY / BJJ authority key was \
             configured.",
        ));
    };

    let (Some(checkpoint_scope), Some(shard_id)) =
        (row.checkpoint_scope.as_deref(), row.shard_id.as_deref())
    else {
        return Err(err(
            StatusCode::CONFLICT,
            "Legacy checkpoint has no authenticated shard scope and cannot be exported as a v3 bundle.",
        ));
    };
    if row.format_version != i16::from(crate::anchoring::CHECKPOINT_FORMAT_VERSION)
        || checkpoint_scope != crate::anchoring::CHECKPOINT_SCOPE_SHARD
    {
        return Err(err(
            StatusCode::CONFLICT,
            "Only explicitly shard-scoped checkpoint format v2 rows can be exported.",
        ));
    }

    // Use the public key pinned on this immutable checkpoint, not the node's
    // current authority key. Historical evidence must remain exportable after
    // a legitimate key rotation.
    let (Some(pk_x), Some(pk_y)) = (
        row.authority_pubkey_x.as_deref(),
        row.authority_pubkey_y.as_deref(),
    ) else {
        return Err(err(
            StatusCode::CONFLICT,
            "Checkpoint predates persisted signing-key coordinates and cannot be exported without historical key metadata.",
        ));
    };
    let pk = BabyJubJubPubKey {
        x: crate::zk::proof::parse_fr(pk_x).map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored authority pubkey x is invalid.",
            )
        })?,
        y: crate::zk::proof::parse_fr(pk_y).map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored authority pubkey y is invalid.",
            )
        })?,
    };
    crate::zk::witness::baby_jubjub::validate_pubkey_subgroup(&pk).map_err(|_| {
        err(
            StatusCode::CONFLICT,
            "Stored authority public key is not in the BabyJubJub prime-order subgroup.",
        )
    })?;
    let recomputed_hash = bjj_pubkey_hash_decimal(&pk).map_err(|e| {
        tracing::error!("checkpoint bundle: poseidon(pk) failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Pubkey hash failed.")
    })?;
    if recomputed_hash != authority_hash {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored authority_pubkey_hash does not match the checkpoint's pinned signing public key.",
        ));
    }

    let checkpoint_scope = checkpoint_scope.to_owned();
    let shard_id = shard_id.to_owned();
    let authority_hash = authority_hash.to_owned();
    let signature_r8x = r8x.to_owned();
    let signature_r8y = r8y.to_owned();
    let signature_s = s.to_owned();
    let ed25519_pubkey_hex = ed_pk.to_owned();
    let ed25519_signature_hex = ed_sig.to_owned();

    Ok(LoadedCheckpoint {
        row,
        pk,
        checkpoint_scope,
        shard_id,
        authority_hash,
        signature_r8x,
        signature_r8y,
        signature_s,
        ed25519_pubkey_hex,
        ed25519_signature_hex,
    })
}

// ── Step 3: verify every signed layer, then emit the bundle ───────────────────

fn assemble_checkpoint_bundle(loaded: LoadedCheckpoint) -> Result<CheckpointBundle, ApiError> {
    let LoadedCheckpoint {
        row,
        pk,
        checkpoint_scope,
        shard_id,
        authority_hash,
        signature_r8x: r8x,
        signature_r8y: r8y,
        signature_s: s,
        ed25519_pubkey_hex: ed_pk,
        ed25519_signature_hex: ed_sig,
    } = loaded;

    let (
        Some(previous_root),
        Some(appended_leaf),
        Some(transition_path),
        Some(transition_r8x),
        Some(transition_r8y),
        Some(transition_s),
    ) = (
        row.transition_original_root.as_deref(),
        row.transition_leaf.as_deref(),
        row.transition_path.as_ref(),
        row.transition_sig_r8x.as_deref(),
        row.transition_sig_r8y.as_deref(),
        row.transition_sig_s.as_deref(),
    )
    else {
        return Err(err(
            StatusCode::CONFLICT,
            "Checkpoint lacks a complete signed append-consistency witness.",
        ));
    };
    let transition_message = crate::anchoring::own_checkpoint::verify_append_transition(
        previous_root,
        appended_leaf,
        transition_path,
        &row.ledger_root,
        row.tree_size,
        &pk,
        (transition_r8x, transition_r8y, transition_s),
    )
    .map_err(|e| {
        tracing::error!("checkpoint bundle: invalid append transition: {e}");
        err(
            StatusCode::CONFLICT,
            "Checkpoint append-consistency witness is invalid.",
        )
    })?;

    let (
        Some(blake3_smt_root),
        Some(blake3_smt_sig_r8x),
        Some(blake3_smt_sig_r8y),
        Some(blake3_smt_sig_s),
    ) = (
        row.blake3_smt_root.as_deref(),
        row.blake3_smt_sig_r8x.as_deref(),
        row.blake3_smt_sig_r8y.as_deref(),
        row.blake3_smt_sig_s.as_deref(),
    )
    else {
        return Err(err(
            StatusCode::CONFLICT,
            "Checkpoint lacks a complete signed BLAKE3 SMT root attestation.",
        ));
    };

    let ledger_root_fr = crate::zk::proof::parse_fr(&row.ledger_root).map_err(|e| {
        tracing::error!("checkpoint bundle: stored ledger root is invalid: {e}");
        err(
            StatusCode::CONFLICT,
            "Stored ledger root is not canonical decimal Fr.",
        )
    })?;
    if fr_to_decimal(&ledger_root_fr) != row.ledger_root {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored ledger root is not canonical decimal Fr.",
        ));
    }
    let ledger_root_hex = crate::zk::chunk::fr_to_hex(ledger_root_fr);
    let smt_root_message = crate::anchoring::own_checkpoint::verify_smt_root_attestation(
        &shard_id,
        &ledger_root_hex,
        row.tree_size,
        blake3_smt_root,
        &pk,
        (blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s),
    )
    .map_err(|e| {
        tracing::error!("checkpoint bundle: invalid SMT root attestation: {e}");
        err(
            StatusCode::CONFLICT,
            "Checkpoint BLAKE3 SMT root attestation is invalid.",
        )
    })?;
    let authority_hash_fr = crate::zk::proof::parse_fr(&authority_hash).map_err(|e| {
        tracing::error!("checkpoint bundle: stored authority hash is invalid: {e}");
        err(
            StatusCode::CONFLICT,
            "Stored authority hash is not canonical decimal Fr.",
        )
    })?;
    let signed_message = crate::anchoring::checkpoint_signing_message_v2(
        &checkpoint_scope,
        &shard_id,
        &ledger_root_fr,
        row.tree_size,
        row.checkpoint_timestamp,
        &authority_hash_fr,
    );
    let parse_checkpoint_sig = |name: &str, value: &str| {
        let parsed = crate::zk::proof::parse_fr(value).map_err(|_| {
            err(
                StatusCode::CONFLICT,
                &format!("Stored checkpoint signature {name} is invalid."),
            )
        })?;
        if fr_to_decimal(&parsed) != value {
            return Err(err(
                StatusCode::CONFLICT,
                &format!("Stored checkpoint signature {name} is not canonical decimal."),
            ));
        }
        Ok(parsed)
    };
    let checkpoint_signature = crate::zk::witness::baby_jubjub::BabyJubJubSignature {
        r8x: parse_checkpoint_sig("r8x", &r8x)?,
        r8y: parse_checkpoint_sig("r8y", &r8y)?,
        s: parse_checkpoint_sig("s", &s)?,
    };
    if !crate::zk::witness::baby_jubjub::verify_signature(
        &pk,
        &checkpoint_signature,
        signed_message,
    ) {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored checkpoint BJJ signature does not verify under its pinned authority key.",
        ));
    }
    let recomputed_anchor_hash = crate::anchoring::checkpoint_anchor_hash_v2(
        &checkpoint_scope,
        &shard_id,
        &row.ledger_root,
        row.tree_size,
        row.checkpoint_timestamp,
        &authority_hash,
        Some(r8x.as_str()),
        Some(r8y.as_str()),
        Some(s.as_str()),
    );
    if recomputed_anchor_hash != row.anchor_hash {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored checkpoint anchor hash does not match its signed statement.",
        ));
    }

    let ed_pubkey_bytes: [u8; 32] = hex::decode(&ed_pk)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 public key is invalid.",
            )
        })?;
    let ed_signature_bytes: [u8; 64] = hex::decode(&ed_sig)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| err(StatusCode::CONFLICT, "Stored Ed25519 signature is invalid."))?;
    if hex::encode(ed_pubkey_bytes) != ed_pk || hex::encode(ed_signature_bytes) != ed_sig {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored Ed25519 key or signature is not canonical lowercase hexadecimal.",
        ));
    }
    let ed_verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&ed_pubkey_bytes).map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 public key is invalid.",
            )
        })?;
    let ed_signature = ed25519_dalek::Signature::from_bytes(&ed_signature_bytes);
    ed_verifying_key
        .verify_strict(&row.anchor_hash, &ed_signature)
        .map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 signature does not verify over the checkpoint anchor hash.",
            )
        })?;

    let pq_signature = row.pq_signature.ok_or_else(|| {
        err(
            StatusCode::CONFLICT,
            "Checkpoint predates SLH-DSA signing and cannot be exported.",
        )
    })?;
    let pq_digests = crate::anchoring::checkpoint_pq::digests(
        &shard_id,
        &row.ledger_root,
        row.tree_size,
        row.checkpoint_timestamp,
        &authority_hash,
        previous_root,
        blake3_smt_root,
    )
    .map_err(|e| err(StatusCode::CONFLICT, &e))?;
    // Own-checkpoint export: the pin is authoritative when the operator set one;
    // otherwise the row verifies under the local key, so a registry holding only
    // remote authorities does not make local evidence unexportable.
    crate::anchoring::checkpoint_pq::verify_own(&authority_hash, &pq_digests, &pq_signature)
        .map_err(|e| err(StatusCode::CONFLICT, &e))?;

    Ok(CheckpointBundle {
        schema: "olympus-checkpoint-bundle/v5",
        checkpoint: CheckpointFields {
            id: row.id,
            format_version: row.format_version.to_string(),
            checkpoint_scope: checkpoint_scope.clone(),
            shard_id: shard_id.clone(),
            ledger_root: row.ledger_root.clone(),
            tree_size: row.tree_size.to_string(),
            checkpoint_timestamp: row.checkpoint_timestamp.to_string(),
            authority_pubkey_hash: authority_hash.clone(),
        },
        bjj_eddsa_poseidon: BjjEddsa {
            scheme: "BabyJubJub-EdDSA-Poseidon",
            pubkey: BjjPubkey {
                x: fr_to_decimal(&pk.x),
                y: fr_to_decimal(&pk.y),
            },
            signature: BjjSig {
                r8x: r8x.clone(),
                r8y: r8y.clone(),
                s: s.clone(),
            },
            message: fr_to_decimal(&signed_message),
            message_doc: "BJJ-EdDSA signs Fr_le(BLAKE3(OLY:CHECKPOINT:STATEMENT:V2 || \
                 version || lp(scope) || lp(shard_id) || lp(ledger_root_dec) || \
                 tree_size_i64be || checkpoint_timestamp_i64be || \
                 lp(authority_pubkey_hash_dec))). Verify with iden3 BJJ EdDSA-Poseidon: \
                 8·S·B == 8·R + 8·Poseidon(R,A,M)·A.",
        },
        append_transition: AppendTransitionBlock {
            scheme: "Poseidon-one-leaf-append + BabyJubJub-EdDSA",
            previous_root_hex: previous_root.to_owned(),
            current_root: row.ledger_root.clone(),
            previous_tree_size: row.tree_size.saturating_sub(1).to_string(),
            current_tree_size: row.tree_size.to_string(),
            appended_leaf_hex: appended_leaf.to_owned(),
            path: transition_path.clone(),
            signature: BjjSig {
                r8x: transition_r8x.to_owned(),
                r8y: transition_r8y.to_owned(),
                s: transition_s.to_owned(),
            },
            message: fr_to_decimal(&transition_message),
            message_doc: "Fold zero and appended_leaf over path to reconstruct previous/current roots; BJJ-EdDSA signs reduce_mod_l(BLAKE3(OLY:SNAPSHOT:PERSIST:V1 || lp(previous_root_be32) || lp(current_root_be32) || lp(current_tree_size_u64be))).",
        },
        smt_root_attestation: SmtRootAttestationBlock {
            scheme: "BLAKE3-CD-HS-ST-root + BabyJubJub-EdDSA",
            blake3_smt_root_hex: blake3_smt_root.to_owned(),
            signature: BjjSig {
                r8x: blake3_smt_sig_r8x.to_owned(),
                r8y: blake3_smt_sig_r8y.to_owned(),
                s: blake3_smt_sig_s.to_owned(),
            },
            message: fr_to_decimal(&smt_root_message),
            message_doc: "BJJ-EdDSA signs reduce_mod_l(BLAKE3(OLY:SMT:ROOT:V1 || lp(shard_id) || lp(ledger_root_be32) || lp(tree_size_u64be) || lp(blake3_smt_root_be32))). Independently ties the shard's BLAKE3 CD-HS-ST SMT subtree root to this checkpoint's (ledger_root, tree_size).",
        },
        ed25519: Ed25519Block {
            scheme: "Ed25519 (RFC 8032)",
            pubkey_hex: ed_pk.clone(),
            signature_hex: ed_sig.clone(),
            message_hex: hex::encode(row.anchor_hash),
            message_doc: "Ed25519 signs `anchor_hash`. Verify with any RFC 8032 \
                 implementation: ed25519_verify(pubkey, signature, anchor_hash).",
        },
        anchor_hash: AnchorHashBlock {
            algorithm: "BLAKE3",
            domain: "OLY:CHECKPOINT_ANCHOR:V2",
            value_hex: hex::encode(row.anchor_hash),
            recompute_doc: "BLAKE3(OLY:CHECKPOINT_ANCHOR:V2 || version_u8 || lp(scope) || \
                 lp(shard_id) || lp(ledger_root_dec) || tree_size_i64be || \
                 checkpoint_timestamp_i64be || lp(authority_pubkey_hash_dec) || \
                 lp(sig_r8x_dec) || lp(sig_r8y_dec) || lp(sig_s_dec)). See \
                 docs/checkpoint-bundle-schema.md.",
        },
        pq_signature,
    })
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// `Poseidon(Ax, Ay)` over BN254, returned as decimal Fr — reuses
/// `BabyJubJubPubKey::authority_hash` so the bundle producer cannot
/// drift from the signer / federation verifier on Poseidon parameters.
fn bjj_pubkey_hash_decimal(pk: &BabyJubJubPubKey) -> Result<String, String> {
    let hash = pk
        .authority_hash()
        .map_err(|e| format!("authority_hash: {e}"))?;
    Ok(fr_to_decimal(&hash))
}

// ── Router ────────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/admin/checkpoints/{id}/bundle",
        get(get_checkpoint_bundle),
    )
}
