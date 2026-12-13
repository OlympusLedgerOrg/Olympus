//! Admin-gated `GET /api/admin/checkpoints/{id}/bundle`: emit the checkpoint
//! bundle JSON documented in `docs/checkpoint-bundle-schema.md` and referenced
//! by `docs/court-evidence.md` §3.
//!
//! Schema v8 (checkpoint-quorum PR-4 evidence mode; checkpoint format 3,
//! ADR-0048 step 4). A
//! checkpoint covers one shard's BLAKE3
//! snapshot tree and carries one signature, SLH-DSA-SHA2-256s over the three
//! [`olympus_crypto::checkpoint_v6`] digests. The bundle carries the signed
//! fields, the one-leaf append witness from `prior_root` to `snapshot_root`,
//! the PQ signature, the Ed25519 signature over the external-anchor digest,
//! and that digest. A verifier recomputes every digest itself; the `digests`
//! block is a convenience it must not trust.
//!
//! With `?anchor_size=<n>` (`0` is genesis) the bundle is `anchoring:
//! "anchored"` and carries a consistency proof from that size, generated
//! through the shared proof-serving budget; without it the bundle is
//! `anchoring: "unanchored"` with `consistency: null` — producible per
//! decision D8, and labelled so the label travels with the artifact.
//! Neither label is a verdict: VALID requires the verifier's own pinned
//! anchor to match the carried anchor and the proof to fold. The `witness`
//! block carries the stored checkpoint-quorum approvals and the producer's
//! witness status against its locally trusted witness set (`null` when
//! quorum is off); VALID_WITNESSED additionally requires the verifier's
//! own witness pin, and witness satisfaction never substitutes for
//! consistency anchoring. Legacy v7 bundles carry no witness block and
//! verify with `witness: "absent"`.
//!
//! Numeric fields the cryptography commits to are strings, never JSON numbers,
//! so JavaScript readers cannot round them. Rows from checkpoint formats 1-2
//! (Poseidon root, Baby Jubjub signatures) are refused with `409` naming the
//! BLAKE3 break.
//!
//! The handler runs three steps: [`authorize_checkpoint_bundle_request`] (pool
//! availability, then the admin gate), [`load_checkpoint_bundle`] (fetch the
//! row, refusing one that is not exportable), and
//! [`assemble_checkpoint_bundle`] (verify every signed layer, then emit).

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::anchoring::consistency_serving::{
    bundle_anchor_root, serve_consistency_proof, ProofServingError,
};
use crate::anchoring::own_checkpoint::{OwnCheckpointRow, MALFORMED_ROW_REASON, PRE_BLAKE3_REASON};
use crate::state::{AppState, RateLimitOrigin};

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

/// The bundle schema identifier this producer emits.
pub const BUNDLE_SCHEMA: &str = "olympus-checkpoint-bundle/v8";

// ── Response schema (v8) ──────────────────────────────────────────────────────
//
// Mirrors `docs/checkpoint-bundle-schema.md`. Field names are stable wire
// format; renaming any of them is a schema bump. They match
// `verifiers/test_vectors/checkpoint_v6_vectors.json`.

#[derive(Serialize)]
pub struct CheckpointBundle {
    pub schema: &'static str,
    /// `"anchored"` when `consistency` carries a proof, else
    /// `"unanchored"`. A producer label, never a verdict.
    pub anchoring: &'static str,
    pub checkpoint: CheckpointFields,
    pub append: AppendWitness,
    pub digests: DigestsBlock,
    pub pq_signature: PqSignatureBlock,
    pub ed25519: Ed25519Block,
    pub anchor_hash: AnchorHashBlock,
    /// Consistency proof from the carried anchor, or `null`. The carried
    /// `anchor_root` is evidence for a third party, not trust: verifiers
    /// compare it against their own pin before folding.
    pub consistency: Option<ConsistencyBlock>,
    /// Checkpoint-quorum witness evidence, or `null` when quorum is off
    /// (threshold 1). The carried roster/approvals are evidence checked
    /// against the verifier's witness pin, never trust.
    pub witness: Option<WitnessBlock>,
}

#[derive(Serialize)]
pub struct WitnessBlock {
    /// Decimal string, like every crypto-committed integer in the bundle:
    /// the threshold approvals bind.
    pub threshold: String,
    /// Roster public keys, 128 lowercase hex each, canonical order.
    /// Empty only when evidence mode is configured but no pin exists yet.
    pub roster: Vec<String>,
    pub approvals: Vec<WitnessApproval>,
    /// Producer label: `satisfied` (anchored against this node's trusted
    /// witness set), `unsatisfied`, or `legacy_oversized_roster`
    /// (evidence only, never satisfiable). Not a verdict.
    pub witness_status: &'static str,
}

#[derive(Serialize)]
pub struct WitnessApproval {
    pub key_id_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
pub struct ConsistencyBlock {
    /// Decimal string, like every crypto-committed integer in the bundle.
    pub anchor_size: String,
    pub anchor_root: String,
    pub nodes: Vec<String>,
    pub digest: String,
}

#[derive(Serialize)]
pub struct CheckpointFields {
    pub id: Uuid,
    pub format_version: String,
    pub checkpoint_scope: &'static str,
    pub shard_id: String,
    pub snapshot_root: String,
    pub size: String,
    pub signed_at_unix: String,
    pub prior_root: String,
    pub blake3_smt_root: String,
}

/// The leaf appended at index `size - 1` and its path: folding an empty leaf
/// over it gives `prior_root`, folding `append_leaf` gives `snapshot_root`.
#[derive(Serialize)]
pub struct AppendWitness {
    pub append_leaf: String,
    pub append_siblings: Vec<String>,
    pub append_bits: Vec<u8>,
}

#[derive(Serialize)]
pub struct DigestsBlock {
    pub statement: String,
    pub transition: String,
    pub smt_root: String,
    pub doc: &'static str,
}

#[derive(Serialize)]
pub struct PqSignatureBlock {
    pub suite: &'static str,
    pub key_id_hex: String,
    pub signature_hex: String,
    pub doc: &'static str,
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

#[derive(Deserialize)]
struct BundleQuery {
    /// Anchor size for the consistency proof (`0` is genesis). `i64` so
    /// negative values reach handler validation (422), not a query-parse
    /// rejection — the monitor `anchor_size` precedent.
    #[serde(default)]
    anchor_size: Option<i64>,
}

async fn get_checkpoint_bundle(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<BundleQuery>,
    headers: HeaderMap,
) -> Result<Json<CheckpointBundle>, ApiError> {
    let pool = authorize_checkpoint_bundle_request(&state, &headers).await?;
    let row = load_checkpoint_bundle(pool, id).await?;
    let consistency = match query.anchor_size {
        None => None,
        Some(anchor_size) => Some(generate_consistency(pool, &row, anchor_size).await?),
    };
    let witness = crate::quorum::evidence::witness_evidence(pool, &row)
        .await
        .map_err(|e| {
            tracing::error!("checkpoint bundle: witness evidence: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        })?;
    Ok(Json(assemble_checkpoint_bundle(row, consistency, witness)?))
}

/// Generate the consistency proof from `anchor_size` to the bundle
/// checkpoint's size through the shared proof-serving budget (admin
/// export charges it too: one budget, every door). The anchor size must
/// be anchor-plausible — genesis or a stored own-checkpoint size — or
/// the export is refused `422` rather than emitting an unanchored
/// bundle the caller asked to anchor.
async fn generate_consistency(
    pool: &sqlx::PgPool,
    row: &OwnCheckpointRow,
    anchor_size: i64,
) -> Result<ConsistencyBlock, ApiError> {
    let size = u64::try_from(row.tree_size).unwrap_or(0);
    if anchor_size < 0 || anchor_size as u64 > size {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "anchor_size must satisfy 0 <= anchor_size <= checkpoint size.",
        ));
    }
    let anchor_size = anchor_size as u64;
    let map_err = |e: ProofServingError| match e {
        ProofServingError::NotAvailable => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "anchor_size is not anchor-plausible: no own checkpoint at that size for the shard.",
        ),
        ProofServingError::Invalid(m) => err(StatusCode::UNPROCESSABLE_ENTITY, &m),
        ProofServingError::RateLimited => err(
            StatusCode::TOO_MANY_REQUESTS,
            "Consistency proof rate limit exceeded.",
        ),
        ProofServingError::Busy => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Consistency proof generation busy; retry.",
        ),
        ProofServingError::Internal(m) => err(StatusCode::CONFLICT, &m),
    };
    let anchor_root = bundle_anchor_root(pool, &row.shard_id, anchor_size)
        .await
        .map_err(map_err)?
        .ok_or_else(|| {
            err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "anchor_size is not anchor-plausible: no own checkpoint at that size for the shard.",
            )
        })?;
    let envelope = serve_consistency_proof(
        pool,
        RateLimitOrigin::Local,
        &row.shard_id,
        anchor_size,
        size,
    )
    .await
    .map_err(map_err)?;
    Ok(ConsistencyBlock {
        anchor_size: anchor_size.to_string(),
        anchor_root,
        nodes: envelope.nodes,
        digest: envelope.digest,
    })
}

/// Pool availability (`503`) then the admin gate. The pool check stays first:
/// a node without a database answers `503` without examining any credential.
async fn authorize_checkpoint_bundle_request<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<&'a sqlx::PgPool, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    crate::api::middleware::auth::require_admin_auth(headers, pool).await?;
    Ok(pool)
}

async fn load_checkpoint_bundle(
    pool: &sqlx::PgPool,
    id: Uuid,
) -> Result<OwnCheckpointRow, ApiError> {
    match crate::anchoring::own_checkpoint::fetch_by_id(pool, id).await {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err(err(StatusCode::NOT_FOUND, "Checkpoint not found.")),
        // A row that exists but cannot be served is a conflict, not a
        // database failure.
        Err(e) if e.starts_with(PRE_BLAKE3_REASON) || e.starts_with(MALFORMED_ROW_REASON) => {
            Err(err(StatusCode::CONFLICT, &e))
        }
        Err(e) => {
            tracing::error!("checkpoint bundle: fetch_by_id {id}: {e}");
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "Database error."))
        }
    }
}

fn assemble_checkpoint_bundle(
    row: OwnCheckpointRow,
    consistency: Option<ConsistencyBlock>,
    witness: crate::quorum::evidence::WitnessEvidence,
) -> Result<CheckpointBundle, ApiError> {
    let conflict = |e: String| err(StatusCode::CONFLICT, &e);
    let (Some(ed_pk), Some(ed_sig)) = (
        row.ed25519_pubkey_hex.clone(),
        row.ed25519_signature_hex.clone(),
    ) else {
        return Err(err(
            StatusCode::CONFLICT,
            "Checkpoint has no Ed25519 signature: no usable Ed25519 key was available \
             when it was emitted (OLYMPUS_ANCHOR_SIGN_KEY, else OLYMPUS_INGEST_SIGNING_KEY; \
             a malformed OLYMPUS_ANCHOR_SIGN_KEY blocks the fallback). Bundles require \
             it; fixing the key signs new checkpoints only, not this one.",
        ));
    };

    // Append path, SLH-DSA signature (operator pin, else the local key) and
    // the stored anchor hash.
    row.verify_own().map_err(conflict)?;
    verify_ed25519(&ed_pk, &ed_sig, &row.anchor_hash)?;

    let checkpoint = row.checkpoint().map_err(conflict)?;
    let digests = checkpoint.digests();
    let (leaf, siblings, bits) = row.append_witness().map_err(conflict)?;
    Ok(CheckpointBundle {
        schema: BUNDLE_SCHEMA,
        anchoring: if consistency.is_some() {
            "anchored"
        } else {
            "unanchored"
        },
        checkpoint: CheckpointFields {
            id: row.id,
            format_version: crate::anchoring::own_checkpoint::FORMAT_VERSION.to_string(),
            checkpoint_scope: crate::anchoring::CHECKPOINT_SCOPE_SHARD,
            shard_id: row.shard_id.clone(),
            snapshot_root: row.ledger_root.clone(),
            size: row.tree_size.to_string(),
            signed_at_unix: row.checkpoint_timestamp.to_string(),
            prior_root: row.prior_root.clone(),
            blake3_smt_root: row.blake3_smt_root.clone(),
        },
        append: AppendWitness {
            append_leaf: hex::encode(leaf),
            append_siblings: siblings.iter().map(hex::encode).collect(),
            append_bits: bits,
        },
        digests: DigestsBlock {
            statement: hex::encode(digests.statement),
            transition: hex::encode(digests.transition),
            smt_root: hex::encode(digests.smt_root),
            doc: "statement = BLAKE3(OLY:SNAP:ROOT:V3 || lp(shard_id) || lp(snapshot_root) || \
                  u64be(size) || u64be(signed_at_unix)); transition = \
                  BLAKE3(OLY:SNAPSHOT:PERSIST:V2 || lp(shard_id) || lp(prior_root) || \
                  lp(snapshot_root) || u64be(size)); smt_root = BLAKE3(OLY:SMT:ROOT:V2 || \
                  lp(shard_id) || lp(snapshot_root) || u64be(size) || lp(blake3_smt_root)). \
                  Recompute them; do not trust these values.",
        },
        pq_signature: PqSignatureBlock {
            suite: olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
            key_id_hex: row.pq_signature.key_id_hex.clone(),
            signature_hex: row.pq_signature.signature_hex.clone(),
            doc: "SLH-DSA-SHA2-256s (FIPS 205, context OLY:CHECKPOINT:PQ:V1) over \
                  BLAKE3(OLY:CHECKPOINT:PQ:V1 || lp(suite) || key_id || statement || \
                  transition || smt_root). Verify under a public key you pinned yourself \
                  whose key ID BLAKE3(OLY:CHECKPOINT:PQ:KEY:V1 || public_key) equals key_id_hex.",
        },
        ed25519: Ed25519Block {
            scheme: "Ed25519 (RFC 8032)",
            pubkey_hex: ed_pk,
            signature_hex: ed_sig,
            message_hex: hex::encode(row.anchor_hash),
            message_doc: "Ed25519 signs `anchor_hash`: \
                          ed25519_verify(pubkey, signature, anchor_hash).",
        },
        anchor_hash: AnchorHashBlock {
            algorithm: "BLAKE3",
            domain: "OLY:CHECKPOINT_ANCHOR:V3",
            value_hex: hex::encode(row.anchor_hash),
            recompute_doc: "BLAKE3(OLY:CHECKPOINT_ANCHOR:V3 || pq_message || \
                            lp(signature)), where pq_message is the 32-byte message the \
                            SLH-DSA signature signs. See docs/checkpoint-bundle-schema.md.",
        },
        consistency,
        witness: witness_block(witness),
    })
}

/// Strict RFC 8032 verification of the stored Ed25519 signature over
/// `anchor_hash`, refusing non-canonical hex.
fn verify_ed25519(pk_hex: &str, sig_hex: &str, anchor_hash: &[u8; 32]) -> Result<(), ApiError> {
    let pk: [u8; 32] = hex::decode(pk_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 public key is invalid.",
            )
        })?;
    let sig: [u8; 64] = hex::decode(sig_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(StatusCode::CONFLICT, "Stored Ed25519 signature is invalid."))?;
    if hex::encode(pk) != pk_hex || hex::encode(sig) != sig_hex {
        return Err(err(
            StatusCode::CONFLICT,
            "Stored Ed25519 key or signature is not canonical lowercase hexadecimal.",
        ));
    }
    ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 public key is invalid.",
            )
        })?
        .verify_strict(anchor_hash, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| {
            err(
                StatusCode::CONFLICT,
                "Stored Ed25519 signature does not verify over the checkpoint anchor hash.",
            )
        })
}

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/admin/checkpoints/{id}/bundle",
        get(get_checkpoint_bundle),
    )
}

/// The v8 witness block, or `null` when quorum is off. Approvals are
/// exported as stored (verified at collection, re-verified for the
/// status label); the verifier recounts against its own witness pin.
fn witness_block(witness: crate::quorum::evidence::WitnessEvidence) -> Option<WitnessBlock> {
    let threshold = witness.threshold?;
    Some(WitnessBlock {
        threshold: threshold.to_string(),
        roster: witness.roster.iter().map(hex::encode).collect(),
        approvals: witness
            .approvals
            .iter()
            .map(|a| WitnessApproval {
                key_id_hex: hex::encode(a.key_id),
                signature_hex: hex::encode(&a.signature),
            })
            .collect(),
        witness_status: witness.status,
    })
}
