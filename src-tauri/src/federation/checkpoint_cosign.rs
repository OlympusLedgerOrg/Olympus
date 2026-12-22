// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Checkpoint-quorum co-signing (ADR-0033) over SLH-DSA (ADR-0048 step 4).
//!
//! Federation peers co-sign a node's format-3 checkpoint with
//! `olympus_crypto::checkpoint_quorum` (`OLY:CHECKPOINT:QUORUM:V3`), each under
//! its own checkpoint SLH-DSA key: the identity wire v7 pins for it in
//! `peer_nodes.pq_public_key_hex`. There is no separate co-sign key. Two sides:
//!
//!   * [`checkpoint_cosign`] — the Tor-exposed `POST /federation/checkpoint-cosign`
//!     endpoint. It authenticates the requester as the checkpoint's origin and
//!     one of *its own* trusted peers, by the requester's own approval under
//!     the key pinned for it. It also requires that it has **already
//!     independently received and verified** that exact signed checkpoint
//!     from that peer through ordinary gossip (`peer_checkpoints`, wire v7,
//!     `verified = true`, every signed field equal), and that the checkpoint
//!     is `anchored_accepted` under this node's pin (Phase 3 PR-3: never
//!     lend a signature to a checkpoint this node has not itself anchored),
//!     the anchor is not frozen, and the presented roster and threshold
//!     pass this node's responder policy ([`super::cosign_policy`]: every
//!     member locally trusted, threshold at or above this node's
//!     configured minimum for the shard — no Sybil padding, no lowered
//!     `M`). Only then, under the shared signing semaphore and the
//!     requester's rate budget, does it return its own approval. A repeat
//!     of a request it already approved is answered with that approval and
//!     costs no budget, because anyone on the roster can replay one.
//!     Without this gate a peer would approve any checkpoint a requester cared
//!     to ask about.
//!
//!   * [`collect_and_store_checkpoint_quorum`] — the per-round entry point the
//!     gossip loop calls, by row id, after pushing that exact checkpoint to
//!     every trusted peer (issue #1633: taking the id keeps it immune to the
//!     anchor cron inserting a newer row mid-round). It pins `(threshold,
//!     roster)` on the first attempt, approves as origin, asks the rest of
//!     the roster, and stores every approval that verifies under the pinned
//!     roster.
//!
//! The endpoint requires NO API key, the same posture as `/federation/cosign`
//! and `/federation/checkpoint`: it is peer-facing and authenticated by the
//! requester's signature.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use axum::{extract::State, http::StatusCode, Json};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request};
use olympus_crypto::checkpoint_pq::{checkpoint_pq_key_id, CheckpointPqSignature};
use olympus_crypto::checkpoint_quorum::{
    checkpoint_quorum_v3_message, count_checkpoint_quorum_v3_approvals_unanchored,
    CheckpointPqPublicKey, CHECKPOINT_QUORUM_V3_MAX_ROSTER,
};
use olympus_crypto::checkpoint_v6::CheckpointV6;
use serde::{Deserialize, Serialize};

use super::checkpoint::PeerCheckpoint;
use super::cosign_policy::{
    approval_statement, check_cosign_roster_policy, refusal_response, sign_within_budget,
    threshold_floor, ApprovalCache,
};
use super::peer::PeerNode;
use crate::anchoring::checkpoint_pq::{self, decode_hex, CheckpointPqWire};
use crate::quorum::checkpoint::{
    load_checkpoint_quorum_approvals_v3, load_checkpoint_quorum_pin_v3, pin_checkpoint_quorum_v3,
    store_checkpoint_quorum_approvals_v3, CheckpointQuorumPinV3,
};
use crate::state::AppState;

/// Per-request budget for an outbound checkpoint co-sign call. Matches
/// [`super::cosign::REQUEST_TIMEOUT`].
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on a co-sign request or response body. A request carries the origin's
/// checkpoint envelope and the requester's approval (two 29,792-byte
/// signatures, ~60 KB of hex each) plus a roster of at most 16 keys; a
/// response carries one approval. This surface carries one approval, not a
/// full quorum, so it keeps the tighter cap rather than the 1.25 MiB budget
/// a 16-approval surface needs.
pub(crate) const MAX_CHECKPOINT_COSIGN_BYTES: usize = 256 * 1024;
/// Upper bound on a requester-supplied roster, checked before any key is
/// decoded or any signature verified: the caps-core roster maximum.
const MAX_REQUEST_ROSTER: usize = CHECKPOINT_QUORUM_V3_MAX_ROSTER;
const LOOPBACK_HOST: &str = "127.0.0.1";

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

/// Co-sign request: the origin's wire-v7 checkpoint, the quorum parameters
/// the approval binds, and the origin's own approval (its authentication).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointCosignRequest {
    /// The checkpoint to approve, exactly as gossip carries it. Its
    /// `pq_signature` names the origin key.
    pub checkpoint: PeerCheckpoint,
    /// Pinned threshold `M`.
    pub threshold: u32,
    /// Pinned roster: 128-character lowercase hex checkpoint public keys.
    pub roster: Vec<String>,
    /// The origin's own approval over the same message.
    pub requester_approval: CheckpointPqWire,
}

/// Co-sign response: this node's approval, named by its key ID.
pub type CheckpointCosignResponse = CheckpointPqWire;

/// Decode a roster of hex public keys. Order and duplicates do not matter:
/// the approval message canonicalizes the roster.
fn decode_roster(roster: &[String]) -> Result<Vec<CheckpointPqPublicKey>, String> {
    roster
        .iter()
        .map(|k| decode_hex::<64>(k, "roster key"))
        .collect()
}

/// The peer's pinned checkpoint key, if it has a well-formed one.
fn pinned_key(peer: &PeerNode) -> Option<CheckpointPqPublicKey> {
    decode_hex::<64>(peer.pq_public_key_hex.as_deref()?, "pq_public_key_hex").ok()
}

/// The roster for a fresh pin: this node's key plus trusted peers' pinned
/// checkpoint keys, deduplicated and sorted, capped at the roster maximum.
/// A federation larger than the cap selects a deterministic witness subset
/// (sorted keys, this node always included) rather than pinning an
/// oversized roster the caps core would refuse.
fn initial_roster(local: &CheckpointPqPublicKey, peers: &[PeerNode]) -> Vec<CheckpointPqPublicKey> {
    let mut roster: BTreeSet<CheckpointPqPublicKey> = peers.iter().filter_map(pinned_key).collect();
    roster.remove(local);
    let mut selected: BTreeSet<CheckpointPqPublicKey> = roster
        .into_iter()
        .take(CHECKPOINT_QUORUM_V3_MAX_ROSTER - 1)
        .collect();
    selected.insert(*local);
    selected.into_iter().collect()
}

/// Count `approval` alone under the pinned parameters: `true` only if it
/// names a roster member and verifies.
fn approval_counts(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    pin: &CheckpointQuorumPinV3,
    approval: &CheckpointPqSignature,
) -> bool {
    count_checkpoint_quorum_v3_approvals_unanchored(
        checkpoint,
        origin_key_id,
        pin.threshold,
        &pin.roster,
        std::slice::from_ref(approval),
    )
    .is_ok_and(|o| o.valid_approvals == 1)
}

/// Sign an approval off the async runtime: SLH-DSA-SHA2-256s signing is slow.
async fn sign_approval(
    key: std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>,
    checkpoint: CheckpointV6,
    origin_key_id: [u8; 32],
    pin: CheckpointQuorumPinV3,
) -> Result<CheckpointPqSignature, String> {
    tokio::task::spawn_blocking(move || {
        checkpoint_pq::sign_quorum_v3(
            &key,
            &checkpoint,
            &origin_key_id,
            pin.threshold,
            &pin.roster,
        )
    })
    .await
    .map_err(|e| format!("approval signing task: {e}"))?
}

fn wire(sig: &CheckpointPqSignature) -> CheckpointPqWire {
    CheckpointPqWire {
        key_id_hex: hex::encode(sig.key_id),
        signature_hex: hex::encode(&sig.signature),
    }
}

/// `POST /federation/checkpoint-cosign` — authenticate the requester as a
/// trusted peer and the checkpoint's origin, require that this node already
/// verified that exact checkpoint from it, and return this node's approval.
pub async fn checkpoint_cosign(
    State(state): State<AppState>,
    Json(req): Json<CheckpointCosignRequest>,
) -> Result<Json<CheckpointCosignResponse>, ApiError> {
    let config = state
        .federation_config
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Federation not enabled"))?;
    if !config.enabled {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Federation not enabled",
        ));
    }
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"))?;
    let signer = checkpoint_pq::local_signer().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "checkpoint signing key not loaded",
        )
    })?;
    let local: CheckpointPqPublicKey = signer
        .public_key_bytes()
        .try_into()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "local key length"))?;

    if req.roster.len() > MAX_REQUEST_ROSTER {
        return Err(err(StatusCode::BAD_REQUEST, "roster too large"));
    }
    if req.checkpoint.wire_version != PeerCheckpoint::current_version() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "unsupported checkpoint wire version",
        ));
    }
    let roster = decode_roster(&req.roster).map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let checkpoint = req
        .checkpoint
        .checkpoint()
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let origin_key_id: [u8; 32] =
        decode_hex(&req.checkpoint.pq_signature.key_id_hex, "checkpoint key ID")
            .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let requester_approval = req
        .requester_approval
        .decode()
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let pin = CheckpointQuorumPinV3 {
        threshold: req.threshold,
        roster,
    };

    // 1. The requester is the checkpoint's origin and one of this node's
    //    trusted peers; its pinned key must be on the roster.
    if requester_approval.key_id != origin_key_id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "requester approval is not from the checkpoint's signer",
        ));
    }
    let requester = trusted_peer_key(pool, &req.checkpoint.pq_signature.key_id_hex)
        .await?
        .ok_or_else(|| err(StatusCode::FORBIDDEN, "requester is not a trusted peer"))?;
    if !pin.roster.contains(&requester) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "requester's pinned key is not on the roster",
        ));
    }
    if !pin.roster.contains(&local) {
        return Err(err(StatusCode::CONFLICT, "this node is not on the roster"));
    }

    // 2. The requester's approval verifies under the key pinned for it. A
    //    roster or threshold outside 2 <= M <= N is refused here.
    if let Err(e) = count_checkpoint_quorum_v3_approvals_unanchored(
        &checkpoint,
        &origin_key_id,
        pin.threshold,
        &pin.roster,
        &[],
    ) {
        return Err(err(StatusCode::BAD_REQUEST, &e.to_string()));
    }
    if !approval_counts(&checkpoint, &origin_key_id, &pin, &requester_approval) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "requester approval does not verify under its pinned key",
        ));
    }

    // 3. Responder policy: sign only a roster this node also trusts, at
    //    at least its configured threshold for this shard. The trusted
    //    set is local state — trusted peers' pinned checkpoint keys plus
    //    this node — never anything the requester supplied.
    let peers = super::peer::list_trusted_peers(pool)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    let mut trusted: BTreeSet<CheckpointPqPublicKey> =
        peers.iter().filter_map(pinned_key).collect();
    trusted.insert(local);
    let (_mode, configured_threshold) =
        crate::api::shards::resolved_checkpoint_quorum_config(pool, &req.checkpoint.shard_id)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    let min_threshold = threshold_floor(configured_threshold);
    check_cosign_roster_policy(
        &pin.roster,
        &trusted,
        pin.threshold,
        min_threshold,
        CHECKPOINT_QUORUM_V3_MAX_ROSTER,
        |member| hex::encode(checkpoint_pq_key_id(member)),
    )
    .map_err(|refusal| {
        refusal_response(StatusCode::FORBIDDEN, "checkpoint", &pin.roster, refusal)
    })?;

    // 4. Independent verification: approve only a checkpoint this node has
    //    already anchored from this signer through gossip, field for field.
    //    Quarantined or proven rows never collect this node's signature.
    match requester_verified_checkpoint(pool, &req.checkpoint).await? {
        None => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "no independently verified checkpoint matches this one from this signer",
            ))
        }
        Some(status) if status == "proven_equivocation" => {
            return Err(err(
                StatusCode::CONFLICT,
                "this checkpoint is proven equivocation",
            ))
        }
        Some(status) if status != "anchored_accepted" => {
            return Err(err(
                StatusCode::CONFLICT,
                "this checkpoint is not anchored at this node",
            ))
        }
        Some(_) => {}
    }

    // 5. A frozen anchor stops cosigning until an operator re-pins:
    //    proven equivocation at the anchor size means this node no
    //    longer knows which branch its anchor names.
    if anchor_is_frozen(pool, &req.checkpoint).await? {
        return Err(refusal_response(
            StatusCode::CONFLICT,
            "checkpoint",
            &pin.roster,
            super::cosign_policy::CosignRefusal {
                code: "anchor_frozen",
                detail: "this checkpoint's anchor is frozen pending operator re-pin".to_owned(),
            },
        ));
    }

    // 6. Approve with this node's checkpoint key, under the
    //    requester's rate budget and the shared signing semaphore:
    //    signing is the expensive direction. Every roster member has seen
    //    this request and can send it again, so the newest checkpoint of a
    //    shard is signed once and answered from the cache after that. An
    //    older one has its own budget: replaying a shard's history must not
    //    use up what the origin needs for its next checkpoint.
    let statement =
        checkpoint_quorum_v3_message(&checkpoint, &origin_key_id, pin.threshold, &pin.roster)
            .map_err(|e| err(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let roster = pin.roster.clone();
    let requester_id = req.checkpoint.pq_signature.key_id_hex.clone();
    let sign = sign_approval(signer, checkpoint, origin_key_id, pin);
    let approval = if is_newest_anchored(pool, &req.checkpoint).await? {
        approvals()
            .get_or_sign(
                approval_statement(&local, &statement),
                sign_within_budget("checkpoint", requester_id, sign),
            )
            .await
    } else {
        sign_within_budget("checkpoint-superseded", requester_id, sign).await
    }
    .map_err(|failure| {
        failure.response("checkpoint", &roster, StatusCode::INTERNAL_SERVER_ERROR)
    })?;
    Ok(Json(wire(&approval)))
}

/// Approvals this node signed for the newest checkpoint of each shard.
fn approvals() -> &'static ApprovalCache<CheckpointPqSignature> {
    static APPROVALS: OnceLock<ApprovalCache<CheckpointPqSignature>> = OnceLock::new();
    APPROVALS.get_or_init(ApprovalCache::new)
}

/// Whether no larger checkpoint of `cp`'s signer and shard is anchored here.
async fn is_newest_anchored(pool: &sqlx::PgPool, cp: &PeerCheckpoint) -> Result<bool, ApiError> {
    let (tree_size, _) = cp
        .db_size_and_time()
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let (superseded,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM peer_checkpoints
              WHERE signer_key_id_hex = $1
                AND shard_id = $2
                AND tree_size > $3
                AND verified = TRUE
                AND acceptance_status = 'anchored_accepted'
         )",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .bind(tree_size)
    .fetch_one(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    Ok(!superseded)
}

/// The pinned checkpoint key of the trusted, active peer whose key ID is
/// `key_id_hex`, if there is one.
async fn trusted_peer_key(
    pool: &sqlx::PgPool,
    key_id_hex: &str,
) -> Result<Option<CheckpointPqPublicKey>, ApiError> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT pq_public_key_hex FROM peer_nodes
          WHERE trust_status = 'trusted'
            AND removed_at IS NULL
            AND pq_key_id_hex = $1",
    )
    .bind(key_id_hex)
    .fetch_optional(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    Ok(row
        .and_then(|(pk,)| pk)
        .and_then(|pk| decode_hex::<64>(&pk, "pq_public_key_hex").ok())
        .filter(|pk| hex::encode(checkpoint_pq_key_id(pk)) == key_id_hex))
}

/// Whether the anchor for `cp`'s signer and shard is frozen: a proven
/// equivocation row exists at the pinned anchor size. No anchor pinned
/// means nothing to freeze (the anchored-acceptance gate above has
/// already refused anything this node has not anchored).
async fn anchor_is_frozen(pool: &sqlx::PgPool, cp: &PeerCheckpoint) -> Result<bool, ApiError> {
    let (frozen,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1
               FROM checkpoint_anchors a
               JOIN peer_checkpoints p
                 ON p.signer_key_id_hex = a.signer_key_id_hex
                AND p.shard_id = a.shard_id
                AND p.tree_size = a.anchor_size
              WHERE a.signer_key_id_hex = $1
                AND a.shard_id = $2
                AND p.wire_version IN (5, 6, 7)
                AND p.verified = TRUE
                AND p.acceptance_status = 'proven_equivocation'
         )",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .fetch_one(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    Ok(frozen)
}

/// Whether this node stored a `verified` wire-v7 checkpoint from `cp`'s
/// signer whose every signed field equals `cp`'s: `None` if not, otherwise
/// its Phase 3 acceptance status. It never trusts the request's own
/// claim, only what the receive path already checked and stored. At most
/// one row can match: `peer_checkpoints_v7_statement_unique` covers
/// exactly these columns for wire v7.
pub async fn requester_verified_checkpoint(
    pool: &sqlx::PgPool,
    cp: &PeerCheckpoint,
) -> Result<Option<String>, ApiError> {
    let (tree_size, timestamp) = cp
        .db_size_and_time()
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT acceptance_status
           FROM peer_checkpoints
          WHERE wire_version = 7
            AND verified = TRUE
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND ledger_root = $3
            AND tree_size = $4
            AND checkpoint_timestamp = $5
            AND prior_root = $6
            AND blake3_smt_root = $7",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .bind(&cp.snapshot_root_hex)
    .bind(tree_size)
    .bind(timestamp)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .fetch_optional(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    Ok(row.map(|(status,)| status))
}

/// POST a checkpoint co-sign request to one peer over Tor and parse its
/// response.
async fn request_checkpoint_cosign(
    client: &super::tor::TorHttpClient,
    onion_address: &str,
    body: &[u8],
) -> Result<CheckpointCosignResponse, String> {
    let uri = format!("http://{onion_address}/federation/checkpoint-cosign");
    let request = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(hyper::header::HOST, LOOPBACK_HOST)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_vec())))
        .map_err(|e| format!("build request: {e}"))?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.request(request))
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| format!("HTTP: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("peer returned {}", resp.status()));
    }
    let bytes = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_CHECKPOINT_COSIGN_BYTES).collect(),
    )
    .await
    .map_err(|_| "timed out reading body".to_string())?
    .map_err(|e| format!("read body: {e}"))?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|e| format!("parse response: {e}"))
}

/// Per-round entry point: collect and store checkpoint-quorum approvals for
/// the own checkpoint `checkpoint_id`.
///
/// Called by the gossip loop with the exact row id its push loop just
/// attempted delivery for (issue #1633), so any peer the push reached has
/// already verified and stored it when asked to approve. No-ops (not an
/// error) when: no checkpoint signing key is loaded, the id no longer
/// resolves, the row was signed by a different key than the one loaded, the
/// roster would have fewer than two keys (ADR-0048: a one-key node makes no
/// quorum claim), the threshold is below 2 (the default
/// `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` of 1 means no checkpoint quorum), the
/// threshold exceeds the roster (logged and not pinned, so a later roster
/// change gets a fresh attempt), or the quorum is already satisfied.
///
/// Pins `(threshold, roster)` on the **first attempt**, not when the threshold
/// is first met: approvals accumulate across rounds only if every round signs
/// the same message, and a roster recomputed each round could drift as peers
/// are added or removed.
pub async fn collect_and_store_checkpoint_quorum(
    pool: &sqlx::PgPool,
    client: &super::tor::TorHttpClient,
    checkpoint_id: uuid::Uuid,
) -> Result<(), String> {
    let Some(signer) = checkpoint_pq::local_signer() else {
        return Ok(());
    };
    let local: CheckpointPqPublicKey = signer
        .public_key_bytes()
        .try_into()
        .map_err(|_| "local checkpoint key length".to_owned())?;
    let local_key_id = checkpoint_pq_key_id(&local);
    let Some(row) = crate::anchoring::own_checkpoint::fetch_by_id(pool, checkpoint_id).await?
    else {
        return Ok(());
    };
    let envelope = PeerCheckpoint::from_own(&row)?;
    let checkpoint = envelope.checkpoint()?;
    let origin_key_id = envelope.pq_signature.decode()?.key_id;
    if origin_key_id != local_key_id {
        tracing::debug!(
            checkpoint = %row.id,
            "federation: checkpoint signed by another key; not collecting a quorum"
        );
        return Ok(());
    }

    let peers = super::peer::list_trusted_peers(pool)
        .await
        .map_err(|e| format!("list peers: {e}"))?;
    let (mode, configured_threshold) =
        crate::api::shards::resolved_checkpoint_quorum_config(pool, &row.shard_id)
            .await
            .map_err(|e| format!("load shard quorum config: {e}"))?;
    if mode == crate::quorum::checkpoint::CheckpointQuorumMode::Off {
        // Off is named disable: no pin, no collection, no labels.
        return Ok(());
    }
    let pin = match load_checkpoint_quorum_pin_v3(pool, row.id).await? {
        Some(pin) => pin,
        None => {
            let threshold = configured_threshold;
            // Operator-listed witnesses (Q7) define the roster when
            // configured, so a required-mode receiver's trusted set
            // can actually anchor it; otherwise trusted peers. The pin
            // is permanent, so a listed witness is pinned only once it
            // is a trusted peer with a pinned key: an unregistered or
            // blocked listing would make every member refuse the roster
            // for this checkpoint forever. A later checkpoint picks it up
            // once it is registered.
            let operator = crate::quorum::checkpoint::operator_witnesses();
            let roster = if operator.is_empty() {
                initial_roster(&local, &peers)
            } else {
                let reachable: BTreeSet<CheckpointPqPublicKey> =
                    peers.iter().filter_map(pinned_key).collect();
                let mut selected: BTreeSet<CheckpointPqPublicKey> = operator
                    .into_iter()
                    .filter(|key| key != &local && reachable.contains(key))
                    .take(CHECKPOINT_QUORUM_V3_MAX_ROSTER - 1)
                    .collect();
                selected.insert(local);
                selected.into_iter().collect()
            };
            if roster.len() < 2 {
                return Ok(());
            }
            if threshold < 2 {
                // The default threshold is 1: no checkpoint quorum is
                // configured, and ADR-0048 makes no 1-of-N quorum claim.
                tracing::debug!(
                    checkpoint = %row.id,
                    "federation: checkpoint quorum threshold {threshold} is below 2; not collecting"
                );
                return Ok(());
            }
            if threshold as usize > roster.len() {
                tracing::warn!(
                    "federation: checkpoint quorum threshold {threshold} exceeds the {}-key \
                     roster; skipping collection for checkpoint {} until the roster grows",
                    roster.len(),
                    row.id
                );
                return Ok(());
            }
            pin_checkpoint_quorum_v3(pool, row.id, threshold, &roster).await?
        }
    };
    if pin.roster.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
        // A legacy pin over the cap is evidence only: retained, never
        // truncated, and never collected under until re-pinned.
        tracing::warn!(
            checkpoint = %row.id,
            roster = pin.roster.len(),
            "federation: pinned checkpoint quorum roster is over the cap; not collecting"
        );
        return Ok(());
    }
    if !pin.roster.contains(&local) {
        // Peers refuse a request whose origin is off the roster.
        tracing::warn!(
            checkpoint = %row.id,
            "federation: this node's checkpoint key is not on the pinned quorum roster"
        );
        return Ok(());
    }

    let stored = load_checkpoint_quorum_approvals_v3(pool, row.id).await?;
    let outcome = count_checkpoint_quorum_v3_approvals_unanchored(
        &checkpoint,
        &origin_key_id,
        pin.threshold,
        &pin.roster,
        &stored,
    )
    .map_err(|e| format!("pinned checkpoint quorum: {e}"))?;
    if outcome.threshold_met() {
        return Ok(());
    }
    let mut counted: BTreeSet<[u8; 32]> = stored
        .iter()
        .filter(|a| approval_counts(&checkpoint, &origin_key_id, &pin, a))
        .map(|a| a.key_id)
        .collect();
    let mut fresh = Vec::new();

    // The origin's own approval: one of the M, and the request's
    // authentication.
    let own = match stored
        .iter()
        .find(|a| a.key_id == local_key_id && counted.contains(&a.key_id))
    {
        Some(a) => a.clone(),
        None => {
            let a = sign_approval(signer, checkpoint.clone(), origin_key_id, pin.clone()).await?;
            counted.insert(a.key_id);
            fresh.push(a.clone());
            a
        }
    };

    let body = serde_json::to_vec(&CheckpointCosignRequest {
        checkpoint: envelope,
        threshold: pin.threshold,
        roster: pin.roster.iter().map(hex::encode).collect(),
        requester_approval: wire(&own),
    })
    .map_err(|e| format!("serialize: {e}"))?;

    for p in &peers {
        if counted.len() >= pin.threshold as usize {
            break;
        }
        let Some(key) = pinned_key(p) else { continue };
        let key_id = checkpoint_pq_key_id(&key);
        if !pin.roster.contains(&key) || counted.contains(&key_id) {
            continue;
        }
        let approval = match request_checkpoint_cosign(client, &p.onion_address, &body)
            .await
            .and_then(|resp| resp.decode())
        {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!(
                    "federation: checkpoint co-sign request to {} failed: {e}",
                    p.onion_address
                );
                continue;
            }
        };
        // Count it only under the key pinned for this peer.
        if approval.key_id == key_id
            && approval_counts(&checkpoint, &origin_key_id, &pin, &approval)
        {
            counted.insert(key_id);
            fresh.push(approval);
        } else {
            tracing::debug!(
                "federation: checkpoint co-sign from {} did not verify under its pinned key",
                p.onion_address
            );
        }
    }

    store_checkpoint_quorum_approvals_v3(pool, row.id, &fresh).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_hex(seed: u8) -> String {
        hex::encode([seed; 64])
    }

    fn peer(pq: Option<String>) -> PeerNode {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::new_v4(),
            "name": null,
            "onion_address": "x.onion",
            "trust_status": "trusted",
            "added_at": "2026-12-11T00:00:00",
            "last_seen_at": null,
            "pq_public_key_hex": pq,
        }))
        .expect("peer")
    }

    #[test]
    fn request_rejects_unknown_fields() {
        let checkpoint = PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            shard_id: "files".to_owned(),
            snapshot_root_hex: "01".repeat(32),
            tree_size: 1,
            signed_at_unix: 1,
            prior_root_hex: "02".repeat(32),
            blake3_smt_root_hex: "03".repeat(32),
            appended_leaf_hex: "04".repeat(32),
            append_path: serde_json::json!({}),
            pq_signature: CheckpointPqWire {
                key_id_hex: String::new(),
                signature_hex: String::new(),
            },
            consistency: None,
            witness: None,
        };
        let mut doc = serde_json::to_value(CheckpointCosignRequest {
            checkpoint,
            threshold: 2,
            roster: vec![],
            requester_approval: CheckpointPqWire {
                key_id_hex: String::new(),
                signature_hex: String::new(),
            },
        })
        .unwrap();
        serde_json::from_value::<CheckpointCosignRequest>(doc.clone()).expect("well-formed");
        // The BJJ-era signer list is refused by name, not ignored.
        doc["signers"] = serde_json::json!([]);
        let e = serde_json::from_value::<CheckpointCosignRequest>(doc).unwrap_err();
        assert!(e.to_string().contains("unknown field"), "{e}");
    }

    #[test]
    fn roster_keys_must_be_lowercase_hex_public_keys() {
        assert_eq!(
            decode_roster(&[key_hex(1), key_hex(2)]).unwrap(),
            vec![[1u8; 64], [2u8; 64]]
        );
        const REASON: &str = "roster key must be 128 lowercase hexadecimal characters";
        // Right length (128), wrong case: refused for the case.
        let upper = key_hex(0xab).to_uppercase();
        assert_eq!(upper.len(), 128);
        assert_eq!(decode_roster(&[upper]).unwrap_err(), REASON);
        // Lowercase, but a 32-byte key: refused for the length.
        assert_eq!(
            decode_roster(&[hex::encode([1u8; 32])]).unwrap_err(),
            REASON
        );
    }

    #[test]
    fn initial_roster_is_local_plus_pinned_peers_deduplicated_and_sorted() {
        let local = [5u8; 64];
        let peers = vec![
            peer(Some(key_hex(9))),
            peer(None),
            peer(Some("not hex".to_owned())),
            peer(Some(key_hex(1))),
            peer(Some(key_hex(5))),
        ];
        assert_eq!(
            initial_roster(&local, &peers),
            vec![[1u8; 64], [5u8; 64], [9u8; 64]]
        );
        // No peer with a key: a one-key roster, which the collector skips.
        assert_eq!(initial_roster(&local, &[peer(None)]), vec![local]);
        // Over the cap: a deterministic 16-key subset, local always included
        // even when its key sorts last.
        let many: Vec<PeerNode> = (0u8..20).map(|i| peer(Some(key_hex(i)))).collect();
        let capped = initial_roster(&[250u8; 64], &many);
        assert_eq!(capped.len(), CHECKPOINT_QUORUM_V3_MAX_ROSTER);
        assert!(capped.contains(&[250u8; 64]));
    }
}
