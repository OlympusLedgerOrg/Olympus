//! HTTP routes for P2P federation.
//!
//! Two sets of routes:
//! - **Public (Tor-exposed)**: identity, checkpoint push/pull — served on the hidden service.
//! - **Admin (local-only)**: peer management, checkpoint listing, status.

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, StatusCode},
    response::Response,
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use serde::Deserialize;
use uuid::Uuid;

use super::checkpoint;
use super::equivocation;
use super::peer::{self, AddPeerError, AddPeerRequest, UpdateTrustRequest};
use super::smt_reconcile::reconcile_smt_handler as reconcile_smt;
use crate::anchoring::anchor_store::{self, CheckpointAnchor};
use crate::anchoring::consistency_serving::{
    serve_consistency_proof, ConsistencyEnvelope, MAX_CONSISTENCY_PROOF_REQUEST_BYTES,
};
use crate::api::admin_routes::{
    FEDERATION_ANCHORS, FEDERATION_CHECKPOINTS, FEDERATION_IDENTITY_ROTATE, FEDERATION_PEER,
    FEDERATION_PEERS, FEDERATION_PEER_TRUST, FEDERATION_SMT_RECONCILE, FEDERATION_STATUS,
};
use crate::api::middleware::auth::AuthenticatedKey;
use crate::state::{AppState, RateLimitOrigin};

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

fn db_or_503(state: &AppState) -> Result<&sqlx::PgPool, ApiError> {
    state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"))
}

/// Audit H-10: every admin handler must gate on `AuthenticatedKey` +
/// `admin` scope. Defense in depth against the Tor proxy reaching the
/// admin surface (the separate-listener fix is a follow-up; this auth
/// gate is the primary protection — Tor traffic never carries an API
/// key, so every admin route 401s regardless of routing).
fn require_admin(auth: &AuthenticatedKey) -> Result<(), ApiError> {
    if auth.has_admin_authority() {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "admin role and admin scope required",
        ))
    }
}

// ── Tor-exposed routes (hidden service) ─────────────────────────────────────

/// GET /federation/identity — this node's onion address, BJJ pubkey and
/// checkpoint SLH-DSA public key with its key ID. A peer pins the SLH-DSA key
/// (`pq_public_key_hex` in `POST /federation/peers`) to verify this node's
/// wire-v7 checkpoints; both are `null` until the checkpoint key is loaded.
async fn get_identity(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let config = state
        .federation_config
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Federation not enabled"))?;

    let pubkey = state
        .bjj_authority_pubkey
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "BJJ key not configured"))?;

    let x = crate::zk::proof::fr_to_decimal(&pubkey.x);
    let y = crate::zk::proof::fr_to_decimal(&pubkey.y);
    let pq_key = crate::anchoring::checkpoint_pq::local_public_key();

    Ok(Json(serde_json::json!({
        "onion_address": config.onion_address,
        "bjj_pubkey_x": x,
        "bjj_pubkey_y": y,
        "pq_public_key_hex": pq_key.map(hex::encode),
        "pq_key_id_hex": pq_key
            .map(|key| hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key))),
    })))
}

/// POST /federation/checkpoint — receive a checkpoint from a peer (push model).
///
/// Audit H-11 / M-5 / H-12: every gate now lives in
/// [`super::verify::verify_and_store`] so push (this handler) and pull
/// (`gossip::process_received_checkpoint`) share the same sig-then-
/// proof-then-equivocation pipeline. Anything that fails before the
/// store step returns a 403 with the specific reason; nothing is
/// persisted and no equivocation flag fires on unverified data.
async fn receive_checkpoint(
    State(state): State<AppState>,
    // Strict JCS-on-receive: take the raw body bytes (not Axum's
    // permissive `Json` extractor) and require them to be byte-exact
    // RFC 8785 canonical JSON. A peer that emits any other valid JSON
    // shape (different key ordering, different number rendering,
    // whitespace, etc.) is rejected here with a 400. Matches the
    // emit side in `checkpoint::canonical_checkpoint_bytes` and the
    // pull-side receive in `gossip::pull_checkpoint`.
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cp = checkpoint::parse_canonical_checkpoint(&body)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let pool = db_or_503(&state)?;
    let config = state
        .federation_config
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Federation not enabled"))?;

    // Match the peer by the checkpoint's signing key ID, which the peer's
    // registration pinned. This lookup is not the security boundary: a
    // non-matching sender just gets a 403, and the real authentication is
    // `verify_and_store`'s signature check against the pinned key.
    let peer: Option<super::peer::PeerNode> = sqlx::query_as(
        "SELECT * FROM peer_nodes
         WHERE trust_status = 'trusted'
           AND removed_at IS NULL
           AND pq_key_id_hex = $1",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .fetch_optional(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;

    let peer = match peer {
        Some(p) => p,
        None => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "No trusted peer matches this checkpoint",
            ));
        }
    };

    let outcome = super::verify::verify_and_store(pool, config, &peer, &cp)
        .await
        .map_err(|e| err(StatusCode::FORBIDDEN, &format!("checkpoint rejected: {e}")))?;

    Ok(Json(serde_json::json!({
        "stored": !outcome.replayed,
        "checkpoint_id": outcome.checkpoint_id,
        "signature_verified": outcome.signature_verified,
        "proof_verified": outcome.proof_verified,
        "equivocation_detected": outcome.equivocation_detected,
        "equivocation_proven": outcome.equivocation_proven,
        "auto_blocked": outcome.auto_blocked,
        "replayed": outcome.replayed,
        // Phase 3 PR-3: push announces, pull anchors. The status tells
        // an honest sender whether it is anchored at this peer yet,
        // and names the anchor it was judged against.
        "acceptance_status": outcome.acceptance_status,
        "anchor_size": outcome.anchor_size,
        "anchor_root": outcome.anchor_root,
        "anchor_frozen": outcome.anchor_frozen,
    })))
}

/// GET /federation/checkpoint/latest — this node's latest checkpoint.
///
/// Returns a raw `Response` (not Axum's `Json` wrapper) so the body is
/// Olympus canonical JSON (JCS structure plus the NFC and exact-decimal
/// divergences) — every byte that crosses the wire on the pull path is
/// byte-identical for the same logical checkpoint (the `AGENTS.md`
/// invariant). The push path in `gossip::push_checkpoint`
/// uses the same `canonical_checkpoint_bytes` helper.
#[derive(Deserialize)]
struct LatestCheckpointQuery {
    /// Phase 3 PR-4: pull one shard's latest instead of the single
    /// latest-by-timestamp checkpoint, so per-(signer, shard) gossip
    /// tracking is not starved by another shard's newer checkpoint.
    shard_id: Option<String>,
}

async fn get_latest_checkpoint(
    State(state): State<AppState>,
    Query(query): Query<LatestCheckpointQuery>,
) -> Result<Response, ApiError> {
    let pool = db_or_503(&state)?;

    let built = match &query.shard_id {
        Some(shard_id) => {
            if !crate::api::ingest::sanitize_shard(shard_id) {
                return Err(err(StatusCode::BAD_REQUEST, "shard_id is invalid"));
            }
            checkpoint::build_own_checkpoint_for_shard(pool, shard_id).await
        }
        None => checkpoint::build_own_checkpoint(pool).await,
    };
    match built {
        Ok(Some((cp, _id))) => {
            let bytes = checkpoint::canonical_checkpoint_bytes(&cp)
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(bytes))
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("response: {e}")))
        }
        Ok(None) => Err(err(StatusCode::NOT_FOUND, "No checkpoint data yet")),
        Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, &e)),
    }
}

// ── Admin routes (local API only) ───────────────────────────────────────────

async fn list_peers(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
) -> Result<Json<Vec<peer::PeerNode>>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    peer::list_peers(pool)
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))
}

async fn add_peer_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Json(req): Json<AddPeerRequest>,
) -> Result<(StatusCode, Json<peer::PeerNode>), ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    match peer::add_peer(pool, &req).await {
        Ok(p) => Ok((StatusCode::CREATED, Json(p))),
        // Audit M-8 / L-03: malformed peer identity material is a client
        // bug, not a server bug — surface it as 400 with the specific
        // reason instead of collapsing into a generic 500.
        Err(AddPeerError::InvalidOnionAddress(reason)) => Err(err(
            StatusCode::BAD_REQUEST,
            &format!("invalid onion address: {reason}"),
        )),
        Err(AddPeerError::InvalidPubkey(reason)) => Err(err(
            StatusCode::BAD_REQUEST,
            &format!("invalid BJJ pubkey: {reason}"),
        )),
        Err(AddPeerError::InvalidPqKey(reason)) => Err(err(
            StatusCode::BAD_REQUEST,
            &format!("invalid checkpoint SLH-DSA key: {reason}"),
        )),
        Err(AddPeerError::DuplicateIdentity) => Err(err(
            StatusCode::CONFLICT,
            "This BJJ signing identity is already registered under another peer record",
        )),
        Err(AddPeerError::DuplicatePqIdentity) => Err(err(
            StatusCode::CONFLICT,
            "This checkpoint SLH-DSA key is already registered under another peer record",
        )),
        Err(AddPeerError::Db(e)) => {
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))
        }
    }
}

/// Phase 3 PR-1 anchor administration. Registering a peer and trusting
/// a history are different acts: this endpoint is the operator action
/// that pins (or TOFU-confirms, or genesis-anchors) one
/// `(signer_key_id, shard)` anchor. Setting the anchor runs the
/// promotion loop so an honest quarantined backlog anchors without
/// waiting for the next arrival; the response echoes the anchor after
/// promotion, and every set/re-pin appends an audit event (see
/// `anchoring::anchor_store`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAnchorRequest {
    signer_key_id: String,
    shard: String,
    size: i64,
    root: String,
    /// `pin` (default), `tofu`, or `genesis`.
    #[serde(default = "default_anchor_source")]
    source: String,
    #[serde(default)]
    note: Option<String>,
}

fn default_anchor_source() -> String {
    "pin".to_owned()
}

async fn list_anchors_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
) -> Result<Json<Vec<CheckpointAnchor>>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    anchor_store::list_anchors(pool)
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

async fn set_anchor_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Json(req): Json<SetAnchorRequest>,
) -> Result<(StatusCode, Json<CheckpointAnchor>), ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    // Malformed anchor material is a client bug, not a server bug.
    if let Err(reason) = anchor_store::validate_anchor_input(
        &req.signer_key_id,
        &req.shard,
        req.size,
        &req.root,
        &req.source,
    ) {
        return Err(err(StatusCode::BAD_REQUEST, &reason));
    }
    let anchor = anchor_store::set_anchor(
        pool,
        &req.signer_key_id,
        &req.shard,
        req.size,
        &req.root,
        &req.source,
        "admin-api",
        req.note.as_deref(),
    )
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    // Promotion after pinning is part of the operator action; a
    // promotion failure is reported, not hidden behind a 201.
    let promoted = super::verify::promote_after_anchor_set(pool, &req.signer_key_id, &req.shard)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok((StatusCode::CREATED, Json(promoted.unwrap_or(anchor))))
}

async fn remove_peer_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Path(peer_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    let removed = peer::remove_peer(pool, peer_id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;
    if removed {
        Ok(Json(serde_json::json!({
            "removed": true,
            "evidence_retained": true
        })))
    } else {
        Err(err(StatusCode::NOT_FOUND, "Peer not found"))
    }
}

async fn update_trust_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Path(peer_id): Path<Uuid>,
    Json(req): Json<UpdateTrustRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    let updated = peer::update_trust(pool, peer_id, &req.trust_status)
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    if updated {
        Ok(Json(serde_json::json!({ "updated": true })))
    } else {
        Err(err(StatusCode::NOT_FOUND, "Peer not found"))
    }
}

#[derive(Deserialize)]
struct CheckpointListQuery {
    peer_id: Option<Uuid>,
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

async fn list_checkpoints(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Query(q): Query<CheckpointListQuery>,
) -> Result<Json<Vec<checkpoint::StoredCheckpoint>>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;
    let limit = q.limit.clamp(1, 1000);
    checkpoint::list_peer_checkpoints(pool, q.peer_id, limit)
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))
}

/// GET /federation/status — federation health summary.
async fn federation_status(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&auth)?;
    let pool = db_or_503(&state)?;

    let config = state.federation_config.as_ref();
    let enabled = config.map(|c| c.enabled).unwrap_or(false);
    let onion = config.and_then(|c| c.onion_address.clone());

    let peer_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM peer_nodes WHERE trust_status = 'trusted'")
            .fetch_one(pool)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;

    let checkpoint_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM peer_checkpoints")
        .fetch_one(pool)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;

    let equiv_count = equivocation::equivocation_count(pool)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;

    // Pending-witness rows are visible, never silently stalled: the
    // count names how many anchored checkpoints required mode is
    // holding for a satisfying witness envelope.
    let pending_witness_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM peer_checkpoints
          WHERE acceptance_status = 'quarantined_pending_witness'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB: {e}")))?;

    Ok(Json(serde_json::json!({
        "enabled": enabled,
        "onion_address": onion,
        "trusted_peers": peer_count.0,
        "total_checkpoints": checkpoint_count.0,
        "equivocation_events": equiv_count,
        "pending_witness_checkpoints": pending_witness_count.0,
    })))
}

/// `POST /federation/consistency-proof` request: three small fields.
/// Sizes are `i64` so negative values reach handler validation (422)
/// instead of an extractor parse rejection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsistencyProofRequest {
    shard_id: String,
    prior_size: i64,
    size: i64,
}

/// POST /federation/consistency-proof — serve the consistency proof
/// `prior_size -> size` for one of this node's own checkpoints
/// (Phase 3 PR-2 serving; PR-3 acceptance pulls through this door).
///
/// No signer authentication for soundness (plan §1): the nodes fold to
/// the requester's pinned anchor root and the signed checkpoint root,
/// or they do not. The envelope carries no `prior_root` — the
/// requester's pin supplies it. Abuse is bounded by the shared proof
/// budget in `anchoring::consistency_serving` (separate rate bucket,
/// generation semaphore, cache), charged explicitly here so the local
/// door pays too. Only checkpoint sizes are served: `size` must be a
/// stored own-checkpoint size and `prior_size` anchor-plausible
/// (0 or a stored own-checkpoint size).
async fn consistency_proof(
    State(state): State<AppState>,
    origin: Option<Extension<RateLimitOrigin>>,
    Json(req): Json<ConsistencyProofRequest>,
) -> Result<Json<ConsistencyEnvelope>, ApiError> {
    let pool = db_or_503(&state)?;
    let prior_size = u64::try_from(req.prior_size)
        .map_err(|_| err(StatusCode::UNPROCESSABLE_ENTITY, "prior_size must be >= 0"))?;
    let size = u64::try_from(req.size)
        .map_err(|_| err(StatusCode::UNPROCESSABLE_ENTITY, "size must be >= 0"))?;
    let origin = origin
        .map(|Extension(o)| o)
        .unwrap_or(RateLimitOrigin::Local);
    serve_consistency_proof(pool, origin, &req.shard_id, prior_size, size)
        .await
        .map(Json)
        .map_err(|e| {
            if matches!(
                e,
                crate::anchoring::consistency_serving::ProofServingError::Internal(_)
            ) {
                tracing::error!("federation consistency-proof: {e}");
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "consistency proof unavailable",
                )
            } else {
                err(e.status_code(), &e.to_string())
            }
        })
}

// ── Routers ─────────────────────────────────────────────────────────────────

/// Routes exposed on the Tor hidden service (peer-facing).
pub fn tor_router() -> Router<AppState> {
    // Tight per-route inbound body limits. Without these the only cap on a
    // pushed body is the global 128 MB DefaultBodyLimit (server/mod.rs), and a
    // trusted-but-misbehaving (or pre-auth) peer can make us buffer up to 128 MB
    // before the post-parse auth check rejects it. The caps mirror the existing
    // OUTBOUND read limits (which only bound responses we read from peers), now
    // applied to the INBOUND request a peer pushes to us.
    Router::new()
        .route("/federation/identity", get(get_identity))
        .route(
            "/federation/checkpoint",
            post(receive_checkpoint)
                .layer(DefaultBodyLimit::max(super::gossip::MAX_CHECKPOINT_BYTES)),
        )
        .route("/federation/checkpoint/latest", get(get_latest_checkpoint))
        .route(
            "/federation/consistency-proof",
            post(consistency_proof)
                .layer(DefaultBodyLimit::max(MAX_CONSISTENCY_PROOF_REQUEST_BYTES)),
        )
        .route(
            "/federation/cosign",
            post(super::cosign::cosign_credential)
                .layer(DefaultBodyLimit::max(super::cosign::MAX_COSIGN_BYTES)),
        )
        .route(
            "/federation/checkpoint-cosign",
            post(super::checkpoint_cosign::checkpoint_cosign).layer(DefaultBodyLimit::max(
                super::checkpoint_cosign::MAX_CHECKPOINT_COSIGN_BYTES,
            )),
        )
        .route(
            "/federation/persistence-challenge",
            post(super::persistence_challenge::persistence_challenge).layer(DefaultBodyLimit::max(
                super::persistence_challenge::MAX_CHALLENGE_BYTES,
            )),
        )
}

/// POST /federation/identity/rotate — wipe the persisted hidden-service
/// identity material so the next process start mints a new `.onion`
/// address (audit M-F2).
///
/// This is a foot-gun: every peer that pinned the old onion address
/// becomes unreachable until the operator re-publishes the new one and
/// peers re-add this node. Gated on `admin` scope and only enabled when
/// federation has been bootstrapped at least once (so
/// `federation_state_dir` is populated). See `docs/federation.md`.
async fn rotate_identity(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&auth)?;
    let state_dir = state.federation_state_dir.as_ref().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Federation has never been bootstrapped on this node; \
             nothing to rotate. Start the hidden service first.",
        )
    })?;
    let removed = super::tor::wipe_hidden_service_keys(state_dir).map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("failed to wipe hidden-service keys: {e}"),
        )
    })?;
    tracing::warn!(
        "federation: hidden-service identity wiped ({} entr{} removed); \
         restart the process to mint a new .onion address",
        removed,
        if removed == 1 { "y" } else { "ies" },
    );
    Ok(Json(serde_json::json!({
        "wiped_entries": removed,
        "next_step": "Restart the Olympus desktop process to bring up a fresh hidden service. \
                      The new .onion address will be logged at startup. Existing peers must be \
                      re-added with the new address — see docs/federation.md.",
    })))
}

/// Routes exposed on the local admin API only.
pub fn admin_router() -> Router<AppState> {
    Router::new()
        .route(FEDERATION_PEERS, get(list_peers))
        .route(FEDERATION_PEERS, post(add_peer_handler))
        // One method per `.route(...)` line: the admin_routes source scan
        // only sees single-line registrations (same pattern as PEERS).
        .route(FEDERATION_ANCHORS, get(list_anchors_handler))
        .route(FEDERATION_ANCHORS, post(set_anchor_handler))
        .route(FEDERATION_PEER, delete(remove_peer_handler))
        .route(FEDERATION_PEER_TRUST, put(update_trust_handler))
        .route(FEDERATION_CHECKPOINTS, get(list_checkpoints))
        .route(FEDERATION_STATUS, get(federation_status))
        .route(FEDERATION_IDENTITY_ROTATE, post(rotate_identity))
        .route(FEDERATION_SMT_RECONCILE, post(reconcile_smt))
}
