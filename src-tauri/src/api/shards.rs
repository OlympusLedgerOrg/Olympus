//! Shard registry — operator-controlled shard creation.
//!
//! First-use of a new `shard_id` is the moment a shard is created. This module
//! puts that under operator control: a shard must be registered (and active)
//! before the ingest write path will accept a commit into it, and a shard may
//! optionally be bound to an owner account so only that account (or an
//! `admin`-scoped key) can write to it.
//!
//! Two operator models are expressible through one mechanism:
//!   1. **Admin-gated creation** — register a shard before first use; ingest
//!      rejects unregistered shards (fail-closed).
//!   2. **Assigned namespace** — bind a shard to `owner_user_id`; only that
//!      account (or admin) may write to it.
//!
//! Enforcement is unconditional and fail-closed: [`authorize_write`] is called
//! on every `POST /ingest/files` write, and an unregistered/inactive shard, or
//! a writer who is not the shard's owner, is rejected with `403`.
//!
//! Registration is admin-gated through the shared [`require_admin_auth`] gate
//! (env `OLYMPUS_ADMIN_KEY` via `x-admin-key`, or an `admin`-role + `admin`-scope
//! API key) — the same gate the rest of `/admin/*` uses.
//!
//! Lifecycle scope (current): `register`/`list` (POST/GET `/admin/shards`) plus
//! one targeted mutation, `PATCH /admin/shards/{shard_id}/checkpoint-quorum-threshold`
//! (ADR-0033's per-shard checkpoint-quorum threshold override — see
//! [`set_quorum_threshold`]). There is still no endpoint that sets
//! `active = false` or rewrites `owner_user_id`, so the `!active` branch in
//! [`authorize_write`] is reachable only by editing the `shards` row directly
//! in the DB. Deactivating or re-binding a shard is therefore a manual
//! operator action for now; a `PATCH /admin/shards/{shard_id}` is the natural
//! place to wire it up later. The `active` check stays regardless — it is the
//! fail-closed enforcement point once a row is deactivated by any means.
//!
//! Note: these handlers use sqlx's runtime query API (`query`/`query_as`) — the
//! same style as the rest of `api/` — so the new `shards` table needs no
//! compile-time offline query-cache entry.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{patch, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::admin_routes::{
    ADMIN_SHARDS, ADMIN_SHARD_QUORUM_MODE, ADMIN_SHARD_QUORUM_THRESHOLD,
};
use crate::api::ingest::sanitize_shard;
use crate::api::middleware::auth::{require_admin_auth, AuthenticatedKey};
use crate::quorum::checkpoint::{
    configured_checkpoint_threshold, configured_quorum_mode, operator_witnesses,
    quorum_mode_config_error, resolve_quorum_mode, CheckpointQuorumMode,
};
use crate::state::AppState;

// ── Error helper ──────────────────────────────────────────────────────────────

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(json!({ "detail": detail })))
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("shards: database error: {e}");
    match e {
        sqlx::Error::PoolClosed | sqlx::Error::PoolTimedOut => {
            err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable.")
        }
        sqlx::Error::Io(_) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Database connection error.",
        ),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, "Database error."),
    }
}

// ── Request / response types ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RegisterShardRequest {
    /// The `shard_id` to authorize. Must match the ingest validator
    /// (1–128 chars of `[A-Za-z0-9:._-]`).
    pub shard_id: String,
    /// Optional owner account. When set, only this `user_id` (or an
    /// `admin`-scoped key) may write to the shard.
    #[serde(default)]
    pub owner_user_id: Option<String>,
    /// Optional human-readable label.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ShardRecord {
    pub shard_id: String,
    pub owner_user_id: Option<String>,
    pub label: Option<String>,
    pub created_by: String,
    pub active: bool,
    /// ADR-0033 per-shard checkpoint-quorum threshold override. `NULL` means
    /// "use `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD`" — see
    /// [`set_quorum_threshold`].
    pub checkpoint_quorum_threshold_override: Option<i32>,
    /// Checkpoint-quorum mode override (`off`/`evidence`/`required`,
    /// PR-5). `NULL` means "use `OLYMPUS_CHECKPOINT_QUORUM_MODE`, or
    /// derive it from the threshold" — see [`set_quorum_mode`].
    pub checkpoint_quorum_mode_override: Option<String>,
}

/// `PATCH /admin/shards/{shard_id}/checkpoint-quorum-threshold` request body.
/// `threshold: None` (or the field omitted) clears the override back to the
/// env default; `Some(n)` pins `n` as this shard's checkpoint-quorum
/// threshold on the next unpinned checkpoint (see the handler doc).
#[derive(Debug, Deserialize)]
pub struct SetCheckpointQuorumThresholdRequest {
    #[serde(default)]
    pub threshold: Option<u32>,
}

/// `PATCH /admin/shards/{shard_id}/checkpoint-quorum-mode` request body.
/// `mode: None` (or omitted) clears the override back to the env mode /
/// threshold derivation; `Some("off"|"evidence"|"required")` pins this
/// shard's mode. The resulting mode/threshold/witness combination is
/// validated before anything is written.
///
/// `threshold` is optional and sets the threshold override in the same
/// write, so a change that is invalid one field at a time (`evidence`/2
/// to `off`/1) can be made at once: omitted keeps the stored threshold
/// override, `null` clears it, a number sets it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetCheckpointQuorumModeRequest {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default, deserialize_with = "present_or_null")]
    pub threshold: Option<Option<u32>>,
}

/// Tell an omitted field (`None`, via `#[serde(default)]`) from an
/// explicit `null` (`Some(None)`).
fn present_or_null<'de, D>(deserializer: D) -> Result<Option<Option<u32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u32>::deserialize(deserializer).map(Some)
}

/// The `threshold` range check both quorum PATCH handlers apply.
fn checkpoint_threshold_range_error(threshold: Option<u32>) -> Option<ApiError> {
    match threshold {
        // Upper-bounded by i32::MAX: the column is a Postgres INTEGER, and an
        // unchecked `as i32` cast would wrap a larger u32 negative, surfacing
        // as a DB CHECK-constraint failure (a 500-ish error) instead of a
        // clean 422.
        Some(t) if t < 1 || t > i32::MAX as u32 => Some(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "threshold must be in 1..=2147483647 (a zero checkpoint-quorum threshold can \
             never be satisfied, and the column is a Postgres INTEGER); omit threshold or \
             pass null to clear the override.",
        )),
        _ => None,
    }
}

// ── Shard-id validation ───────────────────────────────────────────────────────

/// Delegates to the shared `sanitize_shard` validator in `api::ingest` to
/// ensure the registration path and the ingest write path enforce the same
/// rule (audit F-8): non-empty, ≤128 chars, `[A-Za-z0-9:._-]` only. A shard
/// that can be registered but never written (or vice-versa) would be a footgun.
fn valid_shard_id(s: &str) -> bool {
    sanitize_shard(s)
}

/// The registered shard, other than `shard_id` itself, whose 64-bit SMT shard
/// prefix equals `shard_id`'s, if any.
///
/// A record's tree key names its shard only by that prefix, so two shards
/// sharing it share one subtree: the same record identity maps to one key in
/// both, the write-once tree refuses whichever comes second, and each shard's
/// signed subtree root covers the other's records. Two such names take about
/// 2^32 hashes to find (deep audit C1-P3-5, A5-P3-2), so registration refuses
/// the second.
fn colliding_registered_shard<'a>(
    shard_id: &str,
    registered: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let prefix = olympus_crypto::smt::shard_prefix(shard_id);
    registered
        .into_iter()
        .find(|other| *other != shard_id && olympus_crypto::smt::shard_prefix(other) == prefix)
}

/// Normalise an optional string field: trim, then treat blank as absent.
fn norm_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

// ── Route: POST /admin/shards — register (authorize) a shard ────────────────────

/// Register a shard. Admin-gated. Idempotency: registering an already-registered
/// `shard_id` returns `409 CONFLICT` rather than silently overwriting its
/// owner/label. (Re-binding an existing shard's owner has no endpoint yet — it
/// requires a direct DB edit; see the module-level lifecycle note.)
async fn register_shard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterShardRequest>,
) -> Result<(StatusCode, Json<ShardRecord>), ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    require_admin_auth(&headers, pool).await?;

    let shard_id = req.shard_id.trim();
    if !valid_shard_id(shard_id) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "shard_id must be 1–128 chars of [A-Za-z0-9:._-].",
        ));
    }
    let owner = norm_opt(req.owner_user_id);
    let label = norm_opt(req.label);

    // Reject a binding to a non-existent owner up front. The `shards` table
    // intentionally has no FK on `owner_user_id` (the authorization model
    // compares `authed.user_id` strings, and a FK would couple shard lifecycle
    // to user-row deletion), so the existence check is enforced here instead.
    // Inline query to match the rest of `api/` — this codebase has no
    // repository layer; every handler uses sqlx directly.
    if let Some(ref owner_id) = owner {
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1")
            .bind(owner_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
        if exists.is_none() {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "owner_user_id does not reference an existing user.",
            ));
        }
    }

    // The prefix check and the insert share one transaction under one
    // advisory lock, so two concurrent registrations of a colliding pair
    // cannot both pass the check.
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('register_shard'))")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let registered: Vec<String> = sqlx::query_scalar("SELECT shard_id FROM shards")
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
    if let Some(other) = colliding_registered_shard(shard_id, registered.iter().map(String::as_str))
    {
        // Both ids passed `valid_shard_id`, so they hold only [A-Za-z0-9:._-].
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "shard_id shares an SMT shard prefix with registered shard {other:?}; \
                 choose another shard_id."
            ),
        ));
    }

    let rec: Option<ShardRecord> = sqlx::query_as::<_, ShardRecord>(
        r#"
        INSERT INTO shards (shard_id, owner_user_id, label, created_by)
        VALUES ($1, $2, $3, 'admin')
        ON CONFLICT (shard_id) DO NOTHING
        RETURNING shard_id, owner_user_id, label, created_by, active,
                  checkpoint_quorum_threshold_override,
                  checkpoint_quorum_mode_override
        "#,
    )
    .bind(shard_id)
    .bind(owner.as_deref())
    .bind(label.as_deref())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    match rec {
        Some(r) => {
            tx.commit().await.map_err(db_err)?;
            Ok((StatusCode::CREATED, Json(r)))
        }
        // ON CONFLICT DO NOTHING returned no row: shard already registered.
        None => Err(err(StatusCode::CONFLICT, "shard_id already registered.")),
    }
}

// ── Route: GET /admin/shards — list registered shards ───────────────────────────

async fn list_shards(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ShardRecord>>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    require_admin_auth(&headers, pool).await?;

    let rows: Vec<ShardRecord> = sqlx::query_as::<_, ShardRecord>(
        r#"
        SELECT shard_id, owner_user_id, label, created_by, active,
               checkpoint_quorum_threshold_override,
               checkpoint_quorum_mode_override
        FROM shards
        ORDER BY created_at ASC
        "#,
    )
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    Ok(Json(rows))
}

// ── Route: PATCH /admin/shards/{shard_id}/checkpoint-quorum-threshold ──────────

/// Set (or clear) this shard's checkpoint-quorum threshold override
/// (ADR-0033 "per-checkpoint threshold override"). Admin-gated, like the rest
/// of `/admin/shards`.
///
/// `threshold: Some(n)` (`n >= 1`) pins the shard's next *unpinned* checkpoint
/// quorum collection round to threshold `n` instead of
/// `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` — see
/// [`resolved_checkpoint_quorum_config`], read by
/// `federation::checkpoint_cosign::collect_and_store_checkpoint_quorum`.
/// `threshold: None` clears the override back to the env default. Since a
/// checkpoint's `(threshold, roster)` are pinned once on first collection
/// attempt (`quorum::checkpoint::pin_checkpoint_quorum_v3`, insert-only —
/// ADR-0033 "why pin on first attempt, not first success"), setting or
/// clearing this override never retroactively changes an already-pinned
/// checkpoint row; it only takes effect on the next one.
///
/// Deliberately does NOT validate `threshold` against the live trusted-peer
/// count — that set is dynamic and already checked at pin time (an
/// unsatisfiable threshold is skipped-and-logged there, not pinned), so
/// duplicating the check here would just be a second, driftable source of
/// truth. `Some(0)` is rejected (`422`) the same way
/// `configured_checkpoint_threshold` floors a zero env value to `1` — a zero
/// threshold is never satisfiable — but here it is a hard rejection rather
/// than a silent clamp, since this is an explicit operator action.
async fn set_quorum_threshold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(shard_id): Path<String>,
    Json(req): Json<SetCheckpointQuorumThresholdRequest>,
) -> Result<Json<ShardRecord>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    require_admin_auth(&headers, pool).await?;

    if let Some(e) = checkpoint_threshold_range_error(req.threshold) {
        return Err(e);
    }

    // The resulting (mode, threshold) combination must be runnable:
    // a required-mode shard may not be lowered to threshold 1, an
    // off-mode shard may not be raised above it, and so on. Checked
    // against the shard's mode override (or env/derived mode) before
    // writing, so a bad combination is a 422 here, not a stalled or
    // silently weakened shard later.
    // Validate and write under one row lock, so a concurrent mode PATCH
    // cannot change the setting this check validated against.
    let mut tx = pool.begin().await.map_err(db_err)?;
    let current: Option<(Option<i32>, Option<String>)> = sqlx::query_as(
        "SELECT checkpoint_quorum_threshold_override, checkpoint_quorum_mode_override \
           FROM shards WHERE shard_id = $1 FOR UPDATE",
    )
    .bind(&shard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some((_current_threshold, current_mode)) = current else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "shard_id is not registered — register it via POST /admin/shards first.",
        ));
    };
    let threshold = req
        .threshold
        .unwrap_or_else(configured_checkpoint_threshold);
    let mode = resolve_quorum_mode(
        current_mode
            .as_deref()
            .and_then(CheckpointQuorumMode::parse),
        configured_quorum_mode(),
        threshold,
    );
    if let Some(reason) = quorum_mode_config_error(mode, threshold, operator_witnesses().is_empty())
    {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &reason));
    }

    let rec: Option<ShardRecord> = sqlx::query_as::<_, ShardRecord>(
        r#"
        UPDATE shards
           SET checkpoint_quorum_threshold_override = $1
         WHERE shard_id = $2
        RETURNING shard_id, owner_user_id, label, created_by, active,
                  checkpoint_quorum_threshold_override,
                  checkpoint_quorum_mode_override
        "#,
    )
    .bind(req.threshold.map(|t| t as i32))
    .bind(&shard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    rec.map(Json).ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "shard_id is not registered — register it via POST /admin/shards first.",
        )
    })
}

/// Set (or clear) this shard's checkpoint-quorum mode override
/// (checkpoint-quorum PR-5). Admin-gated, like the threshold endpoint.
///
/// `mode: Some("required")` makes acceptance of this shard's peer
/// checkpoints wait for an anchored-satisfied witness quorum
/// (`quarantined_pending_witness` until promotion); `evidence`
/// collects and labels without gating; `off` disables quorum for the
/// shard. `mode: None` clears back to `OLYMPUS_CHECKPOINT_QUORUM_MODE`
/// or derivation from the threshold. The resulting
/// mode/threshold/witness combination is validated first: required
/// needs a resolved threshold of at least 2 and operator-listed
/// witnesses (`OLYMPUS_CHECKPOINT_QUORUM_WITNESSES`), evidence needs
/// at least 2, off needs exactly 1 — an invalid combination is a
/// `422`, never a silently stalled or weakened shard. The optional
/// `threshold` field changes the threshold override in the same
/// update (omitted keeps it, `null` clears it, a number sets it), so
/// moving between `off` and an `M >= 2` mode needs no invalid
/// intermediate state.
async fn set_quorum_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(shard_id): Path<String>,
    Json(req): Json<SetCheckpointQuorumModeRequest>,
) -> Result<Json<ShardRecord>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    require_admin_auth(&headers, pool).await?;

    let mode_override = match &req.mode {
        Some(raw) => Some(CheckpointQuorumMode::parse(raw).ok_or_else(|| {
            err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "mode must be \"off\", \"evidence\" or \"required\"; omit mode or pass \
                 null to clear the override.",
            )
        })?),
        None => None,
    };
    if let Some(e) = req.threshold.and_then(checkpoint_threshold_range_error) {
        return Err(e);
    }
    // Validate and write under one row lock, so a concurrent threshold
    // PATCH cannot change the setting this check validated against.
    let mut tx = pool.begin().await.map_err(db_err)?;
    let current: Option<(Option<i32>,)> = sqlx::query_as(
        "SELECT checkpoint_quorum_threshold_override FROM shards WHERE shard_id = $1 FOR UPDATE",
    )
    .bind(&shard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some((stored_threshold_override,)) = current else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "shard_id is not registered — register it via POST /admin/shards first.",
        ));
    };
    let threshold_override: Option<i32> = match req.threshold {
        Some(requested) => requested.map(|t| t as i32),
        None => stored_threshold_override,
    };
    let threshold = threshold_override
        .map(|t| t.max(1) as u32)
        .unwrap_or_else(configured_checkpoint_threshold);
    let mode = resolve_quorum_mode(mode_override, configured_quorum_mode(), threshold);
    if let Some(reason) = quorum_mode_config_error(mode, threshold, operator_witnesses().is_empty())
    {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &reason));
    }

    let rec: Option<ShardRecord> = sqlx::query_as::<_, ShardRecord>(
        r#"
        UPDATE shards
           SET checkpoint_quorum_mode_override = $1,
               checkpoint_quorum_threshold_override = $3
         WHERE shard_id = $2
        RETURNING shard_id, owner_user_id, label, created_by, active,
                  checkpoint_quorum_threshold_override,
                  checkpoint_quorum_mode_override
        "#,
    )
    .bind(mode_override.map(|m| m.as_str()))
    .bind(&shard_id)
    .bind(threshold_override)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    rec.map(Json).ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "shard_id is not registered — register it via POST /admin/shards first.",
        )
    })
}

/// The resolved `(mode, threshold)` for a shard: per-shard overrides
/// win over the env mode/threshold, and an unset mode derives from
/// the resolved threshold (evidence at `M >= 2`, off at `M = 1`).
pub async fn resolved_checkpoint_quorum_config(
    pool: &sqlx::PgPool,
    shard_id: &str,
) -> Result<(CheckpointQuorumMode, u32), sqlx::Error> {
    // Both overrides in one statement, so a concurrent admin write
    // cannot pair one shard's old threshold with its new mode.
    let row: Option<(Option<i32>, Option<String>)> = sqlx::query_as(
        "SELECT checkpoint_quorum_threshold_override, checkpoint_quorum_mode_override \
           FROM shards WHERE shard_id = $1",
    )
    .bind(shard_id)
    .fetch_optional(pool)
    .await?;
    let (threshold_override, mode_override) = row.unwrap_or((None, None));
    let threshold = threshold_override
        .map(|t| t.max(1) as u32)
        .unwrap_or_else(configured_checkpoint_threshold);
    let mode_override = mode_override.and_then(|m| {
        let parsed = CheckpointQuorumMode::parse(&m);
        if parsed.is_none() {
            tracing::error!(
                shard = %shard_id,
                "stored checkpoint quorum mode override {m:?} is not off/evidence/required; ignoring it"
            );
        }
        parsed
    });
    let mode = resolve_quorum_mode(mode_override, configured_quorum_mode(), threshold);
    Ok((mode, threshold))
}

// ── Fail-closed write gate ──────────────────────────────────────────────────────

/// Authorize a write (ingest commit) to `shard_id`. Called unconditionally on
/// the ingest path — enforcement is always on (fail-closed).
///
/// Returns:
///   * `Ok(())` if the shard is registered + active and the writer is permitted;
///   * `403 FORBIDDEN` if the shard is unregistered/inactive (creating it
///     requires an operator) or the writer is not its assigned owner;
///   * `503` if the DB is unavailable; `500` on a query error.
///
/// `admin`-scoped keys bypass the owner check but still require the shard to be
/// registered and active — an admin can write into any registered shard, but
/// even an admin cannot conjure an unregistered one through the ingest path
/// (that must go through `POST /admin/shards`, keeping creation auditable).
pub async fn authorize_write(
    state: &AppState,
    authed: &AuthenticatedKey,
    shard_id: &str,
) -> Result<(), ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let row: Option<(Option<String>, bool)> =
        sqlx::query_as(r#"SELECT owner_user_id, active FROM shards WHERE shard_id = $1"#)
            .bind(shard_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;

    // Unregistered shard: first use must be authorized by an operator.
    let (owner_user_id, active) = row.ok_or_else(|| {
        err(
            StatusCode::FORBIDDEN,
            "shard_id is not registered — an operator must register it via POST /admin/shards \
             before it can be written to.",
        )
    })?;
    if !active {
        return Err(err(StatusCode::FORBIDDEN, "shard_id is deactivated."));
    }

    // Assigned-namespace enforcement. `admin`-scoped keys bypass the owner check.
    if let Some(owner) = owner_user_id {
        let is_owner = authed.user_id.to_string() == owner;
        if !is_owner && !authed.has_scope("admin") {
            return Err(err(
                StatusCode::FORBIDDEN,
                "API key is not authorized to write to this shard.",
            ));
        }
    }

    Ok(())
}

// ── Router ──────────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    Router::new()
        .route(ADMIN_SHARDS, post(register_shard).get(list_shards))
        .route(ADMIN_SHARD_QUORUM_THRESHOLD, patch(set_quorum_threshold))
        .route(ADMIN_SHARD_QUORUM_MODE, patch(set_quorum_mode))
}

// ── Tests ────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_shard_id_accepts_legal_ids() {
        for s in ["files", "shard-1", "a.b_c", "ns:sub:1", &"x".repeat(128)] {
            assert!(valid_shard_id(s), "{s:?} should be valid");
        }
    }

    #[test]
    fn valid_shard_id_rejects_illegal_ids() {
        assert!(!valid_shard_id(""), "empty must be rejected");
        assert!(!valid_shard_id(&"x".repeat(129)), "over 128 chars rejected");
        for s in [
            "has space",
            "slash/here",
            "uni\u{00e9}code",
            "semi;colon",
            "back\\slash",
        ] {
            assert!(!valid_shard_id(s), "{s:?} should be rejected");
        }
    }

    /// Two shard ids with equal 64-bit SMT prefixes, found by the deep audit.
    const COLLIDING_A: &str = "s-d3b6a4065e6fe7fd";
    const COLLIDING_B: &str = "s-3f84e6b3a20a5379";

    #[test]
    fn colliding_registered_shard_finds_a_prefix_twin() {
        assert!(valid_shard_id(COLLIDING_A) && valid_shard_id(COLLIDING_B));
        assert_eq!(
            colliding_registered_shard(COLLIDING_B, ["files", COLLIDING_A]),
            Some(COLLIDING_A)
        );
        assert_eq!(
            colliding_registered_shard(COLLIDING_A, [COLLIDING_B]),
            Some(COLLIDING_B)
        );
    }

    #[test]
    fn colliding_registered_shard_ignores_itself_and_unrelated_shards() {
        // The same id is the plain duplicate case, answered by the insert.
        assert_eq!(colliding_registered_shard(COLLIDING_A, [COLLIDING_A]), None);
        assert_eq!(
            colliding_registered_shard("files", ["shard-1", COLLIDING_A]),
            None
        );
    }

    #[test]
    fn norm_opt_blanks_to_none() {
        assert_eq!(norm_opt(None), None);
        assert_eq!(norm_opt(Some("  ".to_owned())), None);
        assert_eq!(norm_opt(Some("".to_owned())), None);
        assert_eq!(norm_opt(Some("  abc ".to_owned())), Some("abc".to_owned()));
    }
}
