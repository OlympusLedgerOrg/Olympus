//! Admin user-management routes.
//!
//! Gated by [`require_admin_auth`] — accepts either the operator-only
//! `OLYMPUS_ADMIN_KEY` env var (sent via the `x-admin-key` header) OR a
//! regular API key whose owning user has `role = 'admin'` and whose
//! scope set contains `admin`. The dual path eliminates a second root
//! credential with divergent policy; normal API-key revocation and role
//! demotion both immediately revoke admin access. Lets the operator:
//!
//! * `GET /admin/users` — list users + their key scopes (no raw keys).
//! * `POST /admin/users/{user_id}/keys` — mint a fresh API key with
//!   chosen scopes. Raw key returned ONCE.
//! * `PATCH /admin/keys/{key_id}/scopes` — update an existing key's
//!   scope set.
//! * `DELETE /admin/keys/{key_id}` — soft-revoke a key (stamp
//!   `revoked_at`; the row is retained for audit).
//! * `PATCH /admin/users/{user_id}/role` — promote/demote
//!   (`user` / `admin`).
//!
//! Together these eliminate the operator-SQL pattern: any user can be
//! brought up to admin / commit / verify scope from the desktop UI
//! without psql or shell access. The `OLYMPUS_ADMIN_KEY` gate is the
//! root of trust — see [`super::keys::require_admin_key`].

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, patch, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::api::admin_routes::{
    ADMIN_KEY, ADMIN_KEY_SCOPES, ADMIN_USERS, ADMIN_USER_KEYS, ADMIN_USER_ROLE,
};
use crate::api::middleware::auth::{blake3_key_hash, generate_api_key, RateLimit, API_KEY_EPOCH};
use crate::api::user_auth::{lock_account_keys, revoke_key_and_descendants};
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(json!({ "detail": detail })))
}

/// Log the backend error server-side and return a generic 500 — never
/// reflect raw DB error text on this admin/auth-sensitive surface.
fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("admin_users DB error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error.")
}

fn db_or_503(state: &AppState) -> Result<&sqlx::PgPool, ApiError> {
    state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"))
}

/// Dual-path admin gate — delegates to the single shared implementation
/// in [`crate::api::middleware::auth::require_admin_auth`] so this router
/// and `super::admin` can never drift in their auth policy. Resolves the
/// pool first (503 if the DB is unavailable) and forwards the headers.
///
/// Accepts EITHER the env-gated operator key (`OLYMPUS_ADMIN_KEY` via
/// `x-admin-key`) OR a regular API key whose user has `role = 'admin'`
/// AND the `admin` scope. Demotion or key revocation drops admin access
/// at the next request.
async fn require_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let pool = db_or_503(state)?;
    crate::api::middleware::auth::require_admin_auth(headers, pool).await
}

const VALID_SCOPES: &[&str] = crate::api::middleware::auth::VALID_API_SCOPES;

const VALID_ROLES: &[&str] = &["user", "admin"];

fn validate_scopes(scopes: &[String]) -> Result<(), ApiError> {
    let valid: std::collections::HashSet<&str> = VALID_SCOPES.iter().copied().collect();
    let unknown: Vec<&str> = scopes
        .iter()
        .map(String::as_str)
        .filter(|s| !valid.contains(*s))
        .collect();
    if !unknown.is_empty() {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "Unknown scope(s): {}. Valid: {}",
                unknown.join(", "),
                VALID_SCOPES.join(", ")
            ),
        ));
    }
    Ok(())
}

// ── GET /admin/users ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
struct UserKeyRow {
    user_id: String,
    email: String,
    role: String,
    plan: String,
    // `users.created_at` and `api_keys.created_at` are TIMESTAMPTZ in
    // the schema (migration 0010) — decode as OffsetDateTime, not
    // PrimitiveDateTime, otherwise sqlx errors with a mismatched-type
    // panic that surfaces as a 500 on every GET /admin/users.
    #[serde(with = "crate::time_compat::serde_utc")]
    user_created_at: OffsetDateTime,
    key_id: Option<String>,
    key_name: Option<String>,
    key_hash_prefix: Option<String>,
    key_scopes: Option<String>,
    #[serde(with = "crate::time_compat::serde_utc::option")]
    key_created_at: Option<OffsetDateTime>,
}

/// One row per (user, key); users with zero keys appear once with null
/// key fields. Easy to flatten on the frontend.
async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let pool = db_or_503(&state)?;

    let rows: Vec<UserKeyRow> = sqlx::query_as(
        "SELECT
             u.id              AS user_id,
             u.email           AS email,
             u.role            AS role,
             u.plan            AS plan,
             u.created_at      AS user_created_at,
             k.id              AS key_id,
             k.name            AS key_name,
             SUBSTRING(k.key_hash FOR 12) AS key_hash_prefix,
             k.scopes          AS key_scopes,
             k.created_at      AS key_created_at
         FROM users u
         LEFT JOIN api_keys k ON k.user_id = u.id
         ORDER BY u.created_at DESC, k.created_at ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    Ok(Json(json!({ "rows": rows })))
}

// ── POST /admin/users/{user_id}/keys ────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct MintKeyRequest {
    name: String,
    scopes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MintKeyResponse {
    /// Raw key — shown ONCE. Caller must save it now.
    raw_key: String,
    key_id: String,
    user_id: String,
    name: String,
    scopes: Vec<String>,
    key_hash: String,
    /// Always [`API_KEY_EPOCH`]: the key is derived from fresh, independent
    /// secret material (ADR-0048 step 6). A lost key is replaced by minting
    /// another, never re-derived.
    key_epoch: i16,
}

async fn mint_key_for_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Path(user_id): Path<String>,
    Json(body): Json<MintKeyRequest>,
) -> Result<Json<MintKeyResponse>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let pool = db_or_503(&state)?;

    if body.name.trim().is_empty() {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be non-empty",
        ));
    }
    validate_scopes(&body.scopes)?;

    // Confirm the user exists; surface a clear 404 instead of an opaque
    // foreign-key violation.
    let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1")
        .bind(&user_id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?;
    if exists.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "user not found"));
    }

    // ADR-0048 step 6: the key is derived from a fresh 32-byte root secret
    // that is wiped once the key exists, so nothing a quantum adversary can
    // read (no Baby Jubjub public key) determines it. An admin-minted key is
    // an SBT holder: it reads the credentials issued to `user:<user_id>`.
    let raw_key = generate_api_key().map_err(|e| {
        tracing::error!("API key randomness failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error.")
    })?;
    let key_hash = blake3_key_hash(&raw_key);
    let key_id = uuid::Uuid::new_v4().to_string();
    let scopes_json = serde_json::to_string(&body.scopes).expect("Vec<String> always serialises");

    sqlx::query(
        "INSERT INTO api_keys
             (id, user_id, key_hash, name, scopes, created_at,
              key_epoch, sbt_holder)
         VALUES ($1, $2, $3, $4, $5, NOW(), $6, TRUE)",
    )
    .bind(&key_id)
    .bind(&user_id)
    .bind(&key_hash)
    .bind(&body.name)
    .bind(&scopes_json)
    .bind(API_KEY_EPOCH)
    .execute(pool)
    .await
    .map_err(db_err)?;

    Ok(Json(MintKeyResponse {
        raw_key,
        key_epoch: API_KEY_EPOCH,
        key_id,
        user_id,
        name: body.name,
        scopes: body.scopes,
        key_hash,
    }))
}

// ── PATCH /admin/keys/{key_id}/scopes ───────────────────────────────────────

#[derive(Debug, Deserialize)]
struct UpdateScopesRequest {
    scopes: Vec<String>,
}

// Last-admin guard — the *effective-admin key* predicate.
//
// Throughout `update_key_scopes`, `lock_effective_admin_keys` and
// `revoke_key_unless_last_admin` (and in `holds_every_admin_key`, which reads
// the clock later than `NOW()`), the SQL predicate
//
//   k.revoked_at IS NULL
//   AND (k.expires_at IS NULL OR k.expires_at > NOW())
//   AND u.role = 'admin'
//   AND jsonb_exists(k.scopes::jsonb, 'admin')
//
// (against `api_keys k JOIN users u ON u.id = k.user_id`) selects the set of
// keys that can still reach `/admin/*` via the DB-backed path: an active
// (not-revoked, not-expired) key whose owning user has `role = 'admin'` and
// whose JSON `scopes` array contains `"admin"`. It is spelled out inline in
// each query as a `&'static str` literal — the repo forbids dynamic SQL
// strings (`sqlx::query(&format!(...))` fails the injection-audit trait bound),
// so the predicate cannot be factored into a `const` and interpolated.
//
// This is deliberately a *fail-safe subset* of true admin reachability: the env
// `OLYMPUS_ADMIN_KEY` operator path and an SBT-derived `admin` scope (resolved
// at request time in `auth.rs`, not stored in `scopes`) remain independent
// recovery roots. The guard never blocks while another effective-admin *key*
// exists, and may conservatively block in the rare SBT-only-admin case —
// acceptable, fail-closed.

async fn update_key_scopes(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Path(key_id): Path<String>,
    Json(body): Json<UpdateScopesRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let pool = db_or_503(&state)?;
    validate_scopes(&body.scopes)?;

    let scopes_json = serde_json::to_string(&body.scopes).expect("Vec<String> serialises");
    let new_keeps_admin = body.scopes.iter().any(|s| s == "admin");

    // Last-admin guard: only fires when this op would *remove* admin from the
    // key. If the new scope set still carries `admin`, the key remains an
    // effective-admin key, so there's nothing to protect — take the simple path.
    if new_keeps_admin {
        let updated = sqlx::query("UPDATE api_keys SET scopes = $1 WHERE id = $2")
            .bind(&scopes_json)
            .bind(&key_id)
            .execute(pool)
            .await
            .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(err(StatusCode::NOT_FOUND, "key not found"));
        }
        return Ok(Json(
            json!({ "updated": true, "key_id": key_id, "scopes": body.scopes }),
        ));
    }

    // Removing admin from the key. Serialize in a transaction that first locks
    // the effective-admin-key set FOR UPDATE, then conditionally updates: the
    // row updates unless the target is currently the *sole* effective-admin key
    // (another effective-admin key must remain). A single unlocked check-then-
    // act is not enough under READ COMMITTED — two concurrent removals could
    // each see the other as "another admin key exists" and both commit, leaving
    // zero. Mirrors `update_user_role`'s pattern.
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "SELECT k.id FROM api_keys k JOIN users u ON u.id = k.user_id \
         WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
           AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') \
         FOR UPDATE OF k",
    )
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    // Allowed when the target is NOT currently an effective-admin key (removing
    // admin from it can't reduce the effective-admin-key count), OR when another
    // effective-admin key still remains. Only "strip the sole effective-admin
    // key" fails to match.
    let updated = sqlx::query(
        "UPDATE api_keys SET scopes = $1 \
         WHERE id = $2 \
           AND ( \
                NOT EXISTS (SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id \
                            WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
                              AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') AND k.id = $2) \
                OR EXISTS (SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id \
                           WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
                             AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') AND k.id <> $2) \
           )",
    )
    .bind(&scopes_json)
    .bind(&key_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if updated.rows_affected() == 0 {
        // Zero rows: either the key doesn't exist, or the guard blocked the
        // removal of the last effective-admin key. Disambiguate for an accurate
        // status. The tx rolls back on return — no mutation either way.
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE id = $1)")
                .bind(&key_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
        if exists {
            return Err(err(
                StatusCode::CONFLICT,
                "cannot remove admin scope from the last admin-scoped key (UI recovery would require OLYMPUS_ADMIN_KEY)",
            ));
        }
        return Err(err(StatusCode::NOT_FOUND, "key not found"));
    }
    tx.commit().await.map_err(db_err)?;
    Ok(Json(
        json!({ "updated": true, "key_id": key_id, "scopes": body.scopes }),
    ))
}

// ── DELETE /admin/keys/{key_id} ─────────────────────────────────────────────

/// What [`revoke_key_unless_last_admin`] did with the key.
pub(crate) enum KeyRevocation {
    Revoked(u64),
    NotFound,
    /// Refused: the family contains the last effective-admin key.
    LastAdminKey,
}

pub(crate) const LAST_ADMIN_KEY_REFUSAL: &str =
    "cannot revoke the last admin-scoped key (UI recovery would require OLYMPUS_ADMIN_KEY)";

/// Lock the effective-admin set before checking or changing a key family.
/// Both revoke routes take the account lock first, then this lock.
pub(crate) async fn lock_effective_admin_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT k.id FROM api_keys k JOIN users u ON u.id = k.user_id \
         WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
           AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') \
         FOR UPDATE OF k",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Whether `user_id` holds every effective-admin key there is, and at least
/// one. Taking that account's admin rights away would then leave none. The
/// caller takes the account and effective-admin locks, in that order, first.
///
/// Expiry is judged at `statement_timestamp()`, not `NOW()`, which is when the
/// transaction began: a key can expire while the caller waits for those locks.
/// A key not yet enrolled for ADR-0036 signed requests counts, because its
/// holder can enroll it without anyone else's help.
pub(crate) async fn holds_every_admin_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(bool_and(k.user_id = $1), FALSE) \
         FROM api_keys k JOIN users u ON u.id = k.user_id \
         WHERE k.revoked_at IS NULL \
           AND (k.expires_at IS NULL OR k.expires_at > statement_timestamp()) \
           AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin')",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
}

/// Revoke a key and its descendants unless the family contains the last
/// effective-admin key. Shared by both revoke routes. The caller authorizes
/// the operation and takes the account and effective-admin locks, in that
/// order, in the same transaction before calling this helper.
pub(crate) async fn revoke_key_unless_last_admin(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key_id: &str,
) -> Result<KeyRevocation, sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE id = $1)")
        .bind(key_id)
        .fetch_one(&mut **tx)
        .await?;
    if !exists {
        return Ok(KeyRevocation::NotFound);
    }
    // Another admin key only helps if it survives this family revocation.
    let removes_last_admin_key: bool = sqlx::query_scalar(
        "WITH RECURSIVE family AS ( \
             SELECT id FROM api_keys WHERE id = $1 \
             UNION \
             SELECT k.id FROM api_keys k JOIN family f ON k.parent_key_id = f.id \
         ), admin_keys AS ( \
             SELECT k.id FROM api_keys k JOIN users u ON u.id = k.user_id \
             WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
               AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') \
         ) \
         SELECT EXISTS (SELECT 1 FROM admin_keys WHERE id IN (SELECT id FROM family)) \
            AND NOT EXISTS (SELECT 1 FROM admin_keys WHERE id NOT IN (SELECT id FROM family))",
    )
    .bind(key_id)
    .fetch_one(&mut **tx)
    .await?;
    if removes_last_admin_key {
        return Ok(KeyRevocation::LastAdminKey);
    }
    let revoked_keys =
        revoke_key_and_descendants(tx, key_id, crate::time_compat::now_naive_utc()).await?;
    Ok(KeyRevocation::Revoked(revoked_keys))
}

async fn revoke_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Path(key_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let pool = db_or_503(&state)?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    let owner: Option<String> = sqlx::query_scalar("SELECT user_id FROM api_keys WHERE id = $1")
        .bind(&key_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
    let owner = owner.ok_or_else(|| err(StatusCode::NOT_FOUND, "key not found"))?;
    lock_account_keys(&mut tx, &owner).await.map_err(db_err)?;
    lock_effective_admin_keys(&mut tx).await.map_err(db_err)?;

    let revoked_keys = match revoke_key_unless_last_admin(&mut tx, &key_id)
        .await
        .map_err(db_err)?
    {
        KeyRevocation::Revoked(count) => count,
        KeyRevocation::NotFound => return Err(err(StatusCode::NOT_FOUND, "key not found")),
        KeyRevocation::LastAdminKey => {
            return Err(err(StatusCode::CONFLICT, LAST_ADMIN_KEY_REFUSAL));
        }
    };
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({
        "revoked": true,
        "key_id": key_id,
        "revoked_keys": revoked_keys,
    })))
}

// ── PATCH /admin/users/{user_id}/role ───────────────────────────────────────

#[derive(Debug, Deserialize)]
struct UpdateRoleRequest {
    role: String,
}

async fn update_user_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Path(user_id): Path<String>,
    Json(body): Json<UpdateRoleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let pool = db_or_503(&state)?;
    if user_id == crate::bootstrap::SYSTEM_USER_ID {
        return Err(err(
            StatusCode::FORBIDDEN,
            "The system recovery identity cannot be changed through user administration.",
        ));
    }

    if !VALID_ROLES.contains(&body.role.as_str()) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("role must be one of: {}", VALID_ROLES.join(", ")),
        ));
    }

    // Self-lockout guard: refuse to demote the last remaining admin, which would
    // remove all DB-backed admin access to the UI. The env OLYMPUS_ADMIN_KEY path
    // stays as an independent recovery root, but losing the UI admin silently is
    // a sharp edge worth blocking.
    //
    // Serialized in a transaction that first locks every admin row FOR UPDATE.
    // A single unlocked conditional UPDATE is NOT enough: under READ COMMITTED,
    // two concurrent demotions of *different* admins can each see the other as
    // "another admin exists" and both commit, leaving zero admins. Locking the
    // admin set forces the second demotion to block until the first commits and
    // then re-evaluate against the post-commit state.
    //
    // A remaining admin *account* is not enough: it may hold no working admin
    // key. So a demotion also locks the effective-admin keys and must leave one.
    // Lock order matches account deletion: admin users, target account, keys.
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT id FROM users WHERE role = 'admin' FOR UPDATE")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let removes_last_admin_key = if body.role == "admin" {
        false
    } else {
        lock_account_keys(&mut tx, &user_id).await.map_err(db_err)?;
        lock_effective_admin_keys(&mut tx).await.map_err(db_err)?;
        holds_every_admin_key(&mut tx, &user_id)
            .await
            .map_err(db_err)?
    };
    // With the admin set locked, the row updates unless it would remove the last
    // admin: allowed when promoting ($1 = 'admin'), when the target is NOT
    // currently an admin (so a demotion can't reduce the admin count), or when
    // another admin still exists. Only "demote the sole admin" fails to match.
    let updated = sqlx::query(
        "UPDATE users SET role = $1 \
         WHERE id = $2 \
           AND ($1 = 'admin' \
                OR role <> 'admin' \
                OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND id <> $2))",
    )
    .bind(&body.role)
    .bind(&user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if updated.rows_affected() == 0 {
        // Zero rows means either the user doesn't exist or the guard blocked a
        // last-admin demotion — disambiguate for an accurate status code. The tx
        // is dropped (rolled back) on return; no mutation happened either way.
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
            .bind(&user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        if exists {
            return Err(err(
                StatusCode::CONFLICT,
                "cannot demote the last remaining admin (UI recovery would require OLYMPUS_ADMIN_KEY)",
            ));
        }
        return Err(err(StatusCode::NOT_FOUND, "user not found"));
    }
    // Checked after the last-admin-account refusal above, which is the more
    // specific answer. Returning drops the tx, so the role is unchanged.
    if removes_last_admin_key {
        return Err(err(
            StatusCode::CONFLICT,
            "cannot demote the only administrator with a working admin-scoped key; another administrator needs one first (enrolled, if signed admin requests are required)",
        ));
    }

    // Role demotion and capability cleanup are one atomic decision. Runtime
    // authorization is role-aware, so the update above takes effect
    // immediately; removing the durable `admin` string also prevents stale
    // keys from regaining or propagating authority through reissue/recovery.
    if body.role != "admin" {
        sqlx::query(
            r#"UPDATE api_keys k
                  SET scopes = COALESCE(
                      (SELECT jsonb_agg(scope.value ORDER BY scope.ordinality)
                         FROM jsonb_array_elements_text(k.scopes::jsonb)
                              WITH ORDINALITY AS scope(value, ordinality)
                        WHERE scope.value <> 'admin'),
                      '[]'::jsonb
                  )::text
                WHERE k.user_id = $1
                  AND jsonb_exists(k.scopes::jsonb, 'admin')"#,
        )
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }

    tx.commit().await.map_err(db_err)?;
    Ok(Json(
        json!({ "updated": true, "user_id": user_id, "role": body.role }),
    ))
}

// ── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    Router::new()
        .route(ADMIN_USERS, get(list_users))
        .route(ADMIN_USER_KEYS, post(mint_key_for_user))
        .route(ADMIN_USER_ROLE, patch(update_user_role))
        .route(ADMIN_KEY_SCOPES, patch(update_key_scopes))
        .route(ADMIN_KEY, delete(revoke_key))
}
