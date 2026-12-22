//! Axum route handlers for registration, login, key lifecycle, account
//! deletion, and the admin user-management endpoints.

use std::collections::HashSet;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use uuid::Uuid;

use crate::api::admin_users::{
    lock_effective_admin_keys, revoke_key_unless_last_admin, KeyRevocation, LAST_ADMIN_KEY_REFUSAL,
};
use crate::api::middleware::auth::{
    require_admin_auth, resolve_sbt_scopes, AuthenticatedKey, RateLimit, RegistrationRateLimit,
};
use crate::state::AppState;

use super::crypto::{dummy_hash_ref, verify_password};
use super::helpers::naive_utc;
use super::helpers::{
    active_scopes_for_user, create_user_with_key, db_err, err, insert_api_key, key_info,
    lock_account_keys, normalize_email, public_registration_scopes,
    public_write_registration_enabled, validate_scopes, ApiError, VALID_SCOPES,
};
use super::types::{
    default_expiry, parse_expires, AdminRegisterRequest, AdminRegisterResponse, ApiKeyRow,
    DeleteAccountRequest, KeyCreateRequest, KeyCreateResponse, KeyInfo, LoginRequest,
    LoginResponse, RegisterRequest, RegisterResponse, ReissueKeyRequest, UserRow, WhoAmIResponse,
};

// ── Route handlers ────────────────────────────────────────────────────────────

/// POST /auth/register — create account + first API key.
pub(super) async fn register(
    State(state): State<AppState>,
    _headers: HeaderMap,
    _rl: RegistrationRateLimit,
    Json(body): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    let scopes = public_registration_scopes(&body.scopes, public_write_registration_enabled())?;
    let expires = parse_expires(&body.expires_at)?;
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    // Public signup never establishes administrative authority, even on an empty
    // database. The authenticated operator route owns admin account provisioning.
    let mut tx = pool.begin().await.map_err(db_err)?;
    let (user_id, key_id, raw_key) = create_user_with_key(
        &mut tx,
        &body.email,
        &body.password,
        &body.name,
        &scopes,
        expires,
        "user",
    )
    .await?;
    tx.commit().await.map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            user_id,
            email: normalize_email(&body.email),
            api_key: raw_key,
            key_id,
            scopes,
        }),
    ))
}

/// GET /auth/whoami — identity and effective scopes of the caller's own key.
///
/// Read-only and self-scoped: the authenticated key decides whose identity
/// is returned, so there is no account-enumeration surface. The fingerprint
/// is the first 12 hex chars of the stored key hash, enough to match a key
/// to a KEYS-page row without revealing key material.
pub(super) async fn whoami(
    State(state): State<AppState>,
    key: AuthenticatedKey,
) -> Result<Json<WhoAmIResponse>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1::text")
        .bind(key.user_id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Unknown account."))?;
    let stored_hash: String =
        sqlx::query_scalar("SELECT key_hash FROM api_keys WHERE id = $1::text")
            .bind(key.db_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Unknown key."))?;
    Ok(Json(WhoAmIResponse {
        user_id: key.user_id,
        email,
        role: key.user_role.clone(),
        scopes: key.scopes.clone(),
        key_fingerprint: stored_hash.chars().take(12).collect(),
    }))
}

/// Scopes granted to the desktop first operator: the full grantable set.
/// The `admin` string is role-bound at authorization time
/// (`AuthenticatedKey::has_scope`), so it is effective only while the
/// account keeps `role = 'admin'`.
pub const FIRST_OPERATOR_SCOPES: &[&str] = &[
    "read", "verify", "ingest", "commit", "write", "prove", "admin",
];

/// Create the first desktop operator account (admin role, full scopes).
///
/// This is deliberately **not** an HTTP route. Public registration never
/// establishes administrative authority (see `register`), and loopback
/// confers no authority (GODMODE spec V2.1 §7.6): the only caller is the
/// desktop Tauri IPC command, which requires a native confirmation dialog
/// before invoking this. Headless `olympus-server` has no IPC surface and
/// cannot reach it.
///
/// Closure is permanent and atomic: an advisory transaction lock serialises
/// concurrent ceremonies, and creation refuses once any non-`system` user
/// exists — whether that user is an admin or an ordinary registered
/// account. A node that already has accounts provisions admins through the
/// authenticated operator route or `OLYMPUS_ADMIN_KEY`, never here.
pub async fn create_first_operator(
    pool: &sqlx::PgPool,
    email: &str,
    password: &str,
    name: &str,
) -> Result<RegisterResponse, ApiError> {
    let scopes: Vec<String> = FIRST_OPERATOR_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let expires = parse_expires(&super::types::default_expiry())?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('create_first_operator'))")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role <> 'system'")
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
    if existing > 0 {
        return Err(err(
            StatusCode::CONFLICT,
            "First-operator setup is closed: this node already has an account.              Sign in, or provision an admin through the operator route.",
        ));
    }
    let (user_id, key_id, raw_key) =
        create_user_with_key(&mut tx, email, password, name, &scopes, expires, "admin").await?;
    tx.commit().await.map_err(db_err)?;
    Ok(RegisterResponse {
        user_id,
        email: normalize_email(email),
        api_key: raw_key,
        key_id,
        scopes,
    })
}

/// POST /auth/admin/users — admin-protected user creation with chosen scopes.
pub(super) async fn admin_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Json(body): Json<AdminRegisterRequest>,
) -> Result<(StatusCode, Json<AdminRegisterResponse>), ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    require_admin_auth(&headers, pool).await?;

    if body.role != "user" && body.role != "admin" {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "role must be 'user' or 'admin'.",
        ));
    }
    let allowed: HashSet<&str> = VALID_SCOPES.iter().copied().collect();
    let scopes = validate_scopes(&body.scopes, &allowed, "admin_create_user")?;
    let expires = parse_expires(&body.expires_at)?;

    let mut tx = pool.begin().await.map_err(db_err)?;
    let (user_id, key_id, raw_key) = create_user_with_key(
        &mut tx,
        &body.email,
        &body.password,
        &body.name,
        &scopes,
        expires,
        &body.role,
    )
    .await?;
    tx.commit().await.map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(AdminRegisterResponse {
            user_id,
            email: normalize_email(&body.email),
            api_key: raw_key,
            key_id,
            scopes,
            role: body.role,
        }),
    ))
}

/// POST /auth/login — verify password, return active API keys.
///
/// Always runs scrypt even when the user is not found to prevent timing-based
/// email enumeration.
pub(super) async fn login(
    State(state): State<AppState>,
    _rl: RegistrationRateLimit,
    Json(body): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let user_opt = sqlx::query_as::<_, UserRow>(
        "SELECT id::uuid, email, password_hash, created_at FROM users WHERE email = $1",
    )
    .bind(normalize_email(&body.email))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    // Always verify — prevents timing oracle on email enumeration.
    let stored = user_opt
        .as_ref()
        .map(|u| u.password_hash.as_str())
        .unwrap_or_else(|| dummy_hash_ref());

    if !verify_password(&body.password, stored) || user_opt.is_none() {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid email or password."));
    }
    let user = user_opt.unwrap(); // safe: checked above

    let now = naive_utc();
    let rows = sqlx::query_as::<_, ApiKeyRow>(
        "SELECT id::uuid, user_id::uuid, name, scopes, expires_at, created_at, revoked_at
         FROM api_keys
         WHERE user_id = $1::text
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $2)
         ORDER BY created_at",
    )
    .bind(user.id)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    let keys = rows.iter().map(key_info).collect::<Result<Vec<_>, _>>()?;

    Ok(Json(LoginResponse {
        user_id: user.id,
        email: user.email,
        keys,
    }))
}

/// POST /auth/reissue-key — email + password → fresh key (no existing key needed).
pub(super) async fn reissue_key(
    State(state): State<AppState>,
    _rl: RegistrationRateLimit,
    Json(body): Json<ReissueKeyRequest>,
) -> Result<(StatusCode, Json<KeyCreateResponse>), ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let user_opt = sqlx::query_as::<_, UserRow>(
        "SELECT id::uuid, email, password_hash, created_at FROM users WHERE email = $1",
    )
    .bind(normalize_email(&body.email))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let stored = user_opt
        .as_ref()
        .map(|u| u.password_hash.as_str())
        .unwrap_or_else(|| dummy_hash_ref());

    if !verify_password(&body.password, stored) || user_opt.is_none() {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid email or password."));
    }
    let user = user_opt.unwrap();

    let allowed_set = active_scopes_for_user(pool, user.id).await?;
    let allowed_refs: HashSet<&str> = allowed_set.iter().map(String::as_str).collect();
    let scopes = validate_scopes(&body.scopes, &allowed_refs, "reissue_key")?;
    let expires = parse_expires(&default_expiry())?;
    let (raw, key_id) = insert_api_key(pool, user.id, "reissued", &scopes, expires, None).await?;

    Ok((
        StatusCode::CREATED,
        Json(KeyCreateResponse {
            api_key: raw,
            key_id,
            name: "reissued".to_owned(),
            scopes,
            expires_at: crate::time_compat::secs_z(expires),
        }),
    ))
}

/// POST /auth/keys — issue additional key for authenticated user.
///
/// The new key belongs to the key that asked for it: it cannot expire later
/// than that key, and revoking that key revokes it too. Otherwise a leaked key
/// could give itself a successor that outlives its own revocation. To replace
/// a key independently, use `POST /auth/reissue-key` with the password.
pub(super) async fn create_key(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<KeyCreateRequest>,
) -> Result<(StatusCode, Json<KeyCreateResponse>), ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    // New detached key scopes must be copied only from durable legacy scopes.
    // SBT-derived effective scopes are non-transferable and revocation-bound to
    // the caller's BJJ identity; copying them into api_keys.scopes would let a
    // child key survive credential revocation.
    let caller_allowed: HashSet<&str> = auth.mintable_scope_set();
    let scopes = validate_scopes(&body.scopes, &caller_allowed, "create_key")?;
    let requested = body.expires_at.as_deref().map(parse_expires).transpose()?;

    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_account_keys(&mut tx, &auth.user_id.to_string())
        .await
        .map_err(db_err)?;
    // Read the creating key again under the lock: it may have been revoked
    // since this request was authenticated.
    let creator = sqlx::query_as::<_, ApiKeyRow>(
        "SELECT id::uuid, user_id::uuid, name, scopes, expires_at, created_at, revoked_at
         FROM api_keys WHERE id = $1::text AND revoked_at IS NULL",
    )
    .bind(auth.db_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Invalid or expired API key."))?;
    let creator_expiry = creator.expires_at.map(crate::time_compat::naive_utc);
    let expires = match (requested, creator_expiry) {
        (Some(requested), Some(limit)) if requested > limit => {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!(
                    "expires_at is later than the expiry of the key making this request ({}). \
                     Use POST /auth/reissue-key to get a longer-lived key.",
                    crate::time_compat::secs_z(limit)
                ),
            ));
        }
        (Some(requested), _) => requested,
        (None, limit) => {
            let default = parse_expires(&default_expiry())?;
            limit.map_or(default, |limit| limit.min(default))
        }
    };
    let (raw, key_id) = insert_api_key(
        &mut *tx,
        auth.user_id,
        &body.name,
        &scopes,
        expires,
        Some(auth.db_id),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(KeyCreateResponse {
            api_key: raw,
            key_id,
            name: body.name,
            scopes,
            expires_at: crate::time_compat::secs_z(expires),
        }),
    ))
}

/// GET /auth/keys — list caller's active, non-expired keys.
pub(super) async fn list_keys(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
) -> Result<Json<Vec<KeyInfo>>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let now = naive_utc();
    let rows = sqlx::query_as::<_, ApiKeyRow>(
        "SELECT id::uuid, user_id::uuid, name, scopes, expires_at, created_at, revoked_at
         FROM api_keys
         WHERE user_id = $1::text
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $2)
         ORDER BY created_at",
    )
    .bind(auth.user_id)
    .bind(now)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    rows.iter()
        .map(key_info)
        .collect::<Result<Vec<_>, _>>()
        .map(Json)
}

/// DELETE /auth/keys/{key_id} — revoke one of the caller's keys and its family.
///
/// A key may revoke itself (subject to the last-admin guard). Revoking a
/// sibling requires every scope of every live key that would be revoked,
/// including descendants whose scopes may differ from their parent's.
pub(super) async fn revoke_key(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Path(key_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    let user_id = auth.user_id.to_string();
    // Resolve the account's credential scopes before holding a pooled
    // transaction; the resolver needs its own connection.
    let sbt_scopes = if key_id != auth.db_id {
        resolve_sbt_scopes(pool, &user_id).await
    } else {
        Vec::new()
    };
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_account_keys(&mut tx, &user_id).await.map_err(db_err)?;
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL
         FROM api_keys WHERE id = $1::text AND user_id = $2::text",
    )
    .bind(key_id)
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Key not found."))?;
    if revoked {
        return Err(err(StatusCode::CONFLICT, "Key already revoked."));
    }
    lock_effective_admin_keys(&mut tx).await.map_err(db_err)?;

    if key_id != auth.db_id {
        let family = sqlx::query_as::<_, (String, bool)>(
            "WITH RECURSIVE family AS (
                 SELECT id FROM api_keys WHERE id = $1::text
                 UNION
                 SELECT k.id FROM api_keys k JOIN family f ON k.parent_key_id = f.id
             )
             SELECT k.scopes, k.sbt_holder FROM api_keys k
             JOIN family f ON f.id = k.id
             WHERE k.revoked_at IS NULL
               AND (k.id = $1::text OR k.expires_at IS NULL OR k.expires_at > NOW())
             FOR UPDATE OF k",
        )
        .bind(key_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        for (scopes, sbt_holder) in family {
            let mut needed: Vec<String> = serde_json::from_str(&scopes).map_err(|_| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Key has invalid scope data.",
                )
            })?;
            // SBT-holder keys also act with their account's credential scopes.
            if sbt_holder {
                needed.extend(sbt_scopes.iter().cloned());
            }
            if !needed.iter().all(|scope| auth.scopes.contains(scope)) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "This key cannot revoke a key that has scopes it lacks.",
                ));
            }
        }
    }

    match revoke_key_unless_last_admin(&mut tx, &key_id.to_string())
        .await
        .map_err(db_err)?
    {
        KeyRevocation::Revoked(_) => {
            tx.commit().await.map_err(db_err)?;
            Ok(StatusCode::NO_CONTENT)
        }
        KeyRevocation::NotFound => Err(err(StatusCode::NOT_FOUND, "Key not found.")),
        KeyRevocation::LastAdminKey => Err(err(StatusCode::CONFLICT, LAST_ADMIN_KEY_REFUSAL)),
    }
}

/// DELETE /auth/me — delete own account + all keys (email + password, no key required).
///
/// It checks a password without a key, so it spends the same strict budget as
/// login: a looser limit here would be the cheaper place to guess.
pub(super) async fn delete_own_account(
    State(state): State<AppState>,
    _rl: RegistrationRateLimit,
    Json(body): Json<DeleteAccountRequest>,
) -> Result<StatusCode, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let user_opt = sqlx::query_as::<_, UserRow>(
        "SELECT id::uuid, email, password_hash, created_at FROM users WHERE email = $1",
    )
    .bind(normalize_email(&body.email))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let stored = user_opt
        .as_ref()
        .map(|u| u.password_hash.as_str())
        .unwrap_or_else(|| dummy_hash_ref());

    if !verify_password(&body.password, stored) || user_opt.is_none() {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid email or password."));
    }
    let user = user_opt.unwrap();

    // Atomic: deleting keys then the user in one transaction prevents a failure
    // between the two from orphaning the user row with all its keys gone (an
    // unrecoverable state for that account).
    let mut tx = pool.begin().await.map_err(db_err)?;
    // Last-admin guard: deleting an admin removes their keys, so the same
    // self-lockout concern as `update_user_role` / `revoke_key` applies. Block
    // if this user is the last `role='admin'` user OR deleting them would strip
    // the last effective-admin key. Runs inside the delete tx (FOR UPDATE locks
    // serialize concurrent removals).
    guard_last_admin_before_delete(&mut tx, &user.id.to_string()).await?;
    sqlx::query("DELETE FROM api_keys WHERE user_id = $1::text")
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM users WHERE id = $1::text")
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    Ok(StatusCode::NO_CONTENT)
}

/// Last-admin lockout guard shared by the two account-delete paths
/// (`delete_own_account`, `admin_delete_user`). Deleting an admin user removes
/// all their API keys, so dropping the *sole* admin would strip every DB-backed
/// admin path to `/admin/*`. Mirroring `admin_users::update_user_role`, this
/// runs inside the caller's delete transaction and:
///
/// 1. Locks the `role='admin'` user set and the effective-admin-key set
///    `FOR UPDATE` so two concurrent deletions can't each see the other as
///    "another admin remains" under READ COMMITTED and both commit to zero.
/// 2. Returns `409 CONFLICT` if `target_user_id` is the last admin user, or if
///    deleting it removes the last effective-admin key.
///
/// As elsewhere, the env `OLYMPUS_ADMIN_KEY` operator path and SBT-derived
/// admin scope remain independent recovery roots — this is a deliberately
/// fail-safe subset (never blocks while another effective-admin key/user
/// exists; may conservatively block in the rare SBT-only-admin case).
async fn guard_last_admin_before_delete(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target_user_id: &str,
) -> Result<(), ApiError> {
    // Lock the admin user set + the effective-admin-key set so the checks below
    // are serialized against concurrent demotions/revokes/deletes. The
    // effective-admin-key predicate (active key + role='admin' owner + 'admin'
    // in the JSON scopes) is spelled out inline as a `&'static str` — the repo
    // forbids dynamic SQL strings (see `admin_users.rs` for the rationale).
    sqlx::query("SELECT id FROM users WHERE role = 'admin' FOR UPDATE")
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    // Lock the target account before its keys, including for non-admins.
    // The admin-user set was locked first to preserve the deletion guard's
    // ordering across concurrent deletions.
    lock_account_keys(tx, target_user_id)
        .await
        .map_err(db_err)?;
    lock_effective_admin_keys(tx).await.map_err(db_err)?;

    // Is the target an admin user with no other admin remaining?
    let last_admin_user: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1::text AND role = 'admin') \
             AND NOT EXISTS(SELECT 1 FROM users WHERE role = 'admin' AND id <> $1::text)",
    )
    .bind(target_user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if last_admin_user {
        return Err(err(
            StatusCode::CONFLICT,
            "cannot delete the last remaining admin (UI recovery would require OLYMPUS_ADMIN_KEY)",
        ));
    }

    // Would deleting this user's keys strip the last effective-admin key?
    let removes_last_admin_key: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id \
                       WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
                         AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') \
                         AND k.user_id = $1::text) \
             AND NOT EXISTS(SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id \
                            WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
                              AND u.role = 'admin' AND jsonb_exists(k.scopes::jsonb, 'admin') \
                              AND k.user_id <> $1::text)",
    )
    .bind(target_user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if removes_last_admin_key {
        return Err(err(
            StatusCode::CONFLICT,
            "cannot delete the last admin-scoped key (UI recovery would require OLYMPUS_ADMIN_KEY)",
        ));
    }
    Ok(())
}

/// DELETE /auth/admin/users/{user_id} — admin: delete any user + their keys.
pub(super) async fn admin_delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RateLimit,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    // Dual-path admin gate — identical to the `admin_create_user` sibling and
    // the rest of the admin user-management surface (see `admin_users.rs`):
    // accept either the operator `OLYMPUS_ADMIN_KEY` OR an admin-role +
    // admin-scope API key. Previously this endpoint alone required the
    // env-only operator key, so an admin-role key holder could create users
    // but not delete them (and the route 503'd entirely when no operator key
    // was configured). Aligning the gate removes that divergent policy.
    require_admin_auth(&headers, pool).await?;

    let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE id = $1::text")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    if exists == 0 {
        return Err(err(StatusCode::NOT_FOUND, "User not found."));
    }

    // Atomic delete (see `delete_own_account`): keys + user row in one tx so a
    // mid-sequence failure can't leave a keyless orphan user.
    let mut tx = pool.begin().await.map_err(db_err)?;
    // Last-admin guard (see `guard_last_admin_before_delete`): refuse to delete
    // the sole admin user or strip the last effective-admin key.
    guard_last_admin_before_delete(&mut tx, &user_id.to_string()).await?;
    sqlx::query("DELETE FROM api_keys WHERE user_id = $1::text")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM users WHERE id = $1::text")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    Ok(StatusCode::NO_CONTENT)
}
