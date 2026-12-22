//! Shared constants, error helpers, scope-policy validation, email
//! normalisation, and DB write helpers for the user-auth module.
//!
//! Security note: the scope constants and `validate_scopes` /
//! `active_scopes_for_user` below are security policy (fail-closed scope
//! validation) — kept together here, semantics unchanged from the original
//! single-file module.

use std::collections::HashSet;

use axum::{http::StatusCode, Json};
use time::PrimitiveDateTime;
use uuid::Uuid;

use crate::api::middleware::auth::blake3_key_hash;

use super::crypto::{check_password_len, generate_raw_key, hash_password};
use super::types::{ApiKeyRow, KeyInfo};

// ── Constants ─────────────────────────────────────────────────────────────────
pub(super) const REGISTER_DEFAULT_SCOPES: &[&str] = &["read", "verify"];
pub(super) const KEY_DEFAULT_SCOPES: &[&str] = &["ingest", "verify"];

/// Audit L-7: API keys used to default to `expires_at = "2099-01-01T00:00:00Z"`
/// — effectively non-expiring credentials. That's appropriate as an explicit
/// opt-in for desktop-bootstrap keys, but it's the wrong default for normal
/// issued keys: a forgotten key in a shell history or backup file stays
/// valid forever.
///
/// New default: 90 days from issue time. Aligns with standard rotation
/// horizons (AWS / GCP / GitHub's own service-token recommendations) and
/// makes "renew" a deliberate operational action via `POST /auth/reissue-key`
/// rather than something users never think about.
///
/// Long-lived keys remain available: clients that explicitly want a
/// far-future expiry can still POST `expires_at: "2099-01-01T00:00:00Z"`
/// at registration. A key created by another key (`POST /auth/keys`) can
/// never outlive the key that created it.
pub(super) const DEFAULT_EXPIRY_DAYS: i64 = 90;

// A known scope is not necessarily grantable through public registration.
pub(super) const VALID_SCOPES: &[&str] = crate::api::middleware::auth::VALID_API_SCOPES;
const SELF_SERVICE_SCOPES: &[&str] = REGISTER_DEFAULT_SCOPES;
const DEV_SELF_SERVICE_SCOPES: &[&str] = &["read", "verify", "ingest", "commit", "write", "prove"];
const ALLOW_PUBLIC_WRITE_REG_ENV: &str = "OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION";

// ── Error helper ──────────────────────────────────────────────────────────────

pub(super) type ApiError = (StatusCode, Json<serde_json::Value>);

pub(super) fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({"detail": detail})))
}

pub(super) fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("database error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
}

pub(super) fn naive_utc() -> PrimitiveDateTime {
    crate::time_compat::now_naive_utc()
}

// ── Scope helpers ─────────────────────────────────────────────────────────────

/// Validate and de-duplicate `requested` scopes against `allowed`.
/// Returns 400 for unknown scopes, 403 for out-of-context scopes.
pub(super) fn validate_scopes(
    requested: &[String],
    allowed: &HashSet<&str>,
    context: &str,
) -> Result<Vec<String>, ApiError> {
    let valid: HashSet<&str> = VALID_SCOPES.iter().copied().collect();
    let mut seen = HashSet::new();
    let mut deduped = Vec::new();
    for s in requested {
        if seen.insert(s.as_str()) {
            deduped.push(s.clone());
        }
    }
    let unknown: Vec<&str> = deduped
        .iter()
        .map(String::as_str)
        .filter(|s| !valid.contains(*s))
        .collect();
    if !unknown.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Unknown scope(s) in {context}: {}", unknown.join(", ")),
        ));
    }
    let forbidden: Vec<&str> = deduped
        .iter()
        .map(String::as_str)
        .filter(|s| !allowed.contains(*s))
        .collect();
    if !forbidden.is_empty() {
        let allowed_sorted = {
            let mut v: Vec<&str> = allowed.iter().copied().collect();
            v.sort();
            v.join(", ")
        };
        return Err(err(
            StatusCode::FORBIDDEN,
            &format!(
                "Scope(s) not permitted in {context}: {}. Allowed: {allowed_sorted}.",
                forbidden.join(", "),
            ),
        ));
    }
    Ok(deduped)
}

/// Collect scopes that password reissue and recovery may copy from an
/// account's active, non-expired, non-revoked keys.
///
/// These bearer-recovery surfaces are not administrative delegation paths.
/// Durable `admin` strings therefore remain effective on their original keys
/// (authorization binds `admin` to the current role via
/// `AuthenticatedKey::has_scope`) but are never detached onto a newly issued
/// password/recovery key.
///
/// A `NULL` expiry is the schema's explicit "never expires" representation for
/// operator-minted keys. Keep this predicate identical to the authentication
/// extractor so an authenticated key cannot become invisible to authorization
/// and account-management flows.
pub(super) async fn active_scopes_for_user<'e, E>(
    executor: E,
    user_id: Uuid,
) -> Result<HashSet<String>, ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let now = naive_utc();
    let rows = sqlx::query_as::<_, ApiKeyRow>(
        "SELECT id::uuid, user_id::uuid, name, scopes, expires_at, created_at, revoked_at
         FROM api_keys
         WHERE user_id = $1::text
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $2)",
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(executor)
    .await
    .map_err(db_err)?;

    let mut out: HashSet<String> = REGISTER_DEFAULT_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    for row in rows {
        let scopes: Vec<String> = serde_json::from_str(&row.scopes).map_err(|_| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Existing key has invalid scope data.",
            )
        })?;
        out.extend(scopes.into_iter().filter(|scope| scope != "admin"));
    }
    Ok(out)
}

// ── Admin-key guard helpers ───────────────────────────────────────────────────
//
// The dual-path admin gate lives in `crate::api::middleware::auth::
// require_admin_auth` — the single source of truth shared with `api::admin`,
// `api::admin_users`, and `api::shards`. The admin endpoints in this module
// (`admin_create_user`, `admin_delete_user`) call it directly so their policy
// can never drift from the rest of the admin surface.

// ── Email normalisation ──────────────────────────────────────────────────────

/// Canonical form for storing and looking up account emails. Email addresses
/// are treated case-insensitively in practice, so we normalise to trimmed
/// lowercase at every boundary (registration, admin create, login, reissue,
/// self-delete, recovery). This keeps storage and lookups consistent and pairs
/// with the case-insensitive UNIQUE index in migration `0046`, closing the
/// split-brain where `Alice@x.com` and `alice@x.com` were distinct accounts.
/// (Audit: email case uniqueness.)
pub(super) fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub(super) fn public_registration_scopes(
    requested: &[String],
    allow_dev_write: bool,
) -> Result<Vec<String>, ApiError> {
    let allowed = if allow_dev_write {
        DEV_SELF_SERVICE_SCOPES
    } else {
        SELF_SERVICE_SCOPES
    };
    validate_scopes(requested, &allowed.iter().copied().collect(), "register")
}

pub(super) fn public_write_registration_enabled() -> bool {
    crate::env::allows_development_fallbacks()
        && std::env::var(ALLOW_PUBLIC_WRITE_REG_ENV).is_ok_and(|v| v.trim() == "1")
}

// ── DB write helpers ──────────────────────────────────────────────────────────

/// Create a user row + first API key. Operates on a caller-supplied
/// connection so the duplicate-email check and the inserts run inside the
/// caller's transaction.
/// Returns `(user_id, key_id, raw_key)`.
pub(super) async fn create_user_with_key(
    conn: &mut sqlx::PgConnection,
    email: &str,
    password: &str,
    name: &str,
    scopes: &[String],
    expires_at: PrimitiveDateTime,
    role: &str,
) -> Result<(Uuid, Uuid, String), ApiError> {
    // Normalise before the duplicate check and insert so case/whitespace
    // variants collapse to one account (matches the case-insensitive UNIQUE
    // index in migration 0046). (Audit: email case uniqueness.)
    let email = normalize_email(email);
    // Check for duplicate email.
    let existing = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    if existing > 0 {
        return Err(err(StatusCode::CONFLICT, "Email already registered."));
    }
    check_password_len(password)?;

    let user_id = Uuid::new_v4();
    let now = naive_utc();
    let pw_hash = hash_password(password);

    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, created_at)
         VALUES ($1::text, $2, $3, $4, $5)",
    )
    .bind(user_id)
    .bind(email)
    .bind(&pw_hash)
    .bind(role)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(|error| {
        // The first-admin lock is gone; concurrent signups for the same email
        // still resolve to a conflict through the database's unique index.
        if error.as_database_error().is_some_and(|db| {
            db.is_unique_violation() && db.constraint() == Some("ix_users_email_lower")
        }) {
            err(StatusCode::CONFLICT, "Email already registered.")
        } else {
            db_err(error)
        }
    })?;

    let (raw_key, key_id) =
        insert_api_key(&mut *conn, user_id, name, scopes, expires_at, None).await?;
    Ok((user_id, key_id, raw_key))
}

/// Insert a new `api_keys` row and return `(raw_key, key_id)`.
///
/// Generic over the executor so it works against both a pooled connection
/// (`&PgPool`) for the standalone key-issue paths and a transaction
/// connection (`&mut PgConnection`) inside `create_user_with_key`.
/// Insert a new key. `parent` is the key that authenticated the request, or
/// `None` when a password, a recovery token or an operator did; revoking the
/// parent revokes this key too ([`revoke_key_and_descendants`]).
pub(super) async fn insert_api_key<'e, E>(
    executor: E,
    user_id: Uuid,
    name: &str,
    scopes: &[String],
    expires_at: PrimitiveDateTime,
    parent: Option<Uuid>,
) -> Result<(String, Uuid), ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let raw = generate_raw_key();
    let key_hash = blake3_key_hash(&raw);
    let key_id = Uuid::new_v4();
    let now = naive_utc();
    let scopes_json = serde_json::to_string(scopes).expect("Vec<String> always serialises");

    sqlx::query(
        "INSERT INTO api_keys
             (id, user_id, key_hash, name, scopes, expires_at, created_at, parent_key_id)
         VALUES ($1::text, $2::text, $3, $4, $5, $6, $7, $8::text)",
    )
    .bind(key_id)
    .bind(user_id)
    .bind(&key_hash)
    .bind(name)
    .bind(&scopes_json)
    .bind(expires_at)
    .bind(now)
    .bind(parent)
    .execute(executor)
    .await
    .map_err(db_err)?;

    Ok((raw, key_id))
}

/// Serialise key creation and revocation for one account.
///
/// Both take this row lock first, so a key being created by a parent that is
/// being revoked is either committed before the revocation looks for
/// descendants, or sees the parent revoked and is refused.
pub(crate) async fn lock_account_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// Revoke `key_id` and every key created from it, directly or through another
/// key. Call [`lock_account_keys`] first, in the same transaction.
///
/// The walk passes through keys that are already revoked, so a live key below
/// one is still found. Returns how many keys this call revoked.
pub(crate) async fn revoke_key_and_descendants(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key_id: &str,
    now: PrimitiveDateTime,
) -> Result<u64, sqlx::Error> {
    // `UNION`, not `UNION ALL`: it also stops on a cycle, which only a direct
    // database edit could create.
    sqlx::query(
        "WITH RECURSIVE family AS (
             SELECT id FROM api_keys WHERE id = $1
             UNION
             SELECT k.id FROM api_keys k JOIN family f ON k.parent_key_id = f.id
         )
         UPDATE api_keys SET revoked_at = $2
          WHERE id IN (SELECT id FROM family) AND revoked_at IS NULL",
    )
    .bind(key_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map(|done| done.rows_affected())
}

pub(super) fn key_info(row: &ApiKeyRow) -> Result<KeyInfo, ApiError> {
    let scopes: Vec<String> = serde_json::from_str(&row.scopes).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Key has invalid scope data.",
        )
    })?;
    Ok(KeyInfo {
        id: row.id,
        name: row.name.clone(),
        scopes,
        expires_at: row.expires_at.map(crate::time_compat::utc_secs_z),
        created_at: crate::time_compat::utc_secs_z(row.created_at),
        revoked: row.revoked_at.is_some(),
    })
}
