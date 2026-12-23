//! Recovery route handlers: password-recovery token issue and consumption, and
//! the break-glass admin key replacement.

use std::collections::HashSet;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use uuid::Uuid;

use crate::api::admin_users::lock_effective_admin_keys;
use crate::api::keys::require_admin_key;
use crate::api::middleware::auth::{blake3_key_hash, RegistrationRateLimit};
use crate::state::AppState;

use super::crypto::{check_password_len, dummy_hash_ref, hash_password, verify_password};
use super::handlers::FIRST_OPERATOR_SCOPES;
use super::helpers::{
    active_scopes_for_user, db_err, err, insert_api_key, naive_utc, normalize_email,
    validate_scopes, ApiError,
};
use super::types::{
    default_expiry, parse_expires, AdminKeyRecoveryRequest, KeyCreateResponse,
    RecoveryCompleteRequest, RecoveryRequest, RecoveryRequestResponse, RecoveryTokenRow, UserRow,
};

/// POST /auth/recovery/request — issue a single-use password-recovery token.
///
/// Never reveals whether the email exists (identical response either way).
/// Returns the raw token in the response body only when
/// `OLYMPUS_ENV=development` AND `OLYMPUS_RETURN_RECOVERY_TOKEN=1`.
pub(super) async fn request_recovery(
    State(state): State<AppState>,
    _rl: RegistrationRateLimit,
    Json(body): Json<RecoveryRequest>,
) -> Result<(StatusCode, Json<RecoveryRequestResponse>), ApiError> {
    const MSG: &str =
        "If an account exists for that email, recovery instructions have been issued.";

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let user_opt = sqlx::query_as::<_, UserRow>(
        "SELECT id::uuid, email, password_hash, role, created_at FROM users WHERE email = $1",
    )
    .bind(normalize_email(&body.email))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let response = RecoveryRequestResponse {
        detail: MSG.to_owned(),
        recovery_token: None,
        expires_at: None,
    };

    let Some(user) = user_opt else {
        return Ok((StatusCode::ACCEPTED, Json(response)));
    };

    // TTL: prefer env var, clamp 60 s – 24 h, default 15 min.
    let ttl_secs: i64 = std::env::var("OLYMPUS_RECOVERY_TOKEN_TTL_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(|v: i64| v.clamp(60, 86_400))
        .unwrap_or(900);

    let now = naive_utc();
    let expires_at = now + time::Duration::seconds(ttl_secs);
    let raw_token: String = {
        let bytes: [u8; 32] = rand::random();
        // URL-safe base64: use hex for simplicity (matches Python secrets.token_urlsafe approx.)
        hex::encode(bytes)
    };
    let token_hash = blake3_key_hash(&raw_token);
    let token_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO password_recovery_tokens (id, user_id, token_hash, created_at, expires_at)
         VALUES ($1::text, $2::text, $3, $4, $5)",
    )
    .bind(token_id)
    .bind(user.id)
    .bind(&token_hash)
    .bind(now)
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(db_err)?;

    let return_token = crate::env::is_development()
        && std::env::var("OLYMPUS_RETURN_RECOVERY_TOKEN")
            .ok()
            .as_deref()
            == Some("1");

    let response = RecoveryRequestResponse {
        detail: MSG.to_owned(),
        recovery_token: return_token.then_some(raw_token),
        expires_at: return_token.then(|| crate::time_compat::secs_z(expires_at)),
    };
    Ok((StatusCode::ACCEPTED, Json(response)))
}

/// POST /auth/recovery/complete — consume token, reset password, issue key.
///
/// Locks the account then the token row, validates the full request, and consumes
/// the token, and every other unused token for the account, in the same
/// transaction as the password/key mutations. Invalid
/// scope requests and downstream database failures therefore leave the token
/// reusable, while concurrent completions serialize on `FOR UPDATE`.
pub(super) async fn complete_recovery(
    State(state): State<AppState>,
    _rl: RegistrationRateLimit,
    Json(body): Json<RecoveryCompleteRequest>,
) -> Result<(StatusCode, Json<KeyCreateResponse>), ApiError> {
    check_password_len(&body.new_password)?;
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let token_hash = blake3_key_hash(&body.token);
    let now = naive_utc();
    let new_pw_hash = hash_password(&body.new_password);
    let mut tx = pool.begin().await.map_err(db_err)?;

    // Account first, before locking tokens or updating keys: account deletion
    // also locks the account before deleting its keys and recovery tokens.
    let user = sqlx::query_as::<_, UserRow>(
        r#"SELECT u.id::uuid, u.email, u.password_hash, u.role, u.created_at
           FROM users u JOIN password_recovery_tokens t ON t.user_id = u.id
           WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > $2
           FOR UPDATE OF u"#,
    )
    .bind(&token_hash)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "Invalid or expired recovery token.",
        )
    })?;

    // Recheck after acquiring the account lock. A concurrent recovery may
    // have consumed this token while we were waiting. Validation below can
    // still fail, and a failed request must not burn a single-use token.
    let claimed = sqlx::query_as::<_, RecoveryTokenRow>(
        r#"SELECT user_id::uuid
           FROM password_recovery_tokens
           WHERE token_hash = $1
             AND user_id = $2::text
             AND used_at IS NULL
             AND expires_at > $3
           FOR UPDATE"#,
    )
    .bind(&token_hash)
    .bind(user.id)
    .bind(naive_utc())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    if claimed.is_none_or(|row| row.user_id != user.id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid or expired recovery token.",
        ));
    }

    let allowed_set = active_scopes_for_user(&mut *tx, user.id).await?;
    let allowed_refs: HashSet<&str> = allowed_set.iter().map(String::as_str).collect();
    let scopes = validate_scopes(&body.scopes, &allowed_refs, "complete_recovery")?;

    if body.revoke_existing_keys {
        sqlx::query(
            "UPDATE api_keys SET revoked_at = $1 WHERE user_id = $2::text AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }

    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2::text")
        .bind(&new_pw_hash)
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

    let expires = parse_expires(&default_expiry())?;
    let (raw, key_id) =
        insert_api_key(&mut *tx, user.id, "recovered", &scopes, expires, None).await?;

    let consumed = sqlx::query(
        "UPDATE password_recovery_tokens SET used_at = $1 \
         WHERE token_hash = $2 AND used_at IS NULL",
    )
    .bind(now)
    .bind(&token_hash)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if consumed.rows_affected() != 1 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid or expired recovery token.",
        ));
    }
    // Retire every other outstanding token for this account too. A reset
    // ends the recovery: an older token issued before it (and possibly
    // seen by whoever prompted the reset) must not reset the new password.
    sqlx::query(
        "UPDATE password_recovery_tokens SET used_at = $1 \
         WHERE user_id = $2::text AND used_at IS NULL",
    )
    .bind(now)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    tx.commit().await.map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(KeyCreateResponse {
            api_key: raw,
            key_id,
            name: "recovered".to_owned(),
            scopes,
            expires_at: crate::time_compat::secs_z(expires),
        }),
    ))
}

/// POST /auth/recovery/admin-key — break-glass replacement for an admin key.
///
/// The way back for an administrator whose API key expired or was lost, or
/// whose operator signing key was lost. In production every other route to an
/// admin key needs an ADR-0036 signed request, and that needs a live admin key
/// bound to a signing key the operator still holds.
///
/// This route is therefore exempt from the signed-request gate, like operator
/// enrollment, and demands two independent secrets instead: the node's
/// `OLYMPUS_ADMIN_KEY` in `x-admin-key`, and the password of an account whose
/// current role is `admin`. Neither is enough alone. It cannot promote an
/// account or reset a password.
///
/// The new key does not bypass the gate either: it must be enrolled at
/// `POST /key/operator/enroll` before it can sign an admin mutation.
///
/// Every other key of the account is revoked in the same transaction. A lost
/// key is still live, and whoever holds it could otherwise revoke the
/// replacement first: revoking a sibling with equal scopes needs no signed
/// request.
pub(super) async fn recover_admin_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    _rl: RegistrationRateLimit,
    Json(body): Json<AdminKeyRecoveryRequest>,
) -> Result<(StatusCode, Json<KeyCreateResponse>), ApiError> {
    // First, so a caller without the operator secret learns nothing about any
    // password and cannot spend a scrypt evaluation.
    require_admin_key(&headers)?;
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
    let password_ok = verify_password(&body.password, stored);
    let Some(user) = user_opt.filter(|_| password_ok) else {
        tracing::warn!("admin key recovery refused: wrong email or password");
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid email or password."));
    };

    let scopes: Vec<String> = FIRST_OPERATOR_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let expires = parse_expires(&default_expiry())?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    // Lock the row so a concurrent demotion cannot land between this check and
    // the insert and leave an `admin` scope on a demoted account's key.
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM users WHERE id = $1::text FOR UPDATE")
            .bind(user.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    if role.as_deref() != Some("admin") {
        tracing::warn!(user_id = %user.id, "admin key recovery refused: not an administrator");
        return Err(err(
            StatusCode::FORBIDDEN,
            "This account is not an administrator.",
        ));
    }
    // Account lock above, then this one: the order both revoke routes use.
    lock_effective_admin_keys(&mut tx).await.map_err(db_err)?;
    let revoked_keys = sqlx::query(
        "UPDATE api_keys SET revoked_at = $1 WHERE user_id = $2::text AND revoked_at IS NULL",
    )
    .bind(naive_utc())
    .bind(user.id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    let name = "admin-recovery";
    let (raw, key_id) = insert_api_key(&mut *tx, user.id, name, &scopes, expires, None).await?;
    tx.commit().await.map_err(db_err)?;
    tracing::warn!(
        user_id = %user.id,
        key_id = %key_id,
        revoked_keys,
        "admin key recovery issued a new admin key and revoked the account's other keys"
    );

    Ok((
        StatusCode::CREATED,
        Json(KeyCreateResponse {
            api_key: raw,
            key_id,
            name: name.to_owned(),
            scopes,
            expires_at: crate::time_compat::secs_z(expires),
        }),
    ))
}
