//! Password-recovery route handlers: token issue + token consumption.

use std::collections::HashSet;

use axum::{extract::State, http::StatusCode, Json};
use uuid::Uuid;

use crate::api::middleware::auth::{blake3_key_hash, RegistrationRateLimit};
use crate::state::AppState;

use super::crypto::{check_password_len, hash_password};
use super::helpers::{
    active_scopes_for_user, db_err, err, insert_api_key, naive_utc, normalize_email,
    validate_scopes, ApiError,
};
use super::types::{
    default_expiry, parse_expires, KeyCreateResponse, RecoveryCompleteRequest, RecoveryRequest,
    RecoveryRequestResponse, RecoveryTokenRow, UserRow,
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
/// Locks the token row, validates the full recovery request, and then consumes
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

    // Lock without consuming first. Validation below can still fail, and a
    // failed request must not burn the caller's single-use recovery token.
    let claimed = sqlx::query_as::<_, RecoveryTokenRow>(
        r#"SELECT user_id::uuid
           FROM password_recovery_tokens
           WHERE token_hash = $1
             AND used_at IS NULL
             AND expires_at > $2
           FOR UPDATE"#,
    )
    .bind(&token_hash)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    let claimed_user_id = claimed
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "Invalid or expired recovery token.",
            )
        })?
        .user_id;

    let user = sqlx::query_as::<_, UserRow>(
        "SELECT id::uuid, email, password_hash, role, created_at FROM users WHERE id = $1::text",
    )
    .bind(claimed_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "Invalid or expired recovery token.",
        )
    })?;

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
