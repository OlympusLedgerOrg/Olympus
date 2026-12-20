// SPDX-License-Identifier: Apache-2.0

//! HTTP integration coverage for `src-tauri/src/api/user_auth/recovery.rs`
//! (`POST /auth/recovery/request` and `POST /auth/recovery/complete`).
//!
//! The harness runs with `OLYMPUS_ENV=test`, so the request route never
//! returns a raw token. The completion tests therefore plant a token row
//! directly (its BLAKE3 hash, exactly as the route stores one) and drive
//! `/auth/recovery/complete` over HTTP against real Postgres.

use crate::common;

use serde_json::{json, Value};
use sqlx::PgPool;

// Random per run rather than string literals: the values only need to be
// distinct, long enough, and not a hard-coded credential.
static OLD_PW: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hex::encode(rand::random::<[u8; 16]>()));
static NEW_PW: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hex::encode(rand::random::<[u8; 16]>()));

/// Plant an unused recovery token for `user_id`, valid for `ttl_secs`
/// (negative for an already-expired one), and return the raw token.
async fn plant_token(pool: &PgPool, user_id: &str, ttl_secs: i64) -> String {
    let raw = hex::encode(rand::random::<[u8; 32]>());
    sqlx::query(
        "INSERT INTO password_recovery_tokens (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, NOW() + make_interval(secs => $4))",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(blake3::hash(raw.as_bytes()).to_hex().to_string())
    .bind(ttl_secs as f64)
    .execute(pool)
    .await
    .expect("plant recovery token");
    raw
}

async fn complete(h: &common::TestHarness, body: Value) -> reqwest::Response {
    common::post_json_no_auth(&h.client, &common::url(h, "/auth/recovery/complete"), &body).await
}

async fn login_status(h: &common::TestHarness, email: &str, password: &str) -> u16 {
    common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": email, "password": password }),
    )
    .await
    .status()
    .as_u16()
}

const BAD_TOKEN: &str = "Invalid or expired recovery token.";

/// Assert a refusal by status AND reason, so a test cannot pass on an
/// unrelated error that happens to share the status code.
async fn assert_refused(resp: reqwest::Response, status: u16, reason: &str, why: &str) {
    assert_eq!(resp.status().as_u16(), status, "{why}");
    let body: Value = resp.json().await.expect("error JSON");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains(reason),
        "{why}: expected a refusal naming {reason:?}, got {body}"
    );
}

async fn assert_login_refused(h: &common::TestHarness, email: &str, password: &str, why: &str) {
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": email, "password": password }),
    )
    .await;
    assert_refused(resp, 401, "Invalid email or password.", why).await;
}

/// Register a user and return `(email, user_id, api_key)`.
async fn register(h: &common::TestHarness, slug: &str) -> (String, String, String) {
    let email = format!("{}@example.com", common::unique_id(slug));
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({ "email": email, "password": OLD_PW.as_str(), "name": "default", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.expect("JSON");
    (
        email,
        body["user_id"].as_str().expect("user_id").to_owned(),
        body["api_key"].as_str().expect("api_key").to_owned(),
    )
}

#[tokio::test]
async fn request_answers_the_same_for_known_and_unknown_emails() {
    let h = common::boot().await;
    let (known, _, _) = register(h, "recovery-known").await;
    let unknown = format!("{}@example.com", common::unique_id("recovery-unknown"));

    let mut bodies = Vec::new();
    for email in [&known, &unknown] {
        let resp = common::post_json_no_auth(
            &h.client,
            &common::url(h, "/auth/recovery/request"),
            &json!({ "email": email }),
        )
        .await;
        assert_eq!(resp.status(), 202);
        bodies.push(resp.json::<Value>().await.expect("JSON"));
    }
    assert_eq!(
        bodies[0], bodies[1],
        "the response must not reveal whether the email exists"
    );
    assert!(
        bodies[0]["recovery_token"].is_null(),
        "outside development the raw token is never returned"
    );
}

#[tokio::test]
async fn complete_resets_the_password_once_and_revokes_old_keys() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (email, user_id, old_key) = register(h, "recovery-complete").await;
    let token = plant_token(&pool, &user_id, 900).await;

    let resp = complete(
        h,
        json!({ "token": token, "new_password": NEW_PW.as_str(), "scopes": ["read"] }),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let new_key = resp.json::<Value>().await.expect("JSON")["api_key"]
        .as_str()
        .expect("api_key")
        .to_owned();

    assert_eq!(login_status(h, &email, NEW_PW.as_str()).await, 200);
    assert_login_refused(h, &email, OLD_PW.as_str(), "the old password is gone").await;

    let whoami = |key: String| async move {
        common::get_with_key(&h.client, &common::url(h, "/auth/whoami"), &key).await
    };
    assert_eq!(whoami(new_key).await.status(), 200);
    let old = whoami(old_key).await;
    assert_eq!(
        old.status(),
        401,
        "revoke_existing_keys defaults to true, so the pre-recovery key stops working"
    );
    let old_body: Value = old.json().await.expect("error JSON");
    assert_eq!(
        old_body["code"], "AUTH_INVALID",
        "the old key is refused as revoked, not as missing: {old_body}"
    );

    let replay = complete(
        h,
        json!({ "token": token, "new_password": OLD_PW.as_str() }),
    )
    .await;
    assert_refused(replay, 400, BAD_TOKEN, "a recovery token is single-use").await;
    assert_eq!(
        login_status(h, &email, NEW_PW.as_str()).await,
        200,
        "the replay changed nothing"
    );
}

#[tokio::test]
async fn complete_retires_every_other_outstanding_token() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (email, user_id, _) = register(h, "recovery-siblings").await;
    let older = plant_token(&pool, &user_id, 900).await;
    let used = plant_token(&pool, &user_id, 900).await;

    let resp = complete(
        h,
        json!({ "token": used, "new_password": NEW_PW.as_str(), "scopes": ["read"] }),
    )
    .await;
    assert_eq!(resp.status(), 201);

    let stale = complete(
        h,
        json!({ "token": older, "new_password": OLD_PW.as_str(), "scopes": ["read"] }),
    )
    .await;
    assert_refused(
        stale,
        400,
        BAD_TOKEN,
        "a token issued before the reset must not reset the new password",
    )
    .await;
    assert_eq!(login_status(h, &email, NEW_PW.as_str()).await, 200);
}

#[tokio::test]
async fn expired_or_unknown_tokens_are_refused() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (email, user_id, _) = register(h, "recovery-expired").await;
    let expired = plant_token(&pool, &user_id, -1).await;

    for token in [expired, hex::encode([7u8; 32])] {
        let resp = complete(
            h,
            json!({ "token": token, "new_password": NEW_PW.as_str() }),
        )
        .await;
        assert_refused(
            resp,
            400,
            BAD_TOKEN,
            "an expired or unknown token resets nothing",
        )
        .await;
    }
    assert_eq!(
        login_status(h, &email, OLD_PW.as_str()).await,
        200,
        "nothing was reset"
    );
}

#[tokio::test]
async fn a_rejected_request_does_not_burn_the_token() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (email, user_id, _) = register(h, "recovery-widen").await;
    let token = plant_token(&pool, &user_id, 900).await;

    let widened = complete(
        h,
        json!({ "token": token, "new_password": NEW_PW.as_str(), "scopes": ["read", "admin"] }),
    )
    .await;
    assert_refused(
        widened,
        403,
        "Scope(s) not permitted in complete_recovery: admin",
        "a recovered key cannot widen past the account's active scopes",
    )
    .await;
    assert_eq!(
        login_status(h, &email, OLD_PW.as_str()).await,
        200,
        "the refused request changed nothing"
    );

    let ok = complete(
        h,
        json!({ "token": token, "new_password": NEW_PW.as_str(), "scopes": ["read"] }),
    )
    .await;
    assert_eq!(ok.status(), 201, "the token survives a refused request");
}
