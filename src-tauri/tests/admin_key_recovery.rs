// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /auth/recovery/admin-key` against real Postgres, with the ADR-0036
//! signed-request gate ON, as production forces it.
//!
//! Without this route an administrator whose only admin key expired had no way
//! back: `/auth/reissue-key` never grants `admin`, and every route that mints
//! an admin key needs a signed request bound to a live admin key.
//!
//! `OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS` is process-global and the shared
//! `api_db` binary drives admin routes without envelopes, so these tests need
//! a binary, and therefore a cluster, of their own. Every test here wants the
//! gate on, so they set the same value and never race.
//!
//! Run: `cargo test -p olympus-desktop --test admin_key_recovery`

mod common;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use olympus_crypto::request_envelope::{signed_request_message, REQUEST_V1_DOMAIN_SEPARATOR};
use olympus_crypto::signature_envelope::{DomainSeparator, SignatureEnvelopeV3};
use serde_json::{json, Value};
use sqlx::PgPool;

/// The administrator `common::boot` provisions.
const ADMIN_EMAIL: &str = common::HARNESS_ADMIN_EMAIL;
const ROUTE: &str = "/auth/recovery/admin-key";

/// Boot, then turn the gate on. The harness provisions its administrator
/// through a gated route, so the order matters.
async fn boot_gated() -> (&'static common::TestHarness, PgPool) {
    let h = common::boot().await;
    std::env::set_var("OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS", "true");
    let pool = PgPool::connect(&h.database_url).await.expect("connect");
    (h, pool)
}

async fn recover(
    h: &common::TestHarness,
    operator_key: Option<&str>,
    email: &str,
    password: &str,
) -> reqwest::Response {
    let mut req = h.client.post(common::url(h, ROUTE));
    if let Some(key) = operator_key {
        req = req.header("x-admin-key", key);
    }
    req.json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("POST")
}

async fn json_of(resp: reqwest::Response) -> (u16, Value) {
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

/// Wrap `payload` in an ADR-0036 envelope for `POST path`.
fn signed_body(
    sk: &SigningKey,
    operator_id: &str,
    key_id: &str,
    path: &str,
    payload: &Value,
) -> Value {
    let canonical =
        olympus_crypto::canonical::canonicalize_bytes(&serde_json::to_vec(payload).unwrap())
            .expect("canonical payload");
    let body_hash = *blake3::hash(&canonical).as_bytes();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let message = signed_request_message(
        operator_id.as_bytes(),
        key_id.as_bytes(),
        b"POST",
        path.as_bytes(),
        &body_hash,
        now,
        nonce.as_bytes(),
        b"admin",
    );
    let signature = SignatureEnvelopeV3::sign_ed25519(
        DomainSeparator::new(REQUEST_V1_DOMAIN_SEPARATOR).unwrap(),
        message,
        sk,
    );
    json!({
        "request": {
            "operator_id": operator_id, "key_id": key_id, "method": "POST", "path": path,
            "body_hash_hex": hex::encode(body_hash), "timestamp_utc": now,
            "nonce": nonce, "scope": "admin",
        },
        "signature": signature,
        "payload_canonical_b64": B64.encode(&canonical),
    })
}

/// The whole way back from an expired admin key to a signed admin mutation.
#[tokio::test]
async fn an_expired_admin_key_is_recoverable_with_the_signed_gate_on() {
    let (h, pool) = boot_gated().await;
    let admin_pw = common::harness_admin_password();
    sqlx::query(
        "UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 day'
          WHERE revoked_at IS NULL AND jsonb_exists(scopes::jsonb, 'admin')",
    )
    .execute(&pool)
    .await
    .expect("expire every admin key");

    // The lockout: neither the expired key nor the operator key alone works.
    let users = common::url(h, "/admin/users");
    let expired = common::get_with_key(&h.client, &users, &h.api_key).await;
    assert_eq!(expired.status(), 401, "the old key must really be dead");
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(ADMIN_EMAIL)
        .fetch_one(&pool)
        .await
        .expect("admin id");
    let mint_path = format!("/admin/users/{user_id}/keys");
    let mint_url = common::url(h, &mint_path);
    let mint = json!({ "name": "signed", "scopes": ["admin"] });
    let bare = common::post_admin_json(&h.client, &mint_url, &h.admin_key, &mint).await;
    let (status, body) = json_of(bare).await;
    assert_eq!(
        (status, &body["code"]),
        (400, &json!("SIGNED_REQUEST_REJECTED"))
    );

    let (status, body) = json_of(recover(h, Some(&h.admin_key), ADMIN_EMAIL, admin_pw).await).await;
    assert_eq!(status, 201, "{body}");
    let key = body["api_key"].as_str().expect("api_key").to_owned();
    let key_id = body["key_id"].as_str().expect("key_id").to_owned();
    assert!(body["scopes"].as_array().unwrap().contains(&json!("admin")));
    let days: f64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM expires_at - NOW()) / 86400)::float8 FROM api_keys WHERE id = $1",
    )
    .bind(&key_id)
    .fetch_one(&pool)
    .await
    .expect("the recovered key must expire");
    assert!(
        (89.0..=90.1).contains(&days),
        "default lifetime, got {days}"
    );
    let listed = common::get_with_key(&h.client, &users, &key).await;
    assert_eq!(listed.status(), 200, "the recovered key reads admin routes");

    // Recovery is not a way around the gate: unenrolled, the key mutates nothing.
    let bare = common::post_json_with_key(&h.client, &mint_url, &key, &mint).await;
    let (_, body) = json_of(bare).await;
    assert_eq!(body["code"], "SIGNED_REQUEST_REJECTED");

    // Enroll a new signing key, then make a signed admin mutation.
    let sk = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let public_key = hex::encode(sk.verifying_key().as_bytes());
    let binding = format!(
        r#"{{"domain":"OLYMPUS:SIGNING_KEY_BINDING:V1","label":"recovered","public_key":"{public_key}","purpose":"operator"}}"#
    );
    let enroll = common::post_json_with_key(
        &h.client,
        &common::url(h, "/key/operator/enroll"),
        &key,
        &json!({
            "public_key": public_key, "label": "recovered", "purpose": "operator",
            "proof_signature": hex::encode(sk.sign(binding.as_bytes()).to_bytes()),
        }),
    )
    .await;
    let (status, body) = json_of(enroll).await;
    assert_eq!(status, 201, "{body}");
    let operator_id = body["operator_id"].as_str().expect("operator_id");
    let envelope = signed_body(&sk, operator_id, &key_id, &mint_path, &mint);
    let signed = common::post_json_with_key(&h.client, &mint_url, &key, &envelope).await;
    let (status, body) = json_of(signed).await;
    assert_eq!(
        status, 200,
        "a signed admin mutation must work again: {body}"
    );

    // A *lost* key is still live in the database, so recovery must not depend
    // on there being no live admin key: that key is live right now.
    let again = recover(h, Some(&h.admin_key), ADMIN_EMAIL, admin_pw).await;
    assert_eq!(
        again.status(),
        201,
        "recovery while another admin key is live"
    );
}

/// A lost key is still live, and revoking a sibling with equal scopes needs no
/// signed request. If recovery left the lost key working, whoever holds it
/// could revoke the replacement before the administrator revoked the lost key.
#[tokio::test]
async fn recovery_revokes_every_other_key_of_the_account() {
    let (h, pool) = boot_gated().await;
    let password = hex::encode(rand::random::<[u8; 16]>());
    let register = |slug: &'static str| {
        let email = format!("{}@example.test", common::unique_id(slug));
        let body =
            json!({ "email": email, "password": password, "name": slug, "scopes": ["read"] });
        async move {
            let url = common::url(h, "/auth/register");
            let (status, body) =
                json_of(common::post_json_no_auth(&h.client, &url, &body).await).await;
            assert_eq!(status, 201, "{body}");
            (email, body["api_key"].as_str().expect("api_key").to_owned())
        }
    };
    let (email, lost) = register("lost").await;
    let (_, bystander) = register("bystander").await;

    let keys = common::url(h, "/auth/keys");
    let child =
        common::post_json_with_key(&h.client, &keys, &lost, &json!({ "scopes": ["read"] })).await;
    let (status, child) = json_of(child).await;
    assert_eq!(status, 201, "{child}");
    let child = child["api_key"].as_str().expect("api_key").to_owned();

    // Make the account an administrator whose lost key has every scope the
    // replacement will have. The gate is on, so this goes through the database.
    sqlx::query("UPDATE users SET role = 'admin' WHERE email = $1")
        .bind(&email)
        .execute(&pool)
        .await
        .expect("promote");
    sqlx::query(
        r#"UPDATE api_keys SET scopes = '["read","verify","ingest","commit","write","prove","admin"]'
            WHERE name = 'lost' AND user_id = (SELECT id FROM users WHERE email = $1)"#,
    )
    .bind(&email)
    .execute(&pool)
    .await
    .expect("widen the lost key");

    let users = common::url(h, "/admin/users");
    let wrong = hex::encode(rand::random::<[u8; 16]>());
    let refused = recover(h, Some(&h.admin_key), &email, &wrong).await;
    assert_eq!(refused.status(), 401);
    let probe = common::get_with_key(&h.client, &users, &lost).await;
    assert_eq!(
        probe.status(),
        200,
        "a refused recovery must revoke nothing"
    );

    let (status, body) = json_of(recover(h, Some(&h.admin_key), &email, &password).await).await;
    assert_eq!(status, 201, "{body}");
    let replacement = body["api_key"].as_str().expect("api_key");
    let replacement_id = body["key_id"].as_str().expect("key_id");

    let attack = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{replacement_id}")),
        &lost,
    )
    .await;
    assert_eq!(
        attack.status(),
        401,
        "the lost key must not revoke its replacement"
    );
    let probe = common::get_with_key(&h.client, &users, replacement).await;
    assert_eq!(probe.status(), 200, "the replacement must keep working");
    for (who, key, expected) in [
        ("the lost key", &lost, 401),
        ("a key the lost key created", &child, 401),
        ("another account's key", &bystander, 200),
    ] {
        let probe = common::get_with_key(&h.client, &keys, key).await;
        assert_eq!(probe.status(), expected, "{who}");
    }
}

/// Both secrets are required, the account must be an administrator, and a
/// refusal writes no key.
#[tokio::test]
async fn admin_key_recovery_needs_both_secrets_and_an_admin_account() {
    let (h, pool) = boot_gated().await;
    let email = format!("{}@example.test", common::unique_id("plain"));
    let password = hex::encode(rand::random::<[u8; 16]>());
    let admin_pw = common::harness_admin_password();
    let wrong_pw = hex::encode(rand::random::<[u8; 16]>());
    let registered = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({ "email": email, "password": password, "name": "plain", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(registered.status(), 201);

    let ok = Some(h.admin_key.as_str());
    let (bad_op, bad_login) = ("Invalid admin key.", "Invalid email or password.");
    for (why, operator_key, email, password, status, detail) in [
        ("no operator key", None, ADMIN_EMAIL, admin_pw, 401, bad_op),
        (
            "wrong operator key",
            Some("wrong"),
            ADMIN_EMAIL,
            admin_pw,
            401,
            bad_op,
        ),
        (
            "empty operator key",
            Some(""),
            ADMIN_EMAIL,
            admin_pw,
            401,
            bad_op,
        ),
        ("wrong password", ok, ADMIN_EMAIL, &wrong_pw, 401, bad_login),
        (
            "unknown account",
            ok,
            "nobody@example.test",
            admin_pw,
            401,
            bad_login,
        ),
        (
            "not an admin",
            ok,
            &email,
            &password,
            403,
            "This account is not an administrator.",
        ),
    ] {
        let (got, body) = json_of(recover(h, operator_key, email, password).await).await;
        assert_eq!(
            (got, body["detail"].as_str()),
            (status, Some(detail)),
            "{why}"
        );
        assert!(body.get("api_key").is_none(), "{why}: no key in a refusal");
    }
    let plain_admin_keys: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_keys k JOIN users u ON u.id = k.user_id
          WHERE u.email = $1 AND (k.name = 'admin-recovery' OR jsonb_exists(k.scopes::jsonb, 'admin'))",
    )
    .bind(&email)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        plain_admin_keys, 0,
        "a refused recovery must not write a key"
    );
}
