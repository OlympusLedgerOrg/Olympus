// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Route-level rejection coverage for
//! `GET /api/admin/checkpoints/{id}/bundle`.
//!
//! The handler is `api::checkpoint_bundle::get_checkpoint_bundle`. It used to
//! be one ~440-line function and was split into authorize/load/assemble
//! helpers with no route test; this module pins the status codes of every
//! rejection path the split must preserve:
//!
//! | Path | Status |
//! |---|---|
//! | no credential | `401` |
//! | authenticated non-admin / no admin scope | `403` |
//! | unknown checkpoint id | `404` |
//! | incomplete or malformed stored row | `409` |
//! | database query failure | `500` |
//! | no database configured | `503` |
//!
//! **Not covered: the `bjj_pubkey_hash_decimal` 500.** The load step parses
//! both coordinates into `Fr` and validates the point's prime-order subgroup
//! before hashing, and `zk::poseidon::hash2` over two valid `Fr` values cannot
//! fail. That branch is unreachable through the route without weakening the
//! checks that make the key trustworthy, so it is deliberately left without a
//! test rather than given a test-only seam that would have to bypass them.
//!
//! ## Why the rows are inserted with SQL
//!
//! `anchoring::own_checkpoint::build_and_persist` always checkpoints the
//! globally latest `ingest_records` row across the whole database, so calling
//! it here would race every other test in this shared binary that ingests.
//! Direct inserts give each test a deterministic, isolated row — the same
//! reasoning `api_db/monitor.rs` documents for its own checkpoint fixtures.
//!
//! ## Why two tests drive the router directly
//!
//! The shared harness always has a database, so it cannot represent either
//! "no pool" (`503`) or "the pool is present but the query fails" (`500`).
//! Those two tests build the real `checkpoint_bundle::router()` over a real
//! `AppState` and send the request through `tower::ServiceExt::oneshot`; the
//! production handler is used unchanged. The `500` state is a genuinely
//! closed private pool, not a mock, so the failure comes from the same sqlx
//! error path production sees.

use crate::common;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use olympus_tauri_lib::api::checkpoint_bundle;
use olympus_tauri_lib::state::AppState;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const RESPONSE_BODY_LIMIT: usize = 64 * 1024;

fn bundle_path(id: Uuid) -> String {
    format!("/api/admin/checkpoints/{id}/bundle")
}

/// Drive the real route through the real router, with a caller-supplied state.
///
/// Used only for the two states the shared HTTP harness cannot express (absent
/// pool, failed pool). The request goes through the same handler, extractors
/// and auth gate as a network request.
async fn direct_response(
    state: AppState,
    id: Uuid,
    admin_key: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().uri(bundle_path(id));
    if let Some(key) = admin_key {
        builder = builder.header("x-admin-key", key);
    }
    let response = checkpoint_bundle::router()
        .with_state(state)
        .oneshot(builder.body(Body::empty()).expect("request builds"))
        .await
        .expect("router is infallible");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("read response body");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

#[tokio::test]
async fn bundle_rejects_an_unauthenticated_request_with_401() {
    let h = common::boot().await;
    let url = common::url(h, &bundle_path(Uuid::new_v4()));

    let resp = h.client.get(&url).send().await.expect("GET bundle");
    assert_eq!(
        resp.status().as_u16(),
        401,
        "a request with no admin credential must be rejected as unauthenticated"
    );
    let body: serde_json::Value = resp.json().await.expect("401 JSON body");
    assert_eq!(body["detail"], "Admin access required.");
}

#[tokio::test]
async fn bundle_rejects_a_non_admin_api_key_with_403() {
    let h = common::boot().await;
    let url = common::url(h, &bundle_path(Uuid::new_v4()));
    // A self-service account is role='user' and holds read/verify, never
    // admin. Authentication succeeds, authorization must not.
    let (_user_id, api_key) = common::register_user(h, "bundle-403").await;

    let resp = common::get_with_key(&h.client, &url, &api_key).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "a valid non-admin API key must be authenticated but forbidden"
    );
    let body: serde_json::Value = resp.json().await.expect("403 JSON body");
    assert_eq!(body["detail"], "Admin access required.");
}

#[tokio::test]
async fn bundle_returns_404_for_an_unknown_checkpoint() {
    let h = common::boot().await;
    let url = common::url(h, &bundle_path(Uuid::new_v4()));

    let resp = common::get_admin(&h.client, &url, &h.admin_key).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "an admin request for an id with no row must be not-found"
    );
    let body: serde_json::Value = resp.json().await.expect("404 JSON body");
    assert_eq!(body["detail"], "Checkpoint not found.");
}

#[tokio::test]
async fn bundle_returns_409_for_an_incomplete_checkpoint() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-incomplete");
    let id = insert_incomplete_checkpoint(&pool, &shard).await;
    let url = common::url(h, &bundle_path(id));

    let resp = common::get_admin(&h.client, &url, &h.admin_key).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "a row without the BJJ/Ed25519 signature layers must be a conflict"
    );
    let body: serde_json::Value = resp.json().await.expect("409 JSON body");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("Checkpoint is incomplete"),
        "409 must come from the missing-signature check, got: {detail:?}"
    );
}

#[tokio::test]
async fn bundle_returns_409_for_a_malformed_stored_pubkey() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-bad-pubkey");
    let id = insert_malformed_pubkey_checkpoint(&pool, &shard).await;
    let url = common::url(h, &bundle_path(id));

    let resp = common::get_admin(&h.client, &url, &h.admin_key).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "an unparseable stored authority coordinate must be a conflict"
    );
    let body: serde_json::Value = resp.json().await.expect("409 JSON body");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("Stored authority pubkey x is invalid"),
        "409 must come from the coordinate parse, got: {detail:?}"
    );
}

#[tokio::test]
async fn bundle_returns_500_when_the_database_query_fails() {
    let h = common::boot().await;
    // A private pool, closed before the request. `x-admin-key` is verified
    // without a query, so the request reaches `fetch_by_id`, which fails with
    // sqlx's pool-closed error exactly like a production database error.
    let pool = PgPool::connect(&h.database_url)
        .await
        .expect("dedicated pool");
    pool.close().await;

    let (status, body) = direct_response(
        AppState::new(Some(pool)),
        Uuid::new_v4(),
        Some(&h.admin_key),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed checkpoint query must be a server error"
    );
    assert_eq!(body["detail"], "Database error.");
}

#[tokio::test]
async fn bundle_returns_503_when_no_database_is_configured() {
    let (status, body) = direct_response(AppState::new(None), Uuid::new_v4(), None).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a node without a pool must answer 503 before examining credentials"
    );
    assert_eq!(body["detail"], "Database unavailable.");
}

/// A schema-valid v2 row that stops before the signature layers.
///
/// `format_version`/scope/shard/root satisfy `own_checkpoints_v2_scope_check`;
/// every signature, proof and Ed25519 column is left NULL, which is the
/// documented "emitted before the signing keys were configured" state.
async fn insert_incomplete_checkpoint(pool: &PgPool, shard_id: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO own_checkpoints
             (id, format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, anchor_hash)
         VALUES ($1, 2, 'shard', $2, '1', 1, 1, $3)",
    )
    .bind(id)
    .bind(shard_id)
    .bind(vec![0u8; 32])
    .execute(pool)
    .await
    .expect("insert incomplete own_checkpoints row");
    id
}

/// A schema-valid v2 row whose stored authority x coordinate is not an `Fr`.
///
/// Everything before the coordinate parse is present, so the handler reaches
/// the "Stored authority pubkey x is invalid" rejection rather than the
/// missing-field one. The signature and proof values are placeholders; the
/// test stops at the parse and never asks them to verify.
async fn insert_malformed_pubkey_checkpoint(pool: &PgPool, shard_id: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO own_checkpoints
             (id, format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, authority_pubkey_hash, authority_pubkey_x,
              authority_pubkey_y, sig_r8x, sig_r8y, sig_s, anchor_hash,
              groth16_proof, public_signals, ed25519_pubkey_hex,
              ed25519_signature_hex)
         VALUES ($1, 2, 'shard', $2, '1', 1, 1, '0', 'ph', 'ph',
                 '1', '1', '1', $3, '{}'::jsonb, '[]'::jsonb, '00', '00')",
    )
    .bind(id)
    .bind(shard_id)
    .bind(vec![0u8; 32])
    .execute(pool)
    .await
    .expect("insert malformed-pubkey own_checkpoints row");
    id
}
