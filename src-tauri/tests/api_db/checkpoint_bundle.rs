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
//! | pre-BLAKE3 (format 1/2) row | `409` |
//! | format-3 row without Ed25519 (bundle v9 has no Ed25519 leg) | `409` only from the PQ-signature check, never for missing Ed25519 |
//! | database query failure | `500` |
//! | no database configured | `503` |
//!
//! A format-3 row that verifies end to end needs a signed checkpoint, which
//! `tests/checkpoint_v6_producer.rs` covers; this module only pins rejections.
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

async fn admin_conflict_detail(h: &common::TestHarness, id: Uuid) -> String {
    let url = common::url(h, &bundle_path(id));
    let resp = common::get_admin(&h.client, &url, &h.admin_key).await;
    assert_eq!(resp.status().as_u16(), 409, "stored row must be a conflict");
    let body: serde_json::Value = resp.json().await.expect("409 JSON body");
    body["detail"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn bundle_returns_409_for_a_pre_blake3_checkpoint() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-pre-blake3");
    let id = insert_pre_blake3_checkpoint(&pool, &shard).await;

    let detail = admin_conflict_detail(h, id).await;
    assert!(
        detail.contains("predates the BLAKE3 snapshot tree") && detail.contains("(format 2)"),
        "409 must name the ADR-0048 break, got: {detail:?}"
    );
}

#[tokio::test]
async fn bundle_without_ed25519_is_not_refused_for_missing_ed25519() {
    // Bundle v9 dropped the Ed25519 block and its 409: a format-3 row
    // with no Ed25519 columns proceeds to the PQ-signature check. This
    // fixture's PQ key is untrusted, so it still 409s — but from the
    // signer-key lookup, never for missing Ed25519. (A row whose PQ
    // signature verifies bundles 200; checkpoint_v6_producer covers
    // the signed round trip.)
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-no-ed25519");
    let id = insert_format3_checkpoint(&pool, &shard, None, &well_formed_sig()).await;

    let detail = admin_conflict_detail(h, id).await;
    assert!(
        !detail.contains("Ed25519"),
        "409 must not come from a missing-Ed25519 check, got: {detail:?}"
    );
    assert!(
        detail.contains("CHECKPOINT_PQ_TRUSTED_KEYS")
            || detail.contains("pinned checkpoint PQ key"),
        "409 must come from the signer-key lookup, got: {detail:?}"
    );
}

#[tokio::test]
async fn bundle_returns_409_for_a_pq_signature_from_an_untrusted_key() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-untrusted-pq");
    // Well-formed (migration 0068 refuses a malformed one), but key ID 0x22..
    // is neither pinned nor this node's key: refused at key lookup, before
    // any signature check, and never served.
    let id = insert_format3_checkpoint(&pool, &shard, Some(("00", "00")), &well_formed_sig()).await;

    let detail = admin_conflict_detail(h, id).await;
    assert!(
        detail.contains("CHECKPOINT_PQ_TRUSTED_KEYS")
            || detail.contains("pinned checkpoint PQ key"),
        "409 must come from the signer-key lookup, got: {detail:?}"
    );
}

/// Run a statement with migration 0083's insert-only triggers skipped, only
/// inside its own transaction (`session_replication_role = replica`, which
/// needs the fixture's superuser), so the CHECK constraints behind the
/// triggers can still be probed. CHECK constraints are not triggers and stay
/// in force.
macro_rules! bypass_ledger_triggers {
    ($pool:expr, $query:expr) => {{
        let mut tx = sqlx::Acquire::begin($pool).await.expect("begin bypass tx");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("bypass insert-only triggers");
        let result = $query.execute(&mut *tx).await;
        if result.is_ok() {
            tx.commit().await.expect("commit bypass tx");
        }
        result
    }};
}

#[tokio::test]
async fn format3_rows_must_carry_every_signed_field() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("test pool");
    let shard = common::unique_id("bundle-null-field");
    let id = insert_format3_checkpoint(&pool, &shard, None, &well_formed_sig()).await;
    for (column, sql) in [
        (
            "transition_original_root",
            "UPDATE own_checkpoints SET transition_original_root = NULL WHERE id = $1",
        ),
        (
            "transition_leaf",
            "UPDATE own_checkpoints SET transition_leaf = NULL WHERE id = $1",
        ),
        (
            "transition_path",
            "UPDATE own_checkpoints SET transition_path = NULL WHERE id = $1",
        ),
        (
            "blake3_smt_root",
            "UPDATE own_checkpoints SET blake3_smt_root = NULL WHERE id = $1",
        ),
    ] {
        // Migration 0083 refuses any UPDATE first; the format-3 CHECK must
        // still hold behind it, so it is probed with the trigger bypassed.
        let e = sqlx::query(sql)
            .bind(id)
            .execute(&pool)
            .await
            .expect_err("own_checkpoints is insert-only");
        assert!(e.to_string().contains("insert-only"), "{column}: {e}");
        let e = bypass_ledger_triggers!(&pool, sqlx::query(sql).bind(id))
            .expect_err("a NULL signed field must violate the format-3 check");
        assert!(
            e.to_string().contains("own_checkpoints_v2_scope_check"),
            "{column}: {e}"
        );
    }
    let e = bypass_ledger_triggers!(&pool, sqlx::query(
        "UPDATE own_checkpoints SET pq_signature = pq_signature - 'signature_hex' WHERE id = $1",
    )
    .bind(id))
    .expect_err("a signature object without signature_hex must be refused");
    assert!(
        e.to_string().contains("own_checkpoints_v2_scope_check"),
        "{e}"
    );
}

/// The length SLH-DSA-SHA2-256s requires; the bytes are not a valid signature.
fn well_formed_sig() -> String {
    "ab".repeat(29_792)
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

/// A schema-valid format-2 row: Poseidon decimal root, BJJ-era layout.
///
/// Format 2 is what every checkpoint before ADR-0048 step 4 was. The handler
/// must refuse it by name rather than as a generic parse failure.
async fn insert_pre_blake3_checkpoint(pool: &PgPool, shard_id: &str) -> Uuid {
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
    .expect("insert format-2 own_checkpoints row");
    id
}

/// A schema-valid format-3 row with placeholder roots and path.
///
/// `ed25519` is `(pubkey_hex, signature_hex)` or `None`; the PQ signature hex
/// is caller-chosen so a test can make it malformed. Nothing here verifies:
/// each test stops at the rejection it pins.
async fn insert_format3_checkpoint(
    pool: &PgPool,
    shard_id: &str,
    ed25519: Option<(&str, &str)>,
    pq_signature_hex: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let root = "11".repeat(32);
    let path = serde_json::json!({
        "path_elements": vec!["00".repeat(32); 20],
        "path_indices": vec![0; 20],
    });
    let pq = serde_json::json!({
        "key_id_hex": "22".repeat(32),
        "signature_hex": pq_signature_hex,
    });
    sqlx::query(
        "INSERT INTO own_checkpoints
             (id, format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, anchor_hash, transition_original_root,
              transition_leaf, transition_path, blake3_smt_root, pq_signature,
              ed25519_pubkey_hex, ed25519_signature_hex)
         VALUES ($1, 3, 'shard', $2, $3, 1, 1, $4, $3, $3, $5, $3, $6, $7, $8)",
    )
    .bind(id)
    .bind(shard_id)
    .bind(&root)
    .bind(vec![0u8; 32])
    .bind(path)
    .bind(pq)
    .bind(ed25519.map(|(pk, _)| pk))
    .bind(ed25519.map(|(_, sig)| sig))
    .execute(pool)
    .await
    .expect("insert format-3 own_checkpoints row");
    id
}
