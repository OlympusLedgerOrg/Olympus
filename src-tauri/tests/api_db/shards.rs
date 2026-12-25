//! HTTP integration coverage for `src-tauri/src/api/shards.rs` — the
//! operator-controlled shard-creation gate (migration `0039_shards.sql`).
//!
//! Exercises the admin-gated registry endpoints (`POST`/`GET /admin/shards`),
//! the fail-closed enforcement on `POST /ingest/files` (an unregistered shard
//! is rejected `403`; registering it unblocks the write), and the owner-binding
//! branch of `authorize_write` (a shard bound to `owner_user_id` accepts writes
//! only from that account or an `admin`-scoped key).
//!
//! The owner tests get a deterministic non-admin, write-scoped writer by
//! registering a plain user via `/auth/register` and then minting a `["write"]`
//! key for that user through the admin path
//! (`POST /admin/users/{user_id}/keys`). Crucially, `authorize_write`'s admin
//! bypass keys on the `admin` *scope*, not the user's role — so a `["write"]`
//! key never bypasses the owner check regardless of whether its owner happened
//! to be the auto-promoted first user. That sidesteps the
//! first-user-auto-promotion non-determinism that would plague a writer minted
//! purely through public registration.
//!
//! Shares the one bootstrapped server + DB with the rest of the `api_db`
//! binary, so every test uses `common::unique_id` to avoid colliding on the
//! `shards.shard_id` primary key with sibling tests running in parallel.

use crate::common;

use olympus_tauri_lib::smt::{PersistentSmt, PgBackend};
use reqwest::multipart::{Form, Part};

/// Build a one-field file upload for `/ingest/files` targeting `shard_id`.
fn file_form(shard_id: &str, body: &str) -> Form {
    Form::new()
        .part(
            "file",
            Part::bytes(body.as_bytes().to_vec()).file_name("test.txt"),
        )
        .text("shard_id", shard_id.to_owned())
}

/// POST a file upload to `/ingest/files` with the given API key.
async fn ingest_file(
    h: &common::TestHarness,
    api_key: &str,
    shard_id: &str,
    body: &str,
) -> reqwest::Response {
    h.client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", api_key)
        .multipart(file_form(shard_id, body))
        .send()
        .await
        .expect("POST /ingest/files")
}

/// A non-admin, write-scoped writer minted deterministically.
struct Writer {
    /// `users.id` of the freshly-registered plain account.
    user_id: String,
    /// Raw API key carrying exactly `["write"]` — write-capable but, crucially,
    /// *not* `admin`-scoped, so it never bypasses the owner check.
    api_key: String,
}

/// Register a fresh plain user (read-only self-service scope, which is never
/// privileged so registration can't 403), then mint a `["write"]` key for that
/// user through the admin path. Returns the user's id + the write key.
async fn mint_write_only_writer(h: &common::TestHarness) -> Writer {
    let email = format!("{}@example.com", common::unique_id("shard-writer"));
    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &serde_json::json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read"],
        }),
    )
    .await;
    assert_eq!(reg.status(), 201, "plain user registration should be 201");
    let reg_body: serde_json::Value = reg.json().await.expect("JSON");
    let user_id = reg_body["user_id"].as_str().expect("user_id").to_owned();

    // Mint a write-only key for that user via the admin path. `["write"]`
    // satisfies the ingest scope check but does NOT carry `admin`, so the
    // owner-bypass branch of authorize_write never fires for it.
    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &serde_json::json!({ "name": "shard-writer-key", "scopes": ["write"] }),
    )
    .await;
    assert_eq!(mint.status(), 200, "admin key mint should be 200");
    let mint_body: serde_json::Value = mint.json().await.expect("JSON");
    let api_key = mint_body["raw_key"].as_str().expect("raw_key").to_owned();

    Writer { user_id, api_key }
}

/// Register an owned shard via the admin path (asserting 201).
async fn register_owned_shard(h: &common::TestHarness, shard_id: &str, owner_user_id: &str) {
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard_id, "owner_user_id": owner_user_id }),
    )
    .await;
    assert_eq!(resp.status(), 201, "owned-shard registration should be 201");
}

// ── Admin registry endpoints ────────────────────────────────────────────────────

#[tokio::test]
async fn register_shard_requires_admin() {
    let h = common::boot().await;
    let shard = common::unique_id("noadmin");

    // No auth at all → the require_admin_auth gate rejects (401).
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/admin/shards"),
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(
        resp.status(),
        401,
        "registering a shard without admin auth must be 401"
    );
}

#[tokio::test]
async fn register_shard_then_list_and_conflict() {
    let h = common::boot().await;
    let shard = common::unique_id("reg");

    // First registration: 201 CREATED with the row echoed back.
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard, "label": "press pool" }),
    )
    .await;
    assert_eq!(resp.status(), 201, "first registration should be 201");
    let body: serde_json::Value = resp.json().await.expect("JSON");
    assert_eq!(body["shard_id"].as_str(), Some(shard.as_str()));
    assert_eq!(body["label"].as_str(), Some("press pool"));
    assert_eq!(body["active"], serde_json::Value::Bool(true));
    assert!(body["owner_user_id"].is_null(), "unowned when omitted");

    // Re-registering the same shard_id is a 409 — never a silent overwrite.
    let dup = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(
        dup.status(),
        409,
        "re-registering must conflict, not clobber"
    );

    // It shows up in the admin listing.
    let list = common::get_admin(&h.client, &common::url(h, "/admin/shards"), &h.admin_key).await;
    assert_eq!(list.status(), 200);
    let arr: serde_json::Value = list.json().await.expect("JSON");
    let found = arr
        .as_array()
        .expect("array")
        .iter()
        .any(|r| r["shard_id"].as_str() == Some(shard.as_str()));
    assert!(found, "registered shard must appear in GET /admin/shards");
}

#[tokio::test]
async fn register_shard_rejects_malformed_id() {
    let h = common::boot().await;
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": "has space" }),
    )
    .await;
    assert_eq!(
        resp.status(),
        422,
        "a shard_id failing the [A-Za-z0-9:._-] rule must be 422"
    );
}

#[tokio::test]
async fn register_shard_refuses_a_shard_prefix_collision() {
    // Two ids whose 64-bit SMT prefixes are equal (deep audit C1-P3-5). They
    // are fixed, not `unique_id`s, because the collision is the point; no
    // other test registers either.
    let h = common::boot().await;
    let first = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": "s-d3b6a4065e6fe7fd" }),
    )
    .await;
    assert_eq!(first.status(), 201, "the first of the pair registers");

    let second = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": "s-3f84e6b3a20a5379" }),
    )
    .await;
    assert_eq!(
        second.status(),
        409,
        "a shard sharing a registered shard's SMT prefix must be refused"
    );
    let body: serde_json::Value = second.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("SMT shard prefix") && d.contains("s-d3b6a4065e6fe7fd")),
        "the refusal names the colliding shard: {body}"
    );

    let list = common::get_admin(&h.client, &common::url(h, "/admin/shards"), &h.admin_key).await;
    let arr: serde_json::Value = list.json().await.expect("JSON");
    assert!(
        !arr.as_array()
            .expect("array")
            .iter()
            .any(|r| r["shard_id"].as_str() == Some("s-3f84e6b3a20a5379")),
        "the refused shard must not be registered"
    );
}

// ── Fail-closed enforcement on the ingest write path ────────────────────────────

#[tokio::test]
async fn ingest_to_unregistered_shard_is_403() {
    let h = common::boot().await;
    // A syntactically valid but unregistered shard_id — first use must be
    // operator-authorized, so the gate rejects with 403 before any write.
    let shard = common::unique_id("unreg");
    let resp = ingest_file(h, &h.api_key, &shard, "payload for unregistered shard").await;
    assert_eq!(
        resp.status(),
        403,
        "ingest to an unregistered shard must be 403 (operator-controlled creation)"
    );
}

#[tokio::test]
async fn ingest_to_registered_shard_succeeds() {
    let h = common::boot().await;
    let shard = common::unique_id("ok");

    // Register first…
    let reg = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(reg.status(), 201);

    // …then the same write that would have 403'd now succeeds. Body is
    // unique-per-test so it can't dedup against a sibling's commit.
    let payload = format!("registered shard payload — {}", common::unique_id("body"));
    let resp = ingest_file(h, &h.api_key, &shard, &payload).await;
    let s = resp.status().as_u16();
    assert!(
        s == 200 || s == 201,
        "ingest to a registered shard should be 2xx, got {s}"
    );
    let body: serde_json::Value = resp.json().await.expect("JSON");
    assert_eq!(body["shard_id"].as_str(), Some(shard.as_str()));
}

#[tokio::test]
async fn ingest_to_default_seeded_shard_succeeds_without_registration() {
    let h = common::boot().await;
    // Migration 0039 seeds the default `files` shard, so the out-of-the-box
    // upload flow works with no admin setup.
    let payload = format!("default shard payload — {}", common::unique_id("dflt"));
    let resp = ingest_file(h, &h.api_key, "files", &payload).await;
    let s = resp.status().as_u16();
    assert!(
        s == 200 || s == 201,
        "ingest to the seeded default `files` shard should be 2xx, got {s}"
    );
}

// ── Owner-binding enforcement ───────────────────────────────────────────────────

#[tokio::test]
async fn owner_bound_shard_rejects_non_owner_writer() {
    let h = common::boot().await;
    let shard = common::unique_id("owned");

    // Bind the shard to an arbitrary owner that is NOT our writer's user_id.
    let writer = mint_write_only_writer(h).await;
    // Create a different user to be the owner.
    let other_owner = mint_write_only_writer(h).await;
    register_owned_shard(h, &shard, &other_owner.user_id).await;

    // The write-only (non-owner, non-admin) writer is rejected with 403.
    let resp = ingest_file(h, &writer.api_key, &shard, "intruder payload").await;
    assert_eq!(
        resp.status(),
        403,
        "a non-owner, non-admin writer must be rejected from an owned shard"
    );
}

#[tokio::test]
async fn owner_bound_shard_accepts_its_owner() {
    let h = common::boot().await;
    let shard = common::unique_id("ownedself");

    // Bind the shard to the writer's own user_id — the same write-only key now
    // passes the owner check.
    let writer = mint_write_only_writer(h).await;
    register_owned_shard(h, &shard, &writer.user_id).await;

    let payload = format!("owner payload — {}", common::unique_id("body"));
    let resp = ingest_file(h, &writer.api_key, &shard, &payload).await;
    let s = resp.status().as_u16();
    assert!(
        s == 200 || s == 201,
        "the shard's owner should be able to write to it, got {s}"
    );
    let body: serde_json::Value = resp.json().await.expect("JSON");
    assert_eq!(body["shard_id"].as_str(), Some(shard.as_str()));
}

#[tokio::test]
async fn admin_scoped_key_bypasses_owner_check() {
    let h = common::boot().await;
    let shard = common::unique_id("ownedadmin");

    // Bind to an arbitrary owner, then confirm the system key (which carries
    // the `admin` scope) can still write — admin bypasses the owner check.
    // Create a user to be the owner.
    let owner = mint_write_only_writer(h).await;
    register_owned_shard(h, &shard, &owner.user_id).await;

    let payload = format!("admin override payload — {}", common::unique_id("body"));
    let resp = ingest_file(h, &h.api_key, &shard, &payload).await;
    let s = resp.status().as_u16();
    assert!(
        s == 200 || s == 201,
        "an admin-scoped key should bypass the owner check, got {s}"
    );
}

// ── Insert-only ledger (ADR-0031 §2) ────────────────────────────────────────────

/// POST `/ingest/files` with an explicit record identity (`record_id` +
/// `version`) so two distinct files can be aimed at the *same* parser-SMT key.
async fn ingest_file_with_identity(
    h: &common::TestHarness,
    api_key: &str,
    shard_id: &str,
    record_id: &str,
    version: i32,
    body: &str,
) -> reqwest::Response {
    let form = Form::new()
        .part(
            "file",
            Part::bytes(body.as_bytes().to_vec()).file_name("test.txt"),
        )
        .text("shard_id", shard_id.to_owned())
        .text("record_id", record_id.to_owned())
        .text("version", version.to_string());
    h.client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", api_key)
        .multipart(form)
        .send()
        .await
        .expect("POST /ingest/files")
}

#[tokio::test]
async fn insert_only_record_identity_conflict_is_409() {
    let h = common::boot().await;
    // Pin the record identity (shard/type/record_id/version) so the parser-SMT
    // key is shared across uploads; only the file content (value_hash) differs.
    let record_id = common::unique_id("insert-only");

    // First commit at this identity → created.
    let first =
        ingest_file_with_identity(h, &h.api_key, "files", &record_id, 1, "original bytes").await;
    let s = first.status().as_u16();
    assert!(s == 200 || s == 201, "first ingest should be 2xx, got {s}");

    // A DIFFERENT file at the SAME identity is a write-once violation on the
    // parser-SMT leaf — the ledger is insert-only, so it must surface as 409
    // (not a swallowed warning, not 500).
    let conflict =
        ingest_file_with_identity(h, &h.api_key, "files", &record_id, 1, "tampered bytes").await;
    assert_eq!(
        conflict.status(),
        409,
        "rewriting a committed record identity with different content must be 409 (ADR-0031)"
    );

    // Re-uploading the SAME first file is an idempotent dedup (same value_hash),
    // never a conflict — the no-op re-commit path still succeeds.
    let dedup =
        ingest_file_with_identity(h, &h.api_key, "files", &record_id, 1, "original bytes").await;
    let ds = dedup.status().as_u16();
    assert!(
        ds == 200 || ds == 201,
        "identical re-upload must dedup to 2xx, got {ds}"
    );

    // Retrying the *rejected* file B is again a 409, NOT a dedup. The ingest-01
    // pre-snapshot pre-check rejects B inside the tx and rolls it back, so B's
    // ledger row was never persisted (`acquire_shard_lock` is xact-scoped). The
    // retry therefore INSERTs B fresh (`is_new=true`) and the pre-check rejects
    // it again against the identity's committed leaf (still the original). This
    // is the corrected, consistent behavior: B is refused at this identity every
    // time, and no signed row is ever left behind for it.
    let retry_b =
        ingest_file_with_identity(h, &h.api_key, "files", &record_id, 1, "tampered bytes").await;
    assert_eq!(
        retry_b.status(),
        409,
        "retrying the rejected payload is again a write-once 409 (B was never persisted; the \
         identity stays bound to the original content — ADR-0031)"
    );
}

/// Parser provenance of a stored SMT leaf.
type LeafProvenance = (String, String, String);

async fn stored_leaf(
    pool: &sqlx::PgPool,
    shard: &str,
    record_id: &str,
    version: u64,
) -> Option<(Vec<u8>, LeafProvenance)> {
    let key = olympus_crypto::smt::shard_record_key(
        shard,
        &olympus_crypto::record_key("file", record_id, version),
    );
    sqlx::query_as::<_, (Vec<u8>, String, String, String)>(
        "SELECT value_hash, parser_id, canonical_parser_version, model_hash \
         FROM smt_leaves WHERE key = $1",
    )
    .bind(key.as_slice())
    .fetch_optional(pool)
    .await
    .expect("read SMT leaf")
    .map(|(value, parser, cpv, model)| (value, (parser, cpv, model)))
}

async fn smt_committed(pool: &sqlx::PgPool, shard: &str, content_hash: &str) -> bool {
    sqlx::query_scalar(
        "SELECT smt_committed FROM ingest_records WHERE shard_id = $1 AND content_hash = $2",
    )
    .bind(shard)
    .bind(content_hash)
    .fetch_one(pool)
    .await
    .expect("read smt_committed")
}

async fn register_open_shard(h: &common::TestHarness, shard: &str) {
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(resp.status(), 201, "shard registration should be 201");
}

/// Make every parser-SMT leaf insert for `shard` fail, leaving the shared
/// server's other shards alone. Returns the trigger name.
async fn break_leaf_inserts(pool: &sqlx::PgPool, shard: &str) -> String {
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected leaf failure'; END $$; \
         CREATE TRIGGER {name} BEFORE INSERT ON smt_leaves \
         FOR EACH ROW WHEN (NEW.shard_id = '{shard}') EXECUTE FUNCTION {name}();"
    )))
    .execute(pool)
    .await
    .expect("install failing trigger");
    name
}

async fn restore_leaf_inserts(pool: &sqlx::PgPool, name: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {name} ON smt_leaves; DROP FUNCTION {name}();"
    )))
    .execute(pool)
    .await
    .expect("remove failing trigger");
}

/// A parser-SMT write that fails at ingest is retried when the same bytes are
/// uploaded again with the stored identity. A mismatched identity must not
/// trigger a retry. Without the matching retry the shard's checkpoints stay deferred.
#[tokio::test]
async fn reupload_retries_a_failed_parser_smt_commit_at_the_stored_identity() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("smt-retry");
    register_open_shard(h, &shard).await;
    let body = format!("retry payload {}", common::unique_id("body"));
    let content_hash = blake3::hash(body.as_bytes());
    let hex = content_hash.to_hex().to_string();

    let trigger = break_leaf_inserts(&pool, &shard).await;
    let first = ingest_file_with_identity(h, &h.api_key, &shard, "stored-id", 3, &body).await;
    assert_eq!(
        first.status(),
        201,
        "a soft SMT failure does not block ingest"
    );
    assert!(stored_leaf(&pool, &shard, "stored-id", 3).await.is_none());
    assert!(!smt_committed(&pool, &shard, &hex).await);

    // Still failing: the re-upload stays soft and does not set the flag.
    let failing = ingest_file_with_identity(h, &h.api_key, &shard, "stored-id", 3, &body).await;
    assert_eq!(failing.status(), 200);
    assert!(!smt_committed(&pool, &shard, &hex).await);

    restore_leaf_inserts(&pool, &trigger).await;
    let mismatched = ingest_file_with_identity(h, &h.api_key, &shard, "other-id", 7, &body).await;
    assert_eq!(mismatched.status(), 409);
    let detail: serde_json::Value = mismatched.json().await.expect("409 JSON");
    assert!(detail.to_string().contains("record_id"), "{detail}");
    assert!(stored_leaf(&pool, &shard, "stored-id", 3).await.is_none());
    assert!(!smt_committed(&pool, &shard, &hex).await);

    let retried = ingest_file_with_identity(h, &h.api_key, &shard, "stored-id", 3, &body).await;
    assert_eq!(
        retried.status(),
        200,
        "the matching re-upload is still a dedup"
    );
    let retried: serde_json::Value = retried.json().await.expect("JSON");
    assert_eq!(retried["deduplicated"], true);

    let (value, _) = stored_leaf(&pool, &shard, "stored-id", 3)
        .await
        .expect("the retry writes the leaf at the stored identity");
    assert_eq!(value, content_hash.as_bytes());
    assert!(
        stored_leaf(&pool, &shard, "other-id", 7).await.is_none(),
        "the rejected identity must not gain a leaf"
    );
    assert!(smt_committed(&pool, &shard, &hex).await);
}

/// A committed leaf whose flag was never set completes the flag without being
/// rewritten, even when the configured provenance has changed since.
#[tokio::test]
async fn reupload_keeps_an_existing_leafs_provenance() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("smt-prov");
    register_open_shard(h, &shard).await;
    let body = format!("provenance payload {}", common::unique_id("body"));
    let content_hash = blake3::hash(body.as_bytes());
    let hex = content_hash.to_hex().to_string();

    let trigger = break_leaf_inserts(&pool, &shard).await;
    let first = ingest_file_with_identity(h, &h.api_key, &shard, "doc", 1, &body).await;
    assert_eq!(first.status(), 201);
    restore_leaf_inserts(&pool, &trigger).await;

    let key = olympus_crypto::smt::shard_record_key(
        &shard,
        &olympus_crypto::record_key("file", "doc", 1),
    );
    let mut writer = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open SMT");
    writer
        .update(
            key,
            *content_hash.as_bytes(),
            &shard,
            "earlier-parser@0.1",
            "v0",
            "m0",
        )
        .await
        .expect("commit a leaf under earlier provenance");
    assert!(!smt_committed(&pool, &shard, &hex).await);

    let again = ingest_file_with_identity(h, &h.api_key, &shard, "doc", 1, &body).await;
    assert_eq!(again.status(), 200, "a provenance change is not a conflict");
    let (value, provenance) = stored_leaf(&pool, &shard, "doc", 1).await.expect("leaf");
    assert_eq!(value, content_hash.as_bytes());
    assert_eq!(
        provenance,
        ("earlier-parser@0.1".into(), "v0".into(), "m0".into())
    );
    assert!(smt_committed(&pool, &shard, &hex).await);
}

/// The provenance tolerance must not swallow a real conflict: a stored identity
/// whose leaf holds *other* content is still refused, and the flag stays unset.
#[tokio::test]
async fn reupload_conflicts_when_the_stored_identity_holds_other_content() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("smt-conflict");
    register_open_shard(h, &shard).await;
    let body = format!("conflict payload {}", common::unique_id("body"));
    let hex = blake3::hash(body.as_bytes()).to_hex().to_string();

    let trigger = break_leaf_inserts(&pool, &shard).await;
    let first = ingest_file_with_identity(h, &h.api_key, &shard, "doc", 1, &body).await;
    assert_eq!(first.status(), 201);
    restore_leaf_inserts(&pool, &trigger).await;

    let key = olympus_crypto::smt::shard_record_key(
        &shard,
        &olympus_crypto::record_key("file", "doc", 1),
    );
    let mut writer = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open SMT");
    writer
        .update(key, [0xee; 32], &shard, "fallback@1.0.0", "v1", "none")
        .await
        .expect("bind the identity to other content");

    // A different requested identity passes the pre-transaction identity probe,
    // so the 409 can only come from the retry at the stored identity.
    let again = ingest_file_with_identity(h, &h.api_key, &shard, "elsewhere", 1, &body).await;
    assert_eq!(again.status(), 409);
    let (value, _) = stored_leaf(&pool, &shard, "doc", 1).await.expect("leaf");
    assert_eq!(value, [0xee; 32], "the committed leaf is never rewritten");
    assert!(!smt_committed(&pool, &shard, &hex).await);
}

#[tokio::test]
async fn register_shard_rejects_nonexistent_owner() {
    let h = common::boot().await;
    let shard = common::unique_id("phantom");

    // Binding to an owner_user_id that doesn't reference a real user is a 400 —
    // the handler validates owner existence up front (the table has no FK).
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({
            "shard_id": shard,
            "owner_user_id": common::unique_id("no-such-user"),
        }),
    )
    .await;
    assert_eq!(
        resp.status(),
        400,
        "registering a shard with a non-existent owner_user_id must be 400"
    );
}

// ── Checkpoint-quorum threshold override (ADR-0033) ─────────────────────────────

#[tokio::test]
async fn set_checkpoint_quorum_threshold_requires_admin() {
    let h = common::boot().await;
    let shard = common::unique_id("cqt-noadmin");

    let resp = h
        .client
        .patch(common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ))
        .json(&serde_json::json!({ "threshold": 2 }))
        .send()
        .await
        .expect("PATCH");
    assert_eq!(
        resp.status(),
        401,
        "setting the checkpoint-quorum threshold without admin auth must be 401"
    );
}

#[tokio::test]
async fn set_checkpoint_quorum_threshold_on_unregistered_shard_is_404() {
    let h = common::boot().await;
    let shard = common::unique_id("cqt-unreg");

    let resp = common::patch_admin_json(
        &h.client,
        &common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ),
        &h.admin_key,
        &serde_json::json!({ "threshold": 2 }),
    )
    .await;
    assert_eq!(
        resp.status(),
        404,
        "setting the override on an unregistered shard must be 404, not a silent upsert"
    );
}

#[tokio::test]
async fn set_checkpoint_quorum_threshold_rejects_zero() {
    let h = common::boot().await;
    let shard = common::unique_id("cqt-zero");
    let reg = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(reg.status(), 201);

    let resp = common::patch_admin_json(
        &h.client,
        &common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ),
        &h.admin_key,
        &serde_json::json!({ "threshold": 0 }),
    )
    .await;
    assert_eq!(
        resp.status(),
        422,
        "a zero checkpoint-quorum threshold can never be satisfied and must be rejected"
    );
}

#[tokio::test]
async fn set_checkpoint_quorum_threshold_rejects_above_i32_max() {
    let h = common::boot().await;
    let shard = common::unique_id("cqt-overflow");
    let reg = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(reg.status(), 201);

    // One past i32::MAX: an unchecked `as i32` cast would wrap this negative
    // and the column's CHECK constraint would reject it as a DB error rather
    // than a clean 422 — the handler must catch it first.
    let resp = common::patch_admin_json(
        &h.client,
        &common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ),
        &h.admin_key,
        &serde_json::json!({ "threshold": 2_147_483_648u64 }),
    )
    .await;
    assert_eq!(
        resp.status(),
        422,
        "a threshold above i32::MAX must be rejected as 422, not surfaced as a DB error"
    );
}

#[tokio::test]
async fn set_checkpoint_quorum_threshold_sets_then_clears() {
    let h = common::boot().await;
    let shard = common::unique_id("cqt-setclear");
    let reg = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &serde_json::json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let reg_body: serde_json::Value = reg.json().await.expect("JSON");
    assert!(
        reg_body["checkpoint_quorum_threshold_override"].is_null(),
        "a freshly-registered shard has no override"
    );

    // Set it.
    let set = common::patch_admin_json(
        &h.client,
        &common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ),
        &h.admin_key,
        &serde_json::json!({ "threshold": 3 }),
    )
    .await;
    assert_eq!(set.status(), 200, "setting a valid override should be 200");
    let set_body: serde_json::Value = set.json().await.expect("JSON");
    assert_eq!(
        set_body["checkpoint_quorum_threshold_override"].as_i64(),
        Some(3)
    );

    // It's reflected in the admin listing.
    let list = common::get_admin(&h.client, &common::url(h, "/admin/shards"), &h.admin_key).await;
    let arr: serde_json::Value = list.json().await.expect("JSON");
    let row = arr
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["shard_id"].as_str() == Some(shard.as_str()))
        .expect("shard must be listed");
    assert_eq!(
        row["checkpoint_quorum_threshold_override"].as_i64(),
        Some(3)
    );

    // Clear it — an explicit `null` (not an omitted field) round-trips back
    // to no override.
    let clear = common::patch_admin_json(
        &h.client,
        &common::url(
            h,
            &format!("/admin/shards/{shard}/checkpoint-quorum-threshold"),
        ),
        &h.admin_key,
        &serde_json::json!({ "threshold": null }),
    )
    .await;
    assert_eq!(clear.status(), 200, "clearing the override should be 200");
    let clear_body: serde_json::Value = clear.json().await.expect("JSON");
    assert!(
        clear_body["checkpoint_quorum_threshold_override"].is_null(),
        "explicit null must clear the override back to the env default"
    );
}

/// Deactivating a shard stops writes to it, for an admin-scoped key too.
#[tokio::test]
async fn ingest_to_a_deactivated_shard_is_403() {
    let h = common::boot().await;
    let shard = common::unique_id("deactivated-shard");
    register_open_shard(h, &shard).await;
    let before = ingest_file(h, &h.api_key, &shard, &format!("before {shard}")).await;
    assert_eq!(before.status(), 201, "control: the active shard accepts");

    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    sqlx::query("UPDATE shards SET active = FALSE WHERE shard_id = $1")
        .bind(&shard)
        .execute(&pool)
        .await
        .expect("deactivate");
    let after = ingest_file(h, &h.api_key, &shard, &format!("after {shard}")).await;
    assert_eq!(after.status(), 403);
    let body: serde_json::Value = after.json().await.expect("JSON");
    assert_eq!(body["detail"], "shard_id is deactivated.");
}
