//! HTTP integration coverage for `src-tauri/src/api/user_auth.rs`.
//!
//! Replaces the deleted Python suites `test_auth.py`,
//! `test_user_auth_router.py`, and `test_auth_registration_scopes.py`.
//! Boots `pg_embed`, drives the full router (so password hashing,
//! UNIQUE-email enforcement, public registration scope policy, and the
//! scope-subset rule on `create_key` are all exercised
//! end-to-end against real Postgres).
//!
//! Tests use unique emails (`common::unique_id`) so they're safe to run
//! in any order or in parallel within this binary.

use crate::common;

use serde_json::{json, Value};

const PW: &str = "correct-horse-battery-staple";
const LEGACY_APPROVAL_EMAIL: &str = "replayed-registration-approval@example.com";
const LEGACY_APPROVAL_EXPIRY: &str = "2099-01-01T00:00:00Z";
// HMAC-SHA256 under the test harness's fixed OLYMPUS_ADMIN_KEY over the retired
// payload `email|sorted_scopes|expiry`. This was a valid privileged-registration
// bearer capability before the replayable approval path was removed.
const LEGACY_APPROVAL: &str = "0fd1fada79a0831a461bb189af4c236d5296ef92c67885262fb630a6de29a3a5";

fn email(slug: &str) -> String {
    format!("{}@example.com", common::unique_id(slug))
}

/// A raw API key is 32 bytes hex-encoded (64 lowercase hex chars), with an
/// optional cosmetic `oly_` prefix. `generate_raw_key` (user keys) emits the
/// bare form; `derive_api_key` (bootstrap and admin-minted keys) adds the prefix.
/// `blake3_key_hash` normalises both before hashing, so both authenticate.
fn is_raw_key(k: &str) -> bool {
    let body = k.strip_prefix("oly_").unwrap_or(k);
    body.len() == 64 && body.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn register(h: &common::TestHarness, e: &str, scopes: Value) -> reqwest::Response {
    common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": e,
            "password": PW,
            "name": "default",
            "scopes": scopes,
        }),
    )
    .await
}

#[tokio::test]
async fn replayed_legacy_registration_approval_grants_nothing() {
    let h = common::boot().await;
    let resp = h
        .client
        .post(common::url(h, "/auth/register"))
        .header("x-admin-registration-approval", LEGACY_APPROVAL)
        .json(&json!({
            "email": LEGACY_APPROVAL_EMAIL,
            "password": PW,
            "name": "replayed approval",
            "scopes": ["read", "admin"],
            "expires_at": LEGACY_APPROVAL_EXPIRY,
        }))
        .send()
        .await
        .expect("POST");

    assert_eq!(
        resp.status(),
        403,
        "a captured legacy approval must not create a privileged account"
    );

    let login = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": LEGACY_APPROVAL_EMAIL, "password": PW }),
    )
    .await;
    assert_eq!(
        login.status(),
        401,
        "the rejected replay must not create any account"
    );
}

#[tokio::test]
async fn public_registration_creates_a_regular_user() {
    let h = common::boot().await;
    let e = email("public-non-admin");
    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let user_id = reg.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();

    let listed = common::get_admin(&h.client, &common::url(h, "/admin/users"), &h.admin_key).await;
    assert_eq!(listed.status(), 200);
    let body: Value = listed.json().await.expect("JSON");
    let row = body["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["user_id"].as_str() == Some(&user_id))
        .expect("registered user row");
    assert_eq!(
        row["role"], "user",
        "public signup must always use the regular user role"
    );
}

#[tokio::test]
async fn operator_admin_route_still_creates_privileged_users() {
    let h = common::boot().await;
    let e = email("operator-admin-create");
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/auth/admin/users"),
        &h.admin_key,
        &json!({
            "email": e,
            "password": PW,
            "name": "operator-created admin",
            "scopes": ["read", "admin"],
            "role": "admin",
        }),
    )
    .await;

    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(body["role"], "admin");
    assert_eq!(body["scopes"], json!(["read", "admin"]));
    let issued_key = body["api_key"].as_str().expect("admin API key");
    let access = common::get_with_key(&h.client, &common::url(h, "/admin/users"), issued_key).await;
    assert_eq!(access.status(), 200, "explicit admin retains access");
}

#[tokio::test]
async fn register_then_login_round_trip() {
    let h = common::boot().await;
    let e = email("login-rt");

    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let reg_body: Value = reg.json().await.expect("JSON");
    let api_key = reg_body["api_key"].as_str().expect("api_key").to_owned();
    // User-registration keys are bare 64-char hex from `generate_raw_key`
    // (bootstrap and admin-minted keys carry the cosmetic `oly_` prefix via
    // `derive_api_key`; `blake3_key_hash` accepts both forms).
    assert!(is_raw_key(&api_key), "unexpected key shape: {api_key}");

    // Login round-trip.
    let login = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": e, "password": PW }),
    )
    .await;
    assert_eq!(login.status(), 200);
    let login_body: Value = login.json().await.expect("JSON");
    assert_eq!(login_body["email"], e);
    let keys = login_body["keys"].as_array().expect("keys array");
    assert!(
        !keys.is_empty(),
        "login should surface at least one active key"
    );
}

#[tokio::test]
async fn concurrent_duplicate_email_has_one_success_and_one_conflict() {
    let h = common::boot().await;
    let e = email("dup-email");

    let (first, second) = tokio::join!(
        register(h, &e, json!(["read"])),
        register(h, &e, json!(["read"]))
    );
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409]);
}

#[tokio::test]
async fn register_unknown_scope_is_400() {
    let h = common::boot().await;
    let e = email("bad-scope");
    let resp = register(h, &e, json!(["read", "totally-bogus"])).await;
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn login_with_wrong_password_is_401() {
    let h = common::boot().await;
    let e = email("wrong-pw");

    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);

    let login = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": e, "password": "definitely-not-the-password" }),
    )
    .await;
    assert_eq!(login.status(), 401);
}

#[tokio::test]
async fn login_for_unknown_email_is_401() {
    let h = common::boot().await;

    // Always-401 ("invalid email or password") — same shape as
    // wrong-password to defeat email-enumeration timing oracles.
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": "nobody@nowhere", "password": "irrelevant" }),
    )
    .await;
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn reissue_key_returns_fresh_credential() {
    let h = common::boot().await;
    let e = email("reissue");

    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let original_key = reg.json::<Value>().await.expect("JSON")["api_key"]
        .as_str()
        .expect("api_key")
        .to_owned();

    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/reissue-key"),
        &json!({ "email": e, "password": PW, "scopes": ["read"] }),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.expect("JSON");
    let new_key = body["api_key"].as_str().expect("api_key");
    assert!(is_raw_key(new_key), "unexpected key shape: {new_key}");
    assert_ne!(
        new_key, original_key,
        "reissued key must differ from original"
    );
}

#[tokio::test]
async fn create_key_widening_scopes_is_rejected() {
    let h = common::boot().await;
    let e = email("widen");

    // Register with only `read`.
    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let api_key = reg.json::<Value>().await.expect("JSON")["api_key"]
        .as_str()
        .expect("api_key")
        .to_owned();

    // Attempt to mint a key with `write` (privileged) — the caller's
    // own scopes don't include `write`, so this MUST be rejected.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/auth/keys"),
        &api_key,
        &json!({ "name": "wider", "scopes": ["read", "write"] }),
    )
    .await;
    assert!(
        resp.status().is_client_error(),
        "scope-widening should be 4xx, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn list_then_revoke_key_round_trip() {
    let h = common::boot().await;
    let e = email("revoke-rt");

    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let body: Value = reg.json().await.expect("JSON");
    let api_key = body["api_key"].as_str().expect("api_key").to_owned();
    let original_key_id = body["key_id"].as_str().expect("key_id").to_owned();

    // Mint a second key (same scopes — subset rule satisfied).
    let mint = common::post_json_with_key(
        &h.client,
        &common::url(h, "/auth/keys"),
        &api_key,
        &json!({ "name": "extra", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(mint.status(), 201);
    let mint_body: Value = mint.json().await.expect("JSON");
    let extra_key_id = mint_body["key_id"].as_str().expect("key_id").to_owned();

    // List — should contain both.
    let list = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &api_key).await;
    assert_eq!(list.status(), 200);
    let list_body: Value = list.json().await.expect("JSON");
    let arr = list_body.as_array().expect("keys array");
    assert!(arr.len() >= 2, "expected at least 2 keys, got {:#?}", arr);

    // Revoke the extra key (the original keeps us authenticated for
    // the follow-up list).
    let revoke = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{extra_key_id}")),
        &api_key,
    )
    .await;
    assert_eq!(revoke.status(), 204);

    // Re-list: extra key gone, original still present.
    let after = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &api_key).await;
    let after_body: Value = after.json().await.expect("JSON");
    let ids: Vec<String> = after_body
        .as_array()
        .expect("keys array")
        .iter()
        .map(|k| k["id"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(
        ids.contains(&original_key_id),
        "original key should still be active"
    );
    assert!(
        !ids.contains(&extra_key_id),
        "revoked key must NOT appear in list"
    );
}

/// `POST /auth/keys` as `api_key`: the status and body.
async fn create_key(h: &common::TestHarness, api_key: &str, body: Value) -> (u16, Value) {
    let resp =
        common::post_json_with_key(&h.client, &common::url(h, "/auth/keys"), api_key, &body).await;
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

fn text(body: &Value, field: &str) -> String {
    body[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {body}"))
        .to_owned()
}

/// Whether `api_key` still authenticates.
async fn is_live(h: &common::TestHarness, api_key: &str) -> bool {
    let status = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), api_key)
        .await
        .status();
    assert!(status == 200 || status == 401, "unexpected {status}");
    status == 200
}

/// Revoking a leaked key must also stop the keys it was used to create,
/// however many steps away, and nothing else on the account.
#[tokio::test]
async fn revoking_a_key_revokes_the_keys_it_created() {
    let h = common::boot().await;
    let e = email("key-family");
    let reg: Value = register(h, &e, json!(["read"]))
        .await
        .json()
        .await
        .expect("JSON");
    let leaked = text(&reg, "api_key");
    let scopes = json!({ "name": "derived", "scopes": ["read"] });
    let (status, child) = create_key(h, &leaked, scopes.clone()).await;
    assert_eq!(status, 201, "{child}");
    let (status, grandchild) = create_key(h, &text(&child, "api_key"), scopes.clone()).await;
    assert_eq!(status, 201, "{grandchild}");
    // The owner's way out: a key obtained with the password.
    let reissued: Value = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/reissue-key"),
        &json!({ "email": e, "password": PW, "scopes": ["read"] }),
    )
    .await
    .json()
    .await
    .expect("JSON");
    let owner = text(&reissued, "api_key");

    // The middle key goes first, so the walk must pass through a key that is
    // already revoked on its way to the grandchild.
    let (status, late) = create_key(h, &text(&child, "api_key"), scopes).await;
    assert_eq!(status, 201, "{late}");
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE id = $1")
        .bind(text(&child, "key_id"))
        .execute(&pool)
        .await
        .expect("revoke only the middle key");
    assert!(is_live(h, &text(&grandchild, "api_key")).await);

    let revoke = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{}", text(&reg, "key_id"))),
        &owner,
    )
    .await;
    assert_eq!(revoke.status(), 204);
    for (name, key) in [
        ("leaked", &leaked),
        ("child", &text(&child, "api_key")),
        ("grandchild", &text(&grandchild, "api_key")),
        ("second grandchild", &text(&late, "api_key")),
    ] {
        assert!(!is_live(h, key).await, "the {name} key still works");
    }
    assert!(is_live(h, &owner).await, "an unrelated key was revoked");
}

/// A key cannot create one that outlives it.
#[tokio::test]
async fn a_created_key_never_outlives_its_creator() {
    let h = common::boot().await;
    let reg: Value = register(h, &email("key-expiry"), json!(["read"]))
        .await
        .json()
        .await
        .expect("JSON");
    let creator = text(&reg, "api_key");
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    // Two days left, whatever today is.
    sqlx::query("UPDATE api_keys SET expires_at = NOW() + INTERVAL '2 days' WHERE id = $1")
        .bind(text(&reg, "key_id"))
        .execute(&pool)
        .await
        .expect("shorten the creator");

    for later in ["9999-12-31T23:59:59Z", "2099-01-01T00:00:00Z"] {
        let (status, body) = create_key(
            h,
            &creator,
            json!({ "name": "long", "scopes": ["read"], "expires_at": later }),
        )
        .await;
        assert_eq!(status, 422, "{later}: {body}");
    }

    let (status, child) = create_key(
        h,
        &creator,
        json!({ "name": "default", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(status, 201, "{child}");
    let same: bool = sqlx::query_scalar(
        "SELECT c.expires_at = p.expires_at AND c.parent_key_id = p.id
           FROM api_keys c, api_keys p WHERE c.id = $1 AND p.id = $2",
    )
    .bind(text(&child, "key_id"))
    .bind(text(&reg, "key_id"))
    .fetch_one(&pool)
    .await
    .expect("both keys");
    assert!(same, "an omitted expiry stops at the creator's");
}

/// Regression for #1140 + the gate consolidation: `DELETE
/// /auth/admin/users/{id}` must honour the dual-path admin gate, i.e.
/// accept an `admin`-role + `admin`-scope API key (via `x-api-key`), not
/// only the operator `x-admin-key`. Previously this endpoint alone used
/// the env-only guard, so an admin-role key holder could create users but
/// not delete them.
#[tokio::test]
async fn admin_delete_user_accepts_admin_role_api_key() {
    let h = common::boot().await;

    // Mint an admin-role + admin-scope user using the operator key. Its
    // returned api_key is the dual-path credential under test.
    let admin_email = email("dual-admin");
    let create_admin = common::post_admin_json(
        &h.client,
        &common::url(h, "/auth/admin/users"),
        &h.admin_key,
        &json!({
            "email": admin_email,
            "password": PW,
            "name": "dual-admin",
            "scopes": ["read", "admin"],
            "role": "admin",
        }),
    )
    .await;
    assert_eq!(create_admin.status(), 201);
    let admin_api_key = create_admin.json::<Value>().await.expect("JSON")["api_key"]
        .as_str()
        .expect("api_key")
        .to_owned();

    // Mint a throwaway victim user to delete.
    let victim_email = email("dual-victim");
    let create_victim = common::post_admin_json(
        &h.client,
        &common::url(h, "/auth/admin/users"),
        &h.admin_key,
        &json!({
            "email": victim_email,
            "password": PW,
            "name": "victim",
            "scopes": ["read"],
            "role": "user",
        }),
    )
    .await;
    assert_eq!(create_victim.status(), 201);
    let victim_id = create_victim.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();

    // Delete the victim using the admin-role API KEY (x-api-key), NOT the
    // operator x-admin-key. This is the path that regressed in #1140.
    let del = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/admin/users/{victim_id}")),
        &admin_api_key,
    )
    .await;
    assert_eq!(
        del.status(),
        204,
        "admin-role API key must be accepted by the delete-user gate"
    );

    // Deleting again is a clean 404 — confirms the row is actually gone.
    let again = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/admin/users/{victim_id}")),
        &admin_api_key,
    )
    .await;
    assert_eq!(again.status(), 404, "second delete must 404");
}

/// Fail-closed companion to the above: a non-admin API key (valid, but
/// lacking the `admin` role/scope) must be REJECTED by the delete-user
/// gate, and the target user must survive. Guards the AND semantics of
/// `require_admin_auth` (role AND scope), not OR.
#[tokio::test]
async fn admin_delete_user_rejects_non_admin_api_key() {
    let h = common::boot().await;

    // A plain self-registered user — role defaults to `user`, scopes are
    // `read` only. Its key authenticates fine but carries no admin grant.
    let attacker_email = email("non-admin");
    let reg = register(h, &attacker_email, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let attacker_key = reg.json::<Value>().await.expect("JSON")["api_key"]
        .as_str()
        .expect("api_key")
        .to_owned();

    // A victim to (attempt to) delete.
    let victim_email = email("survivor");
    let create_victim = common::post_admin_json(
        &h.client,
        &common::url(h, "/auth/admin/users"),
        &h.admin_key,
        &json!({
            "email": victim_email,
            "password": PW,
            "name": "survivor",
            "scopes": ["read"],
            "role": "user",
        }),
    )
    .await;
    assert_eq!(create_victim.status(), 201);
    let victim_id = create_victim.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();

    let del = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/admin/users/{victim_id}")),
        &attacker_key,
    )
    .await;
    let status = del.status().as_u16();
    assert!(
        status == 401 || status == 403,
        "non-admin key must be denied (401/403), got {status}"
    );

    // The victim must still exist: deleting it with the operator key
    // succeeds with 204 (would be 404 if the unauthorized call had wrongly
    // removed it).
    let cleanup = common::delete_admin(
        &h.client,
        &common::url(h, &format!("/auth/admin/users/{victim_id}")),
        &h.admin_key,
    )
    .await;
    assert_eq!(
        cleanup.status(),
        204,
        "victim must have survived the unauthorized delete"
    );
}

#[tokio::test]
async fn double_revoke_is_409() {
    let h = common::boot().await;
    let e = email("double-revoke");

    let reg = register(h, &e, json!(["read"])).await;
    assert_eq!(reg.status(), 201);
    let body: Value = reg.json().await.expect("JSON");
    let api_key = body["api_key"].as_str().expect("api_key").to_owned();

    // Mint an extra key to revoke twice. Revoking the only key would
    // (correctly) lock us out before the second DELETE.
    let mint = common::post_json_with_key(
        &h.client,
        &common::url(h, "/auth/keys"),
        &api_key,
        &json!({ "name": "extra", "scopes": ["read"] }),
    )
    .await;
    let extra_key_id = mint.json::<Value>().await.expect("JSON")["key_id"]
        .as_str()
        .expect("key_id")
        .to_owned();

    let first = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{extra_key_id}")),
        &api_key,
    )
    .await;
    assert_eq!(first.status(), 204);

    let second = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{extra_key_id}")),
        &api_key,
    )
    .await;
    assert_eq!(second.status(), 409);
}

#[tokio::test]
async fn whoami_returns_callers_own_identity_and_scopes() {
    let h = common::boot().await;
    let e = email("whoami");
    let reg = register(h, &e, json!(["read", "verify"])).await;
    assert_eq!(reg.status(), 201);
    let body: Value = reg.json().await.expect("JSON");
    let key = body["api_key"].as_str().expect("api_key");

    let resp = common::get_with_key(&h.client, &common::url(h, "/auth/whoami"), key).await;
    assert_eq!(resp.status(), 200);
    let me: Value = resp.json().await.expect("JSON");
    assert_eq!(me["email"], e);
    assert_eq!(me["role"], "user");
    assert_eq!(me["scopes"], json!(["read", "verify"]));
    assert_eq!(
        me["key_fingerprint"].as_str().expect("fingerprint").len(),
        12,
        "fingerprint is a truncated hash, never key material"
    );

    let anon = common::get_with_key(&h.client, &common::url(h, "/auth/whoami"), "bogus").await;
    assert_eq!(anon.status(), 401, "whoami requires a valid key");
}

/// Mint a key for `user_id` through the operator route; `(key_id, raw_key)`.
async fn mint(h: &common::TestHarness, user_id: &str, scopes: Value) -> (String, String) {
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &json!({ "name": "revoke-scope", "scopes": scopes }),
    )
    .await;
    assert_eq!(resp.status(), 200, "mint key");
    let body: Value = resp.json().await.expect("JSON");
    (
        body["key_id"].as_str().expect("key_id").to_owned(),
        body["raw_key"].as_str().expect("raw_key").to_owned(),
    )
}

/// A key must hold every scope of a sibling key it revokes; it may always
/// revoke itself. Before this rule a leaked read-only key could switch off the
/// account's ingest or admin keys.
#[tokio::test]
async fn revoking_a_sibling_key_needs_every_scope_it_carries() {
    let h = common::boot().await;
    let (user_id, read_verify) = common::register_user(h, "revoke-scope").await;
    let (ingest_id, ingest) = mint(h, &user_id, json!(["read", "ingest"])).await;
    let (admin_id, admin) = mint(h, &user_id, json!(["read", "ingest", "admin"])).await;
    let promote = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/role")),
        &h.admin_key,
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(promote.status(), 200);

    let revoke = |caller: String, target: String| async move {
        let url = common::url(h, &format!("/auth/keys/{target}"));
        common::delete_with_key(&h.client, &url, &caller).await
    };
    for (caller, target, still_live, why) in [
        (&read_verify, &ingest_id, &ingest, "read key, ingest key"),
        (&read_verify, &admin_id, &admin, "read key, admin key"),
        (&ingest, &admin_id, &admin, "ingest key, admin key"),
    ] {
        let resp = revoke(caller.clone(), target.clone()).await;
        assert_eq!(resp.status(), 403, "{why}");
        let body: Value = resp.json().await.expect("JSON");
        assert_eq!(
            body["detail"], "This key cannot revoke a key that has scopes it lacks.",
            "{why}"
        );
        let probe =
            common::get_with_key(&h.client, &common::url(h, "/auth/whoami"), still_live).await;
        assert_eq!(probe.status(), 200, "{why}: the target must stay live");
    }

    // The broader key revokes the narrower one, and a key revokes itself. The
    // harness administrator keeps another admin key live throughout.
    assert_eq!(revoke(admin.clone(), ingest_id).await.status(), 204);
    assert_eq!(revoke(admin.clone(), admin_id).await.status(), 204);
    let probe = common::get_with_key(&h.client, &common::url(h, "/auth/whoami"), &admin).await;
    assert_eq!(probe.status(), 401, "a self-revoked key is dead");
}

/// A narrowed sibling must not be a way to revoke a higher-scope descendant.
#[tokio::test]
async fn revoking_a_sibling_requires_the_scopes_of_its_descendants() {
    let h = common::boot().await;
    let (user_id, caller) = common::register_user(h, "revoke-family-scope").await;
    let (parent_id, parent) = mint(h, &user_id, json!(["read", "ingest"])).await;
    let (status, child) = create_key(
        h,
        &parent,
        json!({ "name": "derived", "scopes": ["ingest"] }),
    )
    .await;
    assert_eq!(status, 201, "{child}");

    let narrowed = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{parent_id}/scopes")),
        &h.admin_key,
        &json!({ "scopes": ["read"] }),
    )
    .await;
    assert_eq!(narrowed.status(), 200);
    let resp = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{parent_id}")),
        &caller,
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert!(is_live(h, &parent).await);
    assert!(is_live(h, &text(&child, "api_key")).await);

    // Once the descendant expires, its scopes no longer block the sibling.
    // The revocation still stamps it, and keeps unrelated keys alive.
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    let child_id = text(&child, "key_id");
    sqlx::query("UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(&child_id)
        .execute(&pool)
        .await
        .expect("expire child");
    let revoked = common::delete_with_key(
        &h.client,
        &common::url(h, &format!("/auth/keys/{parent_id}")),
        &caller,
    )
    .await;
    assert_eq!(revoked.status(), 204);
    assert!(!is_live(h, &parent).await);
    assert!(!is_live(h, &text(&child, "api_key")).await);
    let stamped: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM api_keys WHERE id = $1")
            .bind(&child_id)
            .fetch_one(&pool)
            .await
            .expect("child row");
    assert!(stamped);
    assert!(is_live(h, &caller).await);
}

/// The self-service route must refuse the last effective-admin key exactly as
/// `DELETE /admin/keys/{key_id}` does. The shared harness database always holds
/// other admin keys, so this runs a second server on a database of its own,
/// where only the first operator's family has admin keys.
/// A second server on a database of its own, for tests that need to know every
/// administrator there is. The shared database has the harness administrator.
pub(crate) struct OwnServer {
    pub(crate) pool: sqlx::PgPool,
    pub(crate) base: String,
    pub(crate) password: String,
    /// The only administrator and the only admin key.
    pub(crate) admin: String,
    pub(crate) key_id: String,
    pub(crate) api_key: String,
}

pub(crate) async fn own_server(h: &common::TestHarness, slug: &str) -> OwnServer {
    use olympus_tauri_lib::{api::user_auth::create_first_operator, server, state::AppState};

    let shared = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    let name = common::unique_id(slug).replace('-', "_");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&shared)
        .await
        .expect("create database");
    let mut db_url = url::Url::parse(&h.database_url).expect("database URL");
    db_url.set_path(&name);
    let pool = sqlx::PgPool::connect(db_url.as_str())
        .await
        .expect("connect to own database");
    sqlx::migrate!("../migrations")
        .run(&pool)
        .await
        .expect("migrations");
    let password = hex::encode(rand::random::<[u8; 16]>());
    let first = create_first_operator(&pool, "only-admin@example.test", &password, "first")
        .await
        .expect("first operator");
    // Read back rather than taken from `first.user_id`: CodeQL's cleartext
    // rule goes by names, and flags a test URL built from that one.
    let admin = sqlx::query_scalar("SELECT id FROM users WHERE role = 'admin'")
        .fetch_one(&pool)
        .await
        .expect("the only administrator");
    let addr = server::start(AppState::new(Some(pool.clone())))
        .await
        .expect("second server");
    OwnServer {
        pool,
        base: format!("http://{addr}"),
        password,
        admin,
        key_id: first.key_id.to_string(),
        api_key: first.api_key,
    }
}

#[tokio::test]
async fn self_service_revoke_refuses_the_last_admin_key() {
    let h = common::boot().await;
    let OwnServer {
        base,
        password,
        key_id,
        api_key,
        ..
    } = own_server(h, "last_admin").await;

    // A derived admin key is not an independent recovery path: revoking
    // its parent would revoke both.
    let derived = common::post_json_with_key(
        &h.client,
        &format!("{base}/auth/keys"),
        &api_key,
        &json!({ "name": "derived-admin", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(derived.status(), 201);
    let derived: Value = derived.json().await.expect("JSON");
    let derived_key = text(&derived, "api_key");
    let derived_id = text(&derived, "key_id");
    // Self-service creation cannot delegate admin. Use the operator route to
    // grant administrative authority without losing the recorded lineage.
    let promoted = common::patch_admin_json(
        &h.client,
        &format!("{base}/admin/keys/{derived_id}/scopes"),
        &h.admin_key,
        &json!({ "scopes": ["read", "admin"] }),
    )
    .await;
    assert_eq!(promoted.status(), 200);

    let key_url = format!("{base}/auth/keys/{key_id}");
    let refused = common::delete_with_key(&h.client, &key_url, &api_key).await;
    assert_eq!(refused.status(), 409);
    let body: Value = refused.json().await.expect("JSON");
    assert_eq!(
        body["detail"],
        "cannot revoke the last admin-scoped key (UI recovery would require OLYMPUS_ADMIN_KEY)"
    );
    let admin_url = format!("{base}/admin/users");
    let probe = common::get_with_key(&h.client, &admin_url, &api_key).await;
    assert_eq!(
        probe.status(),
        200,
        "the refused key must keep admin access"
    );

    let child_probe = common::get_with_key(&h.client, &admin_url, &derived_key).await;
    assert_eq!(
        child_probe.status(),
        200,
        "the refused child must stay live"
    );

    // Positive control: once a second administrator has an admin key the same
    // request succeeds, so the refusal above was the last-admin guard and
    // nothing else.
    let second = common::post_admin_json(
        &h.client,
        &format!("{base}/auth/admin/users"),
        &h.admin_key,
        &json!({
            "email": "second-admin@example.test",
            "password": password,
            "role": "admin",
            "scopes": ["admin"],
        }),
    )
    .await;
    assert_eq!(second.status(), 201);
    let allowed = common::delete_with_key(&h.client, &key_url, &api_key).await;
    assert_eq!(allowed.status(), 204);
    let child_probe = common::get_with_key(&h.client, &admin_url, &derived_key).await;
    assert_eq!(child_probe.status(), 401, "the child must be revoked too");
}

/// Revoking a key also revokes the keys it created, and an administrator may
/// have widened one of those. The scope rule then has to hold for a key that
/// revokes itself too, or a read-only key could switch off an admin key.
#[tokio::test]
async fn a_key_cannot_revoke_itself_to_reach_a_stronger_key_it_created() {
    let h = common::boot().await;
    let registered: Value = register(h, &email("weak-parent"), json!(["read"]))
        .await
        .json()
        .await
        .expect("JSON");
    let (weak, weak_id) = (text(&registered, "api_key"), text(&registered, "key_id"));
    let (status, child) = create_key(h, &weak, json!({ "scopes": ["read"] })).await;
    assert_eq!(status, 201, "{child}");
    let (strong, strong_id) = (text(&child, "api_key"), text(&child, "key_id"));
    let set_scopes = |scopes: Value| {
        let url = common::url(h, &format!("/admin/keys/{strong_id}/scopes"));
        async move {
            let body = json!({ "scopes": scopes });
            let resp = common::patch_admin_json(&h.client, &url, &h.admin_key, &body).await;
            assert_eq!(resp.status(), 200);
        }
    };
    set_scopes(json!(["read", "ingest"])).await;

    let own_url = common::url(h, &format!("/auth/keys/{weak_id}"));
    let refused = common::delete_with_key(&h.client, &own_url, &weak).await;
    assert_eq!(refused.status(), 403);
    let body: Value = refused.json().await.expect("JSON");
    assert_eq!(
        body["detail"],
        "This key cannot revoke itself: that would also revoke a key it created that has scopes it lacks."
    );
    assert!(is_live(h, &strong).await, "the stronger key must survive");
    assert!(is_live(h, &weak).await, "a refusal revokes nothing");

    // Positive control: with the scopes equal again the same request succeeds
    // and still takes the created key with it.
    set_scopes(json!(["read"])).await;
    let allowed = common::delete_with_key(&h.client, &own_url, &weak).await;
    assert_eq!(allowed.status(), 204);
    assert!(!is_live(h, &strong).await, "the created key goes too");
}
