//! With-DB happy-path coverage for `src-tauri/src/api/admin_users.rs`.
//!
//! Complements `tests/api_admin_users.rs` (which only exercises the no-DB
//! 503 path) — this file boots `pg_embed`, drives the full router through
//! `require_admin_auth`'s `x-admin-key` branch, and asserts that the
//! happy-path SQL actually mutates `users` / `api_keys`. Replaces the
//! deleted Python coverage in `tests/test_admin_endpoint_rate_limit.py`
//! (the limit-bucket scenarios that needed a live DB) plus the
//! "admin users CRUD" subset previously covered by `test_auth.py`.

use crate::common;
use crate::user_auth::{own_server, OwnServer};

use serde_json::{json, Value};

/// `/admin/users` returns the system user plus any other rows we've
/// registered through the auth flow.
#[tokio::test]
async fn list_users_returns_rows() {
    let h = common::boot().await;

    let resp = common::get_admin(&h.client, &common::url(h, "/admin/users"), &h.admin_key).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    let rows = body.get("rows").and_then(Value::as_array).expect("rows");
    // The bootstrap system user (00…001) is always present; UI tests rely
    // on that, so any other change here would be a behavior regression.
    assert!(
        rows.iter().any(|r| r["email"] == "system@olympus.local"),
        "expected system user row in list_users response; got {body:#}"
    );
}

#[tokio::test]
async fn list_users_without_admin_key_is_401() {
    let h = common::boot().await;

    // No header at all → admin gate fails fast.
    let resp = h
        .client
        .get(common::url(h, "/admin/users"))
        .send()
        .await
        .expect("GET");
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn list_users_with_wrong_admin_key_is_401() {
    let h = common::boot().await;

    let resp = common::get_admin(
        &h.client,
        &common::url(h, "/admin/users"),
        "not-the-real-key",
    )
    .await;
    // Audit L-API-3: a wrong header is rejected outright, not fallen
    // through to the API-key path — proves the constant-time compare
    // guard is wired.
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn mint_key_for_user_then_revoke_round_trip() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("mint-target"));

    // Register a target user (first non-system reg → role=admin; that's
    // fine, we just need a row to mint against).
    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read"]
        }),
    )
    .await;
    // First-user path returns 201 with role auto-promoted to admin;
    // subsequent users get 201 too — either is OK for "user exists".
    assert!(reg.status() == 201, "register failed: {}", reg.status());
    let reg_body: Value = reg.json().await.expect("JSON");
    let user_id = reg_body["user_id"].as_str().expect("user_id").to_owned();

    // Mint a fresh key for that user.
    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &json!({ "name": "minted-by-admin", "scopes": ["read", "verify"] }),
    )
    .await;
    assert_eq!(mint.status(), 200, "mint failed");
    let mint_body: Value = mint.json().await.expect("JSON");
    let key_id = mint_body["key_id"].as_str().expect("key_id").to_owned();
    let raw_key = mint_body["raw_key"].as_str().expect("raw_key").to_owned();
    assert!(
        raw_key.starts_with("oly_"),
        "raw_key should be `oly_<hex>`, got {raw_key}"
    );

    // Sanity-check the new key authenticates: GET /auth/keys runs the
    // `AuthenticatedKey` extractor with no scope requirement, so a valid
    // key (any scopes) returns 200. We deliberately pick an *auth-gated*
    // route here — the `/ingest/records/*` reads are public, so they'd
    // return the same status regardless of key validity and prove nothing.
    let probe = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &raw_key).await;
    assert_eq!(
        probe.status(),
        200,
        "minted key should authenticate on GET /auth/keys"
    );

    // Revoke it.
    let revoke = common::delete_admin(
        &h.client,
        &common::url(h, &format!("/admin/keys/{key_id}")),
        &h.admin_key,
    )
    .await;
    assert_eq!(revoke.status(), 200);

    // The same probe now must 401 — `revoked_at IS NULL` is checked on
    // every auth-extractor query.
    let after = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &raw_key).await;
    assert_eq!(after.status(), 401, "revoked key must 401 on next request");
}

/// The operator's revocation reaches the keys a leaked key created, and says
/// how many it stopped.
#[tokio::test]
async fn operator_revocation_reaches_created_keys() {
    let h = common::boot().await;
    let (_, parent) = common::register_user(h, "admin-key-family").await;
    let created = common::post_json_with_key(
        &h.client,
        &common::url(h, "/auth/keys"),
        &parent,
        &json!({ "name": "derived", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(created.status(), 201);
    let created: Value = created.json().await.expect("JSON");
    let child = created["api_key"].as_str().expect("api_key").to_owned();
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    let parent_id: String = sqlx::query_scalar("SELECT parent_key_id FROM api_keys WHERE id = $1")
        .bind(created["key_id"].as_str().expect("key_id"))
        .fetch_one(&pool)
        .await
        .expect("the child records its parent");

    let revoke = common::delete_admin(
        &h.client,
        &common::url(h, &format!("/admin/keys/{parent_id}")),
        &h.admin_key,
    )
    .await;
    assert_eq!(revoke.status(), 200);
    let body: Value = revoke.json().await.expect("JSON");
    assert_eq!(body["revoked_keys"], 2, "{body}");
    for key in [&parent, &child] {
        let probe = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), key).await;
        assert_eq!(probe.status(), 401);
    }
}

#[tokio::test]
async fn update_key_scopes_rejects_unknown() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("scope-target"));

    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read"]
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let reg_body: Value = reg.json().await.expect("JSON");
    let key_id = reg_body["key_id"].as_str().expect("key_id").to_owned();

    // Unknown scope → 422.
    let bad = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{key_id}/scopes")),
        &h.admin_key,
        &json!({ "scopes": ["read", "not-a-real-scope"] }),
    )
    .await;
    assert_eq!(bad.status(), 422);

    // Known scopes → 200, body reflects the new list.
    let good = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{key_id}/scopes")),
        &h.admin_key,
        &json!({ "scopes": ["read", "verify"] }),
    )
    .await;
    assert_eq!(good.status(), 200);
    let body: Value = good.json().await.expect("JSON");
    assert_eq!(body["scopes"], json!(["read", "verify"]));
}

#[tokio::test]
async fn update_user_role_rejects_unknown_role() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("role-target"));

    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read"]
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let user_id = reg.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();

    // Reject role outside VALID_ROLES.
    let bad = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/role")),
        &h.admin_key,
        &json!({ "role": "god-mode" }),
    )
    .await;
    assert_eq!(bad.status(), 422);

    // Accept a recognized role value. This first-registered user is the sole
    // admin, so we assert the idempotent admin→admin path here (200); demoting
    // the last admin is intentionally blocked and covered by its own test below.
    let good = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/role")),
        &h.admin_key,
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(good.status(), 200);
}

/// The last-admin guard must NOT over-block a normal demotion: once two admins
/// exist, either can be demoted (200).
///
/// The refusals need a known number of administrators, which this shared
/// database cannot give, so they run on a database of their own: see
/// `demotion_must_leave_a_working_admin_key`.
#[tokio::test]
async fn update_user_role_allows_demotion_when_another_admin_exists() {
    let h = common::boot().await;

    // Create two users and force BOTH to admin, so the guard's "another admin
    // exists" branch is satisfied deterministically regardless of how many
    // admins other tests in this shared DB have already created.
    let mut ids = Vec::new();
    let mut target = None;
    for slug in ["multi-admin-a", "multi-admin-b"] {
        let email = format!("{}@example.com", common::unique_id(slug));
        let reg = common::post_json_no_auth(
            &h.client,
            &common::url(h, "/auth/register"),
            &json!({ "email": email.clone(), "password": "correct-horse-battery-staple", "name": slug, "scopes": ["read"] }),
        )
        .await;
        assert_eq!(reg.status(), 201);
        let registration = reg.json::<Value>().await.expect("JSON");
        let id = registration["user_id"]
            .as_str()
            .expect("user_id")
            .to_owned();
        if target.is_none() {
            target = Some((
                email,
                registration["api_key"]
                    .as_str()
                    .expect("api_key")
                    .to_owned(),
                registration["key_id"].as_str().expect("key_id").to_owned(),
            ));
        }
        // Promote (idempotent if registration already made them admin).
        let promote = common::patch_admin_json(
            &h.client,
            &common::url(h, &format!("/admin/users/{id}/role")),
            &h.admin_key,
            &json!({ "role": "admin" }),
        )
        .await;
        assert_eq!(promote.status(), 200);
        ids.push(id);
    }

    let (target_email, target_api_key, target_key_id) = target.expect("target registration");

    // Enrol an admin scope on the target's original, expiring key. The key
    // remains suitable for self-service and post-demotion assertions without
    // relying on separate non-expiring-key behavior.
    let enrol = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{target_key_id}/scopes")),
        &h.admin_key,
        &json!({ "scopes": ["admin", "read", "write"] }),
    )
    .await;
    assert_eq!(enrol.status(), 200, "admin scope enrolment failed");

    // An authenticated administrator cannot detach its admin capability onto
    // a self-service child key. Administrative delegation stays on the
    // separately gated operator route.
    let detached = common::post_json_with_key(
        &h.client,
        &common::url(h, "/auth/keys"),
        &target_api_key,
        &json!({
            "name": "must-not-copy-admin",
            "scopes": ["admin"],
            "expires_at": "2099-01-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(detached.status(), 403);

    // Password possession alone is likewise insufficient to mint a fresh
    // admin bearer key, even while the account's current role is admin.
    let reissue = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/reissue-key"),
        &json!({
            "email": target_email,
            "password": "correct-horse-battery-staple",
            "scopes": ["admin"]
        }),
    )
    .await;
    assert_eq!(reissue.status(), 403);

    // With at least two admins present, demoting one is allowed (200) — the
    // guard only blocks when it would remove the final admin. The same
    // transaction must strip durable admin authority from every target key.
    let allowed = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{}/role", ids[0])),
        &h.admin_key,
        &json!({ "role": "user" }),
    )
    .await;
    assert_eq!(
        allowed.status(),
        200,
        "demotion must be allowed while another admin exists"
    );

    let listed =
        common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &target_api_key).await;
    assert_eq!(
        listed.status(),
        200,
        "ordinary scopes must survive demotion"
    );
    let keys: Value = listed.json().await.expect("JSON");
    let target_key = keys
        .as_array()
        .expect("keys array")
        .iter()
        .find(|key| key["id"].as_str() == Some(target_key_id.as_str()))
        .expect("target key remains active");
    assert_eq!(
        target_key["scopes"],
        json!(["read", "write"]),
        "demotion must remove only admin and preserve scope order"
    );
}

/// Create an administrator on `own` whose only key has `scopes`. Returns its ID.
async fn add_admin(h: &common::TestHarness, own: &OwnServer, slug: &str, scopes: Value) -> String {
    let created = common::post_admin_json(
        &h.client,
        &format!("{}/auth/admin/users", own.base),
        &h.admin_key,
        &json!({
            "email": format!("{slug}@example.test"),
            "password": own.password,
            "role": "admin",
            "scopes": scopes,
        }),
    )
    .await;
    assert_eq!(created.status(), 201);
    let body: Value = created.json().await.expect("JSON");
    body["user_id"].as_str().expect("user_id").to_owned()
}

/// `PATCH /admin/users/{target}/role` to `user` on `own`.
async fn demote(h: &common::TestHarness, own: &OwnServer, target: &str) -> (u16, Value) {
    let resp = common::patch_admin_json(
        &h.client,
        &format!("{}/admin/users/{target}/role", own.base),
        &h.admin_key,
        &json!({ "role": "user" }),
    )
    .await;
    let status = resp.status().as_u16();
    (status, resp.json().await.expect("JSON"))
}

const NO_OTHER_ADMIN_KEY: &str = "cannot demote the only administrator with a working admin-scoped key; another administrator needs one first (enrolled, if signed admin requests are required)";

/// Counting administrators is not enough. Another one may have no key that
/// works, and demoting the one that does would leave no admin key at all.
#[tokio::test]
async fn demotion_must_leave_a_working_admin_key() {
    let h = common::boot().await;
    let own = own_server(h, "demote_last").await;

    let (status, body) = demote(h, &own, &own.admin).await;
    assert_eq!(status, 409, "the only administrator");
    assert_eq!(
        body["detail"],
        "cannot demote the last remaining admin (UI recovery would require OLYMPUS_ADMIN_KEY)"
    );

    // A second administrator, but no second admin key.
    let keyless = add_admin(h, &own, "keyless", json!(["read"])).await;
    let (status, body) = demote(h, &own, &own.admin).await;
    assert_eq!((status, &body["detail"]), (409, &json!(NO_OTHER_ADMIN_KEY)));
    let admin_url = format!("{}/admin/users", own.base);
    let probe = common::get_with_key(&h.client, &admin_url, &own.api_key).await;
    assert_eq!(probe.status(), 200, "the refused demotion changes nothing");

    // An expired admin key does not count either.
    let expired = add_admin(h, &own, "expired", json!(["admin"])).await;
    sqlx::query("UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 day' WHERE user_id = $1")
        .bind(&expired)
        .execute(&own.pool)
        .await
        .expect("expire");
    let (status, body) = demote(h, &own, &own.admin).await;
    assert_eq!((status, &body["detail"]), (409, &json!(NO_OTHER_ADMIN_KEY)));

    // The guard must not over-block: an administrator without an admin key can
    // go, and so can this one once another working admin key exists.
    assert_eq!(demote(h, &own, &keyless).await.0, 200);
    add_admin(h, &own, "working", json!(["admin"])).await;
    assert_eq!(demote(h, &own, &own.admin).await.0, 200);
    let probe = common::get_with_key(&h.client, &admin_url, &own.api_key).await;
    assert_eq!(probe.status(), 403, "the demotion took effect");
}

/// Return once a session on `own`'s database waits for a lock, or after 10 s.
async fn wait_until_blocked(own: &OwnServer) {
    for _ in 0..100 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(&own.pool)
        .await
        .expect("activity");
        if blocked {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// A demotion has to wait for a revocation that is already under way, and then
/// see its result. Otherwise each could rely on the key the other removes.
#[tokio::test]
async fn demotion_waits_for_a_revocation_in_progress() {
    let h = common::boot().await;
    let own = own_server(h, "demote_race").await;
    let other = add_admin(h, &own, "other", json!(["admin"])).await;

    // Stand in for a revoke route that has not committed yet.
    let mut revocation = own.pool.begin().await.expect("begin");
    sqlx::query("UPDATE api_keys SET revoked_at = NOW() WHERE user_id = $1")
        .bind(&other)
        .execute(&mut *revocation)
        .await
        .expect("revoke");
    let finish = async {
        wait_until_blocked(&own).await;
        revocation.commit().await.expect("commit");
    };
    let ((status, body), ()) = tokio::join!(demote(h, &own, &own.admin), finish);
    assert_eq!((status, &body["detail"]), (409, &json!(NO_OTHER_ADMIN_KEY)));
}

/// A key that expires while the demotion waits for its locks is expired when
/// the demotion decides, although it was live when the transaction began.
#[tokio::test]
async fn demotion_judges_expiry_after_waiting_for_its_locks() {
    let h = common::boot().await;
    let own = own_server(h, "demote_expiry").await;
    let other = add_admin(h, &own, "other", json!(["admin"])).await;

    // Demote the first administrator while `expiring`'s key runs out mid-wait.
    let demote_while_expiring = |expiring: String| {
        let own = &own;
        async move {
            let mut holder = own.pool.begin().await.expect("begin");
            sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(&own.admin)
                .execute(&mut *holder)
                .await
                .expect("hold the account lock");
            let finish = async {
                wait_until_blocked(own).await;
                sqlx::query(
                    "UPDATE api_keys SET expires_at = clock_timestamp() WHERE user_id = $1",
                )
                .bind(&expiring)
                .execute(&own.pool)
                .await
                .expect("expire");
                holder.commit().await.expect("release");
            };
            tokio::join!(demote(h, own, &own.admin), finish).0
        }
    };

    // The other administrator's key runs out: this one's is the last.
    let (status, body) = demote_while_expiring(other).await;
    assert_eq!((status, &body["detail"]), (409, &json!(NO_OTHER_ADMIN_KEY)));

    // This one's runs out too: no admin key is left to protect.
    let (status, body) = demote_while_expiring(own.admin.clone()).await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn update_user_role_rejects_system_recovery_identity() {
    let h = common::boot().await;
    let response = common::patch_admin_json(
        &h.client,
        &common::url(h, "/admin/users/00000000-0000-0000-0000-000000000001/role"),
        &h.admin_key,
        &json!({ "role": "user" }),
    )
    .await;
    assert_eq!(
        response.status(),
        403,
        "the bootstrap recovery identity must retain its system role"
    );
}

#[tokio::test]
async fn operator_minted_non_expiring_key_is_visible_to_all_active_key_readers() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("non-expiring-key"));
    let password = "correct-horse-battery-staple";

    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": password,
            "name": "non-expiring-owner",
            "scopes": ["read"]
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let user_id = reg.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();

    // Admin-minted keys intentionally use a NULL expiry. `write` exists only
    // on this key, so the reissue assertion below also exercises account-wide
    // active-scope aggregation.
    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &json!({ "name": "durable-operator-key", "scopes": ["read", "write"] }),
    )
    .await;
    assert_eq!(mint.status(), 200, "mint non-expiring key failed");
    let mint_body: Value = mint.json().await.expect("JSON");
    let key_id = mint_body["key_id"].as_str().expect("key_id").to_owned();
    let raw_key = mint_body["raw_key"].as_str().expect("raw_key").to_owned();

    let listed = common::get_with_key(&h.client, &common::url(h, "/auth/keys"), &raw_key).await;
    assert_eq!(listed.status(), 200);
    let listed_body: Value = listed.json().await.expect("list JSON");
    let listed_key = listed_body
        .as_array()
        .expect("keys array")
        .iter()
        .find(|key| key["id"].as_str() == Some(&key_id))
        .expect("non-expiring key remains visible to self-listing");
    assert!(listed_key["expires_at"].is_null());

    let login = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/login"),
        &json!({ "email": email, "password": password }),
    )
    .await;
    assert_eq!(login.status(), 200);
    let login_body: Value = login.json().await.expect("login JSON");
    let login_key = login_body["keys"]
        .as_array()
        .expect("login keys array")
        .iter()
        .find(|key| key["id"].as_str() == Some(&key_id))
        .expect("non-expiring key remains visible at login");
    assert!(login_key["expires_at"].is_null());

    let reissue = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/reissue-key"),
        &json!({
            "email": email,
            "password": password,
            "scopes": ["write"]
        }),
    )
    .await;
    assert_eq!(
        reissue.status(),
        201,
        "non-expiring key scopes remain available to reissue policy"
    );
}

/// A1-01 last-admin guard, allow direction: stripping `admin` from an
/// admin-scoped key and revoking an admin-scoped key are both permitted while
/// ANOTHER effective-admin key still exists.
///
/// Coverage note (same constraint as
/// `update_user_role_allows_demotion_when_another_admin_exists`): the
/// complementary "removing the *global* sole admin-scoped key is refused (409)"
/// branch is NOT integration-tested here. `boot()` shares ONE DB across the
/// binary and "first non-system registrant becomes admin" plus every other
/// admin-creating test means the global count of effective-admin keys is
/// order-dependent and can never be pinned to exactly one. That 409 branch is
/// enforced in SQL — the `EXISTS (… k.id <> $N)` predicate under a
/// `FOR UPDATE OF k` lock over the effective-admin-key set — and asserting it
/// here would flake. We deterministically exercise the allow path (which runs
/// the new transactional guard code) by minting two admin-scoped keys for one
/// admin user, so "another admin key exists" is always true.
#[tokio::test]
async fn last_admin_guard_allows_strip_and_revoke_when_another_admin_key_exists() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("a1-01-admin"));

    // Register a user and force it to admin so its `admin`-scoped keys are
    // *effective*-admin keys (role='admin' AND scopes ? 'admin').
    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "a1-01",
            "scopes": ["read"]
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let user_id = reg.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();
    let promote = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/role")),
        &h.admin_key,
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(promote.status(), 200);

    // Mint THREE admin-scoped keys for this admin user. Three (not two) keeps
    // both allow-path assertions below self-contained: after one strip and one
    // revoke, a third effective-admin key still remains, so neither op can hit
    // the last-admin block regardless of whether the harness admin is a DB key
    // or the env `x-admin-key` (in CI it's the env key — NOT an effective-admin
    // *key* row — so the test must not rely on harness/system keys).
    let mut key_ids = Vec::new();
    for n in 0..3 {
        let mint = common::post_admin_json(
            &h.client,
            &common::url(h, &format!("/admin/users/{user_id}/keys")),
            &h.admin_key,
            &json!({ "name": format!("a1-01-admin-key-{n}"), "scopes": ["admin", "read"] }),
        )
        .await;
        assert_eq!(mint.status(), 200, "mint admin key failed");
        let body: Value = mint.json().await.expect("JSON");
        key_ids.push(body["key_id"].as_str().expect("key_id").to_owned());
    }

    // Strip `admin` from the FIRST key — allowed (200) because two other
    // admin-scoped keys (key[1], key[2]) for this same user still carry admin.
    let strip = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{}/scopes", key_ids[0])),
        &h.admin_key,
        &json!({ "scopes": ["read"] }),
    )
    .await;
    assert_eq!(
        strip.status(),
        200,
        "stripping admin from one of several admin keys must be allowed"
    );

    // Revoke the SECOND key — allowed (200): even after key[0] lost admin,
    // key[2] is still an effective-admin key for this user, so this never hits
    // the last-admin block (self-contained, no reliance on harness/system keys).
    let revoke = common::delete_admin(
        &h.client,
        &common::url(h, &format!("/admin/keys/{}", key_ids[1])),
        &h.admin_key,
    )
    .await;
    assert_eq!(
        revoke.status(),
        200,
        "revoking an admin key must be allowed while another admin key exists"
    );
}

/// A1-01: updating an admin-scoped key to a NEW scope set that STILL contains
/// `admin` must always succeed (the guard only fires on admin *removal*).
#[tokio::test]
async fn last_admin_guard_skips_when_new_scopes_keep_admin() {
    let h = common::boot().await;
    let email = format!("{}@example.com", common::unique_id("a1-01-keep"));

    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "a1-01-keep",
            "scopes": ["read"]
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let user_id = reg.json::<Value>().await.expect("JSON")["user_id"]
        .as_str()
        .expect("user_id")
        .to_owned();
    let promote = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/role")),
        &h.admin_key,
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(promote.status(), 200);

    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &json!({ "name": "a1-01-keep-key", "scopes": ["admin", "read"] }),
    )
    .await;
    assert_eq!(mint.status(), 200);
    let key_id = mint.json::<Value>().await.expect("JSON")["key_id"]
        .as_str()
        .expect("key_id")
        .to_owned();

    // New scopes still include "admin" → guard is bypassed, plain UPDATE, 200.
    let good = common::patch_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/keys/{key_id}/scopes")),
        &h.admin_key,
        &json!({ "scopes": ["admin", "read", "verify"] }),
    )
    .await;
    assert_eq!(good.status(), 200);
    let body: Value = good.json().await.expect("JSON");
    assert_eq!(body["scopes"], json!(["admin", "read", "verify"]));
}

#[tokio::test]
async fn revoke_unknown_key_is_404() {
    let h = common::boot().await;
    let resp = common::delete_admin(
        &h.client,
        &common::url(h, "/admin/keys/00000000-0000-0000-0000-deadbeefdead"),
        &h.admin_key,
    )
    .await;
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn mint_key_for_unknown_user_is_404() {
    let h = common::boot().await;
    let resp = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/users/00000000-0000-0000-0000-deadbeefdead/keys"),
        &h.admin_key,
        &json!({ "name": "anything", "scopes": ["read"] }),
    )
    .await;
    assert_eq!(resp.status(), 404);
}
