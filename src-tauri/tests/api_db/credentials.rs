//! HTTP integration coverage for `src-tauri/src/api/credentials.rs`.
//!
//! Replaces the deleted `tests/test_sbt_metadata.py` and the SBT subset
//! previously inside the wider auth-suite. Covers:
//!
//! * `POST /credentials` (plaintext + committed path)
//! * `GET  /credentials` (list + filter)
//! * `GET  /credentials/{id}`
//! * `POST /credentials/{id}/verify` (plaintext + opening path)
//! * `POST /credentials/{id}/revoke` (including idempotent retry)

use crate::common;

use serde_json::{json, Value};

fn holder(slug: &str) -> String {
    // Holder keys are opaque — use the unique-id helper directly so we
    // don't collide on UNIQUE (holder_key, credential_type) constraints.
    common::unique_id(&format!("holder-{slug}"))
}

#[tokio::test]
async fn issue_plaintext_then_list_and_get() {
    let h = common::boot().await;
    let h_key = holder("plain-list");

    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": h_key,
            "credential_type": "press",
            "details": { "role": "journalist", "tier": 2 },
        }),
    )
    .await;
    // POST /credentials returns 201 Created.
    assert_eq!(issue.status(), 201, "expected 201, got {}", issue.status());
    let issued: Value = issue.json().await.expect("JSON");
    let id = issued["id"].as_str().expect("id").to_owned();
    let commit_id = issued["commit_id"].as_str().expect("commit_id");
    assert_eq!(issued["holder_key"].as_str(), Some(h_key.as_str()));
    assert_eq!(issued["credential_type"].as_str(), Some("press"));
    assert_eq!(issued["details"]["role"].as_str(), Some("journalist"));
    assert!(
        !commit_id.is_empty(),
        "commit_id must be populated for plaintext path"
    );
    // Plaintext path: no opening returned.
    assert!(
        issued.get("opening").is_none() || issued["opening"].is_null(),
        "plaintext issue must NOT return an opening"
    );

    // GET by id round-trips.
    let got = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}")),
        &h.api_key,
    )
    .await;
    assert_eq!(got.status(), 200);
    let got_body: Value = got.json().await.expect("JSON");
    assert_eq!(got_body["id"].as_str(), Some(id.as_str()));
    assert_eq!(got_body["commit_id"].as_str(), Some(commit_id));

    // LIST filtered by holder shows it.
    let list = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/credentials?holder={h_key}")),
        &h.api_key,
    )
    .await;
    assert_eq!(list.status(), 200);
    let list_body: Value = list.json().await.expect("JSON");
    let arr = list_body["credentials"]
        .as_array()
        .expect("credentials array");
    assert!(
        arr.iter().any(|c| c["id"].as_str() == Some(id.as_str())),
        "list filtered by holder must include the issued credential"
    );
}

#[tokio::test]
async fn issue_commit_returns_opening_and_verify_round_trips() {
    let h = common::boot().await;
    let h_key = holder("commit");

    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": h_key,
            "credential_type": "press",
            "details": { "role": "journalist" },
            "commit": true,
        }),
    )
    .await;
    assert_eq!(issue.status(), 201);
    let body: Value = issue.json().await.expect("JSON");
    let id = body["id"].as_str().expect("id").to_owned();
    // The opener tuple (m, r) is returned exactly once.
    let opening = &body["opening"];
    let m = opening["m"].as_str().expect("opening.m").to_owned();
    let r = opening["r"].as_str().expect("opening.r").to_owned();
    // Version 2 (ADR-0048 step 7): both halves are 32 bytes as lowercase hex.
    for half in [&m, &r] {
        assert_eq!(half.len(), 64, "opening half is 32-byte hex: {half}");
        assert!(half.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
    // Stored row's `details` must be an empty object — the cleartext
    // never hits the DB on the commit path.
    assert_eq!(body["details"], json!({}));
    // The BLAKE3 commitment is surfaced for verifiers; no Pedersen point.
    assert_eq!(body["commitment"]["version"], json!(2));
    assert_eq!(body["commitment"]["hex"].as_str().map(str::len), Some(64));
    assert!(body["commitment"].get("x").is_none());

    // Verify with the correct opening → commitment_opens true.
    let verify_ok = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({ "opening": { "m": m, "r": r } }),
    )
    .await;
    assert_eq!(verify_ok.status(), 200);
    let v_ok: Value = verify_ok.json().await.expect("JSON");
    assert_eq!(v_ok["issued_signature_valid"], Value::Bool(true));
    assert_eq!(v_ok["issuer_trusted"], Value::Bool(true));
    assert_eq!(v_ok["valid"], Value::Bool(true));
    assert_eq!(v_ok["commit_id_matches"], Value::Bool(true));
    assert_eq!(v_ok["commitment_opens"], Value::Bool(true));
    assert_eq!(v_ok["is_revoked"], Value::Bool(false));

    // Verify with a WRONG opening (a different, well-formed r) →
    // commitment_opens false (but signature still valid against the stored
    // commit_id).
    let wrong_r = match r.strip_prefix('0') {
        Some(rest) => format!("1{rest}"),
        None => format!("0{}", &r[1..]),
    };
    let verify_bad = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({ "opening": { "m": m, "r": wrong_r } }),
    )
    .await;
    assert_eq!(verify_bad.status(), 200);
    let v_bad: Value = verify_bad.json().await.expect("JSON");
    assert_eq!(v_bad["commitment_opens"], Value::Bool(false));
    // A wrong opening must NOT invalidate the issuer signature or the
    // commit_id binding — only the opening fails.
    assert_eq!(v_bad["issued_signature_valid"], Value::Bool(true));
    assert_eq!(v_bad["commit_id_matches"], Value::Bool(true));
}

/// ADR-0048 step 8: a version 1 (Pedersen on Baby Jubjub) commitment row is
/// kept as history but never verifies, and says why. The row is a genuine
/// version 2 credential rewritten in place to the version 1 shape, so the
/// positive control proves everything else about it still verifies: only
/// the retired commitment version makes it INVALID.
#[tokio::test]
async fn pedersen_v1_commitment_row_is_retired_not_verified() {
    let h = common::boot().await;
    let h_key = holder("pedersen-v1");

    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": h_key,
            "credential_type": "press",
            "details": { "role": "journalist" },
            "commit": true,
        }),
    )
    .await;
    assert_eq!(issue.status(), 201);
    let body: Value = issue.json().await.expect("JSON");
    let id = body["id"].as_str().expect("id").to_owned();
    let opening = body["opening"].clone();
    let verify_url = common::url(h, &format!("/credentials/{id}/verify"));

    // Positive control: as issued (version 2) it verifies with its opening.
    let before: Value = common::post_json_with_key(
        &h.client,
        &verify_url,
        &h.api_key,
        &json!({ "opening": opening }),
    )
    .await
    .json()
    .await
    .expect("JSON");
    assert_eq!(before["valid"], Value::Bool(true), "control: {before}");
    assert!(before.get("retired").is_none(), "control: {before}");

    // Rewrite the commitment to the version 1 shape the table still allows
    // (x/y decimal coordinates, no hex). commit_id and the SLH-DSA
    // signature are untouched.
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect to harness database");
    let updated = sqlx::query(
        "UPDATE key_credentials
            SET commitment_version = 1, commitment_hex = NULL,
                commitment_x = '1', commitment_y = '2'
          WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("rewrite row to version 1");
    assert_eq!(updated.rows_affected(), 1);

    // The same opening that verified a moment ago is refused now.
    let after: Value = common::post_json_with_key(
        &h.client,
        &verify_url,
        &h.api_key,
        &json!({ "opening": opening }),
    )
    .await
    .json()
    .await
    .expect("JSON");
    assert_eq!(after["valid"], Value::Bool(false), "{after}");
    assert_eq!(after["verdict"], json!("INVALID"), "{after}");
    assert_eq!(
        after["retired"],
        json!("sbt_commitment_v1_retired"),
        "the refusal must name the retired commitment version: {after}"
    );
    assert_eq!(after["commitment_opens"], Value::Bool(false), "{after}");
    assert_eq!(after["commit_id_matches"], Value::Bool(false), "{after}");
    // The stored history still reads back.
    let got: Value = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}")),
        &h.api_key,
    )
    .await
    .json()
    .await
    .expect("JSON");
    assert_eq!(got["commitment"]["version"], json!(1), "{got}");
    assert_eq!(got["commitment"]["x"], json!("1"), "{got}");
}

#[tokio::test]
async fn revoke_credential_round_trip() {
    let h = common::boot().await;
    let h_key = holder("revoke");

    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": h_key,
            "credential_type": "press",
            "details": { "role": "journalist" },
        }),
    )
    .await;
    assert_eq!(issue.status(), 201);
    let id = issue.json::<Value>().await.expect("JSON")["id"]
        .as_str()
        .expect("id")
        .to_owned();

    // Revoke once.
    let revoke = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/revoke")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(revoke.status(), 200);
    let revoked_body: Value = revoke.json().await.expect("JSON");
    assert!(revoked_body["revoked_at"].is_string());
    assert!(revoked_body["revoked_pq_signature"]["signature_hex"].is_string());
    // ADR-0048 step 3: no Baby Jubjub signature is issued or served.
    assert!(
        revoked_body.get("revoked_signature").is_none(),
        "{revoked_body}"
    );

    let db = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("test DB");
    let record: (i64, i64) = sqlx::query_as(
        "SELECT r.epoch, e.revoked_count FROM sbt_revocation_records r
           JOIN sbt_revocation_epochs e ON e.epoch = r.epoch
          WHERE r.credential_id = $1",
    )
    .bind(&id)
    .fetch_one(&db)
    .await
    .expect("revocation and signed epoch committed together");
    assert!(record.0 > 0);
    assert_eq!(record.0, record.1);

    // Verify now reports is_revoked + revoked_signature_valid.
    let verify = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(verify.status(), 200);
    let v: Value = verify.json().await.expect("JSON");
    assert_eq!(v["is_revoked"], Value::Bool(true));
    assert_eq!(v["revoked_signature_valid"], Value::Bool(true));
    // ADR-0052: anchored verdict names its epoch/root.
    assert_eq!(v["revocation_verdict"], json!("REVOKED"), "{v}");
    assert!(v["revocation_epoch"].is_number(), "{v}");
    assert!(v["revocation_set_root"].is_string(), "{v}");
    assert_eq!(v["valid"], Value::Bool(false));

    // Retry returns the committed result and must not append another record.
    let again = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/revoke")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(again.status(), 200);
    let repeated: Value = again.json().await.expect("JSON");
    assert_eq!(repeated["revoked_at"], revoked_body["revoked_at"]);
    assert_eq!(
        repeated["revoked_pq_signature"],
        revoked_body["revoked_pq_signature"]
    );
    let epochs: Vec<i64> =
        sqlx::query_scalar("SELECT epoch FROM sbt_revocation_records WHERE credential_id = $1")
            .bind(&id)
            .fetch_all(&db)
            .await
            .expect("read committed record");
    assert_eq!(epochs, [record.0]);

    // Clearing both revocation columns (the M8 rollback) must not
    // resurrect the credential: the signed epoch still contains it.
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("test pool");
    sqlx::query(
        "UPDATE key_credentials SET revoked_at = NULL, revoked_pq_signature = NULL WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("clear columns");
    let verify = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(verify.status(), 200);
    let v: Value = verify.json().await.expect("JSON");
    assert_eq!(v["revocation_verdict"], json!("REVOKED"), "{v}");
    assert_eq!(v["is_revoked"], Value::Bool(true), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
    assert_eq!(v["fresh_acceptance"], Value::Bool(false), "{v}");

    // A revoke retry on the cleared row recovers from the signed record:
    // it refuses as already revoked and neither signs nor records again.
    let cleared_retry = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/revoke")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(cleared_retry.status(), 409);
    let epochs: Vec<i64> =
        sqlx::query_scalar("SELECT epoch FROM sbt_revocation_records WHERE credential_id = $1")
            .bind(&id)
            .fetch_all(&db)
            .await
            .expect("read committed record");
    assert_eq!(epochs, [record.0]);
}

#[tokio::test]
async fn issue_missing_holder_key_is_422() {
    let h = common::boot().await;

    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": "",
            "credential_type": "press",
            "details": {},
        }),
    )
    .await;
    assert_eq!(resp.status(), 422);
}

#[tokio::test]
async fn issue_missing_credential_type_is_422() {
    let h = common::boot().await;

    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": "h-x",
            "credential_type": "",
            "details": {},
        }),
    )
    .await;
    assert_eq!(resp.status(), 422);
}

#[tokio::test]
async fn get_unknown_credential_is_404() {
    let h = common::boot().await;
    let resp = common::get_with_key(
        &h.client,
        &common::url(h, "/credentials/00000000-0000-0000-0000-deadbeefdead"),
        &h.api_key,
    )
    .await;
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn issue_without_admin_scope_is_403() {
    let h = common::boot().await;

    // Register a fresh user with only `read` — their api_key cannot
    // POST /credentials (which requires `admin`).
    let e = format!("{}@example.com", common::unique_id("nonadmin"));
    let reg = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/auth/register"),
        &json!({
            "email": e,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read"],
        }),
    )
    .await;
    assert_eq!(reg.status(), 201);
    let body: Value = reg.json().await.expect("JSON");
    let key = body["api_key"].as_str().expect("api_key").to_owned();

    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &key,
        &json!({
            "holder_key": "h",
            "credential_type": "press",
            "details": {},
        }),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "read-only key must not issue credentials"
    );
}

// ── Audit M-1: credential read/list is admin-only ───────────────────────────
//
// Raw credential rows leak holder keys, issuer key IDs, signatures and
// (uncommitted) details. `read`/`verify` are the default scopes on every
// self-registered account, so they must NOT be able to enumerate or fetch
// credential rows. Transparency verification stays available via
// `POST /credentials/{id}/verify` (covered separately).
#[tokio::test]
async fn read_only_key_cannot_list_or_get_credentials() {
    let h = common::boot().await;

    // Two registrations → the second is a guaranteed read/verify role='user'
    // account regardless of suite ordering (see `common::register_user`).
    let _first = common::register_user(h, "m1-first").await;
    let (_uid, key) = common::register_user(h, "m1-readonly").await;

    // GET /credentials (bulk list / arbitrary `?holder=` enumeration).
    let list = common::get_with_key(&h.client, &common::url(h, "/credentials"), &key).await;
    assert_eq!(
        list.status(),
        403,
        "read/verify key must not list credentials"
    );

    // GET /credentials/{id} — the scope gate runs before the row lookup, so a
    // nonexistent id still yields 403 (gate fired), not 404.
    let get = common::get_with_key(
        &h.client,
        &common::url(h, "/credentials/does-not-exist"),
        &key,
    )
    .await;
    assert_eq!(
        get.status(),
        403,
        "read/verify key must not fetch a credential by id"
    );
}

// ── Audit M-3: credential issuance requires an authority role ───────────────
//
// The `admin` *scope* alone is not enough — an `authority_sbt` minted here
// confers scopes, so a `role = 'user'` key carrying merely the admin scope
// could otherwise self-bootstrap authority. Issuance now demands `role` ∈
// {admin, system} AND the admin scope.
#[tokio::test]
async fn admin_scope_without_admin_role_cannot_issue() {
    let h = common::boot().await;

    // A guaranteed role='user' account.
    let _first = common::register_user(h, "m3-first").await;
    let (user_id, _user_key) = common::register_user(h, "m3-user").await;

    // Operator mints an *admin-scope* key for that role='user' user — the
    // exact M-3 escalation precondition (admin scope, non-authority role).
    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &json!({ "name": "m3-admin-scope", "scopes": ["admin"] }),
    )
    .await;
    assert_eq!(
        mint.status(),
        200,
        "operator mint of an admin-scope key should succeed"
    );
    let raw_key = mint.json::<Value>().await.expect("mint JSON")["raw_key"]
        .as_str()
        .expect("raw_key")
        .to_owned();

    // Admin scope present, but owning user's role is 'user' → refused.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &raw_key,
        &json!({
            "holder_key": common::unique_id("m3-holder"),
            "credential_type": "press",
            "details": {},
        }),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "admin-scope key on a role='user' account must be refused (M-3)"
    );
}

#[tokio::test]
async fn issue_with_expiry_validates_and_enforces() {
    let h = common::boot().await;
    let now = olympus_tauri_lib::time_compat::unix_now();

    // (1) Past expiry is rejected at issuance — a credential must never be
    //     minted already-expired.
    let past = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("exp-past"),
            "credential_type": "press",
            "expires_at": now - 3600,
        }),
    )
    .await;
    assert_eq!(past.status(), 422, "past expires_at must be 422");
    let body: Value = past.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("strictly in the future"),
        "422 must name the future requirement: {body}"
    );

    // (2) Pedersen-commit + expiry is rejected: committed details are opaque
    //     to the server, so the expiry would be unenforceable.
    let committed = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("exp-commit"),
            "credential_type": "press",
            "commit": true,
            "expires_at": now + 3600,
        }),
    )
    .await;
    assert_eq!(committed.status(), 422, "commit+expires_at must be 422");
    let body: Value = committed.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("unenforceable"),
        "422 must name the enforceability rationale: {body}"
    );

    // (3) A param conflicting with a hand-set details.expires_at is rejected.
    let conflict = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("exp-conflict"),
            "credential_type": "press",
            "details": { "expires_at": now + 60 },
            "expires_at": now + 3600,
        }),
    )
    .await;
    assert_eq!(conflict.status(), 422, "conflicting expiry must be 422");
    let body: Value = conflict.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("conflicts"),
        "422 must name the conflict: {body}"
    );

    // (4) A malformed hand-set details.expires_at (non-integer) is rejected
    //     even without the param — otherwise the credential would be dead on
    //     arrival (enforcement fails closed on malformed values).
    let malformed = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("exp-malformed"),
            "credential_type": "press",
            "details": { "expires_at": "2027-01-01" },
        }),
    )
    .await;
    assert_eq!(
        malformed.status(),
        422,
        "non-integer expires_at must be 422"
    );
    let body: Value = malformed.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("integer unix timestamp"),
        "422 must name the expected shape: {body}"
    );

    // (5) Future expiry issues, echoes the signed details.expires_at, and
    //     verify couples it into the verdict (`expired: false`, valid).
    //     True expiry-passing is covered by the pure-fn unit tests
    //     (`details_expired`) — no sleeping here.
    let h_key = holder("exp-live");
    let exp = now + 3600;
    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": h_key,
            "credential_type": "press",
            "details": { "role": "journalist" },
            "expires_at": exp,
        }),
    )
    .await;
    assert_eq!(issue.status(), 201, "future expiry must issue");
    let issued: Value = issue.json().await.expect("JSON");
    let id = issued["id"].as_str().expect("id").to_owned();
    assert_eq!(
        issued["details"]["expires_at"].as_i64(),
        Some(exp),
        "expires_at must be embedded into the signed details"
    );

    let verify = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(verify.status(), 200);
    let verdict: Value = verify.json().await.expect("JSON");
    assert_eq!(
        verdict["expired"].as_bool(),
        Some(false),
        "in-window expiry must report expired: false: {verdict}"
    );
    assert_eq!(
        verdict["valid"].as_bool(),
        Some(true),
        "in-window credential must stay valid: {verdict}"
    );
}

/// ADR-0048 step 3: the SLH-DSA issuer signature is the credential's only
/// signature and its key ID its only issuer identity. A flipped byte fails the
/// signature while the key stays trusted; an unknown key ID fails trust; a
/// missing signature fails both. Each makes the verdict invalid.
#[tokio::test]
async fn credential_validity_rests_on_its_slh_dsa_signature() {
    let h = common::boot().await;
    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("pq-only"),
            "credential_type": "press",
            "details": { "role": "journalist" },
        }),
    )
    .await;
    assert_eq!(issue.status(), 201);
    let body: Value = issue.json().await.expect("JSON");
    let id = body["id"].as_str().expect("id").to_owned();
    let pq = &body["issued_pq_signature"];
    assert_eq!(pq["key_id_hex"].as_str().map(str::len), Some(64));
    assert_eq!(pq["signature_hex"].as_str().map(str::len), Some(59_584));
    for retired in ["issuer_pubkey", "issued_signature", "revoked_signature"] {
        assert!(
            body.get(retired).is_none(),
            "{retired} is still served: {body}"
        );
    }

    let verify = || async {
        common::post_json_with_key(
            &h.client,
            &common::url(h, &format!("/credentials/{id}/verify")),
            &h.api_key,
            &json!({}),
        )
        .await
        .json::<Value>()
        .await
        .expect("JSON")
    };
    let v = verify().await;
    assert_eq!(v["valid"], Value::Bool(true), "{v}");
    assert_eq!(v["issued_signature_valid"], Value::Bool(true), "{v}");
    assert_eq!(v["issuer_trusted"], Value::Bool(true), "{v}");

    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let set_field = |field: &'static str, value: String| {
        let pool = pool.clone();
        let id = id.clone();
        async move {
            sqlx::query(
                "UPDATE key_credentials
                    SET issued_pq_signature = jsonb_set(issued_pq_signature, $1::text[], to_jsonb($2::text))
                  WHERE id = $3",
            )
            .bind(vec![field.to_owned()])
            .bind(value)
            .bind(&id)
            .execute(&pool)
            .await
            .expect("tamper");
        }
    };
    let flip = |hex: &str| {
        let mut out = hex.to_owned();
        let first = if out.starts_with('0') { "1" } else { "0" };
        out.replace_range(0..1, first);
        out
    };

    // Flip one signature byte: the key still resolves, the signature fails.
    let signature = pq["signature_hex"].as_str().expect("hex").to_owned();
    set_field("signature_hex", flip(&signature)).await;
    let v = verify().await;
    assert_eq!(v["issuer_trusted"], Value::Bool(true), "{v}");
    assert_eq!(v["issued_signature_valid"], Value::Bool(false), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
    set_field("signature_hex", signature).await;

    // Point the key ID at a key nobody trusts: trust fails first.
    let key_id = pq["key_id_hex"].as_str().expect("hex").to_owned();
    set_field("key_id_hex", flip(&key_id)).await;
    let v = verify().await;
    assert_eq!(v["issuer_trusted"], Value::Bool(false), "{v}");
    assert_eq!(v["issued_signature_valid"], Value::Bool(false), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");

    // A row with no SLH-DSA signature at all (as written before migration 0066).
    sqlx::query("UPDATE key_credentials SET issued_pq_signature = NULL WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .expect("strip");
    let v = verify().await;
    assert_eq!(v["issuer_trusted"], Value::Bool(false), "{v}");
    assert_eq!(v["issued_signature_valid"], Value::Bool(false), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
}

/// Bootstrap mints its authority SBT with an SLH-DSA signature, so it verifies
/// under the node's own credential key with no pin configured.
#[tokio::test]
async fn bootstrap_authority_sbt_carries_a_verifying_slh_dsa_signature() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let id: String = sqlx::query_scalar(
        "SELECT id FROM key_credentials
          WHERE issuer = 'olympus:system' AND credential_type = 'authority_sbt'
            AND revoked_at IS NULL AND issued_pq_signature IS NOT NULL
          LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("bootstrap minted an authority SBT with an SLH-DSA leg");
    let v: Value = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/verify")),
        &h.api_key,
        &json!({}),
    )
    .await
    .json()
    .await
    .expect("JSON");
    assert_eq!(v["issued_signature_valid"], Value::Bool(true), "{v}");
    assert_eq!(v["valid"], Value::Bool(true), "{v}");
}

/// Audit M8: the V2 issuer signature binds the quorum policy, so a
/// database write cannot graft a quorum onto a non-quorum credential,
/// leave partial quorum columns that read as non-quorum, or half-clear
/// a revocation back to live. Each tamper is refused with its reason;
/// restoring the genuine row verifies again (the control).
#[tokio::test]
async fn quorum_policy_and_revocation_tamper_fail_closed() {
    let h = common::boot().await;
    let issue = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder("m8-policy"),
            "credential_type": "press",
            "details": { "role": "journalist" },
        }),
    )
    .await;
    assert_eq!(issue.status(), 201);
    let id = issue.json::<Value>().await.expect("JSON")["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let pool = sqlx::PgPool::connect(&h.database_url).await.expect("pool");
    let verify = || async {
        common::post_json_with_key(
            &h.client,
            &common::url(h, &format!("/credentials/{id}/verify")),
            &h.api_key,
            &json!({}),
        )
        .await
        .json::<Value>()
        .await
        .expect("JSON")
    };

    // Genuine non-quorum control.
    let v = verify().await;
    assert_eq!(v["valid"], Value::Bool(true), "{v}");
    assert!(v.get("policy_rejection").is_none(), "{v}");

    // Graft: quorum columns appear on a credential issued non-quorum.
    // The policy reconstructs, but the issuer signature was made over
    // the non-quorum policy, so it no longer verifies.
    sqlx::query(
        "UPDATE key_credentials
            SET quorum_threshold = 2,
                quorum_pq_roster = $1,
                quorum_pq_approvals = '[]'::jsonb
          WHERE id = $2",
    )
    .bind(json!(["00".repeat(64), "11".repeat(64)]))
    .bind(&id)
    .execute(&pool)
    .await
    .expect("graft quorum columns");
    let v = verify().await;
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
    assert_eq!(v["issued_signature_valid"], Value::Bool(false), "{v}");
    assert!(v.get("policy_rejection").is_none(), "{v}");

    // Revocation authenticates the stored policy against the issuer
    // signature before signing over it: the grafted (well-formed but
    // never issued) policy is refused and the row stays unrevoked, so a
    // later restore is not stuck behind a revocation proof that cannot
    // verify.
    let refused = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/revoke")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(refused.status(), 409);
    let refused_body: Value = refused.json().await.expect("JSON");
    assert!(
        refused_body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("does not verify over its stored quorum policy")),
        "revoke refused for another reason: {refused_body}"
    );
    let still_live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND revoked_pq_signature IS NULL
           FROM key_credentials WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&pool)
    .await
    .expect("read revocation columns");
    assert!(still_live);

    // Partial: threshold left, roster/approvals nulled. Refused by name,
    // never read as the non-quorum policy the signature binds.
    sqlx::query(
        "UPDATE key_credentials
            SET quorum_pq_roster = NULL, quorum_pq_approvals = NULL
          WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("partial quorum columns");
    let v = verify().await;
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
    assert_eq!(v["policy_rejection"], json!("quorum_policy_partial"), "{v}");

    // Restore the genuine row: the control verifies again.
    sqlx::query("UPDATE key_credentials SET quorum_threshold = NULL WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .expect("restore non-quorum row");
    let v = verify().await;
    assert_eq!(v["valid"], Value::Bool(true), "{v}");

    // Genuine revocation, then half-clear it: timestamp left, signature
    // nulled. Still revoked, signature invalid, never live.
    let revoke = common::post_json_with_key(
        &h.client,
        &common::url(h, &format!("/credentials/{id}/revoke")),
        &h.api_key,
        &json!({}),
    )
    .await;
    assert_eq!(revoke.status(), 200);
    let v = verify().await;
    assert_eq!(v["is_revoked"], Value::Bool(true), "{v}");
    assert_eq!(v["revoked_signature_valid"], Value::Bool(true), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");

    sqlx::query("UPDATE key_credentials SET revoked_pq_signature = NULL WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .expect("half-clear revocation");
    let v = verify().await;
    assert_eq!(v["is_revoked"], Value::Bool(true), "{v}");
    assert_eq!(v["revoked_signature_valid"], Value::Bool(false), "{v}");
    assert_eq!(v["valid"], Value::Bool(false), "{v}");
}
