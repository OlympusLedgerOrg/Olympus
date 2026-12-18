// SPDX-License-Identifier: Apache-2.0

//! Exercise producer recovery against a dedicated embedded database and pin.

mod common;

use serde_json::{json, Value};

async fn issue(h: &common::TestHarness, holder: &str) -> String {
    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/credentials"),
        &h.api_key,
        &json!({
            "holder_key": holder,
            "credential_type": "press",
            "details": {"role": "journalist"}
        }),
    )
    .await;
    assert_eq!(response.status(), 201);
    response.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn fresh_revoke_ignores_legacy_import_and_retry_repairs_committed_pin() {
    let h = common::boot().await;
    let old = issue(h, &"11".repeat(32)).await;
    let fresh = issue(h, &"22".repeat(32)).await;
    let db = sqlx::PgPool::connect(&h.database_url).await.unwrap();
    // A legacy marker without complete evidence does not belong to this
    // transaction. It remains a rollout/import concern and is not attested.
    sqlx::query("UPDATE key_credentials SET revoked_at = NOW() WHERE id = $1")
        .bind(&old)
        .execute(&db)
        .await
        .unwrap();

    // Block only publication after bootstrap. Leave the existing genesis
    // pin intact and confirm the failing response still committed the revoke.
    let pin = std::path::PathBuf::from(std::env::var_os("OLYMPUS_REVOCATION_PIN_FILE").unwrap());
    let mut lock = pin.as_os_str().to_owned();
    lock.push(".lock");
    let genesis = std::fs::read_to_string(&pin).expect("bootstrap genesis pin");
    assert!(genesis.starts_with("0 "));
    // The shared test server is idle before the explicit revoke below.
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let url = common::url(h, &format!("/credentials/{fresh}/revoke"));
    let response = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(response.status(), 503);
    assert!(response
        .text()
        .await
        .unwrap()
        .contains("revocation committed; retained pin update pending"));
    assert_eq!(std::fs::read_to_string(&pin).unwrap(), genesis);
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT credential_id, epoch FROM sbt_revocation_records")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(rows, [(fresh.clone(), 1)]);

    std::fs::remove_dir(&lock).unwrap();
    let retry = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(retry.status(), 200);
    assert!(retry.json::<Value>().await.unwrap()["revoked_at"].is_string());
    assert!(std::fs::read_to_string(&pin).unwrap().starts_with("1 "));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sbt_revocation_epochs")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 2, "only genesis and the committed revocation");

    // Pending pin, then both row markers cleared: the retry must find the
    // signed record, advance the pin from it, and refuse without signing a
    // second record or epoch.
    let cleared = issue(h, &"33".repeat(32)).await;
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let url = common::url(h, &format!("/credentials/{cleared}/revoke"));
    let response = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(response.status(), 503);
    assert!(std::fs::read_to_string(&pin).unwrap().starts_with("1 "));
    sqlx::query(
        "UPDATE key_credentials SET revoked_at = NULL, revoked_pq_signature = NULL WHERE id = $1",
    )
    .bind(&cleared)
    .execute(&db)
    .await
    .unwrap();
    std::fs::remove_dir(&lock).unwrap();
    let retry = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(retry.status(), 409);
    assert!(std::fs::read_to_string(&pin).unwrap().starts_with("2 "));
    let epochs: Vec<i64> =
        sqlx::query_scalar("SELECT epoch FROM sbt_revocation_records WHERE credential_id = $1")
            .bind(&cleared)
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(epochs, [2], "the retry signed no second record");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sbt_revocation_epochs")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 3, "the retry signed no second epoch");
}
