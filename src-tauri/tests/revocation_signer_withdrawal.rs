// SPDX-License-Identifier: Apache-2.0

//! ADR-0052 signer withdrawal: a head whose signer is no longer trusted is
//! accepted only when the retained pin names exactly that head, and a
//! trusted successor key then extends the log.

mod common;

use olympus_crypto::revocation_epoch::{revocation_epoch_digest, RevocationEpoch};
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

async fn verify(h: &common::TestHarness, id: &str) -> Value {
    let url = common::url(h, &format!("/credentials/{id}/verify"));
    let response = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

type Row = (i64, Vec<u8>, Vec<u8>, i64, i64);

/// The schema's signature length (SLH-DSA-SHA2-256s), checked in SQL.
const SIGNATURE_LEN: usize = 29_792;

fn statement(row: &Row) -> RevocationEpoch {
    RevocationEpoch {
        epoch: u64::try_from(row.0).unwrap(),
        prev_epoch_digest: row.1.clone().try_into().unwrap(),
        set_root: row.2.clone().try_into().unwrap(),
        revoked_count: u64::try_from(row.3).unwrap(),
        issued_at_unix: row.4,
    }
}

async fn head(db: &sqlx::PgPool) -> Row {
    sqlx::query_as(
        "SELECT epoch, prev_epoch_digest, set_root, revoked_count, issued_at_unix
           FROM sbt_revocation_epochs ORDER BY epoch DESC LIMIT 1",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

#[tokio::test]
async fn withdrawn_signer_head_at_pin_is_extended_by_successor_and_forgery_refused() {
    let h = common::boot().await;
    let revoked = issue(h, &"44".repeat(32)).await;
    let kept = issue(h, &"55".repeat(32)).await;
    let db = sqlx::PgPool::connect(&h.database_url).await.unwrap();
    let pin = std::path::PathBuf::from(std::env::var_os("OLYMPUS_REVOCATION_PIN_FILE").unwrap());
    assert!(std::fs::read_to_string(&pin).unwrap().starts_with("0 "));

    // Re-attribute genesis to a key nobody trusts (the withdrawn signer) and
    // retain its digest, as this node would have pinned it while trusted.
    // Its signature is not checked again, so any bytes of the schema's
    // SLH-DSA-SHA2-256s length stand in for it.
    let withdrawn = [0xAB_u8; 32];
    let genesis = head(&db).await;
    assert_eq!(genesis.0, 0);
    let digest = revocation_epoch_digest(&statement(&genesis), &withdrawn);
    sqlx::query(
        "UPDATE sbt_revocation_epochs
            SET key_id = $1, epoch_digest = $2, signature = $3 WHERE epoch = 0",
    )
    .bind(withdrawn.as_slice())
    .bind(digest.as_slice())
    .bind(vec![0_u8; SIGNATURE_LEN])
    .execute(&db)
    .await
    .unwrap();
    std::fs::write(&pin, format!("0 {}\n", hex::encode(digest))).unwrap();

    // The pinned head still anchors a verdict.
    let before = verify(h, &kept).await;
    assert_eq!(
        before["revocation_verdict"], "NOT_REVOKED_AS_OF",
        "{before}"
    );
    assert_eq!(before["revocation_epoch"], 0);

    // The successor (this node's key) signs epoch 1, chained to that head.
    let url = common::url(h, &format!("/credentials/{revoked}/revoke"));
    let response = common::post_json_with_key(&h.client, &url, &h.api_key, &json!({})).await;
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    assert!(std::fs::read_to_string(&pin).unwrap().starts_with("1 "));
    let (key_id, prev): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT key_id, prev_epoch_digest FROM sbt_revocation_epochs WHERE epoch = 1",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_ne!(key_id, withdrawn, "the successor signed epoch 1");
    assert_eq!(prev, digest, "epoch 1 chains to the pin-authenticated head");
    let after = verify(h, &revoked).await;
    assert_eq!(after["revocation_verdict"], "REVOKED", "{after}");
    let after = verify(h, &kept).await;
    assert_eq!(after["revocation_verdict"], "NOT_REVOKED_AS_OF", "{after}");
    assert_eq!(after["revocation_epoch"], 1);

    // A head past the pin under the withdrawn key is what a stolen key could
    // forge. Chain it to epoch 1 and give it the count the schema requires
    // (one per epoch); its signer is checked before its record set, which
    // the reason below names.
    let current = head(&db).await;
    let current_digest: Vec<u8> =
        sqlx::query_scalar("SELECT epoch_digest FROM sbt_revocation_epochs WHERE epoch = 1")
            .fetch_one(&db)
            .await
            .unwrap();
    let forged = RevocationEpoch {
        epoch: 2,
        prev_epoch_digest: current_digest.try_into().unwrap(),
        revoked_count: 2,
        ..statement(&current)
    };
    let forged_digest = revocation_epoch_digest(&forged, &withdrawn);
    sqlx::query(
        "INSERT INTO sbt_revocation_epochs
            (epoch, prev_epoch_digest, set_root, revoked_count, issued_at_unix,
             epoch_digest, key_id, signature)
         VALUES (2, $1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(forged.prev_epoch_digest.as_slice())
    .bind(forged.set_root.as_slice())
    .bind(2_i64)
    .bind(forged.issued_at_unix)
    .bind(forged_digest.as_slice())
    .bind(withdrawn.as_slice())
    .bind(vec![0_u8; SIGNATURE_LEN])
    .execute(&db)
    .await
    .unwrap();
    let refused = verify(h, &kept).await;
    assert_eq!(refused["revocation_verdict"], "MALFORMED", "{refused}");
    assert_eq!(
        refused["revocation_reason"], "revocation_epoch_signature_invalid",
        "refused because epoch 2's signer is withdrawn and the pin is at 1"
    );
    assert_eq!(refused["valid"], false);
    assert!(
        std::fs::read_to_string(&pin).unwrap().starts_with("1 "),
        "the forged head never advances the pin"
    );
}
