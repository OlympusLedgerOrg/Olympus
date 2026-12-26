// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The real OTS store claims pending and upgraded rows in a dedicated
//! embedded-PostgreSQL harness. A separate binary is needed because evidence
//! is append-only: the synthetic receipt must not pollute api_db's empty list.
mod common;

use olympus_tauri_lib::anchoring::ots_bitcoin::TrustedHeaderVerification;
use olympus_tauri_lib::anchoring::store::{
    append_upgraded_receipt, append_verified_evidence, claim_pending_ots,
    claim_upgraded_unverified, schedule_ots_retry,
};
use sqlx::PgPool;
use uuid::Uuid;

#[tokio::test]
async fn both_ots_claim_stages_decode_the_persisted_lease_and_attempt_count() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url)
        .await
        .expect("connect isolated harness database");
    let id = Uuid::new_v4();
    let target = "https://example.invalid/calendar";
    let hash = vec![0x12u8; 32];
    let pending = vec![0x34u8; 8];

    // Synthetic storage-only fixture; no calendar is contacted or Bitcoin
    // attestation asserted by this test.
    sqlx::query(
        "INSERT INTO anchor_receipts
            (id, anchor_kind, anchored_hash, receipt_blob, target, metadata,
             ots_upgrade_attempts)
         VALUES ($1, 'ots', $2, $3, $4, '{\"phase\":\"pending\"}'::jsonb, 2)",
    )
    .bind(id)
    .bind(&hash)
    .bind(&pending)
    .bind(target)
    .execute(&pool)
    .await
    .expect("insert isolated pending receipt");

    let rows = claim_pending_ots(&pool, 10)
        .await
        .expect("pending claim must decode named lease_token and upgrade_attempts");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, id);
    assert_eq!(row.target, target);
    assert_eq!(row.anchored_hash, hash);
    assert_eq!(row.receipt_blob, pending);
    assert_eq!(row.upgrade_attempts, 2);
    let lease: Uuid =
        sqlx::query_scalar("SELECT ots_upgrade_lease_token FROM anchor_receipts WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("persisted pending lease");
    assert_eq!(row.lease_token, lease);
    assert!(!lease.is_nil());
    assert!(claim_pending_ots(&pool, 10).await.unwrap().is_empty());

    // Drive the storage transition, then exercise the other real claim query
    // with its own lease decoder. The original pending evidence stays intact.
    let upgraded = vec![0x56u8; 16];
    append_upgraded_receipt(&pool, id, lease, &upgraded, 1, &[0x78; 32])
        .await
        .expect("append synthetic upgraded successor");
    assert!(claim_pending_ots(&pool, 10).await.unwrap().is_empty());
    let rows = claim_upgraded_unverified(&pool, 10)
        .await
        .expect("upgraded claim must decode named lease_token and upgrade_attempts");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_ne!(row.id, id);
    assert_eq!(row.target, target);
    assert_eq!(row.anchored_hash, hash);
    assert_eq!(row.receipt_blob, upgraded);
    assert_eq!(row.upgrade_attempts, 0);
    let upgraded_lease: Uuid =
        sqlx::query_scalar("SELECT ots_upgrade_lease_token FROM anchor_receipts WHERE id = $1")
            .bind(row.id)
            .fetch_one(&pool)
            .await
            .expect("persisted upgraded lease");
    assert_eq!(row.lease_token, upgraded_lease);
    assert!(!upgraded_lease.is_nil());
    assert!(claim_upgraded_unverified(&pool, 10)
        .await
        .unwrap()
        .is_empty());

    // Header verification may need a newer trusted header manifest. This
    // should record a stage-two retry and release its lease.
    schedule_ots_retry(&pool, row.id, upgraded_lease, 300, "await newer header")
        .await
        .expect("record a retry on the upgraded, unverified receipt");
    let (attempts, token_cleared, backoff_pending, reason): (i32, bool, bool, String) =
        sqlx::query_as(
            "SELECT ots_upgrade_attempts, ots_upgrade_lease_token IS NULL,
                    ots_next_upgrade_attempt_at > NOW(), ots_last_upgrade_error
               FROM anchor_receipts WHERE id = $1",
        )
        .bind(row.id)
        .fetch_one(&pool)
        .await
        .expect("persisted stage-two retry");
    assert_eq!(attempts, 1);
    assert!(token_cleared);
    assert!(backoff_pending);
    assert_eq!(reason, "await newer header");
    assert!(claim_upgraded_unverified(&pool, 10)
        .await
        .unwrap()
        .is_empty());

    // Release the lease's backoff and verify against another block than the
    // one noted at upgrade: the verified row must name the block that matched.
    sqlx::query("UPDATE anchor_receipts SET ots_next_upgrade_attempt_at = NULL WHERE id = $1")
        .bind(row.id)
        .execute(&pool)
        .await
        .expect("end the backoff");
    let rows = claim_upgraded_unverified(&pool, 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    let verification = TrustedHeaderVerification {
        height: 2,
        merkle_root_hex: "9a".repeat(32),
        block_hash_hex: "bc".repeat(32),
        block_time: 1_700_000_000,
        manifest_digest_hex: "de".repeat(32),
        provider_observation: Some(
            olympus_tauri_lib::anchoring::ots_bitcoin::ProviderObservation {
                digest_hex: "fa".repeat(32),
                observed_at_utc: "2026-12-26T04:00:00Z".to_owned(),
            },
        ),
    };
    append_verified_evidence(&pool, rows[0].id, rows[0].lease_token, &verification)
        .await
        .expect("append verified successor");
    let (verified, metadata): (bool, serde_json::Value) = sqlx::query_as(
        "SELECT verified_at IS NOT NULL, metadata
           FROM anchor_receipts WHERE supersedes_receipt_id = $1",
    )
    .bind(row.id)
    .fetch_one(&pool)
    .await
    .expect("verified successor");
    assert!(verified);
    assert_eq!(metadata["bitcoin_attestation_verified"], true);
    assert_eq!(metadata["bitcoin_block_height"], 2);
    assert_eq!(metadata["bitcoin_merkle_root"], "9a".repeat(32));
    assert_eq!(metadata["bitcoin_block_hash"], "bc".repeat(32));
    assert_eq!(
        metadata["bitcoin_header_source"],
        "chainstack-and-blockstream"
    );
    assert_eq!(
        metadata["bitcoin_provider_observation_digest"],
        "fa".repeat(32)
    );
    assert_eq!(
        metadata["bitcoin_provider_observed_at_utc"],
        "2026-12-26T04:00:00Z"
    );
}
