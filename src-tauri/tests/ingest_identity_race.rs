// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Two uploads racing on one record identity must leave one durable row.
//!
//! `POST /ingest/files` checks a record identity in two places: rows whose
//! parser-SMT commit is still pending, and committed parser-SMT leaves. An
//! upload that finishes its commit between the two reads must not be missed by
//! both. If it is, the second upload's row is already durable when it gets its
//! `409`, the insert-only ledger keeps it, and the shard never checkpoints
//! again.
//!
//! The schedule is forced with a table lock and the parser SMT's writer lock,
//! and it counts blocked sessions across the whole cluster, so this test needs a
//! binary, and therefore a cluster, of its own.
//!
//! Run: `cargo test -p olympus-desktop --test ingest_identity_race`

mod common;

use common::TestHarness;
use olympus_crypto::record_key;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::smt::shard_record_key;
use olympus_tauri_lib::anchoring::own_checkpoint::build_and_persist_for_shard;
use olympus_tauri_lib::smt::{LeafUpdate, PersistentSmt, PgBackend};
use reqwest::multipart::{Form, Part};
use sqlx::{Connection, PgConnection, PgPool};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SHARD: &str = "files";
/// The parser SMT's writer lock (`smt::backend`).
const SMT_WRITER_LOCK: i64 = 0x4F4C_594D_5055_5330;

async fn upload(h: &'static TestHarness, record_id: String, body: String) -> u16 {
    let form = Form::new()
        .text("shard_id", SHARD)
        .text("record_id", record_id)
        .text("version", "1")
        .part("file", Part::bytes(body.into_bytes()).file_name("race.bin"));
    h.client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(form)
        .send()
        .await
        .expect("POST /ingest/files")
        .status()
        .as_u16()
}

/// Poll until `done`, so a schedule that never forms fails here by name.
async fn wait_for<F, Fut>(what: &str, mut done: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let start = Instant::now();
    while !done().await {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn row_count(pool: &PgPool, record_id: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ingest_records WHERE record_id = $1")
        .bind(record_id)
        .fetch_one(pool)
        .await
        .expect("count rows")
}

async fn pending_rows(pool: &PgPool, record_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM ingest_records WHERE record_id = $1 AND smt_committed = FALSE",
    )
    .bind(record_id)
    .fetch_one(pool)
    .await
    .expect("count pending rows")
}

async fn blocked_on_pending_check(pool: &PgPool) -> bool {
    let blocked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
          WHERE wait_event_type = 'Lock'
            AND query LIKE '%smt_committed = FALSE%'
            AND query LIKE '%record_type = $2%'",
    )
    .fetch_one(pool)
    .await
    .expect("read pg_stat_activity");
    blocked == 1
}

async fn execute(conn: &mut PgConnection, sql: &'static str) {
    sqlx::query(sql).execute(conn).await.expect(sql);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_committing_between_the_identity_checks_is_not_missed() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("connect");
    let record_id = common::unique_id("race");

    // Hold the SMT writer lock until the first upload gives up waiting for it.
    // That upload still succeeds: its row is durable and its leaf is pending.
    let mut smt_writer = PgConnection::connect(&h.database_url).await.expect("smt");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SMT_WRITER_LOCK)
        .execute(&mut smt_writer)
        .await
        .expect("hold the SMT writer lock");
    let first_body = format!("{record_id}-first");
    let first = upload(h, record_id.clone(), first_body.clone()).await;
    assert_eq!(first, 201);
    assert_eq!(pending_rows(&pool, &record_id).await, 1);
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(SMT_WRITER_LOCK)
        .execute(&mut smt_writer)
        .await
        .expect("release the SMT writer lock");

    // Stop the second upload at its pending-row check.
    let mut table = PgConnection::connect(&h.database_url).await.expect("table");
    execute(&mut table, "BEGIN").await;
    execute(
        &mut table,
        "LOCK TABLE ingest_records IN ACCESS EXCLUSIVE MODE",
    )
    .await;
    let second = tokio::spawn(upload(h, record_id.clone(), format!("{record_id}-second")));
    wait_for(
        "the second upload to block on its pending-row check",
        || blocked_on_pending_check(&pool),
    )
    .await;

    // Finish the first upload's commit the way a retry does: the leaf, then the
    // flag. The flag is set from the session that holds the table, so it lands
    // before the second upload's check resumes.
    let identity = record_key("file", &record_id, 1);
    PersistentSmt::open_deferred(PgBackend::new(pool.clone()))
        .update_batch_write_once(&[LeafUpdate {
            key: shard_record_key(SHARD, &identity),
            value_hash: *blake3::hash(first_body.as_bytes()).as_bytes(),
            shard_id: SHARD.to_owned(),
            parser_id: "fallback@1.0.0".to_owned(),
            canonical_parser_version: "v1".to_owned(),
            model_hash: "none".to_owned(),
        }])
        .await
        .expect("commit the first upload's leaf");
    sqlx::query("UPDATE ingest_records SET smt_committed = TRUE WHERE record_id = $1")
        .bind(&record_id)
        .execute(&mut table)
        .await
        .expect("set the first upload's flag");
    execute(&mut table, "COMMIT").await;

    assert_eq!(second.await.expect("second upload"), 409);
    assert_eq!(
        row_count(&pool, &record_id).await,
        1,
        "a refused upload must leave no durable row"
    );

    let seed = [7u8; 32];
    let key = Arc::new(SlhDsaSigningKey::from_seeds(&seed, &seed, &seed));
    let checkpoint = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .expect("the shard must still checkpoint")
        .expect("the shard holds a record to checkpoint");
    assert_eq!(checkpoint.tree_size, 1);
}
