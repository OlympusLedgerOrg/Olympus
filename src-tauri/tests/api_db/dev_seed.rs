// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The development seed (migration 0082) that replaced the Baby Jubjub
//! authority key as the source of the development-only keys. The harness runs
//! with `OLYMPUS_ENV=test`, so bootstrap creates and reuses the seed here.

use crate::common;

use olympus_tauri_lib::bootstrap;
use sqlx::PgPool;

/// Bootstrap stores exactly one 32-byte seed and hands the same bytes back on
/// every later run, so every key derived from it survives a restart.
#[tokio::test]
async fn bootstrap_reuses_the_one_stored_development_seed() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");

    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT seed FROM node_dev_seed")
        .fetch_all(&pool)
        .await
        .expect("read node_dev_seed");
    assert_eq!(
        stored.len(),
        1,
        "the harness boot must store exactly one seed"
    );
    assert_eq!(stored[0].len(), 32);

    let again = bootstrap::run(&pool)
        .await
        .expect("bootstrap result")
        .dev_seed
        .expect("test mode loads the development seed");
    assert_eq!(
        again.as_slice(),
        stored[0].as_slice(),
        "a later bootstrap must reuse the stored seed, not mint a new one"
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM node_dev_seed")
        .fetch_one(&pool)
        .await
        .expect("count node_dev_seed");
    assert_eq!(rows, 1, "a second bootstrap must not add a seed row");
}

/// The table holds one seed and never a second: the singleton key refuses a
/// second row, and the length CHECK refuses anything but 32 bytes.
#[tokio::test]
async fn node_dev_seed_refuses_a_second_row_and_a_short_seed() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");

    let second = sqlx::query("INSERT INTO node_dev_seed (seed) VALUES ($1)")
        .bind([9u8; 32].as_slice())
        .execute(&pool)
        .await
        .expect_err("a second seed row must be refused");
    assert!(
        format!("{second:?}").contains("node_dev_seed_pkey"),
        "the refusal must come from the singleton primary key: {second:?}"
    );

    // CHECK constraints run before the primary-key insert, so a short seed is
    // refused by its length CHECK even though the singleton row exists.
    let short = sqlx::query("INSERT INTO node_dev_seed (seed) VALUES ($1)")
        .bind([9u8; 31].as_slice())
        .execute(&pool)
        .await
        .expect_err("a 31-byte seed must be refused");
    assert!(
        format!("{short:?}").contains("node_dev_seed_seed_check"),
        "the refusal must come from the seed length CHECK: {short:?}"
    );
}
