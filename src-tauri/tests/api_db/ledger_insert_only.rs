// SPDX-License-Identifier: Apache-2.0
//! Migration `0083_ledger_insert_only` makes `ingest_records`, `smt_leaves`
//! and `own_checkpoints` insert-only in the database (V8 audit, ledger
//! tables). Before it, deleting a shard's checkpoint rows made the continuity
//! check treat the next checkpoint as the shard's first.
//!
//! Like `anchors::anchor_receipt_evidence_is_append_only`, everything runs in
//! one transaction that is rolled back: the harness database is shared, and a
//! row committed here could never be removed again. Each statement expected to
//! fail runs under its own SAVEPOINT, because the `RAISE` aborts the current
//! subtransaction.

use crate::common;
use sqlx::{PgConnection, Row};

/// Run `sql` (one `$1` bind) and assert the trigger refused it with `needle`.
async fn assert_refused(
    conn: &mut PgConnection,
    label: &str,
    sql: &'static str,
    bind: &str,
    needle: &str,
) {
    sqlx::query("SAVEPOINT rejected_mutation")
        .execute(&mut *conn)
        .await
        .expect("savepoint");
    let error = sqlx::query(sql)
        .bind(bind)
        .execute(&mut *conn)
        .await
        .expect_err(label);
    assert!(
        error.to_string().contains(needle),
        "{label}: expected `{needle}` from the trigger, got: {error}"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT rejected_mutation")
        .execute(&mut *conn)
        .await
        .expect("rollback to savepoint");
}

#[tokio::test]
async fn ingest_records_allow_only_the_one_way_snapshot_fill() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect to harness database");
    let mut tx = pool.begin().await.expect("begin transaction");
    let proof_id = common::unique_id("insert-only-proof");
    let content_hash = blake3::hash(proof_id.as_bytes()).to_hex().to_string();

    sqlx::query(
        "INSERT INTO ingest_records
            (proof_id, shard_id, content_hash, ledger_entry_hash)
         VALUES ($1, 'insert-only-shard', $2, $2)",
    )
    .bind(&proof_id)
    .bind(&content_hash)
    .execute(&mut *tx)
    .await
    .expect("insert record");

    // The fill ingest performs: snapshot fields NULL -> value, then the two
    // commit flags FALSE -> TRUE. Repeating it with the same values is a
    // no-op the trigger accepts (smt_reconcile re-flags an already set row).
    for _ in 0..2 {
        sqlx::query(
            "UPDATE ingest_records SET
                 chunk_hashes = '[]'::jsonb, original_root = $2, snapshot_root = $2,
                 snapshot_index = 0, snapshot_size = 1,
                 snapshot_path = '{}'::jsonb, snapshot_suite = 3,
                 snapshot_committed = TRUE
             WHERE proof_id = $1",
        )
        .bind(&proof_id)
        .bind(&content_hash)
        .execute(&mut *tx)
        .await
        .expect("snapshot fill is allowed");
        sqlx::query("UPDATE ingest_records SET smt_committed = TRUE WHERE proof_id = $1")
            .bind(&proof_id)
            .execute(&mut *tx)
            .await
            .expect("smt_committed FALSE -> TRUE is allowed");
    }

    for (label, sql, needle) in [
        (
            "rewriting original_root",
            "UPDATE ingest_records SET original_root = repeat('0', 64) WHERE proof_id = $1",
            "set once",
        ),
        (
            "clearing snapshot_root",
            "UPDATE ingest_records SET snapshot_root = NULL WHERE proof_id = $1",
            "set once",
        ),
        (
            "resetting smt_committed",
            "UPDATE ingest_records SET smt_committed = FALSE WHERE proof_id = $1",
            "set once",
        ),
        (
            "resetting snapshot_committed",
            "UPDATE ingest_records SET snapshot_committed = FALSE WHERE proof_id = $1",
            "set once",
        ),
        (
            "rewriting content_hash",
            "UPDATE ingest_records SET content_hash = repeat('0', 64) WHERE proof_id = $1",
            "immutable",
        ),
        (
            "moving the record to another shard",
            "UPDATE ingest_records SET shard_id = 'elsewhere' WHERE proof_id = $1",
            "immutable",
        ),
        (
            "deleting the record",
            "DELETE FROM ingest_records WHERE proof_id = $1",
            "insert-only",
        ),
    ] {
        assert_refused(&mut tx, label, sql, &proof_id, needle).await;
    }

    let row =
        sqlx::query("SELECT original_root, smt_committed FROM ingest_records WHERE proof_id = $1")
            .bind(&proof_id)
            .fetch_one(&mut *tx)
            .await
            .expect("record survived");
    assert_eq!(row.get::<String, _>("original_root"), content_hash);
    assert!(row.get::<bool, _>("smt_committed"));

    tx.rollback().await.expect("rollback");
}

#[tokio::test]
async fn smt_leaves_and_own_checkpoints_refuse_update_delete_and_truncate() {
    let h = common::boot().await;
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect to harness database");
    let mut tx = pool.begin().await.expect("begin transaction");
    let tag = common::unique_id("insert-only-leaf");
    let key = blake3::hash(tag.as_bytes());

    sqlx::query(
        "INSERT INTO smt_leaves
            (key, value_hash, shard_id, parser_id, canonical_parser_version, model_hash)
         VALUES ($1, $1, 'insert-only-shard', 'p', 'v1', 'none')",
    )
    .bind(key.as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .expect("insert leaf");
    let content_hash = key.to_hex().to_string();
    sqlx::query(
        "INSERT INTO ingest_records
            (proof_id, shard_id, content_hash, ledger_entry_hash)
         VALUES ($1, 'insert-only-shard', $2, $2)",
    )
    .bind(&tag)
    .bind(&content_hash)
    .execute(&mut *tx)
    .await
    .expect("insert record");
    let checkpoint_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO own_checkpoints (id, format_version, ledger_root, tree_size,
             checkpoint_timestamp, anchor_hash)
         VALUES ($1, 1, '7', 1, 1, $2)",
    )
    .bind(checkpoint_id)
    .bind(&[0u8; 32][..])
    .execute(&mut *tx)
    .await
    .expect("insert checkpoint");

    let key_hex = hex::encode(key.as_bytes());
    for (label, sql) in [
        (
            "rewriting leaf provenance",
            "UPDATE smt_leaves SET parser_id = 'tampered' WHERE key = decode($1, 'hex')",
        ),
        (
            "a same-value leaf update",
            "UPDATE smt_leaves SET parser_id = parser_id WHERE key = decode($1, 'hex')",
        ),
        (
            "deleting a leaf",
            "DELETE FROM smt_leaves WHERE key = decode($1, 'hex')",
        ),
    ] {
        assert_refused(&mut tx, label, sql, &key_hex, "write-once").await;
    }
    for (label, sql) in [
        (
            "rewriting a checkpoint",
            "UPDATE own_checkpoints SET tree_size = 2 WHERE id = $1::uuid",
        ),
        (
            "deleting a checkpoint",
            "DELETE FROM own_checkpoints WHERE id = $1::uuid",
        ),
    ] {
        assert_refused(
            &mut tx,
            label,
            sql,
            &checkpoint_id.to_string(),
            "insert-only",
        )
        .await;
    }

    // TRUNCATE never fires row-level triggers. CASCADE gets past
    // PostgreSQL's own foreign-key refusal so the statement-level guard is
    // what decides. Each table is populated, so each must refuse.
    for (sql, needle) in [
        ("TRUNCATE smt_leaves, smt_nodes CASCADE", "write-once"),
        ("TRUNCATE own_checkpoints CASCADE", "insert-only"),
        ("TRUNCATE ingest_records CASCADE", "insert-only"),
    ] {
        sqlx::query("SAVEPOINT rejected_truncate")
            .execute(&mut *tx)
            .await
            .expect("savepoint");
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert!(
            error.to_string().contains(needle),
            "{sql}: expected `{needle}`, got: {error}"
        );
        sqlx::query("ROLLBACK TO SAVEPOINT rejected_truncate")
            .execute(&mut *tx)
            .await
            .expect("rollback to savepoint");
    }

    tx.rollback().await.expect("rollback");
}
