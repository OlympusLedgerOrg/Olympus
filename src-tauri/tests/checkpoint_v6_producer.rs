// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The format-3 checkpoint producer (ADR-0048 step 4) against a real
//! database.
//!
//! The persisted row is checked from the outside: the test rebuilds the BLAKE3
//! snapshot tree from its own leaves, reads the shard's parser-SMT subtree
//! root through `PersistentSmt`, and verifies the row with the public
//! `olympus_crypto::checkpoint_v6` API under the fixture's public key. It
//! never reuses the producer's own helpers to derive what it checks, so it
//! proves binding, not just agreement.
//!
//! Database: boots an embedded Postgres (pg_embed, as CI does) by default, or
//! connects to `OLYMPUS_TEST_PG_URL` when set (a throwaway database).

#[path = "common/checkpoint_pq_key.rs"]
mod checkpoint_pq_key;

use olympus_crypto::checkpoint_pq::{checkpoint_pq_key_id, CheckpointPqSignature};
use olympus_crypto::checkpoint_v6::{anchor_hash, verify_checkpoint, verify_record, CheckpointV6};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::snapshot_tree::{compute_path, compute_root, Hash32};
use sqlx::PgPool;

use olympus_tauri_lib::anchoring::cron::anchor_idle_tips;
use olympus_tauri_lib::anchoring::own_checkpoint::{
    build_and_persist_for_shard, build_and_persist_pending, fetch_by_id, load_shard_leaves,
    shards_awaiting_checkpoint, PRE_BLAKE3_REASON,
};
use olympus_tauri_lib::anchoring::AnchoringConfig;
use olympus_tauri_lib::api::ingest::{backfill_pending_smt_commits, BackfillReport};
use olympus_tauri_lib::ingest_provenance::IngestProvenance;
use olympus_tauri_lib::smt::{PersistentSmt, PgBackend};
use olympus_tauri_lib::zk::snapshot::{record_leaf, snapshot_new_record, SNAPSHOT_SUITE_BLAKE3};

/// Run a statement the ledger's insert-only triggers (migration 0083) refuse:
/// the test resets and tamper steps below. The triggers are skipped only for
/// this statement's own transaction (`session_replication_role = replica`,
/// which needs the superuser the fixture connects as), so the producer under
/// test still runs with them in force.
macro_rules! bypass_ledger_triggers {
    ($pool:expr, $query:expr) => {{
        let mut tx = sqlx::Acquire::begin($pool).await.expect("begin bypass tx");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("bypass insert-only triggers");
        let result = $query.execute(&mut *tx).await;
        if result.is_ok() {
            tx.commit().await.expect("commit bypass tx");
        }
        result
    }};
}

const SHARD: &str = "files";

fn hex64(tag: &str) -> String {
    blake3::hash(tag.as_bytes()).to_hex().to_string()
}

fn unhex(s: &str) -> Hash32 {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// Commit `n` records to `shard` the way ingest does: each gets the next
/// index and the path at the moment it lands, with `snapshot_suite = 3`.
/// Returns the leaves in index order.
async fn insert_records(pool: &PgPool, shard: &str, n: usize) -> Vec<Hash32> {
    extend_records(pool, shard, Vec::new(), n).await
}

async fn extend_records(pool: &PgPool, shard: &str, leaves: Vec<Hash32>, n: usize) -> Vec<Hash32> {
    extend_records_with(pool, shard, leaves, n, "content").await
}

/// [`extend_records`] with another content label, for two databases whose
/// histories diverge at the same index.
async fn extend_records_with(
    pool: &PgPool,
    shard: &str,
    mut leaves: Vec<Hash32>,
    n: usize,
    content: &str,
) -> Vec<Hash32> {
    for i in leaves.len()..n {
        let content_hash = hex64(&format!("{shard}-{content}-{i}"));
        let original_root = hex64(&format!("{shard}-original-{i}"));
        let leaf = record_leaf(&content_hash, &original_root).unwrap();
        let snap = snapshot_new_record(&leaves, leaf).unwrap();
        let path = serde_json::json!({
            "path_elements": snap.path_elements_hex,
            "path_indices": snap.path_indices,
        });
        sqlx::query(
            "INSERT INTO ingest_records
                (proof_id, shard_id, record_type, record_id, version,
                 content_hash, ledger_entry_hash, original_root, snapshot_root,
                 snapshot_index, snapshot_size, snapshot_path, snapshot_suite,
                 snapshot_committed, ts)
             VALUES ($1, $2, 'file', $1, 1, $3, $4, $5, $6, $7, $8, $9, $10, TRUE,
                     '2026-01-02 00:00:00'::timestamp + make_interval(secs => $7))",
        )
        .bind(format!("proof-{shard}-{i}"))
        .bind(shard)
        .bind(&content_hash)
        .bind(hex64(&format!("{shard}-entry-{i}")))
        .bind(&original_root)
        .bind(&snap.snapshot_root)
        .bind(snap.snapshot_index as i64)
        .bind(snap.snapshot_size as i64)
        .bind(&path)
        .bind(SNAPSHOT_SUITE_BLAKE3)
        .execute(pool)
        .await
        .expect("insert ingest row");
        leaves.push(leaf);
    }
    leaves
}

/// The parser-SMT key and value each inserted record must have.
fn smt_entries(shard: &str, n: usize) -> Vec<([u8; 32], [u8; 32])> {
    (0..n)
        .map(|i| {
            let rk = olympus_crypto::record_key("file", &format!("proof-{shard}-{i}"), 1);
            let key = olympus_crypto::smt::shard_record_key(shard, &rk);
            (key, unhex(&hex64(&format!("{shard}-content-{i}"))))
        })
        .collect()
}

async fn write_smt(pool: &PgPool, shard: &str, entries: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    let mut tree = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open BLAKE3 SMT");
    for (key, value) in entries {
        tree.update(*key, *value, shard, "test-parser", "v1", "none")
            .await
            .expect("write SMT leaf");
    }
    tree.shard_subtree_root(shard).await.expect("shard root")
}

async fn checkpoint_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM own_checkpoints WHERE shard_id = $1")
        .bind(SHARD)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn format3_checkpoint_is_signed_and_verifies_independently() {
    let (pool, _pg, _shared_db) = open_pool().await;
    // The supplied database is exclusive to this suite and protected by the
    // fixture lock while its tests reset and use the shared SMT tables.
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_leaves, smt_nodes CASCADE"))
        .expect("clean slate");
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("DELETE FROM own_checkpoints WHERE shard_id = $1").bind(SHARD)
    )
    .expect("clean shard checkpoints");
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(SHARD)
    )
    .expect("clean shard");
    let key = checkpoint_pq_key::checkpoint_signing_key();
    let public_key: [u8; 64] = key.public_key_bytes().try_into().unwrap();

    let leaves = insert_records(&pool, SHARD, 5).await;
    let entries = smt_entries(SHARD, 5);

    // The parser SMT has not caught up: no checkpoint.
    assert!(build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .is_none());
    // A leaf with the wrong value still defers.
    let mut wrong = entries.clone();
    wrong[4].1 = [0xdd; 32];
    write_smt(&pool, SHARD, &wrong).await;
    assert!(build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .is_none());
    assert_eq!(checkpoint_count(&pool).await, 0);
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_leaves, smt_nodes")).unwrap();
    let smt_root = write_smt(&pool, SHARD, &entries).await;

    let row = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .expect("checkpoint")
        .expect("a checkpoint-ready snapshot");
    let stored = fetch_by_id(&pool, row.id)
        .await
        .unwrap()
        .expect("persisted");

    // Every signed field, rebuilt from the test's own data.
    assert_eq!(stored.shard_id, SHARD);
    assert_eq!(stored.tree_size, 5);
    assert_eq!(
        stored.ledger_root,
        hex::encode(compute_root(&leaves).unwrap())
    );
    assert_eq!(
        stored.prior_root,
        hex::encode(compute_root(&leaves[..4]).unwrap())
    );
    assert_eq!(stored.blake3_smt_root, hex::encode(smt_root));
    assert_eq!(stored.appended_leaf, hex::encode(leaves[4]));

    let checkpoint = CheckpointV6 {
        shard_id: SHARD.to_owned(),
        snapshot_root: compute_root(&leaves).unwrap(),
        size: 5,
        signed_at_unix: stored.checkpoint_timestamp as u64,
        prior_root: compute_root(&leaves[..4]).unwrap(),
        blake3_smt_root: smt_root,
    };
    let signature = CheckpointPqSignature {
        key_id: unhex(&stored.pq_signature.key_id_hex),
        signature: hex::decode(&stored.pq_signature.signature_hex).unwrap(),
    };
    assert_eq!(signature.key_id, checkpoint_pq_key_id(&public_key));
    let (leaf, siblings, bits) = stored.append_witness().unwrap();
    verify_checkpoint(
        &checkpoint,
        &leaf,
        &siblings,
        &bits,
        &public_key,
        &signature,
    )
    .expect("the persisted checkpoint verifies under the fixture key");
    assert_eq!(stored.anchor_hash, anchor_hash(&checkpoint, &signature));

    // Mutating any signed field breaks it, for the reason it should.
    let mut moved = checkpoint.clone();
    moved.blake3_smt_root[0] ^= 1;
    let e = verify_checkpoint(&moved, &leaf, &siblings, &bits, &public_key, &signature)
        .expect_err("another SMT root");
    assert_eq!(e.code(), "signature:invalid_signature");
    let mut moved = checkpoint.clone();
    moved.prior_root[0] ^= 1;
    let e = verify_checkpoint(&moved, &leaf, &siblings, &bits, &public_key, &signature)
        .expect_err("another prior root");
    assert_eq!(e.code(), "append:prior_root_mismatch");

    // An unchanged tip reuses its row; a row whose SMT root no longer matches
    // is refused rather than re-signed.
    let again = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.id, row.id);
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("UPDATE own_checkpoints SET blake3_smt_root = $1 WHERE id = $2")
            .bind("0".repeat(64))
            .bind(row.id)
    )
    .unwrap();
    let err = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .expect_err("stale SMT root must not be reused");
    assert!(
        err.contains("no anchor verified in the bounded candidate window"),
        "{err}"
    );
    assert_eq!(checkpoint_count(&pool).await, 1);

    // A row from before the break is named as such, not served.
    let legacy = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO own_checkpoints (id, format_version, ledger_root, tree_size,
             checkpoint_timestamp, anchor_hash)
         VALUES ($1, 1, '7', 1, 1, $2)",
    )
    .bind(legacy)
    .bind(&[0u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();
    let err = fetch_by_id(&pool, legacy).await.expect_err("format 1 row");
    assert!(err.starts_with(PRE_BLAKE3_REASON), "{err}");

    // Two more idle shards, ingested before any tick. One pass of the cron's
    // producer must checkpoint both, with no further ingest, while the stale
    // "files" row above makes that shard fail without blocking them. Every
    // record of both shards then has evidence under its shard's checkpoint.
    // (Sequential here: the SMT truncation at the top of this test would race
    // a concurrent test that needs SMT rows.)
    let idle = ["idle-shard-a", "idle-shard-b"];
    for shard in idle {
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM own_checkpoints WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
    }
    let mut idle_leaves = Vec::new();
    for shard in idle {
        let leaves = insert_records(&pool, shard, 3).await;
        write_smt(&pool, shard, &smt_entries(shard, 3)).await;
        idle_leaves.push(leaves);
    }
    let produced = build_and_persist_pending(&pool, Some(&key))
        .await
        .expect("listing shards succeeds even though one shard fails");
    for (shard, leaves) in idle.iter().zip(&idle_leaves) {
        let row = produced
            .iter()
            .find(|r| r.shard_id == *shard)
            .unwrap_or_else(|| panic!("{shard} was not checkpointed: {produced:?}"));
        assert_eq!(row.tree_size, 3);
        let checkpoint = CheckpointV6 {
            shard_id: (*shard).to_owned(),
            snapshot_root: unhex(&row.ledger_root),
            size: 3,
            signed_at_unix: row.checkpoint_timestamp as u64,
            prior_root: unhex(&row.prior_root),
            blake3_smt_root: unhex(&row.blake3_smt_root),
        };
        let signature = CheckpointPqSignature {
            key_id: unhex(&row.pq_signature.key_id_hex),
            signature: hex::decode(&row.pq_signature.signature_hex).unwrap(),
        };
        for (index, leaf) in leaves.iter().enumerate() {
            let (root, siblings, bits) = compute_path(leaves, index as u64).unwrap();
            assert_eq!(hex::encode(root), row.ledger_root);
            verify_record(
                &checkpoint,
                leaf,
                &siblings,
                &bits,
                index as u64,
                &public_key,
                &signature,
            )
            .unwrap_or_else(|e| panic!("{shard}[{index}]: {}", e.code()));
        }
    }
    assert!(
        !produced.iter().any(|r| r.shard_id == SHARD),
        "the shard whose stored checkpoint is stale must be skipped, not re-signed"
    );

    // Anchoring enabled only now, after both shards went idle: each newest
    // checkpoint still gets its receipt, and the tampered "files" row none.
    let calendar = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/digest"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(vec![0xf0, 0x01]))
        .mount(&calendar)
        .await;
    let cfg = AnchoringConfig {
        ots_calendars: vec![calendar.uri()],
        ..AnchoringConfig::default()
    };
    let http = reqwest::Client::new();
    let row_for = |shard: &str| produced.iter().find(|r| r.shard_id == shard).unwrap();
    let (a, b) = (row_for(idle[0]), row_for(idle[1]));

    // A shard already offered this tick is not offered a second time.
    anchor_idle_tips(&pool, &cfg, &http, std::slice::from_ref(a))
        .await
        .unwrap();
    assert_eq!(receipt_count(&pool, a.id).await, 0);
    assert_eq!(receipt_count(&pool, b.id).await, 1);

    anchor_idle_tips(&pool, &cfg, &http, &[]).await.unwrap();
    assert_eq!(receipt_count(&pool, a.id).await, 1);
    assert_eq!(receipt_count(&pool, row.id).await, 0);
    let bodies: Vec<Vec<u8>> = calendar
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.body)
        .collect();
    assert!(bodies.contains(&a.anchor_hash.to_vec()));
    assert!(bodies.contains(&b.anchor_hash.to_vec()));

    // Receipts exist, so another tick sends nothing.
    anchor_idle_tips(&pool, &cfg, &http, &[]).await.unwrap();
    assert_eq!(
        calendar.received_requests().await.unwrap().len(),
        bodies.len()
    );
    assert_eq!(receipt_count(&pool, a.id).await, 1);
    assert_eq!(receipt_count(&pool, b.id).await, 1);
}

async fn receipt_count(pool: &PgPool, checkpoint_id: uuid::Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM anchor_receipts WHERE checkpoint_id = $1")
        .bind(checkpoint_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Audit M3: checkpoint signing recomputes the parser-SMT subtree root from
/// the leaf preimages (provenance triple included) and refuses — signing
/// nothing — when a provenance field or the stored node root was altered,
/// and when provenance plus the node root were rewritten consistently
/// under a prior signed checkpoint. The genuine state checkpoints at each
/// step as the control.
#[tokio::test]
async fn tampered_provenance_or_node_state_is_not_signed() {
    const SHARD: &str = "m3-provenance-anchor";
    let (pool, _pg, _shared_db) = open_pool().await;
    let key = checkpoint_pq_key::checkpoint_signing_key();
    for statement in [
        "DELETE FROM ingest_records WHERE shard_id = $1",
        "DELETE FROM own_checkpoints WHERE shard_id = $1",
    ] {
        bypass_ledger_triggers!(&pool, sqlx::query(statement).bind(SHARD)).unwrap();
    }
    // Reset leaves and their cached paths together for repeat invocations.
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_leaves, smt_nodes")).unwrap();

    async fn count(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM own_checkpoints WHERE shard_id = $1")
            .bind(SHARD)
            .fetch_one(pool)
            .await
            .unwrap()
    }
    async fn set_node_root(pool: &PgPool, root: &[u8; 32]) {
        sqlx::query("UPDATE smt_nodes SET hash = $1 WHERE depth = 64 AND path_bits = $2")
            .bind(root.as_slice())
            .bind(olympus_crypto::smt::shard_prefix(SHARD).as_slice())
            .execute(pool)
            .await
            .unwrap();
    }
    /// The reference tree's shard root for `entries` with `parser_id` on the
    /// first leaf and the fixture provenance on the rest.
    fn reference_root(entries: &[([u8; 32], [u8; 32])], first_parser: &str) -> [u8; 32] {
        let mut tree = olympus_crypto::smt::SparseMerkleTree::new();
        for (i, (k, v)) in entries.iter().enumerate() {
            tree.update(
                *k,
                *v,
                SHARD,
                if i == 0 { first_parser } else { "test-parser" },
                "v1",
                "none",
            );
        }
        tree.shard_subtree_root(SHARD)
    }

    let leaves = insert_records(&pool, SHARD, 3).await;
    let entries = smt_entries(SHARD, 5);
    let genuine_root = write_smt(&pool, SHARD, &entries[..3]).await;
    assert_eq!(genuine_root, reference_root(&entries[..3], "test-parser"));

    // Each provenance field altered alone: the node chain is stale, the
    // recomputed root disagrees with it, and nothing is signed.
    for (column, tamper, restore) in [
        (
            "parser_id",
            "UPDATE smt_leaves SET parser_id = 'tampered' WHERE key = $1",
            "UPDATE smt_leaves SET parser_id = 'test-parser' WHERE key = $1",
        ),
        (
            "canonical_parser_version",
            "UPDATE smt_leaves SET canonical_parser_version = 'tampered' WHERE key = $1",
            "UPDATE smt_leaves SET canonical_parser_version = 'v1' WHERE key = $1",
        ),
        (
            "model_hash",
            "UPDATE smt_leaves SET model_hash = 'tampered' WHERE key = $1",
            "UPDATE smt_leaves SET model_hash = 'none' WHERE key = $1",
        ),
    ] {
        bypass_ledger_triggers!(&pool, sqlx::query(tamper).bind(entries[0].0.as_slice())).unwrap();
        let err = build_and_persist_for_shard(&pool, Some(&key), SHARD)
            .await
            .expect_err("tampered provenance must not be signed");
        assert!(
            err.contains("does not match the stored smt_nodes depth-64 root")
                && err.contains(column),
            "{column}: {err}"
        );
        assert_eq!(count(&pool).await, 0, "{column}: nothing signed");
        bypass_ledger_triggers!(&pool, sqlx::query(restore).bind(entries[0].0.as_slice())).unwrap();
    }

    // The stored node root altered alone: same refusal.
    let mut altered = genuine_root;
    altered[0] ^= 1;
    set_node_root(&pool, &altered).await;
    let err = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .expect_err("tampered node root must not be signed");
    assert!(
        err.contains("does not match the stored smt_nodes depth-64 root"),
        "{err}"
    );
    assert_eq!(count(&pool).await, 0);
    set_node_root(&pool, &genuine_root).await;

    // Genuine control at size 3, then a genuine extension to 4.
    let row = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("genuine state checkpoints");
    assert_eq!(row.tree_size, 3);
    let leaves = extend_records(&pool, SHARD, leaves, 4).await;
    write_smt(&pool, SHARD, &entries[3..4]).await;
    let row = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("genuine extension checkpoints");
    assert_eq!(row.tree_size, 4);
    assert_eq!(count(&pool).await, 2);

    // Consistent rewrite under the signed checkpoints: a covered leaf's
    // provenance and the depth-64 node root move together, so the
    // recomputed root matches the stored node — but not the root the
    // size-4 checkpoint signed. The size-5 checkpoint must be refused.
    extend_records(&pool, SHARD, leaves, 5).await;
    write_smt(&pool, SHARD, &entries[4..5]).await;
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("UPDATE smt_leaves SET parser_id = 'false-parser' WHERE key = $1")
            .bind(entries[0].0.as_slice())
    )
    .unwrap();
    set_node_root(&pool, &reference_root(&entries, "false-parser")).await;
    let err = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .expect_err("consistently rewritten provenance must not be signed");
    assert!(
        err.contains("prior verified checkpoint")
            && err.contains("altered checkpointed provenance"),
        "{err}"
    );
    assert_eq!(count(&pool).await, 2, "no size-5 checkpoint signed");

    // Restored genuine state checkpoints at size 5.
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("UPDATE smt_leaves SET parser_id = 'test-parser' WHERE key = $1")
            .bind(entries[0].0.as_slice())
    )
    .unwrap();
    set_node_root(&pool, &reference_root(&entries, "test-parser")).await;
    let row = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("restored genuine state checkpoints");
    assert_eq!(row.tree_size, 5);
    assert_eq!(count(&pool).await, 3);
    let reused = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("matching current-size roots reuse the retained checkpoint");
    assert_eq!(reused.id, row.id);
    assert_eq!(count(&pool).await, 3);
}

/// Restoring an older backup rolls back the checkpoints the producer compares
/// against, so only state outside the database can stop the same key signing a
/// second history over sizes it already signed.
#[tokio::test]
async fn a_restored_backup_cannot_sign_over_a_later_checkpoint() {
    const SHARD: &str = "restored-backup";
    let (pool, _pg, _shared_db) = open_pool().await;
    let key = checkpoint_pq_key::checkpoint_signing_key();
    let live_options = (*pool.connect_options()).clone();
    let live_name = live_options.get_database().expect("database").to_owned();
    let restored_name = format!("restored_{}", uuid::Uuid::new_v4().simple());

    let leaves = insert_records(&pool, SHARD, 2).await;
    let entries = smt_entries(SHARD, 3);
    write_smt(&pool, SHARD, &entries[..2]).await;
    let backed_up = build_and_persist_for_shard(&pool, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("size 2");
    assert_eq!(backed_up.tree_size, 2);

    // The backup: a real copy of the database at size 2.
    pool.close().await;
    let admin = PgPool::connect_with(live_options.clone().database("postgres"))
        .await
        .expect("connect to the maintenance database");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{restored_name}\" TEMPLATE \"{live_name}\""
    )))
    .execute(&admin)
    .await
    .expect("copy the database");

    // The original goes on to sign size 3.
    let live = PgPool::connect_with(live_options.clone()).await.unwrap();
    extend_records(&live, SHARD, leaves.clone(), 3).await;
    write_smt(&live, SHARD, &entries[2..]).await;
    let published = build_and_persist_for_shard(&live, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("size 3");
    assert_eq!(published.tree_size, 3);

    // The restored copy is behind what was signed.
    let restored = PgPool::connect_with(live_options.database(&restored_name))
        .await
        .unwrap();
    let behind = build_and_persist_for_shard(&restored, Some(&key), SHARD).await;

    // It then takes a different third record, so size 3 has another root.
    extend_records_with(&restored, SHARD, leaves, 3, "after-restore").await;
    let mut diverged = entries[2];
    diverged.1 = unhex(&hex64(&format!("{SHARD}-after-restore-2")));
    write_smt(&restored, SHARD, &[diverged]).await;
    let conflicting = build_and_persist_for_shard(&restored, Some(&key), SHARD).await;
    let sizes: Vec<i64> = sqlx::query_scalar(
        "SELECT tree_size FROM own_checkpoints WHERE shard_id = $1 ORDER BY tree_size",
    )
    .bind(SHARD)
    .fetch_all(&restored)
    .await
    .unwrap();

    // The original line is not held up by its own pin.
    let reused = build_and_persist_for_shard(&live, Some(&key), SHARD)
        .await
        .unwrap()
        .expect("the original still checkpoints");

    // A checkpoint from before pins existed is pinned by the next pass even
    // though its shard is idle: the newer shard is the one that pass visits.
    let pin = signing_pin_file(SHARD).expect("the original line is pinned");
    let pinned = std::fs::read_to_string(&pin).unwrap();
    std::fs::remove_file(&pin).unwrap();
    insert_records(&live, "restored-backup-newer", 4).await;
    let awaiting = shards_awaiting_checkpoint(&live).await.unwrap();
    assert!(!awaiting.iter().any(|s| s == SHARD), "{awaiting:?}");
    build_and_persist_pending(&live, Some(&key)).await.unwrap();
    let repinned = signing_pin_file(SHARD).map(|p| std::fs::read_to_string(p).unwrap());

    restored.close().await;
    live.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE \"{restored_name}\""
    )))
    .execute(&admin)
    .await
    .expect("drop the copy");

    assert_eq!(sizes, [2], "the restored copy signed a second size 3");
    let conflicting = conflicting.expect_err("a conflicting history must not be signed");
    assert!(
        conflicting.starts_with("checkpoint_conflicts_with_signing_pin"),
        "{conflicting}"
    );
    let behind = behind.expect_err("a rolled-back database must be named");
    assert!(
        behind.starts_with("checkpoint_rollback_below_signing_pin"),
        "{behind}"
    );
    assert_eq!(reused.id, published.id);
    assert!(pinned.contains(&published.ledger_root), "{pinned}");
    assert_eq!(repinned, Some(pinned));
}

/// The pin file naming `shard`, in the directory the key fixture set up.
fn signing_pin_file(shard: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::var("OLYMPUS_CHECKPOINT_PIN_DIR").expect("isolated pin directory");
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "pin"))
        .find(|path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .split_whitespace()
                .any(|field| field == shard)
        })
}

#[tokio::test]
async fn writer_and_producer_agree_on_the_canonical_leaf_set() {
    // A dedicated shard keeps this isolated from the test above.
    const SHARD: &str = "leaf-set-invariant";
    let (pool, _pg, _shared_db) = open_pool().await;
    bypass_ledger_triggers!(
        &pool,
        sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(SHARD)
    )
    .unwrap();

    async fn insert(pool: &PgPool, tag: char, index: Option<i64>, committed: bool) {
        let h: String = std::iter::repeat_n(tag, 64).collect();
        sqlx::query(
            "INSERT INTO ingest_records
                (proof_id, shard_id, record_type, record_id, version,
                 content_hash, ledger_entry_hash, original_root, snapshot_index,
                 snapshot_suite, snapshot_committed, ts)
             VALUES ($1, $2, 'file', $1, 1, $3, $3, $3, $4, 3, $5,
                     '2026-01-01 00:00:00'::timestamp)",
        )
        .bind(format!("proof-{SHARD}-{tag}"))
        .bind(SHARD)
        .bind(&h)
        .bind(index)
        .bind(committed)
        .execute(pool)
        .await
        .expect("insert ingest row");
    }
    // Reverse index order, so insertion order cannot pass for index order,
    // plus one row with an original_root that was never snapshotted.
    insert(&pool, 'a', Some(1), true).await;
    insert(&pool, 'c', Some(0), true).await;
    insert(&pool, 'b', None, false).await;

    // Copy of `api::ingest::files::snapshot::build_snapshot_in_tx`'s query.
    let writer: Vec<(String, String)> = sqlx::query_as(
        "SELECT content_hash, original_root FROM ingest_records \
         WHERE shard_id = $1 \
           AND snapshot_committed = TRUE \
           AND snapshot_index IS NOT NULL \
           AND original_root IS NOT NULL \
         ORDER BY snapshot_index ASC",
    )
    .bind(SHARD)
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let producer = load_shard_leaves(&mut conn, SHARD).await.unwrap();

    let writer_roots: Vec<&str> = writer.iter().map(|(_, r)| r.as_str()).collect();
    let producer_roots: Vec<&str> = producer.iter().map(|r| r.original_root.as_str()).collect();
    assert_eq!(writer_roots, producer_roots, "same leaves, same order");
    assert_eq!(writer_roots, ["c".repeat(64), "a".repeat(64)]);
    assert_eq!(
        writer_roots.len() as i64,
        producer.last().map_or(0, |r| r.snapshot_index + 1),
        "the next index the writer assigns continues the producer's run"
    );

    bypass_ledger_triggers!(
        &pool,
        sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(SHARD)
    )
    .unwrap();
}

#[tokio::test]
async fn every_shard_with_uncovered_records_awaits_a_checkpoint() {
    // Two idle shards ingested before any tick: both must be scheduled, not
    // only the one ingested last.
    let shards = ["await-ckpt-a", "await-ckpt-b"];
    let (pool, _pg, _shared_db) = open_pool().await;
    for shard in shards {
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM own_checkpoints WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
        for i in 0..2i64 {
            let h = hex64(&format!("{shard}-{i}"));
            sqlx::query(
                "INSERT INTO ingest_records
                    (proof_id, shard_id, record_type, record_id, version, content_hash,
                     ledger_entry_hash, original_root, snapshot_index, snapshot_size,
                     snapshot_suite, snapshot_committed, ts)
                 VALUES ($1, $2, 'file', $1, 1, $3, $3, $3, $4, $5, 3, TRUE, $6::timestamp)",
            )
            .bind(format!("proof-{shard}-{i}"))
            .bind(shard)
            .bind(&h)
            .bind(i)
            .bind(i + 1)
            // a is older than b, so a is never the latest-ingested shard
            // while b's rows exist, even when the other tests' rows are gone.
            .bind(if shard == shards[0] {
                "2024-01-01"
            } else {
                "2025-01-01"
            })
            .execute(&pool)
            .await
            .expect("insert ingest row");
        }
    }
    let awaiting = shards_awaiting_checkpoint(&pool).await.unwrap();
    for shard in shards {
        assert!(
            awaiting.iter().any(|s| s == shard),
            "{shard} not scheduled: {awaiting:?}"
        );
    }

    // A checkpoint covering shard a's whole tree takes it off the list (it is
    // not the latest-ingested shard); b, still uncovered, stays on it.
    let path = serde_json::json!({
        "path_elements": vec!["00".repeat(32); 20],
        "path_indices": vec![0; 20],
    });
    let root = hex64("await-ckpt-a-root");
    sqlx::query(
        "INSERT INTO own_checkpoints
             (format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, anchor_hash, transition_original_root,
              transition_leaf, transition_path, blake3_smt_root, pq_signature)
         VALUES (3, 'shard', $1, $2, 2, 1, $3, $2, $2, $4, $2, $5)",
    )
    .bind(shards[0])
    .bind(&root)
    .bind(vec![0u8; 32])
    .bind(path)
    .bind(serde_json::json!({
        "key_id_hex": "22".repeat(32),
        "signature_hex": "00".repeat(29_792),
    }))
    .execute(&pool)
    .await
    .expect("insert covering checkpoint");
    let awaiting = shards_awaiting_checkpoint(&pool).await.unwrap();
    assert!(!awaiting.iter().any(|s| s == shards[0]), "{awaiting:?}");
    assert!(awaiting.iter().any(|s| s == shards[1]), "{awaiting:?}");

    for shard in shards {
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
        bypass_ledger_triggers!(
            &pool,
            sqlx::query("DELETE FROM own_checkpoints WHERE shard_id = $1").bind(shard)
        )
        .unwrap();
    }
}

/// Run backfill passes until the walk reaches the end, summing the passes.
async fn backfill_all(pool: &PgPool, provenance: &IngestProvenance) -> BackfillReport {
    let mut total = BackfillReport::default();
    let mut after: Option<String> = None;
    for _ in 0..1_000 {
        let pass = backfill_pending_smt_commits(pool, provenance, after.as_deref())
            .await
            .expect("backfill pass");
        total.scanned += pass.scanned;
        total.committed += pass.committed;
        total.pending += pass.pending;
        total.conflicts += pass.conflicts;
        total.unusable += pass.unusable;
        for shard in pass.stalled_shards {
            if !total.stalled_shards.contains(&shard) {
                total.stalled_shards.push(shard);
            }
        }
        after = pass.next_after;
        if after.is_none() {
            return total;
        }
    }
    panic!("backfill walk did not finish");
}

async fn smt_flags(pool: &PgPool, shard: &str) -> Vec<bool> {
    sqlx::query_scalar(
        "SELECT smt_committed FROM ingest_records WHERE shard_id = $1 ORDER BY snapshot_index",
    )
    .bind(shard)
    .fetch_all(pool)
    .await
    .expect("read smt_committed flags")
}

async fn leaf(pool: &PgPool, key: &[u8; 32]) -> Option<(Vec<u8>, String)> {
    sqlx::query_as("SELECT value_hash, parser_id FROM smt_leaves WHERE key = $1")
        .bind(key.as_slice())
        .fetch_optional(pool)
        .await
        .expect("read SMT leaf")
}

/// V8 audit, shard checkpoint stall: a parser-SMT commit that failed at
/// ingest left its row unflagged and the shard deferred for good. The cron's
/// backfill replays the commit with the same write-once rules as ingest, so
/// the shard checkpoints again, and a conflicting leaf is reported, never
/// overwritten.
#[tokio::test]
async fn backfill_unblocks_a_shard_stalled_by_a_failed_parser_smt_commit() {
    let (pool, _pg, _shared_db) = open_pool().await;
    // Unique per run, so a supplied database needs no cleanup between runs.
    let shard = format!("backfill-{}", uuid::Uuid::new_v4().simple());
    let key = checkpoint_pq_key::checkpoint_signing_key();
    let provenance = IngestProvenance::default();

    let leaves = insert_records(&pool, &shard, 3).await;
    let entries = smt_entries(&shard, 4);
    // Record 0 reached the tree but not the flag (a crash between the two);
    // records 1 and 2 never reached the tree.
    write_smt(&pool, &shard, &entries[..1]).await;
    assert_eq!(smt_flags(&pool, &shard).await, vec![false; 3]);
    assert!(
        build_and_persist_for_shard(&pool, Some(&key), &shard)
            .await
            .unwrap()
            .is_none(),
        "the shard is deferred while its parser SMT is behind"
    );

    let report = backfill_all(&pool, &provenance).await;
    assert!(report.committed >= 3, "{report:?}");
    assert!(!report.stalled_shards.contains(&shard), "{report:?}");
    assert_eq!(smt_flags(&pool, &shard).await, vec![true; 3]);
    let (value, parser) = leaf(&pool, &entries[0].0).await.expect("leaf 0");
    assert_eq!(value, entries[0].1, "an existing leaf is not rewritten");
    assert_eq!(
        parser, "test-parser",
        "an existing leaf keeps its provenance"
    );
    for (key, value) in &entries[1..3] {
        let (stored, parser) = leaf(&pool, key).await.expect("backfilled leaf");
        assert_eq!(&stored, value);
        assert_eq!(parser, provenance.parser_id);
    }

    let row = build_and_persist_for_shard(&pool, Some(&key), &shard)
        .await
        .expect("checkpoint")
        .expect("the backfilled shard checkpoints again");
    assert_eq!(row.tree_size, 3);

    // Record 3's identity already holds other content: a conflict stays a
    // conflict, the row stays unflagged and the shard is reported stalled.
    extend_records(&pool, &shard, leaves, 4).await;
    write_smt(&pool, &shard, &[(entries[3].0, [0xdd; 32])]).await;
    let report = backfill_all(&pool, &provenance).await;
    assert!(report.conflicts >= 1, "{report:?}");
    assert!(report.stalled_shards.contains(&shard), "{report:?}");
    assert_eq!(
        smt_flags(&pool, &shard).await,
        vec![true, true, true, false]
    );
    let (value, _) = leaf(&pool, &entries[3].0).await.expect("leaf 3");
    assert_eq!(value, [0xdd; 32], "a conflicting leaf is never overwritten");
    assert!(build_and_persist_for_shard(&pool, Some(&key), &shard)
        .await
        .unwrap()
        .is_none());
}

// ── Embedded Postgres boot (same pattern as tests/smt_pg_backend.rs) ──────────

static SHARED_TEST_DB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The external URL must point to a throwaway database exclusive to this
/// test binary. Keep the lock for the full fixture lifetime: some tests
/// clear the shared SMT tables, regardless of shard.
async fn open_pool() -> (
    PgPool,
    Option<pg_embed::postgres::PgEmbed>,
    Option<tokio::sync::MutexGuard<'static, ()>>,
) {
    if let Ok(url) = std::env::var("OLYMPUS_TEST_PG_URL") {
        let guard = SHARED_TEST_DB.lock().await;
        let pool = PgPool::connect(&url)
            .await
            .expect("connect OLYMPUS_TEST_PG_URL");
        sqlx::migrate!("../migrations")
            .run(&pool)
            .await
            .expect("migrate provided db");
        return (pool, None, Some(guard));
    }
    let mut last_err = None;
    for _ in 0..5 {
        match try_boot_embedded().await {
            Ok((pool, pg)) => return (pool, pg, None),
            Err(e) => last_err = Some(e),
        }
    }
    panic!("embedded postgres failed to boot after retries: {last_err:?}");
}

async fn try_boot_embedded() -> anyhow::Result<(PgPool, Option<pg_embed::postgres::PgEmbed>)> {
    use pg_embed::pg_enums::PgAuthMethod;
    use pg_embed::pg_fetch::{PgFetchSettings, PG_V15};
    use pg_embed::postgres::{PgEmbed, PgSettings};
    use std::time::Duration;

    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let dir = std::env::temp_dir().join(format!("olympus-ckpt-pgtest-{port}")); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let settings = PgSettings {
        database_dir: dir.clone(),
        port,
        user: "olympus".into(),
        password: "olympus".into(),
        auth_method: PgAuthMethod::Plain,
        persistent: true,
        timeout: Some(Duration::from_secs(60)),
        migration_dir: None,
    };
    let fetch = PgFetchSettings {
        version: PG_V15,
        ..Default::default()
    };
    let mut pg = PgEmbed::new(settings, fetch).await?;
    pg.setup().await?;
    {
        use std::io::Write;
        let conf = dir.join("postgresql.conf");
        let existing = std::fs::read_to_string(&conf).unwrap_or_default();
        if !existing.contains("listen_addresses = '127.0.0.1'") {
            let mut f = std::fs::OpenOptions::new().append(true).open(&conf)?;
            writeln!(f, "\nlisten_addresses = '127.0.0.1'\nport = {port}")?;
        }
    }
    pg.start_db().await?;
    if !pg.database_exists("olympus").await? {
        pg.create_database("olympus").await?;
    }
    let pool = PgPool::connect(&pg.full_db_uri("olympus")).await?;
    sqlx::migrate!("../migrations").run(&pool).await?;
    Ok((pool, Some(pg)))
}

async fn write_witnessed_exports(
    dir: &std::path::Path,
    origin: std::sync::Arc<SlhDsaSigningKey>,
    witness: SlhDsaSigningKey,
    roster: [[u8; 64]; 2],
) {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use olympus_crypto::checkpoint_quorum::sign_checkpoint_quorum_v3;
    use olympus_tauri_lib::api::checkpoint_bundle;
    use olympus_tauri_lib::quorum::checkpoint::{
        pin_checkpoint_quorum_v3, store_checkpoint_quorum_approvals_v3,
    };
    use olympus_tauri_lib::state::AppState;
    use std::fs;
    use tower::ServiceExt;

    fs::create_dir(dir).unwrap();
    let (pool, _pg, _shared_db) = open_pool().await;
    let shard = format!("export-{}", uuid::Uuid::new_v4().simple());
    let prefix = insert_records(&pool, &shard, 2).await;
    let entries = smt_entries(&shard, 4);
    write_smt(&pool, &shard, &entries[..2]).await;
    let first = build_and_persist_for_shard(&pool, Some(&origin), &shard)
        .await
        .unwrap()
        .unwrap();
    let anchor_root = hex::encode(compute_root(&prefix).unwrap());
    assert_eq!(first.ledger_root, anchor_root);
    fs::write(dir.join("anchor-root"), anchor_root).unwrap();

    extend_records(&pool, &shard, prefix, 4).await;
    write_smt(&pool, &shard, &entries[2..]).await;
    let row = build_and_persist_for_shard(&pool, Some(&origin), &shard)
        .await
        .unwrap()
        .unwrap();
    let statement = row.checkpoint().unwrap();
    assert_eq!(statement.size, 4);
    pin_checkpoint_quorum_v3(&pool, row.id, 2, &roster)
        .await
        .unwrap();
    let origin_id = checkpoint_pq_key_id(&roster[0]);
    let approvals = [origin.as_ref(), &witness].map(|key| {
        sign_checkpoint_quorum_v3(key, &statement, &origin_id, 2, &roster, &rand::random()).unwrap()
    });
    store_checkpoint_quorum_approvals_v3(&pool, row.id, &approvals)
        .await
        .unwrap();
    // Exercise the real export and verify_own with neither legacy column set.
    let cleared = bypass_ledger_triggers!(&pool, sqlx::query(
        "UPDATE own_checkpoints SET ed25519_pubkey_hex = NULL, ed25519_signature_hex = NULL WHERE id = $1",
    )
    .bind(row.id))
    .unwrap();
    assert_eq!(cleared.rows_affected(), 1);

    let app = checkpoint_bundle::router().with_state(AppState::new(Some(pool)));
    for (name, suffix) in [("anchored.json", "?anchor_size=2"), ("proofless.json", "")] {
        let request = Request::builder()
            .uri(format!("/api/admin/checkpoints/{}/bundle{suffix}", row.id))
            .header("x-admin-key", "checkpoint-test-admin")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let bundle: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(bundle["schema"], "olympus-checkpoint-bundle/v9");
        assert!(bundle.get("ed25519").is_none());
        fs::write(dir.join(name), &bytes).unwrap(); // exact HTTP body, no reserialization
    }
}

/// Opt-in because this needs all three CLI runtimes. See docs/reference/checkpoint-bundle-schema.md.
#[tokio::test]
#[ignore = "requires Node, Python, OpenSSL 3.5+ and the standalone Rust verifier"]
async fn witnessed_export_matches_offline_clis() {
    use olympus_tauri_lib::quorum::evidence::roster_pin_id;
    use std::{env, fs, path::Path, process::Command};

    const EXPORT_DIR: &str = "OLYMPUS_TEST_WITNESSED_EXPORT_DIR";
    let origin = checkpoint_pq_key::checkpoint_signing_key();
    let witness = SlhDsaSigningKey::from_seeds(&[21; 32], &[22; 32], &[23; 32]);
    let signer: [u8; 64] = origin.public_key_bytes().try_into().unwrap();
    let member: [u8; 64] = witness.public_key_bytes().try_into().unwrap();
    let roster = [signer, member];
    if let Some(dir) = env::var_os(EXPORT_DIR) {
        return write_witnessed_exports(Path::new(&dir), origin, witness, roster).await;
    }

    let rust = env::var_os("OLYMPUS_TEST_RUST_VERIFIER").expect("standalone Rust CLI path");
    let openssl = env::var_os("OLYMPUS_TEST_OPENSSL").expect("absolute OpenSSL 3.5+ path");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pin_file = dir.path().join("pin.json");
    let empty = dir.path().join("empty.json");
    fs::write(&empty, r#"{"witnesses":[]}"#).unwrap();
    let pin = serde_json::json!({"witnesses": [hex::encode(member)]});
    fs::write(&pin_file, pin.to_string()).unwrap();

    // Only the producer sees these overrides. The test harness and the
    // verifier processes keep their original environment even on failure.
    let exports = dir.path().join("exports");
    let status = Command::new(env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "witnessed_export_matches_offline_clis",
            "--nocapture",
        ])
        .env(EXPORT_DIR, &exports)
        .env("OLYMPUS_ADMIN_KEY", "checkpoint-test-admin")
        .env("OLYMPUS_CHECKPOINT_QUORUM_WITNESSES", hex::encode(member))
        .env("OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD", "2")
        .env("OLYMPUS_CHECKPOINT_QUORUM_MODE", "evidence")
        .status()
        .expect("start the isolated checkpoint producer");
    assert!(status.success(), "checkpoint producer failed: {status}");

    let origin_id = checkpoint_pq_key_id(&signer);
    let anchor_root = fs::read_to_string(exports.join("anchor-root")).unwrap();
    let anchor = format!("2:{anchor_root}");
    for (name, proof) in [("anchored.json", true), ("proofless.json", false)] {
        let bundle = exports.join(name);
        let bytes = fs::read(&bundle).unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["schema"], "olympus-checkpoint-bundle/v9");
        assert!(
            wire.get("ed25519").is_none(),
            "v9 bundle must not carry an ed25519 block"
        );
        assert_eq!(wire["witness"]["witness_status"], "satisfied");
        assert_eq!(wire["witness"]["approvals"].as_array().unwrap().len(), 2);
        assert_eq!(wire["consistency"].is_object(), proof);

        // Hold the bytes and independent signer fixed across policy changes.
        let pinned = Some(&anchor);
        let trusted = Some(&pin_file);
        let mut checks = Vec::new();
        if proof {
            for required in [false, true] {
                checks.push((
                    pinned,
                    trusted,
                    required,
                    "VALID_WITNESSED",
                    0,
                    "roster pin",
                ));
                checks.push((pinned, Some(&empty), required, "MALFORMED", 2, "witness"));
            }
            checks.push((pinned, None, false, "VALID", 0, "witness unanchored"));
            checks.push((
                pinned,
                None,
                true,
                "WITNESS_UNSATISFIED",
                3,
                "witness_required_no_pin",
            ));
            checks.push((None, trusted, true, "UNANCHORED", 3, "no_anchor_pin"));
        } else {
            checks.push((
                pinned,
                trusted,
                true,
                "UNANCHORED",
                3,
                "no_consistency_proof",
            ));
        }
        for (history, witnesses, required, verdict, exit, detail) in checks {
            let mut js = Command::new("node");
            js.arg(root.join("verifiers/javascript/verify.js"));
            let mut py = Command::new(env::var_os("PYTHON").unwrap_or_else(|| "python3".into()));
            py.current_dir(root.join("clients/python/src"))
                .args(["-m", "olympus_manifest.cli"]);
            for (name, mut cmd) in [
                ("Rust", Command::new(&rust)),
                ("JavaScript", js),
                ("Python", py),
            ] {
                cmd.arg("verify-checkpoint")
                    .arg("--bundle")
                    .arg(&bundle)
                    .arg("--pq-public-key")
                    .arg(hex::encode(signer));
                if required {
                    cmd.arg("--require-witness");
                }
                if name == "Python" {
                    cmd.arg("--openssl").arg(&openssl);
                }
                if let Some(anchor) = history {
                    cmd.arg("--anchor").arg(anchor);
                }
                if let Some(pin) = witnesses {
                    cmd.arg("--witness-pin").arg(pin);
                }
                let out = cmd.output().unwrap();
                let stdout = String::from_utf8(out.stdout).unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(exit),
                    "{name}: {stdout} {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                if verdict == "MALFORMED" {
                    let err = String::from_utf8_lossy(&out.stderr);
                    assert!(err.contains(detail), "{name}: {err}");
                    continue;
                }
                let last = stdout.lines().last().unwrap();
                assert_eq!(
                    last.split_whitespace().next(),
                    Some(verdict),
                    "{name}: {last}"
                );
                assert!(last.contains(detail), "{name}: {last}");
                let identity = format!("roster pin {}", roster_pin_id(2, &roster));
                assert!(stdout.contains(&identity), "{name}: {stdout}");
                if proof && history.is_some() {
                    assert!(last.contains(&format!("signer {}", hex::encode(origin_id))));
                    assert!(last.contains(&format!("anchor size 2 root {anchor_root}")));
                    if witnesses.is_some() {
                        assert!(last.contains(&identity));
                    } else {
                        assert!(last.contains("witness unanchored"));
                    }
                } else {
                    assert!(last.contains("witness satisfied"));
                }
            }
        }
    }
}
