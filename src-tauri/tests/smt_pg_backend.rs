//! PgBackend ↔ reference-tree parity against the packed node-path schema
//! (migration 0043).
//!
//! This is the round-trip guardrail for the packed `smt_nodes(depth, path_bits)`
//! layout: it drives the production `PersistentSmt<PgBackend>` through real
//! Postgres and asserts its root and proofs are byte-identical to the in-memory
//! `olympus_crypto::smt::SparseMerkleTree` for the same leaves — exercising the
//! rewritten `put_nodes` / `get_nodes` / `load_hot` SQL and the pack/unpack
//! codec against the live schema. Because the path is pure addressing (never
//! hashed), any divergence here means the physical encoding broke.
//!
//! Database: boots an embedded Postgres (pg_embed, as CI does) by default, or
//! connects to `OLYMPUS_TEST_PG_URL` when set (a throwaway database — the test
//! TRUNCATEs the SMT tables).

use olympus_crypto::smt::{shard_record_key, verify_proof, Proof, SparseMerkleTree};
use olympus_tauri_lib::smt::{
    LeafRecord, LeafUpdate, NodeBackend, NodeRead, NodeWriteTransaction, PersistentSmt, PgBackend,
    WriteOnceViolation,
};
use sqlx::PgPool;
use std::time::Duration;

/// Clear `smt_leaves`, which migration 0083 makes write-once, for a test's
/// clean slate. The triggers are skipped only inside this statement's own
/// transaction (`session_replication_role = replica`, which needs the
/// superuser the fixture connects as); the backend under test runs with them.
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

const PARSER_ID: &str = "pgtest-parser";
const CPV: &str = "v1";
const MODEL_HASH: &str = "pgtest-model";

fn shard_id(i: u64) -> String {
    format!("pgtest-shard-{}", i % 4)
}

/// A deterministic leaf, keyed by the full shard-prefixed tree key (ADR-0005).
fn leaf_update(i: u64) -> LeafUpdate {
    let mut rec = [0u8; 32];
    rec[..8].copy_from_slice(&i.to_le_bytes());
    rec[31] = 0x5A;
    let mut value_hash = [0u8; 32];
    value_hash[0] = i as u8;
    value_hash[31] = 0xAB;
    LeafUpdate {
        key: shard_record_key(&shard_id(i), &rec),
        value_hash,
        shard_id: shard_id(i),
        parser_id: PARSER_ID.to_string(),
        canonical_parser_version: CPV.to_string(),
        model_hash: MODEL_HASH.to_string(),
    }
}

/// The same leaf applied to the in-memory reference tree.
fn apply_reference(tree: &mut SparseMerkleTree, u: &LeafUpdate) {
    tree.update(
        u.key,
        u.value_hash,
        &u.shard_id,
        &u.parser_id,
        &u.canonical_parser_version,
        &u.model_hash,
    );
}

/// Open a pool against either a provided throwaway DB (`OLYMPUS_TEST_PG_URL`) or
/// a freshly-booted embedded Postgres, with all migrations applied. The
/// returned `PgEmbed` (when present) MUST be kept alive for the test's duration.
async fn open_pool() -> (PgPool, Option<pg_embed::postgres::PgEmbed>) {
    if let Ok(url) = std::env::var("OLYMPUS_TEST_PG_URL") {
        let pool = PgPool::connect(&url)
            .await
            .expect("connect OLYMPUS_TEST_PG_URL");
        sqlx::migrate!("../migrations")
            .run(&pool)
            .await
            .expect("migrate provided db");
        return (pool, None);
    }

    // Picking an ephemeral port then handing it to pg_embed has a small
    // reserve-then-release race (another process could grab the freed port
    // before PG binds it). Retry the whole boot on a fresh port a few times so
    // a lost race can't flake the test under parallel CI.
    let mut last_err = None;
    for _ in 0..5 {
        match try_boot_embedded().await {
            Ok(pair) => return pair,
            Err(e) => last_err = Some(e),
        }
    }
    panic!("embedded postgres failed to boot after retries: {last_err:?}");
}

/// One attempt at booting an embedded Postgres on a freshly-picked ephemeral
/// port; returns `Err` (so the caller can retry on a new port) if the port was
/// stolen between reservation and `start_db`.
async fn try_boot_embedded() -> anyhow::Result<(PgPool, Option<pg_embed::postgres::PgEmbed>)> {
    use pg_embed::pg_enums::PgAuthMethod;
    use pg_embed::pg_fetch::{PgFetchSettings, PG_V15};
    use pg_embed::postgres::{PgEmbed, PgSettings};
    use std::time::Duration;

    // Reserve an ephemeral port, then let it go so pg_embed can bind it.
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let dir = std::env::temp_dir().join(format!("olympus-smt-pgtest-{port}")); // nosemgrep: rust.lang.security.temp-dir.temp-dir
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
    // Mirror the server/test harness: force loopback-only listen_addresses so
    // PG doesn't try ::1 first and hang on some platforms before start_db.
    {
        use std::io::Write;
        let conf = dir.join("postgresql.conf");
        let existing = std::fs::read_to_string(&conf).unwrap_or_default();
        if !existing.contains("listen_addresses = '127.0.0.1'") {
            let mut f = std::fs::OpenOptions::new().append(true).open(&conf)?;
            writeln!(f, "\nlisten_addresses = '127.0.0.1'\nport = {port}")?;
        }
    }
    // The likely failure point if the port was stolen — propagate as Err to retry.
    pg.start_db().await?;
    if !pg.database_exists("olympus").await? {
        pg.create_database("olympus").await?;
    }
    let pool = PgPool::connect(&pg.full_db_uri("olympus")).await?;
    sqlx::migrate!("../migrations").run(&pool).await?;
    Ok((pool, Some(pg)))
}

#[tokio::test]
async fn pg_backend_packed_paths_match_reference_tree() {
    let (pool, _pg) = open_pool().await;
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean slate");

    // ADR-0039: leaf and node stages share the SQL transaction. An explicit
    // rollback must publish neither table (the old backend wrote each through
    // an unrelated autocommit pool statement).
    let rollback_key = shard_record_key("rollback", &[0x44; 32]);
    let rollback_tx = PgBackend::new(pool.clone())
        .begin_write()
        .await
        .expect("begin rollback probe");
    rollback_tx
        .put_leaves(&[(
            rollback_key,
            LeafRecord {
                value_hash: [0x55; 32],
                shard_id: "rollback".into(),
                parser_id: PARSER_ID.into(),
                canonical_parser_version: CPV.into(),
                model_hash: MODEL_HASH.into(),
            },
        )])
        .await
        .expect("stage rollback leaf");
    rollback_tx
        .put_nodes(&[(vec![], [0x66; 32])])
        .await
        .expect("stage rollback root");
    rollback_tx.rollback().await.expect("rollback probe");
    let rows_after_rollback: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM smt_nodes) + (SELECT count(*) FROM smt_leaves)",
    )
    .fetch_one(&pool)
    .await
    .expect("count rollback rows");
    assert_eq!(rows_after_rollback, 0);

    // A stalled writer cannot retain a pool connection indefinitely. The
    // contender inherits only this transaction's five-second lock timeout.
    let lock_holder = PgBackend::new(pool.clone())
        .begin_write()
        .await
        .expect("acquire writer lock");
    let contender = tokio::time::timeout(
        Duration::from_secs(7),
        PgBackend::new(pool.clone()).begin_write(),
    )
    .await
    .expect("writer lock wait must be bounded by PostgreSQL lock_timeout");
    let lock_error = match contender {
        Ok(transaction) => {
            transaction.rollback().await.expect("rollback contender");
            panic!("contending writer unexpectedly acquired the lock");
        }
        Err(error) => error,
    };
    assert!(lock_error.to_string().contains("lock timeout"));
    lock_holder.rollback().await.expect("release writer lock");

    // Direct transaction access preserves the same full-record write-once
    // contract as PersistentSmt: identical recommits succeed, provenance
    // rewrites return the typed conflict and leave the original intact.
    let immutable_key = shard_record_key("immutable", &[0x77; 32]);
    let original = LeafRecord {
        value_hash: [0x88; 32],
        shard_id: "immutable".into(),
        parser_id: PARSER_ID.into(),
        canonical_parser_version: CPV.into(),
        model_hash: MODEL_HASH.into(),
    };
    let backend = PgBackend::new(pool.clone());
    let tx = backend.begin_write().await.expect("begin immutable insert");
    tx.put_leaves(&[(immutable_key, original.clone())])
        .await
        .expect("insert immutable leaf");
    tx.commit().await.expect("commit immutable leaf");
    let tx = backend
        .begin_write()
        .await
        .expect("begin identical recommit");
    tx.put_leaves(&[(immutable_key, original.clone())])
        .await
        .expect("identical recommit");
    tx.commit().await.expect("commit identical recommit");
    let mut conflict = original.clone();
    conflict.model_hash = "different-model".into();
    let tx = backend
        .begin_write()
        .await
        .expect("begin conflicting recommit");
    let error = tx
        .put_leaves(&[(immutable_key, conflict)])
        .await
        .expect_err("provenance rewrite must fail");
    assert!(error.downcast_ref::<WriteOnceViolation>().is_some());
    tx.rollback().await.expect("rollback conflicting recommit");
    assert_eq!(
        backend.get_leaves(&[immutable_key]).await.unwrap()[&immutable_key],
        original
    );
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean direct-write probe");

    // Build the same multi-shard leaf set two ways.
    let updates: Vec<LeafUpdate> = (0..64u64).map(leaf_update).collect();
    let mut reference = SparseMerkleTree::new();
    for u in &updates {
        apply_reference(&mut reference, u);
    }
    let reference_root = reference.root();

    let mut smt = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open");
    let pg_root = smt.update_batch(&updates).await.expect("update_batch");

    // 1. Root parity — the packed-stored tree must hash to the reference root.
    //    (put_nodes wrote (depth, path_bits) rows; this proves the encoding is
    //    physical-only.)
    assert_eq!(
        pg_root, reference_root,
        "PgBackend root must equal the in-memory reference root"
    );

    // 1b. Lazy deep-node storage (ADR-0022): these 64 leaves have distinct
    //     96-bit prefixes (uniform-ish keys), so every canopy is a singleton and
    //     the flush must persist NO internal node deeper than LAZY_DEPTH (96).
    let deep: i64 = sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE depth > 96")
        .fetch_one(&pool)
        .await
        .expect("count deep nodes");
    assert_eq!(deep, 0, "no smt_nodes row deeper than 96 may be persisted");

    // 2. load_hot — a fresh handle reloads the hot upper levels from the packed
    //    rows; it must reconstruct the identical root.
    let smt2 = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("reopen");
    assert_eq!(
        smt2.root().await.expect("root"),
        reference_root,
        "load_hot must rebuild the same root from packed rows"
    );

    // 3. get_nodes / proof round-trip — existence + non-existence proofs read
    //    siblings back through the packed schema and verify against the root,
    //    and match the reference tree's proofs byte-for-byte.
    let key = updates[7].key;
    let proof = smt2.prove(&key).await.expect("prove existence");
    assert!(matches!(proof, Proof::Existence(_)));
    assert!(verify_proof(&proof, &reference_root));
    assert_eq!(
        proof,
        reference.prove(&key),
        "existence proof must match reference"
    );

    let absent = shard_record_key("pgtest-shard-0", &[0xEE; 32]);
    let nproof = smt2.prove(&absent).await.expect("prove non-existence");
    assert!(matches!(nproof, Proof::NonExistence(_)));
    assert!(verify_proof(&nproof, &reference_root));
    assert_eq!(
        nproof,
        reference.prove(&absent),
        "non-existence proof must match reference"
    );
}

/// A canopy crammed past `CANOPY_RECOMPUTE_CAP` (1024) must, after the lazy
/// flush, keep its `depth > 96` nodes persisted — the read path falls back to
/// reading them rather than recomputing — and a reopened handle must still prove
/// against it byte-for-byte. Exercises the over-cap flush + fallback end-to-end
/// through real Postgres (the in-memory test covers the boundary crossing; this
/// one confirms the SQL persists/reads the deep rows).
#[tokio::test]
async fn pg_over_cap_canopy_persists_deep_nodes() {
    let (pool, _pg) = open_pool().await;
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean slate");

    // > cap leaves sharing a fixed 12-byte prefix (one shard + record[0..4]);
    // the counter lives in record bytes below LAZY_DEPTH so they all land in
    // one canopy and branch only deeper than 96.
    let hot = |i: u32| {
        let mut rec = [0u8; 32];
        rec[..4].fill(0x5C);
        rec[4..8].copy_from_slice(&i.to_be_bytes());
        LeafUpdate {
            key: shard_record_key("hot-shard", &rec),
            value_hash: {
                let mut v = [0u8; 32];
                v[..4].copy_from_slice(&i.to_le_bytes());
                v[31] = 0xAB;
                v
            },
            shard_id: "hot-shard".to_string(),
            parser_id: PARSER_ID.to_string(),
            canonical_parser_version: CPV.to_string(),
            model_hash: MODEL_HASH.to_string(),
        }
    };
    let n = 1024u32 + 30; // strictly over the cap
    let updates: Vec<LeafUpdate> = (0..n).map(hot).collect();

    let mut reference = SparseMerkleTree::new();
    for u in &updates {
        apply_reference(&mut reference, u);
    }
    let reference_root = reference.root();

    let mut smt = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open");
    let root = smt.update_batch(&updates).await.expect("update_batch");
    assert_eq!(root, reference_root, "over-cap root must match reference");

    // The deep region for this hot canopy MUST be persisted (fallback needs it).
    let deep: i64 = sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE depth > 96")
        .fetch_one(&pool)
        .await
        .expect("count deep nodes");
    assert!(
        deep > 0,
        "over-cap canopy must persist deep nodes; got {deep}"
    );

    // Reopen (cold cache) and prove a leaf inside the hot canopy: the proof is
    // built from the persisted deep rows via the over-cap fallback, not recompute.
    let smt2 = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("reopen");
    assert_eq!(smt2.root().await.expect("root"), reference_root);
    let key = updates[(n / 2) as usize].key;
    let proof = smt2.prove(&key).await.expect("prove");
    assert!(matches!(proof, Proof::Existence(_)));
    assert!(verify_proof(&proof, &reference_root));
    assert_eq!(
        proof,
        reference.prove(&key),
        "over-cap proof must match reference"
    );
}

/// End-to-end **two-batch cap crossing** through real Postgres: a canopy that is
/// under-cap at one flush (deep nodes dropped) then grows over the cap at a
/// later flush must, at the crossing, materialise the deep region for the
/// *whole* canopy — including the leaves committed in the first batch, whose
/// deep paths were not dirty in the second. A partial re-persist (only the
/// second batch's paths) would leave the first batch's leaves reading
/// empty-subtree hashes → wrong proofs. (The in-memory test covers the logic;
/// this pins it against the live `smt_nodes` SQL flush.)
#[tokio::test]
async fn pg_canopy_crossing_cap_persists_whole_deep_subtree() {
    let (pool, _pg) = open_pool().await;
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean slate");

    // One canopy (fixed 12-byte prefix); counter below LAZY_DEPTH.
    let hot = |i: u32| {
        let mut rec = [0u8; 32];
        rec[..4].fill(0x77);
        rec[4..8].copy_from_slice(&i.to_be_bytes());
        LeafUpdate {
            key: shard_record_key("cross-shard", &rec),
            value_hash: {
                let mut v = [0u8; 32];
                v[..4].copy_from_slice(&i.to_le_bytes());
                v[31] = 0xCD;
                v
            },
            shard_id: "cross-shard".to_string(),
            parser_id: PARSER_ID.to_string(),
            canonical_parser_version: CPV.to_string(),
            model_hash: MODEL_HASH.to_string(),
        }
    };

    let mut smt = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("open");

    // Batch 1: 500 leaves — under cap → deep nodes dropped.
    let batch1: Vec<LeafUpdate> = (0..500u32).map(hot).collect();
    smt.update_batch(&batch1).await.expect("batch1");
    let deep1: i64 = sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE depth > 96")
        .fetch_one(&pool)
        .await
        .expect("count deep after batch1");
    assert_eq!(deep1, 0, "under-cap batch must persist no deep nodes");

    // Batch 2: +600 leaves → 1100 total, strictly over the cap. The crossing
    // flush must materialise the canopy's whole deep subtree.
    let batch2: Vec<LeafUpdate> = (500..1100u32).map(hot).collect();
    let root = smt.update_batch(&batch2).await.expect("batch2");
    let deep2: i64 = sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE depth > 96")
        .fetch_one(&pool)
        .await
        .expect("count deep after batch2");
    assert!(
        deep2 > 0,
        "crossing the cap must persist deep nodes; got {deep2}"
    );

    // Reference over all 1100 leaves.
    let mut reference = SparseMerkleTree::new();
    for u in batch1.iter().chain(batch2.iter()) {
        apply_reference(&mut reference, u);
    }
    assert_eq!(
        root,
        reference.root(),
        "post-crossing root must match reference"
    );

    // Reopen (cold cache) → proofs come from the persisted deep rows via the
    // over-cap fallback. Probe leaves from BOTH batches; a partial re-persist
    // would corrupt the first batch's proofs specifically.
    let smt2 = PersistentSmt::open(PgBackend::new(pool.clone()))
        .await
        .expect("reopen");
    for i in [0u32, 1, 250, 499, 500, 800, 1099] {
        let key = hot(i).key;
        let proof = smt2.prove(&key).await.expect("prove");
        assert!(matches!(proof, Proof::Existence(_)), "leaf {i} must exist");
        assert!(verify_proof(&proof, &reference.root()));
        assert_eq!(
            proof,
            reference.prove(&key),
            "crossing proof must match reference for i={i}"
        );
    }
}

/// Migration `0044` SQL: deep rows (`depth > 72`) are pruned for under-cap
/// canopies but kept for over-cap ones. Drive the exact DELETE against raw rows
/// (no tree recompute) so the over-cap exception is verified directly.
#[tokio::test]
async fn pg_migration_0044_prunes_under_cap_keeps_over_cap() {
    let (pool, _pg) = open_pool().await;
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean slate");

    // Two canopies distinguished by their first 9 bytes (byte 8 = record[0]).
    let under_pfx = [0x10u8; 9]; // 1 leaf  → under cap
    let over_pfx = [0x20u8; 9]; // 1025 leaves → over cap

    // Insert leaves: 1 under-cap, 1025 over-cap. Only `key` matters for 0044.
    let leaf_key = |pfx: &[u8; 9], i: u32| {
        let mut k = [0u8; 32];
        k[..9].copy_from_slice(pfx);
        k[9..13].copy_from_slice(&i.to_be_bytes());
        k
    };
    let mut tx = pool.begin().await.expect("tx");
    for (pfx, count) in [(&under_pfx, 1u32), (&over_pfx, 1025u32)] {
        for i in 0..count {
            let k = leaf_key(pfx, i);
            sqlx::query(
                "INSERT INTO smt_leaves (key, value_hash, shard_id, parser_id, \
                 canonical_parser_version, model_hash) VALUES ($1,$2,$3,$4,$5,$6)",
            )
            .bind(k.to_vec())
            .bind(vec![0u8; 32])
            .bind("mig-shard")
            .bind(PARSER_ID)
            .bind(CPV)
            .bind(MODEL_HASH)
            .execute(&mut *tx)
            .await
            .expect("insert leaf");
        }
    }
    // A deep node (depth 80 = 10 bytes) for each canopy: first 9 bytes = canopy.
    for pfx in [&under_pfx, &over_pfx] {
        let mut path_bits = vec![0u8; 10];
        path_bits[..9].copy_from_slice(pfx);
        sqlx::query("INSERT INTO smt_nodes (depth, path_bits, hash) VALUES (80, $1, $2)")
            .bind(path_bits)
            .bind(vec![0u8; 32])
            .execute(&mut *tx)
            .await
            .expect("insert deep node");
    }
    tx.commit().await.expect("commit");

    // Run the migration's DELETE (mirrors 0044_smt_prune_lazy_deep_nodes.sql).
    sqlx::query(
        "DELETE FROM smt_nodes n WHERE n.depth > 72 AND ( \
           SELECT count(*) FROM smt_leaves l \
           WHERE substr(l.key, 1, 9) = substr(n.path_bits, 1, 9) ) <= 1024",
    )
    .execute(&pool)
    .await
    .expect("run 0044 delete");

    let under_kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE substr(path_bits,1,9) = $1")
            .bind(under_pfx.to_vec())
            .fetch_one(&pool)
            .await
            .expect("count under");
    let over_kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM smt_nodes WHERE substr(path_bits,1,9) = $1")
            .bind(over_pfx.to_vec())
            .fetch_one(&pool)
            .await
            .expect("count over");
    assert_eq!(under_kept, 0, "under-cap canopy's deep node must be pruned");
    assert_eq!(over_kept, 1, "over-cap canopy's deep node must be kept");
}

/// Migration `0086` (LAZY_DEPTH 72 -> 96) refuses a database that still holds
/// SMT rows, because a tree stored under the old depth lacks its nodes at
/// depths 73..96 and would read them as empty subtrees. On an empty SMT it does
/// nothing. Run its SQL directly after the full migration set (the migrator
/// already applied it to this fresh database).
#[tokio::test]
async fn pg_migration_0086_refuses_a_tree_stored_under_the_old_depth() {
    const MIGRATION_0086: &str = include_str!("../../migrations/0086_smt_lazy_depth_96.sql");
    let (pool, _pg) = open_pool().await;
    bypass_ledger_triggers!(&pool, sqlx::query("TRUNCATE smt_nodes, smt_leaves"))
        .expect("clean slate");
    sqlx::raw_sql(MIGRATION_0086)
        .execute(&pool)
        .await
        .expect("an empty SMT passes 0086");

    sqlx::query(
        "INSERT INTO smt_leaves (key, value_hash, shard_id, parser_id, \
         canonical_parser_version, model_hash) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(vec![0x42u8; 32])
    .bind(vec![0u8; 32])
    .bind("old-layout-shard")
    .bind(PARSER_ID)
    .bind(CPV)
    .bind(MODEL_HASH)
    .execute(&pool)
    .await
    .expect("insert a leaf written under the old layout");
    let error = sqlx::raw_sql(MIGRATION_0086)
        .execute(&pool)
        .await
        .expect_err("a stored tree must stop the migration");
    assert!(
        error.to_string().contains("retired 72-bit canopy depth"),
        "{error}"
    );
}
