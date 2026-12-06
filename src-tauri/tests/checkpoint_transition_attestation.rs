//! ADR-0031 §2 conformance: every own-checkpoint carries a BJJ-signed
//! `TransitionAttestation` binding `original_root → snapshot_root over
//! snapshot_size`, verifiable offline against PR1's `olympus_crypto::
//! persist_message`.
//!
//! This is the test that ties PR2 (the checkpoint producer) back to PR1's
//! golden signing message: it never re-derives the digest from the producer's
//! private helper — it recomputes it independently from the public
//! `olympus_crypto` primitive plus the documented "reduce mod l" recipe, then
//! checks the persisted signature verifies under the authority pubkey.
//!
//! Database: boots an embedded Postgres (pg_embed, as CI does) by default, or
//! connects to `OLYMPUS_TEST_PG_URL` when set (a throwaway database).

#[path = "common/checkpoint_pq_key.rs"]
mod checkpoint_pq_key;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use sqlx::PgPool;

use olympus_tauri_lib::anchoring::own_checkpoint::build_and_persist;
use olympus_tauri_lib::zk::proof::parse_fr;
use olympus_tauri_lib::zk::witness::baby_jubjub::{
    verify_signature, BabyJubJubPubKey, BabyJubJubSignature, BABYJ_SUBGROUP_ORDER,
};

/// Independently recompute the `Fr` message scalar the producer signs:
/// `persist_message(original_root, snapshot_root, snapshot_size)` reduced mod l.
fn expected_signed_scalar(original_root: &[u8; 32], snapshot_root: &[u8; 32], size: i64) -> Fr {
    let att = olympus_crypto::TransitionAttestation {
        original_root: *original_root,
        snapshot_root: *snapshot_root,
        snapshot_size: size,
    };
    let digest = att.message();
    let l: BigUint = BABYJ_SUBGROUP_ORDER.parse().expect("static decimal");
    let reduced = BigUint::from_bytes_be(&digest) % l;
    Fr::from_le_bytes_mod_order(&reduced.to_bytes_le())
}

/// Insert a minimal but schema-valid ingest snapshot row that
/// `build_and_persist` will pick up as "the latest snapshot". `tag` must be a
/// single lowercase-hex nibble so the derived content/ledger hashes satisfy the
/// `^[0-9a-f]{64}$` CHECK constraints and stay unique per row.
async fn insert_snapshot(
    pool: &PgPool,
    tag: char,
    bjj_key: &[u8; 32],
    new_leaf: Fr,
    ts: &str,
) -> olympus_tauri_lib::zk::snapshot::LedgerSnapshot {
    assert!(tag.is_ascii_hexdigit() && !tag.is_ascii_uppercase());
    let content_hash: String = std::iter::repeat_n(tag, 64).collect();
    let ledger_entry_hash: String = std::iter::once('a')
        .chain(std::iter::repeat_n(tag, 63))
        .collect();
    let original_root_hex = olympus_tauri_lib::zk::chunk::fr_to_hex(new_leaf);
    let snapshot = olympus_tauri_lib::zk::snapshot::snapshot_new_record(
        bjj_key,
        &[],
        new_leaf,
        0,
        &content_hash,
        &original_root_hex,
        1_780_000_000,
    )
    .expect("build canonical snapshot");
    let path = serde_json::json!({
        "path_elements": snapshot.path_elements_hex.clone(),
        "path_indices": snapshot.path_indices.clone(),
    });
    let signature = serde_json::json!({
        "alg": "bjj-eddsa-poseidon",
        "r8x": snapshot.signature_r8x.clone(),
        "r8y": snapshot.signature_r8y.clone(),
        "s": snapshot.signature_s.clone(),
        // The producer signs the V2 (timestamped) digest; the stored
        // signed_at is what routes validate_canonical_snapshot to it.
        "signed_at": snapshot.signed_at_unix,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO ingest_records
            (proof_id, shard_id, record_type, record_id, version,
             content_hash, ledger_entry_hash,
             original_root, snapshot_root, snapshot_index, snapshot_size,
             snapshot_path, snapshot_sig, snapshot_committed, ts)
         VALUES ($1, 'files', 'file', $1, 1, $2, $3, $4, $5, 0, 1, $6, $7, TRUE, $8::timestamp)",
    )
    .bind(format!("proof-{tag}"))
    .bind(&content_hash)
    .bind(&ledger_entry_hash)
    .bind(&original_root_hex)
    .bind(&snapshot.snapshot_root)
    .bind(&path)
    .bind(&signature)
    .bind(ts)
    .execute(pool)
    .await
    .expect("insert snapshot row");
    snapshot
}

#[tokio::test]
async fn checkpoint_transition_attestation_is_signed_and_verifies() {
    let (pool, _pg) = open_pool().await;
    let pq_key = checkpoint_pq_key::checkpoint_signing_key();
    // Isolation: this test is the sole producer of checkpoints in its binary,
    // but TRUNCATE keeps it hermetic against any seeded rows.
    sqlx::query("TRUNCATE own_checkpoints, ingest_records, smt_leaves, smt_nodes CASCADE")
        .execute(&pool)
        .await
        .expect("clean slate");

    // ── BJJ key present → the four transition columns are written, and the
    //    signature verifies offline against persist_message reduced mod l. ──
    let bjj_key: [u8; 32] = {
        let mut k = [0u8; 32];
        k[0] = 0x07;
        k[31] = 0x2a;
        k
    };
    let pubkey = BabyJubJubPubKey::from_private(&bjj_key).expect("derive pubkey");

    let snapshot =
        insert_snapshot(&pool, 'b', &bjj_key, Fr::from(51u64), "2026-01-01 00:00:00").await;
    let record_key = olympus_crypto::record_key("file", "proof-b", 1);
    let leaf_key = olympus_crypto::smt::shard_record_key("files", &record_key);
    olympus_tauri_lib::smt::PersistentSmt::open_deferred(olympus_tauri_lib::smt::PgBackend::new(
        pool.clone(),
    ))
    .update(leaf_key, [0xbb; 32], "files", "test-parser", "v1", "none")
    .await
    .expect("write the matching parser SMT leaf");

    // proofs_dir = None → sign-only path (no Groth16), but the transition
    // attestation is still built + signed because a BJJ key is present.
    let row = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
        .await
        .expect("build_and_persist ok")
        .expect("a snapshot row exists");
    let pq = row.pq_signature.as_ref().expect("persisted PQ signature");
    assert_eq!(pq.signature_hex.len(), 2 * 29_792);
    let fetched = olympus_tauri_lib::anchoring::own_checkpoint::fetch_by_id(&pool, row.id)
        .await
        .unwrap()
        .unwrap();
    let fetched = fetched.pq_signature.expect("reloaded PQ signature");
    assert_eq!(fetched.key_id_hex, pq.key_id_hex);
    assert_eq!(fetched.signature_hex, pq.signature_hex);

    let previous_root_hex = row
        .transition_original_root
        .as_deref()
        .expect("previous root persisted");
    let previous_root: [u8; 32] = hex::decode(previous_root_hex).unwrap().try_into().unwrap();
    let snapshot_root: [u8; 32] = hex::decode(&snapshot.snapshot_root)
        .unwrap()
        .try_into()
        .unwrap();
    let verified_transition_message =
        olympus_tauri_lib::anchoring::own_checkpoint::verify_append_transition(
            previous_root_hex,
            row.transition_leaf
                .as_deref()
                .expect("appended leaf persisted"),
            row.transition_path.as_ref().expect("append path persisted"),
            &row.ledger_root,
            row.tree_size,
            &pubkey,
            (
                row.transition_sig_r8x.as_deref().expect("r8x persisted"),
                row.transition_sig_r8y.as_deref().expect("r8y persisted"),
                row.transition_sig_s.as_deref().expect("s persisted"),
            ),
        )
        .expect("persisted append witness must reconstruct both roots and verify");
    let mut wrong_path = row.transition_path.clone().expect("append path persisted");
    wrong_path["path_indices"][0] = serde_json::json!(1);
    let error = olympus_tauri_lib::anchoring::own_checkpoint::verify_append_transition(
        previous_root_hex,
        row.transition_leaf
            .as_deref()
            .expect("appended leaf persisted"),
        &wrong_path,
        &row.ledger_root,
        row.tree_size,
        &pubkey,
        (
            row.transition_sig_r8x.as_deref().expect("r8x persisted"),
            row.transition_sig_r8y.as_deref().expect("r8y persisted"),
            row.transition_sig_s.as_deref().expect("s persisted"),
        ),
    )
    .expect_err("changing one direction bit must fail the append index check");
    assert_eq!(
        error,
        "append transition path index does not match current_size - 1"
    );

    let r8x = row.transition_sig_r8x.expect("r8x present");
    let r8y = row.transition_sig_r8y.expect("r8y present");
    let s = row.transition_sig_s.expect("s present");

    let sig = BabyJubJubSignature {
        r8x: parse_fr(&r8x).expect("parse r8x"),
        r8y: parse_fr(&r8y).expect("parse r8y"),
        s: parse_fr(&s).expect("parse s"),
    };
    let msg = expected_signed_scalar(&previous_root, &snapshot_root, 1);
    assert_eq!(verified_transition_message, msg);
    assert!(
        verify_signature(&pubkey, &sig, msg),
        "persisted transition signature must verify against persist_message reduced mod l"
    );

    // Tamper sanity: the signature must NOT verify against a different transition.
    let wrong = expected_signed_scalar(&previous_root, &snapshot_root, 2);
    assert!(
        !verify_signature(&pubkey, &sig, wrong),
        "signature must be bound to the exact (roots, size) transition"
    );

    let repeated = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
        .await
        .expect("repeat build ok")
        .expect("same snapshot resolves to its durable checkpoint");
    assert_eq!(
        repeated.id, row.id,
        "emission timestamp must not create a duplicate checkpoint for unchanged state"
    );

    let (stored_path, stored_sig): (serde_json::Value, String) = sqlx::query_as(
        "SELECT snapshot_path, snapshot_sig FROM ingest_records WHERE shard_id = 'files'",
    )
    .fetch_one(&pool)
    .await
    .expect("load original witness fields");

    sqlx::query(
        "UPDATE ingest_records SET snapshot_root = repeat('0', 64) WHERE shard_id = 'files'",
    )
    .execute(&pool)
    .await
    .expect("tamper fixture root");
    let provenance_err = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
        .await
        .expect_err("mutable PostgreSQL witness fields must be rebuilt and rejected");
    assert!(provenance_err.contains("canonical ordered ledger leaves"));

    sqlx::query(
        "UPDATE ingest_records
            SET snapshot_root = $1,
                snapshot_path = '{\"path_elements\":[],\"path_indices\":[]}'::jsonb
          WHERE shard_id = 'files'",
    )
    .bind(&snapshot.snapshot_root)
    .execute(&pool)
    .await
    .expect("restore root and tamper fixture path");
    let provenance_err = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
        .await
        .expect_err("a forged snapshot path must be rejected");
    assert!(provenance_err.contains("canonical rebuilt append witness"));

    let mut forged_sig: serde_json::Value =
        serde_json::from_str(&stored_sig).expect("original signature is JSON");
    let zero_scalar = "0".repeat(64);
    assert_ne!(forged_sig["s"], zero_scalar);
    forged_sig["s"] = serde_json::Value::String(zero_scalar);
    sqlx::query(
        "UPDATE ingest_records SET snapshot_path = $1, snapshot_sig = $2 WHERE shard_id = 'files'",
    )
    .bind(&stored_path)
    .bind(forged_sig.to_string())
    .execute(&pool)
    .await
    .expect("restore path and tamper fixture signature");
    let provenance_err = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
        .await
        .expect_err("a forged snapshot signature must be rejected");
    assert!(provenance_err.contains("snapshot signature does not verify"));

    sqlx::query("UPDATE ingest_records SET snapshot_sig = $1 WHERE shard_id = 'files'")
        .bind(&stored_sig)
        .execute(&pool)
        .await
        .expect("restore signature after tamper cases");

    let err = build_and_persist(&pool, None, None, Some(&pq_key))
        .await
        .expect_err("checkpointing without a provenance-verification key must fail closed");
    assert!(err.contains("BJJ authority private key is required"));

    let missing_pq = build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), None)
        .await
        .expect_err("checkpoint production requires its persistent PQ key");
    assert!(missing_pq.contains("persisted SLH-DSA key"));

    sqlx::query("UPDATE own_checkpoints SET pq_signature = NULL WHERE id = $1")
        .bind(row.id)
        .execute(&pool)
        .await
        .expect("mark test row as historical");
    assert!(
        build_and_persist(&pool, Some(&bjj_key), Some(&pubkey), Some(&pq_key))
            .await
            .unwrap()
            .is_none(),
        "historical checkpoint must never be re-signed"
    );
}

/// The ingest writer and the checkpoint validator must select the *same*
/// canonical snapshot leaf set for a shard.
///
/// `api::ingest::files::snapshot::build_snapshot_in_tx` assigns
/// `snapshot_index` = the row count of its leaf query, and
/// `anchoring::own_checkpoint::validate_canonical_snapshot` rebuilds the tree
/// from its own leaf query and requires `snapshot_index == ordinal position`.
/// So any row the writer counts but the validator skips shifts every later
/// index up by one, and own-checkpoint production then halts for that shard
/// with "snapshot indices are not contiguous at position 0 (stored 1)" — with
/// no way to recover, because the stored indices are already wrong.
///
/// The writer used to filter on `original_root IS NOT NULL` alone while the
/// validator also required `snapshot_committed = TRUE AND snapshot_index IS NOT
/// NULL`. A row carrying an `original_root` but no committed snapshot is
/// exactly the divergence, and it is representable: every snapshot column is
/// nullable and migration `0038` only back-fills `snapshot_committed = TRUE`
/// `WHERE snapshot_root IS NOT NULL`.
///
/// Both statements below are copies of the production SQL. If you change either
/// production query, change it here — detecting that divergence is the point.
#[tokio::test]
async fn writer_and_validator_agree_on_the_canonical_leaf_set() {
    // A dedicated shard keeps this isolated from the checkpoint test above when
    // both run against one `OLYMPUS_TEST_PG_URL` database.
    const SHARD: &str = "leaf-set-invariant";
    let (pool, _pg) = open_pool().await;
    sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1")
        .bind(SHARD)
        .execute(&pool)
        .await
        .expect("clear shard");

    async fn insert(pool: &PgPool, tag: char, index: Option<i64>, committed: bool) {
        let content_hash: String = std::iter::repeat_n(tag, 64).collect();
        let ledger_entry_hash: String = std::iter::once('a')
            .chain(std::iter::repeat_n(tag, 63))
            .collect();
        let original_root: String = std::iter::repeat_n(tag, 64).collect();
        sqlx::query(
            "INSERT INTO ingest_records
                (proof_id, shard_id, record_type, record_id, version,
                 content_hash, ledger_entry_hash,
                 original_root, snapshot_index, snapshot_committed, ts)
             VALUES ($1, $2, 'file', $1, 1, $3, $4, $5, $6, $7,
                     '2026-01-01 00:00:00'::timestamp)",
        )
        // `proof_id` is the PRIMARY KEY on `ingest_records` (migration 0019) —
        // global, not scoped per shard_id. `checkpoint_transition_attestation_is_signed_and_verifies`
        // above inserts its own single-tag `proof-b` row in the `files` shard;
        // a bare `proof-{tag}` here collides with it on tag 'b' whenever both
        // `#[tokio::test]` functions run concurrently against one shared
        // `OLYMPUS_TEST_PG_URL` database (23505 on `ingest_records_pkey`).
        // Embedding `SHARD` makes every proof_id this helper writes unique
        // across the whole binary, not just within this test.
        .bind(format!("proof-{SHARD}-{tag}"))
        .bind(SHARD)
        .bind(&content_hash)
        .bind(&ledger_entry_hash)
        .bind(&original_root)
        .bind(index)
        .bind(committed)
        .execute(pool)
        .await
        .expect("insert ingest row");
    }

    // Two committed leaves with distinct roots, inserted in REVERSE index
    // order so physical/insertion order cannot masquerade as correct ordering:
    // only an `ORDER BY snapshot_index` actually produces c-then-a below.
    insert(&pool, 'a', Some(1), true).await;
    insert(&pool, 'c', Some(0), true).await;
    // … plus one row that carries an `original_root` but was never snapshotted.
    insert(&pool, 'b', None, false).await;

    // Leaf order is what the Merkle root is built from, so the two queries must
    // agree on the sequence, not merely the count.
    let expected_roots: Vec<String> = ['c', 'a']
        .into_iter()
        .map(|tag| std::iter::repeat_n(tag, 64).collect())
        .collect();

    // Copy of `api::ingest::files::snapshot::build_snapshot_in_tx`'s query.
    let writer: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT original_root FROM ingest_records \
         WHERE shard_id = $1 \
           AND snapshot_committed = TRUE \
           AND snapshot_index IS NOT NULL \
           AND original_root IS NOT NULL \
         ORDER BY snapshot_index ASC",
    )
    .bind(SHARD)
    .fetch_all(&pool)
    .await
    .expect("writer leaf query");

    // Copy of `anchoring::own_checkpoint::validate_canonical_snapshot`'s query.
    let validator: Vec<(i64, String)> = sqlx::query_as(
        "SELECT snapshot_index, original_root, record_type, record_id, version, content_hash
           FROM ingest_records
          WHERE shard_id = $1
            AND snapshot_committed = TRUE
            AND snapshot_index IS NOT NULL
            AND original_root IS NOT NULL
          ORDER BY snapshot_index ASC",
    )
    .bind(SHARD)
    .fetch_all(&pool)
    .await
    .expect("validator leaf query");

    let writer_roots: Vec<String> = writer.into_iter().flatten().collect();
    let validator_roots: Vec<String> = validator.iter().map(|(_, root)| root.clone()).collect();

    // Sequence equality, not just length: a divergent ORDER BY keeps the counts
    // equal while feeding the tree its leaves in the wrong order.
    assert_eq!(
        writer_roots, validator_roots,
        "writer and validator disagree on the canonical leaf set (sequence); \
         writer={writer_roots:?} validator={validator_roots:?}"
    );
    assert_eq!(
        writer_roots, expected_roots,
        "leaves must come back in snapshot_index order, not insertion order"
    );
    assert_eq!(
        writer_roots.len(),
        2,
        "the uncommitted row must be excluded from the canonical leaf set"
    );
    // The index the writer would hand the next record must be the position the
    // validator will demand for it.
    assert_eq!(
        writer_roots.len() as i64,
        validator.last().map_or(0, |(index, _)| index + 1),
        "next snapshot_index must continue the validator's contiguous run"
    );

    sqlx::query("DELETE FROM ingest_records WHERE shard_id = $1")
        .bind(SHARD)
        .execute(&pool)
        .await
        .expect("clean up shard");
}

// ── Embedded Postgres boot (same pattern as tests/smt_pg_backend.rs) ──────────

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
    let mut last_err = None;
    for _ in 0..5 {
        match try_boot_embedded().await {
            Ok(pair) => return pair,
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
