//! Audit A1-03: federation equivocation detection must not be bypassable.
//!
//! Two problems were fixed:
//!   (a) TOCTOU — detection and store ran in *separate* committed
//!       transactions with no per-peer lock, so two concurrent conflicting
//!       pushes each detected-before-the-other-stored and both landed
//!       `equivocation_detected = false`. The fix runs detection + store in
//!       one transaction gated by a per-peer `pg_advisory_xact_lock`.
//!   (b) Narrow detection — conflicts were keyed only on
//!       `checkpoint_timestamp`, so two different roots at the same ledger
//!       height (`tree_size`) but different timestamps escaped detection.
//!       Detection is now `different ledger_root AND (same timestamp OR same
//!       tree_size)`.
//!
//! These tests drive the DB layer (`equivocation::check_and_flag` +
//! `checkpoint::store_peer_checkpoint`) directly, in the same
//! transaction-and-order `verify::verify_and_store` uses — that is where the
//! bug lived. They deliberately do NOT sign the checkpoints (the signature
//! gate is covered by the unit tests in `verify.rs`, against the shared
//! signed vector); the point here is the detect+store interaction against
//! live Postgres. Since wire v5/v6 the signer's identity is its checkpoint
//! SLH-DSA key ID.
//!
//! Database: boots an embedded Postgres (pg_embed, as CI does) by default, or
//! connects to `OLYMPUS_TEST_PG_URL` when set (a throwaway database).
//!
//! Since ADR-0048 step 4 (PR 8b) this target also covers the SLH-DSA
//! checkpoint-quorum storage (`quorum::checkpoint::*_v3`, migration 0071) and
//! the co-sign endpoint's independent-verification gate
//! (`checkpoint_cosign::requester_verified_checkpoint`), which reads the rows
//! this receive path stores. They share the harness and the CI job.
//!
//! The required-mode witness tests near the end (issue #2183) are the one
//! exception to "unsigned": witness satisfaction is a signature check, so
//! they sign real checkpoint-v6 statements and `OLY:CHECKPOINT:QUORUM:V3`
//! approvals and drive the full `verify::verify_and_store` and
//! `verify::promote_with_fetched_proof` paths.
//!
//! Gated on the `federation` feature: the code under test
//! (`olympus_tauri_lib::federation`) is only compiled with it. Run via
//! `cargo test -p olympus-desktop --features federation --test federation_equivocation`.
#![cfg(feature = "federation")]

use sqlx::PgPool;
use uuid::Uuid;

use olympus_tauri_lib::anchoring::checkpoint_pq::CheckpointPqWire;
use olympus_tauri_lib::federation::checkpoint::{store_peer_checkpoint, PeerCheckpoint};
use olympus_tauri_lib::federation::equivocation::check_and_flag;
use olympus_tauri_lib::federation::verify::{
    latest_accepted_anchor, pending_witness_groups, promote_after_anchor_set,
    quarantined_pending_witness,
};

#[derive(Debug)]
struct TestPeer {
    id: Uuid,
    key_id_hex: String,
}

/// Insert a peer row with a fresh per-test identity. The integration suite
/// may share one externally supplied PostgreSQL database while nextest runs
/// test cases in parallel, so a process-global identity would collide with
/// the active-identity uniqueness constraints.
async fn insert_peer(pool: &PgPool) -> TestPeer {
    let id = Uuid::new_v4();
    insert_peer_with_key_id(pool, id, placeholder_key_id(id)).await
}

/// A well-formed key ID unique to `id`. No real key hashes to it: these tests
/// never verify a signature.
fn placeholder_key_id(id: Uuid) -> String {
    format!("{:032x}{:032x}", id.as_u128(), !id.as_u128())
}

async fn insert_peer_with_key_id(pool: &PgPool, id: Uuid, key_id_hex: String) -> TestPeer {
    sqlx::query(
        "INSERT INTO peer_nodes
             (id, name, onion_address, pq_public_key_hex, pq_key_id_hex)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(format!("peer-{id}"))
    .bind(format!("{}.onion", &id.simple().to_string()[..16]))
    .bind(key_id_hex.repeat(2))
    .bind(&key_id_hex)
    .execute(pool)
    .await
    .expect("insert peer");
    TestPeer { id, key_id_hex }
}

#[test]
fn placeholder_identities_are_distinct_between_tests() {
    let first = placeholder_key_id(Uuid::from_u128(1));
    let second = placeholder_key_id(Uuid::from_u128(2));
    assert_ne!(first, second);
    assert_eq!(first.len(), 64);
}

#[tokio::test]
async fn inserted_test_peers_use_distinct_active_identities() {
    let (pool, _pg) = open_pool().await;
    let first = insert_peer(&pool).await;
    let second = insert_peer(&pool).await;

    assert_ne!(first.id, second.id);
    assert_ne!(
        first.key_id_hex, second.key_id_hex,
        "parallel integration tests must not reuse one active signing identity"
    );
}

/// A 64-hex snapshot root for a small test number.
fn root(n: u64) -> String {
    format!("{n:064x}")
}

/// A minimal wire-v7 checkpoint signed (in name only) by `peer`. Only the
/// fields the DB layer reads are meaningful here.
fn checkpoint(peer: &TestPeer, root_n: u64, tree_size: u64, ts: u64) -> PeerCheckpoint {
    PeerCheckpoint {
        wire_version: PeerCheckpoint::current_version(),
        shard_id: "files".to_owned(),
        snapshot_root_hex: root(root_n),
        tree_size,
        signed_at_unix: ts,
        prior_root_hex: root(0),
        blake3_smt_root_hex: "03".repeat(32),
        appended_leaf_hex: "04".repeat(32),
        append_path: serde_json::json!({
            "path_elements": vec!["05".repeat(32); 20],
            "path_indices": vec![0; 20],
        }),
        pq_signature: CheckpointPqWire {
            key_id_hex: peer.key_id_hex.clone(),
            signature_hex: "02".repeat(29_792),
        },
        consistency: None,
        witness: None,
    }
}

/// Run the DB half of `verify_and_store` for one checkpoint: take the
/// per-signer advisory lock, detect, then store — all in one transaction,
/// exactly as the production path does. Returns whether equivocation was
/// detected.
async fn detect_and_store(pool: &PgPool, peer: &TestPeer, cp: &PeerCheckpoint) -> bool {
    detect_and_store_with_id(pool, peer, cp).await.0
}

/// [`detect_and_store`], also returning the row id `store_peer_checkpoint`
/// reported (what the receive API hands back to the sender).
async fn detect_and_store_with_id(
    pool: &PgPool,
    peer: &TestPeer,
    cp: &PeerCheckpoint,
) -> (bool, Uuid) {
    let mut tx = pool.begin().await.expect("begin tx");
    let lock_key = format!("checkpoint-signer-v6:{}:{}", peer.key_id_hex, cp.shard_id);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_key)
        .execute(&mut *tx)
        .await
        .expect("advisory lock");
    let equivocated = check_and_flag(&mut tx, cp).await.expect("check_and_flag");
    let status = if equivocated {
        "proven_equivocation"
    } else {
        "quarantined_unanchored"
    };
    let id = store_peer_checkpoint(&mut tx, peer.id, cp, true, equivocated, status, None, None)
        .await
        .expect("store");
    tx.commit().await.expect("commit");
    (equivocated, id)
}

async fn detected_count(pool: &PgPool, peer_id: Uuid) -> i64 {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM peer_checkpoints
         WHERE peer_id = $1 AND equivocation_detected = true",
    )
    .bind(peer_id)
    .fetch_one(pool)
    .await
    .expect("count");
    n
}

async fn detected_identity_count(pool: &PgPool, key_id_hex: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM peer_checkpoints
         WHERE signer_key_id_hex = $1
           AND equivocation_detected = true",
    )
    .bind(key_id_hex)
    .fetch_one(pool)
    .await
    .expect("count identity evidence");
    n
}

#[tokio::test]
async fn same_timestamp_different_root_is_flagged() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // First root at ts=1700000000 — no prior conflict, not flagged.
    let detected_a = detect_and_store(&pool, &peer, &checkpoint(&peer, 11, 5, 1_700_000_000)).await;
    assert!(!detected_a, "first checkpoint must not be flagged");

    // Second root at the SAME timestamp but DIFFERENT root + DIFFERENT height
    // (height differs so this can ONLY match on timestamp). Must be flagged.
    let detected_b = detect_and_store(&pool, &peer, &checkpoint(&peer, 22, 6, 1_700_000_000)).await;
    assert!(
        detected_b,
        "conflicting root at the same timestamp must be flagged (audit A1-03)"
    );

    // Both the prior row AND the incoming row are flagged — not silently
    // stored. The pre-fix bug left both `equivocation_detected = false`.
    assert_eq!(
        detected_count(&pool, peer.id).await,
        2,
        "both conflicting checkpoints must be flagged, not silently stored"
    );
}

/// CodeRabbit on #2096: the v6 signature also covers `prior_root` and the
/// BLAKE3 SMT root, so a second signed checkpoint that repeats the snapshot
/// root, size and time but changes either of those is a different statement.
/// It must be stored as evidence and flagged, not swallowed as a replay (the
/// statement index used to omit both fields, so the INSERT would collide).
#[tokio::test]
async fn same_snapshot_root_with_a_different_smt_or_prior_root_is_flagged() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    let first = checkpoint(&peer, 11, 5, 1_700_000_000);
    let (flagged, first_id) = detect_and_store_with_id(&pool, &peer, &first).await;
    assert!(!flagged);

    let mut other_smt = first.clone();
    other_smt.blake3_smt_root_hex = "06".repeat(32);
    let (flagged, smt_id) = detect_and_store_with_id(&pool, &peer, &other_smt).await;
    assert!(
        flagged,
        "a different signed SMT root under the same snapshot root must be flagged"
    );

    let mut other_prior = first.clone();
    other_prior.prior_root_hex = root(99);
    let (flagged, prior_id) = detect_and_store_with_id(&pool, &peer, &other_prior).await;
    assert!(
        flagged,
        "a different signed prior root under the same snapshot root must be flagged"
    );

    // Each statement reports its own row, never the first one's.
    assert_ne!(
        smt_id, first_id,
        "SMT-root variant returned the first row's id"
    );
    assert_ne!(
        prior_id, first_id,
        "prior-root variant returned the first row's id"
    );
    assert_ne!(prior_id, smt_id, "the two variants returned the same id");
    let (smt_root,): (String,) =
        sqlx::query_as("SELECT blake3_smt_root FROM peer_checkpoints WHERE id = $1")
            .bind(smt_id)
            .fetch_one(&pool)
            .await
            .expect("load SMT-root variant");
    assert_eq!(smt_root, other_smt.blake3_smt_root_hex);

    assert_eq!(
        detected_count(&pool, peer.id).await,
        3,
        "all three statements must be stored and flagged"
    );
}

#[tokio::test]
async fn same_height_different_timestamp_is_flagged() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // First root at tree_size=42, ts=1700000100.
    let detected_a =
        detect_and_store(&pool, &peer, &checkpoint(&peer, 101, 42, 1_700_000_100)).await;
    assert!(!detected_a, "first checkpoint must not be flagged");

    // Different root at the SAME height (tree_size=42) but a DIFFERENT
    // timestamp. Under the old timestamp-only rule this escaped detection;
    // the broadened rule (audit A1-03(b)) flags it on the height match.
    let detected_b =
        detect_and_store(&pool, &peer, &checkpoint(&peer, 102, 42, 1_700_000_999)).await;
    assert!(
        detected_b,
        "conflicting root at the same height (different timestamp) must be flagged (audit A1-03(b))"
    );
    assert_eq!(
        detected_count(&pool, peer.id).await,
        2,
        "both same-height conflicting checkpoints must be flagged"
    );
}

#[tokio::test]
async fn already_flagged_conflict_still_flags_continued_equivocation() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // Two conflicting roots at the same timestamp → equivocation flagged.
    detect_and_store(&pool, &peer, &checkpoint(&peer, 201, 7, 1_700_001_000)).await;
    assert!(detect_and_store(&pool, &peer, &checkpoint(&peer, 202, 8, 1_700_001_000)).await);

    // A THIRD distinct root at the same (already-flagged) timestamp. The old
    // code filtered `AND equivocation_detected = false` in the detection
    // SELECT, so continued equivocation at a flagged timestamp was recorded
    // silently (returned false). The fix removed that filter, so it must
    // still report detected.
    let detected_third =
        detect_and_store(&pool, &peer, &checkpoint(&peer, 203, 9, 1_700_001_000)).await;
    assert!(
        detected_third,
        "continued equivocation at an already-flagged timestamp must still be detected (audit A1-03(b))"
    );
    assert_eq!(
        detected_count(&pool, peer.id).await,
        3,
        "all three conflicting checkpoints must be flagged"
    );
}

#[tokio::test]
async fn identical_recommit_is_not_equivocation() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // Same root, same timestamp, same height committed twice: the dedup
    // UNIQUE index makes the second INSERT a no-op, and detection must NOT
    // fire (same ledger_root => no conflict).
    let cp = checkpoint(&peer, 255, 3, 1_700_002_000);
    assert!(!detect_and_store(&pool, &peer, &cp).await);
    assert!(
        !detect_and_store(&pool, &peer, &cp).await,
        "an identical re-commit must not be treated as equivocation"
    );
    assert_eq!(
        detected_count(&pool, peer.id).await,
        0,
        "identical re-commit must leave nothing flagged"
    );
}

#[tokio::test]
async fn unverified_prior_conflict_does_not_trigger_equivocation() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;
    let prior = checkpoint(&peer, 301, 12, 1_700_003_000);

    let mut tx = pool.begin().await.expect("begin prior tx");
    store_peer_checkpoint(
        &mut tx,
        peer.id,
        &prior,
        false,
        false,
        "quarantined_unanchored",
        None,
        None,
    )
    .await
    .expect("store unverified prior evidence");
    tx.commit().await.expect("commit prior evidence");

    let incoming = checkpoint(&peer, 302, 12, 1_700_003_001);
    let mut tx = pool.begin().await.expect("begin detection tx");
    let detected = check_and_flag(&mut tx, &incoming)
        .await
        .expect("check unverified prior evidence");
    tx.rollback().await.expect("rollback detection tx");

    assert!(
        !detected,
        "an unverified prior checkpoint must not establish equivocation"
    );
    assert_eq!(detected_count(&pool, peer.id).await, 0);
}

#[tokio::test]
async fn replacement_peer_uuid_cannot_bypass_identity_equivocation_or_erase_evidence() {
    let (pool, _pg) = open_pool().await;
    let original_peer = insert_peer(&pool).await;
    assert!(
        !detect_and_store(
            &pool,
            &original_peer,
            &checkpoint(&original_peer, 101, 77, 1_700_003_000)
        )
        .await
    );

    // M-15: removal retires the endpoint but keeps its row and checkpoint.
    sqlx::query(
        "UPDATE peer_nodes
            SET trust_status = 'removed', removed_at = NOW()
          WHERE id = $1",
    )
    .bind(original_peer.id)
    .execute(&pool)
    .await
    .expect("soft-remove original peer");

    // H-12: a replacement delivery UUID may reuse the same signing key, but
    // its checkpoints are still compared with the original UUID's rows.
    let replacement_peer =
        insert_peer_with_key_id(&pool, Uuid::new_v4(), original_peer.key_id_hex.clone()).await;
    assert_ne!(original_peer.id, replacement_peer.id);
    assert!(
        detect_and_store(
            &pool,
            &replacement_peer,
            &checkpoint(&replacement_peer, 202, 77, 1_700_003_999)
        )
        .await
    );
    assert_eq!(
        detected_identity_count(&pool, &original_peer.key_id_hex).await,
        2,
        "both UUID aliases must carry the same cryptographic equivocation evidence"
    );

    // The FK is RESTRICT, so even a direct hard-delete cannot cascade away the
    // signed history retained for the removed endpoint.
    let hard_delete = sqlx::query("DELETE FROM peer_nodes WHERE id = $1")
        .bind(original_peer.id)
        .execute(&pool)
        .await;
    assert!(
        hard_delete.is_err(),
        "peer checkpoint evidence must prevent a destructive hard-delete"
    );
}

#[tokio::test]
async fn database_refuses_a_v5_row_whose_signature_names_another_key() {
    // Migration 0075's wire-v6 branch: the stored signer must be the key the
    // signature names, and every signed field must be present.
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;
    let cp = checkpoint(&peer, 401, 4, 1_700_004_000);

    let mut other_key = serde_json::to_value(&cp.pq_signature).unwrap();
    other_key["key_id_hex"] = serde_json::json!("ab".repeat(32));
    for (name, signature, prior_root) in [
        ("signature names another key", other_key, Some(root(0))),
        (
            "prior root missing",
            serde_json::to_value(&cp.pq_signature).unwrap(),
            None,
        ),
    ] {
        let err = sqlx::query(
            "INSERT INTO peer_checkpoints
                 (peer_id, wire_version, checkpoint_scope, shard_id, signer_key_id_hex,
                  ledger_root, prior_root, blake3_smt_root, tree_size,
                  checkpoint_timestamp, pq_signature, append_transition, verified)
             VALUES ($1, 6, 'shard', 'files', $2, $3, $4, $5, 4, 1700004000, $6, $7, true)",
        )
        .bind(peer.id)
        .bind(&peer.key_id_hex)
        .bind(&cp.snapshot_root_hex)
        .bind(prior_root)
        .bind(&cp.blake3_smt_root_hex)
        .bind(signature)
        .bind(serde_json::json!({
            "appended_leaf_hex": cp.appended_leaf_hex,
            "path": cp.append_path,
        }))
        .execute(&pool)
        .await
        .expect_err(name);
        assert_eq!(
            err.as_database_error().and_then(|e| e.constraint()),
            Some("peer_checkpoints_current_identity_check"),
            "{name}: {err}"
        );
    }
}

#[tokio::test]
async fn flagged_rows_never_anchor_and_below_anchor_rows_are_quarantined() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // Pinned anchor at size 9, then a same-size fork at size 10: both
    // size-10 rows are proven, and neither becomes the anchor.
    assert!(!detect_and_store(&pool, &peer, &checkpoint(&peer, 11, 9, 1_700_200_000)).await);
    olympus_tauri_lib::anchoring::anchor_store::set_anchor(
        &pool,
        &peer.key_id_hex,
        "files",
        9,
        &root(11),
        "pin",
        "test",
        None,
    )
    .await
    .expect("pin anchor");
    assert!(!detect_and_store(&pool, &peer, &checkpoint(&peer, 12, 10, 1_700_200_100)).await);
    assert!(detect_and_store(&pool, &peer, &checkpoint(&peer, 13, 10, 1_700_200_200)).await);
    let mut conn = pool.acquire().await.expect("anchor conn");
    assert_eq!(
        latest_accepted_anchor(&mut conn, &peer.key_id_hex, "files")
            .await
            .expect("anchor lookup"),
        Some((9, root(11))),
        "flagged fork rows must not anchor; the size-9 row remains the anchor"
    );
    drop(conn);

    // Authenticated below-anchor evidence is verified but quarantined:
    // it cannot advance the anchor or pass the co-sign gate.
    let below = checkpoint(&peer, 14, 8, 1_700_200_300);
    let mut tx = pool.begin().await.expect("below tx");
    store_peer_checkpoint(
        &mut tx,
        peer.id,
        &below,
        true,
        true,
        "quarantined_suspicious",
        None,
        None,
    )
    .await
    .expect("store quarantined below-anchor evidence");
    tx.commit().await.expect("commit below");
    let mut conn = pool.acquire().await.expect("anchor conn");
    assert_eq!(
        latest_accepted_anchor(&mut conn, &peer.key_id_hex, "files")
            .await
            .expect("anchor lookup"),
        Some((9, root(11)))
    );
    drop(conn);
    // The gate finds the verified row and reports its quarantined
    // status, which `checkpoint_cosign` refuses with 409; `None` would
    // mean the verified evidence had been lost.
    assert_eq!(
        requester_verified_checkpoint(&pool, &below).await.unwrap(),
        Some("quarantined_suspicious".to_owned()),
        "quarantined below-anchor evidence must not be co-signable"
    );
    let mut tx = pool.begin().await.expect("conflict tx");
    let same_height = checkpoint(&peer, 15, 8, 1_700_200_400);
    assert!(
        check_and_flag(&mut tx, &same_height).await.unwrap(),
        "quarantined, verified evidence must count in conflict detection"
    );
}

// ── SLH-DSA checkpoint quorum (ADR-0033 on ADR-0048 step 4) ──

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_tauri_lib::federation::checkpoint_cosign::requester_verified_checkpoint;
use olympus_tauri_lib::quorum::checkpoint::{
    load_checkpoint_quorum_approvals_v3, load_checkpoint_quorum_pin_v3, pin_checkpoint_quorum_v3,
    store_checkpoint_quorum_approvals_v3,
};

/// A minimal own-checkpoint row for the quorum tables' foreign key. Format 1
/// has no shape requirements beyond the NOT NULL columns; the quorum storage
/// does not read the row.
async fn insert_own_checkpoint(pool: &PgPool) -> Uuid {
    let (id,): (Uuid,) = sqlx::query_as(
        "INSERT INTO own_checkpoints
             (ledger_root, tree_size, checkpoint_timestamp, anchor_hash, format_version)
         VALUES ('1', 1, 1700000000, $1, 1)
         RETURNING id",
    )
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .fetch_one(pool)
    .await
    .expect("insert own checkpoint");
    id
}

fn approval(seed: u8) -> CheckpointPqSignature {
    CheckpointPqSignature {
        key_id: [seed; 32],
        signature: vec![seed; 29_792],
    }
}

fn constraint_of(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.constraint())
        .map(str::to_owned)
}

#[tokio::test]
async fn checkpoint_quorum_pin_is_canonical_and_the_first_pin_wins() {
    let (pool, _pg) = open_pool().await;
    let id = insert_own_checkpoint(&pool).await;
    let (k1, k2, k3) = ([1u8; 64], [2u8; 64], [3u8; 64]);

    let pin = pin_checkpoint_quorum_v3(&pool, id, 2, &[k3, k1, k1, k2])
        .await
        .expect("pin");
    assert_eq!(pin.threshold, 2);
    assert_eq!(
        pin.roster,
        vec![k1, k2, k3],
        "roster stored sorted and deduplicated"
    );

    // A later attempt with a drifted roster or threshold keeps the first pin:
    // approvals from earlier rounds signed that message.
    let again = pin_checkpoint_quorum_v3(&pool, id, 2, &[k1, k2])
        .await
        .expect("second pin");
    assert_eq!(again, pin);
    assert_eq!(
        load_checkpoint_quorum_pin_v3(&pool, id).await.unwrap(),
        Some(pin)
    );

    // The database itself refuses a pin outside 2 <= M <= N.
    let other = insert_own_checkpoint(&pool).await;
    for (name, threshold, roster) in [
        (
            "threshold one",
            1,
            serde_json::json!([hex::encode(k1), hex::encode(k2)]),
        ),
        (
            "threshold above roster",
            3,
            serde_json::json!([hex::encode(k1), hex::encode(k2)]),
        ),
        ("one-key roster", 2, serde_json::json!([hex::encode(k1)])),
        (
            "roster not an array",
            2,
            serde_json::json!({"k": hex::encode(k1)}),
        ),
    ] {
        let err = sqlx::query(
            "INSERT INTO checkpoint_quorum_pins_v3 (checkpoint_id, threshold, roster)
             VALUES ($1, $2, $3)",
        )
        .bind(other)
        .bind(threshold)
        .bind(roster)
        .execute(&pool)
        .await
        .expect_err(name);
        assert_eq!(
            constraint_of(&err).as_deref(),
            Some("checkpoint_quorum_pins_v3_bounds"),
            "{name}: {err}"
        );
    }
}

#[tokio::test]
async fn checkpoint_quorum_approvals_need_a_pin_and_store_once_per_signer() {
    let (pool, _pg) = open_pool().await;
    let id = insert_own_checkpoint(&pool).await;

    // No pin yet: an approval has nothing to bind to.
    let err = store_checkpoint_quorum_approvals_v3(&pool, id, &[approval(1)])
        .await
        .expect_err("approval without a pin");
    // The store reports a database refusal as text, so match the
    // constraint by the name PostgreSQL puts in its message.
    assert!(
        err.contains("\"checkpoint_quorum_approvals_v3_checkpoint_id_fkey\""),
        "{err}"
    );

    // Three members, so the short-signature insert below stays under the
    // roster cap trigger (migration 0076) and reaches the signature CHECK.
    pin_checkpoint_quorum_v3(&pool, id, 2, &[[1u8; 64], [2u8; 64], [3u8; 64]])
        .await
        .expect("pin");
    store_checkpoint_quorum_approvals_v3(&pool, id, &[approval(2), approval(1), approval(2)])
        .await
        .expect("store");
    // A retry in a later round is a no-op, not an error.
    store_checkpoint_quorum_approvals_v3(&pool, id, &[approval(1)])
        .await
        .expect("store again");
    assert_eq!(
        load_checkpoint_quorum_approvals_v3(&pool, id)
            .await
            .unwrap(),
        vec![approval(1), approval(2)]
    );

    let err = sqlx::query(
        "INSERT INTO checkpoint_quorum_approvals_v3
             (checkpoint_id, signer_key_id_hex, signature_hex)
         VALUES ($1, $2, $3)",
    )
    .bind(id)
    .bind("03".repeat(32))
    .bind("03".repeat(100))
    .execute(&pool)
    .await
    .expect_err("short signature");
    assert_eq!(
        constraint_of(&err).as_deref(),
        Some("checkpoint_quorum_approvals_v3_signature"),
        "{err}"
    );
}

/// The co-sign endpoint approves only a checkpoint this node already
/// anchored from that signer, field for field; quarantined and proven
/// rows are reported by status and refused.
#[tokio::test]
async fn cosign_gate_requires_the_exact_anchored_checkpoint() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;
    let cp = checkpoint(&peer, 11, 5, 1_700_100_000);

    assert_eq!(
        requester_verified_checkpoint(&pool, &cp).await.unwrap(),
        None
    );

    // Stored but not verified: refused, and only because of the `verified`
    // flag. The control marks the same row verified (the gate then finds
    // it), and unmarking it brings the refusal back, so the `None` is the
    // `verified = TRUE` filter and not some other mismatch.
    let unverified = checkpoint(&peer, 33, 9, 1_700_100_900);
    let mut store = pool.begin().await.unwrap();
    let unverified_id = store_peer_checkpoint(
        &mut store,
        peer.id,
        &unverified,
        false,
        false,
        "quarantined_unanchored",
        None,
        None,
    )
    .await
    .expect("store unverified");
    store.commit().await.unwrap();
    assert_eq!(
        requester_verified_checkpoint(&pool, &unverified)
            .await
            .unwrap(),
        None
    );
    let set_verified = |verified: bool| {
        sqlx::query("UPDATE peer_checkpoints SET verified = $1 WHERE id = $2")
            .bind(verified)
            .bind(unverified_id)
            .execute(&pool)
    };
    set_verified(true).await.expect("control: mark verified");
    assert_eq!(
        requester_verified_checkpoint(&pool, &unverified)
            .await
            .unwrap(),
        Some("quarantined_unanchored".to_owned()),
        "control: the same row is found once verified, still unanchored"
    );
    set_verified(false).await.expect("unmark verified");
    assert_eq!(
        requester_verified_checkpoint(&pool, &unverified)
            .await
            .unwrap(),
        None,
        "unverified again: refused"
    );

    assert!(!detect_and_store(&pool, &peer, &cp).await);
    // Verified but unanchored: found by status, refused by the endpoint.
    assert_eq!(
        requester_verified_checkpoint(&pool, &cp).await.unwrap(),
        Some("quarantined_unanchored".to_owned())
    );
    // Anchoring the exact row is what makes it co-signable.
    sqlx::query(
        "UPDATE peer_checkpoints SET acceptance_status = 'anchored_accepted' \
          WHERE signer_key_id_hex = $1 AND tree_size = 5",
    )
    .bind(&peer.key_id_hex)
    .execute(&pool)
    .await
    .expect("anchor row");
    assert_eq!(
        requester_verified_checkpoint(&pool, &cp).await.unwrap(),
        Some("anchored_accepted".to_owned())
    );

    // Every signed field must match: a different SMT or prior root is a
    // different checkpoint.
    let mut other_smt = cp.clone();
    other_smt.blake3_smt_root_hex = "06".repeat(32);
    assert_eq!(
        requester_verified_checkpoint(&pool, &other_smt)
            .await
            .unwrap(),
        None
    );
    let mut other_prior = cp.clone();
    other_prior.prior_root_hex = root(99);
    assert_eq!(
        requester_verified_checkpoint(&pool, &other_prior)
            .await
            .unwrap(),
        None
    );

    // Once the signer equivocates at that height, both rows are proven
    // (the anchored row demotes) and the gate reports it, so the
    // endpoint refuses to approve it.
    assert!(detect_and_store(&pool, &peer, &checkpoint(&peer, 22, 5, 1_700_100_060)).await);
    assert_eq!(
        requester_verified_checkpoint(&pool, &cp).await.unwrap(),
        Some("proven_equivocation".to_owned())
    );
}

// ── Embedded-Postgres harness (mirrors checkpoint_v6_producer.rs) ──

/// Checkpoint-quorum PR-5 promotion predicate: in required mode a
/// contiguous quarantined candidate without a satisfying witness
/// envelope stops as `quarantined_pending_witness` and the anchor
/// does not advance; switching the shard to evidence mode promotes
/// the same row. No envelope travels here, so the result does not
/// depend on the witness env configuration.
#[tokio::test]
async fn required_mode_holds_contiguous_promotion_pending_witness() {
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;
    let shard = format!("req-{}", &peer.id.simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO shards
             (shard_id, created_by, checkpoint_quorum_threshold_override,
              checkpoint_quorum_mode_override)
         VALUES ($1, 'test', 2, 'required')",
    )
    .bind(&shard)
    .execute(&pool)
    .await
    .expect("insert shard");
    sqlx::query(
        "INSERT INTO checkpoint_anchors
             (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by)
         VALUES ($1, $2, 5, $3, 'pin', 'test')",
    )
    .bind(&peer.key_id_hex)
    .bind(&shard)
    .bind(root(11))
    .execute(&pool)
    .await
    .expect("insert anchor");

    let mut cp = checkpoint(&peer, 22, 6, 1_700_000_100);
    cp.shard_id = shard.clone();
    cp.prior_root_hex = root(11);
    let mut tx = pool.begin().await.expect("begin tx");
    let row_id = store_peer_checkpoint(
        &mut tx,
        peer.id,
        &cp,
        true,
        false,
        "quarantined_pending_proof",
        None,
        None,
    )
    .await
    .expect("store candidate");
    tx.commit().await.expect("commit");

    let anchor = promote_after_anchor_set(&pool, &peer.key_id_hex, &shard)
        .await
        .expect("promote required")
        .expect("anchor exists");
    assert_eq!(anchor.anchor_size, 5, "required mode must not advance");
    let (status,): (String,) =
        sqlx::query_as("SELECT acceptance_status FROM peer_checkpoints WHERE id = $1")
            .bind(row_id)
            .fetch_one(&pool)
            .await
            .expect("status");
    assert_eq!(status, "quarantined_pending_witness");

    sqlx::query(
        "UPDATE shards SET checkpoint_quorum_mode_override = 'evidence' WHERE shard_id = $1",
    )
    .bind(&shard)
    .execute(&pool)
    .await
    .expect("switch to evidence");
    let anchor = promote_after_anchor_set(&pool, &peer.key_id_hex, &shard)
        .await
        .expect("promote evidence")
        .expect("anchor exists");
    assert_eq!(anchor.anchor_size, 6, "evidence mode promotes");
    let (status,): (String,) =
        sqlx::query_as("SELECT acceptance_status FROM peer_checkpoints WHERE id = $1")
            .bind(row_id)
            .fetch_one(&pool)
            .await
            .expect("status");
    assert_eq!(status, "anchored_accepted");
}

/// More pending-witness groups than one retry window: every call
/// returns at most `limit` distinct groups, and repeated calls reach
/// every group, so groups past the first window are not starved.
#[tokio::test]
async fn pending_witness_retry_reaches_every_group_past_the_window() {
    const GROUPS: usize = 80;
    const LIMIT: i64 = 64;
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;
    let prefix = format!("pw-{}", &peer.id.simple().to_string()[..12]);
    for g in 0..GROUPS {
        let shard = format!("{prefix}-{g:03}");
        sqlx::query(
            "INSERT INTO checkpoint_anchors
                 (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by)
             VALUES ($1, $2, 5, $3, 'pin', 'test')",
        )
        .bind(&peer.key_id_hex)
        .bind(&shard)
        .bind(root(11))
        .execute(&pool)
        .await
        .expect("insert anchor");
        // Two pending rows per group: the retry must still count groups.
        for size in [6_u64, 7] {
            let mut cp = checkpoint(&peer, 100 + size, size, 1_700_000_000 + size);
            cp.shard_id = shard.clone();
            cp.prior_root_hex = root(11);
            let mut tx = pool.begin().await.expect("begin tx");
            store_peer_checkpoint(
                &mut tx,
                peer.id,
                &cp,
                true,
                false,
                "quarantined_pending_witness",
                Some(5),
                Some(&root(11)),
            )
            .await
            .expect("store pending-witness row");
            tx.commit().await.expect("commit");
        }
    }

    // The full group set (used to keep backoff state for groups a
    // round's sample omits) lists every group, past any window.
    let all = pending_witness_groups(&pool).await.expect("group set");
    let mine_all = all
        .iter()
        .filter(|(signer, _)| *signer == peer.key_id_hex)
        .count();
    assert_eq!(mine_all, GROUPS, "the group set is not windowed");

    let mut reached = std::collections::HashSet::new();
    for _ in 0..40 {
        let rows = quarantined_pending_witness(&pool, LIMIT)
            .await
            .expect("pending-witness lookup");
        assert!(rows.len() <= LIMIT as usize, "window is bounded by groups");
        let mine: Vec<_> = rows
            .iter()
            .filter(|r| r.signer_key_id_hex == peer.key_id_hex)
            .collect();
        let groups: std::collections::HashSet<_> = mine.iter().map(|r| &r.shard_id).collect();
        assert_eq!(
            groups.len(),
            mine.len(),
            "one row per (signer, shard) group"
        );
        assert!(
            mine.iter().all(|r| r.tree_size == 6),
            "each group is represented by its smallest pending row"
        );
        reached.extend(mine.into_iter().map(|r| r.shard_id.clone()));
        if reached.len() == GROUPS {
            break;
        }
    }
    assert_eq!(
        reached.len(),
        GROUPS,
        "groups beyond the first {LIMIT} must be retried in later rounds"
    );
}

// ── Witness evidence that arrives before the consistency proof (#2183) ──
//
// The tests above store placeholder signatures. The two below sign for real:
// the origin's checkpoint-v6 statement over a genuine depth-32 snapshot tree,
// and `OLY:CHECKPOINT:QUORUM:V3` approvals from the origin and one
// operator-listed witness. So the receive path's append-witness, signature,
// envelope and consistency checks all run against real evidence. They go
// through the two doors a required-mode row passes: `verify_and_store`
// (arrival and replay) and `promote_with_fetched_proof` (the gossip retry).

use olympus_crypto::checkpoint_quorum::{sign_checkpoint_quorum_v3, CheckpointPqPublicKey};
use olympus_crypto::checkpoint_v6::{sign_checkpoint, CheckpointV6};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::snapshot_tree::{self, Hash32};
use olympus_tauri_lib::federation::checkpoint::{
    ConsistencyWire, WitnessRosterMember, WitnessWire,
};
use olympus_tauri_lib::federation::peer::PeerNode;
use olympus_tauri_lib::federation::verify::{
    promote_with_fetched_proof, quarantined_pending_proof, verify_and_store,
};
use olympus_tauri_lib::federation::FederationConfig;
use olympus_tauri_lib::quorum::checkpoint::CHECKPOINT_QUORUM_WITNESSES_ENV;

/// Records in the test shard. The anchor is pinned at [`ANCHOR_SIZE`] and
/// the checkpoint signs all of them, so acceptance needs a consistency
/// proof: the size jump is not the contiguous `anchor + 1` case.
const TREE_SIZE: usize = 4;
const ANCHOR_SIZE: usize = 2;
/// Every witness envelope binds this threshold, and the shard pins it.
const WITNESS_THRESHOLD: u32 = 2;

/// An SLH-DSA-SHA2-256s checkpoint key with its public key and key ID.
struct TestSigner {
    key: SlhDsaSigningKey,
    public_key: CheckpointPqPublicKey,
    key_id: [u8; 32],
}

impl TestSigner {
    fn from_seeds(sk_seed: &[u8; 32], sk_prf: &[u8; 32], pk_seed: &[u8; 32]) -> Self {
        let key = SlhDsaSigningKey::from_seeds(sk_seed, sk_prf, pk_seed);
        let public_key: CheckpointPqPublicKey = key
            .public_key_bytes()
            .try_into()
            .expect("SLH-DSA-SHA2-256s public key is 64 bytes");
        let key_id = olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&public_key);
        Self {
            key,
            public_key,
            key_id,
        }
    }

    /// A fresh origin per test: its key ID names the peer row, and the
    /// active-identity constraints refuse a second active row with it.
    fn random() -> Self {
        Self::from_seeds(&rand::random(), &rand::random(), &rand::random())
    }

    /// The one operator-listed witness. Fixed, because the witness list is
    /// process-global environment: two tests sharing a process (plain
    /// `cargo test` runs them on threads) must set the same value.
    fn operator_witness() -> Self {
        Self::from_seeds(&[0xa1; 32], &[0xa2; 32], &[0xa3; 32])
    }

    fn key_id_hex(&self) -> String {
        hex::encode(self.key_id)
    }

    fn roster_member(&self) -> WitnessRosterMember {
        WitnessRosterMember {
            key_id_hex: self.key_id_hex(),
            public_key_hex: hex::encode(self.public_key),
        }
    }
}

/// List `witness` as this node's only operator witness. The local
/// checkpoint key is unset in this harness, so the trusted set a
/// required-mode envelope must anchor against is exactly `witness`.
fn list_operator_witness(witness: &TestSigner) {
    std::env::set_var(
        CHECKPOINT_QUORUM_WITNESSES_ENV,
        hex::encode(witness.public_key),
    );
}

/// Distinct, non-empty snapshot leaves.
fn test_leaves() -> Vec<Hash32> {
    (1..=TREE_SIZE as u8)
        .map(|i| *blake3::hash(&[i]).as_bytes())
        .collect()
}

/// A checkpoint signed over `leaves` by `origin`, on the wire and as the
/// signed statement the approvals bind. The append witness is computed
/// from the same tree, so the receiver's `verify_append` and signature
/// checks both run for real.
fn signed_checkpoint(
    origin: &TestSigner,
    shard_id: &str,
    leaves: &[Hash32],
) -> (PeerCheckpoint, CheckpointV6) {
    let size = leaves.len() as u64;
    let prior_root = snapshot_tree::compute_root(&leaves[..leaves.len() - 1]).expect("prior root");
    let (snapshot_root, siblings, bits) =
        snapshot_tree::compute_path(leaves, size - 1).expect("append path");
    let statement = CheckpointV6 {
        shard_id: shard_id.to_owned(),
        snapshot_root,
        size,
        // Different heights must not incidentally trigger a timestamp conflict.
        signed_at_unix: 1_700_000_000 + size,
        prior_root,
        blake3_smt_root: *blake3::hash(b"test parser-SMT root").as_bytes(),
    };
    let signature =
        sign_checkpoint(&origin.key, &statement, &rand::random()).expect("sign checkpoint");
    assert_eq!(signature.key_id, origin.key_id);
    let wire = PeerCheckpoint {
        wire_version: PeerCheckpoint::current_version(),
        shard_id: shard_id.to_owned(),
        snapshot_root_hex: hex::encode(snapshot_root),
        tree_size: size,
        signed_at_unix: statement.signed_at_unix,
        prior_root_hex: hex::encode(prior_root),
        blake3_smt_root_hex: hex::encode(statement.blake3_smt_root),
        appended_leaf_hex: hex::encode(leaves[leaves.len() - 1]),
        append_path: serde_json::json!({
            "path_elements": siblings.iter().map(hex::encode).collect::<Vec<_>>(),
            "path_indices": bits,
        }),
        pq_signature: CheckpointPqWire {
            key_id_hex: origin.key_id_hex(),
            signature_hex: hex::encode(&signature.signature),
        },
        consistency: None,
        witness: None,
    };
    (wire, statement)
}

/// One roster member's `OLY:CHECKPOINT:QUORUM:V3` approval of `statement`.
fn approve(
    signer: &TestSigner,
    statement: &CheckpointV6,
    origin: &TestSigner,
    roster: &[CheckpointPqPublicKey],
) -> CheckpointPqWire {
    let approval = sign_checkpoint_quorum_v3(
        &signer.key,
        statement,
        &origin.key_id,
        WITNESS_THRESHOLD,
        roster,
        &rand::random(),
    )
    .expect("sign quorum approval");
    CheckpointPqWire {
        key_id_hex: hex::encode(approval.key_id),
        signature_hex: hex::encode(&approval.signature),
    }
}

/// A witness envelope over the roster `{origin, witness}` at threshold 2,
/// carrying `approvals`.
fn envelope(
    origin: &TestSigner,
    witness: &TestSigner,
    approvals: Vec<CheckpointPqWire>,
) -> WitnessWire {
    WitnessWire {
        threshold: WITNESS_THRESHOLD,
        roster: vec![origin.roster_member(), witness.roster_member()],
        approvals,
    }
}

/// The roster both envelopes bind.
fn roster(origin: &TestSigner, witness: &TestSigner) -> [CheckpointPqPublicKey; 2] {
    [origin.public_key, witness.public_key]
}

/// The partial envelope: only the origin's approval. One counted approval
/// against a threshold of two, and no counted non-origin trusted witness,
/// so it is well-formed (it decodes and is stored) but never satisfies.
fn partial_envelope(
    statement: &CheckpointV6,
    origin: &TestSigner,
    witness: &TestSigner,
) -> (WitnessWire, CheckpointPqWire) {
    let origin_approval = approve(origin, statement, origin, &roster(origin, witness));
    (
        envelope(origin, witness, vec![origin_approval.clone()]),
        origin_approval,
    )
}

/// The consistency proof from the size-`prior_size` prefix of `leaves`
/// to the whole tree, as gossip fetches it.
fn consistency_wire(shard_id: &str, leaves: &[Hash32], prior_size: usize) -> ConsistencyWire {
    let prior_root = snapshot_tree::compute_root(&leaves[..prior_size]).expect("prior root");
    let root = snapshot_tree::compute_root(leaves).expect("root");
    let nodes = snapshot_tree::consistency_nodes(leaves, prior_size as u64).expect("nodes");
    let digest = snapshot_tree::consistency_digest(
        shard_id,
        prior_size as u64,
        &prior_root,
        leaves.len() as u64,
        &root,
        &nodes,
    );
    ConsistencyWire {
        prior_size: prior_size as u64,
        nodes: nodes.iter().map(hex::encode).collect(),
        digest: hex::encode(digest),
    }
}

/// Register `origin` as a peer under its real checkpoint key, so the
/// receive path verifies its signature under the pinned key.
async fn insert_signing_peer(pool: &PgPool, origin: &TestSigner) -> PeerNode {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO peer_nodes
             (id, name, onion_address, pq_public_key_hex, pq_key_id_hex)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(format!("peer-{id}"))
    .bind(format!("{}.onion", &id.simple().to_string()[..16]))
    .bind(hex::encode(origin.public_key))
    .bind(origin.key_id_hex())
    .execute(pool)
    .await
    .expect("insert signing peer");
    sqlx::query_as("SELECT * FROM peer_nodes WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("load signing peer")
}

/// A required-mode shard (threshold 2) unique to this test, with the
/// operator's anchor for `origin` pinned at [`ANCHOR_SIZE`] of `leaves`.
async fn required_shard_with_anchor(
    pool: &PgPool,
    origin: &TestSigner,
    leaves: &[Hash32],
) -> String {
    let shard = format!("wbp-{}", &Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO shards
             (shard_id, created_by, checkpoint_quorum_threshold_override,
              checkpoint_quorum_mode_override)
         VALUES ($1, 'test', $2, 'required')",
    )
    .bind(&shard)
    .bind(WITNESS_THRESHOLD as i32)
    .execute(pool)
    .await
    .expect("insert required shard");
    let anchor_root = snapshot_tree::compute_root(&leaves[..ANCHOR_SIZE]).expect("anchor root");
    sqlx::query(
        "INSERT INTO checkpoint_anchors
             (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by)
         VALUES ($1, $2, $3, $4, 'pin', 'test')",
    )
    .bind(origin.key_id_hex())
    .bind(&shard)
    .bind(ANCHOR_SIZE as i64)
    .bind(hex::encode(anchor_root))
    .execute(pool)
    .await
    .expect("pin anchor");
    shard
}

fn federation_config() -> FederationConfig {
    FederationConfig {
        enabled: true,
        onion_address: None,
        sync_interval_secs: 60,
        auto_block_equivocators: true,
    }
}

async fn row_status(pool: &PgPool, id: Uuid) -> String {
    let (status,): (String,) =
        sqlx::query_as("SELECT acceptance_status FROM peer_checkpoints WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("row status");
    status
}

/// The witness envelope stored on a row, parsed back to its wire form.
async fn stored_envelope(pool: &PgPool, id: Uuid) -> Option<WitnessWire> {
    let (value,): (Option<serde_json::Value>,) =
        sqlx::query_as("SELECT witness_envelope FROM peer_checkpoints WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("stored envelope");
    value.map(|v| serde_json::from_value(v).expect("stored envelope parses"))
}

async fn pinned_anchor_size(pool: &PgPool, origin: &TestSigner, shard: &str) -> i64 {
    let (size,): (i64,) = sqlx::query_as(
        "SELECT anchor_size FROM checkpoint_anchors
          WHERE signer_key_id_hex = $1 AND shard_id = $2",
    )
    .bind(origin.key_id_hex())
    .bind(shard)
    .fetch_one(pool)
    .await
    .expect("anchor size");
    size
}

/// Arrive with the partial envelope and no proof: the size jump has no
/// consistency proof yet, so the signed checkpoint quarantines pending
/// proof with the partial envelope stored. Returns the row id.
async fn arrive_pending_proof_with_partial(
    pool: &PgPool,
    peer: &PeerNode,
    cp: &PeerCheckpoint,
    partial: &WitnessWire,
) -> Uuid {
    let mut arrival = cp.clone();
    arrival.witness = Some(partial.clone());
    let outcome = verify_and_store(pool, &federation_config(), peer, &arrival)
        .await
        .expect("signed checkpoint verifies and stores");
    assert!(outcome.signature_verified);
    assert!(!outcome.replayed);
    assert_eq!(outcome.acceptance_status, "quarantined_pending_proof");
    assert!(!outcome.equivocation_detected);
    assert_eq!(
        stored_envelope(pool, outcome.checkpoint_id).await.as_ref(),
        Some(partial),
        "the well-formed partial envelope is stored as evidence"
    );
    outcome.checkpoint_id
}

/// Issue #2183. In required mode, a satisfying witness envelope that
/// arrives before the consistency proof is kept, a weaker envelope that
/// arrives after it cannot replace it, and the fetched proof then anchors
/// the row on the stored envelope alone.
#[tokio::test]
async fn required_mode_keeps_satisfying_witness_that_arrives_before_the_proof() {
    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let witness = TestSigner::operator_witness();
    list_operator_witness(&witness);
    let leaves = test_leaves();
    let peer = insert_signing_peer(&pool, &origin).await;
    let shard = required_shard_with_anchor(&pool, &origin, &leaves).await;
    let (cp, statement) = signed_checkpoint(&origin, &shard, &leaves);
    let (partial, origin_approval) = partial_envelope(&statement, &origin, &witness);
    let witness_approval = approve(&witness, &statement, &origin, &roster(&origin, &witness));
    let satisfying = envelope(&origin, &witness, vec![origin_approval, witness_approval]);

    // 1. First arrival: partial envelope, no proof.
    let row = arrive_pending_proof_with_partial(&pool, &peer, &cp, &partial).await;

    // 2. Replay with the satisfying envelope, still before any proof. The
    //    row stays pending proof (no proof has arrived), but the satisfying
    //    envelope replaces the stored partial one.
    let mut replay = cp.clone();
    replay.witness = Some(satisfying.clone());
    let outcome = verify_and_store(&pool, &federation_config(), &peer, &replay)
        .await
        .expect("satisfying replay");
    assert!(outcome.replayed);
    assert_eq!(outcome.checkpoint_id, row, "a replay reuses the stored row");
    assert_eq!(outcome.acceptance_status, "quarantined_pending_proof");
    assert_eq!(
        stored_envelope(&pool, row).await,
        Some(satisfying.clone()),
        "a satisfying envelope replaces the stored partial one"
    );

    // 3. A delayed or relayed replay carrying the weaker partial envelope
    //    must not replace the satisfying one already stored.
    let mut weaker = cp.clone();
    weaker.witness = Some(partial.clone());
    let outcome = verify_and_store(&pool, &federation_config(), &peer, &weaker)
        .await
        .expect("weaker replay");
    assert!(outcome.replayed);
    assert_eq!(outcome.acceptance_status, "quarantined_pending_proof");
    assert_eq!(
        stored_envelope(&pool, row).await,
        Some(satisfying.clone()),
        "a weaker envelope must not replace a satisfying one"
    );

    // 4. Gossip fetches the consistency proof from the anchor. The row
    //    carries no new envelope here, so it anchors only because the
    //    stored satisfying envelope survived step 3.
    let proof = consistency_wire(&shard, &leaves, ANCHOR_SIZE);
    let status = promote_with_fetched_proof(&pool, row, &proof)
        .await
        .expect("fetched-proof promotion");
    assert_eq!(status, "anchored_accepted");
    assert_eq!(row_status(&pool, row).await, "anchored_accepted");
    assert_eq!(
        pinned_anchor_size(&pool, &origin, &shard).await,
        TREE_SIZE as i64,
        "the anchor advances to the promoted checkpoint"
    );
    assert_eq!(
        stored_envelope(&pool, row).await,
        Some(satisfying),
        "promotion keeps the envelope it accepted on"
    );
}

/// Control for the test above: the same signed checkpoint, but only the
/// partial envelope ever arrives. The same fetched proof proves
/// consistency, yet the row stops at `quarantined_pending_witness` and the
/// anchor does not move, so the partial envelope really is unsatisfying
/// and the promotion above was earned by the satisfying one.
#[tokio::test]
async fn required_mode_fetched_proof_with_only_partial_witness_stays_pending_witness() {
    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let witness = TestSigner::operator_witness();
    list_operator_witness(&witness);
    let leaves = test_leaves();
    let peer = insert_signing_peer(&pool, &origin).await;
    let shard = required_shard_with_anchor(&pool, &origin, &leaves).await;
    let (cp, statement) = signed_checkpoint(&origin, &shard, &leaves);
    let (partial, _) = partial_envelope(&statement, &origin, &witness);

    let row = arrive_pending_proof_with_partial(&pool, &peer, &cp, &partial).await;

    let proof = consistency_wire(&shard, &leaves, ANCHOR_SIZE);
    let status = promote_with_fetched_proof(&pool, row, &proof)
        .await
        .expect("fetched-proof promotion");
    assert_eq!(
        status, "quarantined_pending_witness",
        "consistency is proven, but one approval cannot meet a threshold of two"
    );
    assert_eq!(row_status(&pool, row).await, "quarantined_pending_witness");
    assert_eq!(
        pinned_anchor_size(&pool, &origin, &shard).await,
        ANCHOR_SIZE as i64,
        "the anchor must not advance past an unwitnessed checkpoint"
    );
}

/// A pending-witness row whose stamp names the current anchor has
/// already proven consistency, so the gossip proof retry must skip it:
/// it would sort first in its `(signer, shard)` group and stop a larger
/// row that still needs a proof from ever being fetched. Once the
/// anchor moves past its stamp, it needs a fresh proof and comes back.
#[tokio::test]
async fn proof_retry_skips_pending_witness_rows_stamped_with_the_current_anchor() {
    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let witness = TestSigner::operator_witness();
    list_operator_witness(&witness);
    let leaves = test_leaves();
    let peer = insert_signing_peer(&pool, &origin).await;
    let shard = required_shard_with_anchor(&pool, &origin, &leaves).await;
    let (cp, statement) = signed_checkpoint(&origin, &shard, &leaves);
    let (partial, _) = partial_envelope(&statement, &origin, &witness);

    let row = arrive_pending_proof_with_partial(&pool, &peer, &cp, &partial).await;
    let in_proof_retry = |rows: &[olympus_tauri_lib::federation::verify::PendingProofRow]| {
        rows.iter().any(|r| r.checkpoint_id == row)
    };
    assert!(
        in_proof_retry(&quarantined_pending_proof(&pool, 10_000).await.unwrap()),
        "a pending-proof row is a proof-retry target"
    );

    let proof = consistency_wire(&shard, &leaves, ANCHOR_SIZE);
    let status = promote_with_fetched_proof(&pool, row, &proof)
        .await
        .expect("fetched-proof promotion");
    assert_eq!(status, "quarantined_pending_witness");
    assert!(
        !in_proof_retry(&quarantined_pending_proof(&pool, 10_000).await.unwrap()),
        "a row stamped with the current anchor waits on witnesses, not a proof"
    );

    // Stand in for the anchor moving on: the stamp no longer names it.
    sqlx::query("UPDATE peer_checkpoints SET anchor_root = $2 WHERE id = $1")
        .bind(row)
        .bind("0".repeat(64))
        .execute(&pool)
        .await
        .expect("stale the anchor stamp");
    assert!(
        in_proof_retry(&quarantined_pending_proof(&pool, 10_000).await.unwrap()),
        "a row stamped with an older anchor needs a fresh proof"
    );
}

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
    let dir = std::env::temp_dir().join(format!("olympus-equiv-pgtest-{port}")); // nosemgrep: rust.lang.security.temp-dir.temp-dir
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

#[tokio::test]
async fn witness_only_replay_requires_the_same_consistency_anchor() {
    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let witness = TestSigner::operator_witness();
    list_operator_witness(&witness);
    let leaves = test_leaves();
    let peer = insert_signing_peer(&pool, &origin).await;
    for repin in [false, true] {
        let shard = required_shard_with_anchor(&pool, &origin, &leaves).await;
        let (mut cp, statement) = signed_checkpoint(&origin, &shard, &leaves);
        cp.consistency = Some(consistency_wire(&shard, &leaves, ANCHOR_SIZE));
        let pending = verify_and_store(&pool, &federation_config(), &peer, &cp)
            .await
            .unwrap();
        assert_eq!(pending.acceptance_status, "quarantined_pending_witness");
        if repin {
            // Change only the root. A size-only stamp check would wrongly advance.
            olympus_tauri_lib::anchoring::anchor_store::set_anchor(
                &pool,
                &origin.key_id_hex(),
                &shard,
                ANCHOR_SIZE as i64,
                &"ab".repeat(32),
                "pin",
                "test",
                None,
            )
            .await
            .unwrap();
        }
        cp.consistency = None;
        let approvals = [&origin, &witness]
            .map(|signer| approve(signer, &statement, &origin, &roster(&origin, &witness)));
        cp.witness = Some(envelope(&origin, &witness, approvals.into()));
        let outcome = verify_and_store(&pool, &federation_config(), &peer, &cp)
            .await
            .unwrap();
        assert!(outcome.replayed);
        assert_eq!(outcome.checkpoint_id, pending.checkpoint_id);
        let (status, size) = if repin {
            ("quarantined_pending_proof", ANCHOR_SIZE)
        } else {
            ("anchored_accepted", TREE_SIZE)
        };
        assert_eq!(outcome.acceptance_status, status);
        assert_eq!(outcome.proof_verified, !repin);
        assert_eq!(
            pinned_anchor_size(&pool, &origin, &shard).await,
            size as i64
        );
    }
}

#[tokio::test]
async fn signed_contradiction_of_manual_pin_freezes_without_prior_peer_row() {
    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let peer = insert_signing_peer(&pool, &origin).await;
    let mut leaves = test_leaves();
    let shard = required_shard_with_anchor(&pool, &origin, &leaves).await;
    leaves[0][0] ^= 1;
    let (cp, _) = signed_checkpoint(&origin, &shard, &leaves[..ANCHOR_SIZE]);
    let outcome = verify_and_store(&pool, &federation_config(), &peer, &cp)
        .await
        .unwrap();
    assert_eq!(outcome.acceptance_status, "proven_equivocation");
    assert!(outcome.equivocation_proven && outcome.anchor_frozen && outcome.auto_blocked);

    // A later statement extends the original pin and has a full quorum.
    // The frozen anchor still prevents advancement.
    leaves[0][0] ^= 1;
    let witness = TestSigner::operator_witness();
    list_operator_witness(&witness);
    let (mut extension, statement) = signed_checkpoint(&origin, &shard, &leaves);
    extension.consistency = Some(consistency_wire(&shard, &leaves, ANCHOR_SIZE));
    let approvals = [&origin, &witness]
        .map(|signer| approve(signer, &statement, &origin, &roster(&origin, &witness)));
    extension.witness = Some(envelope(&origin, &witness, approvals.into()));
    let held = verify_and_store(&pool, &federation_config(), &peer, &extension)
        .await
        .unwrap();
    assert!(held.anchor_frozen && !held.equivocation_proven);
    assert_eq!(held.acceptance_status, "quarantined_pending_proof");
    assert_eq!(
        pinned_anchor_size(&pool, &origin, &shard).await,
        ANCHOR_SIZE as i64
    );
}

// ---- V8 audit P2: the pins file must not move a stored anchor -------------

/// Store `cp` for `peer` with an explicit acceptance status and anchor stamp,
/// as acceptance would have left it.
async fn store_with_status(
    pool: &PgPool,
    peer: &TestPeer,
    cp: &PeerCheckpoint,
    status: &str,
    anchor: Option<(i64, &str)>,
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin tx");
    let id = store_peer_checkpoint(
        &mut tx,
        peer.id,
        cp,
        true,
        false,
        status,
        anchor.map(|(size, _)| size),
        anchor.map(|(_, root)| root),
    )
    .await
    .expect("store");
    tx.commit().await.expect("commit");
    id
}

async fn stored_anchor(pool: &PgPool, peer: &TestPeer) -> Option<(i64, String)> {
    olympus_tauri_lib::anchoring::anchor_store::get_anchor(pool, &peer.key_id_hex, "files")
        .await
        .expect("anchor lookup")
        .map(|a| (a.anchor_size, a.anchor_root))
}

fn pin(
    peer: &TestPeer,
    size: i64,
    root_n: u64,
) -> olympus_tauri_lib::anchoring::anchor_store::AnchorPin {
    olympus_tauri_lib::anchoring::anchor_store::AnchorPin {
        signer_key_id: peer.key_id_hex.clone(),
        shard: "files".to_owned(),
        size,
        root: root(root_n),
        note: None,
    }
}

/// A restart re-reads the pins file. Before the fix it upserted over an anchor
/// that had advanced on verified proofs, moving it back to the pin, so a fork of
/// the old anchor could be accepted beside the real branch.
#[tokio::test]
async fn pins_file_sets_a_missing_anchor_but_never_moves_a_stored_one() {
    use olympus_tauri_lib::anchoring::anchor_store::{advance_anchor_tx, apply_anchor_pins};
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    // First start: no anchor, the pin sets it.
    apply_anchor_pins(&pool, &[pin(&peer, 9, 11)])
        .await
        .unwrap();
    assert_eq!(stored_anchor(&pool, &peer).await, Some((9, root(11))));

    // Acceptance advances it on a verified append.
    let mut tx = pool.begin().await.unwrap();
    let old = olympus_tauri_lib::anchoring::anchor_store::get_anchor_tx(
        &mut tx,
        &peer.key_id_hex,
        "files",
    )
    .await
    .unwrap()
    .unwrap();
    advance_anchor_tx(&mut tx, &old, 10, &root(12))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Restart with the same pins file: the advanced anchor stands.
    apply_anchor_pins(&pool, &[pin(&peer, 9, 11)])
        .await
        .unwrap();
    assert_eq!(stored_anchor(&pool, &peer).await, Some((10, root(12))));

    // A pins file that disagrees, lower, sideways or higher, is not applied
    // either; the admin API is the way to re-pin.
    for (size, root_n) in [(9, 99), (10, 98), (20, 97)] {
        apply_anchor_pins(&pool, &[pin(&peer, size, root_n)])
            .await
            .unwrap();
        assert_eq!(
            stored_anchor(&pool, &peer).await,
            Some((10, root(12))),
            "pin ({size}, {root_n}) must not move the stored anchor"
        );
    }
}

/// An identical pin over an operator-set anchor is a no-op: re-applying the
/// file used to rewrite the row (source, `checkpoint_statement_hash`) and add an
/// audit event when only the source differed.
#[tokio::test]
async fn pins_file_does_not_rewrite_an_operator_pinned_anchor() {
    use olympus_tauri_lib::anchoring::anchor_store::{apply_anchor_pins, set_anchor};
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    set_anchor(
        &pool,
        &peer.key_id_hex,
        "files",
        9,
        &root(11),
        "tofu",
        "test",
        None,
    )
    .await
    .unwrap();
    apply_anchor_pins(&pool, &[pin(&peer, 9, 11)])
        .await
        .unwrap();
    let a =
        olympus_tauri_lib::anchoring::anchor_store::get_anchor(&pool, &peer.key_id_hex, "files")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        a.source, "tofu",
        "an identical pin is a no-op, source included"
    );
    let (events,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM checkpoint_anchor_events
          WHERE signer_key_id_hex = $1 AND shard_id = 'files'",
    )
    .bind(&peer.key_id_hex)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 1, "only the operator's pin is in the audit trail");
}

/// Moving an anchor backwards is an operator action, and it demotes the rows
/// the old anchor accepted beyond the new one, so nothing from the old branch
/// stays co-signable beside a fork of the new anchor.
#[tokio::test]
async fn admin_repin_backwards_demotes_rows_accepted_beyond_it() {
    use olympus_tauri_lib::anchoring::anchor_store::set_anchor;
    let (pool, _pg) = open_pool().await;
    let peer = insert_peer(&pool).await;

    let at_9 = store_with_status(
        &pool,
        &peer,
        &checkpoint(&peer, 11, 9, 1_700_300_000),
        "anchored_accepted",
        Some((9, &root(11))),
    )
    .await;
    let at_10 = store_with_status(
        &pool,
        &peer,
        &checkpoint(&peer, 12, 10, 1_700_300_100),
        "anchored_accepted",
        Some((9, &root(11))),
    )
    .await;
    let evidence = store_with_status(
        &pool,
        &peer,
        &checkpoint(&peer, 13, 11, 1_700_300_200),
        "quarantined_pending_proof",
        Some((10, &root(12))),
    )
    .await;
    set_anchor(
        &pool,
        &peer.key_id_hex,
        "files",
        10,
        &root(12),
        "pin",
        "test",
        None,
    )
    .await
    .unwrap();

    // Back to 9: the size-10 row is no longer vouched for; 9 still is, and a
    // quarantined row is left alone.
    set_anchor(
        &pool,
        &peer.key_id_hex,
        "files",
        9,
        &root(11),
        "pin",
        "admin-api",
        None,
    )
    .await
    .unwrap();
    assert_eq!(row_status(&pool, at_9).await, "anchored_accepted");
    assert_eq!(row_status(&pool, at_10).await, "quarantined_unanchored");
    assert_eq!(
        row_status(&pool, evidence).await,
        "quarantined_pending_proof"
    );

    // Sideways at 9 (another root): the old size-9 row goes too.
    set_anchor(
        &pool,
        &peer.key_id_hex,
        "files",
        9,
        &root(77),
        "pin",
        "admin-api",
        None,
    )
    .await
    .unwrap();
    assert_eq!(row_status(&pool, at_9).await, "quarantined_unanchored");
}

/// Audit V9-F1. A validly signed checkpoint below the anchor that matches
/// no stored history is quarantined suspicious: an old statement the peer
/// really signed, replayed by anyone holding a copy, lands exactly there.
/// It must not count as equivocation in `/federation/status` (the node
/// console raises a critical "equivocating signer" alert on that count),
/// and must not block the peer. A second signed statement at the same
/// size is real equivocation and still counts and blocks.
#[tokio::test]
async fn suspicious_replay_is_not_counted_as_equivocation() {
    use olympus_tauri_lib::federation::equivocation::{equivocation_count, suspicious_count};

    let (pool, _pg) = open_pool().await;
    let origin = TestSigner::random();
    let leaves = test_leaves();
    let peer = insert_signing_peer(&pool, &origin).await;
    let shard = format!("sus-{}", &Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query("INSERT INTO shards (shard_id, created_by) VALUES ($1, 'test')")
        .bind(&shard)
        .execute(&pool)
        .await
        .expect("insert shard");
    let anchor_root = snapshot_tree::compute_root(&leaves[..ANCHOR_SIZE]).expect("anchor root");
    sqlx::query(
        "INSERT INTO checkpoint_anchors
             (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by)
         VALUES ($1, $2, $3, $4, 'pin', 'test')",
    )
    .bind(origin.key_id_hex())
    .bind(&shard)
    .bind(ANCHOR_SIZE as i64)
    .bind(hex::encode(anchor_root))
    .execute(&pool)
    .await
    .expect("pin anchor");

    // Global counts: a shared OLYMPUS_TEST_PG_URL database may hold rows
    // from other tests, so compare deltas.
    let equivocators_before = equivocation_count(&pool).await.expect("count");
    let suspicious_before = suspicious_count(&pool).await.expect("count");

    // An honest earlier checkpoint (size 1, below the size-2 anchor) that
    // this node never stored.
    let (old, _) = signed_checkpoint(&origin, &shard, &leaves[..1]);
    let outcome = verify_and_store(&pool, &federation_config(), &peer, &old)
        .await
        .expect("signed checkpoint verifies and stores");
    assert_eq!(outcome.acceptance_status, "quarantined_suspicious");
    assert!(!outcome.equivocation_proven);
    assert!(!outcome.auto_blocked);
    assert_eq!(
        equivocation_count(&pool).await.expect("count"),
        equivocators_before,
        "one signed statement below the anchor is not equivocation"
    );
    assert_eq!(
        suspicious_count(&pool).await.expect("count"),
        suspicious_before + 1,
        "the suspicious row is reported on its own"
    );
    assert_ne!(
        trust_status(&pool, peer.id).await,
        "blocked",
        "a suspicious row never blocks the signer"
    );

    // A conflicting signed statement at the same size is proven: it
    // counts, demotes the suspicious row, and blocks the signer.
    let fork_leaf = *blake3::hash(b"forked record").as_bytes();
    let (fork, _) = signed_checkpoint(&origin, &shard, &[fork_leaf]);
    let outcome = verify_and_store(&pool, &federation_config(), &peer, &fork)
        .await
        .expect("signed fork verifies and stores");
    assert_eq!(outcome.acceptance_status, "proven_equivocation");
    assert!(outcome.equivocation_proven);
    assert!(outcome.auto_blocked);
    assert_eq!(
        equivocation_count(&pool).await.expect("count"),
        equivocators_before + 1,
        "proven equivocation still counts"
    );
    assert_eq!(
        suspicious_count(&pool).await.expect("count"),
        suspicious_before,
        "the suspicious row became proven equivocation"
    );
    assert_eq!(trust_status(&pool, peer.id).await, "blocked");
}

async fn trust_status(pool: &PgPool, peer_id: Uuid) -> String {
    let (trust,): (String,) = sqlx::query_as("SELECT trust_status FROM peer_nodes WHERE id = $1")
        .bind(peer_id)
        .fetch_one(pool)
        .await
        .expect("trust status");
    trust
}
