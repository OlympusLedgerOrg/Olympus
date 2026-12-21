// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `src-tauri/src/api/monitor/` (ADR-0021 Monitor API) HTTP coverage.
//!
//! Checkpoints come from two places, chosen per test:
//!
//! * **Real, signed format-3 rows** from
//!   `anchoring::own_checkpoint::build_and_persist_for_shard`, signed with the
//!   public SLH-DSA test fixture (`tests/common/checkpoint_pq_key.rs`). The
//!   proof and absence tests need them: those routes serve evidence only under
//!   a checkpoint whose signature verifies. Each test checkpoints its own
//!   unique shard, so it never races another test's ingests.
//! * **Placeholder format-3 rows** inserted with SQL: planted,
//!   unverifiable rows (Phase 3 PR-6). Monitor serving is verified-only,
//!   so these must be skipped and logged — a planted huge-`tree_size` row
//!   never shadows the signed checkpoint on latest, list, MMD or proof.
//!
//! Every served witness is re-verified here with the public
//! `olympus_crypto::checkpoint_v6` API under the fixture's public key, never
//! with the server's own verdict.

use crate::common;

use std::sync::{Arc, OnceLock};

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::checkpoint_v6::{verify_record, CheckpointV6};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::snapshot_tree::{leaf_hash, Hash32, SNAPSHOT_DEPTH};
use olympus_tauri_lib::anchoring::own_checkpoint::{
    build_and_persist_for_shard, load_signed_prefix, OwnCheckpointRow,
};
use reqwest::multipart::{Form, Part};
use serde_json::Value;
use sqlx::PgPool;

#[path = "../common/checkpoint_pq_key.rs"]
mod checkpoint_pq_key;

/// The fixture key, loaded once: loading runs a sign/verify probe.
fn pq_key() -> &'static Arc<SlhDsaSigningKey> {
    static KEY: OnceLock<Arc<SlhDsaSigningKey>> = OnceLock::new();
    KEY.get_or_init(checkpoint_pq_key::checkpoint_signing_key)
}

fn pq_public_key() -> Vec<u8> {
    pq_key().public_key_bytes().to_vec()
}

fn unhex32(v: &Value) -> Hash32 {
    hex::decode(v.as_str().expect("hex string"))
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// Sign and persist a real checkpoint over `shard_id`'s current tip.
async fn checkpoint_shard(pool: &PgPool, shard_id: &str) -> OwnCheckpointRow {
    build_and_persist_for_shard(pool, Some(pq_key()), shard_id)
        .await
        .expect("build checkpoint")
        .expect("the shard's parser SMT and snapshot tree agree after ingest")
}

/// Rebuild the signed statement from a served `CheckpointEvidence` object.
fn checkpoint_from_evidence(e: &Value) -> (CheckpointV6, CheckpointPqSignature) {
    let checkpoint = CheckpointV6 {
        shard_id: e["shardId"].as_str().unwrap().to_owned(),
        snapshot_root: unhex32(&e["snapshotRoot"]),
        size: e["size"].as_str().unwrap().parse().unwrap(),
        signed_at_unix: e["signedAtUnix"].as_str().unwrap().parse().unwrap(),
        prior_root: unhex32(&e["priorRoot"]),
        blake3_smt_root: unhex32(&e["blake3SmtRoot"]),
    };
    let signature = CheckpointPqSignature {
        key_id: unhex32(&e["keyIdHex"]),
        signature: hex::decode(e["signatureHex"].as_str().unwrap()).unwrap(),
    };
    (checkpoint, signature)
}

/// Verify the checkpoint's SLH-DSA signature under the fixture key, over the
/// three digests rebuilt from the served fields.
fn verify_checkpoint_signature(
    checkpoint: &CheckpointV6,
    signature: &CheckpointPqSignature,
) -> Result<(), olympus_crypto::checkpoint_pq::CheckpointPqVerificationError> {
    let d = checkpoint.digests();
    olympus_crypto::checkpoint_pq::verify_checkpoint_pq(
        &pq_public_key(),
        &olympus_crypto::checkpoint_pq::CheckpointPqDigests {
            statement: d.statement,
            transition: d.transition,
            smt_root: d.smt_root,
        },
        signature,
    )
}

/// Verify a `/monitor/proof` body from its parts alone: the leaf is
/// recomputed from `contentHash`/`originalRoot`, the path folds to the
/// checkpoint root, and the SLH-DSA signature verifies under the fixture key.
/// Returns the `checkpoint_v6` reason code on refusal.
fn check_served_record(proof: &Value, content_hash: &str) -> Result<(), String> {
    let leaf = leaf_hash(
        &unhex32(&Value::from(content_hash)),
        &unhex32(&proof["originalRoot"]),
    );
    if proof["recordLeaf"] != hex::encode(leaf) {
        return Err("served leaf is not OLY:SNAP:LEAF:V1 over the record's hashes".to_owned());
    }
    let siblings: Vec<Hash32> = proof["recordSiblings"]
        .as_array()
        .expect("siblings")
        .iter()
        .map(unhex32)
        .collect();
    let bits: Vec<u8> = proof["recordBits"]
        .as_array()
        .expect("bits")
        .iter()
        .map(|b| b.as_u64().unwrap() as u8)
        .collect();
    let index: u64 = proof["recordIndex"].as_str().unwrap().parse().unwrap();
    let (checkpoint, signature) = checkpoint_from_evidence(&proof["checkpoint"]);
    verify_record(
        &checkpoint,
        &leaf,
        &siblings,
        &bits,
        index,
        &pq_public_key(),
        &signature,
    )
    .map_err(|e| e.code())
}

fn verify_served_record(proof: &Value, content_hash: &str) {
    assert_eq!(
        proof["recordSiblings"].as_array().map(Vec::len),
        Some(SNAPSHOT_DEPTH),
        "one sibling per level of the snapshot tree"
    );
    check_served_record(proof, content_hash)
        .expect("the served record evidence must verify under the fixture key");
}

fn file_form(shard_id: &str, body: &str) -> Form {
    Form::new()
        .part(
            "file",
            Part::bytes(body.as_bytes().to_vec()).file_name("test.txt"),
        )
        .text("shard_id", shard_id.to_owned())
}

async fn ingest_file(h: &common::TestHarness, shard_id: &str, body: &str) -> Value {
    let resp = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(file_form(shard_id, body))
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(resp.status(), 201, "file ingest must succeed");
    resp.json().await.expect("ingest JSON")
}

async fn register_shard(h: &common::TestHarness, shard_id: &str) {
    let resp = h
        .client
        .post(common::url(h, "/admin/shards"))
        .header("x-admin-key", &h.admin_key)
        .json(&serde_json::json!({ "shard_id": shard_id }))
        .send()
        .await
        .expect("POST /admin/shards");
    assert!(
        resp.status() == 201 || resp.status() == 409,
        "register_shard: unexpected status {}",
        resp.status()
    );
}

/// A schema-valid format-3 `own_checkpoints` row with placeholder roots and
/// signature: a planted row no verified-only route may serve. The root is
/// unique per `(shard, tree_size)` so the dedup index never collapses two
/// fixtures.
async fn insert_checkpoint(
    pool: &PgPool,
    shard_id: &str,
    tree_size: i64,
    checkpoint_timestamp: i64,
) {
    let root = blake3::hash(format!("{shard_id}/{tree_size}").as_bytes())
        .to_hex()
        .to_string();
    let path = serde_json::json!({
        "path_elements": vec!["00".repeat(32); 20],
        "path_indices": vec![0; 20],
    });
    let pq = serde_json::json!({
        "key_id_hex": "22".repeat(32),
        "signature_hex": "00".repeat(29_792),
    });
    sqlx::query(
        "INSERT INTO own_checkpoints
             (format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, anchor_hash, transition_original_root,
              transition_leaf, transition_path, blake3_smt_root, pq_signature)
         VALUES (3, 'shard', $1, $2, $3, $4, $5, $2, $2, $6, $2, $7)",
    )
    .bind(shard_id)
    .bind(&root)
    .bind(tree_size)
    .bind(checkpoint_timestamp)
    .bind(vec![0u8; 32])
    .bind(path)
    .bind(pq)
    .execute(pool)
    .await
    .expect("insert placeholder own_checkpoints row");
}

// ── GET /monitor/checkpoints, /monitor/checkpoints/latest ──────────────────

#[tokio::test]
async fn checkpoints_latest_and_list_scope_by_shard_newest_first() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-cp");
    register_shard(h, &shard).await;
    // Pin quorum off for this shard, so the `off` witness labels below hold
    // whatever OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD the environment sets.
    sqlx::query("UPDATE shards SET checkpoint_quorum_threshold_override = 1 WHERE shard_id = $1")
        .bind(&shard)
        .execute(&pool)
        .await
        .expect("pin the shard's quorum threshold to 1");

    // No checkpoint yet for this never-before-seen shard.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}"),
        ))
        .send()
        .await
        .expect("GET latest (none yet)");
    assert_eq!(resp.status(), 404);

    // Real signed checkpoints at sizes 1, 2, 3.
    for i in 0..3 {
        ingest_file(h, &shard, &common::unique_id(&format!("monitor-cp-{i}"))).await;
        checkpoint_shard(&pool, &shard).await;
    }
    // Planted unverifiable rows: one huge, shadowing by size if served,
    // and one on another shard that must never leak into this shard.
    insert_checkpoint(&pool, &shard, 1_000_000, 1_700_000_999).await;
    let other_shard = common::unique_id("monitor-cp-other");
    insert_checkpoint(&pool, &other_shard, 999, 1_700_000_999).await;

    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}"),
        ))
        .send()
        .await
        .expect("GET latest");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(
        body["size"], "3",
        "latest must be the newest verified checkpoint, not the planted row"
    );
    assert_eq!(body["formatVersion"], "3");
    assert_eq!(body["shardId"], shard);
    assert_eq!(body["anchoring"], "unanchored");
    // Evidence mode label: quorum is off for this shard, so the
    // stored-evidence witness label is off and asserts no satisfaction.
    assert_eq!(body["witness"]["witnessStatus"], "off");
    assert_eq!(body["witness"]["counted"], 0);
    // ADR-0048 step 5 item 2: no Ed25519 anchor leg on monitor rows.
    assert!(body.get("ed25519PubkeyHex").is_none(), "{body}");
    assert!(body.get("ed25519SignatureHex").is_none(), "{body}");

    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints?shard_id={shard}&limit=2"),
        ))
        .send()
        .await
        .expect("GET list");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    let checkpoints = body["checkpoints"].as_array().expect("checkpoints array");
    assert_eq!(checkpoints.len(), 2, "limit=2 must cap the result");
    assert_eq!(checkpoints[0]["size"], "3", "list must be newest-first");
    assert_eq!(checkpoints[1]["size"], "2");
    assert!(
        checkpoints
            .iter()
            .all(|c| c["shardId"] == shard
                && c["anchoring"] == "unanchored"
                && c["witness"]["witnessStatus"] == "off"),
        "no other shard's or planted row may appear, and every row is          labelled unanchored: {checkpoints:?}"
    );
}

#[tokio::test]
async fn checkpoints_reject_malformed_shard_id() {
    let h = common::boot().await;

    let resp = h
        .client
        .get(common::url(
            h,
            "/monitor/checkpoints/latest?shard_id=has%20a%20space",
        ))
        .send()
        .await
        .expect("GET with bad shard_id");
    assert_eq!(resp.status(), 422);
}

// ── GET /monitor/proof/{content_hash} ───────────────────────────────────────

#[tokio::test]
async fn proof_is_pending_until_a_checkpoint_covers_the_record() {
    let h = common::boot().await;
    let shard = common::unique_id("monitor-proof-pending");
    register_shard(h, &shard).await;
    let ingested = ingest_file(h, &shard, &common::unique_id("pending-body")).await;
    let content_hash = ingested["content_hash"].as_str().unwrap().to_owned();

    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/proof/{content_hash}")))
        .send()
        .await
        .expect("GET proof before any checkpoint");
    // Records carry no signature of their own (ADR-0048): until a checkpoint
    // signs a root covering the record there is nothing verifiable to serve.
    assert_eq!(resp.status(), 503);
}

#[tokio::test]
async fn reupload_of_a_pre_blake3_record_is_refused_not_adopted() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-legacy-reupload");
    register_shard(h, &shard).await;
    let body = common::unique_id("legacy-body");
    let content_hash = blake3::hash(body.as_bytes()).to_hex().to_string();
    // A row from before the break: no original_root, never snapshotted.
    let proof_id = common::unique_id("legacy-proof");
    sqlx::query(
        "INSERT INTO ingest_records
             (proof_id, shard_id, record_type, record_id, version, content_hash,
              ledger_entry_hash, ts)
         VALUES ($1, $2, 'file', $1, 1, $3, $3, now())",
    )
    .bind(&proof_id)
    .bind(&shard)
    .bind(&content_hash)
    .execute(&pool)
    .await
    .expect("insert pre-BLAKE3 row");

    let resp = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(file_form(&shard, &body).text("record_id", proof_id.clone()))
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(resp.status(), 409);
    let detail: Value = resp.json().await.expect("409 JSON");
    assert!(
        detail
            .to_string()
            .contains("predates the BLAKE3 snapshot tree"),
        "{detail}"
    );
    let (index, suite): (Option<i64>, Option<i16>) = sqlx::query_as(
        "SELECT snapshot_index, snapshot_suite FROM ingest_records WHERE proof_id = $1",
    )
    .bind(&proof_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (index, suite),
        (None, None),
        "the legacy row must not join the new tree"
    );
}

#[tokio::test]
async fn proof_serves_an_independently_verifiable_witness() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-proof");
    register_shard(h, &shard).await;

    // Two records, checkpointed after the second: the first record's evidence
    // must come from the size-2 tree, not from a per-record signature.
    let first = ingest_file(h, &shard, &common::unique_id("monitor-proof-body")).await;
    ingest_file(h, &shard, &common::unique_id("monitor-proof-body-2")).await;
    let content_hash = first["content_hash"].as_str().unwrap().to_owned();
    let row = checkpoint_shard(&pool, &shard).await;
    assert_eq!(row.tree_size, 2);
    // The shard keeps growing after its latest signed checkpoint. The loader
    // must not stage the unsigned tail in memory and the served witness must
    // still fold to the older signed size-2 root.
    ingest_file(h, &shard, &common::unique_id("monitor-unsigned-tail")).await;
    let prefix = load_signed_prefix(&pool, &shard, row.tree_size)
        .await
        .expect("load signed prefix");
    assert_eq!(
        prefix.iter().map(|r| r.snapshot_index).collect::<Vec<_>>(),
        vec![0, 1],
    );
    // A planted huge row must not shadow the signed checkpoint (PR-6).
    insert_checkpoint(&pool, &shard, 1_000_000, 1_700_000_999).await;

    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/proof/{content_hash}")))
        .send()
        .await
        .expect("GET proof");
    let status = resp.status();
    let proof: Value = resp.json().await.expect("JSON");
    assert_eq!(status, 200, "body: {proof:?}");

    assert_eq!(proof["contentHash"], content_hash);
    assert_eq!(proof["shardId"], shard);
    assert_eq!(proof["recordIndex"], "0");
    assert_eq!(proof["checkpoint"]["checkpointId"], row.id.to_string());
    assert_eq!(proof["checkpoint"]["size"], "2");
    assert_eq!(
        proof["serverReportsValid"], true,
        "a checkpointed record's evidence must self-verify: {proof:?}"
    );
    assert_eq!(proof["anchoring"], "unanchored");
    verify_served_record(&proof, &content_hash);

    // Binding, not agreement: each mutation is refused for its own reason.
    let mut moved = proof.clone();
    moved["recordIndex"] = Value::from("1");
    assert_eq!(
        check_served_record(&moved, &content_hash),
        Err("record:index_mismatch".to_owned()),
        "the direction bits must bind the record's index"
    );
    let mut moved = proof.clone();
    moved["recordSiblings"][0] = Value::from("ab".repeat(32));
    assert_eq!(
        check_served_record(&moved, &content_hash),
        Err("record:root_mismatch".to_owned()),
        "a changed sibling must not fold to the signed root"
    );
    let mut moved = proof.clone();
    moved["checkpoint"]["signedAtUnix"] = Value::from("1");
    assert_eq!(
        check_served_record(&moved, &content_hash),
        Err("signature:invalid_signature".to_owned()),
        "the signature must cover the checkpoint's signing time"
    );
}

#[tokio::test]
async fn proof_rejects_malformed_hash_and_404s_on_unknown_hash() {
    let h = common::boot().await;

    let resp = h
        .client
        .get(common::url(h, "/monitor/proof/not-a-hash"))
        .send()
        .await
        .expect("GET malformed hash");
    assert_eq!(resp.status(), 422);

    let unknown = "ab".repeat(32);
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/proof/{unknown}")))
        .send()
        .await
        .expect("GET unknown hash");
    assert_eq!(resp.status(), 404);
}

// ── GET /ingest/records/hash/{hash}/inclusion ──────────────────────────────

#[tokio::test]
async fn inclusion_serves_the_monitor_witness_for_the_record() {
    let h = common::boot().await;
    let shard = common::unique_id("inclusion");
    register_shard(h, &shard).await;

    let body = common::unique_id("inclusion-body");
    let ingested = ingest_file(h, &shard, &body).await;
    let content_hash = ingested["content_hash"]
        .as_str()
        .expect("contentHash")
        .to_owned();
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    checkpoint_shard(&pool, &shard).await;

    let fetch = |path: String| async move {
        let resp = h
            .client
            .get(common::url(h, &path))
            .send()
            .await
            .expect("GET");
        let status = resp.status();
        let json: Value = resp.json().await.expect("JSON");
        assert_eq!(status, 200, "{path}: {json:?}");
        json
    };
    // Upper-case input: the route must normalise exactly as /monitor/proof does.
    let inclusion = fetch(format!(
        "/ingest/records/hash/{}/inclusion",
        content_hash.to_uppercase()
    ))
    .await;
    let monitor = fetch(format!("/monitor/proof/{content_hash}")).await;

    // Same loader, so the same witness byte for byte: the two routes cannot
    // disagree about a record.
    assert_eq!(inclusion, monitor);
    assert_eq!(inclusion["contentHash"], content_hash);
    assert!(
        inclusion.get("proofJson").is_none()
            && inclusion.get("circuit").is_none()
            && inclusion.get("signatureR8x").is_none(),
        "the replacement for zk_bundle carries the path and checkpoint, no Groth16 proof \
         or per-record BJJ signature: {inclusion:?}"
    );

    // Independent re-verification with the offline primitive, not the
    // server's own `serverReportsValid`.
    verify_served_record(&inclusion, &content_hash);
}

#[tokio::test]
async fn inclusion_rejects_malformed_hash_and_404s_on_unknown_hash() {
    let h = common::boot().await;

    let resp = h
        .client
        .get(common::url(h, "/ingest/records/hash/not-a-hash/inclusion"))
        .send()
        .await
        .expect("GET malformed hash");
    assert_eq!(resp.status(), 422);

    let unknown = "cd".repeat(32);
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/ingest/records/hash/{unknown}/inclusion"),
        ))
        .send()
        .await
        .expect("GET unknown hash");
    assert_eq!(resp.status(), 404);
}

// ── GET /monitor/proof/blake3/{content_hash} ────────────────────────────────

#[tokio::test]
async fn blake3_proof_serves_an_independently_verifiable_witness() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-blake3");
    register_shard(h, &shard).await;

    let body = common::unique_id("monitor-blake3-body");
    let ingested = ingest_file(h, &shard, &body).await;
    let content_hash = ingested["content_hash"]
        .as_str()
        .expect("contentHash")
        .to_owned();

    let shard_root_hex = checkpoint_shard(&pool, &shard).await.blake3_smt_root;
    // A planted huge row must not shadow the signed checkpoint (PR-6).
    insert_checkpoint(&pool, &shard, 1_000_000, 1_700_000_999).await;

    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/proof/blake3/{content_hash}"),
        ))
        .send()
        .await
        .expect("GET blake3 proof");
    let status = resp.status();
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(status, 200, "body: {body:?}");

    assert_eq!(body["contentHash"], content_hash);
    assert_eq!(body["shardId"], shard);
    assert_eq!(body["blake3SmtRoot"], shard_root_hex);
    assert_eq!(
        body["serverReportsValid"], true,
        "a freshly ingested record's own witness must self-verify: {body:?}"
    );
    assert_eq!(body["proofKind"], "existence");
    assert_eq!(body["checkpointTreeSize"], "1");
    assert_eq!(body["anchoring"], "unanchored");

    // Independent re-verification: the offline crypto primitive, not this
    // server's own verdict.
    let proof: olympus_crypto::smt::Proof =
        serde_json::from_value(body["proof"].clone()).expect("proof deserializes");
    let shard_root: [u8; 32] = hex::decode(&shard_root_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    assert!(
        olympus_crypto::smt::verify_proof_against_shard_root(&proof, &shard, &shard_root),
        "served proof must independently fold to the attested shard root"
    );
    let (checkpoint, signature) = checkpoint_from_evidence(&body["checkpoint"]);
    assert_eq!(hex::encode(checkpoint.blake3_smt_root), shard_root_hex);
    // The root is the one the checkpoint signed: verify that signature over
    // the statement rebuilt from the served fields.
    verify_checkpoint_signature(&checkpoint, &signature)
        .expect("the checkpoint carrying this SMT root must be signed by the fixture key");
}

#[tokio::test]
async fn blake3_proof_rejects_malformed_hash_and_404s_on_unknown_hash() {
    let h = common::boot().await;

    let resp = h
        .client
        .get(common::url(h, "/monitor/proof/blake3/not-a-hash"))
        .send()
        .await
        .expect("GET malformed hash");
    assert_eq!(resp.status(), 422);

    let unknown = "cd".repeat(32);
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/proof/blake3/{unknown}")))
        .send()
        .await
        .expect("GET unknown hash");
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn blake3_proof_503s_when_shard_has_no_attestation_yet() {
    let h = common::boot().await;
    let shard = common::unique_id("monitor-blake3-noattest");
    register_shard(h, &shard).await;

    let body = common::unique_id("monitor-blake3-noattest-body");
    let ingested = ingest_file(h, &shard, &body).await;
    let content_hash = ingested["content_hash"]
        .as_str()
        .expect("contentHash")
        .to_owned();

    // No own_checkpoints row for this shard at all: the record exists and is
    // provable, but nothing has signed a BLAKE3 root covering it yet.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/proof/blake3/{content_hash}"),
        ))
        .send()
        .await
        .expect("GET blake3 proof (no attestation)");
    assert_eq!(resp.status(), 503);
}

// ── GET /monitor/proof/blake3/absence ───────────────────────────────────────

/// Copy `id` as a strictly newer row whose SLH-DSA signature has one byte
/// flipped: a checkpoint the server must refuse to serve absence against.
async fn insert_forged_newer_copy(pool: &PgPool, id: uuid::Uuid) {
    sqlx::query(
        "INSERT INTO own_checkpoints
             (format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
              checkpoint_timestamp, anchor_hash, transition_original_root,
              transition_leaf, transition_path, blake3_smt_root, pq_signature,
              dedup_enforced)
         SELECT format_version, checkpoint_scope, shard_id, ledger_root, tree_size,
                checkpoint_timestamp + 100, anchor_hash, transition_original_root,
                transition_leaf, transition_path, blake3_smt_root,
                jsonb_set(pq_signature, '{signature_hex}', to_jsonb(
                    CASE WHEN left(pq_signature->>'signature_hex', 1) = '0' THEN '1' ELSE '0' END
                    || substr(pq_signature->>'signature_hex', 2))),
                FALSE
           FROM own_checkpoints WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("insert forged newer checkpoint");
}

fn absence_url(h: &common::TestHarness, shard: &str) -> String {
    common::url(
        h,
        &format!(
            "/monitor/proof/blake3/absence?shard_id={shard}&record_type=contract&record_id=absent-document&version=0"
        ),
    )
}

#[tokio::test]
async fn blake3_absence_requires_an_api_key() {
    let h = common::boot().await;
    let shard = common::unique_id("monitor-blake3-absence-auth");

    let resp = h
        .client
        .get(absence_url(h, &shard))
        .send()
        .await
        .expect("GET absence without a key");
    assert_eq!(
        resp.status(),
        401,
        "the absence route must not be anonymously reachable"
    );
}

/// The route's scope gate is `read`/`verify`/`admin`; a key holding only
/// `write` must be forbidden before the handler reads any checkpoint. Scopes
/// are per-key, so minting `["write"]` on a fresh account (whose registration
/// key carries `read`/`verify`) yields a true write-only principal.
#[tokio::test]
async fn blake3_absence_forbids_a_write_only_key() {
    let h = common::boot().await;
    let shard = common::unique_id("monitor-blake3-absence-write-only");
    let (user_id, _) = common::register_user(h, "monitor-blake3-absence-write-only").await;

    let mint = common::post_admin_json(
        &h.client,
        &common::url(h, &format!("/admin/users/{user_id}/keys")),
        &h.admin_key,
        &serde_json::json!({ "name": "write-only-absence", "scopes": ["write"] }),
    )
    .await;
    assert_eq!(
        mint.status(),
        200,
        "admin write-only key mint should be 200"
    );
    let mint_body: Value = mint.json().await.expect("JSON");
    let raw_key = mint_body["raw_key"].as_str().expect("raw_key").to_owned();

    let resp = h
        .client
        .get(absence_url(h, &shard))
        .header("x-api-key", raw_key)
        .send()
        .await
        .expect("GET absence with a write-only key");
    assert_eq!(
        resp.status(),
        403,
        "a key without read/verify/admin must be forbidden, not served an \
         absence proof"
    );
    let body: Value = resp.json().await.expect("JSON");
    let detail = body["detail"].as_str().expect("detail");
    assert!(
        detail.contains("read") && detail.contains("verify"),
        "the 403 must name the scopes the absence route requires, got: {detail}"
    );
}

/// Ingest one record so the shard has a tip, and checkpoint it.
async fn checkpointed_shard(
    h: &common::TestHarness,
    pool: &PgPool,
    prefix: &str,
) -> (String, OwnCheckpointRow) {
    let shard = common::unique_id(prefix);
    register_shard(h, &shard).await;
    ingest_file(h, &shard, &common::unique_id(&format!("{prefix}-body"))).await;
    let row = checkpoint_shard(pool, &shard).await;
    (shard, row)
}

#[tokio::test]
async fn blake3_absence_refuses_when_the_latest_checkpoint_does_not_verify() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (shard, row) = checkpointed_shard(h, &pool, "monitor-blake3-absence-forged").await;

    // Fixture guard: before the forgery the route serves, so the 503 below
    // comes from the forged row and not from an empty or broken shard.
    let resp = h
        .client
        .get(absence_url(h, &shard))
        .header("x-api-key", &h.api_key)
        .send()
        .await
        .expect("GET absence against the signed row");
    assert_eq!(resp.status(), 200);

    insert_forged_newer_copy(&pool, row.id).await;
    let resp = h
        .client
        .get(absence_url(h, &shard))
        .header("x-api-key", &h.api_key)
        .send()
        .await
        .expect("GET absence above a forged checkpoint");
    let status = resp.status();
    let body: Value = resp.json().await.expect("JSON");
    // Fail closed: the newest checkpoint is what the shard claims now, and an
    // absence answer against an older root would be stale by construction.
    assert_eq!(status, 503, "body: {body:?}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("signature does not verify"),
        "the 503 must name the signature failure: {body:?}"
    );
}

#[tokio::test]
async fn blake3_absence_serves_a_proof_bound_to_the_signed_root() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let (shard, row) = checkpointed_shard(h, &pool, "monitor-blake3-absence-signed").await;
    let root_hex = row.blake3_smt_root.clone();

    let resp = h
        .client
        .get(absence_url(h, &shard))
        .header("x-api-key", &h.api_key)
        .send()
        .await
        .expect("GET absence against a signed row");
    let status = resp.status();
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(status, 200, "body: {body:?}");

    assert_eq!(body["shardId"], shard);
    assert_eq!(body["blake3SmtRoot"], root_hex);
    assert_eq!(body["checkpoint"]["size"], "1");
    assert_eq!(body["proofKind"], "non_existence");
    assert_eq!(body["checkpointTreeSize"], "1");
    assert_eq!(body["anchoring"], "unanchored");

    let proof: olympus_crypto::smt::Proof =
        serde_json::from_value(body["proof"].clone()).expect("proof deserializes");
    let olympus_crypto::smt::Proof::NonExistence(absence) = &proof else {
        panic!("an absent key must produce a non-existence proof");
    };
    let root: [u8; 32] = hex::decode(&root_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    assert!(
        olympus_crypto::smt::verify_nonexistence_proof_against_shard_root(absence, &shard, &root),
        "the served proof must independently fold to the signed shard root"
    );
    let (checkpoint, signature) = checkpoint_from_evidence(&body["checkpoint"]);
    assert_eq!(checkpoint.blake3_smt_root, root);
    verify_checkpoint_signature(&checkpoint, &signature)
        .expect("the root the absence folds to must be signed by the fixture key");
}

// ── GET /monitor/mmd/{content_hash} ─────────────────────────────────────────

#[tokio::test]
async fn mmd_reports_pending_then_covered_within_policy() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-mmd");
    register_shard(h, &shard).await;

    let body = common::unique_id("monitor-mmd-body");
    let ingested = ingest_file(h, &shard, &body).await;
    let content_hash = ingested["content_hash"].as_str().unwrap().to_owned();

    // No covering checkpoint exists yet: the record was just ingested, so
    // elapsed time is near-zero and well inside the default 24h MMD.
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/mmd/{content_hash}")))
        .send()
        .await
        .expect("GET mmd (pending)");
    assert_eq!(resp.status(), 200);
    let body_json: Value = resp.json().await.expect("JSON");
    assert_eq!(body_json["status"], "pending_within_policy");
    assert!(body_json["firstCoveringCheckpoint"].is_null());
    let snapshot_size = body_json["snapshotSize"].as_i64().expect("snapshotSize");
    let ingested_at = body_json["ingestedAtUnix"]
        .as_i64()
        .expect("ingestedAtUnix");

    // These planted rows would cover the record, but neither verifies, so
    // MMD must stay pending. Keep both above the actual tree tip: a row at
    // the tip would also enter the signer's continuity check and correctly
    // defer the first real signature when no retained anchor verifies.
    insert_checkpoint(&pool, &shard, snapshot_size + 1, ingested_at + 30).await;
    insert_checkpoint(&pool, &shard, 1_000_000, ingested_at + 30).await;
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/mmd/{content_hash}")))
        .send()
        .await
        .expect("GET mmd (planted rows only)");
    assert_eq!(resp.status(), 200);
    let body_json: Value = resp.json().await.expect("JSON");
    assert_eq!(
        body_json["status"], "pending_within_policy",
        "planted rows must not cover: {body_json:?}"
    );
    assert!(body_json["firstCoveringCheckpoint"].is_null());

    // The real signed checkpoint covers it, within policy.
    let row = checkpoint_shard(&pool, &shard).await;
    assert_eq!(row.tree_size, snapshot_size);
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/mmd/{content_hash}")))
        .send()
        .await
        .expect("GET mmd (covered)");
    assert_eq!(resp.status(), 200);
    let body_json: Value = resp.json().await.expect("JSON");
    assert_eq!(body_json["status"], "covered_within_policy");
    assert_eq!(
        body_json["firstCoveringCheckpoint"]["size"],
        snapshot_size.to_string()
    );
    assert_eq!(
        body_json["firstCoveringCheckpoint"]["anchoring"],
        "unanchored"
    );
    // Breach classification (covered late / pending past policy) is pinned
    // by the pure `classify` unit tests in `api::monitor::mmd`: a real
    // checkpoint's signed timestamp cannot be moved to forge a breach here.
}

#[tokio::test]
async fn mmd_404s_on_unknown_content_hash() {
    let h = common::boot().await;
    let unknown = "cd".repeat(32);
    let resp = h
        .client
        .get(common::url(h, &format!("/monitor/mmd/{unknown}")))
        .send()
        .await
        .expect("GET mmd unknown");
    assert_eq!(resp.status(), 404);
}

/// Phase 3 PR-2: consistency proof serving through both doors (the
/// federation door only in `federation` builds). Real
/// checkpoints at sizes 3 and 5; the served envelope is folded here
/// against the size-3 root taken from the checkpoint row itself, never
/// trusting a server verdict. Implausible anchor sizes refuse.
#[tokio::test]
async fn consistency_proof_serving_both_doors() {
    use olympus_crypto::snapshot_tree::{empty_hashes, verify_consistency};

    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.expect("pool");
    let shard = common::unique_id("monitor-consistency");
    register_shard(h, &shard).await;
    for i in 0..3 {
        ingest_file(h, &shard, &common::unique_id(&format!("consistency-a-{i}"))).await;
    }
    let prior = checkpoint_shard(&pool, &shard).await;
    assert_eq!(prior.tree_size, 3);
    for i in 0..2 {
        ingest_file(h, &shard, &common::unique_id(&format!("consistency-b-{i}"))).await;
    }
    let latest = checkpoint_shard(&pool, &shard).await;
    assert_eq!(latest.tree_size, 5);

    let fold = |env: &Value, prior_size: u64, prior_root: &Hash32| {
        let nodes: Vec<Hash32> = env["nodes"]
            .as_array()
            .expect("nodes array")
            .iter()
            .map(unhex32)
            .collect();
        verify_consistency(
            &shard,
            prior_size,
            prior_root,
            5,
            &unhex32(&Value::from(latest.ledger_root.clone())),
            &nodes,
            &unhex32(&env["digest"]),
        )
        .expect("served consistency proof must fold to both checkpoint roots");
        assert_eq!(env["prior_size"].as_u64(), Some(prior_size));
        assert!(
            env.get("prior_root").is_none(),
            "prior_root absent by design"
        );
    };

    // Monitor door, anchored at the size-3 checkpoint.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}&anchor_size=3"),
        ))
        .send()
        .await
        .expect("GET latest anchor_size=3");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(body["anchoring"], "consistency-proof");
    fold(
        &body["consistency"],
        3,
        &unhex32(&Value::from(prior.ledger_root.clone())),
    );

    // Genesis anchor folds from the empty root.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}&anchor_size=0"),
        ))
        .send()
        .await
        .expect("GET latest anchor_size=0");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    fold(&body["consistency"], 0, &empty_hashes()[SNAPSHOT_DEPTH]);

    // No anchor_size: labelled unanchored, no envelope.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}"),
        ))
        .send()
        .await
        .expect("GET latest");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    assert_eq!(body["anchoring"], "unanchored");
    assert!(body.get("consistency").is_none());

    // Implausible anchor (no checkpoint at size 4) refuses; anchor past
    // the latest size is a validation error.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}&anchor_size=4"),
        ))
        .send()
        .await
        .expect("GET latest anchor_size=4");
    assert_eq!(resp.status(), 404);
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/latest?shard_id={shard}&anchor_size=6"),
        ))
        .send()
        .await
        .expect("GET latest anchor_size=6");
    assert_eq!(resp.status(), 422);

    // Publisher selects the exact timestamped checkpoint even after the tip advances.
    ingest_file(h, &shard, &common::unique_id("consistency-newer")).await;
    let newer = checkpoint_shard(&pool, &shard).await;
    assert_eq!(newer.tree_size, 6);
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/monitor/checkpoints/consistency?shard_id={shard}&prior_size=3&size=5"),
        ))
        .send()
        .await
        .expect("GET consistency to historical size");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("JSON");
    fold(&body, 3, &unhex32(&Value::from(prior.ledger_root.clone())));

    // Federation door serves the same envelope for the same sizes. The
    // route is mounted only in `federation` builds, which the api_db
    // suite does not enable by default; CI's `federation-check` job runs
    // this test with the feature on.
    #[cfg(feature = "federation")]
    {
        let resp = h
            .client
            .post(common::url(h, "/federation/consistency-proof"))
            .json(&serde_json::json!({
                "shard_id": shard,
                "prior_size": 3,
                "size": 5,
            }))
            .send()
            .await
            .expect("POST /federation/consistency-proof");
        assert_eq!(resp.status(), 200);
        let env: Value = resp.json().await.expect("JSON");
        fold(&env, 3, &unhex32(&Value::from(prior.ledger_root.clone())));

        // Non-checkpoint target size refuses at the federation door too.
        let resp = h
            .client
            .post(common::url(h, "/federation/consistency-proof"))
            .json(&serde_json::json!({
                "shard_id": shard,
                "prior_size": 3,
                "size": 4,
            }))
            .send()
            .await
            .expect("POST consistency-proof size=4");
        assert_eq!(resp.status(), 404);
    }
    // Without the feature the path is not routed: the server answers
    // its 501 fallback rather than serving or refusing a proof.
    #[cfg(not(feature = "federation"))]
    {
        let resp = h
            .client
            .post(common::url(h, "/federation/consistency-proof"))
            .json(&serde_json::json!({
                "shard_id": shard,
                "prior_size": 3,
                "size": 5,
            }))
            .send()
            .await
            .expect("POST /federation/consistency-proof");
        assert_eq!(resp.status(), 501);
        let body: Value = resp.json().await.expect("JSON");
        assert_eq!(body["error"], "not_implemented");
    }
}
