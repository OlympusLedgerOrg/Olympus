// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! A shard's checkpoints across trust-list renewals (ADR-0041 step 6 and
//! Amendment 2).
//!
//! One test, in its own binary: installing a snapshot changes checkpoint
//! trust for the whole process. It drives the real producer and the served
//! routes through a renewal that replaces the checkpoint key.

#[path = "common/checkpoint_pq_key.rs"]
#[allow(clippy::duplicate_mod)]
mod checkpoint_pq_key;
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use olympus_crypto::checkpoint_pq::checkpoint_pq_key_id;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::trust_list::{
    snapshot_digest_v2, PqPubKey, TrustListSnapshotV2, TrustRole, TrustedIssuerEntry,
    TRUST_SNAPSHOT_FORMAT_VERSION_V2,
};
use olympus_tauri_lib::anchoring::own_checkpoint::{build_and_persist_for_shard, OwnCheckpointRow};
use olympus_tauri_lib::trust::{
    runtime, FreshnessLimit, SnapshotTrustResolver, TrustFreshnessConfig,
};
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use sqlx::PgPool;

fn public_key(key: &SlhDsaSigningKey) -> [u8; 64] {
    key.public_key_bytes().try_into().unwrap()
}

fn unix_now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    elapsed.as_secs() as i64
}

async fn ingest(h: &common::TestHarness, shard: &str) {
    let content = json!({ "id": common::unique_id("record") }).to_string();
    let part = Part::bytes(content.into_bytes())
        .file_name("record.json")
        .mime_str("application/json")
        .unwrap();
    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .text("shard_id", shard.to_owned())
                .part("file", part),
        )
        .send()
        .await
        .unwrap();
    let status = response.status();
    assert!(
        status.is_success(),
        "{status}: {}",
        response.text().await.unwrap()
    );
}

async fn sign(
    pool: &PgPool,
    key: &Arc<SlhDsaSigningKey>,
    shard: &str,
) -> Result<OwnCheckpointRow, String> {
    let row = build_and_persist_for_shard(pool, Some(key), shard).await?;
    Ok(row.expect("the shard is ready to checkpoint"))
}

async fn get(h: &common::TestHarness, path: &str) -> (u16, Value) {
    let response = common::get_admin(&h.client, &common::url(h, path), &h.admin_key).await;
    (response.status().as_u16(), response.json().await.unwrap())
}

/// A checkpoint grant: the key and its window, end exclusive.
type Grant<'a> = (&'a SlhDsaSigningKey, i64, i64);

/// A trust list issued at `issued_at` with exactly these grants: the first
/// one, or the successor of `prev`.
fn trust_list(
    prev: Option<&TrustListSnapshotV2>,
    issued_at: i64,
    grants: &[Grant],
) -> TrustListSnapshotV2 {
    let role = TrustRole::CheckpointAuthority;
    TrustListSnapshotV2 {
        format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
        sequence: prev.map_or(1, |prev| prev.sequence + 1),
        issued_at,
        expires_at: issued_at + 3_600,
        activation_at: issued_at,
        previous_snapshot_digest: prev.map(snapshot_digest_v2),
        active_roles: BTreeSet::from([role]),
        entries: grants
            .iter()
            .map(|(key, valid_from, valid_until)| TrustedIssuerEntry {
                pubkey: PqPubKey::slh_dsa_sha2_256s(public_key(key)),
                roles: BTreeSet::from([role]),
                valid_from: *valid_from,
                valid_until: *valid_until,
            })
            .collect(),
        rotation_policies: BTreeMap::new(),
        recovery_keys: BTreeMap::new(),
    }
}

/// Make `next` the process's Active list, once Amendment 2's rule admits its
/// windows after `prev`, as the node requires before it accepts a renewal.
async fn activate(prev: Option<&TrustListSnapshotV2>, next: &TrustListSnapshotV2) {
    if let Some(prev) = prev {
        next.check_history_carried_forward(prev)
            .expect("a renewal the node would accept");
    }
    let bounds = TrustFreshnessConfig {
        max_age: FreshnessLimit::Unset,
        max_lifetime: FreshnessLimit::Unset,
    };
    runtime::publish(Arc::new(SnapshotTrustResolver::new(
        next.clone(),
        snapshot_digest_v2(next),
        bounds,
    )))
    .await;
}

#[tokio::test]
async fn a_renewal_that_carries_a_retired_key_forward_keeps_its_checkpoints() {
    let h = common::boot().await;
    let pool = PgPool::connect(&h.database_url).await.unwrap();
    let shard = common::unique_id("renewal");
    let created = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &json!({ "shard_id": shard }),
    )
    .await;
    assert!(created.status().is_success(), "{}", created.status());

    let old = checkpoint_pq_key::checkpoint_signing_key();
    let new = Arc::new(SlhDsaSigningKey::from_seeds(&[1; 32], &[2; 32], &[3; 32]));
    let old_id = hex::encode(checkpoint_pq_key_id(&public_key(&old)));

    // Two checkpoints under the first list, which grants the old key.
    let genesis = unix_now();
    let list_1 = trust_list(None, genesis, &[(&old, genesis, genesis + 3_600)]);
    activate(None, &list_1).await;
    ingest(h, &shard).await;
    let first = sign(&pool, &old, &shard).await.unwrap();
    ingest(h, &shard).await;
    let second = sign(&pool, &old, &shard).await.unwrap();
    while unix_now() <= second.checkpoint_timestamp {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A renewal that leaves the old key out strands the shard: its history
    // verifies under nothing, so even the granted key may not extend it.
    let renewed = unix_now();
    let new_grant = (new.as_ref(), renewed, renewed + 3_600);
    let omits_old = trust_list(Some(&list_1), renewed, &[new_grant]);
    activate(Some(&list_1), &omits_old).await;
    ingest(h, &shard).await;
    let stranded = sign(&pool, &new, &shard).await.unwrap_err();
    assert!(stranded.contains("no anchor verified"), "{stranded}");
    // No later list can undo that: it may not restore the omitted window.
    let carried = [(old.as_ref(), genesis, renewed), new_grant];
    trust_list(Some(&omits_old), renewed, &carried)
        .check_history_carried_forward(&omits_old)
        .expect_err("the predecessor no longer grants the old key");

    // One that keeps the old key's window, closed at the renewal, does not.
    let list_2 = trust_list(Some(&list_1), renewed, &carried);
    activate(Some(&list_1), &list_2).await;
    let refused = sign(&pool, &old, &shard).await.unwrap_err();
    assert!(refused.contains("does not grant"), "{refused}");
    let third = sign(&pool, &new, &shard).await.unwrap();
    assert_eq!(third.tree_size, second.tree_size + 1);
    assert_ne!(third.pq_signature.key_id_hex, old_id);

    // A holder anchored before the renewal gets a proof up to the new tip,
    // and the old checkpoint still exports by ID, anchored.
    let latest = format!(
        "/monitor/checkpoints/latest?shard_id={shard}&anchor_size={}",
        first.tree_size
    );
    let (status, body) = get(h, &latest).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["consistency"]["prior_size"], first.tree_size);
    let bundle = format!("/api/admin/checkpoints/{}/bundle", second.id);
    let (status, body) = get(h, &format!("{bundle}?anchor_size={}", first.tree_size)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["consistency"]["anchor_root"], first.ledger_root);
    assert_eq!(body["pq_signature"]["key_id_hex"], old_id);

    // Dropping the key later revokes its history, without stranding a shard
    // that has a checkpoint under the new one.
    let list_3 = trust_list(Some(&list_2), renewed, &[new_grant]);
    activate(Some(&list_2), &list_3).await;
    let (status, body) = get(h, &bundle).await;
    assert_eq!(status, 409, "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(
        detail.contains(&old_id) && detail.contains("does not grant"),
        "{detail}"
    );
    ingest(h, &shard).await;
    let fourth = sign(&pool, &new, &shard).await.unwrap();
    assert_eq!(fourth.tree_size, third.tree_size + 1);
}
