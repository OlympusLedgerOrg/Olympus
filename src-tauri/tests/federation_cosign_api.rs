// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The two federation co-sign endpoints, driven through the router peers
//! reach: `POST /federation/checkpoint-cosign` and `POST /federation/cosign`.
//!
//! Every signature here is real. The binary is separate from
//! `federation_equivocation` because this node's checkpoint key is registered
//! once per process, and the tests there need it unset.
#![cfg(feature = "federation")]

#[path = "common/federation.rs"]
#[allow(dead_code)]
mod support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use olympus_crypto::checkpoint_quorum::{
    count_checkpoint_quorum_v3_approvals_unanchored, CheckpointPqPublicKey,
};
use olympus_crypto::checkpoint_v6::CheckpointV6;
use olympus_crypto::sbt_pq;
use olympus_crypto::snapshot_tree::{self, Hash32};
use olympus_tauri_lib::anchoring::checkpoint_pq::{generate_signing_key_file, CheckpointPqWire};
use olympus_tauri_lib::anchoring::{cron, AnchoringConfig};
use olympus_tauri_lib::federation::api::tor_router;
use olympus_tauri_lib::federation::checkpoint::PeerCheckpoint;
use olympus_tauri_lib::federation::peer::PeerNode;
use olympus_tauri_lib::federation::verify::verify_and_store;
use olympus_tauri_lib::ingest_provenance::IngestProvenance;
use olympus_tauri_lib::state::AppState;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use support::{
    approve, federation_config, insert_signing_peer, open_pool, signed_checkpoint, TestSigner,
    WITNESS_THRESHOLD,
};
use tower::ServiceExt as _;
use uuid::Uuid;

/// The signatures a requester may cost this node per minute
/// (`cosign_policy::COSIGN_RATE_LIMIT_PER_MINUTE`).
const BUDGET: usize = 20;

async fn post(state: &AppState, path: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = tor_router()
        .with_state(state.clone())
        .oneshot(request)
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn federated_state(pool: &PgPool) -> AppState {
    let mut state = AppState::new(Some(pool.clone()));
    state.federation_config = Some(federation_config());
    state
}

/// This node's checkpoint key, generated and then loaded the way a running
/// node loads it: by the anchor cron. Only the public half comes back.
async fn local_checkpoint_key(pool: &PgPool) -> CheckpointPqPublicKey {
    static LOCAL: tokio::sync::OnceCell<CheckpointPqPublicKey> = tokio::sync::OnceCell::const_new();
    *LOCAL
        .get_or_init(|| async {
            let dir = tempfile::tempdir().expect("key directory");
            let path = std::fs::canonicalize(dir.path())
                .expect("canonical key directory")
                .join("checkpoint-pq.key");
            let (public_key, _) =
                generate_signing_key_file(&path, "checkpoint").expect("generate checkpoint key");
            std::env::set_var("OLYMPUS_CHECKPOINT_PQ_KEY_FILE", &path);
            let cron = cron::spawn(
                pool.clone(),
                AnchoringConfig::default(),
                Arc::new(reqwest::Client::new()),
                IngestProvenance::default(),
            );
            // The endpoint answers 503 until the key is registered, and
            // anything else after that.
            let state = federated_state(pool);
            let probe = json!({
                "checkpoint": signed_checkpoint(
                    &TestSigner::operator_witness(), "probe", &leaves(1)
                ).0,
                "threshold": 2,
                "roster": [],
                "requester_approval": { "key_id_hex": "", "signature_hex": "" },
            });
            for _ in 0..600 {
                let (status, _) = post(&state, "/federation/checkpoint-cosign", &probe).await;
                if status != StatusCode::SERVICE_UNAVAILABLE {
                    // Before its first tick, so it wrote nothing.
                    cron.abort();
                    return hex::decode(public_key)
                        .expect("public key hex")
                        .try_into()
                        .expect("64-byte public key");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("the anchor cron did not register the checkpoint key");
        })
        .await
}

fn leaves(count: u8) -> Vec<Hash32> {
    (1..=count)
        .map(|i| *blake3::hash(&[i]).as_bytes())
        .collect()
}

/// A trusted peer whose shard is anchored here at `anchor_size` records.
struct Origin {
    signer: TestSigner,
    peer: PeerNode,
    shard: String,
}

impl Origin {
    async fn trusted(pool: &PgPool, anchor_size: u8) -> Self {
        let signer = TestSigner::random();
        let peer = insert_signing_peer(pool, &signer).await;
        set_trust(pool, peer.id, "trusted").await;
        let shard = format!("cosign-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let root = snapshot_tree::compute_root(&leaves(anchor_size)).expect("anchor root");
        sqlx::query(
            "INSERT INTO checkpoint_anchors
                 (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by)
             VALUES ($1, $2, $3, $4, 'pin', 'test')",
        )
        .bind(signer.key_id_hex())
        .bind(&shard)
        .bind(i64::from(anchor_size))
        .bind(hex::encode(root))
        .execute(pool)
        .await
        .expect("pin anchor");
        Self {
            signer,
            peer,
            shard,
        }
    }

    /// The origin's checkpoint of its first `size` records.
    fn checkpoint(&self, size: u8) -> (PeerCheckpoint, CheckpointV6) {
        signed_checkpoint(&self.signer, &self.shard, &leaves(size))
    }

    /// Deliver `checkpoint` through the receive path and return the status
    /// this node gave it.
    async fn gossip(&self, pool: &PgPool, checkpoint: &PeerCheckpoint) -> String {
        verify_and_store(pool, &federation_config(), &self.peer, checkpoint)
            .await
            .expect("receive checkpoint");
        let (status,): (String,) = sqlx::query_as(
            "SELECT acceptance_status FROM peer_checkpoints
              WHERE signer_key_id_hex = $1 AND shard_id = $2 AND tree_size = $3",
        )
        .bind(self.signer.key_id_hex())
        .bind(&self.shard)
        .bind(i64::try_from(checkpoint.tree_size).expect("small tree"))
        .fetch_one(pool)
        .await
        .expect("stored checkpoint");
        status
    }

    /// The co-sign request the origin sends to every roster member.
    fn request(
        &self,
        (checkpoint, statement): &(PeerCheckpoint, CheckpointV6),
        roster: &[CheckpointPqPublicKey],
    ) -> Value {
        cosign_request(
            checkpoint,
            roster,
            &approve(&self.signer, statement, &self.signer, roster),
        )
    }
}

async fn set_trust(pool: &PgPool, peer: Uuid, trust: &str) {
    sqlx::query("UPDATE peer_nodes SET trust_status = $1 WHERE id = $2")
        .bind(trust)
        .bind(peer)
        .execute(pool)
        .await
        .expect("set trust");
}

fn cosign_request(
    checkpoint: &PeerCheckpoint,
    roster: &[CheckpointPqPublicKey],
    approval: &CheckpointPqWire,
) -> Value {
    json!({
        "checkpoint": checkpoint,
        "threshold": WITNESS_THRESHOLD,
        "roster": roster.iter().map(hex::encode).collect::<Vec<_>>(),
        "requester_approval": approval,
    })
}

async fn cosign(state: &AppState, body: &Value) -> (StatusCode, Value) {
    post(state, "/federation/checkpoint-cosign", body).await
}

#[tokio::test]
async fn checkpoint_cosign_approves_only_what_this_node_verified() {
    let (pool, _pg) = open_pool().await;
    let local = local_checkpoint_key(&pool).await;
    let state = federated_state(&pool);
    let origin = Origin::trusted(&pool, 2).await;
    let roster = [origin.signer.public_key, local];

    // Size 4 skips a record, so without a consistency proof it is stored
    // but not anchored.
    let unanchored = origin.checkpoint(4);
    let status = origin.gossip(&pool, &unanchored.0).await;
    assert_ne!(status, "anchored_accepted");
    let (status, body) = cosign(&state, &origin.request(&unanchored, &roster)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let anchored = origin.checkpoint(3);
    let genuine = origin.request(&anchored, &roster);
    let (status, body) = cosign(&state, &genuine).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "not received yet: {body}");
    assert_eq!(origin.gossip(&pool, &anchored.0).await, "anchored_accepted");

    // One byte of the requester's signature changed.
    let mut forged = genuine.clone();
    let signature = forged["requester_approval"]["signature_hex"]
        .as_str()
        .expect("signature")
        .to_owned();
    let flipped = if signature.starts_with('0') { "1" } else { "0" };
    forged["requester_approval"]["signature_hex"] = json!(format!("{flipped}{}", &signature[1..]));
    let (status, body) = cosign(&state, &forged).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A roster member this node does not know.
    let stranger = TestSigner::random();
    let padded = [origin.signer.public_key, local, stranger.public_key];
    let (status, body) = cosign(&state, &origin.request(&anchored, &padded)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "unknown_roster_member", "{body}");

    let (status, body) = cosign(&state, &genuine).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approval = olympus_crypto::checkpoint_pq::CheckpointPqSignature {
        key_id: olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&local),
        signature: hex::decode(body["signature_hex"].as_str().expect("signature")).unwrap(),
    };
    assert_eq!(body["key_id_hex"], hex::encode(approval.key_id));
    let counted = count_checkpoint_quorum_v3_approvals_unanchored(
        &anchored.1,
        &origin.signer.key_id,
        WITNESS_THRESHOLD,
        &roster,
        &[approval],
    )
    .expect("valid roster");
    assert_eq!(counted.valid_approvals, 1, "the approval verifies");

    // The approval is cached now. The policy checks still come first.
    set_trust(&pool, origin.peer.id, "blocked").await;
    let (status, body) = cosign(&state, &genuine).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "blocked peer: {body}");
}

#[tokio::test]
async fn replaying_a_checkpoint_request_does_not_spend_the_origins_budget() {
    let (pool, _pg) = open_pool().await;
    let local = local_checkpoint_key(&pool).await;
    let state = federated_state(&pool);
    let origin = Origin::trusted(&pool, 2).await;
    let roster = [origin.signer.public_key, local];

    let third = origin.checkpoint(3);
    assert_eq!(origin.gossip(&pool, &third.0).await, "anchored_accepted");
    let request = origin.request(&third, &roster);
    let (status, first) = cosign(&state, &request).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    for attempt in 1..=BUDGET + 2 {
        let (status, body) = cosign(&state, &request).await;
        assert_eq!(status, StatusCode::OK, "replay {attempt}: {body}");
        assert_eq!(body, first, "replay {attempt} made a new signature");
    }

    // The shard grows. Replays of the superseded checkpoint are signed
    // again, but they run out of a budget of their own.
    let fourth = origin.checkpoint(4);
    assert_eq!(origin.gossip(&pool, &fourth.0).await, "anchored_accepted");
    let mut signed = 0;
    let refusal = loop {
        let (status, body) = cosign(&state, &request).await;
        if status != StatusCode::OK {
            break (status, body);
        }
        signed += 1;
        assert!(signed <= BUDGET, "superseded replays have no limit");
    };
    assert_eq!(refusal.0, StatusCode::TOO_MANY_REQUESTS, "{}", refusal.1);
    let (status, body) = cosign(&state, &origin.request(&fourth, &roster)).await;
    assert_eq!(status, StatusCode::OK, "the next checkpoint: {body}");
}

/// A credential co-sign request from `requester`, for `holder`.
fn credential_request(
    requester: &TestSigner,
    roster: &[sbt_pq::SbtPqPublicKey],
    holder: &str,
    issued_at: i64,
) -> Value {
    let details = json!({ "outlet": "test" });
    let commit_id = olympus_tauri_lib::api::credentials::compute_commit_id(
        holder, "press", issued_at, &details,
    )
    .expect("commit id");
    let approval = sbt_pq::sign_sbt_quorum_v3(
        &requester.key,
        &commit_id,
        WITNESS_THRESHOLD,
        roster,
        &rand::random(),
    )
    .expect("requester approval");
    json!({
        "holder_key": holder,
        "credential_type": "press",
        "issued_at_unix": issued_at,
        "details": details,
        "commit_id": hex::encode(commit_id),
        "quorum_threshold": WITNESS_THRESHOLD,
        "quorum_pq_roster": roster.iter().map(hex::encode).collect::<Vec<_>>(),
        "requester_approval": {
            "key_id_hex": hex::encode(approval.key_id),
            "signature_hex": hex::encode(&approval.signature),
        },
    })
}

#[tokio::test]
async fn replaying_a_credential_request_does_not_spend_the_issuers_budget() {
    let issuer = TestSigner::from_seeds(&[0xb1; 32], &[0xb2; 32], &[0xb3; 32]);
    let node = TestSigner::from_seeds(&[0xc1; 32], &[0xc2; 32], &[0xc3; 32]);
    let stranger = TestSigner::from_seeds(&[0xd1; 32], &[0xd2; 32], &[0xd3; 32]);
    let key_id = |signer: &TestSigner| hex::encode(sbt_pq::sbt_pq_key_id(&signer.public_key));
    // The stranger is pinned, but not to request co-signatures.
    std::env::set_var(
        "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS",
        json!({
            key_id(&issuer): {
                "public_key": hex::encode(issuer.public_key),
                "roles": ["credential_authority", "federation_authority"],
                "cosign_credential_types": ["press"],
            },
            key_id(&stranger): hex::encode(stranger.public_key),
        })
        .to_string(),
    );
    let node_key = node.public_key;
    let mut state = AppState::new(None);
    state.federation_config = Some(federation_config());
    state.credential_pq_key = Some(Arc::new(node.key));
    let state = &state;
    let cosign = |body: Value| async move { post(state, "/federation/cosign", &body).await };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;

    let roster = [issuer.public_key, node_key];
    let request = credential_request(&issuer, &roster, "holder-1", now);
    let (status, first) = cosign(request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let approval = sbt_pq::SbtPqSignature {
        key_id: sbt_pq::sbt_pq_key_id(&node_key),
        signature: hex::decode(
            first["approval"]["signature_hex"]
                .as_str()
                .expect("signature"),
        )
        .expect("hex"),
    };
    let commit_id: [u8; 32] = hex::decode(request["commit_id"].as_str().expect("commit id"))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let counted = sbt_pq::count_sbt_quorum_v3_approvals_unanchored(
        &commit_id,
        WITNESS_THRESHOLD,
        &roster,
        &[approval],
    )
    .expect("valid roster");
    assert_eq!(counted.valid_approvals, 1, "the approval verifies");

    for attempt in 1..=BUDGET + 2 {
        let (status, body) = cosign(request.clone()).await;
        assert_eq!(status, StatusCode::OK, "replay {attempt}: {body}");
        assert_eq!(body, first, "replay {attempt} made a new signature");
    }
    let (status, body) = cosign(credential_request(&issuer, &roster, "holder-2", now)).await;
    assert_eq!(status, StatusCode::OK, "the next credential: {body}");

    // Refusals: fields that do not hash to the claimed ID, a stale request,
    // and a pinned key that may not ask for this type.
    let mut altered = request.clone();
    altered["holder_key"] = json!("someone-else");
    assert_eq!(cosign(altered).await.0, StatusCode::BAD_REQUEST);
    let stale = credential_request(&issuer, &roster, "holder-1", now - 7200);
    assert_eq!(cosign(stale).await.0, StatusCode::FORBIDDEN);
    let roster = [stranger.public_key, node_key];
    let unauthorized = credential_request(&stranger, &roster, "holder-1", now);
    assert_eq!(cosign(unauthorized).await.0, StatusCode::FORBIDDEN);
}
