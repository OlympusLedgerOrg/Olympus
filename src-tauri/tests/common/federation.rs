// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Real signers, checkpoints and an embedded-Postgres pool for the federation
//! test binaries.

use olympus_crypto::checkpoint_quorum::{sign_checkpoint_quorum_v3, CheckpointPqPublicKey};
use olympus_crypto::checkpoint_v6::{sign_checkpoint, CheckpointV6};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::snapshot_tree::{self, Hash32};
use olympus_tauri_lib::anchoring::checkpoint_pq::CheckpointPqWire;
use olympus_tauri_lib::federation::checkpoint::{PeerCheckpoint, WitnessRosterMember};
use olympus_tauri_lib::federation::peer::PeerNode;
use olympus_tauri_lib::federation::FederationConfig;
use sqlx::PgPool;
use uuid::Uuid;

/// Every witness envelope binds this threshold, and the shard pins it.
pub const WITNESS_THRESHOLD: u32 = 2;

/// An SLH-DSA-SHA2-256s checkpoint key with its public key and key ID.
pub struct TestSigner {
    pub key: SlhDsaSigningKey,
    pub public_key: CheckpointPqPublicKey,
    pub key_id: [u8; 32],
}

impl TestSigner {
    pub fn from_seeds(sk_seed: &[u8; 32], sk_prf: &[u8; 32], pk_seed: &[u8; 32]) -> Self {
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
    pub fn random() -> Self {
        Self::from_seeds(&rand::random(), &rand::random(), &rand::random())
    }

    /// The one operator-listed witness. Fixed, because the witness list is
    /// process-global environment: two tests sharing a process (plain
    /// `cargo test` runs them on threads) must set the same value.
    pub fn operator_witness() -> Self {
        Self::from_seeds(&[0xa1; 32], &[0xa2; 32], &[0xa3; 32])
    }

    pub fn key_id_hex(&self) -> String {
        hex::encode(self.key_id)
    }

    pub fn roster_member(&self) -> WitnessRosterMember {
        WitnessRosterMember {
            key_id_hex: self.key_id_hex(),
            public_key_hex: hex::encode(self.public_key),
        }
    }
}

/// A checkpoint signed over `leaves` by `origin`, on the wire and as the
/// signed statement the approvals bind. The append witness is computed
/// from the same tree, so the receiver's `verify_append` and signature
/// checks both run for real.
pub fn signed_checkpoint(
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
pub fn approve(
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

/// Register `origin` as a peer under its real checkpoint key, so the
/// receive path verifies its signature under the pinned key.
pub async fn insert_signing_peer(pool: &PgPool, origin: &TestSigner) -> PeerNode {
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

pub fn federation_config() -> FederationConfig {
    FederationConfig {
        enabled: true,
        onion_address: None,
        sync_interval_secs: 60,
        auto_block_equivocators: true,
    }
}

pub async fn open_pool() -> (PgPool, Option<pg_embed::postgres::PgEmbed>) {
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
