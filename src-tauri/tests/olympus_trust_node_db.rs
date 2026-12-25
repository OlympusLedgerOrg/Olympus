// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `olympus-trust status` against a node's embedded database: beside the
//! running node, and again once it has stopped (ADR-0041 step 14).
//!
//! The node is this process holding `db::init_embedded`, which takes the
//! instance lock and starts the cluster as a node does. The command is the
//! real binary in its own process. One test, because the port and the cluster
//! are shared by every phase.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::trust_list::{
    snapshot_digest_v2, GenesisApprovalPolicy, PqPubKey, RotationPolicy, RotationPolicyProfile,
    TrustListSnapshotV2, TrustRole, TrustTransitionKind, TrustedIssuerEntry,
    TRUST_SNAPSHOT_FORMAT_VERSION_V2,
};
use olympus_crypto::trust_wire::TrustTransitionFileV2;
use olympus_tauri_lib::db;
use olympus_tauri_lib::trust::offline::add_approval;
use olympus_tauri_lib::trust::{
    accept_candidate, reconcile_at_startup, stage_candidate, FreshnessLimit, TrustFreshnessConfig,
};

const LIMITS: [(&str, &str); 2] = [
    ("OLYMPUS_TRUST_LIST_MAX_AGE_SECS", "86400"),
    ("OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS", "864000"),
];

fn signing_key(seed: u8) -> SlhDsaSigningKey {
    SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed ^ 0xA5; 32], &[seed ^ 0x5A; 32])
}

fn public_key(seed: u8) -> PqPubKey {
    let bytes = signing_key(seed).public_key_bytes();
    PqPubKey::slh_dsa_sha2_256s(bytes.try_into().expect("64-byte public key"))
}

/// A genesis issued a minute ago, approved by both of its signers.
fn signed_genesis(now: i64) -> TrustTransitionFileV2 {
    let role = TrustRole::CredentialAuthority;
    let mut signers = vec![public_key(20), public_key(21)];
    signers.sort_unstable();
    let issued_at = now - 60;
    let mut file = TrustTransitionFileV2 {
        kind: TrustTransitionKind::Genesis,
        snapshot: TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at,
            expires_at: issued_at + 90_000,
            activation_at: issued_at,
            previous_snapshot_digest: None,
            active_roles: BTreeSet::from([role]),
            entries: vec![TrustedIssuerEntry {
                pubkey: public_key(1),
                roles: BTreeSet::from([role]),
                valid_from: issued_at,
                valid_until: issued_at + 80_000,
            }],
            rotation_policies: BTreeMap::from([(
                role,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: signers.clone(),
                    threshold: 2,
                },
            )]),
            recovery_keys: BTreeMap::from([(role, public_key(200))]),
        },
        approvals: Vec::new(),
        recovery: None,
        genesis_approval_policy: Some(GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers,
            threshold: 2,
        }),
    };
    for seed in [20, 21] {
        file = add_approval(&file, &signing_key(seed), &[7; 32]).expect("approve");
    }
    file
}

/// Run `olympus-trust status` and return its exit code and both streams.
fn status(data_dir: &Path, flags: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olympus-trust"));
    command.args(["status", "--data-dir"]).arg(data_dir);
    command.args(flags).env_remove("DATABASE_URL");
    // A development environment that the flag, not the variable, must unlock.
    command.env("OLYMPUS_ENV", "development");
    for (name, _) in LIMITS {
        command.env_remove(name);
    }
    let out = command
        .envs(env.iter().copied())
        .output()
        .expect("run olympus-trust");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8(text).expect("utf-8 output"),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reads_the_trust_list_beside_a_running_node_and_after_it_stops() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    // Read once by `db::pg_port()`, here and in every child.
    std::env::set_var("OLYMPUS_PG_PORT", port.to_string());
    let temp = tempfile::tempdir().expect("temp data dir");
    let dir = temp.path();
    let node = db::init_embedded(dir).await.expect("start the node");

    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("database: embedded, node running"), "{text}");
    assert!(text.contains("no accepted genesis"), "{text}");

    let now = std::time::UNIX_EPOCH.elapsed().expect("clock").as_secs() as i64;
    let config = TrustFreshnessConfig {
        max_age: FreshnessLimit::Limited(86_400),
        max_lifetime: FreshnessLimit::Limited(864_000),
    };
    let genesis = signed_genesis(now);
    let staged = stage_candidate(&node.pool, &genesis, now, &config, true)
        .await
        .expect("stage");
    accept_candidate(&node.pool, staged.candidate_id, now, &config, true)
        .await
        .expect("accept");
    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("active: none"), "{text}");
    assert!(
        text.contains("a node started now would serve sequence 1"),
        "{text}"
    );
    reconcile_at_startup(&node.pool, &config, now, true)
        .await
        .expect("activate");

    let digest = hex::encode(snapshot_digest_v2(&genesis.snapshot));
    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("rules: production\n"), "{text}");
    assert!(text.contains("active: sequence 1 (genesis)"), "{text}");
    assert!(text.contains(&digest), "{text}");

    // OLYMPUS_ENV=development does not relax the rules; the flag does, unless
    // OLYMPUS_ENV asks for production.
    let (code, text) = status(dir, &[], &[]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("is required in production"), "{text}");
    let (code, text) = status(dir, &["--development-rules"], &[]);
    assert_eq!(code, Some(0), "{text}");
    let production = [("OLYMPUS_ENV", "production")];
    let (code, text) = status(dir, &["--development-rules"], &production);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--development-rules is refused"), "{text}");

    // A wrong port is refused by name, before anything is sent to it.
    let (code, text) = status(dir, &[], &[("OLYMPUS_PG_PORT", "1")]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("set OLYMPUS_PG_PORT"), "{text}");

    // None of that disturbed the node. Once it stops, the command starts the
    // cluster itself and stops it again.
    node.pool.close().await;
    drop(node);
    for _ in 0..2 {
        let (code, text) = status(dir, &[], &LIMITS);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("database: embedded, node stopped"), "{text}");
        assert!(text.contains(&digest), "{text}");
    }
}
