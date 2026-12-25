// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `olympus-trust status`, `stage`, `accept` and `reconstruct` against a
//! node's embedded database: beside the running node, and again once it has stopped (ADR-0041
//! step 14).
//!
//! The node is this process holding `db::init_embedded`, which takes the
//! instance lock and starts the cluster as a node does. The command is the
//! real binary in its own process. One test, because the port and the cluster
//! are shared by every phase. `accept` needs a terminal, so its phases run on
//! Unix only.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::trust_list::{
    snapshot_digest_v2, GenesisApprovalPolicy, PqPubKey, RecoveryReason, RotationPolicy,
    RotationPolicyProfile, TrustListSnapshotV2, TrustRole, TrustTransitionKind, TrustedIssuerEntry,
    TRUST_SNAPSHOT_FORMAT_VERSION_V2,
};
use olympus_crypto::trust_wire::{TrustTransitionFileV2, TrustTransitionFileWireV2};
use olympus_tauri_lib::db;
use olympus_tauri_lib::trust::offline::add_approval;
use olympus_tauri_lib::trust::scheduler::{self, TickOutcome};
use olympus_tauri_lib::trust::{
    accept_candidate, load_accepted_chain, open_candidates, reconcile_at_startup, stage_candidate,
    FreshnessLimit, TrustFreshnessConfig,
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

/// A rotation from `(sequence, digest)` signed by `signers`. `change` runs
/// before signing, so the approvals cover the final snapshot.
fn signed_rotation(
    previous: &TrustListSnapshotV2,
    signers: &[u8],
    change: impl FnOnce(&mut TrustListSnapshotV2),
) -> TrustTransitionFileV2 {
    let mut snapshot = previous.clone();
    snapshot.sequence += 1;
    snapshot.previous_snapshot_digest = Some(snapshot_digest_v2(previous));
    change(&mut snapshot);
    let mut file = TrustTransitionFileV2 {
        kind: TrustTransitionKind::Rotation,
        snapshot,
        approvals: Vec::new(),
        recovery: None,
        genesis_approval_policy: None,
    };
    for seed in signers {
        file = add_approval(&file, &signing_key(*seed), &[7; 32]).expect("approve");
    }
    file
}

fn olympus_trust(data_dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olympus-trust"));
    command.args(args).arg("--data-dir").arg(data_dir);
    command.env_remove("DATABASE_URL");
    // A development environment that the flag, not the variable, must unlock.
    command.env("OLYMPUS_ENV", "development");
    for (name, _) in LIMITS {
        command.env_remove(name);
    }
    command.envs(env.iter().copied()).stdin(Stdio::null());
    command
}

/// The exit code and both streams.
fn finish(out: std::process::Output) -> (Option<i32>, String) {
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8(text).expect("utf-8 output"),
    )
}

fn status(data_dir: &Path, flags: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String) {
    let args = [&["status"], flags].concat();
    finish(olympus_trust(data_dir, &args, env).output().expect("run"))
}

fn stage(
    data_dir: &Path,
    file: &TrustTransitionFileV2,
    env: &[(&str, &str)],
) -> (Option<i32>, String) {
    let path = data_dir.join("transition.json");
    let json = serde_json::to_vec(&TrustTransitionFileWireV2::from_file(file)).expect("encode");
    std::fs::write(&path, json).expect("write the file");
    let args = ["stage", "--file", path.to_str().expect("utf-8 path")];
    finish(olympus_trust(data_dir, &args, env).output().expect("run"))
}

/// Stage `file`, which must be valid, and return its candidate ID.
fn stage_valid(data_dir: &Path, file: &TrustTransitionFileV2) -> String {
    let (code, text) = stage(data_dir, file, &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    let id = text
        .lines()
        .find_map(|l| l.strip_prefix("STAGED candidate "));
    id.expect("candidate ID").to_owned()
}

/// Run `accept` with `typed` entered at a pseudo-terminal.
#[cfg(unix)]
fn accept(data_dir: &Path, candidate: &str, typed: &str) -> (Option<i32>, String) {
    use std::io::Write;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::ptr::null_mut;
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both pointers are valid for the call, and the null name, termios
    // and window-size arguments are allowed.
    let opened =
        unsafe { libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()) };
    assert_eq!(opened, 0, "openpty");
    // SAFETY: openpty succeeded, so each is an open descriptor nothing else owns.
    let (mut master, slave) = unsafe {
        (
            std::fs::File::from_raw_fd(master),
            OwnedFd::from_raw_fd(slave),
        )
    };
    writeln!(master, "{typed}").expect("type the digest");
    let args = ["accept", "--candidate", candidate];
    finish(
        olympus_trust(data_dir, &args, &LIMITS)
            .stdin(slave)
            .output()
            .expect("run"),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_rotates_the_trust_list_beside_a_running_node_and_after_it_stops() {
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

    #[cfg(unix)]
    let accepted = rotate_beside_the_running_node(&node.pool, dir, &genesis, &config, now).await;

    // None of that disturbed the node. Once it stops, the command starts the
    // cluster itself and stops it again.
    node.pool.close().await;
    drop(node);
    for _ in 0..2 {
        let (code, text) = status(dir, &[], &LIMITS);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("database: embedded, node stopped"), "{text}");
    }
    #[cfg(unix)]
    {
        let third = signed_rotation(&accepted, &[20, 21], |_| {});
        let id = stage_valid(dir, &third);
        let (code, text) = accept(dir, &id, &hex::encode(snapshot_digest_v2(&third.snapshot)));
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("database: embedded, node stopped"), "{text}");
        assert!(text.contains("ACCEPTED sequence 3"), "{text}");
    }
}

/// Every refusal by its reason, then one rotation from file to Active.
/// Returns the accepted snapshot.
#[cfg(unix)]
async fn rotate_beside_the_running_node(
    pool: &sqlx::PgPool,
    dir: &Path,
    genesis: &TrustTransitionFileV2,
    config: &TrustFreshnessConfig,
    now: i64,
) -> TrustListSnapshotV2 {
    let current = &genesis.snapshot;
    let both = [20, 21];
    let refusals = [
        (
            signed_rotation(current, &both, |s| {
                s.previous_snapshot_digest = Some([9; 32]);
            }),
            "names predecessor digest",
        ),
        (
            signed_rotation(current, &both, |s| s.sequence = 3),
            "skips ahead of accepted sequence 1",
        ),
        (
            signed_rotation(current, &both[..1], |_| {}),
            "1 of the 2 required signatures for role credential_authority",
        ),
        (
            signed_rotation(current, &both, |s| {
                let policy = s.rotation_policies.values_mut().next().expect("policy");
                policy.profile = RotationPolicyProfile::LocalOnly;
            }),
            "governed by a local_only rotation policy",
        ),
    ];
    for (file, reason) in &refusals {
        let (code, text) = stage(dir, file, &LIMITS);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("REFUSED"), "{text}");
        assert!(text.contains(reason), "expected {reason:?} in {text}");
    }
    let (code, text) = stage(dir, genesis, &LIMITS);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("install it with init-genesis"), "{text}");
    let mut recovery = signed_rotation(current, &[], |_| {});
    recovery.kind = TrustTransitionKind::Recovery;
    recovery.recovery = Some((TrustRole::CredentialAuthority, RecoveryReason::KeyLoss));
    let (code, text) = stage(dir, &recovery, &LIMITS);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("recovery is not supported yet"), "{text}");
    let activation_at = now + 3_600;
    let successor = signed_rotation(current, &both, |s| {
        s.activation_at = activation_at;
        s.recovery_keys
            .insert(TrustRole::CredentialAuthority, public_key(201));
    });
    let (code, text) = stage(dir, &successor, &[]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("is required in production"), "{text}");
    assert!(open_candidates(pool).await.expect("list").is_empty());

    // Two valid successors may be staged; neither takes the sequence number.
    let winner = stage_valid(dir, &successor);
    let loser = stage_valid(dir, &signed_rotation(current, &both, |s| s.expires_at += 1));
    let (_, text) = status(dir, &[], &LIMITS);
    assert!(text.contains(&format!("staged: candidate {winner}")));
    assert!(text.contains(&format!("staged: candidate {loser}")));

    // No terminal, the wrong digest and a malformed one all accept nothing.
    let digest = hex::encode(snapshot_digest_v2(&successor.snapshot));
    let args = ["accept", "--candidate", &winner];
    let (code, text) = finish(olympus_trust(dir, &args, &LIMITS).output().expect("run"));
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("from a terminal"), "{text}");
    let (code, text) = accept(dir, &winner, &"0".repeat(64));
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("the typed digest is not this candidate's"));
    let (code, text) = accept(dir, &winner, "yes");
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("the typed digest must be 64 lowercase hex characters"),
        "{text}"
    );
    assert_eq!(
        load_accepted_chain(pool).await.expect("chain").links.len(),
        1
    );

    let (code, text) = accept(dir, &winner, &digest);
    assert_eq!(code, Some(0), "{text}");
    let review = text
        .split("Type the snapshot digest")
        .next()
        .expect("review");
    for expected in [
        "active: sequence 1 (genesis)",
        "sequence: 1 -> 2",
        "role credential_authority: CHANGED",
        "recovery key: ",
        "limit OLYMPUS_TRUST_LIST_MAX_AGE_SECS=86400",
        "limit OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS=864000",
    ] {
        assert!(
            review.contains(expected),
            "{expected:?} before the prompt: {text}"
        );
    }
    assert!(
        !review.contains(&digest),
        "the digest must come from the operator"
    );
    assert!(text.contains("ACCEPTED sequence 2"), "{text}");

    // The second successor loses the slot, and the store records who won.
    let (code, text) = accept(dir, &loser, &digest);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("superseded"), "{text}");
    assert!(text.contains(&winner), "{text}");
    assert!(!text.contains("Type the snapshot digest"), "{text}");
    let recorded: String =
        sqlx::query_scalar("SELECT event_kind FROM trust_candidate_events WHERE candidate_id = $1")
            .bind(uuid::Uuid::parse_str(&loser).expect("id"))
            .fetch_one(pool)
            .await
            .expect("the outcome is recorded");
    assert_eq!(recorded, "superseded");

    // A rejected candidate is refused before the review and the prompt too.
    let stale = signed_rotation(&successor.snapshot, &both, |s| {
        s.activation_at = s.issued_at + 86_401;
        s.entries[0].valid_until = s.expires_at;
    });
    let (code, text) = stage(dir, &stale, &LIMITS);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("could not be relied on to activate"),
        "{text}"
    );
    let no_limits = TrustFreshnessConfig {
        max_age: FreshnessLimit::Unset,
        max_lifetime: FreshnessLimit::Unset,
    };
    let id = stage_candidate(pool, &stale, now, &no_limits, true)
        .await
        .expect("stage without limits")
        .candidate_id;
    let stale_digest = hex::encode(snapshot_digest_v2(&stale.snapshot));
    let (code, text) = accept(dir, &id.to_string(), &stale_digest);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("could not be relied on to activate"),
        "{text}"
    );
    accept_candidate(pool, id, now, config, true)
        .await
        .expect_err("records the rejection");
    let (code, text) = accept(dir, &id.to_string(), &stale_digest);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("terminal rejected event"), "{text}");
    assert!(!text.contains("CURRENT LIST"), "{text}");
    assert!(!text.contains("Type the snapshot digest"), "{text}");

    // Accepted is not Active: the running node's own scheduler activates it,
    // and not one second early.
    let early = scheduler::tick(pool, config, activation_at - 1, true, None)
        .await
        .expect("early pass");
    assert!(
        matches!(&early, TickOutcome::Advanced { resolver, activated_now: 0 }
            if resolver.snapshot_sequence() == 1),
        "{early:?}"
    );
    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("pending: sequence 2 (rotation)"), "{text}");
    scheduler::tick(pool, config, activation_at, true, None)
        .await
        .expect("due pass");
    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("active: sequence 2 (rotation)"), "{text}");
    assert!(!text.contains("staged:"), "{text}");
    reconstruct_beside_the_running_node(pool, dir, &[genesis, &successor], &winner).await;
    successor.snapshot
}

/// The export equals what was accepted, approvals included, and a chain that
/// does not verify exports nothing.
#[cfg(unix)]
async fn reconstruct_beside_the_running_node(
    pool: &sqlx::PgPool,
    dir: &Path,
    accepted: &[&TrustTransitionFileV2; 2],
    candidate: &str,
) {
    let reconstruct = |out: &Path| {
        let args = ["reconstruct", "--out-dir", out.to_str().expect("utf-8")];
        finish(olympus_trust(dir, &args, &LIMITS).output().expect("run"))
    };
    let out = dir.join("export");
    let (code, text) = reconstruct(&out);
    assert_eq!(code, Some(0), "{text}");
    let paths = [
        out.join("0001-genesis.json"),
        out.join("0002-rotation.json"),
    ];
    for (path, original) in paths.iter().zip(accepted) {
        let bytes = std::fs::read(path).expect("exported file");
        let wire: TrustTransitionFileWireV2 = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(&&wire.try_into_file().expect("decode"), original);
    }
    let mut verify = Command::new(env!("CARGO_BIN_EXE_olympus-trust"));
    verify.args(["verify", "--file"]).arg(&paths[1]);
    let (code, text) = finish(
        verify
            .arg("--previous")
            .arg(&paths[0])
            .output()
            .expect("run"),
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("VALID rotation sequence 2"), "{text}");
    let (code, text) = reconstruct(&out);
    assert_eq!(
        code,
        Some(2),
        "an existing directory is never reused: {text}"
    );
    assert!(text.contains("export already exists"), "{text}");
    // What an interrupted export leaves is refused too, and never completed.
    let interrupted = dir.join("interrupted");
    std::fs::create_dir(dir.join("interrupted.partial")).expect("leftover");
    let (code, text) = reconstruct(&interrupted);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("interrupted.partial"), "{text}");
    assert!(!interrupted.exists(), "no partial export under this name");

    // Superuser SQL stands in for a damaged database: drop one approval.
    let id = uuid::Uuid::parse_str(candidate).expect("id");
    let kept: serde_json::Value = sqlx::query_scalar(
        "SELECT approvals_json FROM trust_transition_candidates WHERE candidate_id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("approvals");
    let set = async |approvals: &serde_json::Value| {
        sqlx::query(
            "UPDATE trust_transition_candidates SET approvals_json = $1 WHERE candidate_id = $2",
        )
        .bind(approvals)
        .bind(id)
        .execute(pool)
        .await
        .expect("rewrite approvals");
    };
    set(&serde_json::json!([kept[0]])).await;
    let damaged = dir.join("damaged");
    let (code, text) = reconstruct(&damaged);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("sequence 2 fails authorization re-verification"),
        "{text}"
    );
    assert!(!damaged.exists(), "nothing is exported from it");
    let (code, text) = status(dir, &[], &LIMITS);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("the accepted chain does not verify"),
        "{text}"
    );
    set(&kept).await;
}
