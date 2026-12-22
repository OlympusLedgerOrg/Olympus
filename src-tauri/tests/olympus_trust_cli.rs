// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Regression tests for the `olympus-trust` binary that need no database:
//! `inspect` shows the genesis approval policy an operator confirms, and
//! `init-genesis` refuses a data directory with no initialised cluster
//! without creating one; `import-pins` is opt-in, non-production, warns
//! that pins keep granting trust until step 6, and writes the pinned key as
//! a bounded genesis issuer; neither `import-pins` nor `sign` replaces a
//! file or writes one the CLI could not read back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Output};

use olympus_crypto::trust_list::{
    genesis_approval_message_v2, snapshot_digest_v2, GenesisApprovalPolicy, PqPubKey,
    RotationPolicy, RotationPolicyProfile, TrustListSnapshotV2, TrustRole, TrustTransitionKind,
    TrustedIssuerEntry, TRUST_PQ_PUBLIC_KEY_LEN, TRUST_SNAPSHOT_FORMAT_VERSION_V2,
};
use olympus_crypto::trust_wire_v2::{TrustTransitionFileV2, TrustTransitionFileWireV2};

/// A well-formed key. These tests never verify a signature, so the bytes
/// need not be a real SLH-DSA public key.
fn key(byte: u8) -> PqPubKey {
    PqPubKey::slh_dsa_sha2_256s([byte; TRUST_PQ_PUBLIC_KEY_LEN])
}

/// An unsigned genesis file: `inspect` and the confirmation checks do not
/// need approvals.
fn genesis_file() -> TrustTransitionFileV2 {
    let role = TrustRole::CredentialAuthority;
    let issued_at = 1_800_000_000;
    let snapshot = TrustListSnapshotV2 {
        format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
        sequence: 1,
        issued_at,
        expires_at: issued_at + 90_000,
        activation_at: issued_at + 500,
        previous_snapshot_digest: None,
        active_roles: BTreeSet::from([role]),
        entries: vec![TrustedIssuerEntry {
            pubkey: key(1),
            roles: BTreeSet::from([role]),
            valid_from: issued_at + 100,
            valid_until: issued_at + 80_000,
        }],
        rotation_policies: BTreeMap::from([(
            role,
            RotationPolicy {
                profile: RotationPolicyProfile::Production,
                signers: vec![key(10), key(11)],
                threshold: 2,
            },
        )]),
        recovery_keys: BTreeMap::from([(role, key(200))]),
    };
    TrustTransitionFileV2 {
        kind: TrustTransitionKind::Genesis,
        snapshot,
        approvals: Vec::new(),
        recovery: None,
        genesis_approval_policy: Some(GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![key(20), key(21)],
            threshold: 2,
        }),
    }
}

fn write_file(dir: &Path, file: &TrustTransitionFileV2) -> std::path::PathBuf {
    let path = dir.join("genesis.json");
    let json = serde_json::to_vec_pretty(&TrustTransitionFileWireV2::from_file(file))
        .expect("encode genesis file");
    std::fs::write(&path, json).expect("write genesis file");
    path
}

fn olympus_trust(args: &[&std::ffi::OsStr]) -> Output {
    olympus_trust_in(None, args)
}

/// Run with `OLYMPUS_ENV` set to `env` (or removed for `None`).
fn olympus_trust_in(env: Option<&str>, args: &[&std::ffi::OsStr]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_olympus-trust"));
    command.args(args).env_remove("DATABASE_URL");
    match env {
        Some(env) => command.env("OLYMPUS_ENV", env),
        None => command.env_remove("OLYMPUS_ENV"),
    };
    command.output().expect("run olympus-trust")
}

#[test]
fn inspect_prints_the_genesis_approval_policy_with_the_confirmation_values() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = genesis_file();
    let path = write_file(dir.path(), &file);

    let out = olympus_trust(&["inspect".as_ref(), "--file".as_ref(), path.as_os_str()]);
    assert!(out.status.success(), "inspect failed: {out:?}");
    let stdout = String::from_utf8(out.stdout).expect("utf-8 output");
    let lines: Vec<&str> = stdout.lines().collect();

    let policy = file
        .genesis_approval_policy
        .as_ref()
        .expect("genesis policy");
    let digest = hex::encode(snapshot_digest_v2(&file.snapshot));
    let message = hex::encode(genesis_approval_message_v2(&file.snapshot, policy));
    assert!(lines.contains(&format!("snapshot_digest: {digest}").as_str()));
    assert!(lines.contains(&format!("approval_message: {message}").as_str()));

    // The policy block, in order: header, profile, threshold, signer count,
    // then one line per signer with its full key.
    let start = lines
        .iter()
        .position(|l| *l == "genesis_approval_policy:")
        .expect("policy block present");
    let mut want = vec![
        "  profile: production".to_owned(),
        "  threshold: 2".to_owned(),
        "  signers: 2".to_owned(),
    ];
    for signer in &policy.signers {
        want.push(format!(
            "    {} {}",
            signer.suite,
            hex::encode(&signer.public_key)
        ));
    }
    assert_eq!(&lines[start + 1..start + 1 + want.len()], want.as_slice());
    // The rotation signers are not the genesis signers: the block must not
    // show the wrong authorization set.
    let rotation_key = hex::encode(&key(10).public_key);
    assert!(
        !lines[start..start + 1 + want.len()]
            .iter()
            .any(|l| l.contains(&rotation_key)),
        "policy block must list the genesis signers, not the rotation signers"
    );
    assert!(stdout.contains("there is no separate policy digest"));
}

#[test]
fn init_genesis_refuses_an_empty_cluster_directory_without_creating_state() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = genesis_file();
    let path = write_file(dir.path(), &file);
    let data_dir = dir.path().join("node");
    let cluster = data_dir.join("olympus-pg");
    std::fs::create_dir_all(&cluster).expect("empty olympus-pg");

    // Correct confirmation values, so the refusal is the cluster check and
    // not a confirmation mismatch.
    let policy = file
        .genesis_approval_policy
        .as_ref()
        .expect("genesis policy");
    let digest = hex::encode(snapshot_digest_v2(&file.snapshot));
    let message = hex::encode(genesis_approval_message_v2(&file.snapshot, policy));
    let out = olympus_trust(&[
        "init-genesis".as_ref(),
        "--file".as_ref(),
        path.as_os_str(),
        "--data-dir".as_ref(),
        data_dir.as_os_str(),
        "--confirm-snapshot-digest".as_ref(),
        digest.as_ref(),
        "--confirm-approval-message".as_ref(),
        message.as_ref(),
    ]);

    assert_eq!(
        out.status.code(),
        Some(2),
        "usage refusal expected: {out:?}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no initialised node database"),
        "refusal must name the missing cluster: {stderr}"
    );
    // Nothing was created: no initdb output in olympus-pg, and nothing
    // else (lock file, credential file) in the data directory.
    assert_eq!(std::fs::read_dir(&cluster).expect("list").count(), 0);
    let entries: Vec<_> = std::fs::read_dir(&data_dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("olympus-pg")]);
}

/// A credential pin file (the JSON value of
/// `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`) pinning `pk` with no window.
fn credential_pin_file(dir: &Path, pk: [u8; TRUST_PQ_PUBLIC_KEY_LEN]) -> std::path::PathBuf {
    let path = dir.join("credential-pins.json");
    let label = hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(&pk));
    std::fs::write(
        &path,
        serde_json::json!({ label: hex::encode(pk) }).to_string(),
    )
    .expect("write pin file");
    path
}

#[test]
fn import_pins_must_be_enabled_explicitly_and_is_refused_in_production() {
    let dir = tempfile::tempdir().expect("temp dir");
    let template = write_file(dir.path(), &genesis_file());
    let pins = credential_pin_file(dir.path(), [7; TRUST_PQ_PUBLIC_KEY_LEN]);
    let out = dir.path().join("imported.json");
    let base = [
        "import-pins".as_ref(),
        "--template".as_ref(),
        template.as_os_str(),
        "--credential-pins".as_ref(),
        pins.as_os_str(),
        "--out".as_ref(),
        out.as_os_str(),
    ];

    let run = olympus_trust_in(Some("test"), &base);
    assert_eq!(run.status.code(), Some(2), "{run:?}");
    assert!(String::from_utf8_lossy(&run.stderr).contains("--compatibility-import"));

    let mut enabled = base.to_vec();
    enabled.push("--compatibility-import".as_ref());
    let run = olympus_trust_in(Some("production"), &enabled);
    assert_eq!(run.status.code(), Some(2), "{run:?}");
    assert!(String::from_utf8_lossy(&run.stderr).contains("prohibited in production"));

    assert!(!out.exists(), "a refused import writes nothing");
}

#[test]
fn import_pins_writes_an_unsigned_genesis_with_the_bounded_issuer() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = genesis_file();
    let template = write_file(dir.path(), &file);
    let pinned = [7; TRUST_PQ_PUBLIC_KEY_LEN];
    let pins = credential_pin_file(dir.path(), pinned);
    let out = dir.path().join("imported.json");
    let args = [
        "import-pins".as_ref(),
        "--template".as_ref(),
        template.as_os_str(),
        "--credential-pins".as_ref(),
        pins.as_os_str(),
        "--out".as_ref(),
        out.as_os_str(),
        "--compatibility-import".as_ref(),
    ];

    let run = olympus_trust_in(Some("test"), &args);
    assert!(run.status.success(), "{run:?}");
    // The warning must not overstate what accepting the genesis changes:
    // the pins still govern verification until step 6, removing them early
    // breaks verification, cosign policy is separate, and the production
    // refusal is not provenance a signer can check.
    let warning = String::from_utf8_lossy(&run.stderr);
    for phrase in [
        "WARNING: ADR-0041 compatibility import",
        "it does NOT yet narrow the pin variables",
        "still verify against OLYMPUS_*_PQ_TRUSTED_KEYS",
        "removing\nthe pins before then can make existing credentials and checkpoints fail",
        "cosign_credential_types is separate local co-signing policy",
        "carries no proof of its origin",
    ] {
        assert!(
            warning.contains(phrase),
            "warning lacks {phrase:?}: {warning}"
        );
    }
    let stdout = String::from_utf8_lossy(&run.stdout);
    // A plain-hex pin holds all three credential roles; the template
    // activates only credential_authority.
    assert!(
        stdout.contains("not imported (role inactive): revocation_authority,federation_authority")
    );

    let wire: TrustTransitionFileWireV2 =
        serde_json::from_slice(&std::fs::read(&out).expect("read output")).expect("parse output");
    let imported = wire.try_into_file().expect("valid file");
    assert!(imported.approvals.is_empty(), "the output is unsigned");
    let entry = imported
        .snapshot
        .entries
        .iter()
        .find(|e| e.pubkey == key(7))
        .expect("imported issuer");
    // An open-ended pin is bounded by the snapshot lifetime.
    assert_eq!(
        (entry.valid_from, entry.valid_until),
        (file.snapshot.issued_at, file.snapshot.expires_at)
    );
    assert_eq!(
        entry.roles,
        BTreeSet::from([TrustRole::CredentialAuthority])
    );
    // The template's own entry is kept.
    assert!(imported.snapshot.entries.iter().any(|e| e.pubkey == key(1)));

    // Never replaces an existing file: the refusal says why, and the first
    // output is left byte-for-byte as it was.
    let written = std::fs::read(&out).expect("read output");
    let again = olympus_trust_in(Some("test"), &args);
    assert_eq!(again.status.code(), Some(2), "{again:?}");
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(
        stderr.contains("already exists; refusing to replace it"),
        "refusal must name the existing output: {stderr}"
    );
    assert_eq!(std::fs::read(&out).expect("reread output"), written);
}

/// The CLI's file-size cap (`MAX_FILE_BYTES` in `bin/olympus-trust.rs`).
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;

#[test]
fn import_pins_refuses_an_output_the_cli_could_not_read_back() {
    let dir = tempfile::tempdir().expect("temp dir");
    let template = write_file(dir.path(), &genesis_file());
    // Many distinct bare pins: compact enough to read, but each becomes an
    // issuer object several times its size in the pretty-printed output.
    let mut pins = serde_json::Map::new();
    for i in 0..18_000u32 {
        let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
        pk[..4].copy_from_slice(&i.to_be_bytes());
        pk[4] = 0xA5;
        let label = hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(&pk));
        pins.insert(label, serde_json::Value::String(hex::encode(pk)));
    }
    let pins_json = serde_json::Value::Object(pins).to_string();
    assert!(
        pins_json.len() < MAX_FILE_BYTES,
        "the input itself must be readable"
    );
    let pins = dir.path().join("credential-pins.json");
    std::fs::write(&pins, pins_json).expect("write pin file");
    let out = dir.path().join("imported.json");

    let run = olympus_trust_in(
        Some("test"),
        &[
            "import-pins".as_ref(),
            "--template".as_ref(),
            template.as_os_str(),
            "--credential-pins".as_ref(),
            pins.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
            "--compatibility-import".as_ref(),
        ],
    );
    // Refused before writing: a file over the cap unsigned is over it with
    // its approvals too.
    assert_eq!(run.status.code(), Some(1), "{run:?}");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("olympus-trust reads; nothing was written"),
        "refusal must name the size cap: {stdout}"
    );
    assert!(!out.exists(), "an oversized output is never created");
}

/// A `trust` signing key file, written by the real `olympus-pq-keygen`.
fn trust_key_file(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("trust.key");
    let run = Command::new(env!("CARGO_BIN_EXE_olympus-pq-keygen"))
        .args([
            "--purpose".as_ref(),
            "trust".as_ref(),
            "--out".as_ref(),
            path.as_os_str(),
        ])
        .output()
        .expect("run olympus-pq-keygen");
    assert!(run.status.success(), "{run:?}");
    path
}

/// A valid genesis file padded with extra issuers until its pretty JSON is
/// within one approval's growth (~60 KB) of the cap, but still readable.
fn near_cap_genesis(dir: &Path) -> (std::path::PathBuf, usize) {
    let mut file = genesis_file();
    let template = file.snapshot.entries[0].clone();
    let encoded = |file: &TrustTransitionFileV2| {
        serde_json::to_vec_pretty(&TrustTransitionFileWireV2::from_file(file))
            .expect("encode")
            .len()
    };
    let mut i: u32 = 0;
    while encoded(&file) < MAX_FILE_BYTES - 40_000 {
        // Add issuers in batches; each one is a few hundred bytes.
        for _ in 0..16 {
            let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
            pk[..4].copy_from_slice(&i.to_be_bytes());
            pk[4] = 0x5A;
            i += 1;
            file.snapshot.entries.push(TrustedIssuerEntry {
                pubkey: PqPubKey::slh_dsa_sha2_256s(pk),
                ..template.clone()
            });
        }
    }
    let size = encoded(&file);
    assert!(
        size < MAX_FILE_BYTES,
        "the padded file must stay readable ({size})"
    );
    (write_file(dir, &file), size)
}

#[test]
fn import_pins_refuses_a_genesis_that_could_not_hold_its_approvals() {
    let dir = tempfile::tempdir().expect("temp dir");
    // Readable unsigned, but its two required approvals (~60 KB each)
    // would take it past the cap, so the last signer could never write it.
    let (template, size) = near_cap_genesis(dir.path());
    assert!(size + 2 * 59_584 > MAX_FILE_BYTES);
    let pins = credential_pin_file(dir.path(), [7; TRUST_PQ_PUBLIC_KEY_LEN]);
    let out = dir.path().join("imported.json");

    let run = olympus_trust_in(
        Some("test"),
        &[
            "import-pins".as_ref(),
            "--template".as_ref(),
            template.as_os_str(),
            "--credential-pins".as_ref(),
            pins.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
            "--compatibility-import".as_ref(),
        ],
    );
    assert_eq!(run.status.code(), Some(1), "{run:?}");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("REFUSED: with its 2 required approvals"),
        "refusal must name the approvals: {stdout}"
    );
    assert!(!out.exists(), "nothing is written");
}

#[test]
fn sign_refuses_an_output_past_the_cap_and_never_replaces_a_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = trust_key_file(dir.path());
    let (genesis, size) = near_cap_genesis(dir.path());
    let sign_to = |out: &Path| {
        olympus_trust(&[
            "sign".as_ref(),
            "--file".as_ref(),
            genesis.as_os_str(),
            "--key".as_ref(),
            key.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ])
    };

    // The input reads, but one approval pushes the output past the cap:
    // refused before anything is created.
    let out = dir.path().join("signed.json");
    let run = sign_to(&out);
    assert_eq!(run.status.code(), Some(2), "input {size} bytes: {run:?}");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("olympus-trust reads; nothing was written"),
        "refusal must name the size cap: {stderr}"
    );
    assert!(!out.exists(), "an oversized signed file is never created");

    // An existing output is refused by name and left untouched, even when
    // the signed file would have fit.
    let small = dir.path().join("small");
    std::fs::create_dir(&small).expect("mkdir");
    let small_genesis = write_file(&small, &genesis_file());
    let existing = small.join("signed.json");
    std::fs::write(&existing, b"operator's file").expect("write existing");
    let run = olympus_trust(&[
        "sign".as_ref(),
        "--file".as_ref(),
        small_genesis.as_os_str(),
        "--key".as_ref(),
        key.as_os_str(),
        "--out".as_ref(),
        existing.as_os_str(),
    ]);
    assert_eq!(run.status.code(), Some(2), "{run:?}");
    assert!(
        String::from_utf8_lossy(&run.stderr).contains("already exists; refusing to replace it"),
        "{run:?}"
    );
    assert_eq!(std::fs::read(&existing).expect("read"), b"operator's file");

    // Control: the same small file signs to a fresh path.
    let fresh = small.join("fresh.json");
    let run = olympus_trust(&[
        "sign".as_ref(),
        "--file".as_ref(),
        small_genesis.as_os_str(),
        "--key".as_ref(),
        key.as_os_str(),
        "--out".as_ref(),
        fresh.as_os_str(),
    ]);
    assert!(run.status.success(), "{run:?}");
    assert!(fresh.exists());

    // An output name of 250 bytes, near the usual 255-byte limit, still
    // signs: the staging name does not grow with the output name.
    let long = small.join(format!("{}.json", "s".repeat(245)));
    let run = olympus_trust(&[
        "sign".as_ref(),
        "--file".as_ref(),
        small_genesis.as_os_str(),
        "--key".as_ref(),
        key.as_os_str(),
        "--out".as_ref(),
        long.as_os_str(),
    ]);
    assert!(run.status.success(), "{run:?}");
    assert!(long.exists());
    let left: Vec<_> = std::fs::read_dir(&small)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".olympus-trust.")
        })
        .collect();
    assert!(left.is_empty(), "staging files left: {left:?}");
}
