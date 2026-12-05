// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn fixture() -> (ExpectedPostgres, PostmasterIdentity, ObservedProcess) {
    let data_dir = PathBuf::from("/olympus/app-data/olympus-pg");
    let executable = PathBuf::from("/cache/pg-embed/bin/postgres");
    let expected = ExpectedPostgres {
        data_dir: data_dir.clone(),
        executable: executable.clone(),
        executable_digest: [0x5a; 32],
        port: 5433,
    };
    let postmaster = PostmasterIdentity {
        pid: 42,
        data_dir: data_dir.clone(),
        start_time: 1_800_000_000,
        port: 5433,
    };
    let observed = ObservedProcess {
        pid: 42,
        start_time: Some(1_800_000_000),
        executable: Some(executable),
        executable_digest: Some([0x5a; 32]),
        data_dir: Some(data_dir),
        port: Some(5433),
        owner_matches_current: Some(true),
    };
    (expected, postmaster, observed)
}

fn temp_expected(temp: &tempfile::TempDir) -> (PathBuf, ExpectedPostgres) {
    let data_dir = temp.path().join("cluster");
    std::fs::create_dir(&data_dir).expect("cluster dir");
    let executable = temp.path().join(if cfg!(windows) {
        "postgres.exe"
    } else {
        "postgres"
    });
    std::fs::write(&executable, b"test postgres").expect("test executable");
    let expected = ExpectedPostgres::new(
        &data_dir,
        &executable,
        Sha256::digest(b"test postgres").into(),
        5433,
    )
    .expect("expected identity");
    (data_dir, expected)
}

#[test]
fn mismatched_pid_is_never_verified_for_termination() {
    let (expected, postmaster, mut observed) = fixture();
    observed.pid = 43;
    assert_eq!(
        verify_identity(&postmaster, &observed, &expected),
        Err(VerificationFailure::PidMismatch)
    );
}

#[test]
fn reused_pid_with_new_start_time_is_never_verified_for_termination() {
    let (expected, postmaster, mut observed) = fixture();
    for skew in [
        START_TIME_SKEW_TOLERANCE_SECONDS + 1,
        START_TIME_SKEW_TOLERANCE_SECONDS + 3_600,
    ] {
        observed.start_time = Some(postmaster.start_time + skew);
        assert_eq!(
            verify_identity(&postmaster, &observed, &expected),
            Err(VerificationFailure::ReusedPid),
            "+{skew}s must not be accepted as the same process start"
        );
        observed.start_time = Some(postmaster.start_time - skew);
        assert_eq!(
            verify_identity(&postmaster, &observed, &expected),
            Err(VerificationFailure::ReusedPid),
            "-{skew}s must not be accepted as the same process start"
        );
    }
}

/// The postmaster's self-recorded second and the kernel-reconstructed
/// creation second differ systematically — measured at exactly one second
/// on ordinary Linux hosts. Requiring equality made `arm_verified_postgres`
/// reject the postmaster Olympus had just started, so every embedded launch
/// failed closed.
#[test]
fn clock_source_skew_within_tolerance_still_verifies() {
    let (expected, postmaster, mut observed) = fixture();
    for skew in 0..=START_TIME_SKEW_TOLERANCE_SECONDS {
        observed.start_time = Some(postmaster.start_time + skew);
        assert_eq!(
            verify_identity(&postmaster, &observed, &expected),
            Ok(()),
            "+{skew}s is within the documented clock-source skew"
        );
        observed.start_time = Some(postmaster.start_time - skew);
        assert_eq!(
            verify_identity(&postmaster, &observed, &expected),
            Ok(()),
            "-{skew}s is within the documented clock-source skew"
        );
    }
}

#[test]
fn unverifiable_process_metadata_is_never_accepted_for_termination() {
    let (expected, postmaster, mut observed) = fixture();
    observed.executable = None;
    observed.executable_digest = None;
    assert_eq!(
        verify_identity(&postmaster, &observed, &expected),
        Err(VerificationFailure::UnverifiableProcess)
    );
}

#[test]
fn exact_structural_and_cryptographic_identity_is_verified() {
    let (expected, postmaster, observed) = fixture();
    assert_eq!(verify_identity(&postmaster, &observed, &expected), Ok(()));
}

#[test]
fn owner_mismatch_is_never_verified_for_termination() {
    let (expected, postmaster, mut observed) = fixture();
    observed.owner_matches_current = Some(false);
    assert_eq!(
        verify_identity(&postmaster, &observed, &expected),
        Err(VerificationFailure::ProcessOwnerMismatch)
    );
}

#[test]
fn exited_or_reused_retained_process_fails_observation() {
    assert!(retained_observation_matches(false, 99, Some(99)));
    assert!(!retained_observation_matches(true, 99, Some(99)));
    assert!(!retained_observation_matches(false, 99, Some(100)));
    assert!(!retained_observation_matches(false, 99, None));
}

#[test]
fn exact_pg_embed_arguments_and_real_hyphenated_long_forms_are_normalized() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_dir = std::fs::canonicalize(temp.path()).expect("canonical data dir");
    // Byte-for-byte the argument vector `PgEmbed::start_db` builds. If this
    // case ever stops being accepted, every embedded launch fails to arm.
    let exact_pg_embed = vec![
        OsString::from("postgres"),
        OsString::from("-D"),
        data_dir.as_os_str().to_owned(),
        OsString::from("-p"),
        OsString::from("5433"),
    ];
    assert_eq!(
        normalize_pg_embed_postgres_arguments(&exact_pg_embed),
        Some((data_dir.clone(), 5433))
    );

    let long = vec![
        OsString::from("postgres"),
        OsString::from(format!("--data-directory={}", data_dir.to_string_lossy())),
        OsString::from("--port=5433"),
    ];
    assert_eq!(
        normalize_pg_embed_postgres_arguments(&long),
        Some((data_dir.clone(), 5433))
    );

    let separated_long = vec![
        OsString::from("postgres"),
        OsString::from("--data-directory"),
        data_dir.as_os_str().to_owned(),
        OsString::from("--port"),
        OsString::from("5433"),
    ];
    assert_eq!(
        normalize_pg_embed_postgres_arguments(&separated_long),
        Some((data_dir.clone(), 5433))
    );

    let attached_short = vec![
        OsString::from("postgres"),
        OsString::from(format!("-D={}", data_dir.to_string_lossy())),
        OsString::from("-p5433"),
    ];
    assert_eq!(
        normalize_pg_embed_postgres_arguments(&attached_short),
        Some((data_dir, 5433))
    );
}

/// `-F` disables fsync, contradicting the `fsync = on` line
/// `db::embedded::patch_pg_conf` pins into the managed config block. pg_embed never
/// passes it, so a postmaster carrying it is not one Olympus started.
#[test]
fn fsync_disabling_postmaster_is_never_granted_termination_authority() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_dir = std::fs::canonicalize(temp.path()).expect("canonical data dir");
    let with_no_fsync = vec![
        OsString::from("postgres"),
        OsString::from("-D"),
        data_dir.as_os_str().to_owned(),
        OsString::from("-F"),
        OsString::from("-p"),
        OsString::from("5433"),
    ];
    assert_eq!(
        normalize_pg_embed_postgres_arguments(&with_no_fsync),
        None,
        "-F must fail closed, not be tolerated or required"
    );
}

#[test]
fn duplicate_unknown_and_override_arguments_fail_closed() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_dir = temp.path().as_os_str().to_owned();
    for arguments in [
        vec![
            OsString::from("postgres"),
            OsString::from("-D"),
            data_dir.clone(),
            OsString::from("-D"),
            data_dir.clone(),
            OsString::from("-p"),
            OsString::from("5433"),
        ],
        vec![
            OsString::from("postgres"),
            OsString::from("-D"),
            data_dir.clone(),
            OsString::from("-p"),
            OsString::from("5433"),
            OsString::from("-c"),
            OsString::from("port=9999"),
        ],
        vec![
            OsString::from("postgres"),
            OsString::from("--data_directory"),
            data_dir.clone(),
            OsString::from("--port=5433"),
        ],
        vec![
            OsString::from("postgres"),
            OsString::from("-D"),
            data_dir.clone(),
            OsString::from("-p"),
            OsString::from("5433"),
            OsString::from("--config-file=attacker.conf"),
        ],
        vec![
            OsString::from("postgres"),
            OsString::from("-D"),
            data_dir.clone(),
            OsString::from("-p"),
            OsString::from("5433"),
            OsString::from("--port=5434"),
        ],
        vec![OsString::from("postgres"), OsString::from("--single")],
    ] {
        assert_eq!(observe_postgres_arguments(&arguments), (None, None));
    }
}

/// Every documented `PM_STATUS_*` word, in the padded form PostgreSQL
/// actually writes to disk.
const PADDED_POSTMASTER_STATUSES: [&str; 4] = ["starting", "ready   ", "standby ", "stopping"];

fn pidfile_content(data_dir: &Path, status: &str) -> String {
    format!(
        "2147483647\n{}\n1800000000\n5433\n\n127.0.0.1\n0\n{status}\n",
        data_dir.display()
    )
}

/// The status word is state, not identity: a cluster interrupted while
/// starting up, serving, standing by, or shutting down still records the
/// pid, data directory, start time and port the verifier reads.
#[test]
fn every_documented_postmaster_status_parses() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_dir = std::fs::canonicalize(temp.path()).expect("canonical data dir");
    let expected_identity = PostmasterIdentity {
        pid: 2_147_483_647,
        data_dir: data_dir.clone(),
        start_time: 1_800_000_000,
        port: 5433,
    };
    for status in PADDED_POSTMASTER_STATUSES {
        assert_eq!(
            parse_postmaster_identity(&pidfile_content(&data_dir, status)),
            Ok(expected_identity.clone()),
            "status {status:?} is a documented PM_STATUS_* value"
        );
    }
}

#[test]
fn undocumented_postmaster_status_still_fails_closed() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_dir = std::fs::canonicalize(temp.path()).expect("canonical data dir");
    for status in ["", "running", "read", "readyish", "ready ready"] {
        assert_eq!(
            parse_postmaster_identity(&pidfile_content(&data_dir, status)),
            Err(VerificationFailure::MalformedPidFile),
            "status {status:?} is not a PM_STATUS_* value"
        );
    }
    assert_eq!(
        parse_postmaster_identity(&format!(
            "{}unexpected ninth line\n",
            pidfile_content(&data_dir, "ready")
        )),
        Err(VerificationFailure::MalformedPidFile),
        "a valid status does not license trailing content"
    );
}

/// PostgreSQL owns the lock-file lifecycle, so cleanup preserves the file
/// in every state — and because the file is preserved, a status word the
/// reader rejects is unrecoverable: it would refuse the data directory on
/// this launch and on every launch after it.
#[test]
fn cleanup_preserves_postgres_owned_pidfile_in_every_status() {
    for status in PADDED_POSTMASTER_STATUSES {
        let temp = tempfile::tempdir().expect("temp dir");
        let (data_dir, expected) = temp_expected(&temp);
        let pidfile = data_dir.join("postmaster.pid");
        let content = pidfile_content(&data_dir, status);
        std::fs::write(&pidfile, &content).expect("pidfile");

        let (outcome, retained) = cleanup_verified_postgres(&pidfile, &expected);
        assert!(retained.is_none());
        assert!(
            !matches!(
                outcome,
                TerminationOutcome::Refused {
                    failure: VerificationFailure::MalformedPidFile,
                    ..
                }
            ),
            "status {status:?} must not be read as a structurally invalid pidfile: {outcome:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&pidfile).expect("pidfile remains"),
            content,
            "status {status:?}: the pidfile must survive cleanup untouched"
        );
    }
}

#[test]
fn replacement_pidfile_path_is_preserved() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (data_dir, expected) = temp_expected(&temp);
    let pidfile = data_dir.join("postmaster.pid");
    let original = pidfile_content(&data_dir, "ready");
    std::fs::write(&pidfile, original).expect("original pidfile");
    read_pidfile_snapshot(&pidfile).expect("original snapshot");
    std::fs::rename(&pidfile, data_dir.join("postmaster.pid.old")).expect("move original pathname");
    std::fs::write(&pidfile, "replacement identity").expect("replacement pidfile");

    let (outcome, retained) = cleanup_verified_postgres(&pidfile, &expected);
    assert!(retained.is_none());
    assert!(matches!(
        outcome,
        TerminationOutcome::Refused {
            failure: VerificationFailure::MalformedPidFile,
            ..
        }
    ));
    assert_eq!(
        std::fs::read_to_string(&pidfile).expect("replacement remains"),
        "replacement identity"
    );
}

#[test]
fn oversized_pidfile_is_rejected_before_parsing() {
    let temp = tempfile::tempdir().expect("temp dir");
    let pidfile = temp.path().join("postmaster.pid");
    std::fs::write(
        &pidfile,
        vec![b'0'; (MAX_POSTMASTER_PID_BYTES + 1) as usize],
    )
    .expect("write oversized pidfile");
    assert!(matches!(
        read_pidfile_snapshot(&pidfile),
        Err(VerificationFailure::UnreadablePidFile)
    ));
}

#[cfg(unix)]
#[test]
fn pidfile_symlink_is_rejected_without_following_it() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp dir");
    let target = temp.path().join("target");
    let pidfile = temp.path().join("postmaster.pid");
    std::fs::write(&target, b"attacker-controlled").expect("target");
    symlink(&target, &pidfile).expect("symlink");
    assert!(matches!(
        read_pidfile_snapshot(&pidfile),
        Err(VerificationFailure::UnreadablePidFile)
    ));
    assert_eq!(
        std::fs::read(&target).expect("target remains"),
        b"attacker-controlled"
    );
}
