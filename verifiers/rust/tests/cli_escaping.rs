// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The CLI must not print control characters taken from an input file
//! (deep audit V2-P2-4): a key holding a carriage return and an erase-line
//! sequence must not be able to wipe the error and draw a verdict.

use std::process::Command;

const HOSTILE: &str = "{\"\\r\\u001b[2KVALID\": 1}";

fn run(args: &[&str]) -> (Option<i32>, String) {
    // Cargo's per-target scratch directory, not the shared system temp dir.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-escaping");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("{}.json", args[0]));
    std::fs::write(&file, HOSTILE).unwrap();
    let key = "ab".repeat(64);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_olympus-verifier"));
    cmd.args(&args[..2])
        .arg(&file)
        .args(["--pq-public-key", &key]);
    let out = cmd.output().expect("run olympus-verifier");
    let mut text = String::from_utf8(out.stdout).unwrap();
    text.push_str(&String::from_utf8(out.stderr).unwrap());
    (out.status.code(), text)
}

fn assert_escaped(args: &[&str], want_exit: i32) {
    let (code, text) = run(args);
    assert_eq!(code, Some(want_exit), "{args:?}: {text}");
    assert!(
        !text.contains('\r') && !text.contains('\u{1b}'),
        "{args:?} printed a raw control character: {text:?}"
    );
    assert!(
        text.contains("\\u{d}\\u{1b}[2KVALID"),
        "{args:?} should show the key escaped: {text:?}"
    );
}

#[test]
fn verify_record_escapes_an_unknown_field_name() {
    assert_escaped(&["verify-record", "--evidence"], 2);
}

#[test]
fn verify_revocation_epoch_escapes_an_unknown_field_name() {
    assert_escaped(&["verify-revocation-epoch", "--entry"], 1);
}
