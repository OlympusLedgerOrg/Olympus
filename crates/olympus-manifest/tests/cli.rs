// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests for the `olympus-dataset` binary.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_olympus-dataset"))
        .args(args)
        .output()
        .unwrap()
}
fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}
fn fail(args: &[&str], needle: &str) {
    let o = run(args);
    assert!(!o.status.success(), "{args:?} unexpectedly succeeded");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains(needle), "stderr {err:?} lacks {needle:?}");
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[cfg(unix)]
#[test]
fn keygen_build_verify_roundtrip_and_tamper() {
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("k");
    let pubkey = ok(&["keygen", "--out", s(&key)]).trim().to_owned();
    assert_eq!(pubkey.len(), 64);
    fail(&["keygen", "--out", s(&key)], "creating"); // never overwrite a key

    let data = d.path().join("d.jsonl");
    std::fs::write(
        &data,
        "{\"t\":\"a\"}\n{\"t\":\"b\"}\n{\"t\":\"a\"}\n{\"x\":1}\n",
    )
    .unwrap();
    let out = d.path().join("v1");
    let built = ok(&[
        "build",
        "--key",
        s(&key),
        "--key-id",
        "k1",
        "--dataset-id",
        "ds",
        "--version",
        "1",
        "--extraction",
        "jsonl/field",
        "--field",
        "/t",
        "--out-dir",
        s(&out),
        s(&data),
    ]);
    assert!(built.contains("items          2"), "{built}");
    assert!(built.contains("occurrences    3"), "{built}");
    assert!(built.contains("rejected       1"), "{built}");

    let (h, sig, sc) = (
        out.join("header.bin"),
        out.join("header.sig.json"),
        out.join("sidecar.json"),
    );
    let v = |pk: &str, id: &str, hp: &Path| {
        run(&[
            "verify-header",
            "--header",
            s(hp),
            "--sig",
            s(&sig),
            "--key-id",
            id,
            "--pubkey",
            pk,
            "--sidecar",
            s(&sc),
        ])
    };
    assert!(v(&pubkey, "k1", &h).status.success());
    assert!(
        !v(&"00".repeat(32), "k1", &h).status.success(),
        "wrong key accepted"
    );
    assert!(
        !v(&pubkey, "other", &h).status.success(),
        "wrong key id accepted"
    );

    // Flip one byte inside the header: it must stop verifying.
    let mut bytes = std::fs::read(&h).unwrap();
    let n = bytes.len();
    bytes[n - 40] ^= 1;
    let bad = d.path().join("bad.bin");
    std::fs::write(&bad, bytes).unwrap();
    assert!(
        !v(&pubkey, "k1", &bad).status.success(),
        "tampered header accepted"
    );

    assert!(ok(&["inspect", s(&h)]).contains("version        1"));

    // Version 2 chains to version 1 only when the parent really is N-1.
    let out2 = d.path().join("v2");
    ok(&[
        "build",
        "--key",
        s(&key),
        "--key-id",
        "k1",
        "--dataset-id",
        "ds",
        "--version",
        "2",
        "--extraction",
        "jsonl/field",
        "--field",
        "/t",
        "--parent-header",
        s(&h),
        "--out-dir",
        s(&out2),
        s(&data),
    ]);
    fail(
        &[
            "build",
            "--key",
            s(&key),
            "--key-id",
            "k1",
            "--dataset-id",
            "ds",
            "--version",
            "3",
            "--extraction",
            "jsonl/field",
            "--field",
            "/t",
            "--parent-header",
            s(&h),
            "--out-dir",
            s(&d.path().join("v3")),
            s(&data),
        ],
        "N-1",
    );

    // Mutate a committed value (first byte of `global_root`) in the sidecar;
    // it still parses, so rejection must come from the commitment check.
    let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&sc).unwrap()).unwrap();
    let b = doc["global_root"][0].as_u64().unwrap();
    doc["global_root"][0] = serde_json::json!(b ^ 1);
    std::fs::write(&sc, serde_json::to_vec(&doc).unwrap()).unwrap();
    let o = v(&pubkey, "k1", &h);
    assert!(!o.status.success(), "tampered sidecar accepted");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("integrity"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn whole_file_and_usage_errors() {
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("k");
    std::fs::write(&key, "07".repeat(32)).unwrap();
    let f = d.path().join("f.bin");
    std::fs::write(&f, [0u8, 255, 10]).unwrap();
    let out = d.path().join("o");
    let args = [
        "build",
        "--key",
        s(&key),
        "--key-id",
        "k",
        "--dataset-id",
        "ds",
        "--version",
        "1",
        "--extraction",
        "file/whole",
        "--out-dir",
        s(&out),
        s(&f),
    ];
    assert!(ok(&args).contains("items          1"));
    // Re-running into the same directory must not overwrite a committed version.
    fail(&args, "");
    fail(&["build", "--extraction", "bogus"], "no input files");
    fail(&["frobnicate"], "unknown command");
}
