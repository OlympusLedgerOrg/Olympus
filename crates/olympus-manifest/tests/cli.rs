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
    let rejected = |o: Output, why: &str| {
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success(), "accepted; expected {why:?}");
        assert!(err.contains(why), "stderr {err:?} lacks {why:?}");
    };
    let mismatch = "does not match the authenticated header and key";
    rejected(v(&"00".repeat(32), "k1", &h), mismatch); // wrong public key
    rejected(v(&pubkey, "other", &h), mismatch); // wrong key id

    // Flip one byte inside the header: the committed fields no longer hash to
    // the committed root, so it is refused before the signature is consulted.
    let mut bytes = std::fs::read(&h).unwrap();
    let n = bytes.len();
    bytes[n - 40] ^= 1;
    let bad = d.path().join("bad.bin");
    std::fs::write(&bad, bytes).unwrap();
    rejected(v(&pubkey, "k1", &bad), "header commitments do not match");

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

    // A parent at u64::MAX has no successor: --version 0 must be refused, not
    // wrap around to match it (and must not panic under overflow checks).
    let max = d.path().join("vmax");
    ok(&[
        "build",
        "--key",
        s(&key),
        "--key-id",
        "k1",
        "--dataset-id",
        "ds",
        "--version",
        "18446744073709551615",
        "--extraction",
        "jsonl/field",
        "--field",
        "/t",
        "--out-dir",
        s(&max),
        s(&data),
    ]);
    let o = run(&[
        "build",
        "--key",
        s(&key),
        "--key-id",
        "k1",
        "--dataset-id",
        "ds",
        "--version",
        "0",
        "--extraction",
        "jsonl/field",
        "--field",
        "/t",
        "--parent-header",
        s(&max.join("header.bin")),
        "--out-dir",
        s(&d.path().join("vwrap")),
        s(&data),
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains("N-1"), "{err}");
    assert!(!err.contains("panicked"), "{err}");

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
    fail(&args, "writing sidecar"); // OS error text differs per platform
                                    // A later write failing must remove what this attempt created, and only that.
    let out2 = d.path().join("o2");
    std::fs::create_dir(&out2).unwrap();
    std::fs::write(out2.join("header.bin"), b"precious").unwrap();
    let args2: Vec<&str> = args
        .iter()
        .map(|a| if *a == s(&out) { s(&out2) } else { *a })
        .collect();
    fail(&args2, "header.bin");
    assert!(!out2.join("sidecar.json").exists(), "sidecar left behind");
    assert_eq!(std::fs::read(out2.join("header.bin")).unwrap(), b"precious");
    // Failure after header.bin was created (signature path is a directory):
    // the header and sidecar this attempt wrote must be removed again.
    let out3 = d.path().join("o3");
    std::fs::create_dir_all(out3.join("header.sig.json")).unwrap();
    let args3: Vec<&str> = args
        .iter()
        .map(|a| if *a == s(&out) { s(&out3) } else { *a })
        .collect();
    fail(&args3, "header.sig.json");
    assert!(!out3.join("header.bin").exists(), "header left behind");
    assert!(!out3.join("sidecar.json").exists(), "sidecar left behind");
    fail(&["build", "--extraction", "bogus"], "no input files");
    fail(&["frobnicate"], "unknown command");
}
