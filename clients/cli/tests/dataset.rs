// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for `dataset-build` / `dataset-verify` (RFC-0000 header,
//! Ed25519 suite). Each negative test asserts the reason it was rejected.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use olympus_manifest::content::header::DatasetHeader;
use olympus_manifest::content::sidecar::Sidecar;

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_olympus"))
        .args(args)
        .output()
        .expect("spawn olympus");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

const JSONL: &str = "{\"text\":\"alpha\"}\n{\"text\":\"beta\"}\n{\"text\":\"alpha\"}\n{not json}\n";

fn test_key_file(dir: &Path) -> PathBuf {
    let key = dir.join("key");
    #[cfg(not(unix))]
    fs::write(&key, "ab".repeat(32)).unwrap();
    key
}

fn run_jsonl_build(dir: &Path, out: &Path, key: &Path) -> (bool, String, String) {
    let data = dir.join("data.jsonl");
    fs::write(&data, JSONL).unwrap();
    run(&[
        "dataset-build",
        "--data",
        s(&data),
        "--field",
        "/text",
        "--out",
        s(out),
        "--dataset-id",
        "acme",
        "--version",
        "1",
        "--key-file",
        s(key),
    ])
}

/// Build a JSONL dataset into `out`; returns the public key (hex).
fn build_jsonl(dir: &Path, out: &Path, key: &Path) -> String {
    let (ok, stdout, stderr) = run_jsonl_build(dir, out, key);
    assert!(ok, "build failed: {stderr}");
    // Two distinct contents; the duplicate merges; the invalid line is rejected.
    assert!(stdout.contains("items:       2"), "{stdout}");
    assert!(stdout.contains("occurrences: 3"), "{stdout}");
    assert!(stdout.contains("rejected:    1"), "{stdout}");
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("public key:  "))
        .expect("public key line")
        .to_string()
}

fn verify(out: &Path, pubkey: &str, extra: &[&str]) -> (bool, String, String) {
    let header = out.join("header.bin");
    let sig = out.join("header.sig.json");
    let mut args = vec![
        "dataset-verify",
        "--header",
        s(&header),
        "--signature",
        s(&sig),
        "--public-key",
        pubkey,
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn jsonl_build_then_verify_with_sidecar() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let sidecar = out.join("sidecar.json");
    let (ok, stdout, stderr) = verify(&out, &pk, &["--sidecar", s(&sidecar)]);
    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("VALID") && stdout.contains("sidecar bound"),
        "{stdout}"
    );
}

#[test]
fn wrong_public_key_is_rejected_as_a_key_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let (ok, _, stderr) = verify(&out, &"11".repeat(32), &[]);
    assert!(!ok);
    assert!(stderr.contains("INVALID"), "{stderr}");
    assert!(
        stderr.contains("does not match the authenticated header and key"),
        "{stderr}"
    );
}

#[test]
fn a_valid_sidecar_from_another_dataset_is_not_bound_to_this_header() {
    // The foreign sidecar is internally consistent and loads on its own, so
    // only the header binding (`Sidecar::matches_header`) can reject it.
    let tmp = tempfile::tempdir().unwrap();
    let key = test_key_file(tmp.path());
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &key);

    let other_data = tmp.path().join("other");
    fs::create_dir(&other_data).unwrap();
    fs::write(other_data.join("a.txt"), b"unrelated").unwrap();
    let other = tmp.path().join("other-out");
    let (ok, _, stderr) = run(&[
        "dataset-build",
        "--data",
        s(&other_data),
        "--out",
        s(&other),
        "--dataset-id",
        "acme",
        "--version",
        "1",
        "--key-file",
        s(&key),
    ]);
    assert!(ok, "{stderr}");

    let foreign = other.join("sidecar.json");
    assert!(
        Sidecar::load(&foreign).is_ok(),
        "precondition: the foreign sidecar is valid on its own"
    );
    let (ok, _, stderr) = verify(&out, &pk, &["--sidecar", s(&foreign)]);
    assert!(!ok, "a foreign sidecar must not bind");
    assert!(
        stderr.contains("INVALID: sidecar integrity check failed"),
        "{stderr}"
    );
}

#[test]
fn a_sidecar_with_an_edited_count_is_not_bound_to_this_header() {
    // `rejected_count` is not covered by the sidecar's own commitments, so the
    // edit survives loading and only the header binding can catch it.
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let path = out.join("sidecar.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let count = json["rejected_count"].as_u64().expect("rejected_count");
    json["rejected_count"] = serde_json::json!(count + 1);
    fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    assert!(
        Sidecar::load(&path).is_ok(),
        "precondition: the edit must survive loading, so the binding is what rejects it"
    );
    let (ok, _, stderr) = verify(&out, &pk, &["--sidecar", s(&path)]);
    assert!(!ok, "an edited sidecar must not bind");
    assert!(
        stderr.contains("INVALID: sidecar integrity check failed"),
        "{stderr}"
    );
}

#[test]
fn an_edited_header_no_longer_matches_its_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let path = out.join("header.bin");
    // A well-formed edit: decode, change one signed field, re-encode. The
    // strict decoder accepts it, so only the signed digest can object.
    let mut header = DatasetHeader::decode(&fs::read(&path).unwrap()).unwrap();
    header.created_at_unix_s += 1;
    fs::write(&path, header.encode().unwrap()).unwrap();
    let (ok, _, stderr) = verify(&out, &pk, &[]);
    assert!(!ok, "edited header must not verify");
    assert!(
        stderr.contains(
            "INVALID: signature envelope does not match the authenticated header and key"
        ),
        "{stderr}"
    );
}

#[test]
fn a_truncated_header_is_refused_by_the_strict_decoder() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let path = out.join("header.bin");
    let mut bytes = fs::read(&path).unwrap();
    bytes.pop();
    fs::write(&path, bytes).unwrap();
    let (ok, _, stderr) = verify(&out, &pk, &[]);
    assert!(!ok, "truncated header must not verify");
    assert!(
        stderr.contains("header: invalid binary dataset header"),
        "{stderr}"
    );
}

#[test]
fn tampered_signature_file_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let pk = build_jsonl(tmp.path(), &out, &test_key_file(tmp.path()));
    let sig = out.join("header.sig.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&sig).unwrap()).unwrap();
    // Signature bytes are serialized as a number array; flip one.
    let mut arr = json["signatures"][0]["signature"]
        .as_array()
        .expect("signature array")
        .clone();
    arr[0] = serde_json::json!(arr[0].as_u64().unwrap() ^ 1);
    json["signatures"][0]["signature"] = serde_json::Value::Array(arr);
    fs::write(&sig, serde_json::to_vec(&json).unwrap()).unwrap();
    let (ok, _, stderr) = verify(&out, &pk, &[]);
    assert!(!ok);
    // Why: the Ed25519 leg no longer verifies over the envelope message.
    assert!(
        stderr.contains("INVALID: signature verification failed for Ed25519"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn key_is_generated_with_private_permissions_and_reused() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("key");
    let pk1 = build_jsonl(tmp.path(), &tmp.path().join("out1"), &key);
    let pk2 = build_jsonl(tmp.path(), &tmp.path().join("out2"), &key);
    assert_eq!(pk1, pk2, "the same key file must give the same public key");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn group_readable_key_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("key");
    fs::write(&key, format!("{}\n", "ab".repeat(32))).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    let data = tmp.path().join("d");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("f.txt"), b"x").unwrap();
    let (ok, _, stderr) = run(&[
        "dataset-build",
        "--data",
        s(&data),
        "--out",
        s(&tmp.path().join("o")),
        "--dataset-id",
        "d",
        "--version",
        "1",
        "--key-file",
        s(&key),
    ]);
    assert!(!ok);
    assert!(stderr.contains("accessible by other users"), "{stderr}");
}

#[test]
fn build_never_overwrites_an_existing_output() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let key = test_key_file(tmp.path());
    build_jsonl(tmp.path(), &out, &key);
    let before = fs::read(out.join("header.bin")).unwrap();
    let (ok, _, stderr) = run_jsonl_build(tmp.path(), &out, &key);
    assert!(!ok);
    assert!(
        stderr.contains("writing") && stderr.contains("exists"),
        "{stderr}"
    );
    assert_eq!(fs::read(out.join("header.bin")).unwrap(), before);
}

#[test]
fn build_rolls_back_new_outputs_when_a_later_output_exists() {
    for name in ["header.sig.json", "sidecar.json"] {
        let tmp = tempfile::tempdir().unwrap();
        let key = test_key_file(tmp.path());
        let out = tmp.path().join("out");
        fs::create_dir(&out).unwrap();
        let conflict = out.join(name);
        fs::write(&conflict, b"existing output").unwrap();

        let (ok, _, stderr) = run_jsonl_build(tmp.path(), &out, &key);
        assert!(!ok, "{name} already exists");
        assert!(stderr.contains("exists"), "{stderr}");
        assert_eq!(fs::read(&conflict).unwrap(), b"existing output");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);

        fs::remove_file(conflict).unwrap();
        let pk = build_jsonl(tmp.path(), &out, &key);
        let (ok, _, stderr) = verify(&out, &pk, &["--sidecar", s(&out.join("sidecar.json"))]);
        assert!(ok, "retry produced invalid outputs: {stderr}");
    }
}

#[test]
fn directory_mode_commits_each_distinct_file_once() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("docs");
    fs::create_dir_all(data.join("sub")).unwrap();
    fs::write(data.join("a.txt"), b"same").unwrap();
    fs::write(data.join("sub/b.txt"), b"same").unwrap();
    fs::write(data.join("c.txt"), b"other").unwrap();
    let out = tmp.path().join("out");
    let (ok, stdout, stderr) = run(&[
        "dataset-build",
        "--data",
        s(&data),
        "--out",
        s(&out),
        "--dataset-id",
        "docs",
        "--version",
        "1",
        "--key-file",
        s(&test_key_file(tmp.path())),
    ]);
    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("items:       2") && stdout.contains("occurrences: 3"),
        "{stdout}"
    );
}

#[test]
fn jsonl_without_field_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("d.jsonl");
    fs::write(&data, JSONL).unwrap();
    let (ok, _, stderr) = run(&[
        "dataset-build",
        "--data",
        s(&data),
        "--out",
        s(&tmp.path().join("o")),
        "--dataset-id",
        "d",
        "--version",
        "1",
        "--key-file",
        s(&test_key_file(tmp.path())),
    ]);
    assert!(!ok);
    assert!(stderr.contains("needs --field"), "{stderr}");
}
