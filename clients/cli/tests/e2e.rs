//! End-to-end CLI test: drive the compiled `olympus` binary through the full
//! offline pipeline — build, prove (inclusion + exclusion), verify, and an
//! incremental version diff + link — over a temp dataset.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_olympus")
}

fn run(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn olympus");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write(p: PathBuf, b: &[u8]) {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, b).unwrap();
}

#[test]
fn full_pipeline_build_prove_verify_diff_link() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // ── v1 dataset ────────────────────────────────────────────────────────────
    let v1 = root.join("data_v1");
    write(v1.join("keep.txt"), b"alpha");
    write(v1.join("drop.txt"), b"beta");

    let (ok, out, err) = run(
        root,
        &[
            "build",
            "--data",
            v1.to_str().unwrap(),
            "--dataset-id",
            "demo",
            "--version",
            "1",
            "--shard",
            "files",
            "--out",
            "m1.json",
            "--index",
            "i1.json",
            "--created-at",
            "1700000000",
        ],
    );
    assert!(ok, "build v1 failed: {err}");
    assert!(out.contains("manifest_root:"), "{out}");

    // ── inclusion proof for a present record, then verify ─────────────────────
    let (ok, _o, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m1.json",
            "--index",
            "i1.json",
            "--shard",
            "files",
            "--record",
            "keep.txt",
            "--out",
            "inc.json",
        ],
    );
    assert!(ok, "prove inclusion failed: {err}");
    let (ok, out, err) = run(
        root,
        &["verify", "--proof", "inc.json", "--manifest", "m1.json"],
    );
    assert!(ok, "verify inclusion failed: {err}");
    assert!(out.contains("VALID INCLUSION"), "{out}");

    // ── exclusion proof for an absent record, then verify ─────────────────────
    let (ok, _o, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m1.json",
            "--index",
            "i1.json",
            "--shard",
            "files",
            "--record",
            "ghost.txt",
            "--out",
            "exc.json",
        ],
    );
    assert!(ok, "prove exclusion failed: {err}");
    let (ok, out, _e) = run(
        root,
        &["verify", "--proof", "exc.json", "--manifest", "m1.json"],
    );
    assert!(ok, "verify exclusion failed");
    assert!(out.contains("VALID EXCLUSION"), "{out}");

    // ── v2 dataset: drop.txt removed, new.txt added ───────────────────────────
    let v2 = root.join("data_v2");
    write(v2.join("keep.txt"), b"alpha");
    write(v2.join("new.txt"), b"gamma");
    let (ok, _o, err) = run(
        root,
        &[
            "build",
            "--data",
            v2.to_str().unwrap(),
            "--dataset-id",
            "demo",
            "--version",
            "2",
            "--shard",
            "files",
            "--out",
            "m2.json",
            "--index",
            "i2.json",
            "--created-at",
            "1700000001",
        ],
    );
    assert!(ok, "build v2 failed: {err}");

    // ── tamper detection: the v1 inclusion proof must NOT verify against the
    // v2 manifest (different root → RootMismatch → non-zero exit).
    let (ok, out, err) = run(
        root,
        &["verify", "--proof", "inc.json", "--manifest", "m2.json"],
    );
    assert!(!ok, "v1 proof should fail against v2 root: {out}");
    // Assert the specific cryptographic failure mode, not just a non-zero exit.
    let combined = format!("{out}{err}");
    assert!(
        combined.contains("RootMismatch") && combined.contains("INVALID INCLUSION"),
        "expected a RootMismatch INVALID INCLUSION marker, got stdout={out:?} stderr={err:?}"
    );

    // ── seal the incremental diff (v2 = v1 − drop + new) ──────────────────────
    let (ok, out, err) = run(
        root,
        &[
            "diff",
            "--parent-manifest",
            "m1.json",
            "--parent-index",
            "i1.json",
            "--child-manifest",
            "m2.json",
            "--child-index",
            "i2.json",
            "--out-child",
            "m2_linked.json",
            "--out-diff",
            "diff.json",
        ],
    );
    assert!(ok, "diff failed: {err}");
    assert!(out.contains("added:     1"), "{out}");
    assert!(out.contains("removed:   1"), "{out}");

    // Pull parent root out of m1.json for the link check.
    let m1: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("m1.json")).unwrap()).unwrap();
    let parent_root = m1["manifest_root"].as_str().unwrap();

    let (ok, out, err) = run(
        root,
        &[
            "link",
            "--child",
            "m2_linked.json",
            "--parent-version",
            "1",
            "--parent-root",
            parent_root,
            "--diff",
            "diff.json",
        ],
    );
    assert!(ok, "link failed: {err}");
    assert!(out.contains("VALID LINK"), "{out}");
}

/// Two shards, ids stored as paths relative to `--data`:
/// `train/doc-1.txt` and `eval/doc-2.txt`.
fn two_shard_fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root.join("data/train/doc-1.txt"), b"alpha");
    write(root.join("data/eval/doc-2.txt"), b"beta");
    let (ok, _o, err) = run(
        root,
        &[
            "build",
            "--data",
            "data",
            "--dataset-id",
            "demo",
            "--version",
            "1",
            "--shard-from-subdir",
            "--model-hash",
            "blake3:test",
            "--out",
            "m.json",
            "--index",
            "i.json",
            "--created-at",
            "1700000000",
        ],
    );
    assert!(ok, "build failed: {err}");
    tmp
}

#[test]
fn auto_prove_refuses_a_basename_match_instead_of_proving_absence() {
    let tmp = two_shard_fixture();
    let root = tmp.path();

    // `doc-1.txt` is not an id in shard `train`; `train/doc-1.txt` is. `auto`
    // must say so rather than emit a valid-looking exclusion proof.
    let (ok, out, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m.json",
            "--index",
            "i.json",
            "--shard",
            "train",
            "--record",
            "doc-1.txt",
            "--out",
            "basename.json",
        ],
    );
    let combined = format!("{out}{err}");
    assert!(
        !ok,
        "a basename must not become an exclusion proof: {combined}"
    );
    assert!(
        combined.contains("is not an id in shard") && combined.contains("train/doc-1.txt"),
        "{combined}"
    );
    assert!(
        !root.join("basename.json").exists(),
        "no proof file may be written for a refused basename"
    );

    // The right id under the wrong --shard is the same mistake in disguise.
    let (ok, out, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m.json",
            "--index",
            "i.json",
            "--shard",
            "eval",
            "--record",
            "train/doc-1.txt",
            "--out",
            "wrong_shard.json",
        ],
    );
    let combined = format!("{out}{err}");
    assert!(
        !ok,
        "a wrong --shard must not become an exclusion proof: {combined}"
    );
    assert!(combined.contains("in shard \"train\""), "{combined}");
    assert!(!root.join("wrong_shard.json").exists(), "{combined}");

    // A shard that is not in the index cannot answer an absence question.
    let (ok, out, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m.json",
            "--index",
            "i.json",
            "--shard",
            "trani",
            "--record",
            "train/ghost.txt",
            "--out",
            "no_shard.json",
        ],
    );
    let combined = format!("{out}{err}");
    assert!(
        !ok,
        "an unknown shard must not become an exclusion proof: {combined}"
    );
    assert!(combined.contains("is not in the index"), "{combined}");

    // A record that is genuinely absent still gets an exclusion proof.
    let (ok, _o, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m.json",
            "--index",
            "i.json",
            "--shard",
            "train",
            "--record",
            "train/ghost.txt",
            "--out",
            "ghost.json",
        ],
    );
    assert!(ok, "exclusion for an absent id should still work: {err}");
}

#[test]
fn verify_prints_the_record_id_once() {
    let tmp = two_shard_fixture();
    let root = tmp.path();
    let (ok, _o, err) = run(
        root,
        &[
            "prove",
            "--manifest",
            "m.json",
            "--index",
            "i.json",
            "--shard",
            "train",
            "--record",
            "train/doc-1.txt",
            "--out",
            "p.json",
        ],
    );
    assert!(ok, "prove failed: {err}");
    assert!(
        !err.contains("train/train/"),
        "prove progress line repeats the shard: {err}"
    );

    let (ok, out, err) = run(
        root,
        &["verify", "--proof", "p.json", "--manifest", "m.json"],
    );
    assert!(ok, "verify failed: {err}");
    assert!(
        out.contains("VALID INCLUSION: train/doc-1.txt is committed"),
        "verify must print the id once: {out}"
    );
    assert!(!out.contains("train/train/"), "{out}");
}

// Values quoted by `docs/dataset-provenance.md` § "Reproducing the checks".
// Keep the fixture below byte-identical to that section's, or update both.
const DOC_V1_ROOT: &str = "c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee";
const DOC_V1_BLOB: &str = "964ec1bf36bb8617e3598c7e0e3f6c880fde08d79b21736b1381b3057a94945f";
const DOC_OTHER_MODEL_ROOT: &str =
    "1e68669b94bab12c413db0b3a178d81e6d7cb72e67696f3a577db85953720a39";
const DOC_RELICENSED_BLOB: &str =
    "9cf4e678ce0922f29c04890b6eae5da6065aebd025d0aed8db654e6fcb3b2383";
const DOC_V2_ROOT: &str = "b04f3bf2c7ed8f0ac89fde4af5612cbff8f4e8b42056e701162581b89b6c8f31";
const DOC_V2_DIFF_ROOT: &str = "c7161cc4c80adf4b0038e1222dc50adc8aae1b54fe2879e4f54d4f6b5c8b7c3e";

/// The page's v1 build, with only the metadata under test substituted.
fn v1_build_args<'a>(
    out: &'a str,
    index: &'a str,
    model: &'a str,
    license: &'a str,
    source: &'a str,
) -> Vec<&'a str> {
    vec![
        "build",
        "--data",
        "data",
        "--dataset-id",
        "acme-corpus",
        "--version",
        "1",
        "--shard-from-subdir",
        "--parser-id",
        "docling@2.3.1",
        "--parser-version",
        "v1",
        "--model-hash",
        model,
        "--license",
        license,
        "--source",
        source,
        "--created-at",
        "1700000000",
        "--out",
        out,
        "--index",
        index,
    ]
}

fn manifest_root(dir: &Path, file: &str) -> String {
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join(file)).unwrap()).unwrap();
    doc["manifest_root"].as_str().unwrap().to_string()
}

/// BLAKE3 of the manifest file as written — the value `/ingest/files` anchors.
fn blob_hash(dir: &Path, file: &str) -> String {
    blake3::hash(&fs::read(dir.join(file)).unwrap())
        .to_hex()
        .to_string()
}

/// The token following `label` in command output.
fn field<'a>(out: &'a str, label: &str) -> &'a str {
    out.split_once(label)
        .unwrap_or_else(|| panic!("{label:?} missing from {out:?}"))
        .1
        .split_whitespace()
        .next()
        .unwrap()
}

#[test]
fn docs_dataset_provenance_fixture_matches_the_pinned_values() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root.join("data/train/doc-1.txt"), b"alpha record\n");
    write(root.join("data/train/doc-2.txt"), b"beta record\n");
    write(root.join("data/eval/doc-3.txt"), b"gamma record\n");

    let (ok, _o, err) = run(
        root,
        &v1_build_args(
            "m1.json",
            "i1.json",
            "blake3:aaaa1111",
            "CC-BY-4.0",
            "https://example.org/src",
        ),
    );
    assert!(ok, "build v1 failed: {err}");
    assert_eq!(
        manifest_root(root, "m1.json"),
        DOC_V1_ROOT,
        "page: v1 manifest_root"
    );
    assert_eq!(
        blob_hash(root, "m1.json"),
        DOC_V1_BLOB,
        "page: v1 blob hash"
    );

    // Same records, different parser-model weights: the root must move.
    let (ok, _o, err) = run(
        root,
        &v1_build_args(
            "m1_other_model.json",
            "i1_other_model.json",
            "blake3:bbbb2222",
            "CC-BY-4.0",
            "https://example.org/src",
        ),
    );
    assert!(ok, "build with another model failed: {err}");
    assert_eq!(
        manifest_root(root, "m1_other_model.json"),
        DOC_OTHER_MODEL_ROOT,
        "page: relabelled-model manifest_root"
    );

    // Only licence and source change: root stays, blob hash does not.
    let (ok, _o, err) = run(
        root,
        &v1_build_args(
            "m1c.json",
            "i1c.json",
            "blake3:aaaa1111",
            "Apache-2.0",
            "https://other.example.org",
        ),
    );
    assert!(ok, "relicensed build failed: {err}");
    assert_eq!(
        manifest_root(root, "m1c.json"),
        DOC_V1_ROOT,
        "page: licence/source must not move the root"
    );
    assert_eq!(
        blob_hash(root, "m1c.json"),
        DOC_RELICENSED_BLOB,
        "page: relicensed blob hash"
    );

    // v2 drops train/doc-2.txt and adds train/doc-4.txt.
    write(root.join("data2/train/doc-1.txt"), b"alpha record\n");
    write(root.join("data2/train/doc-4.txt"), b"delta record\n");
    write(root.join("data2/eval/doc-3.txt"), b"gamma record\n");
    let (ok, _o, err) = run(
        root,
        &[
            "build",
            "--data",
            "data2",
            "--dataset-id",
            "acme-corpus",
            "--version",
            "2",
            "--shard-from-subdir",
            "--parser-id",
            "docling@2.3.1",
            "--parser-version",
            "v1",
            "--model-hash",
            "blake3:aaaa1111",
            "--license",
            "CC-BY-4.0",
            "--source",
            "https://example.org/src",
            "--created-at",
            "1700086400",
            "--out",
            "m2.json",
            "--index",
            "i2.json",
        ],
    );
    assert!(ok, "build v2 failed: {err}");
    assert_eq!(
        manifest_root(root, "m2.json"),
        DOC_V2_ROOT,
        "page: v2 manifest_root"
    );

    let (ok, out, err) = run(
        root,
        &[
            "diff",
            "--parent-manifest",
            "m1.json",
            "--parent-index",
            "i1.json",
            "--child-manifest",
            "m2.json",
            "--child-index",
            "i2.json",
            "--out-child",
            "m2_linked.json",
            "--out-diff",
            "diff.json",
        ],
    );
    assert!(ok, "diff failed: {err}");
    assert_eq!(
        field(&out, "diff_root: "),
        DOC_V2_DIFF_ROOT,
        "page: v2 diff_root"
    );
}

/// The `olympus-proof-v1` `bundle_hash` rule (`docs/proof-bundle-v1.md`):
/// BLAKE3 over the compact JSON of the bundle without that member.
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical_json(&map[*k])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        serde_json::Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => serde_json::to_string(value).unwrap(),
    }
}

const SNAPSHOT_DEPTH: usize = 20;

/// The snapshot tree's node hash, matching `verify_snapshot`'s reconstruction:
/// `Poseidon(Poseidon(2, left), right)`.
fn snapshot_node(left: Fr, right: Fr) -> Fr {
    let h = olympus_crypto::poseidon::poseidon_hash;
    h(h(Fr::from(2u64), left), right)
}

fn fr_hex(f: Fr) -> String {
    hex::encode(f.into_bigint().to_bytes_be())
}

/// A BJJ-signed `olympus-proof-v1` bundle for `content_hash`: one leaf at index
/// 0 with zero siblings, signed under the deterministic key used by
/// `olympus_crypto`'s signer test. Only the fixture generator needs this.
fn signed_ledger_bundle(content_hash: &str) -> serde_json::Value {
    use babyjubjub_permissive::PrivateKey;

    let key = PrivateKey::from_bytes(&[3u8; 32]).unwrap();
    let (pk_x, pk_y) = key.public().coords();
    let leaf = Fr::from(987_654_321u64);
    let original_root = fr_hex(leaf);
    let mut root = leaf;
    for _ in 0..SNAPSHOT_DEPTH {
        root = snapshot_node(root, Fr::from(0u64));
    }
    let snapshot_root = fr_hex(root);
    // `verify` rebuilds the path from `merkle_proof`, so the siblings must be
    // there with their direction.
    let merkle_proof =
        vec![serde_json::json!({ "hash": "00".repeat(32), "position": "left" }); SNAPSHOT_DEPTH];

    let digest = olympus_crypto::ledger_snapshot::signing_digest(
        &snapshot_root,
        &original_root,
        0,
        1,
        content_hash,
        &original_root,
    )
    .expect("signing digest");
    let sig = key.sign(digest).expect("bjj sign");
    let s = Fr::from_le_bytes_mod_order(&sig.s.into_bigint().to_bytes_le());

    let mut bundle = serde_json::json!({
        "protocol": {
            "name": "Olympus",
            "network": "olympus-mainnet",
            "schema": "olympus-proof-v1",
        },
        "content_hash": content_hash,
        "original_root": original_root,
        "commitment": { "value": snapshot_root },
        "tree": { "leaf_index": 0, "tree_size": 1 },
        "merkle_proof": merkle_proof,
        "signature": {
            "r8x": fr_hex(sig.r8.x),
            "r8y": fr_hex(sig.r8.y),
            "s": fr_hex(s),
        },
        "signature_public_key": { "x": pk_x.to_string(), "y": pk_y.to_string() },
    });
    let mut unhashed = bundle.as_object().unwrap().clone();
    unhashed.remove("bundle_hash");
    let hash = blake3::hash(canonical_json(&serde_json::Value::Object(unhashed)).as_bytes())
        .to_hex()
        .to_string();
    bundle["bundle_hash"] = serde_json::Value::String(hash);
    bundle
}

/// Rewrites the committed fixtures shared with `clients/python`. Run after a
/// signing or hash change:
/// `cargo test --test e2e regenerate_ledger_binding_fixtures -- --ignored`
#[test]
#[ignore = "rewrites tests/fixtures/ledger_{manifest,bundle}.json"]
fn regenerate_ledger_binding_fixtures() {
    use olympus_manifest::commit::seal;
    use olympus_manifest::{DatasetMetadata, RecordIndex};

    // A real sealed manifest, so the CLI's `verify --manifest` parses it into
    // `DatasetManifest` rather than merely finding a `manifest_root` field.
    let sealed = seal(
        "ledger-binding-fixture",
        1,
        0,
        DatasetMetadata::default(),
        &RecordIndex::default(),
    )
    .unwrap();
    let manifest = sealed.manifest.to_canonical_bytes().unwrap();
    let content_hash = blake3::hash(&manifest).to_hex().to_string();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ledger_manifest.json"), &manifest).unwrap();
    fs::write(
        dir.join("ledger_bundle.json"),
        serde_json::to_vec_pretty(&signed_ledger_bundle(&content_hash)).unwrap(),
    )
    .unwrap();
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

#[test]
fn ledger_proof_binds_the_manifest_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let manifest = fixture("ledger_manifest.json");
    let content_hash = blake3::hash(&manifest).to_hex().to_string();
    let bound_root: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    let bound_root = bound_root["manifest_root"].as_str().unwrap();
    write(root.join("manifest.json"), &manifest);
    write(root.join("ledger.json"), &fixture("ledger_bundle.json"));
    // The fixture bundle is signed under the deterministic test key
    // (PrivateKey::from_bytes(&[3u8; 32])); pin its public coordinates.
    let bundle: serde_json::Value = serde_json::from_slice(&fixture("ledger_bundle.json")).unwrap();
    let pin = format!(
        "{},{}",
        bundle["signature_public_key"]["x"].as_str().unwrap(),
        bundle["signature_public_key"]["y"].as_str().unwrap()
    );

    // Audit Slice 3, C1: without a pinned authority key the bundle-embedded
    // key must not be trusted — no VALID, nonzero exit.
    let (ok, out, err) = run(
        root,
        &["verify", "ledger.json", "--manifest", "manifest.json"],
    );
    assert!(!ok, "unpinned bundle must be refused: {out}{err}");
    assert!(!out.contains("Result: VALID"), "{out}");
    assert!(err.contains("--authority-key"), "{err}");

    // A pin that does not match the embedded key is refused.
    let (ok, out, err) = run(root, &["verify", "ledger.json", "--authority-key", "1,2"]);
    assert!(!ok, "mismatched pin must be refused: {out}{err}");
    assert!(err.contains("does not match the pinned"), "{err}");

    // Unknown flags fail closed instead of being silently ignored.
    let (ok, out, err) = run(
        root,
        &[
            "verify",
            "ledger.json",
            "--authority-key",
            &pin,
            "--bogus-flag",
            "1",
        ],
    );
    assert!(!ok, "unknown flag must be refused: {out}{err}");
    assert!(err.contains("unknown flag"), "{err}");

    // Matching blob + pinned key: the signed proof verifies and reports the
    // bound root.
    let (ok, out, err) = run(
        root,
        &[
            "verify",
            "ledger.json",
            "--manifest",
            "manifest.json",
            "--authority-key",
            &pin,
        ],
    );
    let combined = format!("{out}{err}");
    assert!(ok, "the signed fixture should verify: {combined}");
    assert!(
        out.contains(&format!(
            "Manifest: BOUND to content_hash {content_hash} (manifest_root {bound_root})"
        )),
        "{out}"
    );

    // One byte changed in the blob: the same proof is refused before parsing.
    let mut tampered = manifest.clone();
    tampered[0] = b'[';
    write(root.join("tampered.json"), &tampered);
    let (ok, out, err) = run(
        root,
        &[
            "verify",
            "ledger.json",
            "--manifest",
            "tampered.json",
            "--authority-key",
            &pin,
        ],
    );
    let combined = format!("{out}{err}");
    assert!(!ok, "a tampered blob must be refused: {combined}");
    assert!(combined.contains("is not the committed blob"), "{combined}");
    assert!(combined.contains(&content_hash), "{combined}");
}

#[test]
fn hash_matches_blake3() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path().join("f.bin"), b"hello");
    let (ok, out, _e) = run(tmp.path(), &["hash", "f.bin"]);
    assert!(ok);
    let want = blake3::hash(b"hello").to_hex().to_string();
    assert!(out.starts_with(&want), "got {out}");
}
