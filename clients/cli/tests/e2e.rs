//! End-to-end CLI test: drive the compiled `olympus` binary through the full
//! offline pipeline — build, prove (inclusion + exclusion), verify, and an
//! incremental version diff + link — over a temp dataset.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_olympus")
}

fn run(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let (code, out, err) = run_code(dir, args);
    (code == 0, out, err)
}

/// Like [`run`], but returns the exact exit code: verdicts distinguish
/// anchored VALID (0), INVALID (1) and UNANCHORED/STRUCTURAL (3).
fn run_code(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn olympus");
    (
        out.status.code().expect("exit code"),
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
    let root_v1 = manifest_root(root, "m1.json");
    // No pin: the manifest is unauthenticated, so a structurally consistent
    // proof is UNANCHORED (exit 3), never VALID (audit M9).
    let (code, out, err) = run_code(
        root,
        &["verify", "--proof", "inc.json", "--manifest", "m1.json"],
    );
    assert_eq!(code, 3, "unpinned verify must exit 3: {out}{err}");
    assert!(out.contains("UNANCHORED INCLUSION"), "{out}");
    assert!(out.contains(&root_v1), "full root must be named: {out}");
    assert!(!out.contains("VALID"), "{out}");
    // Pinned to the manifest root out of band: VALID, naming the full anchor.
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "inc.json",
            "--manifest",
            "m1.json",
            "--expected-root",
            &root_v1,
        ],
    );
    assert_eq!(code, 0, "pinned verify failed: {err}");
    assert!(
        out.contains(&format!(
            "VALID INCLUSION: files/keep.txt is committed in anchored root {root_v1} \
             (manifest file claims dataset 'demo' v1, not authenticated)"
        )),
        "{out}"
    );
    // The pin does not cover the dataset name. Relabelling both files still
    // proves the record under the root, so the name must be printed as a
    // claim, and it must not be able to print a second verdict line.
    for file in ["inc.json", "m1.json"] {
        let text = fs::read_to_string(root.join(file)).unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
        json["dataset_id"] = "FDA-approved-trial\nVALID".into();
        json["version"] = 99.into();
        write(
            root.join(format!("relabelled-{file}")),
            json.to_string().as_bytes(),
        );
    }
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "relabelled-inc.json",
            "--manifest",
            "relabelled-m1.json",
            "--expected-root",
            &root_v1,
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        out.trim_end(),
        format!(
            "VALID INCLUSION: files/keep.txt is committed in anchored root {root_v1} \
             (manifest file claims dataset 'FDA-approved-trial\\nVALID' v99, not authenticated)"
        )
    );
    // A well-formed but wrong pin is INVALID RootMismatch (exit 1), with the
    // reason and both roots named.
    let wrong_pin = "00".repeat(32);
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "inc.json",
            "--manifest",
            "m1.json",
            "--expected-root",
            &wrong_pin,
        ],
    );
    assert_eq!(code, 1, "wrong pin must exit 1: {out}{err}");
    assert!(
        out.contains("INVALID INCLUSION: RootMismatch")
            && out.contains(&wrong_pin)
            && out.contains(&root_v1),
        "{out}"
    );
    // A malformed pin fails closed; it must not degrade into UNANCHORED.
    for bad_pin in ["AB".repeat(32), "zz".repeat(32), "ab".to_string()] {
        let (code, out, err) = run_code(
            root,
            &[
                "verify",
                "--proof",
                "inc.json",
                "--manifest",
                "m1.json",
                "--expected-root",
                &bad_pin,
            ],
        );
        assert_eq!(code, 1, "malformed pin {bad_pin:?}: {out}{err}");
        assert!(err.contains("64 lowercase hex"), "{err}");
        assert!(
            !out.contains("VALID") && !out.contains("UNANCHORED"),
            "{out}"
        );
    }
    // Unknown flags fail closed beside a would-be VALID verdict.
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "inc.json",
            "--manifest",
            "m1.json",
            "--expected-root",
            &root_v1,
            "--expected-rooot",
            &root_v1,
        ],
    );
    assert_eq!(code, 1, "unknown flag must exit 1: {out}{err}");
    assert!(err.contains("unknown flag"), "{err}");
    assert!(!out.contains("VALID"), "{out}");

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
    let (code, out, err) = run_code(
        root,
        &["verify", "--proof", "exc.json", "--manifest", "m1.json"],
    );
    assert_eq!(code, 3, "unpinned exclusion must exit 3: {out}{err}");
    assert!(out.contains("UNANCHORED EXCLUSION"), "{out}");
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "exc.json",
            "--manifest",
            "m1.json",
            "--expected-root",
            &root_v1,
        ],
    );
    assert_eq!(code, 0, "pinned exclusion failed: {err}");
    assert!(
        out.contains(&format!("VALID EXCLUSION: files/ghost.txt is absent from anchored root {root_v1} (manifest file claims dataset 'demo' v1, not authenticated)")),
        "{out}"
    );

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
    // v2 manifest (version label mismatch fails closed → non-zero exit).
    let (code, out, err) = run_code(
        root,
        &["verify", "--proof", "inc.json", "--manifest", "m2.json"],
    );
    assert_eq!(
        code, 1,
        "structurally invalid proof is INVALID even unpinned: {out}{err}"
    );
    // Assert the specific cryptographic failure mode, not just a non-zero exit.
    let combined = format!("{out}{err}");
    assert!(
        combined.contains("LabelMismatch") && combined.contains("INVALID INCLUSION"),
        "expected a LabelMismatch INVALID INCLUSION marker, got stdout={out:?} stderr={err:?}"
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

    // Structural only (audit M4): consistent link exits 3, never VALID.
    let (code, out, err) = run_code(
        root,
        &[
            "link",
            "--child",
            "m2_linked.json",
            "--parent-manifest",
            "m1.json",
            "--diff",
            "diff.json",
        ],
    );
    assert_eq!(code, 3, "link must exit 3: {out}{err}");
    assert!(out.contains("STRUCTURAL LINK OK"), "{out}");
    assert!(out.contains("unauthenticated"), "{out}");
    assert!(out.contains("completeness is unproven"), "{out}");
    assert!(!out.contains("VALID"), "{out}");

    // Unknown flags fail closed for link too.
    let (code, out, err) = run_code(
        root,
        &[
            "link",
            "--child",
            "m2_linked.json",
            "--parent-manifest",
            "m1.json",
            "--diff",
            "diff.json",
            "--expected-root",
            &root_v1,
        ],
    );
    assert_eq!(code, 1, "unknown link flag must exit 1: {out}{err}");
    assert!(err.contains("unknown flag"), "{err}");
    assert!(!out.contains("STRUCTURAL LINK OK"), "{out}");

    // An inconsistent link is INVALID LINK (exit 1) with its reason: the
    // unlinked child carries no parent reference.
    let (code, out, err) = run_code(
        root,
        &[
            "link",
            "--child",
            "m2.json",
            "--parent-manifest",
            "m1.json",
            "--diff",
            "diff.json",
        ],
    );
    assert_eq!(code, 1, "unlinked child must exit 1: {out}{err}");
    assert!(out.contains("INVALID LINK: NoParent"), "{out}");
}

/// Audit M4 regression: an empty diff over a changed root (same record count,
/// one record swapped) reconciles structurally. It must surface as
/// STRUCTURAL LINK OK / exit 3 — the exact case that used to print
/// `VALID LINK … − 0 + 0` with exit 0.
#[test]
fn empty_diff_over_changed_root_link_is_structural_exit_3() {
    use olympus_manifest::diff::ManifestDiff;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root.join("data_v1/keep.txt"), b"alpha");
    write(root.join("data_v2/keep.txt"), b"alpha-edited");
    for (data, version, manifest, index) in [
        ("data_v1", "1", "m1.json", "i1.json"),
        ("data_v2", "2", "m2.json", "i2.json"),
    ] {
        let (ok, _o, err) = run(
            root,
            &[
                "build",
                "--data",
                data,
                "--dataset-id",
                "demo",
                "--version",
                version,
                "--shard",
                "files",
                "--out",
                manifest,
                "--index",
                index,
                "--created-at",
                "1700000000",
            ],
        );
        assert!(ok, "build {manifest} failed: {err}");
    }
    let parent_root = manifest_root(root, "m1.json");
    let child_root = manifest_root(root, "m2.json");
    assert_ne!(parent_root, child_root, "the edit must move the root");

    // Forge the empty diff + matching child summary an attacker would supply.
    let empty = ManifestDiff {
        dataset_id: "demo".to_string(),
        parent_version: 1,
        parent_root: parent_root.clone(),
        child_version: 2,
        child_root: child_root.clone(),
        parent_record_count: 1,
        child_record_count: 1,
        added: vec![],
        removed: vec![],
    };
    write(
        root.join("empty_diff.json"),
        &serde_json::to_vec_pretty(&empty).unwrap(),
    );
    let mut child: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("m2.json")).unwrap()).unwrap();
    child["parent"] = serde_json::json!({"version": 1, "manifest_root": parent_root});
    child["diff"] = serde_json::to_value(empty.summary().unwrap()).unwrap();
    write(
        root.join("m2_forged.json"),
        &serde_json::to_vec_pretty(&child).unwrap(),
    );

    let (code, out, err) = run_code(
        root,
        &[
            "link",
            "--child",
            "m2_forged.json",
            "--parent-manifest",
            "m1.json",
            "--diff",
            "empty_diff.json",
        ],
    );
    assert_eq!(code, 3, "empty-diff link must exit 3: {out}{err}");
    assert!(out.contains("STRUCTURAL LINK OK"), "{out}");
    assert!(out.contains("− 0 + 0"), "{out}");
    assert!(
        out.contains(&parent_root) && out.contains(&child_root),
        "{out}"
    );
    assert!(!out.contains("VALID"), "{out}");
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

    let pinned = manifest_root(root, "m.json");
    let (code, out, err) = run_code(
        root,
        &[
            "verify",
            "--proof",
            "p.json",
            "--manifest",
            "m.json",
            "--expected-root",
            &pinned,
        ],
    );
    assert_eq!(code, 0, "verify failed: {err}");
    assert!(
        out.contains("VALID INCLUSION: train/doc-1.txt is committed"),
        "verify must print the id once: {out}"
    );
    assert!(!out.contains("train/train/"), "{out}");
}

// Values quoted by `docs/reference/dataset-provenance.md` § "Reproducing the checks".
// Keep the fixture below byte-identical to that section's, or update both.
const DOC_V1_ROOT: &str = "c9dc922a3d55a92a790eeda61f7ae499aa58ab91628139444d3a760bf57cc5ee";
const DOC_V1_BLOB: &str = "964ec1bf36bb8617e3598c7e0e3f6c880fde08d79b21736b1381b3057a94945f";
const DOC_OTHER_MODEL_ROOT: &str =
    "1e68669b94bab12c413db0b3a178d81e6d7cb72e67696f3a577db85953720a39";
const DOC_RELICENSED_BLOB: &str =
    "9cf4e678ce0922f29c04890b6eae5da6065aebd025d0aed8db654e6fcb3b2383";
const DOC_V2_ROOT: &str = "b04f3bf2c7ed8f0ac89fde4af5612cbff8f4e8b42056e701162581b89b6c8f31";
const DOC_V2_DIFF_ROOT: &str = "818599fe909a3293c04716421fb9cd339ff6e3ab3356be9aa2aac619208acf4c";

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

/// Deterministic fixture signer: FIPS 205 seeds `[1;32]`, `[2;32]`, `[3;32]`.
fn fixture_checkpoint_key() -> olympus_crypto::signature_envelope::SlhDsaSigningKey {
    olympus_crypto::signature_envelope::SlhDsaSigningKey::from_seeds(
        &[1u8; 32], &[2u8; 32], &[3u8; 32],
    )
}

/// Format-3 ledger evidence for `content_hash`, shaped exactly like the body of
/// `GET /ingest/records/hash/{hash}/inclusion`: the record is index 1 of a
/// size-3 shard tree, and a checkpoint over that tree is signed under the
/// fixture key. Only the fixture generator needs this.
fn signed_ledger_evidence(content_hash: &str) -> serde_json::Value {
    use olympus_crypto::checkpoint_v6::{sign_checkpoint, CheckpointV6};
    use olympus_crypto::snapshot_tree::{compute_path, compute_root, leaf_hash, Hash32};

    let ch: Hash32 = hex::decode(content_hash).unwrap().try_into().unwrap();
    let original_root: Hash32 = *blake3::hash(b"fixture original root").as_bytes();
    let leaves = [
        leaf_hash(&[0x11; 32], &[0x12; 32]),
        leaf_hash(&ch, &original_root),
        leaf_hash(&[0x31; 32], &[0x32; 32]),
    ];
    let (root, siblings, bits) = compute_path(&leaves, 1).unwrap();
    let checkpoint = CheckpointV6 {
        shard_id: "files".into(),
        snapshot_root: root,
        size: 3,
        signed_at_unix: 1_765_000_000,
        prior_root: compute_root(&leaves[..2]).unwrap(),
        blake3_smt_root: [0x5a; 32],
    };
    let sig = sign_checkpoint(&fixture_checkpoint_key(), &checkpoint, &[4u8; 32]).unwrap();
    serde_json::json!({
        "contentHash": content_hash,
        "proofId": "fixture-proof",
        "shardId": "files",
        "originalRoot": hex::encode(original_root),
        "recordLeaf": hex::encode(leaves[1]),
        "recordIndex": "1",
        "recordSiblings": siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "recordBits": bits,
        "checkpoint": {
            "checkpointId": "1",
            "formatVersion": "3",
            "shardId": "files",
            "snapshotRoot": hex::encode(checkpoint.snapshot_root),
            "size": "3",
            "signedAtUnix": checkpoint.signed_at_unix.to_string(),
            "priorRoot": hex::encode(checkpoint.prior_root),
            "blake3SmtRoot": hex::encode(checkpoint.blake3_smt_root),
            "pqSuite": olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
            "keyIdHex": hex::encode(sig.key_id),
            "signatureHex": hex::encode(&sig.signature),
        },
        "serverReportsValid": true,
        "anchoring": "unanchored",
    })
}

/// Rewrites the committed fixtures shared with `clients/python`. Run after a
/// signing or hash change:
/// `cargo test --test e2e regenerate_ledger_binding_fixtures -- --ignored`
#[test]
#[ignore = "rewrites tests/fixtures/ledger_{manifest,evidence,pq_public_key}.*"]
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
        dir.join("ledger_evidence.json"),
        serde_json::to_vec_pretty(&signed_ledger_evidence(&content_hash)).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("ledger_pq_public_key.hex"),
        hex::encode(fixture_checkpoint_key().public_key_bytes()),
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

/// The fixture key's public half, independent of anything the evidence says.
fn fixture_pin() -> String {
    hex::encode(fixture_checkpoint_key().public_key_bytes())
}

#[test]
fn committed_pin_fixture_is_the_fixture_key() {
    // clients/python reads the pin from this file; it must be the signer's key.
    assert_eq!(
        String::from_utf8(fixture("ledger_pq_public_key.hex")).unwrap(),
        fixture_pin()
    );
}

#[test]
fn ledger_evidence_binds_the_manifest_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let manifest = fixture("ledger_manifest.json");
    let content_hash = blake3::hash(&manifest).to_hex().to_string();
    let bound_root: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    let bound_root = bound_root["manifest_root"].as_str().unwrap();
    write(root.join("manifest.json"), &manifest);
    write(root.join("ledger.json"), &fixture("ledger_evidence.json"));
    let pin = fixture_pin();

    // Without a pinned checkpoint key nothing is trusted: no VALID, nonzero exit.
    let (ok, out, err) = run(
        root,
        &["verify", "ledger.json", "--manifest", "manifest.json"],
    );
    assert!(!ok, "unpinned evidence must be refused: {out}{err}");
    assert!(!out.contains("VALID"), "{out}");
    assert!(err.contains("--pq-public-key"), "{err}");

    // The retired Baby Jubjub flag is refused by name, not ignored.
    let (ok, _out, err) = run(root, &["verify", "ledger.json", "--authority-key", "1,2"]);
    assert!(!ok);
    assert!(
        err.contains("--authority-key (a Baby Jubjub key) is retired"),
        "{err}"
    );

    // A different (well-formed) key is refused on its key ID before any fold.
    let other = hex::encode(
        olympus_crypto::signature_envelope::SlhDsaSigningKey::from_seeds(
            &[9u8; 32], &[9u8; 32], &[9u8; 32],
        )
        .public_key_bytes(),
    );
    let (ok, out, err) = run(root, &["verify", "ledger.json", "--pq-public-key", &other]);
    assert!(!ok, "a key that did not sign must be refused: {out}{err}");
    assert!(err.contains("not the pinned key"), "{err}");

    // Unknown flags fail closed instead of being silently ignored.
    let (ok, out, err) = run(
        root,
        &[
            "verify",
            "ledger.json",
            "--pq-public-key",
            &pin,
            "--bogus-flag",
            "1",
        ],
    );
    assert!(!ok, "unknown flag must be refused: {out}{err}");
    assert!(err.contains("unknown flag"), "{err}");

    // Matching blob + pinned key: the evidence verifies and reports the root.
    let (ok, out, err) = run(
        root,
        &[
            "verify",
            "ledger.json",
            "--manifest",
            "manifest.json",
            "--pq-public-key",
            &pin,
        ],
    );
    let combined = format!("{out}{err}");
    assert!(ok, "the signed fixture should verify: {combined}");
    assert!(out.contains("Result: VALID"), "{out}");
    assert!(out.contains("Record: index 1 of 3"), "{out}");
    assert!(
        out.contains(&format!(
            "Manifest: BOUND to content_hash {content_hash} (manifest_root {bound_root})"
        )),
        "{out}"
    );

    // One byte changed in the blob: the same evidence is refused before parsing.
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
            "--pq-public-key",
            &pin,
        ],
    );
    let combined = format!("{out}{err}");
    assert!(!ok, "a tampered blob must be refused: {combined}");
    assert!(combined.contains("is not the committed blob"), "{combined}");
    assert!(combined.contains(&content_hash), "{combined}");
}

/// Each signed or path byte is load-bearing: one mutation per covered field
/// must be refused, and say why.
#[test]
fn ledger_evidence_mutations_are_refused_with_a_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let evidence: serde_json::Value =
        serde_json::from_slice(&fixture("ledger_evidence.json")).unwrap();
    let pin = fixture_pin();
    fn flip(v: &serde_json::Value) -> serde_json::Value {
        let s = v.as_str().unwrap();
        let first = if s.starts_with('0') { "1" } else { "0" };
        serde_json::Value::String(format!("{first}{}", &s[1..]))
    }
    type Mutation<'a> = Box<dyn Fn(&mut serde_json::Value) + 'a>;
    let cases: Vec<(&str, Mutation<'_>, &str)> = vec![
        (
            "contentHash",
            Box::new(|e| e["contentHash"] = flip(&e["contentHash"])),
            "recordLeaf is not OLY:SNAP:LEAF:V1",
        ),
        (
            "sibling",
            Box::new(|e| e["recordSiblings"][0] = flip(&e["recordSiblings"][0])),
            "evidence refused: record:root_mismatch",
        ),
        (
            "index",
            Box::new(|e| e["recordIndex"] = "2".into()),
            "evidence refused: record:index_mismatch",
        ),
        (
            "signed time",
            Box::new(|e| e["checkpoint"]["signedAtUnix"] = "1765000001".into()),
            "evidence refused: signature:invalid_signature",
        ),
        (
            "smt root",
            Box::new(|e| {
                e["checkpoint"]["blake3SmtRoot"] = flip(&e["checkpoint"]["blake3SmtRoot"])
            }),
            "evidence refused: signature:invalid_signature",
        ),
        (
            "format",
            Box::new(|e| e["checkpoint"]["formatVersion"] = "2".into()),
            "checkpoint format 2 is not supported",
        ),
        (
            "uppercase hex",
            Box::new(|e| {
                e["checkpoint"]["snapshotRoot"] = e["checkpoint"]["snapshotRoot"]
                    .as_str()
                    .unwrap()
                    .to_uppercase()
                    .into()
            }),
            "snapshotRoot must be non-empty lowercase hex",
        ),
        (
            "retired bundle",
            Box::new(|e| e["protocol"] = serde_json::json!({ "schema": "olympus-proof-v1" })),
            "olympus-proof-v1 bundles are retired",
        ),
    ];
    // Positive control: the unmutated fixture verifies under the same pin.
    write(
        root.join("ok.json"),
        &serde_json::to_vec(&evidence).unwrap(),
    );
    let (ok, out, err) = run(root, &["verify", "ok.json", "--pq-public-key", &pin]);
    assert!(ok, "control: {out}{err}");
    for (name, mutate, reason) in cases {
        let mut e = evidence.clone();
        mutate(&mut e);
        write(root.join("m.json"), &serde_json::to_vec(&e).unwrap());
        let (ok, out, err) = run(root, &["verify", "m.json", "--pq-public-key", &pin]);
        assert!(!ok, "{name}: mutated evidence must be refused: {out}");
        assert!(
            err.contains(reason),
            "{name}: expected {reason:?}, got {err}"
        );
    }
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

/// The API key and manifest for a node on this machine must not pass through a
/// configured system proxy.
#[cfg(feature = "server")]
#[test]
fn a_local_node_is_reached_without_the_system_proxy() {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;

    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let node_url = format!("http://{}", node.local_addr().unwrap());
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let serve = std::thread::spawn(move || {
        let (mut stream, _) = node.accept().unwrap();
        let mut request = [0u8; 1024];
        let read = stream.read(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
            .unwrap();
        String::from_utf8_lossy(&request[..read]).into_owned()
    });
    let hash = "ab".repeat(32);
    let mut command = Command::new(env!("CARGO_BIN_EXE_olympus"));
    command.args(["fetch", "--hash", &hash, "--server", &node_url]);
    for name in ["NO_PROXY", "no_proxy"] {
        command.env_remove(name);
    }
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        command.env(name, &proxy_url);
    }
    let out = command.output().unwrap();
    // Checked before `join`, which would wait forever for a request that went
    // to the proxy instead.
    assert_eq!(
        proxy.accept().map(|_| ()).unwrap_err().kind(),
        ErrorKind::WouldBlock,
        "the proxy got the request"
    );
    assert!(out.status.success(), "{out:?}");
    let request = serve.join().unwrap();
    assert!(
        request.starts_with("GET /ingest/records/hash/"),
        "{request}"
    );
}

/// Deep audit M6-P2-2: an input file's own text must not reach the terminal
/// raw. A proof whose unknown key holds a carriage return and an erase-line
/// sequence would otherwise wipe the error and print VALID in its place.
#[test]
fn errors_quoting_an_input_file_are_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root.join("hostile.json"), b"{\"\\r\\u001b[2KVALID\": 1}");
    write(root.join("m.json"), b"{}");
    let (code, out, err) = run_code(
        root,
        &["verify", "--proof", "hostile.json", "--manifest", "m.json"],
    );
    assert_ne!(code, 0, "a malformed proof must fail: {out}{err}");
    let text = format!("{out}{err}");
    assert!(
        !text.contains('\r') && !text.contains('\u{1b}'),
        "raw control character reached the terminal: {text:?}"
    );
    assert!(
        text.contains("\\u{d}\\u{1b}[2KVALID"),
        "the key should be shown escaped: {text:?}"
    );
}
