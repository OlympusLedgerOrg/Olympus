// SPDX-License-Identifier: Apache-2.0

//! Replays the committed profile conformance vectors
//! (`verifiers/test_vectors/dataset_profile_vectors.json`, RFC-0000 §0a rule
//! 1). Inputs and expected outputs are pinned in the file, so a change to what
//! a profile produces or rejects fails here and needs a new profile version.

use std::collections::BTreeSet;

use olympus_manifest::content::{
    canon::CanonProfile,
    extract::{
        check_extraction_entry, extract_jsonl, extract_whole, ExtractedItem, ExtractionRejection,
        JsonlFields,
    },
    fingerprint::normalize_text,
    similarity::band_keys,
    version::{extraction_table_bytes, ExtractionEntry, FpProfileEntry},
    FpProfile,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../verifiers/test_vectors/dataset_profile_vectors.json");

/// The profile's whole vector set.
fn set(id: &str) -> Value {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(all["format"], "olympus-dataset-profile-vectors/v1");
    let found: Vec<&Value> = all["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["id"] == id && s["version"] == 1)
        .collect();
    assert_eq!(found.len(), 1, "{id}");
    found[0].clone()
}

fn cases<'a>(set: &'a Value, key: &str) -> &'a [Value] {
    set[key].as_array().unwrap()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{}: no string {key}", v["name"]))
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(v, key)).unwrap()
}

/// Every rejection rule of a profile must keep at least one negative vector.
fn assert_rules(set: &Value, expected: &[&str]) {
    let got: BTreeSet<&str> = cases(set, "negative")
        .iter()
        .map(|v| text(v, "rule"))
        .collect();
    assert_eq!(got, expected.iter().copied().collect(), "{}", set["id"]);
}

fn assert_item(got: &ExtractedItem, want: &Value, name: &str) {
    assert_eq!(got.bytes, bytes(want, "bytes"), "{name}: bytes");
    assert_eq!(got.source_uri, text(want, "source_uri"), "{name}: uri");
    assert_eq!(got.license, text(want, "license"), "{name}: license");
}

/// The profile's extraction-table rows: which parameters a header may carry.
fn assert_rows(set: &Value, accepted: usize, rules: &[&str]) {
    let entry = |row: &Value| ExtractionEntry {
        id: text(set, "id").into(),
        version: 1,
        // Not compared: any conforming implementation may extract (§0a).
        implementation_id: "another-implementation=1".into(),
        params: serde_json::from_value(row["params"].clone()).unwrap(),
    };
    assert_eq!(cases(set, "accepted_rows").len(), accepted, "{}", set["id"]);
    for row in cases(set, "accepted_rows") {
        let accepted = entry(row);
        check_extraction_entry(&accepted).unwrap_or_else(|e| panic!("{row}: {e:?}"));
        extraction_table_bytes(&[accepted]).unwrap_or_else(|e| panic!("{row}: {e:?}"));
    }
    let got: BTreeSet<&str> = cases(set, "rejected_rows")
        .iter()
        .map(|v| text(v, "rule"))
        .collect();
    assert_eq!(got, rules.iter().copied().collect(), "{}", set["id"]);
    for row in cases(set, "rejected_rows") {
        let name = text(row, "name");
        let rejected = entry(row);
        let err = match text(row, "stage") {
            "profile" => check_extraction_entry(&rejected).expect_err(name),
            // The profile allows the parameters; the table cannot hold them.
            "table" => {
                check_extraction_entry(&rejected).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                extraction_table_bytes(&[rejected]).expect_err(name)
            }
            other => panic!("{name}: unknown stage {other}"),
        };
        assert_eq!(format!("{err:?}"), text(row, "error"), "{name}");
    }
}

#[test]
fn file_whole_vectors() {
    let set = set("file/whole");
    assert!(cases(&set, "positive").len() >= 49);
    for v in cases(&set, "positive") {
        let name = text(v, "name");
        let item = extract_whole(&bytes(v, "path"), &bytes(v, "contents"))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_item(&item, &v["item"], name);
    }
    assert_rows(&set, 1, &["unknown-parameter"]);
    assert_rules(&set, &["path-not-utf8"]);
    for v in cases(&set, "negative") {
        let name = text(v, "name");
        let contents = bytes(v, "contents");
        let err = extract_whole(&bytes(v, "path"), &contents).expect_err(name);
        assert_eq!(format!("{err:?}"), text(v, "error"), "{name}");
        extract_whole(&bytes(v, "control_path"), &contents).expect(name);
    }
}

fn fields(params: &Value) -> JsonlFields {
    let optional = |key: &str| params.get(key).map(|v| v.as_str().unwrap().to_owned());
    let names: BTreeSet<&str> = params
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert!(names
        .iter()
        .all(|n| ["field", "uri_field", "license_field"].contains(n)));
    JsonlFields {
        field: optional("field").unwrap(),
        uri_field: optional("uri_field"),
        license_field: optional("license_field"),
    }
}

/// Every line of a result against the vector's `lines`, in order.
fn assert_lines(got: &[Result<ExtractedItem, ExtractionRejection>], v: &Value) {
    let name = text(v, "name");
    let want = cases(v, "lines");
    assert_eq!(got.len(), want.len(), "{name}: line count");
    for (i, (got, want)) in got.iter().zip(want).enumerate() {
        match got {
            Ok(item) => assert_item(item, want, name),
            Err(e) => assert_eq!(want["error"], format!("{e:?}"), "{name}: line {i}"),
        }
    }
}

#[test]
fn jsonl_field_vectors() {
    let set = set("jsonl/field");
    assert!(cases(&set, "positive").len() >= 69);
    for v in cases(&set, "positive") {
        let name = text(v, "name");
        let got = extract_jsonl(&bytes(v, "input"), &fields(&v["params"]))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_lines(&got, v);
    }
    assert_rows(
        &set,
        3,
        &[
            "duplicate-parameter",
            "empty-value",
            "field-required",
            "invalid-pointer",
            "unknown-parameter",
            "value-not-nfc",
        ],
    );
    assert_rules(
        &set,
        &[
            "content-absent",
            "content-not-string",
            "duplicate-key",
            "empty-line",
            "invalid-json",
            "invalid-pointer",
            "invalid-utf8",
            "nesting-too-deep",
            "not-an-object",
            "unpaired-surrogate",
        ],
    );
    for v in cases(&set, "negative") {
        let name = text(v, "name");
        let result = extract_jsonl(&bytes(v, "input"), &fields(&v["params"]));
        if v["lines"].is_null() {
            // The parameters are rejected before any line is read.
            let err = result.expect_err(name);
            assert_eq!(format!("{err:?}"), text(v, "error"), "{name}");
        } else {
            let got = result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_lines(&got, v);
            let errors: Vec<&Value> = cases(v, "lines")
                .iter()
                .filter_map(|line| line.get("error"))
                .collect();
            assert_eq!(errors, [&v["error"]], "{name}: one rejected line");
        }
        let control = extract_jsonl(&bytes(v, "control_input"), &fields(&v["control_params"]))
            .unwrap_or_else(|e| panic!("{name}: control {e:?}"));
        assert!(
            !control.is_empty() && control.iter().all(Result::is_ok),
            "{name}: control {control:?}"
        );
    }
}

fn canon_vectors(profile: CanonProfile, rules: &[&str], at_least: usize) {
    let set = set(profile.id());
    assert!(cases(&set, "positive").len() >= at_least);
    for v in cases(&set, "positive") {
        let name = text(v, "name");
        let output = profile
            .canonicalize(&bytes(v, "input"))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(output, bytes(v, "output"), "{name}");
    }
    assert_rules(&set, rules);
    for v in cases(&set, "negative") {
        let name = text(v, "name");
        let err = profile.canonicalize(&bytes(v, "input")).expect_err(name);
        assert_eq!(format!("{err:?}"), text(v, "error"), "{name}");
        profile
            .canonicalize(&bytes(v, "control_input"))
            .unwrap_or_else(|e| panic!("{name}: control {e:?}"));
    }
}

#[test]
fn bytes_raw_vectors() {
    canon_vectors(CanonProfile::BytesRaw, &[], 5);
}

#[test]
fn text_utf8_nfc_vectors() {
    canon_vectors(CanonProfile::TextUtf8Nfc, &["invalid-utf8"], 23);
}

fn row(v: &Value) -> FpProfileEntry {
    let number = |key: &str| v[key].as_u64().unwrap();
    FpProfileEntry {
        id: text(v, "id").into(),
        version: number("version").try_into().unwrap(),
        // Not compared: any conforming implementation may fingerprint (§0a).
        implementation_id: "another-implementation=1".into(),
        bands: number("bands").try_into().unwrap(),
        rows: number("rows").try_into().unwrap(),
        threshold: number("threshold").try_into().unwrap(),
    }
}

#[test]
fn text_minhash_120_vectors() {
    let set = set("text/minhash-120");
    let profile = FpProfile::text_minhash_120();
    assert!(cases(&set, "positive").len() >= 14);
    let mut banded = 0;
    for v in cases(&set, "positive") {
        let name = text(v, "name");
        let version = v["canonicalization"]["version"].as_u64();
        let canon = match (text(&v["canonicalization"], "id"), version) {
            ("bytes/raw", Some(1)) => CanonProfile::BytesRaw,
            ("text/utf8-nfc", Some(1)) => CanonProfile::TextUtf8Nfc,
            other => panic!("{name}: unknown canonicalization {other:?}"),
        };
        let input = bytes(v, "input");
        let got = if profile.applies_to(canon) {
            let normalized = normalize_text(std::str::from_utf8(&input).unwrap());
            assert_eq!(normalized, text(v, "normalized"), "{name}");
            profile
                .fingerprints(&input)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"))
        } else {
            Vec::new()
        };
        let want: Vec<Vec<u8>> = cases(v, "fingerprints")
            .iter()
            .map(|f| hex::decode(f.as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(got, want, "{name}");
        if let Some(segments) = v.get("band_keys") {
            let segments = segments.as_array().unwrap();
            assert_eq!(segments.len(), got.len(), "{name}: band-key groups");
            for (fingerprint, want) in got.iter().zip(segments) {
                let keys: Vec<String> = band_keys(profile, fingerprint)
                    .unwrap()
                    .iter()
                    .map(hex::encode)
                    .collect();
                assert_eq!(&serde_json::json!(keys), want, "{name}: band keys");
                banded += 1;
            }
        }
    }
    assert!(banded > 0, "no vector pins the banding");

    assert_rules(
        &set,
        &["banding", "invalid-utf8", "threshold", "unknown-profile"],
    );
    for v in cases(&set, "negative") {
        let name = text(v, "name");
        let err = match text(v, "stage") {
            "item" => {
                profile
                    .fingerprints(&bytes(v, "control_input"))
                    .unwrap_or_else(|e| panic!("{name}: control {e:?}"));
                profile.fingerprints(&bytes(v, "input")).expect_err(name)
            }
            "row" => FpProfile::from_entry(&row(&v["row"])).expect_err(name),
            other => panic!("{name}: unknown stage {other}"),
        };
        assert_eq!(format!("{err:?}"), text(v, "error"), "{name}");
    }
    // The controls for the row rejections.
    assert_eq!(cases(&set, "accepted_rows").len(), 3);
    for v in cases(&set, "accepted_rows") {
        let accepted = row(v);
        let resolved = FpProfile::from_entry(&accepted).unwrap();
        assert_eq!(resolved.threshold(), accepted.threshold);
    }
}
