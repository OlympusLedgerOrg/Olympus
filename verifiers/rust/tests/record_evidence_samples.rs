// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `verify-record` against the reviewer sample in
//! `verifiers/samples/record-evidence/` (built and pinned by
//! `verifiers/javascript/test_record_samples.js`): the same verdicts and
//! reason codes as the JavaScript verifier, for the genuine evidence and for
//! each mutation.

use std::path::PathBuf;

use olympus_verifier::checkpoint_bundle::parse_anchor_pin;
use olympus_verifier::record_evidence::{verify_record_evidence, RecordError};
use serde_json::Value;

fn sample(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../samples/record-evidence")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn text(name: &str) -> String {
    String::from_utf8(sample(name)).unwrap()
}

fn key() -> [u8; 64] {
    let mut k = [0; 64];
    hex::decode_to_slice(text("checkpoint-public-key.hex").trim(), &mut k).unwrap();
    k
}

fn evidence() -> Value {
    serde_json::from_str(&text("evidence.json")).unwrap()
}

fn code(json: &str, key: &[u8; 64], doc: Option<&[u8]>, pin: Option<&str>) -> String {
    let pin = pin.map(|p| parse_anchor_pin(p).unwrap());
    match verify_record_evidence(json, key, doc, pin) {
        Ok(ok) => {
            assert!(ok.lines.last().unwrap().starts_with("INCLUDED_AS_OF ("));
            "INCLUDED_AS_OF".to_owned()
        }
        Err(RecordError::Invalid { code, .. }) => code,
        Err(RecordError::Malformed(_)) => "MALFORMED".to_owned(),
    }
}

fn mutated(f: impl FnOnce(&mut Value)) -> String {
    let mut v = evidence();
    f(&mut v);
    v.to_string()
}

#[test]
fn genuine_evidence_is_included_with_and_without_options() {
    let json = text("evidence.json");
    let doc = sample("document.bin");
    let pin = text("checkpoint.pin");
    assert_eq!(code(&json, &key(), None, None), "INCLUDED_AS_OF");
    assert_eq!(
        code(&json, &key(), Some(&doc), Some(pin.trim())),
        "INCLUDED_AS_OF"
    );
}

#[test]
fn each_check_rejects_for_its_own_reason() {
    let k = key();
    let json = text("evidence.json");
    let other = sample("other-document.bin");
    assert_eq!(code(&json, &k, Some(&other), None), "document_mismatch");
    assert_eq!(
        code(
            &mutated(|v| v["recordLeaf"] = "00".repeat(32).into()),
            &k,
            None,
            None
        ),
        "record_leaf_mismatch"
    );
    assert_eq!(
        code(&text("tampered-evidence.json"), &k, None, None),
        "record:root_mismatch"
    );
    assert_eq!(
        code(&mutated(|v| v["recordIndex"] = "2".into()), &k, None, None),
        "record:index_mismatch"
    );
    assert_eq!(
        code(
            &mutated(|v| v["checkpoint"]["signedAtUnix"] = "1765000001".into()),
            &k,
            None,
            None
        ),
        "signature:invalid_signature"
    );
    let mut wrong = k;
    wrong[0] ^= 1;
    assert_eq!(code(&json, &wrong, None, None), "signature:key_id_mismatch");
    let prior = evidence()["checkpoint"]["priorRoot"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        code(&json, &k, None, Some(&format!("4:{prior}"))),
        "checkpoint_mismatch"
    );
}

#[test]
fn malformed_evidence_is_refused_before_any_check() {
    let k = key();
    for (why, json) in [
        ("unknown field", mutated(|v| v["extra"] = 1.into())),
        (
            "missing checkpoint field",
            mutated(|v| {
                v["checkpoint"].as_object_mut().unwrap().remove("priorRoot");
            }),
        ),
        (
            "legacy format",
            mutated(|v| v["checkpoint"]["formatVersion"] = "2".into()),
        ),
        (
            "other shard",
            mutated(|v| v["checkpoint"]["shardId"] = "other".into()),
        ),
        (
            "uppercase hex",
            mutated(|v| {
                let up = v["contentHash"].as_str().unwrap().to_uppercase();
                v["contentHash"] = up.into();
            }),
        ),
        (
            "noncanonical decimal",
            mutated(|v| v["recordIndex"] = "01".into()),
        ),
        (
            "bad direction bit",
            mutated(|v| v["recordBits"][0] = 2.into()),
        ),
    ] {
        assert_eq!(code(&json, &k, None, None), "MALFORMED", "{why}");
    }
}
