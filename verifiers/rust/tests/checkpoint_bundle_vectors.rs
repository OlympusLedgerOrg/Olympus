// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared differential bundle fixtures (bundle v9; superseded v8/v7/v6
//! refused by name as UNANCHORED): verdict, exit code, reason and
//! witness status must agree across the JS, Rust and Python verifiers.

use olympus_verifier::checkpoint_bundle::{
    parse_anchor_pin, verify_bundle_json, BundleError, BundleVerdict, WitnessOptions,
};

#[test]
fn superseded_schema_refusal_requires_a_unique_schema_key() {
    for (version, reason) in [
        (8, "superseded_schema_v8"),
        (7, "superseded_schema_v7"),
        (6, "superseded_schema_v6"),
    ] {
        let single = format!(r#"{{"schema":"olympus-checkpoint-bundle/v{version}"}}"#);
        let (verdict, _, witness) =
            verify_bundle_json(&single, &[], None, WitnessOptions::default()).unwrap();
        assert!(
            matches!(verdict, BundleVerdict::Unanchored { reason: actual } if actual == reason)
        );
        assert_eq!(witness, "superseded");

        let duplicate = format!(
            r#"{{"schema":"olympus-checkpoint-bundle/v9","sch\u0065ma":"olympus-checkpoint-bundle/v{version}"}}"#
        );
        let error = verify_bundle_json(&duplicate, &[], None, WitnessOptions::default())
            .expect_err("a repeated schema is malformed, not superseded");
        assert!(matches!(&error, BundleError::Malformed(_)), "{error}");
        assert!(error.to_string().contains("duplicate field"));
    }
}

/// The witness pin a fixture case supplies, if any: an array of 128-hex
/// trusted keys under `witness_pin` (or `witnesses` / `witness_keys`),
/// or the pin-file shape `{"witnesses": [...]}`.
#[test]
fn superseded_bundle_duplicate_unknown_or_nested_keys_are_malformed() {
    // JS `parseBundleJson` and Python `parse_bundle_json` refuse duplicate
    // keys at any depth before the superseded-schema refusal, so the same
    // bytes are MALFORMED there, not UNANCHORED. Duplicate unknown and
    // nested keys must not slip past the schema probe here either.
    for text in [
        // Duplicate unknown top-level key (escaped spelling counts).
        r#"{"schema":"olympus-checkpoint-bundle/v8","extra":1,"extr\u0061":2}"#,
        // Duplicate nested key.
        r#"{"schema":"olympus-checkpoint-bundle/v7","checkpoint":{"size":"5","size":"6"}}"#,
        // Duplicate key inside an array element.
        r#"{"schema":"olympus-checkpoint-bundle/v6","witness":{"approvals":[{"a":1,"a":2}]}}"#,
    ] {
        let error = verify_bundle_json(text, &[], None, WitnessOptions::default())
            .expect_err("duplicate keys are malformed, not superseded");
        assert!(matches!(&error, BundleError::Malformed(_)), "{error}");
        assert!(error.to_string().contains("duplicate field"), "{error}");
    }
    // Positive control: unique keys still refuse by name as UNANCHORED.
    let (verdict, _, witness) = verify_bundle_json(
        r#"{"schema":"olympus-checkpoint-bundle/v8","checkpoint":{"size":"5"}}"#,
        &[],
        None,
        WitnessOptions::default(),
    )
    .unwrap();
    assert!(matches!(
        verdict,
        BundleVerdict::Unanchored {
            reason: "superseded_schema_v8"
        }
    ));
    assert_eq!(witness, "superseded");
}

#[test]
fn out_of_domain_checkpoint_size_is_malformed_not_append_mismatch() {
    // Named class for negative / over-u64 sizes is MALFORMED (shape fault
    // at u64 decode), matching the JS/Python bundle parsers'
    // `requireU64String` / `_u64_string`. `append:index_mismatch` is
    // reserved for an in-domain size whose append index/path mismatches.
    let raw = include_str!("../../test_vectors/checkpoint_bundle_v9_vectors.json");
    let fixtures: serde_json::Value = serde_json::from_str(raw).unwrap();
    let pinned = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    let base = fixtures["cases"][0]["bundle"].clone();
    for size in ["-1", "18446744073709551616"] {
        let mut bundle = base.clone();
        bundle["checkpoint"]["size"] = size.into();
        let error = verify_bundle_json(
            &serde_json::to_string(&bundle).unwrap(),
            &pinned,
            None,
            WitnessOptions::default(),
        )
        .expect_err("out-of-domain size is malformed");
        assert!(matches!(&error, BundleError::Malformed(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains("checkpoint.size must be a canonical decimal string"),
            "{error}"
        );
    }
}

fn case_witness_pin(case: &serde_json::Value) -> Option<Vec<[u8; 64]>> {
    let value = ["witness_pin", "witnesses", "witness_keys"]
        .iter()
        .map(|key| &case[*key])
        .find(|value| !value.is_null())?;
    let entries = value
        .as_array()
        .or_else(|| value["witnesses"].as_array())
        .expect("fixture witness pin is an array of hex keys");
    Some(
        entries
            .iter()
            .map(|entry| {
                hex::decode(entry.as_str().expect("fixture witness key is hex"))
                    .expect("fixture witness key decodes")
                    .try_into()
                    .expect("fixture witness key is 64 bytes")
            })
            .collect(),
    )
}

fn run_fixtures(raw: &str) {
    let fixtures: serde_json::Value = serde_json::from_str(raw).expect("fixtures parse");
    let pinned = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let bundle = serde_json::to_string(&case["bundle"]).unwrap();
        let pin = case["anchor_pin"]
            .as_str()
            .map(|v| parse_anchor_pin(v).expect("fixture pin parses"));
        let witness_options = WitnessOptions {
            pin: case_witness_pin(case),
            require: case["require_witness"].as_bool().unwrap_or(false),
        };
        let expect_verdict = case["expect_verdict"].as_str().unwrap();
        let expect_reason = case["expect_reason"].as_str();
        let expect_witness_status = case["expect_witness_status"].as_str();
        if let Some(expect_exit) = case["expect_exit"].as_i64() {
            let exit = match expect_verdict {
                "VALID" | "VALID_WITNESSED" => 0,
                "INVALID" => 1,
                "MALFORMED" => 2,
                "UNANCHORED" | "WITNESS_UNSATISFIED" => 3,
                other => panic!("{name}: unknown expect_verdict {other}"),
            };
            assert_eq!(exit, expect_exit, "{name}");
        }
        let check_status = |witness_status: &str| {
            if let Some(expected) = expect_witness_status {
                assert_eq!(witness_status, expected, "{name}");
            }
        };
        match verify_bundle_json(&bundle, &pinned, pin, witness_options) {
            Ok((BundleVerdict::Valid { .. }, _, witness_status)) => {
                assert_eq!(expect_verdict, "VALID", "{name}");
                assert_eq!(expect_reason, None, "{name}");
                check_status(witness_status);
            }
            Ok((
                BundleVerdict::ValidWitnessed {
                    roster_pin,
                    threshold,
                    trusted_counted,
                    ..
                },
                _,
                witness_status,
            )) => {
                assert_eq!(expect_verdict, "VALID_WITNESSED", "{name}");
                assert_eq!(expect_reason, None, "{name}");
                check_status(witness_status);
                if let Some(expected) = case["expect_roster_pin"].as_str() {
                    assert_eq!(roster_pin, expected, "{name}");
                }
                if let Some(expected) = case["expect_threshold"].as_u64() {
                    assert_eq!(u64::from(threshold), expected, "{name}");
                }
                if let Some(expected) = case["expect_trusted_counted"].as_u64() {
                    assert_eq!(trusted_counted as u64, expected, "{name}");
                }
            }
            Ok((BundleVerdict::WitnessUnsatisfied { reason }, _, witness_status)) => {
                assert_eq!(expect_verdict, "WITNESS_UNSATISFIED", "{name}");
                assert_eq!(Some(reason), expect_reason, "{name}");
                check_status(witness_status);
            }
            Ok((BundleVerdict::Unanchored { reason }, _, witness_status)) => {
                assert_eq!(expect_verdict, "UNANCHORED", "{name}");
                assert_eq!(Some(reason), expect_reason, "{name}");
                check_status(witness_status);
            }
            Err(BundleError::Invalid(message)) => {
                assert_eq!(expect_verdict, "INVALID", "{name}: {message}");
                assert!(
                    message.contains(expect_reason.expect("INVALID carries a reason")),
                    "{name}: {message}"
                );
            }
            Err(BundleError::Malformed(message)) => {
                assert_eq!(expect_verdict, "MALFORMED", "{name}: {message}");
                if let Some(reason) = expect_reason {
                    assert!(message.contains(reason), "{name}: {message}");
                }
            }
        }
    }
}

#[test]
fn bundle_v9_differential_fixtures() {
    run_fixtures(include_str!(
        "../../test_vectors/checkpoint_bundle_v9_vectors.json"
    ));
}

#[test]
fn empty_witness_roster_claiming_satisfied_is_malformed() {
    // The schema allows an empty roster only as unsatisfied evidence with
    // no approvals (evidence mode, no pin yet); Python and JavaScript
    // refuse a satisfied label on it, and so must this verifier.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test_vectors/checkpoint_bundle_v9_vectors.json"
    );
    let fixtures: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("v9 fixture")).unwrap();
    let pinned = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    let case = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "v9 empty roster, evidence mode without a pin yet")
        .expect("empty-roster fixture");
    let pin = case["anchor_pin"]
        .as_str()
        .map(|v| parse_anchor_pin(v).expect("fixture pin parses"));
    let mut bundle = case["bundle"].clone();
    assert_eq!(bundle["witness"]["witness_status"], "unsatisfied");
    bundle["witness"]["witness_status"] = "satisfied".into();
    match verify_bundle_json(
        &serde_json::to_string(&bundle).unwrap(),
        &pinned,
        pin,
        WitnessOptions::default(),
    ) {
        Err(BundleError::Malformed(message)) => {
            assert!(message.contains("empty witness roster"), "{message}")
        }
        other => panic!("satisfied label on an empty roster not refused: {other:?}"),
    }
}

#[test]
fn consistency_nodes_are_capped_at_two_per_level() {
    // At depth 32 a frontier plus suffix cover is at most 64 hashes: 64 get
    // past the count check (and fail later, on the proof), 65 are malformed.
    let raw = include_str!("../../test_vectors/checkpoint_bundle_v9_vectors.json");
    let fixtures: serde_json::Value = serde_json::from_str(raw).expect("fixtures parse");
    let pinned = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    let case = &fixtures["cases"][0];
    let pin = case["anchor_pin"]
        .as_str()
        .map(|v| parse_anchor_pin(v).expect("fixture pin parses"));
    let node = case["bundle"]["consistency"]["nodes"][0].clone();
    assert!(
        node.is_string(),
        "first fixture carries a consistency proof"
    );
    let with_nodes = |n: usize| {
        let mut bundle = case["bundle"].clone();
        bundle["consistency"]["nodes"] = serde_json::Value::Array(vec![node.clone(); n]);
        serde_json::to_string(&bundle).unwrap()
    };
    if let Err(BundleError::Malformed(message)) =
        verify_bundle_json(&with_nodes(64), &pinned, pin, WitnessOptions::default())
    {
        assert!(!message.contains("at most"), "64 nodes refused: {message}");
    }
    match verify_bundle_json(&with_nodes(65), &pinned, pin, WitnessOptions::default()) {
        Err(BundleError::Malformed(message)) => assert_eq!(
            message, "consistency.nodes must hold at most 64 entries",
            "65 nodes"
        ),
        other => panic!("65 nodes not refused as malformed: {other:?}"),
    }
}

#[test]
fn empty_witness_pin_is_not_an_omitted_pin() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../test_vectors/checkpoint_bundle_v9_vectors.json"
    ))
    .unwrap();
    let key = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    let case = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["expect_verdict"] == "VALID_WITNESSED")
        .unwrap();
    let anchor = parse_anchor_pin(case["anchor_pin"].as_str().unwrap()).unwrap();
    let text = case["bundle"].to_string();
    for require in [false, true] {
        let check =
            |pin| verify_bundle_json(&text, &key, Some(anchor), WitnessOptions { pin, require });
        assert!(
            matches!(check(Some(vec![])), Err(BundleError::Malformed(m)) if m.contains("witness pin"))
        );
        let (verdict, _, status) = check(None).unwrap();
        assert_eq!(status, "unanchored");
        if require {
            assert_eq!(
                verdict,
                BundleVerdict::WitnessUnsatisfied {
                    reason: "witness_required_no_pin"
                }
            );
        } else {
            assert!(matches!(verdict, BundleVerdict::Valid { .. }));
        }
        assert!(matches!(
            check(case_witness_pin(case)).unwrap().0,
            BundleVerdict::ValidWitnessed { .. }
        ));
    }
}
