// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared differential bundle fixtures (Phase 3 PR-5): verdict, exit code
//! and reason must agree across the JS, Rust and Python bundle verifiers.

use olympus_verifier::checkpoint_bundle::{
    parse_anchor_pin, verify_bundle_json, BundleError, BundleVerdict,
};

#[test]
fn bundle_v7_differential_fixtures() {
    let raw = include_str!("../../test_vectors/checkpoint_bundle_v7_vectors.json");
    let fixtures: serde_json::Value = serde_json::from_str(raw).expect("fixtures parse");
    let pinned = hex::decode(fixtures["pq_public_key"].as_str().unwrap()).unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let bundle = serde_json::to_string(&case["bundle"]).unwrap();
        let pin = case["anchor_pin"]
            .as_str()
            .map(|v| parse_anchor_pin(v).expect("fixture pin parses"));
        let expect_verdict = case["expect_verdict"].as_str().unwrap();
        let expect_reason = case["expect_reason"].as_str();
        match verify_bundle_json(&bundle, &pinned, pin) {
            Ok((BundleVerdict::Valid { .. }, _)) => {
                assert_eq!(expect_verdict, "VALID", "{name}");
                assert_eq!(expect_reason, None, "{name}");
            }
            Ok((BundleVerdict::Unanchored { reason }, _)) => {
                assert_eq!(expect_verdict, "UNANCHORED", "{name}");
                assert_eq!(Some(reason), expect_reason, "{name}");
            }
            Err(BundleError::Invalid(message)) => {
                assert_eq!(expect_verdict, "INVALID", "{name}: {message}");
                assert!(
                    message.contains(expect_reason.expect("INVALID carries a reason")),
                    "{name}: {message}"
                );
            }
            Err(BundleError::Malformed(message)) => {
                panic!("{name}: unexpected MALFORMED: {message}")
            }
        }
    }
}

#[test]
fn consistency_nodes_are_capped_at_two_per_level() {
    // At depth 32 a frontier plus suffix cover is at most 64 hashes: 64 get
    // past the count check (and fail later, on the proof), 65 are malformed.
    let raw = include_str!("../../test_vectors/checkpoint_bundle_v7_vectors.json");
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
    if let Err(BundleError::Malformed(message)) = verify_bundle_json(&with_nodes(64), &pinned, pin)
    {
        assert!(!message.contains("at most"), "64 nodes refused: {message}");
    }
    match verify_bundle_json(&with_nodes(65), &pinned, pin) {
        Err(BundleError::Malformed(message)) => assert_eq!(
            message, "consistency.nodes must hold at most 64 entries",
            "65 nodes"
        ),
        other => panic!("65 nodes not refused as malformed: {other:?}"),
    }
}
