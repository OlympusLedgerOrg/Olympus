// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The committed `snapshot_tree_vectors.json` must match the crate. A failure
//! here means either the crate's layout changed (regenerate the vectors in the
//! same PR and update every reader) or the file was edited by hand.

#![cfg(feature = "snapshot-tree")]

use olympus_crypto::snapshot_tree::{
    compute_path, compute_root, consistency_digest, empty_hashes, leaf_hash, node_hash,
    root_statement, verify_append, verify_consistency, verify_inclusion, Hash32,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/snapshot_tree_vectors.json"
    ))
    .unwrap()
}

fn h32(v: &Value) -> Hash32 {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn h32s(v: &Value) -> Vec<Hash32> {
    v.as_array().unwrap().iter().map(h32).collect()
}

fn bits(v: &Value) -> Vec<u8> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_u64().unwrap() as u8)
        .collect()
}

#[test]
fn hashes_match_the_crate() {
    let v = vectors();
    let empty: Vec<String> = empty_hashes().iter().map(hex::encode).collect();
    let pinned: Vec<String> = v["empty_hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(empty, pinned);
    for c in v["leaf_cases"].as_array().unwrap() {
        assert_eq!(
            leaf_hash(&h32(&c["content_hash"]), &h32(&c["original_root"])),
            h32(&c["leaf"])
        );
    }
    for c in v["node_cases"].as_array().unwrap() {
        assert_eq!(
            node_hash(&h32(&c["left"]), &h32(&c["right"])),
            h32(&c["node"])
        );
    }
    for c in v["root_statement_cases"].as_array().unwrap() {
        let got = root_statement(
            c["shard_id"].as_str().unwrap(),
            &h32(&c["snapshot_root"]),
            c["size"].as_u64().unwrap(),
            c["signed_at_unix"].as_u64().unwrap(),
        );
        assert_eq!(got, h32(&c["statement"]));
    }
}

#[test]
fn trees_and_paths_match_the_crate() {
    let v = vectors();
    for t in v["trees"].as_array().unwrap() {
        let paths = t["paths"].as_array().unwrap();
        let leaves: Vec<Hash32> = paths.iter().map(|p| h32(&p["leaf"])).collect();
        assert_eq!(leaves.len() as u64, t["size"].as_u64().unwrap());
        assert_eq!(compute_root(&leaves).unwrap(), h32(&t["root"]));
        for p in paths {
            let i = p["index"].as_u64().unwrap();
            assert_eq!(
                leaf_hash(&h32(&p["content_hash"]), &h32(&p["original_root"])),
                h32(&p["leaf"])
            );
            let (_, sibs, b) = compute_path(&leaves, i).unwrap();
            assert_eq!(sibs, h32s(&p["siblings"]));
            assert_eq!(b, bits(&p["bits"]));
        }
    }
}

fn check(case: &Value, result: Result<(), olympus_crypto::snapshot_tree::SnapshotTreeError>) {
    let note = case["note"].as_str().unwrap();
    match case["expect_error"].as_str() {
        None => assert_eq!(result, Ok(()), "{note}"),
        Some(code) => assert_eq!(result.map_err(|e| e.code()), Err(code), "{note}"),
    }
}

#[test]
fn inclusion_and_append_cases_give_the_pinned_verdicts() {
    let v = vectors();
    for c in v["inclusion_cases"].as_array().unwrap() {
        let r = verify_inclusion(
            &h32(&c["leaf"]),
            &h32s(&c["siblings"]),
            &bits(&c["bits"]),
            c["index"].as_u64().unwrap(),
            c["size"].as_u64().unwrap(),
            &h32(&c["root"]),
        );
        check(c, r);
    }
    for c in v["append_cases"].as_array().unwrap() {
        let r = verify_append(
            &h32(&c["leaf"]),
            &h32s(&c["siblings"]),
            &bits(&c["bits"]),
            c["index"].as_u64().unwrap(),
            c["size"].as_u64().unwrap(),
            &h32(&c["prior_root"]),
            &h32(&c["root"]),
        );
        check(c, r);
    }
}

#[test]
fn consistency_cases_give_the_pinned_verdicts() {
    let v = vectors();
    for c in v["consistency_cases"].as_array().unwrap() {
        let nodes = h32s(&c["nodes"]);
        // For valid cases the pinned digest is the envelope over the
        // presented fields; negatives may present mutated fields.
        if c["expect_error"].is_null() {
            assert_eq!(
                consistency_digest(
                    c["shard_id"].as_str().unwrap(),
                    c["prior_size"].as_u64().unwrap(),
                    &h32(&c["prior_root"]),
                    c["size"].as_u64().unwrap(),
                    &h32(&c["root"]),
                    &nodes,
                ),
                h32(&c["digest"]),
                "{}",
                c["note"]
            );
        }
        let r = verify_consistency(
            c["shard_id"].as_str().unwrap(),
            c["prior_size"].as_u64().unwrap(),
            &h32(&c["prior_root"]),
            c["size"].as_u64().unwrap(),
            &h32(&c["root"]),
            &nodes,
            &h32(&c["digest"]),
        );
        check(c, r);
    }
}
