// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The independent snapshot-tree verifier must reproduce every hash in the
//! shared ADR-0048 step 4 vectors and reject each negative for its pinned
//! reason.

use olympus_verifier::snapshot_tree::{
    empty_hashes, leaf_hash, node_hash, root_statement, verify_append, verify_consistency,
    verify_inclusion, Hash32, SnapshotTreeError,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../test_vectors/snapshot_tree_vectors.json"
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

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

#[test]
fn hashes_match() {
    let v = vectors();
    assert_eq!(empty_hashes(), h32s(&v["empty_hashes"]));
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
            u(&c["size"]),
            u(&c["signed_at_unix"]),
        );
        assert_eq!(got, h32(&c["statement"]));
    }
}

#[test]
fn every_tree_path_verifies() {
    let v = vectors();
    for t in v["trees"].as_array().unwrap() {
        for p in t["paths"].as_array().unwrap() {
            let leaf = leaf_hash(&h32(&p["content_hash"]), &h32(&p["original_root"]));
            assert_eq!(leaf, h32(&p["leaf"]));
            verify_inclusion(
                &leaf,
                &h32s(&p["siblings"]),
                &bits(&p["bits"]),
                u(&p["index"]),
                u(&t["size"]),
                &h32(&t["root"]),
            )
            .unwrap();
        }
    }
}

fn check(c: &Value, r: Result<(), SnapshotTreeError>) {
    let note = c["note"].as_str().unwrap();
    match c["expect_error"].as_str() {
        None => assert_eq!(r, Ok(()), "{note}"),
        Some(code) => assert_eq!(r.map_err(|e| e.code()), Err(code), "{note}"),
    }
}

#[test]
fn cases_give_pinned_verdicts() {
    let v = vectors();
    for c in v["inclusion_cases"].as_array().unwrap() {
        let r = verify_inclusion(
            &h32(&c["leaf"]),
            &h32s(&c["siblings"]),
            &bits(&c["bits"]),
            u(&c["index"]),
            u(&c["size"]),
            &h32(&c["root"]),
        );
        check(c, r);
    }
    for c in v["append_cases"].as_array().unwrap() {
        let r = verify_append(
            &h32(&c["leaf"]),
            &h32s(&c["siblings"]),
            &bits(&c["bits"]),
            u(&c["index"]),
            u(&c["size"]),
            &h32(&c["prior_root"]),
            &h32(&c["root"]),
        );
        check(c, r);
    }
}

#[test]
fn consistency_cases_give_pinned_verdicts() {
    let v = vectors();
    for c in v["consistency_cases"].as_array().unwrap() {
        let r = verify_consistency(
            c["shard_id"].as_str().unwrap(),
            c["prior_size"].as_u64().unwrap(),
            &h32(&c["prior_root"]),
            c["size"].as_u64().unwrap(),
            &h32(&c["root"]),
            &h32s(&c["nodes"]),
            &h32(&c["digest"]),
        );
        check(c, r);
    }
}
