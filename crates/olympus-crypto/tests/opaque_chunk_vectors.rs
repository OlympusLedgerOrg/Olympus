// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The committed `opaque_chunk_vectors.json` must match the crate. A failure
//! here means either the commitment changed (regenerate the vectors in the
//! same PR and update every reader) or the file was edited by hand.

#![cfg(feature = "snapshot-tree")]

use olympus_crypto::opaque_chunk::{
    chunk_hash, chunk_range, chunk_root, opaque_chunk_tree, CHUNK_LEAF_DOMAIN, CHUNK_ROOT_DOMAIN,
    OPAQUE_CHUNK_COUNT,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/opaque_chunk_vectors.json"
    ))
    .unwrap()
}

#[test]
fn domains_and_count_match() {
    let v = vectors();
    assert_eq!(v["chunk_count"], OPAQUE_CHUNK_COUNT);
    assert_eq!(
        v["domains"]["leaf"].as_str().unwrap().as_bytes(),
        CHUNK_LEAF_DOMAIN
    );
    assert_eq!(
        v["domains"]["root"].as_str().unwrap().as_bytes(),
        CHUNK_ROOT_DOMAIN
    );
}

#[test]
fn every_case_reproduces() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let note = c["note"].as_str().unwrap();
        let bytes = hex::decode(c["file_hex"].as_str().unwrap()).unwrap();
        assert_eq!(c["len"], bytes.len(), "{note}");
        let tree = opaque_chunk_tree(&bytes).unwrap();
        let ranges: Vec<&str> = c["chunk_ranges"].as_str().unwrap().split(' ').collect();
        assert_eq!(ranges.len(), OPAQUE_CHUNK_COUNT, "{note}");
        let mut chunks = [[0u8; 32]; OPAQUE_CHUNK_COUNT];
        for (i, want) in c["chunks"].as_array().unwrap().iter().enumerate() {
            let r = chunk_range(bytes.len(), i);
            assert_eq!(
                ranges[i],
                format!("{}..{}", r.start, r.end),
                "{note} chunk {i}"
            );
            chunks[i] = chunk_hash(i as u32, &bytes[r]);
            assert_eq!(
                hex::encode(chunks[i]),
                want.as_str().unwrap(),
                "{note} chunk {i}"
            );
            assert_eq!(tree.chunks[i], chunks[i], "{note} chunk {i}");
        }
        let root = c["root"].as_str().unwrap();
        assert_eq!(
            hex::encode(chunk_root(bytes.len() as u64, &chunks)),
            root,
            "{note}"
        );
        assert_eq!(hex::encode(tree.root), root, "{note}");
    }
}
