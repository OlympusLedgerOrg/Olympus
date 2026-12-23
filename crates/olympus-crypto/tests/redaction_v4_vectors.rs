// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The committed `redaction_v4_vectors.json` must match the crate. A failure
//! here means either the commitment changed (regenerate the vectors in the
//! same PR and update every reader) or the file was edited by hand.

#![cfg(feature = "redaction-v4")]

use olympus_crypto::redaction_v4::{
    commitment, content_digest, derive_blinding, fold_root, leaf, redaction_nullifier,
    revealed_leaf, signing_message_v4, table_hash_v4, tree_depth, BlindingScope, Hash32,
    RedactionTableEntryV4, MAX_REDACTION_SEGMENTS, MIN_REDACTION_SEGMENTS,
    REDACTION_BUNDLE_V4_PREFIX, REDACTION_NULLIFIER_V1_PREFIX, REDACTION_TABLE_V4_PREFIX,
    REDACT_BLIND_CONTEXT, REDACT_COMMIT_DOMAIN, REDACT_CONTENT_DOMAIN, REDACT_LEAF_DOMAIN,
    REDACT_NODE_DOMAIN, REDACT_ROOT_DOMAIN,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/redaction_v4_vectors.json"
    ))
    .unwrap()
}

fn h32(v: &Value) -> Hash32 {
    let bytes = hex::decode(v.as_str().unwrap()).unwrap();
    bytes.try_into().unwrap()
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn domains_and_bounds_match() {
    let v = vectors();
    let d = &v["domains"];
    for (key, want) in [
        ("content", REDACT_CONTENT_DOMAIN),
        ("blind_context", REDACT_BLIND_CONTEXT.as_bytes()),
        ("commit", REDACT_COMMIT_DOMAIN),
        ("leaf", REDACT_LEAF_DOMAIN),
        ("node", REDACT_NODE_DOMAIN),
        ("root", REDACT_ROOT_DOMAIN),
        ("table", REDACTION_TABLE_V4_PREFIX),
        ("bundle", REDACTION_BUNDLE_V4_PREFIX),
        ("nullifier", REDACTION_NULLIFIER_V1_PREFIX),
    ] {
        assert_eq!(d[key].as_str().unwrap().as_bytes(), want, "{key}");
    }
    assert_eq!(v["min_segments"], MIN_REDACTION_SEGMENTS);
    assert_eq!(v["max_segments"], MAX_REDACTION_SEGMENTS);
}

#[test]
fn openings_reproduce() {
    let v = vectors();
    let secret = hex_bytes(&v["blind_secret"]);
    let doc = hex_bytes(&v["content_hash"]);
    let scope = BlindingScope {
        format_tag: v["blinding_format"].as_str().unwrap(),
        shard_id: v["shard_id"].as_str().unwrap(),
        content_hash: &doc,
    };
    for o in v["openings"].as_array().unwrap() {
        let id = o["segment_id"].as_u64().unwrap() as u32;
        let body = hex_bytes(&o["bytes_hex"]);
        let content = content_digest(id, &body);
        assert_eq!(content, h32(&o["content"]), "content {id}");
        let blinding = derive_blinding(&secret, &scope, id);
        assert_eq!(*blinding, h32(&o["blinding"]), "blinding {id}");
        let c = commitment(&content, &blinding);
        assert_eq!(c, h32(&o["commitment"]), "commitment {id}");
        assert_eq!(leaf(&c), h32(&o["leaf"]), "leaf {id}");
    }
}

#[test]
fn folds_reproduce() {
    let v = vectors();
    for f in v["folds"].as_array().unwrap() {
        let n = f["n"].as_u64().unwrap() as usize;
        let leaves: Vec<Hash32> = f["leaves"].as_array().unwrap().iter().map(h32).collect();
        assert_eq!(leaves.len(), n);
        assert_eq!(f["depth"], tree_depth(n), "depth {n}");
        assert_eq!(fold_root(&leaves).unwrap(), h32(&f["root"]), "root {n}");
    }
}

/// C1-P3-4: a leaf set for one segment count never folds to another's root.
#[test]
fn count_forgeries_do_not_reproduce_the_anchored_root() {
    let v = vectors();
    let cases = v["count_forgeries"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for f in cases {
        let leaves: Vec<Hash32> = f["leaves"].as_array().unwrap().iter().map(h32).collect();
        assert_ne!(
            fold_root(&leaves).unwrap(),
            h32(&f["anchored_root"]),
            "{}",
            f["note"]
        );
    }
}

/// What a verifier does: recompute revealed leaves, take hidden ones as given,
/// and fold. Returns the folded root and the table digest.
fn replay(b: &Value) -> (Hash32, Hash32) {
    let mut leaves = Vec::new();
    let mut values = Vec::new();
    let segments = b["segments"].as_array().unwrap();
    for s in segments {
        let id = s["segment_id"].as_u64().unwrap() as u32;
        if s["redacted"].as_bool().unwrap() {
            leaves.push(h32(&s["leaf"]));
            values.push(s["leaf"].as_str().unwrap().to_owned());
        } else {
            let body = hex_bytes(&s["bytes_hex"]);
            leaves.push(revealed_leaf(id, &body, &h32(&s["blinding"])));
            values.push(s["blinding"].as_str().unwrap().to_owned());
        }
    }
    let entries: Vec<RedactionTableEntryV4> = segments
        .iter()
        .zip(&values)
        .map(|(s, v)| RedactionTableEntryV4 {
            segment_id: s["segment_id"].as_u64().unwrap() as u32,
            redacted: s["redacted"].as_bool().unwrap(),
            artifact_offset: s["artifact_offset"].as_u64().unwrap(),
            artifact_length: s["artifact_length"].as_u64().unwrap(),
            label: s["label"].as_str().unwrap().as_bytes(),
            value_hex: v,
        })
        .collect();
    (fold_root(&leaves).unwrap(), table_hash_v4(&entries))
}

#[test]
fn bundles_verify() {
    let v = vectors();
    let bundles = v["bundles"].as_array().unwrap();
    assert_eq!(bundles.len(), 3);
    for b in bundles {
        let note = b["note"].as_str().unwrap();
        let root_hex = b["original_root"].as_str().unwrap();
        let (root, table) = replay(b);
        assert_eq!(hex::encode(root), root_hex, "{note}");
        assert_eq!(table, h32(&b["table_hash"]), "{note}");
        let recipient = b["recipient_id"].as_str().unwrap();
        let count = b["segments"].as_array().unwrap().len() as u32;
        let msg = signing_message_v4(
            root_hex,
            b["format"].as_str().unwrap(),
            count,
            recipient,
            &table,
        );
        assert_eq!(msg, hex_bytes(&b["signing_message_hex"]), "{note}");
        assert_eq!(
            redaction_nullifier(&root, &table, recipient),
            h32(&b["nullifier"]),
            "{note}"
        );
    }
}

#[test]
fn negative_bundles_fail_the_root_check() {
    let v = vectors();
    for b in v["negative_bundles"].as_array().unwrap() {
        assert_eq!(b["expect"], "root_mismatch");
        let (root, _) = replay(b);
        assert_ne!(
            hex::encode(root),
            b["original_root"].as_str().unwrap(),
            "{}",
            b["note"]
        );
    }
}
