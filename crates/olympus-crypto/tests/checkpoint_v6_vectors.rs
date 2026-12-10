// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The committed `checkpoint_v6_vectors.json` must match the crate: the three
//! digests and the PQ message rebuild from `base`, and every case gives its
//! pinned verdict and reason code.

#![cfg(all(feature = "snapshot-tree", feature = "slh-dsa"))]

use olympus_crypto::checkpoint_pq::{
    checkpoint_pq_message, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
};
use olympus_crypto::checkpoint_v6::{anchor_hash, verify_checkpoint, verify_record, CheckpointV6};
use olympus_crypto::snapshot_tree::Hash32;
use serde_json::{json, Map, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/checkpoint_v6_vectors.json"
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

fn checkpoint(f: &Map<String, Value>) -> CheckpointV6 {
    CheckpointV6 {
        shard_id: f["shard_id"].as_str().unwrap().to_owned(),
        snapshot_root: h32(&f["snapshot_root"]),
        size: f["size"].as_u64().unwrap(),
        signed_at_unix: f["signed_at_unix"].as_u64().unwrap(),
        prior_root: h32(&f["prior_root"]),
        blake3_smt_root: h32(&f["blake3_smt_root"]),
    }
}

fn apply(base: &Map<String, Value>, mutations: &[Value]) -> Map<String, Value> {
    let mut out = base.clone();
    for m in mutations {
        if let Some(field) = m.get("set").and_then(Value::as_str) {
            out.insert(field.to_owned(), m["value"].clone());
        } else if let Some(field) = m.get("flip").and_then(Value::as_str) {
            let mut b = hex::decode(out[field].as_str().unwrap()).unwrap();
            b[m["byte"].as_u64().unwrap() as usize] ^= 1;
            out.insert(field.to_owned(), json!(hex::encode(b)));
        } else {
            let field = m["truncate"].as_str().unwrap();
            let b = hex::decode(out[field].as_str().unwrap()).unwrap();
            let n = m["bytes"].as_u64().unwrap() as usize;
            out.insert(field.to_owned(), json!(hex::encode(&b[..n])));
        }
    }
    out
}

#[test]
fn digests_and_pq_message_match() {
    let v = vectors();
    let base = v["base"].as_object().unwrap();
    let d = checkpoint(base).digests();
    assert_eq!(d.statement, h32(&v["digests"]["statement"]));
    assert_eq!(d.transition, h32(&v["digests"]["transition"]));
    assert_eq!(d.smt_root, h32(&v["digests"]["smt_root"]));
    let msg = checkpoint_pq_message(
        CHECKPOINT_PQ_SUITE,
        &h32(&base["key_id"]),
        &d.statement,
        &d.transition,
        &d.smt_root,
    );
    assert_eq!(msg, h32(&v["digests"]["pq_message"]));
    let sig = CheckpointPqSignature {
        key_id: h32(&base["key_id"]),
        signature: hex::decode(base["signature"].as_str().unwrap()).unwrap(),
    };
    assert_eq!(
        anchor_hash(&checkpoint(base), &sig),
        h32(&v["digests"]["anchor_hash"])
    );
}

#[test]
fn every_case_gives_its_pinned_verdict() {
    let v = vectors();
    let base = v["base"].as_object().unwrap();
    for case in v["cases"].as_array().unwrap() {
        let f = apply(base, case["mutations"].as_array().unwrap());
        let cp = checkpoint(&f);
        let sig = CheckpointPqSignature {
            key_id: h32(&f["key_id"]),
            signature: hex::decode(f["signature"].as_str().unwrap()).unwrap(),
        };
        let key = hex::decode(f["trusted_public_key"].as_str().unwrap()).unwrap();
        let got = match case["kind"].as_str().unwrap() {
            "checkpoint" => verify_checkpoint(
                &cp,
                &h32(&f["append_leaf"]),
                &h32s(&f["append_siblings"]),
                &bits(&f["append_bits"]),
                &key,
                &sig,
            ),
            _ => verify_record(
                &cp,
                &h32(&f["record_leaf"]),
                &h32s(&f["record_siblings"]),
                &bits(&f["record_bits"]),
                f["record_index"].as_u64().unwrap(),
                &key,
                &sig,
            ),
        };
        assert_eq!(
            got.err().map(|e| e.code()).as_deref(),
            case["expect_error"].as_str(),
            "{}",
            case["note"]
        );
    }
}
