// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The independent v6 checkpoint verifier must reproduce every digest in the
//! shared ADR-0048 step 4 vectors and reach each case's verdict for exactly
//! its pinned reason code.

use olympus_verifier::checkpoint_v6::{
    anchor_hash, key_id, pq_message, verify_checkpoint, verify_record, CheckpointV6, PQ_SUITE,
};
use olympus_verifier::snapshot_tree::Hash32;
use serde_json::{Map, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../test_vectors/checkpoint_v6_vectors.json"
    ))
    .unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> Hash32 {
    bytes(v).try_into().unwrap()
}

fn h32s(v: &Value) -> Vec<Hash32> {
    v.as_array().unwrap().iter().map(h32).collect()
}

fn bits(v: &Value) -> Vec<u8> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| u8::try_from(b.as_u64().unwrap()).unwrap())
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

#[test]
fn base_digests_key_id_message_and_anchor() {
    let v = vectors();
    let base = v["base"].as_object().unwrap();
    assert_eq!(v["suite"], PQ_SUITE);
    assert_eq!(v["domains"]["transition"], "OLY:SNAPSHOT:PERSIST:V2");
    assert_eq!(v["domains"]["smt_root"], "OLY:SMT:ROOT:V2");
    let cp = checkpoint(base);
    let d = cp.digests();
    assert_eq!(d.statement, h32(&v["digests"]["statement"]));
    assert_eq!(d.transition, h32(&v["digests"]["transition"]));
    assert_eq!(d.smt_root, h32(&v["digests"]["smt_root"]));
    let kid = h32(&base["key_id"]);
    assert_eq!(key_id(&bytes(&base["trusted_public_key"])), kid);
    assert_eq!(pq_message(&kid, &d), h32(&v["digests"]["pq_message"]));
    assert_eq!(
        anchor_hash(&cp, &kid, &bytes(&base["signature"])),
        h32(&v["digests"]["anchor_hash"])
    );
}

fn mutate(f: &mut Map<String, Value>, m: &Value) {
    if let Some(field) = m.get("set") {
        f.insert(field.as_str().unwrap().to_owned(), m["value"].clone());
    } else if let Some(field) = m.get("flip") {
        let field = field.as_str().unwrap();
        let mut raw = bytes(&f[field]);
        raw[usize::try_from(m["byte"].as_u64().unwrap()).unwrap()] ^= 0x01;
        f.insert(field.to_owned(), Value::String(hex::encode(raw)));
    } else if let Some(field) = m.get("truncate") {
        let field = field.as_str().unwrap();
        let mut raw = bytes(&f[field]);
        raw.truncate(usize::try_from(m["bytes"].as_u64().unwrap()).unwrap());
        f.insert(field.to_owned(), Value::String(hex::encode(raw)));
    } else {
        panic!("unknown mutation {m}");
    }
}

fn run(kind: &str, f: &Map<String, Value>) -> Result<(), String> {
    let cp = checkpoint(f);
    let pk = bytes(&f["trusted_public_key"]);
    let kid = h32(&f["key_id"]);
    let sig = bytes(&f["signature"]);
    match kind {
        "checkpoint" => verify_checkpoint(
            &cp,
            &h32(&f["append_leaf"]),
            &h32s(&f["append_siblings"]),
            &bits(&f["append_bits"]),
            &pk,
            &kid,
            &sig,
        ),
        "record" => verify_record(
            &cp,
            &h32(&f["record_leaf"]),
            &h32s(&f["record_siblings"]),
            &bits(&f["record_bits"]),
            f["record_index"].as_u64().unwrap(),
            &pk,
            &kid,
            &sig,
        ),
        other => panic!("unknown case kind {other}"),
    }
    .map_err(|e| e.code())
}

#[test]
fn every_case_reaches_its_pinned_verdict() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let mut f = v["base"].as_object().unwrap().clone();
        for m in c["mutations"].as_array().unwrap() {
            mutate(&mut f, m);
        }
        let got = run(c["kind"].as_str().unwrap(), &f);
        let note = c["note"].as_str().unwrap();
        if c["expect_valid"].as_bool().unwrap() {
            assert!(c["expect_error"].is_null(), "{note}");
            assert_eq!(got, Ok(()), "{note}");
        } else {
            assert_eq!(
                got,
                Err(c["expect_error"].as_str().unwrap().to_owned()),
                "{note}"
            );
        }
    }
    assert_eq!(cases.len(), 18);
}
