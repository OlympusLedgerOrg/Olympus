// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The independent Rust reader must reproduce the shared
//! `OLY:CHECKPOINT:QUORUM:V3` vectors: the base approval digest rebuilt from
//! its framing, and every case's verdict (approval count, or the pinned error
//! code) after the case's mutations.

use olympus_verifier::checkpoint_quorum_v3::{
    count_quorum_v3_approvals_unanchored, quorum_v3_message, verify_quorum_v3,
    verify_quorum_v3_federation, Approval, QuorumOutcome, QUORUM_DOMAIN_V3,
};
use olympus_verifier::checkpoint_v6::{key_id, pq_message, CheckpointV6, PQ_SUITE};
use olympus_verifier::slh_dsa;
use olympus_verifier::snapshot_tree::Hash32;
use serde_json::Value;

type PublicKey = [u8; slh_dsa::PUBLIC_KEY_LEN];

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../test_vectors/checkpoint_quorum_v3_vectors.json"
    ))
    .unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> Hash32 {
    bytes(v).try_into().unwrap()
}

fn roster(v: &Value) -> Vec<PublicKey> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|k| bytes(k).try_into().unwrap())
        .collect()
}

fn checkpoint(f: &Value) -> CheckpointV6 {
    CheckpointV6 {
        shard_id: f["shard_id"].as_str().unwrap().to_owned(),
        snapshot_root: h32(&f["snapshot_root"]),
        size: f["size"].as_u64().unwrap(),
        signed_at_unix: f["signed_at_unix"].as_u64().unwrap(),
        prior_root: h32(&f["prior_root"]),
        blake3_smt_root: h32(&f["blake3_smt_root"]),
    }
}

fn slot<'a>(root: &'a mut Value, dotted: &str) -> &'a mut Value {
    dotted.split('.').fold(root, |v, k| match v {
        Value::Array(a) => &mut a[k.parse::<usize>().unwrap()],
        other => &mut other[k],
    })
}

/// The generator's mutation language: set / flip / truncate / copy.
fn apply(base: &Value, mutations: &Value) -> Value {
    let mut out = base.clone();
    for m in mutations.as_array().unwrap() {
        if let Some(path) = m.get("set").and_then(Value::as_str) {
            *slot(&mut out, path) = m["value"].clone();
        } else if let Some(path) = m.get("flip").and_then(Value::as_str) {
            let target = slot(&mut out, path);
            let mut b = bytes(target);
            b[m["byte"].as_u64().unwrap() as usize] ^= 1;
            *target = Value::String(hex::encode(b));
        } else if let Some(path) = m.get("truncate").and_then(Value::as_str) {
            let target = slot(&mut out, path);
            let b = bytes(target);
            *target = Value::String(hex::encode(&b[..m["bytes"].as_u64().unwrap() as usize]));
        } else if let Some(from) = m.get("copy").and_then(Value::as_str) {
            let value = slot(&mut out, from).clone();
            *slot(&mut out, m["to"].as_str().unwrap()) = value;
        } else {
            panic!("unknown mutation {m}");
        }
    }
    out
}

fn run(f: &Value, mode: &str) -> Result<QuorumOutcome, &'static str> {
    let approvals: Vec<Approval> = f["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| Approval {
            key_id: h32(&a["key_id"]),
            signature: bytes(&a["signature"]),
        })
        .collect();
    let trusted = f.get("trusted_witnesses").map(roster).unwrap_or_default();
    let threshold = u32::try_from(f["threshold"].as_u64().unwrap()).unwrap();
    if mode == "federation" {
        verify_quorum_v3_federation(
            &checkpoint(f),
            &h32(&f["origin_key_id"]),
            threshold,
            &roster(&f["roster"]),
            &approvals,
            &trusted,
            &roster(&f["pinned_roster"]),
        )
    } else {
        verify_quorum_v3(
            &checkpoint(f),
            &h32(&f["origin_key_id"]),
            threshold,
            &roster(&f["roster"]),
            &approvals,
            &trusted,
        )
    }
    .map_err(|e| e.code())
}

#[test]
fn base_approval_digest_from_framing() {
    let v = vectors();
    assert_eq!(v["suite"], PQ_SUITE);
    assert_eq!(v["domain"].as_str().unwrap().as_bytes(), QUORUM_DOMAIN_V3);
    let base = &v["base"];
    let mut members = roster(&base["roster"]);
    members.sort();
    let origin = h32(&base["origin_key_id"]);
    // Rebuilt here from the framing, not through quorum_v3_message, so the
    // test checks the layout rather than agreement with the module.
    let mut preimage = v["domain"].as_str().unwrap().as_bytes().to_vec();
    preimage.extend_from_slice(&pq_message(&origin, &checkpoint(base).digests()));
    preimage.extend_from_slice(&2u32.to_be_bytes());
    preimage.extend_from_slice(&3u32.to_be_bytes());
    for k in &members {
        preimage.extend_from_slice(&(PQ_SUITE.len() as u32).to_be_bytes());
        preimage.extend_from_slice(PQ_SUITE.as_bytes());
        preimage.extend_from_slice(&(k.len() as u32).to_be_bytes());
        preimage.extend_from_slice(k);
    }
    assert_eq!(base["threshold"], 2);
    assert_eq!(members.len(), 3);
    let expected = h32(&base["approval_digest"]);
    assert_eq!(*blake3::hash(&preimage).as_bytes(), expected);
    assert_eq!(
        quorum_v3_message(&checkpoint(base), &origin, 2, &members).unwrap(),
        expected
    );
    for a in base["approvals"].as_array().unwrap() {
        assert!(members.iter().any(|k| key_id(k) == h32(&a["key_id"])));
    }
}

#[test]
fn every_shared_case_reaches_its_verdict() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 32);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let f = apply(&v["base"], &case["mutations"]);
        match case.get("expect_error").and_then(Value::as_str) {
            Some(code) => assert_eq!(
                run(&f, case["mode"].as_str().unwrap()).unwrap_err(),
                code,
                "{name}: {}",
                case["why"]
            ),
            None => {
                let out = run(&f, case["mode"].as_str().unwrap())
                    .unwrap_or_else(|e| panic!("{name}: unexpected {e}"));
                assert_eq!(
                    out.valid_approvals as u64,
                    case["expect_valid_approvals"].as_u64().unwrap(),
                    "{name}: {}",
                    case["why"]
                );
                assert_eq!(
                    out.threshold_met(),
                    case["expect_satisfied"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.origin_approved,
                    case["expect_origin_approved"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.trusted_counted as u64,
                    case["expect_trusted_counted"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.anchored,
                    case["expect_anchored"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.accepts(),
                    case["expect_accepts"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.rejection.map(|r| r.code()),
                    case["expect_rejection"].as_str(),
                    "{name}"
                );
                assert_eq!(
                    out.duplicate_approvals as u64,
                    case["expect_duplicate_approvals"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    out.not_checked as u64,
                    case["expect_not_checked"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(out.threshold as u64, f["threshold"].as_u64().unwrap());
            }
        }
    }
}

#[test]
fn an_approval_is_not_a_checkpoint_signature() {
    let v = vectors();
    let base = &v["base"];
    let origin = h32(&base["origin_key_id"]);
    let key = roster(&base["roster"])
        .into_iter()
        .find(|k| key_id(k) == origin)
        .unwrap();
    let approval = base["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| h32(&a["key_id"]) == origin)
        .unwrap();
    let signature = bytes(&approval["signature"]);
    // As the origin's checkpoint signature (checkpoint message and context):
    // refused.
    let checkpoint_message = pq_message(&origin, &checkpoint(base).digests());
    assert!(
        matches!(
            slh_dsa::verify_sha2_256s(
                &key,
                &checkpoint_message,
                b"OLY:CHECKPOINT:PQ:V1",
                &signature
            ),
            Err(slh_dsa::SlhDsaError::Verification)
        ),
        "an approval must not verify as the origin's checkpoint signature"
    );
    // As an approval: accepted.
    assert!(slh_dsa::verify_sha2_256s(
        &key,
        &h32(&base["approval_digest"]),
        QUORUM_DOMAIN_V3,
        &signature
    )
    .is_ok());
}

#[test]
fn bare_count_is_unanchored_and_named_so() {
    let v = vectors();
    let base = &v["base"];
    let approvals: Vec<Approval> = base["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| Approval {
            key_id: h32(&a["key_id"]),
            signature: bytes(&a["signature"]),
        })
        .collect();
    let count = count_quorum_v3_approvals_unanchored(
        &checkpoint(base),
        &h32(&base["origin_key_id"]),
        2,
        &roster(&base["roster"]),
        &approvals,
    )
    .unwrap();
    assert!(count.threshold_met());
}
