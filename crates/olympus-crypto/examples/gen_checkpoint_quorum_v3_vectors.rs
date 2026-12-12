// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/checkpoint_quorum_v3_vectors.json`: a
//! 2-of-3 `OLY:CHECKPOINT:QUORUM:V3` approval set over one format-3
//! checkpoint, plus the cases every reader must agree on.
//!
//! Run: `cargo run -p olympus-crypto --example gen_checkpoint_quorum_v3_vectors --features snapshot-tree,slh-dsa`
//!
//! Keys come from fixed seeds (`SlhDsaSigningKey::from_seeds(s, s+1, s+2)`)
//! and the hedged-signing randomizer is fixed, so two runs write an identical
//! file. This is public test data, never a real key.
//!
//! Each case is the base with `mutations` applied in order. A path is a
//! dot-separated field name with numeric array indices (`approvals.0.signature`).
//! `{"set": path, "value": v}` replaces a value, `{"flip": path, "byte": i}`
//! XORs byte `i` of a hex value with 0x01, `{"truncate": path, "bytes": n}`
//! keeps the first `n` bytes of a hex value, and `{"copy": from, "to": path}`
//! copies one value over another. A case expects either `expect_error` (a
//! roster or threshold refused before any signature is checked) or
//! `expect_valid_approvals`, `expect_satisfied`,
//! `expect_duplicate_approvals` and `expect_not_checked`. The generator runs every
//! case through the crate and panics on any disagreement.

use std::fs;
use std::path::PathBuf;

use olympus_crypto::checkpoint_pq::{checkpoint_pq_key_id, CheckpointPqSignature};
use olympus_crypto::checkpoint_quorum::{
    checkpoint_quorum_v3_message, sign_checkpoint_quorum_v3, verify_checkpoint_quorum_v3,
    CheckpointPqPublicKey, CHECKPOINT_QUORUM_V3_DOMAIN,
};
use olympus_crypto::checkpoint_v6::CheckpointV6;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use serde_json::{json, Value};

const ROSTER_SEEDS: [u8; 3] = [11, 21, 31];
const APPROVER_SEEDS: [u8; 2] = [11, 21];
const OUTSIDER_SEED: u8 = 41;
const RANDOMIZER: [u8; 32] = [7; 32];

fn h(label: &str) -> [u8; 32] {
    *blake3::hash(label.as_bytes()).as_bytes()
}

fn key(seed: u8) -> SlhDsaSigningKey {
    SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
}

fn public(key: &SlhDsaSigningKey) -> CheckpointPqPublicKey {
    key.public_key_bytes().try_into().unwrap()
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn slot<'a>(root: &'a mut Value, path: &str) -> &'a mut Value {
    path.split('.')
        .fold(root, |v, seg| match seg.parse::<usize>() {
            Ok(i) => &mut v[i],
            Err(_) => &mut v[seg],
        })
}

fn apply(base: &Value, mutations: &[Value]) -> Value {
    let mut out = base.clone();
    for m in mutations {
        if let Some(path) = m.get("set").and_then(Value::as_str) {
            *slot(&mut out, path) = m["value"].clone();
        } else if let Some(path) = m.get("flip").and_then(Value::as_str) {
            let target = slot(&mut out, path);
            let mut b = hex::decode(target.as_str().unwrap()).unwrap();
            b[m["byte"].as_u64().unwrap() as usize] ^= 1;
            *target = json!(hx(&b));
        } else if let Some(path) = m.get("truncate").and_then(Value::as_str) {
            let target = slot(&mut out, path);
            let b = hex::decode(target.as_str().unwrap()).unwrap();
            *target = json!(hx(&b[..m["bytes"].as_u64().unwrap() as usize]));
        } else if let Some(from) = m.get("copy").and_then(Value::as_str) {
            let value = slot(&mut out, from).clone();
            *slot(&mut out, m["to"].as_str().unwrap()) = value;
        } else {
            panic!("unknown mutation {m}");
        }
    }
    out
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

fn run(f: &Value) -> Result<(usize, bool, usize, usize), &'static str> {
    let roster: Vec<CheckpointPqPublicKey> = f["roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            hex::decode(k.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();
    let approvals: Vec<CheckpointPqSignature> = f["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| CheckpointPqSignature {
            key_id: h32(&a["key_id"]),
            signature: hex::decode(a["signature"].as_str().unwrap()).unwrap(),
        })
        .collect();
    verify_checkpoint_quorum_v3(
        &checkpoint(f),
        &h32(&f["origin_key_id"]),
        f["threshold"].as_u64().unwrap() as u32,
        &roster,
        &approvals,
    )
    .map(|o| {
        (
            o.valid_approvals,
            o.satisfied(),
            o.duplicate_approvals,
            o.not_checked,
        )
    })
    .map_err(|e| e.code())
}

fn main() {
    let cp = CheckpointV6 {
        shard_id: "files".to_owned(),
        snapshot_root: h("quorum-v3/snapshot-root"),
        size: 5,
        signed_at_unix: 1_765_000_000,
        prior_root: h("quorum-v3/prior-root"),
        blake3_smt_root: h("quorum-v3/smt-root"),
    };
    let roster: Vec<CheckpointPqPublicKey> =
        ROSTER_SEEDS.iter().map(|s| public(&key(*s))).collect();
    // The origin self-signs as one roster member, as the collector does.
    let origin_key_id = checkpoint_pq_key_id(&roster[0]);
    let threshold = 2u32;
    let digest = checkpoint_quorum_v3_message(&cp, &origin_key_id, threshold, &roster).unwrap();

    let approvals: Vec<Value> = APPROVER_SEEDS
        .iter()
        .map(|s| {
            let a = sign_checkpoint_quorum_v3(
                &key(*s),
                &cp,
                &origin_key_id,
                threshold,
                &roster,
                &RANDOMIZER,
            )
            .unwrap();
            json!({"key_id": hx(&a.key_id), "signature": hx(&a.signature)})
        })
        .collect();

    // An approval naming a key off the roster, carrying a member's valid
    // signature bytes: it names no roster member, so it is never counted.
    // (A genuinely valid outsider signature over the same digest is covered
    // by the crate's unit tests, which can reach the raw signing call.)
    let outsider_approval = json!({
        "key_id": hx(&checkpoint_pq_key_id(&public(&key(OUTSIDER_SEED)))),
        "signature": approvals[1]["signature"].clone(),
    });

    let roster_hex: Vec<Value> = roster.iter().map(|k| json!(hx(k))).collect();
    let base = json!({
        "shard_id": cp.shard_id,
        "snapshot_root": hx(&cp.snapshot_root),
        "size": cp.size,
        "signed_at_unix": cp.signed_at_unix,
        "prior_root": hx(&cp.prior_root),
        "blake3_smt_root": hx(&cp.blake3_smt_root),
        "origin_key_id": hx(&origin_key_id),
        "threshold": threshold,
        "roster": roster_hex,
        "approvals": approvals,
        "approval_digest": hx(&digest),
    });

    let mut reordered = roster_hex.clone();
    reordered.reverse();
    reordered.push(roster_hex[1].clone());

    let valid = |n: usize, sat: bool| {
        json!({
            "expect_valid_approvals": n,
            "expect_satisfied": sat,
            "expect_duplicate_approvals": 0,
            "expect_not_checked": 0,
        })
    };
    let valid_counted = |n: usize, sat: bool, duplicates: usize, not_checked: usize| {
        json!({
            "expect_valid_approvals": n,
            "expect_satisfied": sat,
            "expect_duplicate_approvals": duplicates,
            "expect_not_checked": not_checked,
        })
    };
    // Approval sets for the counting rules: an invalid first attempt by the
    // origin, the origin's valid approval after it, and the second member.
    let mut invalid_origin = approvals[0].clone();
    let mut invalid_sig = hex::decode(invalid_origin["signature"].as_str().unwrap()).unwrap();
    invalid_sig[0] ^= 1;
    invalid_origin["signature"] = json!(hx(&invalid_sig));
    let duplicate_after_invalid = json!([invalid_origin, approvals[0], approvals[1]]);
    let origin_first = json!([approvals[1], invalid_origin, approvals[0]]);
    let early_exit = json!([approvals[0], approvals[1], approvals[1]]);
    let too_many = json!([approvals[0], approvals[1], approvals[0], approvals[1]]);
    let roster_over_cap: Vec<Value> = (0u8..17).map(|i| json!(hx(&[i; 64]))).collect();
    let error = |code: &str| json!({"expect_error": code});
    let specs: Vec<(&str, &str, Vec<Value>, Value)> = vec![
        (
            "base",
            "two distinct roster members approve a 2-of-3 quorum",
            vec![],
            valid(2, true),
        ),
        (
            "roster_reordered_with_duplicate",
            "the roster is canonicalized (sorted, deduplicated) before hashing",
            vec![json!({"set": "roster", "value": reordered})],
            valid(2, true),
        ),
        (
            "signature_flipped",
            "a corrupted approval is not counted",
            vec![json!({"flip": "approvals.1.signature", "byte": 0})],
            valid(1, false),
        ),
        (
            "signature_truncated",
            "a malformed approval is not counted",
            vec![json!({"truncate": "approvals.1.signature", "bytes": 100})],
            valid(1, false),
        ),
        (
            "duplicate_approval",
            "one member's approval counts once",
            vec![json!({"copy": "approvals.0", "to": "approvals.1"})],
            valid_counted(1, false, 1, 0),
        ),
        (
            "outsider_approval",
            "an approval by a key off the roster is ignored",
            vec![json!({"set": "approvals.1", "value": outsider_approval})],
            valid(1, false),
        ),
        (
            "key_id_swapped",
            "an approval verifies only under the member its key ID names",
            vec![json!({"copy": "approvals.0.key_id", "to": "approvals.1.key_id"})],
            valid_counted(1, false, 1, 0),
        ),
        (
            "threshold_changed",
            "the threshold is bound: raising it to 3 invalidates every approval",
            vec![json!({"set": "threshold", "value": 3})],
            valid(0, false),
        ),
        (
            "roster_member_dropped",
            "the roster is bound: dropping a member invalidates every approval",
            vec![json!({"set": "roster", "value": [roster_hex[0], roster_hex[1]]})],
            valid(0, false),
        ),
        (
            "smt_root_changed",
            "the parser-SMT root is bound",
            vec![json!({"flip": "blake3_smt_root", "byte": 0})],
            valid(0, false),
        ),
        (
            "prior_root_changed",
            "the prior root is bound",
            vec![json!({"flip": "prior_root", "byte": 0})],
            valid(0, false),
        ),
        (
            "snapshot_root_changed",
            "the snapshot root is bound",
            vec![json!({"flip": "snapshot_root", "byte": 31})],
            valid(0, false),
        ),
        (
            "size_changed",
            "the size is bound",
            vec![json!({"set": "size", "value": 6})],
            valid(0, false),
        ),
        (
            "signed_at_changed",
            "the signing time is bound",
            vec![json!({"set": "signed_at_unix", "value": 1_765_000_001u64})],
            valid(0, false),
        ),
        (
            "shard_changed",
            "the shard is bound",
            vec![json!({"set": "shard_id", "value": "other"})],
            valid(0, false),
        ),
        (
            "origin_changed",
            "the origin key ID is bound",
            vec![json!({"flip": "origin_key_id", "byte": 0})],
            valid(0, false),
        ),
        (
            "duplicate_after_invalid_attempt",
            "one attempt per member: a valid approval after an invalid attempt by the same member is a duplicate, never verified",
            vec![json!({"set": "approvals", "value": duplicate_after_invalid})],
            valid_counted(1, false, 1, 0),
        ),
        (
            "origin_attempted_first",
            "the origin's approval is attempted before the rest, so its invalid first attempt cannot be shadowed by presentation order",
            vec![json!({"set": "approvals", "value": origin_first})],
            valid_counted(1, false, 1, 0),
        ),
        (
            "early_exit_not_checked",
            "verification stops at the threshold and reports the remainder not_checked",
            vec![json!({"set": "approvals", "value": early_exit})],
            valid_counted(2, true, 0, 1),
        ),
        (
            "approvals_over_roster",
            "more approvals than roster members is refused before any signature is checked",
            vec![json!({"set": "approvals", "value": too_many})],
            error("too_many_approvals"),
        ),
        (
            "roster_over_cap",
            "a roster over the cap of 16 distinct members is refused",
            vec![json!({"set": "roster", "value": roster_over_cap})],
            error("roster_too_large"),
        ),
        (
            "threshold_one",
            "a 1-of-N quorum is refused (ADR-0048: 2 <= M)",
            vec![json!({"set": "threshold", "value": 1})],
            error("threshold_out_of_range"),
        ),
        (
            "threshold_above_roster",
            "M may not exceed N",
            vec![json!({"set": "threshold", "value": 4})],
            error("threshold_out_of_range"),
        ),
        (
            "single_member_roster",
            "a one-key roster makes no quorum claim",
            vec![json!({"set": "roster", "value": [roster_hex[0]]})],
            error("roster_too_small"),
        ),
    ];

    let mut cases = Vec::new();
    for (name, why, mutations, expect) in specs {
        let fields = apply(&base, &mutations);
        let got = run(&fields);
        match expect.get("expect_error").and_then(Value::as_str) {
            Some(code) => assert_eq!(got, Err(code), "{name}"),
            None => assert_eq!(
                got,
                Ok((
                    expect["expect_valid_approvals"].as_u64().unwrap() as usize,
                    expect["expect_satisfied"].as_bool().unwrap(),
                    expect["expect_duplicate_approvals"].as_u64().unwrap() as usize,
                    expect["expect_not_checked"].as_u64().unwrap() as usize,
                )),
                "{name}"
            ),
        }
        let mut case = json!({"name": name, "why": why, "mutations": mutations});
        for (k, v) in expect.as_object().unwrap() {
            case[k] = v.clone();
        }
        cases.push(case);
    }

    let doc = json!({
        "description": "OLY:CHECKPOINT:QUORUM:V3 approvals (ADR-0033, ADR-0048 step 4). Generated by crates/olympus-crypto/examples/gen_checkpoint_quorum_v3_vectors.rs; do not edit.",
        "domain": String::from_utf8(CHECKPOINT_QUORUM_V3_DOMAIN.to_vec()).unwrap(),
        "suite": "slh-dsa-sha2-256s",
        "roster_seeds": ROSTER_SEEDS,
        "approver_seeds": APPROVER_SEEDS,
        "randomizer": hx(&RANDOMIZER),
        "base": base,
        "cases": cases,
    });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/checkpoint_quorum_v3_vectors.json");
    fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!("wrote {}", path.display());
}
