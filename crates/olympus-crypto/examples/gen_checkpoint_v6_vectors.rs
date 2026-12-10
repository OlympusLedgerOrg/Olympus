// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/checkpoint_v6_vectors.json`: one signed
//! ADR-0048 step 4 checkpoint (BLAKE3 snapshot tree, SLH-DSA-SHA2-256s only)
//! plus the cases every reader must agree on.
//!
//! Run: `cargo run -p olympus-crypto --example gen_checkpoint_v6_vectors --features snapshot-tree,slh-dsa`
//!
//! The key comes from fixed seeds and the hedged-signing randomizer is fixed,
//! so two runs write an identical file. This is public test data, never a
//! real key.
//!
//! Each case is the base checkpoint with `mutations` applied in order:
//! `{"set": field, "value": v}` replaces a field, `{"flip": field, "byte": i}`
//! XORs byte `i` of a hex field with 0x01, and `{"truncate": field, "bytes": n}`
//! keeps the first `n` bytes of a hex field. A `checkpoint` case runs
//! `checkpoint_v6::verify_checkpoint` with the append path; a `record` case
//! runs `verify_record` with the record path. The generator runs every case
//! through the crate and panics if its verdict or reason code differs from
//! `expect_error`.

use std::fs;
use std::path::PathBuf;

use olympus_crypto::checkpoint_pq::{
    checkpoint_pq_key_id, checkpoint_pq_message, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
};
use olympus_crypto::checkpoint_v6::{
    anchor_hash, sign_checkpoint, verify_checkpoint, verify_record, CheckpointV6,
    SMT_ROOT_DOMAIN_V2, TRANSITION_DOMAIN_V2,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::snapshot_tree::{compute_path, compute_root, leaf_hash, Hash32};
use serde_json::{json, Map, Value};

fn h(label: &str) -> Hash32 {
    *blake3::hash(label.as_bytes()).as_bytes()
}

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| leaf_hash(&h(&format!("content-{i}")), &h(&format!("original-{i}"))))
        .collect()
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn unhex32(v: &Value) -> Hash32 {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn unhexes(v: &Value) -> Vec<Hash32> {
    v.as_array().unwrap().iter().map(unhex32).collect()
}

fn bits(v: &Value) -> Vec<u8> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_u64().unwrap() as u8)
        .collect()
}

fn apply(base: &Map<String, Value>, mutations: &[Value]) -> Map<String, Value> {
    let mut out = base.clone();
    for m in mutations {
        if let Some(field) = m.get("set").and_then(Value::as_str) {
            out.insert(field.to_owned(), m["value"].clone());
        } else if let Some(field) = m.get("flip").and_then(Value::as_str) {
            let mut b = hex::decode(out[field].as_str().unwrap()).unwrap();
            b[m["byte"].as_u64().unwrap() as usize] ^= 1;
            out.insert(field.to_owned(), json!(hx(&b)));
        } else if let Some(field) = m.get("truncate").and_then(Value::as_str) {
            let b = hex::decode(out[field].as_str().unwrap()).unwrap();
            out.insert(
                field.to_owned(),
                json!(hx(&b[..m["bytes"].as_u64().unwrap() as usize])),
            );
        } else {
            panic!("unknown mutation {m}");
        }
    }
    out
}

fn run(kind: &str, f: &Map<String, Value>) -> Result<(), String> {
    let cp = CheckpointV6 {
        shard_id: f["shard_id"].as_str().unwrap().to_owned(),
        snapshot_root: unhex32(&f["snapshot_root"]),
        size: f["size"].as_u64().unwrap(),
        signed_at_unix: f["signed_at_unix"].as_u64().unwrap(),
        prior_root: unhex32(&f["prior_root"]),
        blake3_smt_root: unhex32(&f["blake3_smt_root"]),
    };
    let sig = CheckpointPqSignature {
        key_id: unhex32(&f["key_id"]),
        signature: hex::decode(f["signature"].as_str().unwrap()).unwrap(),
    };
    let key = hex::decode(f["trusted_public_key"].as_str().unwrap()).unwrap();
    let r = match kind {
        "checkpoint" => verify_checkpoint(
            &cp,
            &unhex32(&f["append_leaf"]),
            &unhexes(&f["append_siblings"]),
            &bits(&f["append_bits"]),
            &key,
            &sig,
        ),
        "record" => verify_record(
            &cp,
            &unhex32(&f["record_leaf"]),
            &unhexes(&f["record_siblings"]),
            &bits(&f["record_bits"]),
            f["record_index"].as_u64().unwrap(),
            &key,
            &sig,
        ),
        _ => unreachable!(),
    };
    r.map_err(|e| e.code())
}

fn main() {
    let raw = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[1; 32], &[2; 32], &[3; 32],
    );
    let key = SlhDsaSigningKey::from_bytes(raw.to_bytes().as_slice()).unwrap();
    let public_key: [u8; 64] = key.public_key_bytes().try_into().unwrap();

    let ls = leaves(5);
    let prior_root = compute_root(&ls[..4]).unwrap();
    let (snapshot_root, append_sibs, append_bits) = compute_path(&ls, 4).unwrap();
    let (_, record_sibs, record_bits) = compute_path(&ls, 1).unwrap();
    let cp = CheckpointV6 {
        shard_id: "files".to_owned(),
        snapshot_root,
        size: 5,
        signed_at_unix: 1_765_000_000,
        prior_root,
        blake3_smt_root: h("blake3-smt-subtree-root"),
    };
    let sig = sign_checkpoint(&key, &cp, &[4; 32]).unwrap();
    assert_eq!(sig.key_id, checkpoint_pq_key_id(&public_key));
    let d = cp.digests();

    let base: Map<String, Value> = json!({
        "shard_id": cp.shard_id,
        "snapshot_root": hx(&cp.snapshot_root),
        "size": cp.size,
        "signed_at_unix": cp.signed_at_unix,
        "prior_root": hx(&cp.prior_root),
        "blake3_smt_root": hx(&cp.blake3_smt_root),
        "key_id": hx(&sig.key_id),
        "signature": hx(&sig.signature),
        "trusted_public_key": hx(&public_key),
        "append_leaf": hx(&ls[4]),
        "append_siblings": append_sibs.iter().map(|s| hx(s)).collect::<Vec<_>>(),
        "append_bits": append_bits,
        "record_leaf": hx(&ls[1]),
        "record_siblings": record_sibs.iter().map(|s| hx(s)).collect::<Vec<_>>(),
        "record_bits": record_bits,
        "record_index": 1,
    })
    .as_object()
    .unwrap()
    .clone();

    let set = |f: &str, v: Value| json!({ "set": f, "value": v });
    let flip = |f: &str, i: usize| json!({ "flip": f, "byte": i });
    let cases: Vec<(&str, &str, Vec<Value>, Option<&str>)> = vec![
        ("checkpoint", "valid checkpoint", vec![], None),
        ("record", "valid record at index 1", vec![], None),
        (
            "checkpoint",
            "size 0",
            vec![set("size", json!(0))],
            Some("empty_checkpoint"),
        ),
        (
            "checkpoint",
            "snapshot root changed",
            vec![flip("snapshot_root", 0)],
            Some("append:root_mismatch"),
        ),
        (
            "checkpoint",
            "prior root changed",
            vec![flip("prior_root", 31)],
            Some("append:prior_root_mismatch"),
        ),
        (
            "checkpoint",
            "size 6 with a size-5 append path",
            vec![set("size", json!(6))],
            Some("append:index_mismatch"),
        ),
        (
            "checkpoint",
            "shard changed",
            vec![set("shard_id", json!("filez"))],
            Some("signature:invalid_signature"),
        ),
        (
            "checkpoint",
            "signing time changed",
            vec![set("signed_at_unix", json!(1_765_000_001u64))],
            Some("signature:invalid_signature"),
        ),
        (
            "checkpoint",
            "SMT root changed",
            vec![flip("blake3_smt_root", 0)],
            Some("signature:invalid_signature"),
        ),
        (
            "checkpoint",
            "signature byte flipped",
            vec![flip("signature", 100)],
            Some("signature:invalid_signature"),
        ),
        (
            "checkpoint",
            "signature truncated",
            vec![json!({ "truncate": "signature", "bytes": 29791 })],
            Some("signature:malformed_signature"),
        ),
        (
            "checkpoint",
            "key ID changed",
            vec![flip("key_id", 0)],
            Some("signature:key_id_mismatch"),
        ),
        (
            "checkpoint",
            "verifier pins another key",
            vec![flip("trusted_public_key", 0)],
            Some("signature:key_id_mismatch"),
        ),
        (
            "checkpoint",
            "pinned key is 63 bytes",
            vec![json!({ "truncate": "trusted_public_key", "bytes": 63 })],
            Some("signature:malformed_public_key"),
        ),
        (
            "record",
            "claimed index 2, path for 1",
            vec![set("record_index", json!(2))],
            Some("record:index_mismatch"),
        ),
        (
            "record",
            "another record's leaf",
            vec![set("record_leaf", json!(hx(&ls[2])))],
            Some("record:root_mismatch"),
        ),
        (
            "record",
            "index beyond the signed size",
            vec![set("size", json!(1))],
            Some("record:index_out_of_range"),
        ),
        (
            "record",
            "signing time changed",
            vec![set("signed_at_unix", json!(1_765_000_001u64))],
            Some("signature:invalid_signature"),
        ),
    ];
    let cases: Vec<Value> = cases
        .into_iter()
        .map(|(kind, note, mutations, expect)| {
            let got = run(kind, &apply(&base, &mutations));
            assert_eq!(got.err().as_deref(), expect, "{note}");
            json!({ "kind": kind, "note": note, "mutations": mutations,
                    "expect_valid": expect.is_none(), "expect_error": expect })
        })
        .collect();

    let fixture = json!({
        "description": "ADR-0048 step 4 checkpoint (bundle v6): BLAKE3 snapshot tree, one SLH-DSA-SHA2-256s signature over OLY:CHECKPOINT:PQ:V1(suite, key_id, statement, transition, smt_root). Rebuild the three digests from `base`, check the pq message, then run every case: apply its mutations to `base` and verify as a checkpoint (append path) or a record (record path). A negative must fail with exactly its expect_error code; tree checks come before the signature.",
        "generator": "cargo run -p olympus-crypto --example gen_checkpoint_v6_vectors --features snapshot-tree,slh-dsa",
        "suite": CHECKPOINT_PQ_SUITE,
        "domains": {
            "transition": String::from_utf8_lossy(TRANSITION_DOMAIN_V2),
            "smt_root": String::from_utf8_lossy(SMT_ROOT_DOMAIN_V2),
        },
        "digests": {
            "statement": hx(&d.statement),
            "transition": hx(&d.transition),
            "smt_root": hx(&d.smt_root),
            "pq_message": hx(&checkpoint_pq_message(CHECKPOINT_PQ_SUITE, &sig.key_id, &d.statement, &d.transition, &d.smt_root)),
            "anchor_hash": hx(&anchor_hash(&cp, &sig)),
        },
        "base": base,
        "cases": cases,
    });
    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/checkpoint_v6_vectors.json");
    fs::write(
        &out,
        format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap()),
    )
    .unwrap();
    eprintln!("wrote {}", out.display());
}
