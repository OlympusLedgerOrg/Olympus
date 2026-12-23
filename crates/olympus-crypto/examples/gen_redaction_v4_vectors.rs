// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/redaction_v4_vectors.json`, the shared
//! fixture for the ADR-0048 step 7 BLAKE3 redaction commitment and V4 bundle
//! encoders (`olympus_crypto::redaction_v4`).
//!
//! Run: `cargo run -p olympus-crypto --example gen_redaction_v4_vectors --features redaction-v4`
//!
//! It pins segment openings (content, blinding, commitment, leaf), the
//! variable-depth fold with its zero padding and count-bound root, the
//! leaf sets that must not reproduce another count's root, and whole bundles
//! with revealed
//! and hidden segments down to the signed payload and nullifier. Inputs derive
//! from fixed labels, so two runs write an identical file. The bundle
//! signature is not pinned here: it belongs to the signing suite, not the
//! commitment.

use std::fs;
use std::path::PathBuf;

use olympus_crypto::redaction_v4::{
    commitment, content_digest, derive_blinding, fold_root, leaf, leaf_for_segment, node,
    redaction_nullifier, signing_message_v4, table_hash_v4, tree_depth, BlindingScope, Hash32,
    RedactionTableEntryV4, MAX_REDACTION_SEGMENTS, MIN_REDACTION_SEGMENTS, PAD_LEAF,
    REDACTION_BUNDLE_V4_PREFIX, REDACTION_NULLIFIER_V1_PREFIX, REDACTION_TABLE_V4_PREFIX,
    REDACT_BLIND_CONTEXT, REDACT_COMMIT_DOMAIN, REDACT_CONTENT_DOMAIN, REDACT_LEAF_DOMAIN,
    REDACT_NODE_DOMAIN, REDACT_ROOT_DOMAIN,
};
use serde_json::{json, Value};

/// Fixture deployment secret and document content hash. Not real keys.
const BLIND_SECRET: [u8; 32] = [0x5a; 32];
const CONTENT_HASH: [u8; 32] = [0x11; 32];
const RECIPIENT_ID: &str = "12345";
const FORMAT: &str = "text-line";
const SHARD_ID: &str = "files";
/// The blinding scope every fixture segment is committed under.
const SCOPE: BlindingScope<'static> = BlindingScope {
    format_tag: FORMAT,
    shard_id: SHARD_ID,
    content_hash: &CONTENT_HASH,
};

/// `len` deterministic bytes: BLAKE3's extendable output over `label`.
fn bytes(label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new()
        .update(label.as_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

fn text(domain: &[u8]) -> String {
    String::from_utf8(domain.to_vec()).unwrap()
}

fn opening(segment_id: u32, body: &[u8]) -> Value {
    let content = content_digest(segment_id, body);
    let blinding = derive_blinding(&BLIND_SECRET, &SCOPE, segment_id);
    let c = commitment(&content, &blinding);
    let l = leaf(&c);
    assert_eq!(l, leaf_for_segment(segment_id, body, &BLIND_SECRET, &SCOPE));
    json!({
        "segment_id": segment_id,
        "bytes_hex": hex::encode(body),
        "content": hex::encode(content),
        "blinding": hex::encode(*blinding),
        "commitment": hex::encode(c),
        "leaf": hex::encode(l),
    })
}

fn fold_case(n: usize) -> Value {
    let leaves = fold_leaves(n);
    json!({
        "n": n,
        "depth": tree_depth(n),
        "leaves": leaves.iter().map(hex::encode).collect::<Vec<_>>(),
        "root": hex::encode(fold_root(&leaves).unwrap()),
    })
}

fn fold_leaves(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| {
            let mut l = [0u8; 32];
            l.copy_from_slice(&bytes(&format!("fold-leaf-{i}"), 32));
            l
        })
        .collect()
}

/// C1-P3-4: leaf sets that folded to another segment count's root before the
/// root bound the count. A verifier must not match them to `anchored_root`.
fn count_forgeries() -> Vec<Value> {
    let three = fold_leaves(3);
    let mut padded = three.clone();
    padded.push(PAD_LEAF);
    let four = fold_leaves(4);
    let parents = vec![node(&four[0], &four[1]), node(&four[2], &four[3])];
    [
        (
            "a zero pad leaf posing as a 4th hidden segment of a 3-segment root",
            three,
            padded,
        ),
        (
            "two parent nodes posing as a 2-segment document under a 4-segment root",
            four,
            parents,
        ),
    ]
    .into_iter()
    .map(|(note, genuine, forged)| {
        json!({
            "note": note,
            "anchored_root": hex::encode(fold_root(&genuine).unwrap()),
            "leaves": forged.iter().map(hex::encode).collect::<Vec<_>>(),
            "expect": "root_mismatch",
        })
    })
    .collect()
}

/// A five-segment document; `hidden` lists the segment positions to redact.
fn bundle(note: &str, hidden: &[usize]) -> Value {
    let ids = [0u32, 1, 2, 7, 9];
    let bodies: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| bytes(&format!("segment-{id}"), 3 + *id as usize))
        .collect();
    let leaves: Vec<Hash32> = ids
        .iter()
        .zip(&bodies)
        .map(|(id, b)| leaf_for_segment(*id, b, &BLIND_SECRET, &SCOPE))
        .collect();
    let root = fold_root(&leaves).unwrap();
    let root_hex = hex::encode(root);

    let mut offset = 0u64;
    let mut rows = Vec::new();
    let mut values = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let redacted = hidden.contains(&i);
        let len = if redacted { 0 } else { bodies[i].len() as u64 };
        let value = if redacted {
            hex::encode(leaves[i])
        } else {
            hex::encode(*derive_blinding(&BLIND_SECRET, &SCOPE, *id))
        };
        rows.push((*id, redacted, offset, len));
        values.push(value);
        offset += len;
    }
    let entries: Vec<RedactionTableEntryV4> = rows
        .iter()
        .zip(&values)
        .map(
            |(&(segment_id, redacted, artifact_offset, artifact_length), v)| {
                RedactionTableEntryV4 {
                    segment_id,
                    redacted,
                    artifact_offset,
                    artifact_length,
                    label: b"",
                    value_hex: v,
                }
            },
        )
        .collect();
    let table = table_hash_v4(&entries);
    let message = signing_message_v4(&root_hex, FORMAT, ids.len() as u32, RECIPIENT_ID, &table);

    let segments: Vec<Value> = rows
        .iter()
        .zip(&values)
        .enumerate()
        .map(|(i, (&(segment_id, redacted, off, len), v))| {
            let mut s = json!({
                "segment_id": segment_id,
                "redacted": redacted,
                "artifact_offset": off,
                "artifact_length": len,
                "label": "",
            });
            if redacted {
                s["leaf"] = json!(v);
            } else {
                s["blinding"] = json!(v);
                s["bytes_hex"] = json!(hex::encode(&bodies[i]));
            }
            s
        })
        .collect();
    json!({
        "note": note,
        "format": FORMAT,
        "recipient_id": RECIPIENT_ID,
        "original_root": root_hex,
        "segments": segments,
        "table_hash": hex::encode(table),
        "signing_message_hex": hex::encode(message),
        "nullifier": hex::encode(redaction_nullifier(&root, &table, RECIPIENT_ID)),
    })
}

fn main() {
    let openings: Vec<Value> = [
        (0u32, b"".to_vec()),
        (1, b"hello".to_vec()),
        (7, bytes("opening-7", 64)),
        (65_535, bytes("opening-65535", 1)),
        (u32::MAX, bytes("opening-max", 33)),
    ]
    .iter()
    .map(|(id, b)| opening(*id, b))
    .collect();

    let mut tampered = bundle("tampered: segment 0 bytes changed after signing", &[1, 3]);
    let bytes0 = tampered["segments"][0]["bytes_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut flipped = hex::decode(bytes0).unwrap();
    flipped[0] ^= 1;
    tampered["segments"][0]["bytes_hex"] = json!(hex::encode(flipped));
    tampered["expect"] = json!("root_mismatch");

    let mut wrong_blinding = bundle("tampered: segment 2 blinding changed", &[1, 3]);
    wrong_blinding["segments"][2]["blinding"] = json!(hex::encode([0u8; 32]));
    wrong_blinding["expect"] = json!("root_mismatch");

    let folds: Vec<Value> = [2usize, 3, 4, 5, 8, 9]
        .iter()
        .map(|n| fold_case(*n))
        .collect();

    let out = json!({
        "description": "ADR-0048 step 7 BLAKE3 redaction commitment and V4 bundle encoders \
                        (olympus_crypto::redaction_v4). content = BLAKE3(content_domain || lp(u32be(segment_id)) || lp(bytes)); \
                        blinding = BLAKE3.keyed(BLAKE3.derive_key(blind_context, blind_secret), lp(blinding_format) || lp(shard_id) || lp(content_hash) || lp(u32be(segment_id))); \
                        C = BLAKE3(commit_domain || lp(content) || lp(blinding)); leaf = BLAKE3(leaf_domain || C); \
                        node = BLAKE3(node_domain || left || right). The fold pads to 2^ceil(log2 N) with 32 zero bytes, \
                        2 <= N <= 65536, and root = BLAKE3(root_domain || u32be(N) || top node). \
                        count_forgeries are leaf sets that must not fold to their anchored_root. A revealed row carries bytes and blinding, a hidden row its leaf; \
                        a verifier recomputes every revealed leaf and folds to original_root. \
                        table_hash = BLAKE3(table_domain || per row u32be(id) || u8(redacted) || u64be(offset) || u64be(length) || lp(label) || lp(value_hex)), \
                        where value_hex is the blinding (revealed) or leaf (hidden). \
                        signing_message = bundle_domain || lp(original_root_hex) || lp(format) || u32be(count) || lp(recipient_id) || table_hash. \
                        nullifier = BLAKE3(nullifier_domain || root || table_hash || lp(recipient_id)). lp is a u32be length prefix.",
        "generator": "cargo run -p olympus-crypto --example gen_redaction_v4_vectors --features redaction-v4",
        "domains": {
            "content": text(REDACT_CONTENT_DOMAIN),
            "blind_context": REDACT_BLIND_CONTEXT,
            "commit": text(REDACT_COMMIT_DOMAIN),
            "leaf": text(REDACT_LEAF_DOMAIN),
            "node": text(REDACT_NODE_DOMAIN),
            "root": text(REDACT_ROOT_DOMAIN),
            "table": text(REDACTION_TABLE_V4_PREFIX),
            "bundle": text(REDACTION_BUNDLE_V4_PREFIX),
            "nullifier": text(REDACTION_NULLIFIER_V1_PREFIX),
        },
        "min_segments": MIN_REDACTION_SEGMENTS,
        "max_segments": MAX_REDACTION_SEGMENTS,
        "blind_secret": hex::encode(BLIND_SECRET),
        "content_hash": hex::encode(CONTENT_HASH),
        "blinding_format": FORMAT,
        "shard_id": SHARD_ID,
        "openings": openings,
        "folds": folds,
        "count_forgeries": count_forgeries(),
        "bundles": [
            bundle("segments 1 and 3 hidden", &[1, 3]),
            bundle("every segment hidden", &[0, 1, 2, 3, 4]),
            bundle("every segment revealed", &[]),
        ],
        "negative_bundles": [tampered, wrong_blinding],
    });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/redaction_v4_vectors.json");
    fs::write(&path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    println!("wrote {}", path.display());
}
