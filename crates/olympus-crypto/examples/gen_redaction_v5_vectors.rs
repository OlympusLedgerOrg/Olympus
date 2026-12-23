// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Regenerate `verifiers/test_vectors/redaction_v5_pq_vectors.json`
//! (ADR-0048 step 5):
//!
//! ```text
//! cargo run --release -p olympus-crypto --features redaction-v5 \
//!     --example gen_redaction_v5_vectors > verifiers/test_vectors/redaction_v5_pq_vectors.json
//! ```
//!
//! The issuer key comes from fixed FIPS 205 seeds and the signature from a
//! fixed hedging randomizer, so the output is byte-identical on every run.

use olympus_crypto::length_prefixed;
use olympus_crypto::redaction_v4::{
    fold_root, leaf_for_segment, table_hash_v4, BlindingScope, RedactionTableEntryV4,
};
use olympus_crypto::redaction_v5::{
    redaction_pq_digest, redaction_pq_key_id, sign_redaction_v5, signing_message_v5,
    RedactionPqPublicKey, REDACTION_BUNDLE_V5_PREFIX, REDACTION_PQ_DOMAIN_V1,
    REDACTION_PQ_KEY_DOMAIN_V1, REDACTION_PQ_SUITE,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use serde_json::json;

const ISSUER_SEED: u8 = 9;
const FORMAT: &str = "text-line";
const RECIPIENT_ID: &str = "recipient-7";

fn main() {
    let issuer = SlhDsaSigningKey::from_seeds(
        &[ISSUER_SEED; 32],
        &[ISSUER_SEED + 1; 32],
        &[ISSUER_SEED + 2; 32],
    );
    let public: RedactionPqPublicKey = issuer.public_key_bytes().try_into().expect("64 bytes");
    let key_id = redaction_pq_key_id(&public);
    assert_eq!(
        key_id,
        *blake3::hash(&[REDACTION_PQ_KEY_DOMAIN_V1, &public].concat()).as_bytes()
    );

    // A three-line document with the middle line redacted.
    let content_hash = *blake3::hash(b"olympus redaction_v5 example document").as_bytes();
    let blind_secret = [0x21; 32];
    let scope = BlindingScope {
        format_tag: FORMAT,
        shard_id: "files",
        content_hash: &content_hash,
    };
    let lines: [&[u8]; 3] = [b"Dear Ms. Example,", b"Account 0000-0000", b"Regards"];
    let leaves: Vec<[u8; 32]> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| leaf_for_segment(i as u32, line, &blind_secret, &scope))
        .collect();
    let root = fold_root(&leaves).expect("2..=65536 segments");
    let original_root_hex = hex::encode(root);

    let blindings: Vec<String> = (0..lines.len() as u32)
        .map(|i| {
            hex::encode(*olympus_crypto::redaction_v4::derive_blinding(
                &blind_secret,
                &scope,
                i,
            ))
        })
        .collect();
    let mut offset = 0u64;
    let mut values = Vec::new();
    let mut spans = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let redacted = i == 1;
        values.push(if redacted {
            hex::encode(leaves[i])
        } else {
            blindings[i].clone()
        });
        spans.push((redacted, offset, line.len() as u64));
        offset += line.len() as u64 + 1;
    }
    let rows: Vec<RedactionTableEntryV4> = spans
        .iter()
        .enumerate()
        .map(|(i, (redacted, off, len))| RedactionTableEntryV4 {
            segment_id: i as u32,
            redacted: *redacted,
            artifact_offset: *off,
            artifact_length: *len,
            label: b"",
            value_hex: &values[i],
        })
        .collect();
    let table_hash = table_hash_v4(&rows);

    let segment_count = lines.len() as u32;
    let payload = signing_message_v5(
        &original_root_hex,
        FORMAT,
        segment_count,
        RECIPIENT_ID,
        &table_hash,
    );
    let expected_payload = [
        REDACTION_BUNDLE_V5_PREFIX,
        &length_prefixed(original_root_hex.as_bytes()),
        &length_prefixed(FORMAT.as_bytes()),
        &segment_count.to_be_bytes(),
        &length_prefixed(RECIPIENT_ID.as_bytes()),
        &table_hash,
    ]
    .concat();
    assert_eq!(payload, expected_payload);

    let digest_preimage = [
        REDACTION_PQ_DOMAIN_V1,
        &length_prefixed(&key_id),
        blake3::hash(&payload).as_bytes(),
    ]
    .concat();
    let digest = redaction_pq_digest(&key_id, &payload);
    assert_eq!(*blake3::hash(&digest_preimage).as_bytes(), digest);

    let randomizer = [0x5a; 32];
    let signed = sign_redaction_v5(&issuer, &payload, &randomizer).expect("sign");
    assert_eq!(signed.key_id, key_id);

    let vector = json!({
        "description": "ADR-0048 step 5 V5 redaction bundle payload and its SLH-DSA-SHA2-256s \
            issuer signature. The key uses FIPS 205 slh_keygen_internal(seed, seed + 1, seed + 2) \
            with each byte repeated 32 times; the signature is hedged with randomizer_hex. \
            Regenerate with `cargo run --release -p olympus-crypto --features redaction-v5 \
            --example gen_redaction_v5_vectors`.",
        "suite": REDACTION_PQ_SUITE,
        "context": String::from_utf8_lossy(REDACTION_PQ_DOMAIN_V1),
        "issuer_seed": ISSUER_SEED,
        "issuer_public_key_hex": hex::encode(public),
        "issuer_key_id_hex": hex::encode(key_id),
        "original_root_hex": original_root_hex,
        "format": FORMAT,
        "segment_count": segment_count,
        "recipient_id": RECIPIENT_ID,
        "table_hash_hex": hex::encode(table_hash),
        "payload_hex": hex::encode(&payload),
        "digest_preimage_hex": hex::encode(&digest_preimage),
        "digest_hex": hex::encode(digest),
        "randomizer_hex": hex::encode(randomizer),
        "signature_hex": hex::encode(&signed.signature),
    });
    println!("{}", serde_json::to_string_pretty(&vector).expect("json"));
}
