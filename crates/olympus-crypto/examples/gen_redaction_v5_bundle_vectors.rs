// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Regenerate `verifiers/test_vectors/redaction_v5_bundle_vectors.json`
//! (ADR-0048 step 5):
//!
//! ```text
//! cargo run --release -p olympus-crypto --features redaction-v5 \
//!     --example gen_redaction_v5_bundle_vectors \
//!     > verifiers/test_vectors/redaction_v5_bundle_vectors.json
//! ```
//!
//! A V5 bundle keeps V4's segment table, table hash and nullifier, so each
//! V5 vector re-signs a producer-generated V4 bundle (with its redacted
//! artifact) under the V5 payload domain: the pdf-textrun and xml-word
//! fixtures, then the four formats in `redaction_formats_v4_vectors.json`. The issuer key and the hedging
//! randomizer are fixed, so the output is byte-identical on every run.

use olympus_crypto::redaction_v4::{table_hash_v4, RedactionTableEntryV4};
use olympus_crypto::redaction_v5::{
    redaction_pq_key_id, sign_redaction_v5, signing_message_v5, RedactionPqPublicKey,
    REDACTION_PQ_SUITE,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use serde_json::{json, Value};

const ISSUER_SEED: u8 = 9;
const RANDOMIZER: [u8; 32] = [0x5a; 32];

const TEXTRUN_V4: &str =
    include_str!("../../../verifiers/test_vectors/redaction_textrun_v4_vectors.json");
const XML_WORD_V4: &str = include_str!("../../../verifiers/test_vectors/xml_word_v4_vectors.json");
const OOXML_WORD_V4: &str =
    include_str!("../../../verifiers/test_vectors/ooxml_word_v4_vectors.json");
const FORMATS_V4: &str =
    include_str!("../../../verifiers/test_vectors/redaction_formats_v4_vectors.json");

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

/// Re-sign one V4 bundle as V5: same fields, `"version": 5`, and an
/// `slh_dsa` block in place of `signature_hex`.
fn to_v5(v4: &Value, issuer: &SlhDsaSigningKey) -> Value {
    assert_eq!(v4["version"], 4);
    let segments = v4["segments"].as_array().expect("segments");
    let rows: Vec<RedactionTableEntryV4> = segments
        .iter()
        .map(|s| {
            let redacted = s["redacted"].as_bool().expect("redacted");
            RedactionTableEntryV4 {
                segment_id: s["segment_id"].as_u64().expect("segment_id") as u32,
                redacted,
                artifact_offset: s["artifact_offset"].as_u64().expect("offset"),
                artifact_length: s["artifact_length"].as_u64().expect("length"),
                label: s
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes(),
                value_hex: str_field(s, if redacted { "leaf_hex" } else { "blinding_hex" }),
            }
        })
        .collect();
    let table_hash = table_hash_v4(&rows);
    let segment_count = v4["segment_count"].as_u64().expect("segment_count") as u32;
    let payload = signing_message_v5(
        str_field(v4, "original_root"),
        str_field(v4, "format"),
        segment_count,
        str_field(v4, "recipient_id"),
        &table_hash,
    );
    let signed = sign_redaction_v5(issuer, &payload, &RANDOMIZER).expect("sign");

    let mut v5 = v4.as_object().expect("bundle object").clone();
    v5.remove("signature_hex");
    v5.insert("version".into(), json!(5));
    v5.insert(
        "slh_dsa".into(),
        json!({
            "suite": REDACTION_PQ_SUITE,
            "key_id_hex": hex::encode(signed.key_id),
            "signature_hex": hex::encode(&signed.signature),
        }),
    );
    json!({
        "table_hash_hex": hex::encode(table_hash),
        "payload_hex": hex::encode(&payload),
        "bundle": Value::Object(v5),
    })
}

fn main() {
    let issuer = SlhDsaSigningKey::from_seeds(
        &[ISSUER_SEED; 32],
        &[ISSUER_SEED + 1; 32],
        &[ISSUER_SEED + 2; 32],
    );
    let public: RedactionPqPublicKey = issuer.public_key_bytes().try_into().expect("64 bytes");

    let textrun: Value = serde_json::from_str(TEXTRUN_V4).expect("textrun vectors");
    let xml_word: Value = serde_json::from_str(XML_WORD_V4).expect("xml-word vectors");
    let mut cases = vec![json!({ "name": "pdf-textrun" })];
    cases[0].as_object_mut().unwrap().extend(
        to_v5(&textrun["bundle"], &issuer)
            .as_object()
            .unwrap()
            .clone(),
    );
    let mut xml = json!({ "name": "xml-word" });
    xml.as_object_mut().unwrap().extend(
        to_v5(&xml_word["cases"][0]["bundle"], &issuer)
            .as_object()
            .unwrap()
            .clone(),
    );
    cases.push(xml);
    // ADR-0048 step 8: text-line, pdf-object, pdf-xref-stream and ooxml-part,
    // appended after the first two so their indices stay put.
    let formats: Value = serde_json::from_str(FORMATS_V4).expect("format vectors");
    for c in formats["cases"].as_array().expect("format cases") {
        let mut case = json!({ "name": c["name"] });
        case.as_object_mut()
            .unwrap()
            .extend(to_v5(&c["bundle"], &issuer).as_object().unwrap().clone());
        cases.push(case);
    }
    let office: Value = serde_json::from_str(OOXML_WORD_V4).expect("ooxml-word vectors");
    let mut case = json!({ "name": "ooxml-word" });
    case.as_object_mut().unwrap().extend(
        to_v5(&office["cases"][0]["bundle"], &issuer)
            .as_object()
            .unwrap()
            .clone(),
    );
    cases.push(case);

    let vector = json!({
        "description": "ADR-0048 step 5 V5 redaction bundles: producer-generated V4 bundles \
            (redaction_textrun_v4_vectors.json, xml_word_v4_vectors.json case 0, then the \
            four cases of redaction_formats_v4_vectors.json, then ooxml_word_v4_vectors.json case 0) \
            re-signed \
            under the V5 payload domain with an SLH-DSA-SHA2-256s issuer key. The table hash \
            and nullifier are unchanged from V4. The key uses FIPS 205 \
            slh_keygen_internal(seed, seed + 1, seed + 2) with each byte repeated 32 times; \
            signatures are hedged with randomizer_hex. Regenerate with `cargo run --release \
            -p olympus-crypto --features redaction-v5 --example gen_redaction_v5_bundle_vectors`.",
        "suite": REDACTION_PQ_SUITE,
        "issuer_seed": ISSUER_SEED,
        "issuer_public_key_hex": hex::encode(public),
        "issuer_key_id_hex": hex::encode(redaction_pq_key_id(&public)),
        "randomizer_hex": hex::encode(RANDOMIZER),
        "cases": cases,
    });
    println!("{}", serde_json::to_string_pretty(&vector).expect("json"));
}
