// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Golden vectors for RFC-0002 XML word segmentation.
//!
//! ```text
//! cargo run -p olympus-desktop --features xml-segmenter --example gen_xml_word_vectors
//!   → verifiers/test_vectors/xml_word_v4_vectors.json
//! ```
//!
//! **V4 (ADR-0048 step 7).** These fixtures retain historical V4 signatures (BLAKE3
//! leaves, hex blindings, `:V4` table and payload), so this generator writes
//! them to their own file. The frozen V3 fixture `xml_word_vectors.json` was
//! deleted with the V3 verifier paths (ADR-0048 step 8).
//!
//! The point of this file is cross-language agreement, not the crypto: every
//! case pins the **tokenizer** spans (start, end), the skeleton preimage, and
//! the historical V4 bundle for a fixed blind secret and
//! issuer key. The Rust verifier, the JavaScript reference and the in-app
//! verifier must reproduce the same spans and the same root from the same bytes;
//! a tokenizer drift is otherwise invisible until an honest bundle fails to
//! verify.
//!
//! The bundles are generated here rather than in `olympus-crypto` because that
//! crate cannot import the `src-tauri` segmenter. They share the shipping producer's artifact transform; the
//! fixture signer retains V4 so the existing vectors remain reproducible.

use std::collections::HashSet;

use ed25519_dalek::SigningKey;
use olympus_tauri_lib::api::redaction::{bundle_v4, redact::build_redaction_artifact};
use olympus_tauri_lib::zk::segment::{xml_word, BlindInput, SegmentManifest, Segmenter};
use serde_json::{json, Value};

/// Fixed blind secret — test-only, never a production value.
const SECRET: [u8; 32] = [0x5a; 32];
/// The shard the fixture manifests are blinded for.
const SHARD_ID: &str = "files";
/// Fixed deterministic Ed25519 issuer seed — its verifying key is emitted so the
/// verifiers check signatures. NOT a production key.
const ED25519_SEED: [u8; 32] = [0x37; 32];
/// Canonical decimal recipient field element used by every bundle.
const RECIPIENT: &str = "424242";

const CASES: &[(&str, &str)] = &[
    (
        "simple_elements",
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<RelMonReport TimeGenerated=\"2026-12-05\">\n  <GraphData>\n    <Record label=\"a\">alpha beta</Record>\n  </GraphData>\n</RelMonReport>\n",
    ),
    (
        "mixed_content",
        "<r>lead <b>bold</b> tail</r>",
    ),
    (
        "attributes_are_not_words",
        "<r a=\"alpha beta\" b='gamma delta'>only</r>",
    ),
    (
        "comments_cdata_pi",
        "<?xml version=\"1.0\"?><r><!-- hidden comment --><![CDATA[cdata body]]><?target pi body?><v>value</v></r>",
    ),
    (
        "doctype_internal_subset",
        "<?xml version=\"1.0\"?><!DOCTYPE r [ <!ELEMENT r (#PCDATA)> ]><r>text</r>",
    ),
    (
        "entities_are_bytes",
        "<r>a&amp;b &#169; c</r>",
    ),
    (
        "quoted_angle_bracket",
        "<r a=\"> not a tag <\">one two</r>",
    ),
    (
        "text_before_and_after_children",
        "<r>before<a>x</a>after</r>",
    ),
    (
        "bom_before_declaration",
        "\u{feff}<?xml version=\"1.0\"?><r>one</r>",
    ),
    (
        "no_words_declaration_only",
        "<?xml version=\"1.0\"?><r><e/></r>",
    ),
    (
        "namespace_prefixes",
        "<x:r xmlns:x=\"urn:x\"><x:v>one</x:v><x:v>two</x:v></x:r>",
    ),
    (
        "doctype_quoted_subset_delimiter",
        "<?xml version=\"1.0\"?><!DOCTYPE r [ <!ENTITY x \"]>\"> ]><r>hide me</r>",
    ),
    (
        "nbsp_is_not_a_separator",
        "<r>a\u{00a0}b c</r>",
    ),
];

/// Build a historical V4 fixture using the shared artifact transform.
fn build_bundle(
    doc: &[u8],
    manifest: &SegmentManifest,
    redacted_ids: &[u32],
    recipient: &str,
) -> Value {
    let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
    let (artifact, segments) = build_redaction_artifact(doc, manifest, &redacted, &SECRET)
        .expect("build artifact and segment table");
    let bundle = bundle_v4::assemble_and_sign(
        &manifest.original_root_hex,
        manifest.format.as_tag(),
        recipient,
        segments,
        &ED25519_SEED,
    )
    .expect("sign the historical V4 fixture");
    let mut value = serde_json::to_value(&bundle).expect("serialize V4Bundle");
    // The vectors carry both the historical bundle and its artifact.
    value["artifact_hex"] = Value::String(hex::encode(artifact));
    value
}

/// Flip one byte inside a markup token. The artifact still parses, so only the
/// skeleton leaf can catch it — the property RFC-0002 step 2 exists to prove.
fn tamper_markup(mut bundle: Value) -> Value {
    let artifact_hex = bundle["artifact_hex"].as_str().expect("artifact hex");
    let mut artifact = hex::decode(artifact_hex).expect("valid artifact hex");
    const NEEDLE: &[u8] = b"version";
    let at = artifact
        .windows(NEEDLE.len())
        .position(|w| w == NEEDLE)
        .expect("every fixture declaration has a version pseudo-attribute")
        + 1;
    artifact[at] ^= 0x01;
    bundle["artifact_hex"] = Value::String(hex::encode(artifact));
    bundle
}

/// Mark the skeleton leaf redacted, using its real committed leaf. The bundle is
/// otherwise well-formed, so the verifier must refuse it for that reason alone.
fn skeleton_redacted(manifest: &SegmentManifest, mut bundle: Value) -> Value {
    let skeleton_leaf = manifest
        .segments
        .last()
        .expect("a manifest always has a skeleton")
        .leaf_hex
        .clone();
    let segments = bundle["segments"].as_array_mut().expect("segments array");
    let last = segments.last_mut().expect("skeleton row");
    last["redacted"] = Value::Bool(true);
    last["leaf_hex"] = Value::String(skeleton_leaf);
    last.as_object_mut()
        .expect("segment object")
        .remove("blinding_hex");
    bundle
}

fn main() {
    let sk = SigningKey::from_bytes(&ED25519_SEED);
    let issuer_pubkey_hex = hex::encode(sk.verifying_key().to_bytes());

    let mut cases = Vec::new();
    let mut first_manifest: Option<SegmentManifest> = None;
    let mut first_bundle: Option<Value> = None;

    for (name, doc) in CASES {
        let bytes = doc.as_bytes();
        let spans = xml_word::scan_word_spans(bytes);
        let (words, preimage_hex) = match spans.as_ref().ok() {
            Some(words) => (
                words
                    .iter()
                    .map(|&(s, e, _line)| {
                        json!({
                            "start": s,
                            "end": e,
                            "text": &doc[s..e],
                        })
                    })
                    .collect::<Vec<_>>(),
                Some(hex::encode(xml_word::skeleton_preimage(bytes, words))),
            ),
            None => (Vec::new(), None),
        };

        let manifest = xml_word::XmlWordSegmenter
            .extract(
                bytes,
                BlindInput {
                    secret: &SECRET,
                    shard_id: SHARD_ID,
                },
            )
            .ok();
        let manifest_json = manifest.as_ref().map(|m| {
            json!({
                "original_root": m.original_root_hex,
                "tree_depth": m.tree_depth,
                "max_leaves": m.max_leaves,
                "segments": m.segments.iter().map(|s| json!({
                    "segment_id": s.segment_id,
                    "label": s.label,
                    "byte_offset": s.byte_offset,
                    "byte_length": s.byte_length,
                    "leaf_hex": s.leaf_hex,
                })).collect::<Vec<_>>(),
            })
        });

        let bundle = manifest
            .as_ref()
            .map(|m| build_bundle(bytes, m, &[0u32], RECIPIENT));

        if first_manifest.is_none() {
            if let Some(m) = manifest.as_ref() {
                first_manifest = Some(m.clone());
                first_bundle = bundle.clone();
            }
        }

        cases.push(json!({
            "name": name,
            "doc": doc,
            "words": words,
            "skeleton_preimage_hex": preimage_hex,
            "manifest": manifest_json,
            "bundle": bundle,
        }));
    }

    let first_manifest = first_manifest.expect("at least one case must produce a manifest");
    let first_bundle = first_bundle.expect("first bundle");
    let negatives = json!({
        "tampered_markup_bundle": tamper_markup(first_bundle.clone()),
        "skeleton_redacted_bundle": skeleton_redacted(&first_manifest, first_bundle),
    });

    let out = json!({
        "format": "xml-word",
        "protocol": "RFC-0002",
        "redacted_token_hex": hex::encode(xml_word::REDACTED_XML_WORD),
        "blind_secret_hex": hex::encode(SECRET),
        "issuer_ed25519_pubkey_hex": issuer_pubkey_hex,
        "recipient_id": RECIPIENT,
        "version": 4,
        "cases": cases,
        "negatives": negatives,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../verifiers/test_vectors/xml_word_v4_vectors.json"
    );
    let text = serde_json::to_string_pretty(&out).expect("serialize");
    std::fs::write(path, text + "\n").expect("write xml_word_v4_vectors.json");
    println!("wrote {path}");
    println!("cases: {}", CASES.len());
}
