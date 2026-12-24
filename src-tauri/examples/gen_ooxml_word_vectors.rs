// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Golden vectors for Office word segmentation
//! (`docs/rfcs/0000-ooxml-word-partition.md`).
//!
//! ```text
//! cargo run -p olympus-desktop --features ooxml-word-segmenter --example gen_ooxml_word_vectors
//!   → verifiers/test_vectors/ooxml_word_v4_vectors.json
//! ```
//!
//! Like `gen_xml_word_vectors`, this drives the shipping producer's transform and
//! signs with the historical V4 key, because
//! `olympus-crypto`'s `gen_redaction_v5_bundle_vectors` re-signs the first case for
//! V5. Each negative names the reason all three verifiers must give.

use std::collections::HashSet;

use ed25519_dalek::SigningKey;
use olympus_crypto::container::ooxml::write_canonical_stored_zip;
use olympus_tauri_lib::api::redaction::{bundle_v4, redact::build_redaction_artifact};
use olympus_tauri_lib::zk::segment::ooxml_word::OoxmlWordSegmenter;
use olympus_tauri_lib::zk::segment::ooxml_word_text::describe_segments;
use olympus_tauri_lib::zk::segment::{BlindInput, SegmentManifest, Segmenter};
use serde_json::{json, Value};

/// Test-only values, shared with `gen_xml_word_vectors`.
const SECRET: [u8; 32] = [0x5a; 32];
const ED25519_SEED: [u8; 32] = [0x37; 32];
const RECIPIENT: &str = "424242";

const CONTENT_TYPES: &str = "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>";

fn root_rels(main: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"{main}\"/></Relationships>"
    )
}

fn package(main: &str, parts: &[(&str, &str)]) -> Vec<u8> {
    let mut all = vec![
        ("[Content_Types].xml".to_owned(), CONTENT_TYPES.into()),
        ("_rels/.rels".to_owned(), root_rels(main).into_bytes()),
    ];
    all.extend(
        parts
            .iter()
            .map(|(name, text)| ((*name).to_owned(), text.as_bytes().to_vec())),
    );
    all.sort();
    write_canonical_stored_zip(&all).expect("fixture package")
}

/// Name, original package, and the text of everything to hide.
fn cases() -> Vec<(&'static str, Vec<u8>, &'static [&'static str])> {
    let document = "\u{feff}<?xml version=\"1.0\"?><w:document><w:body><w:p a=\"> no tag\"><w:r><w:t xml:space=\"preserve\">Pay Jos\u{e9}&amp;Co Sm</w:t></w:r><!-- note --><w:r><w:t>ith now</w:t></w:r></w:p></w:body></w:document>";
    let sheet = "<worksheet><sheetData><row><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\"><v>50000</v></c><c r=\"C1\"><f>A2*2</f><v>6</v></c></row></sheetData></worksheet>";
    vec![
        (
            "document_words_and_picture",
            package(
                "word/document.xml",
                &[
                    ("word/document.xml", document),
                    ("word/media/b.png", "picture two"),
                    ("word/media/a.png", "picture one"),
                    ("word/empty.XML", "<e/>"),
                ],
            ),
            &["Smith", "word/media/a.png"],
        ),
        (
            "workbook_text_and_number",
            package(
                "xl/workbook.xml",
                &[
                    ("xl/workbook.xml", "<workbook/>"),
                    ("xl/worksheets/sheet1.xml", sheet),
                    ("xl/sharedStrings.xml", "<sst><si><t>Smith</t></si></sst>"),
                ],
            ),
            &["Smith", "50000"],
        ),
        (
            "document_with_character_counts",
            package(
                "word/document.xml",
                &[
                    (
                        "word/document.xml",
                        "<w:document><w:body><w:p><w:r><w:t>Pay Smith now</w:t></w:r></w:p></w:body></w:document>",
                    ),
                    (
                        "docProps/app.xml",
                        "<Properties><Characters>11</Characters><CharactersWithSpaces>13</CharactersWithSpaces></Properties>",
                    ),
                ],
            ),
            &["Smith", "11", "13"],
        ),
    ]
}

fn build_bundle(doc: &[u8], manifest: &SegmentManifest, hidden: &HashSet<u32>) -> Value {
    let (artifact, segments) =
        build_redaction_artifact(doc, manifest, hidden, &SECRET).expect("artifact");
    let bundle = bundle_v4::assemble_and_sign(
        &manifest.original_root_hex,
        manifest.format.as_tag(),
        RECIPIENT,
        segments,
        &ED25519_SEED,
    )
    .expect("sign the V4 fixture");
    let mut value = serde_json::to_value(&bundle).expect("serialize");
    value["artifact_hex"] = hex::encode(artifact).into();
    value
}

/// `bundle` with one part of its artifact edited and the package rebuilt, so that
/// only the commitment can tell.
fn edit_part(bundle: &Value, name: &str, from: &str, to: &str) -> Value {
    let artifact = hex::decode(bundle["artifact_hex"].as_str().expect("hex")).expect("hex");
    let mut parts = Vec::new();
    for row in bundle["segments"].as_array().expect("segments") {
        let Some(label) = row["label"].as_str() else {
            continue;
        };
        let start = row["artifact_offset"].as_u64().expect("offset") as usize;
        let length = row["artifact_length"].as_u64().expect("length") as usize;
        let mut payload = artifact[start..start + length].to_vec();
        if label == name {
            let text = String::from_utf8(payload).expect("text part");
            assert!(text.contains(from), "{from} is in {name}");
            payload = text.replacen(from, to, 1).into_bytes();
        }
        parts.push((label.to_owned(), payload));
    }
    let mut edited = bundle.clone();
    edited["artifact_hex"] =
        hex::encode(write_canonical_stored_zip(&parts).expect("rebuild")).into();
    edited
}

/// `bundle` with the revealed part `name` marked hidden, under its true leaf.
fn hide_part(bundle: &Value, manifest: &SegmentManifest, name: &str) -> Value {
    let mut edited = bundle.clone();
    let at = manifest
        .segments
        .iter()
        .position(|segment| segment.label.as_deref() == Some(name))
        .expect("part");
    let row = edited["segments"][at].as_object_mut().expect("row");
    row.insert("redacted".into(), true.into());
    row.insert(
        "leaf_hex".into(),
        manifest.segments[at].leaf_hex.clone().into(),
    );
    row.remove("blinding_hex");
    edited
}

fn main() {
    let mut cases_json = Vec::new();
    let mut negatives = Vec::new();
    for (name, doc, hide) in cases() {
        let manifest = OoxmlWordSegmenter
            .extract(
                &doc,
                BlindInput {
                    secret: &SECRET,
                    shard_id: "files",
                },
            )
            .expect("fixture segments");
        let hidden: HashSet<u32> = describe_segments(&doc)
            .expect("describe")
            .iter()
            .filter(|row| row.redactable && row.text.as_deref().is_some_and(|t| hide.contains(&t)))
            .map(|row| row.segment_id)
            .collect();
        let bundle = build_bundle(&doc, &manifest, &hidden);
        if negatives.is_empty() {
            let part = "word/document.xml";
            let mut labelled = bundle.clone();
            labelled["segments"][0]["label"] = part.into();
            let mut add = |name: &str, reason: &str, bundle: Value| {
                negatives.push(json!({ "name": name, "reason": reason, "bundle": bundle }));
            };
            add(
                "tampered_markup",
                "fold != original_root",
                edit_part(&bundle, part, "w:body", "w:bodx"),
            );
            add(
                "tampered_word",
                "fold != original_root",
                edit_part(&bundle, part, "Pay", "Pal"),
            );
            add(
                "word_not_destroyed",
                "redacted ooxml word bytes not destroyed",
                edit_part(&bundle, part, "REDACTED", "Smithers"),
            );
            add(
                "xml_part_hidden",
                "structural ooxml part was redacted",
                hide_part(&bundle, &manifest, part),
            );
            add(
                "picture_not_destroyed",
                "redacted ooxml bytes not destroyed",
                hide_part(&bundle, &manifest, "word/media/b.png"),
            );
            add(
                "word_with_label",
                "bundle label != artifact-derived label",
                labelled,
            );
            add(
                "word_added",
                "artifact segment count mismatch",
                edit_part(&bundle, part, "now", "n w"),
            );
        }
        cases_json
            .push(json!({ "name": name, "original_hex": hex::encode(&doc), "bundle": bundle }));
    }

    let issuer = SigningKey::from_bytes(&ED25519_SEED).verifying_key();
    let out = json!({
        "format": "ooxml-word",
        "issuer_ed25519_pubkey_hex": hex::encode(issuer.to_bytes()),
        "version": 4,
        "cases": cases_json,
        "negatives": negatives,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../verifiers/test_vectors/ooxml_word_v4_vectors.json"
    );
    let text = serde_json::to_string_pretty(&out).expect("serialize");
    std::fs::write(path, text + "\n").expect("write vectors");
    println!("wrote {path}");
}
