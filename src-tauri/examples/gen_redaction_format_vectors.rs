// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-language V4 redaction bundles for the four formats that had only V3
//! end-to-end fixtures: `text-line`, `pdf-object`, `pdf-xref-stream` and
//! `ooxml-part` (ADR-0048 step 8).
//!
//! ```text
//! cargo run -p olympus-desktop --no-default-features --example gen_redaction_format_vectors
//!   → verifiers/test_vectors/redaction_formats_v4_vectors.json
//! ```
//!
//! Like `gen_textrun_vectors` and `gen_xml_word_vectors`, this drives the real
//! segmenters (through `segment_document`) and the shipping artifact
//! transform, so the artifact bytes, spans, leaves and blindings are whatever
//! the producer actually emits. Each bundle is signed V4 with a fixed Ed25519
//! seed so the file is byte-identical on every run;
//! `olympus-crypto`'s `gen_redaction_v5_bundle_vectors` re-signs these bundles
//! as V5, which is what the offline verifiers check. The old V3 fixtures for
//! these formats retired with the V3 paths (ADR-0048 step 8).

use std::collections::HashSet;

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

use olympus_tauri_lib::api::redaction::{bundle_v4, redact::build_redaction_artifact};
use olympus_tauri_lib::zk::segment::{segment_document, BlindInput};

/// The textrun generator's seeds, so one issuer key covers both files.
const ED25519_SEED: [u8; 32] = [0x42; 32];
const BLIND_SECRET: [u8; 32] = [0x5a; 32];
/// The shard the fixture manifests are blinded for.
const SHARD_ID: &str = "files";
const RECIPIENT_ID: &str = "55556";

const SAMPLE_TEXT: &[u8] = b"public header line\nsecret middle line\npublic footer line\n";

/// Catalog/Pages/Page skeleton (never redactable), then two dictionary objects
/// that are.
const PDF_BODIES: [&str; 5] = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    "<< /Secret (patient name Alice) >>",
    "<< /Public (clinic address) >>",
];

/// A traditional-xref PDF with correct byte offsets (`pdf-object`).
fn traditional_pdf() -> Vec<u8> {
    let mut buf: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, body) in PDF_BODIES.iter().enumerate() {
        offsets.push(buf.len());
        buf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref_off = buf.len();
    let n = PDF_BODIES.len() + 1;
    buf.extend_from_slice(format!("xref\n0 {n}\n0000000000 65535 f \n").as_bytes());
    for off in &offsets {
        buf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    buf.extend_from_slice(
        format!("trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
    );
    buf
}

/// The same objects under a Flate-compressed cross-reference stream
/// (`pdf-xref-stream`, ADR-0028). The stream is object 6.
fn xref_stream_pdf() -> Vec<u8> {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write as _;

    let mut buf: Vec<u8> = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, body) in PDF_BODIES.iter().enumerate() {
        offsets.push(buf.len());
        buf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref_off = buf.len();
    let mut rows: Vec<u8> = vec![0, 0, 0, 0, 0, 0xff, 0xff];
    for off in offsets.iter().copied().chain([xref_off]) {
        rows.push(1);
        rows.extend_from_slice(&(off as u32).to_be_bytes());
        rows.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&rows).expect("deflate xref rows");
    let xref = z.finish().expect("deflate xref rows");
    let size = PDF_BODIES.len() + 2;
    buf.extend_from_slice(
        format!(
            "{size_minus} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root 1 0 R \
             /Length {} /Filter /FlateDecode >>\nstream\n",
            xref.len(),
            size_minus = size - 1,
        )
        .as_bytes(),
    );
    buf.extend_from_slice(&xref);
    buf.extend_from_slice(
        format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
    );
    buf
}

const ROOT_RELS: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

/// A minimal OOXML package (`ooxml-part`). Sorted part order gives the ids:
/// 0 `[Content_Types].xml`, 1 `_rels/.rels`, 2 `word/document.xml`,
/// 3 `word/media/secret.bin`; only 3 is redactable.
fn docx() -> Vec<u8> {
    let parts = vec![
        ("[Content_Types].xml".to_string(), b"<Types/>".to_vec()),
        ("_rels/.rels".to_string(), ROOT_RELS.to_vec()),
        (
            "word/document.xml".to_string(),
            b"<w:document>hello public world</w:document>".to_vec(),
        ),
        (
            "word/media/secret.bin".to_string(),
            b"patient name Alice".to_vec(),
        ),
    ];
    olympus_crypto::container::ooxml::write_canonical_stored_zip(&parts).expect("build docx")
}

/// Segment `source` with the shipping dispatcher, check it picked `format`,
/// hide `redacted_ids` and sign the V4 bundle with its artifact attached.
fn case(format: &str, source: &[u8], redacted_ids: &[u32]) -> Value {
    let manifest = segment_document(
        source,
        BlindInput {
            secret: &BLIND_SECRET,
            shard_id: SHARD_ID,
        },
    )
    .expect("segmentation");
    assert_eq!(
        manifest.format.as_tag(),
        format,
        "dispatcher picked another format"
    );
    let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
    let (artifact, segments) =
        build_redaction_artifact(source, &manifest, &redacted, &BLIND_SECRET)
            .expect("build artifact and segment table");
    let bundle = bundle_v4::assemble_and_sign(
        &manifest.original_root_hex,
        format,
        RECIPIENT_ID,
        segments,
        &ED25519_SEED,
    )
    .expect("sign the V4 bundle");
    let mut bundle = serde_json::to_value(&bundle).expect("serialize V4Bundle");
    bundle["artifact_hex"] = Value::String(hex::encode(artifact));
    json!({
        "name": format,
        "source_hex": hex::encode(source),
        "redacted_ids": redacted_ids,
        "bundle": bundle,
    })
}

fn main() {
    let sk = SigningKey::from_bytes(&ED25519_SEED);
    let cases = vec![
        case("text-line", SAMPLE_TEXT, &[1]),
        case("pdf-object", &traditional_pdf(), &[4]),
        case("pdf-xref-stream", &xref_stream_pdf(), &[4]),
        case("ooxml-part", &docx(), &[3]),
    ];
    let out = json!({
        "description":
            "ADR-0048 step 8: signed V4 redaction bundles for text-line, pdf-object, \
             pdf-xref-stream and ooxml-part, generated by \
             src-tauri/examples/gen_redaction_format_vectors.rs from the real segmenters \
             and artifact transform. gen_redaction_v5_bundle_vectors re-signs them as V5.",
        "version": 4,
        "issuer_ed25519_pubkey_hex": hex::encode(sk.verifying_key().to_bytes()),
        "blind_secret_hex": hex::encode(BLIND_SECRET),
        "recipient_id": RECIPIENT_ID,
        "cases": cases,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("verifiers/test_vectors/redaction_formats_v4_vectors.json");
    std::fs::write(
        &path,
        format!("{}\n", serde_json::to_string_pretty(&out).expect("json")),
    )
    .expect("write vectors");
    eprintln!("wrote {}", path.display());
}
