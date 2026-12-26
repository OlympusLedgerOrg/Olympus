//! HTTP integration coverage for `src-tauri/src/api/redaction.rs`.
//!
//! Covers the object-level producer (ADR-0048 V5 signed-Merkle bundle):
//! * `POST /redaction/redact` (auth) — auth/scope gating + the cheap input
//!   guards (invalid base64, unknown document), plus V5 issuance from a
//!   committed PDF through both the direct and staged routes. The Groth16
//!   `/redaction/issue` endpoint was
//!   retired in ADR-0030 (no recipient-verifiable artifact); the chunk-era
//!   `/redaction/link` endpoint was removed earlier in ADR-0026.
//! * `POST /redaction/describe` (auth) — was untested for authentication
//!   entirely (ADR-0036 scope-matrix follow-up): `redact` and `manifest`
//!   both had a `_without_auth_is_401` case, `describe` did not.
//! * All three of the above (`describe`, `redact`, `manifest`) share the same
//!   `require_redact_scope` gate (`redact`/`write`/`ingest`/`admin`, ADR-0036
//!   scope-matrix follow-up) — none of the existing tests proved the gate
//!   actually discriminates by scope rather than just requiring *some* valid
//!   key, so a key with only `read`/`verify` was never tried against it.
//! * `POST /redaction/page-words` (ADR-0029 B-3) — the scope gate, the
//!   `content_hash` binding, the format refusal, both response caps, and that
//!   its ids are the ids `POST /redaction/describe` reports for the same bytes.

use crate::common;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

// ── POST /redaction/redact — auth + cheap input guards (no bundle assembly) ────

#[tokio::test]
async fn redact_without_auth_is_401() {
    let h = common::boot().await;
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &json!({ "original_base64": "AAAA", "redacted_obj_ids": [1], "recipient_id": "1" }),
    )
    .await;
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn redact_rejects_invalid_base64() {
    let h = common::boot().await;
    // Admin bootstrap key passes the scope gate; non-base64 `original_base64` is
    // rejected at validation (422) before any DB/manifest machinery runs.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &h.api_key,
        &json!({
            "original_base64": "not valid base64 !!!",
            "redacted_obj_ids": [1],
            "recipient_id": "1",
        }),
    )
    .await;
    assert_eq!(resp.status(), 422);
}

#[tokio::test]
async fn redact_unknown_document_is_404() {
    let h = common::boot().await;
    // Well-formed base64 whose BLAKE3 was never ingested → no object manifest →
    // 404 (before any bundle assembly). This pins the original_root-keyed lookup
    // path the V3 producer resolves by `content_hash`.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &h.api_key,
        &json!({
            "original_base64": "AAAAAAAA",
            "redacted_obj_ids": [1],
            "recipient_id": "1",
        }),
    )
    .await;
    assert_eq!(resp.status(), 404);
}

// ── GET /redaction/manifest/:content_hash — auth + lookup ─────────────────────

#[tokio::test]
async fn manifest_without_auth_is_401() {
    let h = common::boot().await;
    let resp = h
        .client
        .get(common::url(h, &format!("/redaction/manifest/{:064x}", 1)))
        .send()
        .await
        .expect("GET manifest");
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn manifest_unknown_document_is_404() {
    let h = common::boot().await;
    // Well-formed but never-ingested content_hash → no object manifest → 404.
    let resp = h
        .client
        .get(common::url(
            h,
            &format!("/redaction/manifest/{:064x}", 0xfeedu32),
        ))
        .header("x-api-key", &h.api_key)
        .send()
        .await
        .expect("GET manifest");
    assert_eq!(resp.status(), 404);
}

// ── POST /redaction/describe — auth (ADR-0036 scope-matrix follow-up) ─────────

#[tokio::test]
async fn describe_without_auth_is_401() {
    let h = common::boot().await;
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/redaction/describe"),
        &json!({ "content_hash": "aa".repeat(32), "original_base64": "AAAA" }),
    )
    .await;
    assert_eq!(resp.status(), 401);
}

// ── require_redact_scope actually discriminates by scope ──────────────────────
//
// `describe`/`redact`/`manifest` all gate on the same `require_redact_scope`
// (`redact`/`write`/`ingest`/`admin`). Every existing test above only tries
// "no key at all" — none proves the gate rejects a key that IS valid but
// lacks all four accepted scopes, which is the actual thing `require_scope`
// functions exist to enforce. `common::register_user` mints a `read`+`verify`
// only key (see `credentials.rs`'s identical use for the `admin` gate).
//
// One `#[tokio::test]` per endpoint (not a single combined test) so a
// regression in one endpoint's scope gate can't `assert_eq!`-panic before the
// other two are even exercised, which would hide further breakage in this
// security-relevant path (CodeRabbit review, PR #1502).

#[tokio::test]
async fn describe_rejects_a_key_without_redact_scope() {
    let h = common::boot().await;
    let (_uid, key) = common::register_user(h, "redact-scope-readonly-describe").await;

    let describe = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/describe"),
        &key,
        &json!({ "content_hash": "aa".repeat(32), "original_base64": "AAAA" }),
    )
    .await;
    assert_eq!(
        describe.status(),
        403,
        "read/verify key must not pass POST /redaction/describe's scope gate"
    );
}

#[tokio::test]
async fn redact_rejects_a_key_without_redact_scope() {
    let h = common::boot().await;
    let (_uid, key) = common::register_user(h, "redact-scope-readonly-redact").await;

    let redact = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &key,
        &json!({ "original_base64": "AAAA", "redacted_obj_ids": [1], "recipient_id": "1" }),
    )
    .await;
    assert_eq!(
        redact.status(),
        403,
        "read/verify key must not pass POST /redaction/redact's scope gate"
    );
}

#[tokio::test]
async fn manifest_rejects_a_key_without_redact_scope() {
    let h = common::boot().await;
    let (_uid, key) = common::register_user(h, "redact-scope-readonly-manifest").await;

    let manifest = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/redaction/manifest/{:064x}", 1)),
        &key,
    )
    .await;
    assert_eq!(
        manifest.status(),
        403,
        "read/verify key must not pass GET /redaction/manifest's scope gate"
    );
}

/// Two pages with one independently placed image each, with a real xref table.
fn staging_pdf() -> Vec<u8> {
    staging_pdf_with_paint("q 40 0 0 60 20 30 cm /Im0 Do Q")
}

/// The same object-granularity document with a different paint, so its content
/// hash differs — this suite shares one database, and an identical re-upload is
/// a no-op `200` rather than a fresh `201`.
fn staging_pdf_with_paint(paint: &str) -> Vec<u8> {
    let stream = format!("<< /Length {} >>\nstream\n{paint}\nendstream", paint.len());
    let image =
        "<< /Type /XObject /Subtype /Image /Width 8 /Height 8 /Length 1 >>\nstream\nx\nendstream";
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 400] >>",
        "<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /XObject << /Im0 7 0 R >> >> >>",
        "<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /XObject << /Im0 8 0 R >> >> >>",
        &stream,
        &stream,
        image,
        image,
    ];
    let mut pdf = String::from("%PDF-1.4\n");
    let mut entries = String::from("0000000000 65535 f \n");
    use std::fmt::Write as _;
    for (i, object) in objects.iter().enumerate() {
        writeln!(entries, "{:010} 00000 n ", pdf.len()).unwrap();
        writeln!(pdf, "{} 0 obj\n{object}\nendobj", i + 1).unwrap();
    }
    let xref = pdf.len();
    let count = objects.len() + 1;
    write!(
        pdf,
        "xref\n0 {count}\n{entries}trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    )
    .unwrap();
    pdf.into_bytes()
}

#[tokio::test]
async fn strict_word_request_commits_textless_pdf_without_redaction_manifest() {
    let h = common::boot().await;
    let pdf = staging_pdf_with_paint("q 31 0 0 53 27 37 cm /Im0 Do Q");
    let expected_hash = blake3::hash(&pdf).to_hex().to_string();
    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .part(
                    "file",
                    Part::bytes(pdf).file_name("strict-word-textless.pdf"),
                )
                .text("granularity", "word"),
        )
        .send()
        .await
        .expect("commit verify-only PDF");
    assert_eq!(response.status(), 201);
    let body: Value = response.json().await.expect("ingest JSON");
    assert_eq!(body["content_hash"], expected_hash);
    assert!(body["redaction_format"].is_null());
    assert_eq!(
        common::get_with_key(
            &h.client,
            &common::url(h, &format!("/redaction/manifest/{expected_hash}")),
            &h.api_key,
        )
        .await
        .status(),
        404
    );
    // The record itself exists regardless of whether a checkpoint is due yet.
    assert_eq!(
        common::get_with_key(
            &h.client,
            &common::url(h, &format!("/ingest/records/hash/{expected_hash}/verify")),
            &h.api_key,
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn stage_redaction_requires_listed_page_and_manifest_version() {
    let h = common::boot().await;
    let pdf = staging_pdf();
    let original_base64 = STANDARD.encode(&pdf);
    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .part("file", Part::bytes(pdf).file_name("staging.pdf"))
                .text("granularity", "object"),
        )
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(response.status(), 201);
    let ingested: Value = response.json().await.unwrap();
    assert_eq!(ingested["redaction_format"], "pdf-object");

    let page = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-objects"),
        &h.api_key,
        &json!({
            "content_hash": ingested["content_hash"],
            "original_base64": original_base64,
            "page_num": 0,
        }),
    )
    .await;
    assert_eq!(page.status(), 200);
    let page: Value = page.json().await.unwrap();
    let objects = page["objects"].as_array().unwrap();
    assert!(objects.iter().any(|object| object["objectId"] == "7"));
    assert!(objects.iter().all(|object| object["objectId"] != "8"));
    let version = page["manifestVersion"].as_str().unwrap();
    let stale = version.parse::<u64>().unwrap().wrapping_add(1).to_string();

    for (version, selected, status, error) in [
        (version, &["7"][..], 200, None),
        (&stale, &["7"][..], 422, Some("manifestVersionMismatch")),
        (
            version,
            &["7", "8"][..],
            422,
            Some("invalidObjectSelection"),
        ),
    ] {
        let response = common::post_json_with_key(
            &h.client,
            &common::url(h, "/redaction/stage"),
            &h.api_key,
            &json!({
                "content_hash": ingested["content_hash"],
                "original_base64": original_base64,
                "page_num": 0,
                "manifest_version": version,
                "object_ids": selected,
            }),
        )
        .await;
        assert_eq!(response.status(), status);
        let response: Value = response.json().await.unwrap();
        if let Some(error) = error {
            assert_eq!(response["error"], error);
        } else {
            assert_eq!(response["objectIds"], json!(selected));
            let staged = common::post_json_with_key(
                &h.client,
                &common::url(h, "/redaction/commit"),
                &h.api_key,
                &json!({
                    "content_hash": ingested["content_hash"],
                    "original_base64": original_base64,
                    "staging_id": response["stagingId"],
                    "recipient_id": "1",
                }),
            )
            .await;
            let direct = common::post_json_with_key(
                &h.client,
                &common::url(h, "/redaction/redact"),
                &h.api_key,
                &json!({
                    "original_base64": original_base64,
                    "redacted_obj_ids": [7],
                    "recipient_id": "1",
                }),
            )
            .await;
            let mut responses = Vec::new();
            for issued in [staged, direct] {
                let status = issued.status();
                let issued: Value = issued.json().await.expect("redaction response JSON");
                assert_eq!(status, 200, "{issued}");
                assert_eq!(issued["bundle"]["version"], 5);
                assert!(issued["bundle"].get("signature_hex").is_none());
                let bundle =
                    serde_json::from_value(issued["bundle"].clone()).expect("V5 wire bundle");
                let public: [u8; 64] = common::redaction_test_key()
                    .public_key_bytes()
                    .try_into()
                    .unwrap();
                let key_id = olympus_crypto::redaction::redaction_pq_key_id(&public);
                olympus_tauri_lib::api::redaction::bundle_v5::verify(&bundle, &[(key_id, public)])
                    .expect("issued V5 verifies under an independently supplied pin");
                responses.push(issued);
            }
            assert_eq!(
                responses[0]["redactedBase64"],
                responses[1]["redactedBase64"]
            );
            assert_eq!(
                responses[0]["bundle"]["nullifier"],
                responses[1]["bundle"]["nullifier"]
            );
        }
    }
}

// ── Office words (`ooxml-word`) ───────────────────────────────────────────────

/// An Office upload commits words without asking for a granularity, `describe`
/// lists them, and hiding one is refused while its copy in the document
/// properties stays readable.
#[cfg(feature = "ooxml-word-segmenter")]
#[tokio::test]
async fn an_office_word_is_committed_listed_and_hidden() {
    let h = common::boot().await;
    let parts = [
        ("[Content_Types].xml", "<Types/>"),
        (
            "_rels/.rels",
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        (
            "docProps/core.xml",
            "<x><dc:creator>Smith</dc:creator></x>",
        ),
        (
            "word/document.xml",
            "<w:document><w:p><w:r><w:t>Pay Smith now</w:t></w:r></w:p></w:document>",
        ),
    ]
    .map(|(name, text)| (name.to_owned(), text.as_bytes().to_vec()));
    let docx = olympus_crypto::container::ooxml::write_canonical_stored_zip(&parts).unwrap();
    let original_base64 = STANDARD.encode(&docx);

    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(Form::new().part("file", Part::bytes(docx).file_name("pay.docx")))
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(response.status(), 201);
    let ingested: Value = response.json().await.unwrap();
    assert_eq!(ingested["redaction_format"], "ooxml-word");

    let described = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/describe"),
        &h.api_key,
        &json!({
            "content_hash": ingested["content_hash"],
            "original_base64": original_base64,
        }),
    )
    .await;
    assert_eq!(described.status(), 200);
    let described: Value = described.json().await.unwrap();
    let smiths: Vec<&Value> = described["segments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|segment| segment["text"] == "Smith")
        .collect();
    assert_eq!(smiths.len(), 2);
    let on_page = smiths.iter().find(|s| s["shown"] == true).unwrap();
    let both: Vec<&Value> = smiths.iter().map(|s| &s["segmentId"]).collect();

    let redact = async |ids: Value| {
        common::post_json_with_key(
            &h.client,
            &common::url(h, "/redaction/redact"),
            &h.api_key,
            &json!({
                "original_base64": original_base64,
                "redacted_obj_ids": ids,
                "recipient_id": "1",
            }),
        )
        .await
    };
    let refused = redact(json!([on_page["segmentId"]])).await;
    assert_eq!(refused.status(), 422);
    let refused = refused.text().await.unwrap();
    assert!(refused.contains("docProps/core.xml"), "{refused}");

    let issued = redact(json!(both)).await;
    assert_eq!(issued.status(), 200);
    let issued: Value = issued.json().await.unwrap();
    let artifact = STANDARD
        .decode(issued["redactedBase64"].as_str().unwrap())
        .unwrap();
    let artifact = String::from_utf8_lossy(&artifact);
    assert!(artifact.contains("<w:t>Pay REDACTED now</w:t>"));
    assert!(!artifact.contains("Smith"));
}

// ── POST /redaction/page-words — ADR-0029 B-3 ────────────────────────────────
//
// The endpoint exists so a click in the preview toggles a *committed* word id:
// pdf.js's text order is not the segmenter's, so a frontend that derived ids
// positionally would hide the wrong word. These tests pin the guards that keep
// that contract honest (scope, the uploaded bytes must be the committed ones,
// the format must commit words), the two response caps (2,000 words per page /
// 256 KiB of JSON, whichever bites first), and the id agreement with
// `/redaction/describe` — the other reader of the same word order.

#[cfg(feature = "textrun-segmenter")]
fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A one-page modern (xref-stream) PDF whose page paints `words` in Helvetica at
/// `font_size`, `per_line` words per line, from `x0`.
///
/// The page carries its own `/MediaBox` and `/Resources`, so
/// `page_word_boxes` has a page frame and a font table to work from, and
/// Helvetica is standard-14 — every glyph width resolves without `/Widths`.
/// `line_step` is the baseline distance between lines; the page is tall enough
/// that no box is clipped away.
#[cfg(feature = "textrun-segmenter")]
fn word_pdf(
    words: &[String],
    per_line: usize,
    font_size: f32,
    x0: f32,
    line_step: f32,
    media_box: &str,
) -> Vec<u8> {
    let lines = words.len().div_ceil(per_line);
    let mut content = String::new();
    for (i, line) in words.chunks(per_line).enumerate() {
        let y = 10.0 + (lines - 1 - i) as f32 * line_step;
        content.push_str(&format!(
            "BT /F1 {font_size} Tf 1 0 0 1 {x0} {y} Tm ({}) Tj ET\n",
            line.join(" ")
        ));
    }
    let comp = zlib(content.as_bytes());

    let mut buf = Vec::new();
    buf.extend_from_slice(b"%PDF-1.7\n");
    let off1 = buf.len();
    buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let off2 = buf.len();
    buf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let off3 = buf.len();
    buf.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [{media_box}] \
             /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n"
        )
        .as_bytes(),
    );
    let off4 = buf.len();
    buf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
            comp.len()
        )
        .as_bytes(),
    );
    buf.extend_from_slice(&comp);
    buf.extend_from_slice(b"\nendstream\nendobj\n");
    let off5 = buf.len();
    buf.extend_from_slice(
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    );
    let off6 = buf.len();
    let mut rows: Vec<u8> = Vec::new();
    let push = |rows: &mut Vec<u8>, t: u8, f2: u32, f3: u16| {
        rows.push(t);
        rows.extend_from_slice(&f2.to_be_bytes());
        rows.extend_from_slice(&f3.to_be_bytes());
    };
    push(&mut rows, 0, 0, 65535);
    push(&mut rows, 1, off1 as u32, 0);
    push(&mut rows, 1, off2 as u32, 0);
    push(&mut rows, 1, off3 as u32, 0);
    push(&mut rows, 1, off4 as u32, 0);
    push(&mut rows, 1, off5 as u32, 0);
    push(&mut rows, 1, off6 as u32, 0);
    let xref = zlib(&rows);
    buf.extend_from_slice(
        format!(
            "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
            xref.len()
        )
        .as_bytes(),
    );
    buf.extend_from_slice(&xref);
    buf.extend_from_slice(b"\nendstream\nendobj\n");
    buf.extend_from_slice(format!("startxref\n{off6}\n%%EOF\n").as_bytes());
    buf
}

/// Commit `pdf` at word granularity and return `(content_hash, base64)`, the
/// two identity fields every redaction preview endpoint takes.
#[cfg(feature = "textrun-segmenter")]
async fn ingest_word_document(
    h: &common::TestHarness,
    pdf: Vec<u8>,
    file_name: &str,
) -> (String, String) {
    let original_base64 = STANDARD.encode(&pdf);
    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .part("file", Part::bytes(pdf).file_name(file_name.to_owned()))
                .text("granularity", "word"),
        )
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(response.status(), 201, "word-granularity ingest");
    let ingested: Value = response.json().await.expect("ingest JSON");
    assert_eq!(
        ingested["redaction_format"], "pdf-textrun",
        "the fixture must commit words, not objects: {ingested}"
    );
    let content_hash = ingested["content_hash"]
        .as_str()
        .expect("content_hash")
        .to_owned();
    (content_hash, original_base64)
}

#[cfg(feature = "textrun-segmenter")]
fn word_pdf_body(content_hash: &str, original_base64: &str, page_num: u32) -> Value {
    json!({
        "content_hash": content_hash,
        "original_base64": original_base64,
        "page_num": page_num,
    })
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_rejects_a_key_without_redact_scope() {
    let h = common::boot().await;
    let (_uid, key) = common::register_user(h, "page-words-scope-readonly").await;

    // The scope gate runs before the body is even looked at, so any
    // well-formed body reaches it.
    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &key,
        &word_pdf_body(&"aa".repeat(32), "AAAA", 0),
    )
    .await;
    assert_eq!(
        response.status(),
        403,
        "read/verify key must not pass POST /redaction/page-words's scope gate"
    );
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_rejects_bytes_that_do_not_hash_to_the_claim() {
    let h = common::boot().await;
    let pdf = word_pdf(
        &[String::from("Hello"), String::from("SECRET")],
        2,
        10.0,
        10.0,
        14.0,
        "0 0 300 100",
    );
    let (content_hash, _committed_base64) =
        ingest_word_document(h, pdf.clone(), "page-words-hash.pdf").await;

    // Same claimed hash, different bytes: the endpoint recomputes BLAKE3 and
    // must refuse rather than draw boxes over a document it did not commit.
    let mut other = pdf.clone();
    other.extend_from_slice(b"% not the committed bytes\n");
    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(&content_hash, &STANDARD.encode(&other), 0),
    )
    .await;
    assert_eq!(response.status(), 422);
    let body: Value = response.json().await.unwrap();
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("do not hash to content_hash"),
        "{body}"
    );
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_refuses_a_document_committed_at_object_granularity() {
    let h = common::boot().await;
    // A distinct paint keeps this an object-format document with its own content
    // hash, so it cannot collide with the staging test's fixture in the shared
    // database (an identical re-upload answers 200, not 201).
    let pdf = staging_pdf_with_paint("q 30 0 0 50 25 35 cm /Im0 Do Q");
    let original_base64 = STANDARD.encode(&pdf);

    let ingested = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(Form::new().part("file", Part::bytes(pdf).file_name("page-words-object.pdf")))
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(ingested.status(), 201);
    let ingested: Value = ingested.json().await.unwrap();
    assert_eq!(ingested["redaction_format"], "pdf-object");

    // Word ids only exist in a word commitment; handing the UI object ids
    // would make it send object ids to a word redact call. Fail closed.
    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(
            ingested["content_hash"].as_str().unwrap(),
            &original_base64,
            0,
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let body: Value = response.json().await.unwrap();
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("pdf-textrun"),
        "{body}"
    );
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_caps_the_list_at_two_thousand_words() {
    let h = common::boot().await;
    // 2,001 two-letter words on one page: small entries, so the word cap must
    // be what bites (the JSON budget is nowhere near full).
    let words = vec![String::from("ab"); 2_001];
    let pdf = word_pdf(&words, 100, 1.0, 10.0, 8.0, "0 0 400 300");
    let (content_hash, original_base64) =
        ingest_word_document(h, pdf, "page-words-cap-count.pdf").await;

    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(&content_hash, &original_base64, 0),
    )
    .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();

    let listed = body["words"].as_array().expect("words[]").len();
    assert_eq!(listed, 2_000, "the per-page word cap is 2,000");
    assert_eq!(body["truncated"], true);
    assert_eq!(
        body["omitted"], 0,
        "truncation must come from the cap, not from unresolved geometry"
    );
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_caps_the_response_bytes_before_two_thousand_words() {
    let h = common::boot().await;
    // 64-character words are the longest `text` the listing carries (it is
    // capped at `WORD_TEXT_CHARS`), so this is the densest page the endpoint
    // can be handed: 2,000 of them overflow the 256 KiB JSON budget first.
    let words = vec!["a".repeat(64); 2_000];
    let pdf = word_pdf(&words, 10, 1.0, 1_000.0, 60.0, "0 0 1500 12500");
    let (content_hash, original_base64) =
        ingest_word_document(h, pdf, "page-words-cap-bytes.pdf").await;

    let response = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(&content_hash, &original_base64, 0),
    )
    .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();

    let listed = body["words"].as_array().expect("words[]").len();
    assert_eq!(body["truncated"], true);
    assert_eq!(
        body["omitted"], 0,
        "truncation must come from the byte budget, not from unresolved geometry"
    );
    assert!(
        (1_500..2_000).contains(&listed),
        "the byte budget must bite before the 2,000-word cap, and not before most \
         of the page; listed {listed}"
    );
    // The budget counts the array's brackets and commas, so the array as sent
    // fits 256 KiB. Re-encoding the parsed `Value` can print a coordinate with
    // more digits than the wire did, so allow a little slack.
    let encoded = serde_json::to_vec(&body["words"]).expect("serialize words");
    assert!(
        encoded.len() <= 256 * 1024 + 4_096,
        "words JSON is {} bytes, over the 256 KiB budget",
        encoded.len()
    );
}

#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn page_words_ids_are_the_ids_describe_reports_for_the_same_bytes() {
    let h = common::boot().await;
    let pdf = word_pdf(
        &[
            String::from("Hello"),
            String::from("SECRET"),
            String::from("World"),
        ],
        3,
        10.0,
        10.0,
        14.0,
        "0 0 300 100",
    );
    let (content_hash, original_base64) =
        ingest_word_document(h, pdf, "page-words-describe.pdf").await;

    let page = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(&content_hash, &original_base64, 0),
    )
    .await;
    assert_eq!(page.status(), 200);
    let page: Value = page.json().await.unwrap();
    let words = page["words"].as_array().expect("words[]");
    assert_eq!(words.len(), 3, "{page}");

    let describe = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/describe"),
        &h.api_key,
        &json!({ "content_hash": content_hash, "original_base64": original_base64 }),
    )
    .await;
    assert_eq!(describe.status(), 200);
    let describe: Value = describe.json().await.unwrap();
    assert_eq!(describe["format"], "pdf-textrun");
    let segments = describe["segments"].as_array().expect("segments[]");
    assert!(
        segments.len() > words.len(),
        "describe also lists the container leaves, so the word ids are a prefix"
    );

    // `/redaction/describe` is the other reader of the segmenter's word order.
    // If the two disagree, a click would hide a different word than the one the
    // checklist labels — the exact drift ADR-0029's Security & invariants
    // section forbids. The expected texts keep the comparison from passing
    // vacuously on `null == null`.
    let expected = ["Hello", "SECRET", "World"];
    for (i, word) in words.iter().enumerate() {
        let segment = &segments[i];
        assert_eq!(
            word["segmentId"], segment["segmentId"],
            "word #{i}: page-words id must equal describe's id"
        );
        assert_eq!(segment["kind"], "word");
        assert_eq!(segment["text"], json!(expected[i]), "word #{i}: text");
        assert_eq!(
            word["text"], segment["text"],
            "word #{i}: both readers must name the same text"
        );
    }
}

/// Hiding a word whose width the PDF still shows goes through, with a warning.
#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn redacting_a_word_that_can_be_measured_warns() {
    let h = common::boot().await;
    // One "word" that closes its string and places the next two by themselves.
    let line = String::from("Paid) Tj 27 0 Td (Smith) Tj 34 0 Td (today");
    let pdf = word_pdf(&[line], 1, 12.0, 10.0, 15.0, "0 0 300 100");
    let (_, original_base64) = ingest_word_document(h, pdf, "measurable-word.pdf").await;

    let issued = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &h.api_key,
        &json!({
            "original_base64": original_base64,
            "redacted_obj_ids": [1],
            "recipient_id": "1",
        }),
    )
    .await;
    assert_eq!(issued.status(), 200);
    let issued: Value = issued.json().await.unwrap();
    let warnings = issued["warnings"].as_array().expect("warnings[]");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["code"], "wordWidth");
    assert_eq!(warnings[0]["objectIds"], json!(["1"]));
}

/// P2-4's automated half: the id a box returns is the id the producer hides,
/// and the artifact loses that word alone.
///
/// The browser gesture and its click→id mapping are covered by
/// `PdfWordSelect.test.tsx`; the endpoint's own guards are above. This test
/// joins them to the shipping producer through `/redaction/redact`.
#[cfg(feature = "textrun-segmenter")]
#[tokio::test]
async fn redacting_a_page_word_hides_only_that_word() {
    let h = common::boot().await;
    // Four words and geometry unlike the other fixtures: the shared database
    // answers an identical re-upload with 200, not 201, so these bytes are new.
    let pdf = word_pdf(
        &[
            String::from("Hello"),
            String::from("SECRET"),
            String::from("World"),
            String::from("Again"),
        ],
        4,
        10.0,
        15.0,
        14.0,
        "0 0 300 100",
    );
    let (content_hash, original_base64) =
        ingest_word_document(h, pdf, "page-words-redact-one.pdf").await;

    let page = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/page-words"),
        &h.api_key,
        &word_pdf_body(&content_hash, &original_base64, 0),
    )
    .await;
    assert_eq!(page.status(), 200);
    let page: Value = page.json().await.unwrap();
    let words = page["words"].as_array().expect("words[]");
    assert_eq!(words.len(), 4, "{page}");
    let secret = words
        .iter()
        .find(|word| word["text"] == "SECRET")
        .expect("SECRET has a box");
    let secret_id = secret["segmentId"].as_u64().expect("segmentId") as u32;

    let issued = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &h.api_key,
        &json!({
            "original_base64": original_base64,
            "redacted_obj_ids": [secret_id],
            "recipient_id": "1",
        }),
    )
    .await;
    let status = issued.status();
    let issued: Value = issued.json().await.expect("redaction response JSON");
    assert_eq!(status, 200, "{issued}");
    let artifact = STANDARD
        .decode(issued["redactedBase64"].as_str().unwrap())
        .unwrap();
    let bundle: olympus_tauri_lib::api::redaction::bundle_v5::V5Bundle =
        serde_json::from_value(issued["bundle"].clone()).unwrap();
    assert_eq!(bundle.version, 5);
    assert_eq!(bundle.format, "pdf-textrun");
    assert_eq!(issued["proofEmbedded"], false);
    // The four words are placed in one go, so nothing measures the hidden one.
    assert_eq!(issued["warnings"], json!([]));

    // On request the same artifact comes back carrying the bundle it returned.
    let embedded = common::post_json_with_key(
        &h.client,
        &common::url(h, "/redaction/redact"),
        &h.api_key,
        &json!({
            "original_base64": original_base64,
            "redacted_obj_ids": [secret_id],
            "recipient_id": "1",
            "embed_proof": true,
        }),
    )
    .await;
    assert_eq!(embedded.status(), 200);
    let embedded: Value = embedded.json().await.unwrap();
    assert_eq!(embedded["proofEmbedded"], true);
    let embedded_bundle: olympus_tauri_lib::api::redaction::bundle_v5::V5Bundle =
        serde_json::from_value(embedded["bundle"].clone()).unwrap();
    assert_eq!(
        STANDARD
            .decode(embedded["redactedBase64"].as_str().unwrap())
            .unwrap(),
        olympus_tauri_lib::api::redaction::embedded::embed_in_pdf(
            &artifact,
            &serde_json::to_vec(&embedded_bundle).unwrap(),
        )
        .unwrap()
    );
    let segments = &bundle.segments;

    let text = String::from_utf8_lossy(&artifact);
    assert!(
        !text.contains("SECRET"),
        "the clicked word must be gone from the artifact"
    );
    for neighbour in ["Hello", "World", "Again"] {
        assert!(
            text.contains(neighbour),
            "{neighbour} must survive: the cut is one word, not the line"
        );
    }

    // The bundle is the other half of the answer: exactly the clicked segment is
    // marked redacted, its span holds the destruction token, and every other
    // segment keeps its revealed binding.
    let clicked = segments
        .iter()
        .find(|segment| segment.segment_id == secret_id)
        .expect("clicked segment is in the bundle");
    assert!(clicked.redacted);
    assert!(clicked.blinding_hex.is_none());
    let start = clicked.artifact_offset as usize;
    let end = start + clicked.artifact_length as usize;
    assert_eq!(&artifact[start..end], b"REDACTED");
    assert_eq!(
        segments.iter().filter(|segment| segment.redacted).count(),
        1,
        "only the clicked word may be redacted"
    );
}

/// Commit `text` to `shard` as a text-line document and return its hash.
async fn ingest_lines(h: &common::TestHarness, shard: &str, text: &str) -> String {
    let response = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .part(
                    "file",
                    Part::bytes(text.as_bytes().to_vec()).file_name("lines.txt"),
                )
                .text("shard_id", shard.to_owned()),
        )
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(response.status(), 201, "ingest to {shard}");
    let body: Value = response.json().await.expect("ingest JSON");
    body["content_hash"]
        .as_str()
        .expect("content_hash")
        .to_owned()
}

/// `GET /redaction/manifest/{hash}` with an optional shard: status and detail.
async fn manifest(h: &common::TestHarness, hash: &str, shard: Option<&str>) -> (u16, String) {
    let query = shard.map_or_else(String::new, |shard| format!("?shard_id={shard}"));
    let response = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/redaction/manifest/{hash}{query}")),
        &h.api_key,
    )
    .await;
    let status = response.status().as_u16();
    let body: Value = response.json().await.expect("JSON");
    (
        status,
        body["detail"].as_str().unwrap_or_default().to_owned(),
    )
}

/// One document committed to two shards has two manifests. Without a selector
/// the node must ask which one, not pick.
#[tokio::test]
async fn an_ambiguous_manifest_is_refused() {
    let h = common::boot().await;
    let shard = common::unique_id("second-home");
    let registered = common::post_admin_json(
        &h.client,
        &common::url(h, "/admin/shards"),
        &h.admin_key,
        &json!({ "shard_id": shard }),
    )
    .await;
    assert_eq!(registered.status(), 201);

    let text = format!("{shard}\nsecond line\nthird line\n");
    let hash = ingest_lines(h, "files", &text).await;
    assert_eq!(manifest(h, &hash, None).await.0, 200, "control: one home");
    assert_eq!(ingest_lines(h, &shard, &text).await, hash);

    let (status, detail) = manifest(h, &hash, None).await;
    assert_eq!(status, 409, "{detail}");
    for shard in ["files", &shard] {
        let (status, detail) = manifest(h, &hash, Some(shard)).await;
        assert_eq!(status, 200, "{shard}: {detail}");
    }
}

/// A manifest row is not evidence by itself: it is served only when the ledger
/// committed a record with the same document, shard and root.
#[tokio::test]
async fn a_manifest_without_a_ledger_record_is_refused() {
    let h = common::boot().await;
    let planted = common::unique_id("planted");
    let hash = ingest_lines(h, "files", &format!("{planted}\nsecond line\n")).await;
    let pool = sqlx::PgPool::connect(&h.database_url)
        .await
        .expect("connect");
    // The same well-formed manifest, under a shard that has no such record.
    let copied = sqlx::query(
        "INSERT INTO redaction_segment_manifests
             (content_hash, shard_id, format, original_root, tree_depth, max_leaves, segments)
         SELECT content_hash, $2, format, original_root, tree_depth, max_leaves, segments
           FROM redaction_segment_manifests
          WHERE content_hash = $1 AND shard_id = 'files'",
    )
    .bind(&hash)
    .bind(&planted)
    .execute(&pool)
    .await
    .expect("plant a manifest");
    assert_eq!(copied.rows_affected(), 1);

    let (status, _) = manifest(h, &hash, Some("files")).await;
    assert_eq!(status, 200, "control: the committed one is served");
    let (status, detail) = manifest(h, &hash, Some(&planted)).await;
    assert_eq!(status, 500);
    assert_eq!(
        detail,
        "redaction manifest has no snapshot-committed ingest anchor."
    );
}
