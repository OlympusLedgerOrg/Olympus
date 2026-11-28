//! HTTP integration coverage for `src-tauri/src/api/redaction.rs`.
//!
//! Covers the object-level producer (ADR-0030 V3 signed-Merkle bundle):
//! * `POST /redaction/redact` (auth) — auth/scope gating + the cheap input
//!   guards (invalid base64, unknown document). The full bundle-assembly path
//!   is NOT exercised here (it needs a committed object manifest + the blind /
//!   signing keys, covered by the `zk::segment` + `bundle_v3` unit suites);
//!   these pin the cheap guards. The Groth16 `/redaction/issue` endpoint was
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
    let paint = "q 40 0 0 60 20 30 cm /Im0 Do Q";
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
            assert!(response["stagingId"].is_string());
        }
    }
}
