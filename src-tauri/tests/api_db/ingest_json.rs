// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /ingest/files` canonicalizes an upload declared JSON (ADR-0045 step
//! 5 binding): the canonical bytes are the record, so two encodings of one
//! JSON value commit once, and an undeclared file is committed raw.

use crate::common;

use reqwest::multipart::{Form, Part};
use serde_json::Value;

async fn upload(h: &common::TestHarness, part: Part) -> reqwest::Response {
    h.client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(Form::new().part("file", part))
        .send()
        .await
        .expect("POST /ingest/files")
}

fn json_part(body: &str, name: &str) -> Part {
    Part::bytes(body.as_bytes().to_vec()).file_name(name.to_owned())
}

#[tokio::test]
async fn two_encodings_of_one_json_value_are_one_record() {
    let h = common::boot().await;
    let nonce = uuid::Uuid::new_v4().to_string();
    let spaced = format!("{{ \"nonce\": \"{nonce}\",\n  \"a\": [1, 2] }}");
    let canonical = format!("{{\"a\":[1,2],\"nonce\":\"{nonce}\"}}");

    let first = upload(h, json_part(&spaced, "record.json")).await;
    assert_eq!(first.status(), 201);
    let first: Value = first.json().await.expect("JSON");
    assert_eq!(first["canonicalized_json"], true);
    assert_eq!(
        first["content_hash"],
        blake3::hash(canonical.as_bytes()).to_hex().to_string(),
        "the content hash is over the canonical bytes, not the upload"
    );

    // Declared by Content-Type this time, already canonical: same record.
    let second = upload(
        h,
        Part::bytes(canonical.clone().into_bytes())
            .file_name("other-name")
            .mime_str("application/json")
            .expect("mime"),
    )
    .await;
    assert_eq!(second.status(), 200);
    let second: Value = second.json().await.expect("JSON");
    assert_eq!(second["deduplicated"], true);
    assert_eq!(second["proof_id"], first["proof_id"]);

    // The record keeps the raw upload's hash as metadata only.
    let hash = first["content_hash"].as_str().expect("hash");
    let record: Value = h
        .client
        .get(common::url(
            h,
            &format!("/ingest/records/hash/{hash}/verify"),
        ))
        .header("x-api-key", &h.api_key)
        .send()
        .await
        .expect("GET verify")
        .json()
        .await
        .expect("JSON");
    assert_eq!(
        record["canonicalization"]["scheme"],
        "olympus-canonical-json"
    );
    assert_eq!(
        record["canonicalization"]["source_content_hash"],
        blake3::hash(spaced.as_bytes()).to_hex().to_string()
    );
}

#[tokio::test]
async fn undeclared_json_bytes_commit_raw() {
    let h = common::boot().await;
    let body = format!("{{ \"nonce\": \"{}\" }}", uuid::Uuid::new_v4());
    let resp = upload(h, json_part(&body, "notes.txt")).await;
    assert_eq!(resp.status(), 201);
    let resp: Value = resp.json().await.expect("JSON");
    assert_eq!(resp["canonicalized_json"], false);
    assert_eq!(
        resp["content_hash"],
        blake3::hash(body.as_bytes()).to_hex().to_string()
    );
}

#[tokio::test]
async fn declared_json_that_does_not_parse_is_422() {
    let h = common::boot().await;
    let resp = upload(h, json_part("{\"a\":", "broken.json")).await;
    assert_eq!(resp.status(), 422);
    let body: Value = resp.json().await.expect("JSON");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .starts_with("File is declared JSON but does not canonicalize"),
        "{body}"
    );
}

/// Naming a real record as the original proves nothing about the upload, so
/// the receipt must not call it a redaction.
#[tokio::test]
async fn an_unrelated_file_is_not_reported_as_a_redaction() {
    let h = common::boot().await;
    let original = upload(
        h,
        Part::text(format!("genuine record {}", uuid::Uuid::new_v4())),
    )
    .await;
    assert_eq!(original.status(), 201);
    let original: Value = original.json().await.expect("JSON");
    let original_hash = original["content_hash"].as_str().expect("hash").to_owned();

    let claimed = h
        .client
        .post(common::url(h, "/ingest/files"))
        .header("x-api-key", &h.api_key)
        .multipart(
            Form::new()
                .part(
                    "file",
                    Part::text(format!("something else {}", uuid::Uuid::new_v4())),
                )
                .text("original_hash", original_hash.clone()),
        )
        .send()
        .await
        .expect("POST /ingest/files");
    assert_eq!(claimed.status(), 201);
    let claimed: Value = claimed.json().await.expect("JSON");
    let hash = claimed["content_hash"].as_str().expect("hash");
    let receipt: Value = common::get_with_key(
        &h.client,
        &common::url(h, &format!("/ingest/records/hash/{hash}/verify")),
        &h.api_key,
    )
    .await
    .json()
    .await
    .expect("JSON");
    assert_eq!(receipt["is_redacted"], false, "{receipt}");
    assert_eq!(receipt["original_hash"], original_hash);
    assert_eq!(receipt["original_hash_verified"], false, "{receipt}");
}
