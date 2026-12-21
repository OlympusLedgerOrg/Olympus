// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded multipart parsing for the legacy simple ledger. Only identifier
//! lookups are permitted on the onion listener; raw files stay on loopback.

use axum::{
    extract::{
        multipart::{Field, MultipartError},
        Multipart,
    },
    http::StatusCode,
};
use tokio::sync::{Semaphore, SemaphorePermit};

use super::{err, ApiError};

pub(super) const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;
/// Bound the entire multipart request, including repeated or unknown parts.
pub(super) const LOCAL_BODY_LIMIT: usize = MAX_UPLOAD_BYTES + 1024 * 1024;
/// Two short identifier fields and multipart framing fit within this budget.
#[cfg(any(feature = "federation", test))]
pub(super) const PUBLIC_BODY_LIMIT: usize = 16 * 1024;
pub(super) const MAX_TEXT_FIELD_BYTES: usize = 4 * 1024;

/// Independent of modern ingestion: at most two legacy file requests may
/// consume multipart streams at once, across ingest and verify.
pub(super) static SIMPLE_UPLOAD_SLOTS: Semaphore = Semaphore::const_new(2);

pub(super) fn admit_upload(slots: &Semaphore) -> Result<SemaphorePermit<'_>, ApiError> {
    slots.try_acquire().map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Simple ledger upload capacity is full; retry shortly.",
        )
    })
}

pub(super) fn multipart_error(e: MultipartError) -> ApiError {
    // Preserve axum's 413 for the route-level total body limit.
    let status = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    err(status, &format!("Multipart read error: {e}"))
}

/// Stream the fingerprint rather than retaining a 50 MiB document in memory.
/// The byte count enforces the original per-file limit and drives the local
/// ingest receipt without retaining document bytes.
pub(super) async fn read_file_hash(
    field: &mut Field<'_>,
    cap: usize,
) -> Result<(String, usize), ApiError> {
    let mut hasher = blake3::Hasher::new();
    let mut len = 0usize;
    while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
        if chunk.len() > cap.saturating_sub(len) {
            return Err(err(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("File exceeds the {cap}-byte limit."),
            ));
        }
        len += chunk.len();
        hasher.update(&chunk);
    }
    Ok((hasher.finalize().to_hex().to_string(), len))
}

pub(super) async fn read_text_field_capped(
    field: &mut Field<'_>,
    cap: usize,
    label: &str,
) -> Result<String, ApiError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
        if chunk.len() > cap.saturating_sub(buf.len()) {
            return Err(err(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("{label} exceeds the {cap}-byte limit."),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            &format!("{label} is not valid UTF-8."),
        )
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SimpleLookup {
    CommitId(String),
    DocHash(String),
}

/// Preserve local precedence (file, then commit_id, then doc_hash). The
/// public variant rejects document parts outright, even when an identifier
/// is also present, rather than ignoring or hashing remotely supplied bytes.
pub(super) async fn read_lookup(
    multipart: &mut Multipart,
    allow_files: bool,
) -> Result<SimpleLookup, ApiError> {
    let mut file_hash = None;
    let mut commit_id = None;
    let mut doc_hash = None;
    while let Some(mut field) = multipart.next_field().await.map_err(multipart_error)? {
        let name = field.name().map(str::to_owned);
        if !allow_files
            && (field.file_name().is_some()
                || !matches!(name.as_deref(), Some("commit_id" | "doc_hash")))
        {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "The public simple ledger accepts only commit_id or doc_hash. Hash your file locally.",
            ));
        }
        match name.as_deref() {
            Some("file") => {
                file_hash = Some(read_file_hash(&mut field, MAX_UPLOAD_BYTES).await?.0);
            }
            Some("commit_id") => {
                commit_id = Some(
                    read_text_field_capped(&mut field, MAX_TEXT_FIELD_BYTES, "commit_id").await?,
                );
            }
            Some("doc_hash") => {
                doc_hash = Some(
                    read_text_field_capped(&mut field, MAX_TEXT_FIELD_BYTES, "doc_hash").await?,
                );
            }
            _ => {}
        }
    }
    if let Some(hash) = file_hash {
        Ok(SimpleLookup::DocHash(hash))
    } else if let Some(id) = commit_id {
        Ok(SimpleLookup::CommitId(id))
    } else if let Some(hash) = doc_hash {
        Ok(SimpleLookup::DocHash(hash))
    } else {
        let detail = if allow_files {
            "Please provide one of: a file to upload, a commit_id, or a doc_hash."
        } else {
            "Please provide a commit_id or a doc_hash. Hash your file locally."
        };
        Err(err(StatusCode::BAD_REQUEST, detail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body, Bytes},
        extract::DefaultBodyLimit,
        http::{header::CONTENT_TYPE, Request},
        routing::post,
        Router,
    };
    use tower::ServiceExt;

    fn multipart_body(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut body = String::new();
        for (header, value) in fields {
            body.push_str(&format!(
                "--bound\r\nContent-Disposition: form-data; {header}\r\n\r\n{value}\r\n"
            ));
        }
        body.push_str("--bound--\r\n");
        body.into_bytes()
    }

    async fn lookup_response(
        fields: &[(&str, &str)],
        allow_files: bool,
        limit: usize,
    ) -> (StatusCode, String) {
        let app = Router::new()
            .route(
                "/",
                post(move |mut multipart: Multipart| async move {
                    read_lookup(&mut multipart, allow_files)
                        .await
                        .map(|lookup| format!("{lookup:?}"))
                })
                .layer(DefaultBodyLimit::max(limit)),
            )
            // Match the production server's larger outer default.
            .layer(DefaultBodyLimit::max(128 * 1024 * 1024));
        // Use an unknown-length stream to exercise cumulative body limits,
        // not just Content-Length or a single oversized chunk rejection.
        let chunks: Vec<_> = multipart_body(fields)
            .chunks(1024)
            .map(|chunk| Ok::<_, std::convert::Infallible>(Bytes::copy_from_slice(chunk)))
            .collect();
        let response = app
            .oneshot(
                Request::post("/")
                    .header(CONTENT_TYPE, "multipart/form-data; boundary=bound")
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[test]
    fn admission_rejects_third_request_and_recovers_after_drop() {
        let slots = Semaphore::new(2);
        let first = admit_upload(&slots).unwrap();
        let _second = admit_upload(&slots).unwrap();
        assert_eq!(
            admit_upload(&slots).unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(first);
        assert!(admit_upload(&slots).is_ok());
    }

    #[tokio::test]
    async fn local_file_hash_and_lookup_precedence_are_preserved() {
        let fields = [
            ("name=\"commit_id\"", "irrelevant"),
            ("name=\"file\"; filename=\"report.txt\"", "hello"),
        ];
        let (status, body) = lookup_response(&fields, true, LOCAL_BODY_LIMIT).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            format!("DocHash(\"{}\")", blake3::hash(b"hello").to_hex())
        );
    }

    #[tokio::test]
    async fn onion_identifier_lookups_preserved_and_file_always_rejected() {
        let fields = [("name=\"commit_id\"", "0x1234")];
        assert_eq!(
            lookup_response(&fields, false, PUBLIC_BODY_LIMIT).await,
            (StatusCode::OK, "CommitId(\"0x1234\")".to_string())
        );
        let fields = [("name=\"doc_hash\"", "abcdef")];
        assert_eq!(
            lookup_response(&fields, false, PUBLIC_BODY_LIMIT).await,
            (StatusCode::OK, "DocHash(\"abcdef\")".to_string())
        );
        for file_header in [
            "name=\"file\"",
            "name=\"file\"; filename=\"report.txt\"",
            "name=\"doc_hash\"; filename=\"report.txt\"",
            "name=\"unknown\"",
        ] {
            let fields = [("name=\"commit_id\"", "0x1234"), (file_header, "hello")];
            assert_eq!(
                lookup_response(&fields, false, PUBLIC_BODY_LIMIT).await.0,
                StatusCode::BAD_REQUEST,
                "{file_header}"
            );
        }
    }

    #[tokio::test]
    async fn aggregate_public_cap_catches_repeated_individually_valid_parts() {
        let value = "x".repeat(MAX_TEXT_FIELD_BYTES);
        let fields = [("name=\"doc_hash\"", value.as_str()); 5];
        assert_eq!(
            lookup_response(&fields, false, PUBLIC_BODY_LIMIT).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn streaming_hash_enforces_exact_per_file_boundary() {
        let app = Router::new().route(
            "/",
            post(|mut multipart: Multipart| async move {
                let mut field = multipart.next_field().await.unwrap().unwrap();
                read_file_hash(&mut field, 5)
                    .await
                    .map(|(hash, len)| format!("{len}:{hash}"))
            }),
        );
        for (value, expected) in [
            ("hello", StatusCode::OK),
            ("helloo", StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/")
                        .header(CONTENT_TYPE, "multipart/form-data; boundary=bound")
                        .body(Body::from(multipart_body(&[("name=\"file\"", value)])))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                let body = to_bytes(response.into_body(), 8192).await.unwrap();
                assert_eq!(
                    body.as_ref(),
                    format!("5:{}", blake3::hash(b"hello").to_hex()).as_bytes()
                );
            }
        }
    }
}
