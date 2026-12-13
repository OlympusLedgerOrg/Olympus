//! Shared request / response types and small error / scope helpers for the
//! object-level redaction endpoints (ADR-0026).

use axum::{http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::api::middleware::auth::AuthenticatedKey;
use crate::zk::pdf_describe::{ObjectDescription, SegmentDescription};

// ── Error helper ──────────────────────────────────────────────────────────────

pub(crate) type ApiError = (StatusCode, Json<serde_json::Value>);

pub(crate) fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

pub(crate) fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("database error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
}

// ── Content-hash guard ───────────────────────────────────────────────────────

/// Exactly 64 ASCII hex digits — the shape of a BLAKE3 digest as this API
/// spells it. No prefix, no whitespace, either case.
pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Trim + lowercase a caller-supplied `content_hash`, and refuse it unless it
/// is 64 hex characters. One definition, so every redaction endpoint answers the
/// same 422 with the same message for the same bad input.
pub(crate) fn normalize_content_hash(raw: &str) -> Result<String, ApiError> {
    let content_hash = raw.trim().to_lowercase();
    if !is_hex64(&content_hash) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "content_hash must be a 64-character hex string.",
        ));
    }
    Ok(content_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_hash_guard_normalizes_case_and_keeps_the_422_message() {
        let hash = "ab".repeat(32);
        assert_eq!(
            normalize_content_hash(&format!("  {}  ", hash.to_uppercase())).unwrap(),
            hash,
        );

        for bad in [
            String::new(),
            "abc".to_string(),
            hash[..63].to_string(),
            format!("{hash}z"),
            "ab".repeat(33),
        ] {
            let (status, body) =
                normalize_content_hash(&bad).expect_err("bad hash must be refused");
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                body.0["detail"],
                "content_hash must be a 64-character hex string."
            );
        }
    }
}

/// The BN254 scalar field modulus as a `BigUint`, for the V3 bundle's
/// canonical-range checks (`original_root` / `leaf_hex` / `recipient_id` must be
/// `< r`).
pub(crate) fn bn254_fr_modulus() -> num_bigint::BigUint {
    use ark_ff::{BigInteger, PrimeField};
    num_bigint::BigUint::from_bytes_be(&ark_bn254::Fr::MODULUS.to_bytes_be())
}

// ── Request / response types ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct RedactionRedactRequest {
    /// Base64 of the original (already-committed) document's raw bytes.
    pub original_base64: String,
    /// Optional exact committed root to bind same-content manifests.
    #[serde(default)]
    pub original_root: Option<String>,
    /// Optional shard selector for same-content manifests.
    #[serde(default)]
    pub shard_id: Option<String>,
    /// Segment ids to hide (PDF indirect-object id / text block / OOXML part).
    pub redacted_obj_ids: Vec<u32>,
    /// Recipient field element (decimal string), by convention the recipient's
    /// BJJ public-key X coordinate.
    pub recipient_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionRedactResponse {
    /// Base64 of the redacted artifact. Same length as the original for the
    /// in-place formats (traditional PDF / text); for OOXML and modern
    /// (xref-stream) PDFs it is a canonically re-emitted container, so its bytes
    /// and length differ from the upload while every revealed segment's leaf
    /// still recomputes from it.
    pub redacted_base64: String,
    /// The ADR-0030 V3 signed-Merkle bundle bound to the artifact above.
    pub bundle: crate::api::redaction::bundle_v3::V3Bundle,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestObject {
    /// Segment id (== `segment_id` in the bundle's `revealed_segments`). PDF: the
    /// indirect-object id; text: the 0-based line-block index.
    pub segment_id: u32,
    /// Length in bytes of the segment's span in the original artifact.
    pub byte_length: u64,
    /// Producer-facing label — a text block's `"lines 12-18"`; `null` for PDF
    /// (the `segment_id` is itself the object's label there).
    pub label: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionManifestResponse {
    pub content_hash: String,
    /// Commitment format tag (`pdf-object` / `text-line` / `ooxml-part`) so the
    /// producer UI can render the right selection affordance.
    pub format: String,
    pub original_root: String,
    pub object_count: usize,
    pub objects: Vec<ManifestObject>,
}

// ── ADR-0029 Phase A1: POST /redaction/describe ───────────────────────────────

#[derive(Deserialize)]
pub struct RedactionDescribeRequest {
    /// BLAKE3 content hash (64-hex) of the original (already-committed) PDF.
    pub content_hash: String,
    /// Optional exact committed root to bind same-content manifests.
    #[serde(default)]
    pub original_root: Option<String>,
    /// Optional shard selector for same-content manifests.
    #[serde(default)]
    pub shard_id: Option<String>,
    /// Base64 of the original PDF's raw bytes. Re-parsed on demand to classify
    /// objects; **never persisted and never part of the commitment** (the
    /// labels/previews are presentation only — ADR-0029 §A).
    pub original_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionDescribeResponse {
    pub content_hash: String,
    /// Commitment format tag — one of `pdf-object`, `pdf-xref-stream` (object
    /// listing) or `pdf-textrun` (segment listing).
    pub format: String,
    pub object_count: usize,
    /// Per-committed-object classification + label + preview, obj-id-ascending
    /// (same set/order as the manifest's `objects`). Empty for `pdf-textrun`,
    /// which commits words rather than whole objects.
    pub objects: Vec<ObjectDescription>,
    pub segment_count: usize,
    /// Per-committed-segment description for `pdf-textrun`, in `segment_id`
    /// order (words first, then containers — RFC-0001's two ranges). Empty for
    /// the object formats.
    pub segments: Vec<SegmentDescription>,
}

pub(crate) fn require_redact_scope(auth: &AuthenticatedKey) -> Result<(), ApiError> {
    if !auth.has_scope("redact")
        && !auth.has_scope("write")
        && !auth.has_scope("ingest")
        && !auth.has_scope("admin")
    {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope: one of 'redact', 'write', 'ingest', or 'admin'.",
        ));
    }
    Ok(())
}
