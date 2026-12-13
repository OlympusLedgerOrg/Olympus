// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /redaction/page-words` — committed word boxes for one page.
//!
//! The producer preview renders a page and lets the operator click a word. The
//! rectangle for that click must come from the server, next to the committed
//! `segment_id`: pdf.js's text order is not the segmenter's, so a frontend that
//! derived ids positionally would hide the wrong word when the two diverge
//! (ADR-0029 B-3). The click is still only a suggestion — the redact path
//! re-validates every id against the live manifest.
//!
//! **Presentation only.** Boxes are recomputed from the uploaded bytes on every
//! call, never persisted, never part of the commitment (ADR-0029 §A).
//!
//! Two bounds, both decided in `docs/plans/redaction-preview-all-pages-word-level.md`
//! (§7): 2,000 words per page and 256 KiB of JSON, whichever comes first. The
//! page says `truncated: true` when they bite; the word list remains the way in.

#[cfg(feature = "textrun-segmenter")]
use std::collections::HashSet;

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;
#[cfg(feature = "textrun-segmenter")]
use crate::zk::pdf_word_boxes::WordBox;
use crate::zk::segment::SegmentFormat;

use super::manifest::{load_object_manifest, ManifestSelector};
use super::selection::decode_original;
#[cfg(feature = "textrun-segmenter")]
use super::staging::manifest_version_digest;
use super::types::{err, require_redact_scope, ApiError};

/// Boxes drawn for one page. A dense real page runs 400–900 words; this bound
/// exists for a pathological or generated page, not normal work.
#[cfg(feature = "textrun-segmenter")]
const MAX_WORDS_PER_PAGE: usize = 2_000;
/// JSON budget for one page response. 2,000 entries of roughly 100 bytes fit;
/// if a page of unusually long words does not, the byte budget wins.
#[cfg(feature = "textrun-segmenter")]
const MAX_PAGE_JSON_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
pub(crate) struct PageWordsRequest {
    /// BLAKE3 content hash (64-hex) of the original (already-committed) PDF.
    content_hash: String,
    /// Base64 of the original's raw bytes — recomputed against, never stored.
    original_base64: String,
    #[serde(default)]
    original_root: Option<String>,
    #[serde(default)]
    shard_id: Option<String>,
    /// Zero-based page index (ADR-0037 spelling).
    page_num: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageWordsResponse {
    content_hash: String,
    /// Decimal manifest version, matching `/redaction/page-objects` (ADR-0037).
    manifest_version: String,
    page_num: u32,
    page_width: f32,
    page_height: f32,
    rotation: u32,
    #[cfg(feature = "textrun-segmenter")]
    words: Vec<WordBox>,
    /// Words committed to this page whose geometry could not be resolved (a
    /// font whose widths this build does not model, vertical writing, a
    /// degenerate matrix). They are listed, not drawn — the client never
    /// guesses a box.
    omitted: usize,
    truncated: bool,
}

pub(crate) async fn get_page_words(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<PageWordsRequest>,
) -> Result<Json<PageWordsResponse>, ApiError> {
    require_redact_scope(&auth)?;

    let content_hash = body.content_hash.trim().to_lowercase();
    if content_hash.len() != 64 || !content_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "content_hash must be a 64-character hex string.",
        ));
    }

    let original = decode_original(&body.original_base64)?;
    let actual = blake3::hash(&original).to_hex().to_string();
    if actual != content_hash {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "uploaded bytes do not hash to content_hash — not the committed document.",
        ));
    }

    let manifest = load_object_manifest(
        &state,
        &content_hash,
        ManifestSelector::new(body.shard_id.as_deref(), body.original_root.as_deref()),
    )
    .await?;

    // Word ids are only meaningful against a word commitment. An object-format
    // document has a different id space, so fail closed rather than hand the UI
    // ids it would pass back to the redact call as objects.
    if manifest.format != SegmentFormat::PdfTextRun {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "page word boxes are only available for pdf-textrun commitments; this document is {}.",
                manifest.format.as_tag()
            ),
        ));
    }

    #[cfg(not(feature = "textrun-segmenter"))]
    return Err(err(
        StatusCode::UNPROCESSABLE_ENTITY,
        &format!(
            "word boxes for page {} are not available in this build \
             (textrun-segmenter is disabled).",
            body.page_num
        ),
    ));

    #[cfg(feature = "textrun-segmenter")]
    {
        let mut page = crate::zk::pdf_word_boxes::page_word_boxes(&original, body.page_num)
            .map_err(|e| {
                err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("could not read word geometry: {e}"),
                )
            })?
            .ok_or_else(|| {
                err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "page_num does not exist or has no resolvable page geometry.",
                )
            })?;

        // Fail closed on an id the manifest does not commit. This walk is a
        // third reader of the segmenter's word order (after `extract` and
        // `describe`), and a drift would hand the UI an id that names a
        // *different* committed word. `describe` refuses the same drift with set
        // equality; one page is only a subset, so every returned id is checked.
        let committed: HashSet<u32> = manifest.segments.iter().map(|s| s.segment_id).collect();
        if let Some(bad) = page
            .words
            .iter()
            .find(|w| !committed.contains(&w.segment_id))
        {
            tracing::error!(
                content_hash = %content_hash,
                page = page.page_num,
                segment_id = bad.segment_id,
                "redaction/page-words: word id is not a committed segment"
            );
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "word geometry does not match the committed manifest — refusing to return ids.",
            ));
        }

        // Measure each entry as it will actually be serialised, so the budget is
        // bytes of response rather than a guess from field count.
        let mut bytes = 0usize;
        let mut keep = 0usize;
        for word in &page.words {
            if keep >= MAX_WORDS_PER_PAGE {
                break;
            }
            let len = serde_json::to_vec(word)
                .map_err(|e| {
                    err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("could not measure a word box: {e}"),
                    )
                })?
                .len();
            if bytes + len > MAX_PAGE_JSON_BYTES {
                break;
            }
            bytes += len;
            keep += 1;
        }
        let truncated = keep < page.words.len();
        page.words.truncate(keep);

        Ok(Json(PageWordsResponse {
            content_hash,
            manifest_version: manifest_version_digest(&manifest).to_string(),
            page_num: page.page_num,
            page_width: page.page_width,
            page_height: page.page_height,
            rotation: page.rotation,
            words: page.words,
            omitted: page.omitted,
            truncated,
        }))
    }
}
