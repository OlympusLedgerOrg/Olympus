// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0037 object-based redaction selection, staging, and commit flow.
//!
//! Three endpoints, matching the ADR's three-step flow exactly:
//!
//! * `POST /redaction/page-objects` — `get_page_objects`: selectable objects on
//!   one page, in normalized page-space (ADR-0037's "Coordinate Contract").
//! * `POST /redaction/stage` — `stage_redaction`: canonicalize a proposed
//!   selection against the live manifest, compute backend-derived warnings, and
//!   hand back a short-lived `staging_id`.
//! * `POST /redaction/commit` — `commit_redaction`: re-validate the staging
//!   entry against the live manifest, refuse on drift or a `Blocking` warning,
//!   and produce the redacted artifact + V5 bundle (delegating to the same core
//!   [`super::redact::perform_redaction`] `POST /redaction/redact` uses).
//!
//! The frontend may display page images, bounds, and warnings, and may propose
//! `object_id`s — it is never the source of truth. Every one of these handlers
//! re-resolves the selection against the live, backend-owned
//! [`crate::zk::segment::SegmentManifest`] before it can affect a commit.

use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;
use crate::zk::pdf_describe::{borrow_regions, committed_object_regions};
use crate::zk::pdf_page_objects::{page_objects, PageObjects};
use crate::zk::pdf_redaction_warnings::compute_redaction_warnings;
use crate::zk::pdf_syntax::dict_region;
use crate::zk::segment::SegmentFormat;

use super::cpu::run_parse;
use super::manifest::{load_object_manifest, validate_redaction_selection, ManifestSelector};
use super::redact::perform_redaction;
use super::staging::{
    manifest_version_digest, RedactionError, RedactionStageRequest, RedactionWarning,
};
use super::types::{err, normalize_content_hash, require_redact_scope, ApiError};

/// Shared upload identity for all three ADR-0037 endpoints: the caller always
/// ships the committed original bytes (Olympus does not retain uploaded
/// document bytes server-side — same discipline as `/redaction/describe` and
/// `/redaction/redact`), plus the manifest selector.
#[derive(Deserialize)]
struct UploadedDoc {
    /// Base64 of the original (already-committed) document's raw bytes.
    original_base64: String,
    #[serde(default)]
    original_root: Option<String>,
    #[serde(default)]
    shard_id: Option<String>,
}

pub(crate) fn decode_original(original_base64: &str) -> Result<Vec<u8>, ApiError> {
    STANDARD.decode(original_base64.trim()).map_err(|e| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("original_base64: invalid base64: {e}"),
        )
    })
}

fn require_object_format(format: SegmentFormat) -> Result<(), ApiError> {
    if matches!(
        format,
        SegmentFormat::PdfObject | SegmentFormat::PdfXrefStream
    ) {
        Ok(())
    } else {
        Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "object selection is only available for PDF object commitments \
                 (pdf-object, pdf-xref-stream); this document is {}.",
                format.as_tag()
            ),
        ))
    }
}

fn recover_object_regions(
    original: &[u8],
    format: SegmentFormat,
) -> Result<BTreeMap<u32, Vec<u8>>, ApiError> {
    committed_object_regions(original, format).map_err(|e| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("could not parse committed objects: {e}"),
        )
    })
}

// ── POST /redaction/page-objects ───────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct PageObjectsRequest {
    /// BLAKE3 content hash (64-hex) of the original (already-committed) PDF.
    content_hash: String,
    #[serde(flatten)]
    doc: UploadedDoc,
    /// Zero-based page index (ADR-0037: "`page_num` is zero-based across all
    /// commands").
    page_num: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageObjectsResponse {
    content_hash: String,
    manifest_version: String,
    #[serde(flatten)]
    page: PageObjects,
}

pub(crate) async fn get_page_objects(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<PageObjectsRequest>,
) -> Result<Json<PageObjectsResponse>, ApiError> {
    require_redact_scope(&auth)?;

    let content_hash = normalize_content_hash(&body.content_hash)?;

    let original = decode_original(&body.doc.original_base64)?;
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
        ManifestSelector::new(
            body.doc.shard_id.as_deref(),
            body.doc.original_root.as_deref(),
        ),
    )
    .await?;
    require_object_format(manifest.format)?;

    // Parsing and the placement walk run on the blocking pool (V8 audit P1).
    let (format, page_num) = (manifest.format, body.page_num);
    let (described, page) = run_parse(move || {
        let regions = recover_object_regions(&original, format)?;
        let described: HashSet<u32> = regions.keys().copied().collect();
        Ok((described, page_objects(&regions, page_num)))
    })
    .await?;
    // Fail closed on drift, exactly like `/redaction/describe`: the geometry
    // must be computed over the committed object set, never a partial one.
    let committed: HashSet<u32> = manifest.segments.iter().map(|s| s.segment_id).collect();
    if described != committed {
        tracing::error!(
            content_hash = %content_hash,
            "redaction/page-objects: parsed object set diverges from the committed manifest"
        );
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "parsed object set does not match the committed manifest — refusing to \
             return page geometry.",
        ));
    }

    let page = page.ok_or_else(|| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "page_num does not exist or has no resolvable page geometry.",
        )
    })?;

    Ok(Json(PageObjectsResponse {
        content_hash,
        manifest_version: manifest_version_digest(&manifest).to_string(),
        page,
    }))
}

// ── POST /redaction/stage ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct StageRedactionRequest {
    content_hash: String,
    #[serde(flatten)]
    doc: UploadedDoc,
    page_num: u32,
    /// Decimal token returned as `manifestVersion` by `/redaction/page-objects`.
    manifest_version: String,
    /// Proposed object ids to hide. Canonicalized (deduped, reordered by live
    /// manifest order) before staging — see
    /// [`crate::api::redaction::staging::canonicalize_object_ids`].
    object_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StageRedactionResponse {
    staging_id: String,
    doc_id: String,
    manifest_version: u64,
    object_ids: Vec<String>,
    warnings: Vec<RedactionWarning>,
    #[serde(with = "crate::time_compat::serde_utc")]
    expires_at: time::OffsetDateTime,
}

pub(crate) async fn stage_redaction(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<StageRedactionRequest>,
) -> Result<Json<StageRedactionResponse>, ApiError> {
    require_redact_scope(&auth)?;

    let content_hash = normalize_content_hash(&body.content_hash)?;

    let original = decode_original(&body.doc.original_base64)?;
    let actual = blake3::hash(&original).to_hex().to_string();
    if actual != content_hash {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "uploaded bytes do not hash to content_hash — not the committed document.",
        ));
    }

    // Read the manifest inside the same document lock used by commit.
    let doc_lock = state.redaction_staging.document_lock(&content_hash);
    let _guard = doc_lock.lock().await;

    let manifest = load_object_manifest(
        &state,
        &content_hash,
        ManifestSelector::new(
            body.doc.shard_id.as_deref(),
            body.doc.original_root.as_deref(),
        ),
    )
    .await?;
    require_object_format(manifest.format)?;

    let manifest_version = body.manifest_version.parse::<u64>().map_err(|_| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "manifest_version must be the decimal string from /redaction/page-objects.",
        )
    })?;
    let actual = manifest_version_digest(&manifest);
    if manifest_version != actual {
        return Err(redaction_err(RedactionError::ManifestVersionMismatch {
            expected: manifest_version,
            actual,
        }));
    }

    let object_ids = super::staging::canonicalize_object_ids(&manifest, &body.object_ids)
        .map_err(redaction_err)?;
    // Parsing, the placement walk and the warning scan run on the blocking pool
    // (V8 audit P1). The document lock above is async, so holding it across
    // this await is fine.
    let (format, page_num) = (manifest.format, body.page_num);
    let selected_ids = object_ids.clone();
    let warnings = run_parse(move || {
        let regions = recover_object_regions(&original, format)?;
        let page = page_objects(&regions, page_num)
            .ok_or_else(|| redaction_err(RedactionError::InvalidObjectSelection))?;
        check_page_membership(&page, &selected_ids).map_err(redaction_err)?;

        let borrowed = borrow_regions(&regions);
        let dicts: BTreeMap<u32, &[u8]> = borrowed
            .iter()
            .map(|(&id, &r)| (id, dict_region(r)))
            .collect();
        let selected: Vec<u32> = selected_ids
            .iter()
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        Ok(compute_redaction_warnings(&dicts, &borrowed, &selected))
    })
    .await?;

    if let Some(blocking) = warnings
        .iter()
        .find(|w| w.severity == crate::api::redaction::staging::RedactionWarningSeverity::Blocking)
    {
        return Err(redaction_err(RedactionError::BlockingRedactionWarning {
            code: blocking.code,
        }));
    }

    let staged = state
        .redaction_staging
        .stage(
            &manifest,
            RedactionStageRequest {
                doc_id: content_hash.clone(),
                page_num: body.page_num,
                manifest_version,
                object_ids,
                warnings,
            },
            crate::time_compat::now_utc(),
        )
        .map_err(redaction_err)?;

    Ok(Json(StageRedactionResponse {
        staging_id: staged.staging_id,
        doc_id: staged.entry.doc_id,
        manifest_version: staged.entry.manifest_version,
        object_ids: staged.entry.object_ids,
        warnings: staged.entry.warnings,
        expires_at: staged.entry.expires_at,
    }))
}

/// Every selected id must be an object the page lists. When it is not and the
/// placement walk stopped early, the object may still be on the page, so the
/// refusal says the geometry is incomplete rather than that the selection is
/// invalid (the caller can then redact by object id).
fn check_page_membership(page: &PageObjects, selected: &[String]) -> Result<(), RedactionError> {
    let page_ids: HashSet<&str> = page.objects.iter().map(|o| o.object_id.as_str()).collect();
    if selected.iter().all(|id| page_ids.contains(id.as_str())) {
        return Ok(());
    }
    Err(if page.geometry_complete {
        RedactionError::InvalidObjectSelection
    } else {
        RedactionError::PageGeometryIncomplete
    })
}

// ── POST /redaction/commit ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct CommitRedactionRequest {
    content_hash: String,
    #[serde(flatten)]
    doc: UploadedDoc,
    staging_id: String,
    /// Recipient field element (canonical decimal string), as in `POST /redaction/redact`.
    recipient_id: String,
}

pub(crate) async fn commit_redaction(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<CommitRedactionRequest>,
) -> Result<Json<super::types::RedactionRedactResponse>, ApiError> {
    require_redact_scope(&auth)?;

    let content_hash = normalize_content_hash(&body.content_hash)?;

    let original = decode_original(&body.doc.original_base64)?;
    let actual = blake3::hash(&original).to_hex().to_string();
    if actual != content_hash {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "uploaded bytes do not hash to content_hash — not the committed document.",
        ));
    }

    let doc_lock = state.redaction_staging.document_lock(&content_hash);
    let _guard = doc_lock.lock().await;

    // Load the *live* manifest — commit re-validates against current state, not
    // whatever was live when staging happened (ADR-0037 Commit Rules).
    let manifest = load_object_manifest(
        &state,
        &content_hash,
        ManifestSelector::new(
            body.doc.shard_id.as_deref(),
            body.doc.original_root.as_deref(),
        ),
    )
    .await?;
    require_object_format(manifest.format)?;

    // `prepare_commit` needs the recomputed warnings up front to detect drift
    // and blocking severity; recompute against the *staged* object_ids (not
    // anything from this request) so a digest change only reflects a real
    // manifest/relationship change, matching ADR-0037's "commit re-validates
    // the staging entry". This peek performs no expiry/version/warning
    // validation itself — `prepare_commit` below does all of that.
    let staged_object_ids = state
        .redaction_staging
        .peek_pending_object_ids(&content_hash, &body.staging_id)
        .map_err(redaction_err)?;

    let selected: Vec<u32> = staged_object_ids
        .iter()
        .filter_map(|s| s.parse::<u32>().ok())
        .collect();
    // Parsing and the warning scan run on the blocking pool (V8 audit), like
    // stage above; the document comes back for the redaction itself.
    let format = manifest.format;
    let (original, recomputed_warnings) = run_parse(move || {
        let warnings = {
            let regions = recover_object_regions(&original, format)?;
            let borrowed = borrow_regions(&regions);
            let dicts: BTreeMap<u32, &[u8]> = borrowed
                .iter()
                .map(|(&id, &r)| (id, dict_region(r)))
                .collect();
            compute_redaction_warnings(&dicts, &borrowed, &selected)
        };
        Ok((original, warnings))
    })
    .await?;

    let now = crate::time_compat::now_utc();

    let entry = state
        .redaction_staging
        .prepare_commit(
            &content_hash,
            &body.staging_id,
            &manifest,
            &recomputed_warnings,
            now,
        )
        .map_err(redaction_err)?;

    let redacted_set: HashSet<u32> = entry
        .object_ids
        .iter()
        .filter_map(|s| s.parse::<u32>().ok())
        .collect();
    validate_redaction_selection(&manifest, &redacted_set)?;

    let response = perform_redaction(
        &state,
        original,
        &manifest,
        &redacted_set,
        &body.recipient_id,
        false,
    )
    .await?;

    let resulting_manifest_version = manifest_version_digest(&manifest);
    state
        .redaction_staging
        .mark_consumed(
            &content_hash,
            &body.staging_id,
            resulting_manifest_version,
            now,
        )
        .map_err(redaction_err)?;

    Ok(response)
}

fn redaction_err(e: RedactionError) -> ApiError {
    let status = match e {
        RedactionError::ObjectNotFound { .. }
        | RedactionError::ManifestVersionMismatch { .. }
        | RedactionError::InvalidObjectSelection
        | RedactionError::PageGeometryIncomplete
        | RedactionError::InvalidObjectGeometry { .. } => StatusCode::UNPROCESSABLE_ENTITY,
        RedactionError::AlreadyRedacted { .. } => StatusCode::CONFLICT,
        RedactionError::StagingNotFound => StatusCode::NOT_FOUND,
        RedactionError::StagingExpired | RedactionError::StagingStale => StatusCode::CONFLICT,
        RedactionError::StagingAlreadyConsumed => StatusCode::CONFLICT,
        RedactionError::BlockingRedactionWarning { .. } => StatusCode::UNPROCESSABLE_ENTITY,
        RedactionError::ProofGenerationFailed | RedactionError::ManifestUpdateConflict => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    (
        status,
        Json(
            serde_json::to_value(&e)
                .unwrap_or_else(|_| serde_json::json!({ "error": "redaction_error" })),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk::pdf_page_objects::PageObject;

    fn page(ids: &[&str], geometry_complete: bool) -> PageObjects {
        PageObjects {
            page_num: 0,
            page_width: 100.0,
            page_height: 100.0,
            rotation: 0,
            objects: ids
                .iter()
                .map(|id| PageObject {
                    object_id: (*id).to_string(),
                    kind: "image",
                    label: String::new(),
                    x: 0.0,
                    y: 0.0,
                    w: 1.0,
                    h: 1.0,
                })
                .collect(),
            geometry_complete,
        }
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn listed_objects_pass_whether_or_not_the_walk_finished() {
        assert_eq!(
            check_page_membership(&page(&["6"], true), &ids(&["6"])),
            Ok(())
        );
        assert_eq!(
            check_page_membership(&page(&["6"], false), &ids(&["6"])),
            Ok(())
        );
    }

    #[test]
    fn an_unlisted_object_on_a_complete_page_is_an_invalid_selection() {
        assert_eq!(
            check_page_membership(&page(&["6"], true), &ids(&["6", "9"])),
            Err(RedactionError::InvalidObjectSelection),
            "the walk placed everything, so 9 is really not on this page"
        );
    }

    /// Review finding on the V8 P1 fix: a budget-limited walk must not turn
    /// "unknown" into "invalid".
    #[test]
    fn an_unlisted_object_on_an_incomplete_page_is_undecided_not_invalid() {
        assert_eq!(
            check_page_membership(&page(&["6"], false), &ids(&["6", "9"])),
            Err(RedactionError::PageGeometryIncomplete),
            "9 may be on this page but unplaced, so the selection is not invalid"
        );
    }
}
