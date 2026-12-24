//! `POST /redaction/redact` — Olympus-owned segment redaction (ADR-0030 shape,
//! ADR-0048 step 5 V5 bundle).
//!
//! Given the (already-committed) original document and the segment ids to hide,
//! apply the committed format's redaction transform
//! ([`crate::zk::segment::apply_redaction_with_spans`]) and return the redacted
//! artifact plus the **V5 signed-Merkle bundle** bound to it. The transform is
//! in-place NUL-fill for traditional PDF / text, and a canonical re-emit for
//! OOXML (Stored ZIP) and modern (xref-stream) PDFs. The uploaded bytes must
//! match the on-ledger document — their BLAKE3 hash resolves the manifest, and
//! the manifest's variable-depth root re-keys the ledger lookup (SR-DEC-1:
//! `content_hash` is NOT shipped in the bundle).

use std::collections::HashSet;

use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::STANDARD, Engine as _};

use olympus_crypto::signature_envelope::SlhDsaSigningKey;

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::{self, AppState};
use crate::zk::segment::{apply_redaction_with_spans, SegmentFormat};

use super::bundle_v5::{self, V5Bundle, V5Error};
use super::cpu::run_parse;
use super::embedded::embed_in_pdf;
use super::manifest::{load_object_manifest, validate_redaction_selection, ManifestSelector};
use super::staging::RedactionWarning;
use super::table::{TableError, TableSegment};
use super::types::{
    err, require_redact_scope, ApiError, RedactionRedactRequest, RedactionRedactResponse,
};

pub(crate) async fn redact_redaction(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<RedactionRedactRequest>,
) -> Result<Json<RedactionRedactResponse>, ApiError> {
    require_redact_scope(&auth)?;

    let original = STANDARD.decode(body.original_base64.trim()).map_err(|e| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("original_base64: invalid base64: {e}"),
        )
    })?;

    // content_hash = BLAKE3 of the raw bytes. It resolves the manifest and keys
    // the per-segment blinding derivation, but is NOT shipped in the bundle
    // (SR-DEC-1 — it was a whole-document confirmation oracle).
    let content_hash = blake3::hash(&original).to_hex().to_string();

    let manifest = load_object_manifest(
        &state,
        &content_hash,
        ManifestSelector::new(body.shard_id.as_deref(), body.original_root.as_deref()),
    )
    .await?;

    // Producer rules (ADR-0030 §3): every redacted id must exist, and refuse an
    // all-redacted or none-redacted disclosure. The verifier accepts both; only
    // the producer declines to mint them.
    let redacted_set: HashSet<u32> = body.redacted_obj_ids.iter().copied().collect();
    validate_redaction_selection(&manifest, &redacted_set)?;

    perform_redaction(
        &state,
        original,
        &manifest,
        &redacted_set,
        &body.recipient_id,
        body.embed_proof,
    )
    .await
}

/// The shared core of `POST /redaction/redact` and the ADR-0037
/// `commit_redaction` step: apply the committed format's redaction transform
/// and assemble + sign the V5 bundle bound to it.
///
/// Callers own selection validation (`validate_redaction_selection` and, for
/// the staged flow, the staging table's warning/version checks) — this
/// function assumes `redacted_set` is already a validated, non-empty,
/// non-total subset of `manifest`'s segments.
pub(crate) async fn perform_redaction(
    state: &AppState,
    original: Vec<u8>,
    manifest: &crate::zk::segment::SegmentManifest,
    redacted_set: &HashSet<u32>,
    recipient_id: &str,
    embed_proof: bool,
) -> Result<Json<RedactionRedactResponse>, ApiError> {
    // The server blind secret is required to publish revealed-segment blindings
    // (it was also required at ingest to build the manifest).
    let blind_secret = state::secret_bytes(&state.redaction_blind_secret).ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "OLYMPUS_REDACTION_BLIND_SECRET unavailable — cannot issue object redactions.",
        )
    })?;
    let signing_key = state.redaction_pq_key.as_ref().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Redaction SLH-DSA signing key unavailable: provision OLYMPUS_REDACTION_PQ_KEY_FILE.",
        )
    })?;

    // Rebuilding the artifact re-parses the document and the bundle is
    // SLH-DSA-signed: CPU work that runs on the blocking pool (V8 audit).
    let content_hash = blake3::hash(&original).to_hex();
    let blind_secret = zeroize::Zeroizing::new(*blind_secret);
    let signing_key = std::sync::Arc::clone(signing_key);
    let (task_manifest, task_set) = (manifest.clone(), redacted_set.clone());
    let task_recipient = recipient_id.to_owned();
    let (artifact, bundle, warnings) = run_parse(move || {
        let (artifact, bundle) = produce_bundle(
            &original,
            &task_manifest,
            &task_set,
            &task_recipient,
            blind_secret.as_slice(),
            &signing_key,
        )
        .map_err(produce_err)?;
        let warnings = width_warnings(&original, &task_manifest, &task_set)
            .map_err(|e| produce_err(e.into()))?;
        Ok((artifact, bundle, warnings))
    })
    .await?;

    tracing::info!(
        content_hash = %content_hash,
        recipient_id = %recipient_id.trim(),
        format = %manifest.format.as_tag(),
        segment_count = bundle.segment_count,
        redacted = redacted_set.len(),
        "redaction_redact_v5",
    );

    let embedded = if embed_proof {
        let json = serde_json::to_vec(&bundle).map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("bundle: serialize: {e}"),
            )
        })?;
        embed_in_pdf(&artifact, &json)
    } else {
        None
    };

    Ok(Json(RedactionRedactResponse {
        proof_embedded: embedded.is_some(),
        redacted_base64: STANDARD.encode(embedded.as_ref().unwrap_or(&artifact)),
        bundle,
        warnings,
    }))
}

/// Warn about hidden PDF words whose width the artifact still shows (threat model T4b).
fn width_warnings(
    original: &[u8],
    manifest: &crate::zk::segment::SegmentManifest,
    redacted: &HashSet<u32>,
) -> Result<Vec<RedactionWarning>, crate::zk::segment::SegmentError> {
    #[cfg(feature = "textrun-segmenter")]
    if manifest.format == SegmentFormat::PdfTextRun {
        use super::staging::{RedactionWarningCode, RedactionWarningSeverity};
        let words = crate::zk::segment::pdf_textrun::measurable_words(original, redacted)?;
        if !words.is_empty() {
            return Ok(vec![RedactionWarning {
                code: RedactionWarningCode::WordWidth,
                severity: RedactionWarningSeverity::Warning,
                message: format!(
                    "{} hidden word(s) can still be measured: this PDF places the text after \
                     them separately, so the gap shows how wide they were. That can be enough \
                     to pick one name from a short list. If it matters, do not share this file: \
                     commit the PDF at object granularity and hide the whole text block.",
                    words.len()
                ),
                object_ids: words.iter().map(u32::to_string).collect(),
            }]);
        }
    }
    #[cfg(not(feature = "textrun-segmenter"))]
    let _ = (original, manifest, redacted);
    Ok(Vec::new())
}

/// Failure from the pure producer core, [`produce_bundle`].
#[derive(Debug, thiserror::Error)]
pub enum ProduceError {
    /// The committed format's redaction transform refused the input.
    #[error("redact: {0}")]
    Segment(#[from] crate::zk::segment::SegmentError),
    /// A manifest segment has no span in the produced artifact. The segmenter
    /// is supposed to emit one span per committed segment, so this is an
    /// internal inconsistency, not a caller error.
    #[error("segment {0} missing from the produced artifact spans")]
    MissingSpan(u32),
    /// Structural / signing failure while assembling the V5 bundle.
    #[error("bundle: {0}")]
    Bundle(#[from] V5Error),
}

/// Apply the committed format's redaction transform and assemble + sign the V5
/// bundle bound to it — the **entire producer path**, with both secrets passed
/// in explicitly and no `AppState`, database, or HTTP dependency.
///
/// Split out of [`perform_redaction`] so the producer→verifier round-trip gate
/// (`tests/redaction_producer_verifier_round_trip.rs`, ADR-0030 §3) drives the
/// *shipping* producer rather than a second implementation of it. That gate is
/// the control whose absence was carried as `I-01` in the V6 audit: the offline
/// verifiers were only ever fed hand-built vectors, so a producer/verifier drift
/// could — and once did (`A1-01`) — reach `main` with every test green.
///
/// Keep this function free of `AppState`: the moment it needs one, the gate has
/// to reconstruct server state and will drift back towards re-implementing the
/// path it is supposed to be checking.
pub fn produce_bundle(
    original: &[u8],
    manifest: &crate::zk::segment::SegmentManifest,
    redacted_set: &HashSet<u32>,
    recipient_id: &str,
    blind_secret: &[u8],
    signing_key: &SlhDsaSigningKey,
) -> Result<(Vec<u8>, V5Bundle), ProduceError> {
    let (artifact, segments) =
        build_redaction_artifact(original, manifest, redacted_set, blind_secret)?;
    let bundle = bundle_v5::assemble_and_sign(
        &manifest.original_root_hex,
        manifest.format.as_tag(),
        recipient_id.trim(),
        segments,
        signing_key,
    )?;
    Ok((artifact, bundle))
}

/// Build the artifact and the version-independent BLAKE3 segment table.
/// The cross-language fixture generators also use this transform.
#[doc(hidden)]
pub fn build_redaction_artifact(
    original: &[u8],
    manifest: &crate::zk::segment::SegmentManifest,
    redacted_set: &HashSet<u32>,
    blind_secret: &[u8],
) -> Result<(Vec<u8>, Vec<TableSegment>), ProduceError> {
    let content_digest = blake3::hash(original);
    let content_hash_raw = content_digest.as_bytes();

    let redacted_obj_ids: Vec<u32> = redacted_set.iter().copied().collect();

    // Apply the committed format's redaction transform and capture each segment's
    // byte span in the produced artifact (ADR-0030 §2a).
    let (artifact, spans) = apply_redaction_with_spans(original, manifest, &redacted_obj_ids)?;
    let span_by_id: std::collections::HashMap<u32, (u64, u64)> = spans
        .iter()
        .map(|s| (s.segment_id, (s.artifact_offset, s.artifact_length)))
        .collect();

    // Only the Office formats bind a part-name label into a leaf (`ooxml-word`
    // labels its part segments and no word); every other format keys solely on the
    // segment id, so its label is None in the bundle.
    let is_ooxml = matches!(
        manifest.format,
        SegmentFormat::OoxmlPart | SegmentFormat::OoxmlWord
    );

    let mut segments: Vec<TableSegment> = Vec::with_capacity(manifest.segments.len());
    for seg in &manifest.segments {
        let id = seg.segment_id;
        let &(artifact_offset, artifact_length) =
            span_by_id.get(&id).ok_or(ProduceError::MissingSpan(id))?;
        let redacted = redacted_set.contains(&id);
        let label = if is_ooxml { seg.label.clone() } else { None };
        let (blinding_hex, leaf_hex) = if redacted {
            (None, Some(seg.leaf_hex.clone()))
        } else {
            // Bound to the manifest's format and shard, exactly as the
            // segmenter derived it at ingest (deep audit A3-P1-1).
            let blinding = manifest.blinding(blind_secret, content_hash_raw, id);
            (Some(hex::encode(*blinding)), None)
        };
        segments.push(TableSegment {
            segment_id: id,
            redacted,
            artifact_offset,
            artifact_length,
            label,
            blinding_hex,
            leaf_hex,
        });
    }

    Ok((artifact, segments))
}

/// Map a producer-core error to an HTTP status, preserving the split the
/// handler had before [`produce_bundle`] was extracted: a refused transform is
/// the caller's `422`, a missing span is our `500`, and bundle assembly keeps
/// [`table_err`]'s finer-grained mapping.
fn produce_err(e: ProduceError) -> ApiError {
    match e {
        ProduceError::Segment(_) => err(StatusCode::UNPROCESSABLE_ENTITY, &format!("{e}")),
        ProduceError::MissingSpan(_) => err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        ProduceError::Bundle(V5Error::Table(inner)) => table_err(inner),
        ProduceError::Bundle(_) => err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
    }
}

/// Map a shared segment-table assembly error to an HTTP status: caller-shape problems (bad
/// recipient id, structural rules) are `422`; everything else is `500`.
fn table_err(e: TableError) -> ApiError {
    let status = match e {
        TableError::NonCanonicalDecimal { .. }
        | TableError::NonCanonicalHex { .. }
        | TableError::CountMismatch { .. }
        | TableError::TooManySegments { .. }
        | TableError::NonAscendingIds(_)
        | TableError::BadOoxmlStructure(_)
        | TableError::BadFormat => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(status, &format!("bundle: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn does_not_fall_back_to_the_ingest_signing_key() {
        let mut state = AppState::new(None);
        state.ingest_signing_key = Some(std::sync::Arc::new(zeroize::Zeroizing::new([1; 32])));
        state.redaction_blind_secret = Some(std::sync::Arc::new(zeroize::Zeroizing::new([2; 32])));
        let original = b"hide this\nkeep this\n";
        let manifest = crate::zk::segment::segment_document(
            original,
            crate::zk::segment::BlindInput {
                secret: &[2; 32],
                shard_id: "files",
            },
        )
        .unwrap();
        let refusal = perform_redaction(
            &state,
            original.to_vec(),
            &manifest,
            &HashSet::from([0]),
            "1",
            false,
        )
        .await;
        let Err((status, body)) = refusal else {
            panic!("redaction must refuse without the dedicated V5 issuer");
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.0["detail"]
            .as_str()
            .unwrap()
            .contains("OLYMPUS_REDACTION_PQ_KEY_FILE"));
    }
}
