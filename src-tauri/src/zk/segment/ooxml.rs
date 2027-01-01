//! OOXML (`.docx` / `.xlsx` / `.pptx`) package-part segmenter (ADR-0026 Phase 3).
//!
//! An OOXML file is a ZIP of XML/media **parts**. Unlike PDF/text there is no
//! meaningful in-place byte zero-fill at the container level (entries are
//! DEFLATE-compressed with per-entry CRCs), so we define a **canonical package**
//! and commit one hiding leaf per part:
//!
//! * **Canonical package** — parts sorted by name, **Stored** (uncompressed),
//!   fixed/zeroed ZIP metadata. The committed leaves depend only on
//!   `(segment_id, part_name, decompressed_payload)`, so the root is
//!   deterministic regardless of the source package's compression or entry order
//!   (idempotent re-ingest, ADR-0026 §3).
//! * **Segment** — one part. `segment_id` is the part's 0-based index in the
//!   canonical (sorted) order; `label` is the part name. The leaf is keyed by
//!   `segment_id.to_be_bytes()` (so the generic producer's revealed-blinding
//!   re-derivation works unchanged) and the part **name is bound into the leaf
//!   content** (`lp(name) || payload`) so a rename cannot move a payload under
//!   another part's identity.
//! * **Redaction** — **empty** the selected parts' payloads (to 0 bytes) and
//!   re-emit the canonical package (ADR-0034 format-specific sanitization: the
//!   structural null for a ZIP package part is an emptied entry, not an in-place
//!   byte fill). Every non-redacted part's `(name, payload)` is byte-identical,
//!   so its leaf recomputes unchanged; the redacted parts' entries survive (names
//!   visible) but their content is destroyed. Emptying to 0 bytes is **length-
//!   hiding**: the artifact discloses *that* a part was redacted, never its
//!   original byte size (closing the size oracle of the rejected width-preserving
//!   space-fill). The redacted part's true leaf is carried in the bundle
//!   (`leaf_hex`), so the 0-length entry never enters a verifier computation.
//!
//! Pure-Rust `zip` read/write only — no Office renderer, no native lib (the
//! explicit reason ADR-0023/0024 were rejected).

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

use olympus_crypto::container::ooxml as container_ooxml;
use olympus_crypto::length_prefixed as lp;
#[cfg(test)]
use olympus_crypto::redaction::{commitment, content_digest, leaf as v4_leaf};
use zeroize::Zeroizing;

use crate::zk::segment::{
    variable_depth_fold_root, variable_geometry, BlindInput, Segment, SegmentError, SegmentFormat,
    SegmentManifest, SegmentSpan, Segmenter, MAX_INFLATE,
};

/// The OOXML [`Segmenter`].
pub struct OoxmlSegmenter;

// The canonical verifier profile intentionally uses the classic EOCD record,
// whose entry-count field is u16. Avoid emitting a 65,536-part ZIP64 package at
// the global V3 boundary that the offline verifiers would correctly reject as a
// different container profile.
const MAX_OOXML_PARTS: usize = u16::MAX as usize;

fn malformed(detail: String) -> SegmentError {
    SegmentError::Malformed {
        format: "ooxml-part",
        detail,
    }
}

/// Parse a ZIP/OOXML package into `(part_name, decompressed_payload)` pairs,
/// skipping directory entries, **sorted by name** (the canonical order). Rejects
/// duplicate names so the `segment_id → name` mapping is unambiguous.
pub(super) fn read_parts(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, SegmentError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| malformed(format!("not a readable ZIP: {e}")))?;
    if archive.len() > MAX_OOXML_PARTS {
        return Err(SegmentError::TooManySegments {
            found: archive.len(),
            max: MAX_OOXML_PARTS,
        });
    }
    // `archive.len()` comes from the (attacker-influenced) central directory;
    // clamp the speculative allocation.
    let mut parts: Vec<(String, Vec<u8>)> = Vec::with_capacity(archive.len());
    // Cumulative decompression budget across ALL entries — a zip/deflate bomb
    // (small compressed, gigabytes inflated) must not OOM the server. Mirrors the
    // modern-PDF `inflate` cap; over-budget → Malformed → chunk fallback.
    let mut remaining = MAX_INFLATE;
    for i in 0..archive.len() {
        let f = archive
            .by_index(i)
            .map_err(|e| malformed(format!("entry {i}: {e}")))?;
        if f.is_dir() {
            continue;
        }
        let name = f
            .name()
            .map_err(|e| malformed(format!("entry {i}: {e}")))?
            .to_string();
        let mut payload = Vec::new();
        // Read at most `remaining + 1` so an over-budget entry is detected without
        // buffering the whole bomb. `take` consumes `f`; name is already captured.
        f.take(remaining as u64 + 1)
            .read_to_end(&mut payload)
            .map_err(|e| malformed(format!("read entry {name}: {e}")))?;
        if payload.len() > remaining {
            return Err(malformed(
                "ooxml package decompresses past the size cap".to_string(),
            ));
        }
        remaining -= payload.len();
        parts.push((name, payload));
    }
    parts.sort_by(|a, b| a.0.cmp(&b.0));
    for w in parts.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(malformed(format!("duplicate part name {}", w[0].0)));
        }
    }
    Ok(parts)
}

/// The leaf content input for a part: `lp(part_name) || payload`. Binding the
/// length-prefixed name (ADR-0005) prevents a payload from being relabelled
/// under another part's identity without changing the leaf.
pub(super) fn part_content_bytes(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = lp(name.as_bytes());
    v.extend_from_slice(payload);
    v
}

/// Resolve the package skeleton that cannot be emptied. `[Content_Types].xml`
/// and the root relationship part are universally mandatory; the main document
/// part is discovered from the package-level `officeDocument` relationship so a
/// non-standard (but valid) target name cannot bypass the guard.
pub(super) fn structural_part_names(
    parts: &[(String, Vec<u8>)],
) -> Result<HashSet<String>, SegmentError> {
    use quick_xml::events::Event;
    use quick_xml::{Reader, XmlVersion};

    let mut protected =
        HashSet::from(["[Content_Types].xml".to_string(), "_rels/.rels".to_string()]);
    // An empty `.xml`/`.rels` payload is not an XML document and can invalidate
    // the package even when the part is not the main officeDocument target
    // (worksheets, styles, comments, relationship parts, etc.). Without a
    // schema-specific valid replacement, fail closed and restrict whole-part
    // redaction to non-XML payloads.
    protected.extend(
        parts
            .iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                lower.ends_with(".xml") || lower.ends_with(".rels")
            })
            .map(|(name, _)| name.clone()),
    );
    let rels = parts
        .iter()
        .find(|(name, _)| name == "_rels/.rels")
        .map(|(_, payload)| payload.as_slice())
        .ok_or_else(|| malformed("OOXML package has no root relationship part".to_string()))?;
    if !parts.iter().any(|(name, _)| name == "[Content_Types].xml") {
        return Err(malformed(
            "OOXML package has no [Content_Types].xml part".to_string(),
        ));
    }

    let mut reader = Reader::from_reader(rels);
    reader.config_mut().trim_text(true);
    let mut office_target: Option<String> = None;
    let mut package_namespace = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) if e.name().as_ref() == "Relationships" => {
                for attr in e.attributes().with_checks(true) {
                    let attr =
                        attr.map_err(|e| malformed(format!("bad root relationship: {e}")))?;
                    if attr.key.as_ref() == "xmlns" {
                        let value = attr
                            .normalized_value(XmlVersion::Implicit1_0)
                            .map_err(|e| malformed(format!("bad relationship namespace: {e}")))?;
                        package_namespace = value.as_ref()
                            == "http://schemas.openxmlformats.org/package/2006/relationships";
                    } else if attr.key.as_ref().contains(':') {
                        return Err(malformed(
                            "root relationship uses a non-package namespace attribute".to_string(),
                        ));
                    }
                }
                if !package_namespace {
                    return Err(malformed(
                        "root relationships element is not in the package relationship namespace"
                            .to_string(),
                    ));
                }
            }
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) if e.name().as_ref() == "Relationship" => {
                if !package_namespace {
                    return Err(malformed(
                        "Relationship is outside the package relationship namespace".to_string(),
                    ));
                }
                let mut rel_type = None;
                let mut target = None;
                let mut external = false;
                let mut target_mode_seen = false;
                for attr in e.attributes().with_checks(true) {
                    let attr =
                        attr.map_err(|e| malformed(format!("bad root relationship: {e}")))?;
                    if attr.key.as_ref().contains(':') || attr.key.as_ref() == "xmlns" {
                        return Err(malformed(
                            "Relationship uses a non-package namespace attribute".to_string(),
                        ));
                    }
                    let value = attr
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(|e| malformed(format!("bad root relationship value: {e}")))?
                        .into_owned();
                    match attr.key.as_ref() {
                        "Type" if rel_type.is_none() => rel_type = Some(value),
                        "Target" if target.is_none() => target = Some(value),
                        "TargetMode" if !target_mode_seen => {
                            target_mode_seen = true;
                            external = value.eq_ignore_ascii_case("external");
                        }
                        "Type" | "Target" | "TargetMode" => {
                            return Err(malformed(
                                "Relationship contains a duplicate security-relevant attribute"
                                    .to_string(),
                            ));
                        }
                        _ => {}
                    }
                }
                if rel_type
                    .as_deref()
                    .is_some_and(|v| v.ends_with("/officeDocument"))
                {
                    if external {
                        return Err(malformed(
                            "officeDocument relationship cannot be external".to_string(),
                        ));
                    }
                    let raw = target.ok_or_else(|| {
                        malformed("officeDocument relationship has no Target".to_string())
                    })?;
                    let normalized = raw.trim_start_matches('/');
                    if normalized.is_empty()
                        || normalized.contains('\\')
                        || normalized.split('/').any(|c| matches!(c, "" | "." | ".."))
                    {
                        return Err(malformed(
                            "officeDocument relationship has an unsafe Target".to_string(),
                        ));
                    }
                    if office_target.replace(normalized.to_string()).is_some() {
                        return Err(malformed(
                            "OOXML package has multiple officeDocument relationships".to_string(),
                        ));
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(malformed(format!("invalid root relationship XML: {e}"))),
        }
    }
    let target = office_target
        .ok_or_else(|| malformed("OOXML package has no officeDocument relationship".to_string()))?;
    if !parts.iter().any(|(name, _)| name == &target) {
        return Err(malformed(format!(
            "officeDocument target {target:?} is absent from the package"
        )));
    }
    protected.insert(target);
    Ok(protected)
}

/// Re-emit `parts` as a canonical **Stored** ZIP: sorted order (as supplied),
/// no compression, metadata pinned to a fixed 1980-01-01 epoch. Deterministic
/// output — see audit finding I-02 for why the epoch is pinned explicitly rather
/// than taken from the `zip` crate's write default.
///
/// The bytes come from [`olympus_crypto::container::ooxml`] so this producer and
/// the conformance-vector generator share one writer (audit V6 `I-01`).
pub(super) fn build_canonical_zip(parts: &[(String, Vec<u8>)]) -> Result<Vec<u8>, SegmentError> {
    container_ooxml::write_canonical_stored_zip(parts).map_err(|e| malformed(e.to_string()))
}

/// Re-derive the canonical parts from the committed original bytes and empty the
/// `redacted_ids` payloads — the shared body of [`OoxmlSegmenter::apply_redaction`]
/// and its spans variant. `segment_id == sorted index` (the canonical order),
/// matching `extract`; fails closed if the upload's part set / names disagree with
/// the committed manifest.
fn redacted_parts(
    bytes: &[u8],
    manifest: &SegmentManifest,
    redacted_ids: &[u32],
) -> Result<Vec<(String, Vec<u8>)>, SegmentError> {
    let mut parts = read_parts(bytes)?;
    if parts.len() != manifest.segments.len() {
        return Err(malformed(format!(
            "artifact has {} parts but the committed manifest has {}",
            parts.len(),
            manifest.segments.len()
        )));
    }

    let protected = structural_part_names(&parts)?;
    let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
    for &id in &redacted {
        let idx = id as usize;
        if idx >= parts.len() {
            return Err(SegmentError::UnknownSegment(id));
        }
        // Fail closed if the re-derived part name disagrees with the manifest
        // label at this index (would mean the upload isn't the committed doc).
        let label = manifest
            .segments
            .iter()
            .find(|s| s.segment_id == id)
            .and_then(|s| s.label.as_deref());
        if label != Some(parts[idx].0.as_str()) {
            return Err(malformed(format!(
                "part-name mismatch at segment {id}: manifest {label:?} vs artifact {:?}",
                parts[idx].0
            )));
        }
        if protected.contains(&parts[idx].0) {
            return Err(SegmentError::StructuralPart {
                id,
                label: parts[idx].0.clone(),
            });
        }
    }

    for (idx, part) in parts.iter_mut().enumerate() {
        if redacted.contains(&(idx as u32)) {
            // Empty the payload to 0 bytes: length-hiding (ADR-0034) — the entry
            // (name) survives, the content and its original size are destroyed.
            part.1.clear();
        }
    }
    Ok(parts)
}

/// Map each entry name in a produced canonical **Stored** ZIP to its
/// `(data_offset, payload_len)`. The local-file **DATA** offset is
/// `header_start + 30 + file_name_len + extra_field_len` (the ZIP local file
/// header is a fixed 30-byte prefix, then the name, then the extra field — APPNOTE
/// §4.3.7), mirroring the `zip` crate's own `find_data_start` without forcing a
/// full re-decompression of every entry. For a Stored entry the uncompressed
/// `size` IS the on-disk data length, so `artifact[offset..offset+len]` is the
/// raw payload (ADR-0030 §3 `ooxml-part`).
pub(super) fn stored_data_spans(
    artifact: &[u8],
) -> Result<HashMap<String, (u64, u64)>, SegmentError> {
    container_ooxml::stored_data_spans(artifact).map_err(|e| malformed(e.to_string()))
}

impl Segmenter for OoxmlSegmenter {
    fn format(&self) -> SegmentFormat {
        SegmentFormat::OoxmlPart
    }

    fn extract(
        &self,
        bytes: &[u8],
        blind: BlindInput<'_>,
    ) -> Result<SegmentManifest, SegmentError> {
        let content_hash = blake3::hash(bytes);
        let parts = read_parts(bytes)?;
        if parts.is_empty() {
            return Err(SegmentError::Unsupported("ooxml-part"));
        }
        if parts.len() > MAX_OOXML_PARTS {
            return Err(SegmentError::TooManySegments {
                found: parts.len(),
                max: MAX_OOXML_PARTS,
            });
        }

        let mut segments = Vec::with_capacity(parts.len());
        let mut leaves = Vec::with_capacity(parts.len());
        for (idx, (name, payload)) in parts.iter().enumerate() {
            let segment_id = idx as u32;
            let seg_id: u32 = segment_id;
            let content_bytes = Zeroizing::new(part_content_bytes(name, payload));
            let leaf_fr = blind.leaf(
                self.format(),
                content_hash.as_bytes(),
                seg_id,
                &content_bytes,
            );
            leaves.push(leaf_fr);
            segments.push(Segment {
                segment_id,
                label: Some(name.clone()),
                generation: 0,
                // OOXML redaction re-canonicalises from the original bytes rather
                // than slicing a byte range, so offset is unused; length is the
                // payload size for the producer UI.
                byte_offset: 0,
                byte_length: payload.len() as u64,
                leaf_hex: hex::encode(leaf_fr),
            });
        }

        // ADR-0030 §1 variable-depth fold over the real part leaves. A package
        // with a single part (N=1) surfaces as `TooFewSegments`, routing the
        // ingest caller to the (non-redactable) chunk fallback.
        let root = variable_depth_fold_root(&leaves)?;
        let (tree_depth, max_leaves) = variable_geometry(segments.len());
        Ok(SegmentManifest {
            format: SegmentFormat::OoxmlPart,
            shard_id: blind.shard_id.to_owned(),
            segments,
            original_root_hex: hex::encode(root),
            tree_depth,
            max_leaves,
        })
    }

    fn apply_redaction(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<Vec<u8>, SegmentError> {
        build_canonical_zip(&redacted_parts(bytes, manifest, redacted_ids)?)
    }

    /// The output spans are the local-file **DATA** offsets of the produced
    /// canonical Stored ZIP (ADR-0030 §2a / §3 `ooxml-part`): the verifier slices
    /// `artifact[offset..offset+length]` as the raw uncompressed payload and
    /// reconstructs the leaf over `lp(label) || payload`, with no ZIP parsing.
    fn apply_redaction_with_spans(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        let parts = redacted_parts(bytes, manifest, redacted_ids)?;
        let artifact = build_canonical_zip(&parts)?;
        let by_name = stored_data_spans(&artifact)?;
        let spans = manifest
            .segments
            .iter()
            .map(|s| {
                let name = s.label.as_deref().ok_or_else(|| {
                    malformed(format!("segment {} has no part-name label", s.segment_id))
                })?;
                let &(offset, length) = by_name.get(name).ok_or_else(|| {
                    malformed(format!("part {name:?} absent from the rebuilt package"))
                })?;
                Ok(SegmentSpan {
                    segment_id: s.segment_id,
                    artifact_offset: offset,
                    artifact_length: length,
                })
            })
            .collect::<Result<Vec<_>, SegmentError>>()?;
        Ok((artifact, spans))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const SECRET: BlindInput<'static> = BlindInput {
        secret: &[0x5au8; 32],
        shard_id: "test-shard",
    };

    /// Build a deflate-compressed package (mimics a real `.docx`) so `read_parts`
    /// exercises decompression. Parts are written in the given (unsorted) order.
    fn build_pkg(parts: &[(&str, &[u8])]) -> Vec<u8> {
        use zip::write::SimpleFileOptions;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for (name, payload) in parts {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(payload).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    const ROOT_RELS: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

    fn sample_docx() -> Vec<u8> {
        build_pkg(&[
            (
                "word/document.xml",
                b"<w:document>hello public world</w:document>",
            ),
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", ROOT_RELS),
            ("word/media/secret.bin", b"hello secret world"),
        ])
    }

    #[test]
    fn extract_sorts_parts_and_root_recomputes() {
        let docx = sample_docx();
        let m = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        assert_eq!(m.format, SegmentFormat::OoxmlPart);
        assert_eq!(m.segments.len(), 4);
        // Sorted by name → deterministic segment_id assignment.
        let labels: Vec<&str> = m
            .segments
            .iter()
            .map(|s| s.label.as_deref().unwrap())
            .collect();
        assert_eq!(
            labels,
            vec![
                "[Content_Types].xml",
                "_rels/.rels",
                "word/document.xml",
                "word/media/secret.bin"
            ]
        );
        assert_eq!(
            m.segments.iter().map(|s| s.segment_id).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(m.recompute_root().unwrap(), m.original_root_hex);
    }

    #[test]
    fn re_ingesting_the_same_bytes_is_idempotent() {
        // The blinding binds `content_hash = blake3(uploaded bytes)` (ADR-0026),
        // so re-ingesting the IDENTICAL file reproduces the same root — the
        // property the insert-or-ignore manifest write relies on. (Two different
        // serialisations of "the same logical document" are different files with
        // different content_hashes by design — not asserted here.)
        let docx = sample_docx();
        let a = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        let b = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        assert_eq!(a.original_root_hex, b.original_root_hex);
        // Part order/labels are canonical (sorted) and stable across runs.
        assert_eq!(
            a.segments
                .iter()
                .map(|s| s.label.clone())
                .collect::<Vec<_>>(),
            b.segments
                .iter()
                .map(|s| s.label.clone())
                .collect::<Vec<_>>(),
        );
    }

    #[test]
    fn root_binds_secret_and_content() {
        let base = OoxmlSegmenter
            .extract(&sample_docx(), SECRET)
            .unwrap()
            .original_root_hex;
        let other_secret = OoxmlSegmenter
            .extract(
                &sample_docx(),
                BlindInput {
                    secret: &[0xCDu8; 32],
                    ..SECRET
                },
            )
            .unwrap()
            .original_root_hex;
        let edited = build_pkg(&[
            ("word/document.xml", b"<w:document>DIFFERENT</w:document>"),
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", ROOT_RELS),
            ("word/media/secret.bin", b"hello secret world"),
        ]);
        let other_content = OoxmlSegmenter
            .extract(&edited, SECRET)
            .unwrap()
            .original_root_hex;
        assert_ne!(base, other_secret);
        assert_ne!(base, other_content);
    }

    #[test]
    fn redaction_empties_target_part_and_revealed_leaves_recompute() {
        let docx = sample_docx();
        let m = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        let content_hash = blake3::hash(&docx);
        // Redact a non-structural binary part. The root relationship and main
        // document part are protected below.
        let doc_seg = m
            .segments
            .iter()
            .find(|s| s.label.as_deref() == Some("word/media/secret.bin"))
            .unwrap();
        let redacted_artifact = OoxmlSegmenter
            .apply_redaction(&docx, &m, &[doc_seg.segment_id])
            .unwrap();

        // SECURITY: the redacted part's plaintext must be ABSENT from the output
        // bytes (the canonical re-emit must not carry a stray copy).
        let secret = b"hello secret world";
        assert!(
            !redacted_artifact.windows(secret.len()).any(|w| w == secret),
            "redacted part plaintext must not survive in the artifact"
        );

        // The redacted artifact is a valid canonical ZIP we can re-read.
        let parts = read_parts(&redacted_artifact).unwrap();
        assert_eq!(parts.len(), 4, "all entries (names) survive");
        for seg in &m.segments {
            let (name, payload) = &parts[seg.segment_id as usize];
            assert_eq!(Some(name.as_str()), seg.label.as_deref());
            if seg.segment_id == doc_seg.segment_id {
                assert!(payload.is_empty(), "redacted part payload is emptied");
                continue;
            }
            // Revealed parts recompute their committed leaf from the artifact.
            let seg_id: u32 = seg.segment_id;
            let content = content_digest(seg_id, &part_content_bytes(name, payload));
            let blinding =
                *SECRET.blinding(SegmentFormat::OoxmlPart, content_hash.as_bytes(), seg_id);
            let leaf = hex::encode(v4_leaf(&commitment(&content, &blinding)));
            assert_eq!(leaf, seg.leaf_hex, "revealed part leaf recomputes");
        }
    }

    #[test]
    fn redacted_part_length_independent_of_content() {
        // ADR-0034 size oracle: two packages identical except for the SIZE of the
        // redacted part must yield the same redacted-part length (0) — the artifact
        // never discloses the hidden part's original byte size.
        let small = build_pkg(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", ROOT_RELS),
            ("word/document.xml", b"<w:document>kept</w:document>"),
            ("word/media/secret.bin", b"x"),
        ]);
        let big_payload = "x".repeat(4096);
        let big = build_pkg(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", ROOT_RELS),
            ("word/document.xml", b"<w:document>kept</w:document>"),
            ("word/media/secret.bin", big_payload.as_bytes()),
        ]);

        for pkg in [&small, &big] {
            let m = OoxmlSegmenter.extract(pkg, SECRET).unwrap();
            let id = m
                .segments
                .iter()
                .find(|s| s.label.as_deref() == Some("word/media/secret.bin"))
                .unwrap()
                .segment_id;
            let artifact = OoxmlSegmenter.apply_redaction(pkg, &m, &[id]).unwrap();
            let parts = read_parts(&artifact).unwrap();
            let (_, payload) = &parts[id as usize];
            assert!(
                payload.is_empty(),
                "redacted part emptied regardless of original size"
            );
        }
    }

    #[test]
    fn spans_locate_revealed_part_leaves() {
        // ADR-0030 §2a/§3 `ooxml-part`: each span is the local-file DATA offset of
        // the produced canonical Stored ZIP, so `artifact[offset..offset+length]`
        // IS the raw uncompressed payload and the leaf recomputes over
        // `lp(label) || payload` with no ZIP parsing.
        let docx = sample_docx();
        let m = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        let content_hash = blake3::hash(&docx);
        let doc_seg_id = m
            .segments
            .iter()
            .find(|s| s.label.as_deref() == Some("word/media/secret.bin"))
            .unwrap()
            .segment_id;
        let (artifact, spans) = OoxmlSegmenter
            .apply_redaction_with_spans(&docx, &m, &[doc_seg_id])
            .unwrap();
        assert_eq!(spans.len(), m.segments.len());
        for (seg, span) in m.segments.iter().zip(&spans) {
            assert_eq!(span.segment_id, seg.segment_id);
            let name = seg.label.as_deref().unwrap();
            let s = span.artifact_offset as usize;
            let e = s + span.artifact_length as usize;
            let payload = &artifact[s..e];
            if seg.segment_id == doc_seg_id {
                assert!(
                    payload.is_empty(),
                    "redacted part payload empty at its span"
                );
                continue;
            }
            let seg_id: u32 = seg.segment_id;
            // ooxml-part content_bytes = lp(label) || payload.
            let content = content_digest(seg_id, &part_content_bytes(name, payload));
            let blinding =
                *SECRET.blinding(SegmentFormat::OoxmlPart, content_hash.as_bytes(), seg_id);
            let leaf = hex::encode(v4_leaf(&commitment(&content, &blinding)));
            assert_eq!(
                leaf, seg.leaf_hex,
                "revealed part leaf recomputes from data span"
            );
        }
    }

    #[test]
    fn unknown_segment_id_is_rejected() {
        let docx = sample_docx();
        let m = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        assert!(matches!(
            OoxmlSegmenter.apply_redaction(&docx, &m, &[99]),
            Err(SegmentError::UnknownSegment(99))
        ));
    }

    #[test]
    fn mandatory_and_relationship_selected_main_parts_cannot_be_emptied() {
        let docx = sample_docx();
        let m = OoxmlSegmenter.extract(&docx, SECRET).unwrap();
        for label in ["[Content_Types].xml", "_rels/.rels", "word/document.xml"] {
            let id = m
                .segments
                .iter()
                .find(|s| s.label.as_deref() == Some(label))
                .unwrap()
                .segment_id;
            assert!(matches!(
                OoxmlSegmenter.apply_redaction(&docx, &m, &[id]),
                Err(SegmentError::StructuralPart { id: got, .. }) if got == id
            ));
        }

        let with_auxiliary_xml = build_pkg(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", ROOT_RELS),
            ("word/document.xml", b"<w:document/>"),
            ("word/comments.xml", b"<w:comments/>"),
        ]);
        let m = OoxmlSegmenter.extract(&with_auxiliary_xml, SECRET).unwrap();
        let id = m
            .segments
            .iter()
            .find(|s| s.label.as_deref() == Some("word/comments.xml"))
            .unwrap()
            .segment_id;
        assert!(matches!(
            OoxmlSegmenter.apply_redaction(&with_auxiliary_xml, &m, &[id]),
            Err(SegmentError::StructuralPart { id: got, .. }) if got == id
        ));
    }

    #[test]
    fn root_relationships_must_be_utf8_throughout() {
        let parts = |rels: &[u8]| {
            vec![
                ("[Content_Types].xml".to_string(), b"<Types/>".to_vec()),
                ("_rels/.rels".to_string(), rels.to_vec()),
                ("word/document.xml".to_string(), b"<w:document/>".to_vec()),
            ]
        };
        let protected = structural_part_names(&parts(ROOT_RELS)).unwrap();
        assert!(protected.contains("word/document.xml"));

        // A byte that is not UTF-8, in a comment no rule reads. quick-xml 0.41
        // only decoded the attribute values it was asked for, so it accepted
        // this; 0.43 decodes the whole part, and the package is refused rather
        // than guarded from a relationship part only partly read.
        let mut rels = ROOT_RELS.to_vec();
        let at = rels.iter().position(|&b| b == b'\n').unwrap() + 1;
        rels.splice(at..at, b"<!-- \xff -->".iter().copied());
        assert!(matches!(
            structural_part_names(&parts(&rels)),
            Err(SegmentError::Malformed {
                format: "ooxml-part",
                ..
            })
        ));
    }

    #[test]
    fn non_zip_is_malformed() {
        assert!(matches!(
            OoxmlSegmenter.extract(b"not a zip at all", SECRET),
            Err(SegmentError::Malformed {
                format: "ooxml-part",
                ..
            })
        ));
    }

    // NOTE: the `read_parts` duplicate-part-name guard is defense-in-depth
    // against a hand-crafted malicious package; it is not unit-tested here because
    // the `zip` writer refuses to emit a duplicate-named archive, so the input
    // can't be constructed through the normal API.

    #[test]
    fn empty_package_is_unsupported() {
        let empty = build_pkg(&[]);
        assert!(matches!(
            OoxmlSegmenter.extract(&empty, SECRET),
            Err(SegmentError::Unsupported("ooxml-part"))
        ));
    }

    #[test]
    fn deflate_bomb_is_rejected() {
        // A small compressed entry inflating past MAX_INFLATE must error, not OOM.
        let bomb_payload = vec![0u8; MAX_INFLATE + 1];
        let bomb = build_pkg(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", &bomb_payload),
        ]);
        assert!(
            bomb.len() < 1024 * 1024,
            "the compressed bomb is tiny ({} bytes)",
            bomb.len()
        );
        assert!(matches!(
            OoxmlSegmenter.extract(&bomb, SECRET),
            Err(SegmentError::Malformed {
                format: "ooxml-part",
                ..
            })
        ));
    }
}
