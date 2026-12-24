// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Office **word** segmentation (`ooxml-word`,
//! `docs/rfcs/0000-ooxml-word-partition.md`).
//!
//! [`crate::zk::segment::ooxml`] commits one leaf per package part and cannot hide
//! text, because an emptied XML part breaks the file. This commits a partition of
//! the same canonical package:
//!
//!   * **word** — one leaf per word of every XML part, ids `0..W-1`, using the
//!     [`xml_word`] tokenizer.
//!   * **part** — one leaf per package part, ids `W..W+P-1`. An XML part's leaf is
//!     `lp(name) || skeleton_preimage`, so it binds the markup around the words; an
//!     opaque part's is `lp(name) || payload`, as in `ooxml-part`.
//!
//! Which words may be hidden is producer policy and no part of the commitment. That
//! policy is not here yet, which is why the feature is off by default.

use std::collections::HashSet;

use zeroize::Zeroizing;

use super::ooxml::{
    build_canonical_zip, part_content_bytes, read_parts, stored_data_spans, structural_part_names,
};
use super::xml_word::{scan_word_spans, skeleton_preimage, WordSpan, REDACTED_XML_WORD};
use super::{
    variable_depth_fold_root, variable_geometry, BlindInput, Segment, SegmentError, SegmentFormat,
    SegmentManifest, SegmentSpan, Segmenter, MAX_REDACTION_SEGMENTS,
};

/// A package part: its name and its decompressed payload.
pub(super) type Part = (String, Vec<u8>);

pub(super) fn malformed(detail: String) -> SegmentError {
    SegmentError::Malformed {
        format: "ooxml-word",
        detail,
    }
}

/// Whether a part is tokenized. Must match the verifiers' rule.
pub(super) fn is_xml_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".xml") || lower.ends_with(".rels")
}

/// The canonical parts and the word spans of each (none for an opaque part), in
/// segment-id order. The spans are offsets in the part's payload.
pub(super) struct Package {
    pub(super) parts: Vec<Part>,
    pub(super) words: Vec<Vec<WordSpan>>,
}

impl Package {
    pub(super) fn read(bytes: &[u8]) -> Result<Self, SegmentError> {
        let parts = read_parts(bytes)?;
        let mut words = Vec::with_capacity(parts.len());
        let mut total = parts.len();
        for (name, payload) in &parts {
            let spans = if is_xml_part(name) {
                scan_word_spans(payload)?
            } else {
                Vec::new()
            };
            total += spans.len();
            if total > MAX_REDACTION_SEGMENTS {
                return Err(SegmentError::TooManySegments {
                    found: total,
                    max: MAX_REDACTION_SEGMENTS,
                });
            }
            words.push(spans);
        }
        Ok(Self { parts, words })
    }

    pub(super) fn word_count(&self) -> usize {
        self.words.iter().map(Vec::len).sum()
    }

    /// Every word in segment-id order: its part's index and its span.
    pub(super) fn iter_words(&self) -> impl Iterator<Item = (usize, WordSpan)> + '_ {
        self.words
            .iter()
            .enumerate()
            .flat_map(|(part, spans)| spans.iter().map(move |&span| (part, span)))
    }

    /// The committed bytes of part `index`'s own leaf.
    fn part_leaf_bytes(&self, index: usize) -> Vec<u8> {
        let (name, payload) = &self.parts[index];
        if is_xml_part(name) {
            part_content_bytes(name, &skeleton_preimage(payload, &self.words[index]))
        } else {
            part_content_bytes(name, payload)
        }
    }

    /// Fail unless `manifest` was committed over exactly this package.
    fn check_manifest(&self, manifest: &SegmentManifest) -> Result<(), SegmentError> {
        let words = self
            .iter_words()
            .map(|(_, (start, end, _))| (None, start, end - start));
        let parts = self
            .parts
            .iter()
            .map(|(name, payload)| (Some(name.as_str()), 0, payload.len()));
        let mut rows = manifest.segments.iter();
        for (index, (label, offset, length)) in words.chain(parts).enumerate() {
            let same = rows.next().is_some_and(|row| {
                row.segment_id as usize == index
                    && row.label.as_deref() == label
                    && row.byte_offset == offset as u64
                    && row.byte_length == length as u64
            });
            if !same {
                return Err(malformed(format!(
                    "segment {index} does not match the committed manifest"
                )));
            }
        }
        if rows.next().is_some() {
            return Err(malformed(
                "the committed manifest has more segments than the document".to_owned(),
            ));
        }
        Ok(())
    }
}

/// The spans of one part's words within its payload.
type PartSpans = Vec<(usize, usize)>;

/// The Office word [`Segmenter`].
pub struct OoxmlWordSegmenter;

impl OoxmlWordSegmenter {
    /// The canonical parts with `redacted` hidden, and each word's span in its new
    /// payload.
    fn redacted_package(
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<Part>, Vec<PartSpans>), SegmentError> {
        let package = Package::read(bytes)?;
        package.check_manifest(manifest)?;
        let word_count = package.word_count();
        let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
        let protected = structural_part_names(&package.parts)?;
        for &id in &redacted {
            let Some(part) = (id as usize).checked_sub(word_count) else {
                continue;
            };
            let (name, _) = package
                .parts
                .get(part)
                .ok_or(SegmentError::UnknownSegment(id))?;
            if protected.contains(name) {
                return Err(SegmentError::StructuralPart {
                    id,
                    label: name.clone(),
                });
            }
        }

        let Package { mut parts, words } = package;
        let mut new_spans = Vec::with_capacity(parts.len());
        let mut id = 0u32;
        for (part, spans) in parts.iter_mut().zip(&words) {
            let old = std::mem::take(&mut part.1);
            let mut out = Vec::with_capacity(old.len());
            let mut pos = 0usize;
            let mut moved = Vec::with_capacity(spans.len());
            for &(start, end, _) in spans {
                out.extend_from_slice(&old[pos..start]);
                let at = out.len();
                out.extend_from_slice(if redacted.contains(&id) {
                    REDACTED_XML_WORD
                } else {
                    &old[start..end]
                });
                moved.push((at, out.len()));
                pos = end;
                id += 1;
            }
            out.extend_from_slice(&old[pos..]);
            part.1 = out;
            new_spans.push(moved);
        }
        for (part, id) in parts.iter_mut().zip(id..) {
            if redacted.contains(&id) {
                part.1.clear();
            }
        }
        Ok((parts, new_spans))
    }
}

impl Segmenter for OoxmlWordSegmenter {
    fn format(&self) -> SegmentFormat {
        SegmentFormat::OoxmlWord
    }

    fn extract(
        &self,
        bytes: &[u8],
        blind: BlindInput<'_>,
    ) -> Result<SegmentManifest, SegmentError> {
        let content_hash = blake3::hash(bytes);
        let package = Package::read(bytes)?;
        // This runs again at redaction time. A package it refuses has to be refused
        // now, while it can still be committed as `ooxml-part`.
        structural_part_names(&package.parts)?;
        if package.word_count() == 0 {
            return Err(SegmentError::Unsupported("ooxml-word"));
        }

        let n = package.word_count() + package.parts.len();
        let mut segments = Vec::with_capacity(n);
        let mut leaves = Vec::with_capacity(n);
        let mut push = |label: Option<String>, offset: usize, length: usize, content: &[u8]| {
            let segment_id = segments.len() as u32;
            let leaf = blind.leaf(self.format(), content_hash.as_bytes(), segment_id, content);
            leaves.push(leaf);
            segments.push(Segment {
                segment_id,
                label,
                generation: 0,
                byte_offset: offset as u64,
                byte_length: length as u64,
                leaf_hex: hex::encode(leaf),
            });
        };
        // A word has no label: labels are stored and served, so one must not repeat
        // the text. The offset is the word's place in its part.
        for (part, (start, end, _)) in package.iter_words() {
            let word = &package.parts[part].1[start..end];
            push(None, start, end - start, word);
        }
        for (index, (name, payload)) in package.parts.iter().enumerate() {
            let content = Zeroizing::new(package.part_leaf_bytes(index));
            push(Some(name.clone()), 0, payload.len(), &content);
        }

        let root = variable_depth_fold_root(&leaves)?;
        let (tree_depth, max_leaves) = variable_geometry(n);
        Ok(SegmentManifest {
            format: self.format(),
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
        build_canonical_zip(&Self::redacted_package(bytes, manifest, redacted_ids)?.0)
    }

    fn apply_redaction_with_spans(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        let (parts, words) = Self::redacted_package(bytes, manifest, redacted_ids)?;
        let artifact = build_canonical_zip(&parts)?;
        let by_name = stored_data_spans(&artifact)?;
        let part_spans: Vec<(u64, u64)> = parts
            .iter()
            .map(|(name, _)| {
                by_name.get(name).copied().ok_or_else(|| {
                    malformed(format!("part {name:?} absent from the rebuilt package"))
                })
            })
            .collect::<Result<_, _>>()?;
        let word_spans = words
            .iter()
            .zip(&part_spans)
            .flat_map(|(spans, &(base, _))| {
                spans
                    .iter()
                    .map(move |&(start, end)| (base + start as u64, (end - start) as u64))
            });
        let spans = (0u32..)
            .zip(word_spans.chain(part_spans.iter().copied()))
            .map(
                |(segment_id, (artifact_offset, artifact_length))| SegmentSpan {
                    segment_id,
                    artifact_offset,
                    artifact_length,
                },
            )
            .collect();
        Ok((artifact, spans))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLIND: BlindInput<'static> = BlindInput {
        secret: &[0x5a; 32],
        shard_id: "files",
    };

    fn rels(items: &[(&str, &str)]) -> String {
        let items: String = (1..)
            .zip(items)
            .map(|(id, (kind, target))| {
                format!(
                    "<Relationship Id=\"rId{id}\" Type=\"http://x/{kind}\" Target=\"{target}\"/>"
                )
            })
            .collect();
        format!(
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{items}</Relationships>"
        )
    }

    fn package(main: &str, parts: &[(&str, &str)]) -> Vec<u8> {
        let mut all: Vec<Part> = vec![
            ("[Content_Types].xml".into(), b"<Types/>".to_vec()),
            (
                "_rels/.rels".into(),
                rels(&[("officeDocument", main)]).into_bytes(),
            ),
        ];
        all.extend(
            parts
                .iter()
                .map(|(name, text)| ((*name).to_owned(), text.as_bytes().to_vec())),
        );
        all.sort();
        build_canonical_zip(&all).unwrap()
    }

    /// A document whose body holds `runs`, with `others` beside it.
    fn docx(runs: &str, others: &[(&str, &str)]) -> Vec<u8> {
        let body = format!("<w:document><w:body><w:p>{runs}</w:p></w:body></w:document>");
        let mut parts = vec![("word/document.xml", body.as_str())];
        parts.extend(others);
        package("word/document.xml", &parts)
    }

    fn run(text: &str) -> String {
        format!("<w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r>")
    }

    /// The ids of the words that read `text`.
    fn ids(doc: &[u8], text: &str) -> Vec<u32> {
        let package = Package::read(doc).unwrap();
        (0u32..)
            .zip(package.iter_words())
            .filter(|(_, (part, (start, end, _)))| {
                &package.parts[*part].1[*start..*end] == text.as_bytes()
            })
            .map(|(id, _)| id)
            .collect()
    }

    fn redact(doc: &[u8], ids: &[u32]) -> Result<Vec<Part>, SegmentError> {
        let manifest = OoxmlWordSegmenter.extract(doc, BLIND)?;
        let artifact = OoxmlWordSegmenter.apply_redaction(doc, &manifest, ids)?;
        read_parts(&artifact)
    }

    fn text_of<'a>(parts: &'a [Part], name: &str) -> &'a str {
        let (_, payload) = parts.iter().find(|(part, _)| part == name).unwrap();
        std::str::from_utf8(payload).unwrap()
    }

    #[test]
    fn a_hidden_word_leaves_every_other_leaf_reproducible() {
        let doc = docx(&run("Pay Smith now"), &[("word/media/a.png", "pixels")]);
        let manifest = OoxmlWordSegmenter.extract(&doc, BLIND).unwrap();
        assert_eq!(
            manifest.recompute_root().unwrap(),
            manifest.original_root_hex
        );
        let hidden = ids(&doc, "Smith");
        let (artifact, spans) = OoxmlWordSegmenter
            .apply_redaction_with_spans(&doc, &manifest, &hidden)
            .unwrap();

        // The leaf inputs of the artifact, taken from the published spans as a
        // verifier takes them.
        let after = Package::read(&artifact).unwrap();
        let content_hash = blake3::hash(&doc);
        for (segment, span) in manifest.segments.iter().zip(&spans) {
            let start = span.artifact_offset as usize;
            let slice = &artifact[start..start + span.artifact_length as usize];
            if hidden.contains(&segment.segment_id) {
                assert_eq!(slice, REDACTED_XML_WORD);
                continue;
            }
            let content = match (segment.segment_id as usize).checked_sub(after.word_count()) {
                Some(part) => after.part_leaf_bytes(part),
                None => slice.to_vec(),
            };
            let leaf = BLIND.leaf(
                SegmentFormat::OoxmlWord,
                content_hash.as_bytes(),
                segment.segment_id,
                &content,
            );
            assert_eq!(
                hex::encode(leaf),
                segment.leaf_hex,
                "{}",
                segment.segment_id
            );
        }
        assert!(!artifact.windows(5).any(|bytes| bytes == b"Smith"));
    }

    #[test]
    fn stored_labels_carry_no_text() {
        let manifest = OoxmlWordSegmenter
            .extract(&docx(&run("Secret"), &[]), BLIND)
            .unwrap();
        assert!(!format!("{:?}", manifest.segments).contains("Secret"));
    }

    #[test]
    fn a_picture_can_be_hidden_and_an_xml_part_cannot() {
        let doc = docx(&run("text"), &[("word/media/a.png", "pixels")]);
        let id = |name: &str| {
            let package = Package::read(&doc).unwrap();
            let at = package.parts.iter().position(|(part, _)| part == name);
            (package.word_count() + at.unwrap()) as u32
        };
        let parts = redact(&doc, &[id("word/media/a.png")]).unwrap();
        assert_eq!(text_of(&parts, "word/media/a.png"), "");
        assert!(matches!(
            redact(&doc, &[id("word/document.xml")]),
            Err(SegmentError::StructuralPart { .. })
        ));
    }

    #[test]
    fn a_package_without_words_or_well_formed_parts_falls_back_to_parts() {
        for (body, malformed) in [("", false), ("<w:r><w:t>x</w:t></w:r><!-- open", true)] {
            let doc = docx(body, &[]);
            match OoxmlWordSegmenter.extract(&doc, BLIND) {
                Err(SegmentError::Unsupported("ooxml-word")) => assert!(!malformed, "{body}"),
                Err(SegmentError::Malformed { .. }) => assert!(malformed, "{body}"),
                other => panic!("{body}: {other:?}"),
            }
            let manifest = super::super::segment_document(&doc, BLIND).unwrap();
            assert_eq!(manifest.format, SegmentFormat::OoxmlPart);
        }
        let manifest = super::super::segment_document(&docx(&run("x"), &[]), BLIND).unwrap();
        assert_eq!(manifest.format, SegmentFormat::OoxmlWord);
    }

    #[test]
    fn another_document_is_refused() {
        let manifest = OoxmlWordSegmenter
            .extract(&docx(&run("Pay Smith"), &[]), BLIND)
            .unwrap();
        let other = docx(&run("Pay Smithers"), &[]);
        assert!(matches!(
            OoxmlWordSegmenter.apply_redaction(&other, &manifest, &[0]),
            Err(SegmentError::Malformed { detail, .. })
                if detail.contains("does not match the committed manifest")
        ));
    }
}
