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
//! Which words may be hidden, and which are pieces of one visible word, is producer
//! policy ([`super::ooxml_word_text`]) and no part of the commitment.

use std::collections::HashSet;

use zeroize::Zeroizing;

use super::ooxml::{
    build_canonical_zip, part_content_bytes, read_parts, stored_data_spans, structural_part_names,
};
use super::ooxml_word_copies::{refuse_character_count, refuse_copies};
use super::ooxml_word_text::WordKind;
use super::xml_word::{scan_word_spans, skeleton_preimage, WordSpan, REDACTED_XML_WORD};
use super::{
    variable_depth_fold_root, variable_geometry, BlindInput, Segment, SegmentError, SegmentFormat,
    SegmentManifest, SegmentSpan, Segmenter, MAX_REDACTION_SEGMENTS,
};

/// Destruction token for a number that has to stay a number (a spreadsheet cell or
/// a chart cache). Close to the largest magnitude a spreadsheet accepts, so it is
/// never taken for a real value the way `0` would be. The format allows it for
/// any hidden word, as it does [`REDACTED_XML_WORD`].
pub const REDACTED_NUMBER: &[u8] = b"-9.99E+307";

/// Destruction token for a stored character count. The file format wants a whole
/// number there, which neither other token is; no real count is negative.
pub const REDACTED_COUNT: &[u8] = b"-1";

/// A package part: its name and its decompressed payload.
pub(super) type Part = (String, Vec<u8>);

pub(super) fn malformed(detail: String) -> SegmentError {
    SegmentError::Malformed {
        format: "ooxml-word",
        detail,
    }
}

/// Whether a part is tokenized. The rule is part of the format.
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

        let info = package.classify()?;
        for (id, word) in (0u32..).zip(&info) {
            if redacted.contains(&id) && !word.kind.is_redactable() {
                return Err(SegmentError::ProtectedText { id });
            }
            if redacted.contains(&id) != redacted.contains(&word.group) {
                return Err(SegmentError::SplitWord {
                    id,
                    first: word.group,
                });
            }
        }

        refuse_character_count(&info, &redacted)?;
        refuse_copies(&package, &info, &redacted)?;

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
                out.extend_from_slice(match (redacted.contains(&id), info[id as usize].kind) {
                    (false, _) => &old[start..end],
                    (true, WordKind::Number) => REDACTED_NUMBER,
                    (true, WordKind::CharacterCount) => REDACTED_COUNT,
                    (true, _) => REDACTED_XML_WORD,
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
        // Both run again at redaction time. A package they refuse has to be refused
        // now, while it can still be committed as `ooxml-part`.
        structural_part_names(&package.parts)?;
        if !package
            .classify()?
            .iter()
            .any(|word| matches!(word.kind, WordKind::Text | WordKind::Number))
        {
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
    use super::super::ooxml_word_text::describe_segments;
    use super::*;
    use crate::zk::pdf_describe::SegmentDescription;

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

    fn xlsx(cells: &str, others: &[(&str, &str)]) -> Vec<u8> {
        let sheet = format!("<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>");
        let workbook_rels = rels(&[("worksheet", "worksheets/sheet9.xml")]);
        let mut parts = vec![
            (
                "xl/workbook.xml",
                "<workbook><sheets><sheet name=\"Pay\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>",
            ),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_str()),
            ("xl/worksheets/sheet9.xml", sheet.as_str()),
        ];
        parts.extend(others);
        package("xl/workbook.xml", &parts)
    }

    /// The ids of every piece of the hideable words that read `text`.
    fn ids(doc: &[u8], text: &str) -> Vec<u32> {
        rows(doc)
            .iter()
            .filter(|row| row.redactable && row.text.as_deref() == Some(text))
            .map(|row| row.segment_id)
            .collect()
    }

    fn rows(doc: &[u8]) -> Vec<SegmentDescription> {
        describe_segments(doc).unwrap()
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
            // One changed byte of a revealed word or part misses its leaf.
            let mut altered = content;
            altered[0] ^= 1;
            let leaf = BLIND.leaf(
                SegmentFormat::OoxmlWord,
                content_hash.as_bytes(),
                segment.segment_id,
                &altered,
            );
            assert_ne!(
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
    fn a_word_split_over_runs_is_listed_and_hidden_whole() {
        let doc = docx(
            &(run("by Sm") + "<w:proofErr/><!-- x -->" + &run("ith, ok")),
            &[],
        );
        let pieces = ids(&doc, "Smith,");
        assert_eq!(pieces.len(), 2);
        assert!(matches!(
            redact(&doc, &pieces[..1]),
            Err(SegmentError::SplitWord { .. })
        ));
        let parts = redact(&doc, &pieces).unwrap();
        let body = text_of(&parts, "word/document.xml");
        assert!(
            body.contains("by REDACTED<") && body.contains(">REDACTED ok"),
            "{body}"
        );
    }

    #[test]
    fn a_break_or_paragraph_ends_a_word() {
        let doc = docx(
            &(run("one") + "<w:r><w:br/></w:r>" + &run("two") + "</w:p><w:p>" + &run("three")),
            &[],
        );
        for word in ["one", "two", "three"] {
            assert_eq!(ids(&doc, word).len(), 1, "{word}");
        }
    }

    #[test]
    fn a_picture_can_be_hidden_and_an_xml_part_cannot() {
        let doc = docx(&run("text"), &[("word/media/a.png", "pixels")]);
        let id = |name: &str| {
            let rows = rows(&doc);
            rows.iter()
                .find(|row| row.text.as_deref() == Some(name))
                .unwrap()
                .segment_id
        };
        let parts = redact(&doc, &[id("word/media/a.png")]).unwrap();
        assert_eq!(text_of(&parts, "word/media/a.png"), "");
        assert!(matches!(
            redact(&doc, &[id("word/document.xml")]),
            Err(SegmentError::StructuralPart { .. })
        ));
    }

    #[test]
    fn cells_are_hidden_as_numbers_and_formulas_are_refused() {
        let doc = xlsx(
            "<c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\"><v>50000</v></c>\
             <c r=\"C1\"><f>B2+1</f><v>7123</v></c>",
            &[("xl/sharedStrings.xml", "<sst><si><t>Smith</t></si></sst>")],
        );
        let rows = rows(&doc);
        let row = |text: &str| {
            rows.iter()
                .find(|r| r.text.as_deref() == Some(text))
                .unwrap()
        };
        assert_eq!(row("50000").location.as_deref(), Some("Pay B1"));
        assert_eq!(row("Smith").location.as_deref(), Some("Pay A1"));

        let parts = redact(&doc, &[row("50000").segment_id, row("Smith").segment_id]).unwrap();
        let sheet = text_of(&parts, "xl/worksheets/sheet9.xml");
        assert!(sheet.contains("<c r=\"B1\"><v>-9.99E+307</v>"), "{sheet}");
        assert!(text_of(&parts, "xl/sharedStrings.xml").contains("<t>REDACTED</t>"));
        for bound in ["0", "7123", "B2+1"] {
            assert!(!row(bound).redactable, "{bound}");
            assert!(matches!(
                redact(&doc, &[row(bound).segment_id]),
                Err(SegmentError::ProtectedText { .. })
            ));
        }
    }

    #[test]
    fn a_copy_off_the_page_is_refused_and_named() {
        let copies: &[(&str, &str, &str)] = &[
            ("author", "docProps/core.xml", "<x><dc:creator>Jane Smith</dc:creator></x>"),
            ("comment", "word/comments.xml", "<c><w:comment w:author=\"Smith\"/></c>"),
            ("link", "word/_rels/document.xml.rels", "<Relationships><Relationship Target=\"mailto:smith@example.com\" TargetMode=\"External\"/></Relationships>"),
            ("custom data", "customXml/item1.xml", "<a><b>Smith</b></a>"),
            ("chart cache", "word/charts/chart1.xml", "<c><c:strCache><c:pt><c:v>Smith</c:v></c:pt></c:strCache></c>"),
            ("drawing", "word/media/a.svg", "<svg><text>Smith</text></svg>"),
            ("binary", "word/other.bin", "\u{1}\u{2}Smith\u{1}"),
        ];
        for (what, name, content) in copies {
            let doc = docx(&run("Pay Smith"), &[(name, content)]);
            let hidden = ids(&doc, "Smith");
            match redact(&doc, &hidden[hidden.len() - 1..]) {
                Err(SegmentError::RedactedTextInPackage { place, .. }) => {
                    assert_eq!(&place, name, "{what}");
                }
                other => panic!("{what}: {other:?}"),
            }
        }
        for (what, inline) in [
            (
                "alt text",
                "<wp:docPr descr=\"Photo of Smith\"/>".to_owned(),
            ),
            (
                "deletion",
                "<w:del><w:r><w:delText>Smith</w:delText></w:r></w:del>".to_owned(),
            ),
            (
                "fallback",
                format!("<mc:Fallback>{}</mc:Fallback>", run("Smith")),
            ),
            (
                "field",
                "<w:instrText>MERGEFIELD Smith</w:instrText>".to_owned(),
            ),
            ("xml comment", "<!-- Smith -->".to_owned()),
            (
                "hidden text",
                "<w:r><w:rPr><w:vanish/></w:rPr><w:t>Smith</w:t></w:r>".to_owned(),
            ),
        ] {
            let doc = docx(&(run("Smith ") + &inline), &[]);
            assert!(
                matches!(
                    redact(&doc, &ids(&doc, "Smith")[..1]),
                    Err(SegmentError::RedactedTextInPackage { .. })
                ),
                "{what}"
            );
        }
    }

    #[test]
    fn hiding_the_copy_too_is_accepted() {
        let doc = docx(
            &run("Pay Smith"),
            &[("docProps/core.xml", "<x><dc:creator>Smith</dc:creator></x>")],
        );
        let both = ids(&doc, "Smith");
        assert_eq!(both.len(), 2);
        redact(&doc, &both).unwrap();
    }

    #[test]
    fn another_shown_occurrence_and_formatting_are_not_copies() {
        let doc = docx(
            &(run("Smith center Title ") + "<w:jc w:val=\"center\"/>" + &run("Smith")),
            &[
                (
                    "word/styles.xml",
                    "<w:styles><w:name w:val=\"Title\"/></w:styles>",
                ),
                ("docProps/app.xml", "<P><Pages>12</Pages></P>"),
            ],
        );
        for word in ["Smith", "center", "Title"] {
            redact(&doc, &ids(&doc, word)[..1]).unwrap();
        }
    }

    #[test]
    fn a_part_that_cannot_be_searched_must_be_hidden_too() {
        for name in ["docProps/thumbnail.jpeg", "word/embeddings/oleObject1.bin"] {
            let doc = docx(&run("Pay Smith"), &[(name, "\u{1}data")]);
            let word = ids(&doc, "Smith");
            let Err(SegmentError::UnsearchablePart { id, label }) = redact(&doc, &word) else {
                panic!("{name} must be refused");
            };
            assert_eq!(label, name);
            redact(&doc, &[word[0], id]).unwrap();
        }
    }

    /// The hidden length a reader works out: the stored count less what is visible.
    fn length_from_count(parts: &[Part]) -> Option<usize> {
        let count = text_of(parts, "docProps/app.xml")
            .split_once("<Characters>")?
            .1
            .split_once('<')?
            .0
            .parse::<usize>()
            .ok()?;
        let body = text_of(parts, "word/document.xml");
        let visible: usize = body
            .split("<w:t xml:space=\"preserve\">")
            .skip(1)
            .filter_map(|rest| rest.split_once('<'))
            .flat_map(|(text, _)| text.split_whitespace())
            .filter(|word| *word != "REDACTED")
            .map(|word| word.chars().count())
            .sum();
        count.checked_sub(visible)
    }

    #[test]
    fn a_stored_character_count_must_be_hidden_with_the_text() {
        // Word counts characters without and with spaces.
        let doc = docx(
            &run("Pay Smith now"),
            &[(
                "docProps/app.xml",
                "<Properties><Pages>1</Pages><Characters>11</Characters>\
                 <CharactersWithSpaces>13</CharactersWithSpaces></Properties>",
            )],
        );
        // Unhidden, the count is what the reader needs: 11 - "Pay" - "now" = "Smith".
        let manifest = OoxmlWordSegmenter.extract(&doc, BLIND).unwrap();
        let mut hidden = ids(&doc, "Smith");
        let body = text_of(&read_parts(&doc).unwrap(), "word/document.xml").to_owned();
        let leaky = [
            (
                "docProps/app.xml".to_owned(),
                text_of(&read_parts(&doc).unwrap(), "docProps/app.xml")
                    .as_bytes()
                    .to_vec(),
            ),
            (
                "word/document.xml".to_owned(),
                body.replace("Smith", "REDACTED").into_bytes(),
            ),
        ];
        assert_eq!(length_from_count(&leaky), Some("Smith".len()));

        // So it is refused until both counts are hidden, naming what is left.
        let counts: Vec<u32> = rows(&doc)
            .iter()
            .filter(|row| row.location.as_deref() == Some("Document properties (character count)"))
            .map(|row| row.segment_id)
            .collect();
        assert_eq!(counts.len(), 2);
        for count in &counts {
            let Err(SegmentError::CharacterCount { ids }) =
                OoxmlWordSegmenter.apply_redaction(&doc, &manifest, &hidden)
            else {
                panic!("a readable count must be refused");
            };
            assert!(ids.contains(count) && !ids.iter().any(|id| hidden.contains(id)));
            hidden.push(*count);
        }

        let parts = redact(&doc, &hidden).unwrap();
        assert_eq!(length_from_count(&parts), None);
        assert_eq!(
            text_of(&parts, "docProps/app.xml"),
            "<Properties><Pages>1</Pages><Characters>-1</Characters>\
             <CharactersWithSpaces>-1</CharactersWithSpaces></Properties>"
        );
    }

    #[test]
    fn a_character_count_is_not_searched_for_as_text() {
        // Its digits also stand in a comment, which is no copy of hidden text.
        let count = "<Properties><Characters>11</Characters></Properties>";
        let doc = docx(
            &(run("Pay Smith now") + "<!-- 11 -->"),
            &[("props/extended.xml", count)],
        );
        let id = ids(&doc, "11");
        assert_eq!(id.len(), 1, "found outside docProps too");
        redact(&doc, &[ids(&doc, "Smith")[0], id[0]]).unwrap();
    }

    #[test]
    fn a_character_count_alone_is_nothing_to_hide() {
        let count = "<Properties><Characters>0</Characters></Properties>";
        let doc = docx("", &[("docProps/app.xml", count)]);
        assert!(matches!(
            OoxmlWordSegmenter.extract(&doc, BLIND),
            Err(SegmentError::Unsupported("ooxml-word"))
        ));
    }

    #[test]
    fn an_embedded_office_file_is_searched() {
        let inner = docx(&run("Smith"), &[]);
        let mut parts = read_parts(&docx(&run("Pay Smith"), &[])).unwrap();
        parts.push(("word/embeddings/a.docx".to_owned(), inner));
        parts.sort();
        let doc = build_canonical_zip(&parts).unwrap();
        assert!(matches!(
            redact(&doc, &ids(&doc, "Smith")),
            Err(SegmentError::RedactedTextInPackage { place, .. })
                if place == "word/embeddings/a.docx (word/document.xml)"
        ));
        redact(&doc, &ids(&doc, "Pay")).unwrap();
    }

    #[test]
    fn a_package_without_words_or_well_formed_parts_falls_back_to_parts() {
        for (body, malformed) in [("", false), ("<w:r><w:t>x</w:r></w:t>", true)] {
            let doc = docx(body, &[]);
            match OoxmlWordSegmenter.extract(&doc, BLIND) {
                Err(SegmentError::Unsupported("ooxml-word")) => assert!(!malformed, "{body}"),
                Err(SegmentError::Malformed { .. }) => assert!(malformed, "{body}"),
                other => panic!("{body}: {other:?}"),
            }
            let manifest = super::super::segment_document(&doc, BLIND).unwrap();
            assert_eq!(manifest.format, SegmentFormat::OoxmlPart);
            let strict = super::super::segment_document_with(
                &doc,
                BLIND,
                super::super::RedactionGranularity::Word,
            );
            assert!(strict.is_err());
        }
        let manifest = super::super::segment_document(&docx(&run("x"), &[]), BLIND).unwrap();
        assert_eq!(manifest.format, SegmentFormat::OoxmlWord);
        let strict = super::super::segment_document_with(
            &docx(&run("x"), &[]),
            BLIND,
            super::super::RedactionGranularity::Word,
        )
        .unwrap();
        assert_eq!(strict.format, SegmentFormat::OoxmlWord);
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

    /// The page view lays words out by these numbers, so a word must share a block
    /// with the words of its own paragraph or cell and no other.
    #[test]
    fn describe_numbers_blocks_by_paragraph_and_cell_in_reading_order() {
        let body = format!(
            "<w:document><w:body><w:p>{}</w:p><w:p>{}</w:p></w:body></w:document>",
            run("Pay Smith"),
            run("now")
        );
        let doc = package("word/document.xml", &[("word/document.xml", body.as_str())]);
        let doc_rows = rows(&doc);
        let word = |text: &str| {
            doc_rows
                .iter()
                .find(|r| r.kind == "word" && r.text.as_deref() == Some(text))
                .unwrap()
        };
        assert!(word("Pay").block.is_some());
        assert_eq!(word("Pay").block, word("Smith").block);
        assert_ne!(word("Smith").block, word("now").block);
        assert!(word("Smith").block < word("now").block);
        assert_eq!(word("now").section.as_deref(), Some("Document"));
        assert!(doc_rows
            .iter()
            .filter(|r| r.kind == "part")
            .all(|r| r.block.is_none() && r.section.is_none()));

        let sheet = xlsx("<c r=\"A1\"><v>41</v></c><c r=\"B1\"><v>50000</v></c>", &[]);
        let rows = rows(&sheet);
        let cell = |text: &str| {
            rows.iter()
                .find(|r| r.text.as_deref() == Some(text))
                .unwrap()
        };
        assert_ne!(cell("41").block, cell("50000").block);
        assert_eq!(cell("50000").section.as_deref(), Some("Pay"));
    }
}
