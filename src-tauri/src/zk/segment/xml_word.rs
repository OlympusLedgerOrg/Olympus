// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! XML **word-run** segmentation (RFC-0002) — the fourth `Segmenter`.
//!
//! Where [`crate::zk::segment::text`] commits one leaf per line block and
//! `ooxml` one per package part, this commits a **partition of the document**
//! (the RFC-0001 pattern, applied to XML):
//!
//!   * **word** — one leaf per maximal run of non-whitespace bytes in character
//!     data (the bytes outside markup). Redactable.
//!   * **skeleton** — one leaf over the whole document with the word spans
//!     elided, encoded as `lp(run_0) || … || lp(run_K)`. Binds every tag, every
//!     attribute, every comment/CDATA/PI/DOCTYPE and every inter-word byte.
//!
//! Words alone would leave the markup uncommitted, and a verifier cannot
//! constrain bytes the commitment never covered — that is exactly the defect
//! RFC-0001 fixed for `pdf-textrun`. The skeleton is **invariant under
//! redaction** because its runs are the bytes *between* words: replacing a word
//! with the fixed token [`REDACTED_XML_WORD`] leaves every run byte-identical, so
//! the leaf committed at ingest still reproduces from the redacted artifact.
//!
//! Ids are two ranges: words `0..W-1`, skeleton `W`. The redactable set is a
//! contiguous prefix, so the not-redactable guard is the bound check
//! `id < W` rather than a per-row kind lookup a call site could forget.
//!
//! **What is a word.** The tokenizer is deliberately the same rule as the PDF
//! one: a maximal run of bytes that are not XML whitespace (`SP`, `TAB`, `CR`,
//! `LF`). Markup is skipped, never tokenized: comments (`<!-- -->`), CDATA
//! (`<![CDATA[ ]]>`), processing instructions (`<? ?>`), the DOCTYPE declaration
//! (including an internal subset) and element tags, with `>` inside a quoted
//! attribute value not ending the tag. Attribute values are **not** word sources
//! in this version: the skeleton binds them (they cannot change) but they are
//! not redactable. XML entity references are left as bytes, never expanded.
//!
//! **Copies in markup are refused, not hidden.** The artifact keeps the markup
//! byte for byte, so a redacted word that is also in an attribute value, a
//! comment, a CDATA section, a processing instruction or an entity declaration
//! would stay readable. [`markup_copies`] looks for it and the redaction is
//! refused, naming the line. Not looked at: element and attribute names, `xmlns`
//! declarations and the XML declaration, which name the format and not the
//! content, and a copy run together with other letters (`JaneSmithCV`).
//!
//! **Limits, all quality not soundness.** A redacted word becomes the 8-byte
//! token, so following text on the line shifts (no width preservation). A
//! document without an `<?xml` declaration is left to `text-line`. A document
//! whose words plus its one skeleton exceed [`MAX_REDACTION_SEGMENTS`] is
//! refused here and falls back to `text-line` at the dispatch layer — run-block
//! grouping (ADR-0029 B-4) is not implemented for this format yet.

use std::collections::{BTreeMap, HashSet};

use olympus_crypto::length_prefixed as lp;

use crate::zk::pdf_describe::{SegmentDescription, WORD_TEXT_CHARS};
use crate::zk::segment::text_copies::{tokens, CopyIndex, Needles};
use crate::zk::segment::{
    variable_depth_fold_root, variable_geometry, BlindInput, Segment, SegmentError, SegmentFormat,
    SegmentManifest, SegmentSpan, Segmenter, MAX_REDACTION_SEGMENTS,
};

/// Fixed-width destruction token for a redacted XML word.
///
/// Eight bytes, constant, and safe in XML character data: no `<`, no `&`, no
/// whitespace — so it stays exactly one word under the tokenizer and the
/// artifact length reveals nothing about the hidden text (ADR-0034). Must match
/// the verifiers' `REDACTED_XML_WORD`.
pub const REDACTED_XML_WORD: &[u8] = b"REDACTED";

/// XML whitespace: SP, TAB, CR, LF. Deliberately **not**
/// `u8::is_ascii_whitespace` (which adds FF and VT) — the tokenizer must be
/// byte-identical in every implementation, so the set is written out.
fn is_xml_ws(b: u8) -> bool {
    matches!(b, 0x20 | 0x09 | 0x0d | 0x0a)
}

/// One word: `(start, end, 1-based line)` in the source document.
pub type WordSpan = (usize, usize, usize);

/// Scan XML words, reserving one slot in the segment limit for the skeleton.
pub fn scan_word_spans(bytes: &[u8]) -> Result<Vec<WordSpan>, SegmentError> {
    let malformed = || SegmentError::Malformed {
        format: "xml-word",
        detail: "invalid UTF-8 or unterminated markup".to_owned(),
    };
    std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let mut words = Vec::new();
    let mut i = 0usize;
    // One optional UTF-8 BOM. It is part of the text region (so the skeleton
    // binds it) but is never a word.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        i = 3;
    }
    let mut line = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let next = skip_markup(bytes, i, &mut line).ok_or_else(malformed)?;
            i = next;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'<' && !is_xml_ws(bytes[i]) {
            i += 1;
        }
        if i > start {
            if words.len() == MAX_REDACTION_SEGMENTS - 1 {
                return Err(SegmentError::TooManySegments {
                    found: MAX_REDACTION_SEGMENTS + 1,
                    max: MAX_REDACTION_SEGMENTS,
                });
            }
            words.push((start, i, line));
        }
        // Skip the whitespace run, counting lines.
        while i < bytes.len() && is_xml_ws(bytes[i]) {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
        }
    }
    Ok(words)
}

/// Skip one markup construct that starts at `bytes[i] == b'<'`; return the index
/// just past it. Advances `line` for newlines inside the construct (attribute
/// values and comments may contain them).
pub(super) fn skip_markup(bytes: &[u8], i: usize, line: &mut usize) -> Option<usize> {
    let rest = &bytes[i..];
    // Comment.
    if rest.starts_with(b"<!--") {
        let end = find(bytes, i + 4, b"-->")?;
        count_lines(&bytes[i..end], line);
        return Some(end + 3);
    }
    // CDATA section.
    if rest.starts_with(b"<![CDATA[") {
        let end = find(bytes, i + 9, b"]]>")?;
        count_lines(&bytes[i..end], line);
        return Some(end + 3);
    }
    // Processing instruction / XML declaration.
    if rest.starts_with(b"<?") {
        let end = find(bytes, i + 2, b"?>")?;
        count_lines(&bytes[i..end], line);
        return Some(end + 2);
    }
    // DOCTYPE (or any other `<!` declaration). An internal subset may contain
    // `>` and quoted strings, so track `[ … ]` before accepting the final `>`.
    if rest.starts_with(b"<!") {
        // An internal subset may contain `>` and quoted strings, which can in
        // turn contain `]`/`>` — so both the `[ … ]` depth and the quote state
        // have to be tracked, or the declaration ends early and its text is
        // mis-read as character data (which would move every later word id).
        let mut j = i + 2;
        let mut in_subset = false;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None => match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'[' => in_subset = true,
                    b']' => in_subset = false,
                    b'>' if !in_subset => {
                        count_lines(&bytes[i..j], line);
                        return Some(j + 1);
                    }
                    _ => {}
                },
            }
            j += 1;
        }
        return None;
    }
    // Element tag. `>` inside a quoted attribute value does not end it.
    let mut j = i + 1;
    let mut quote: Option<u8> = None;
    while j < bytes.len() {
        let b = bytes[j];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => {
                    count_lines(&bytes[i..j], line);
                    return Some(j + 1);
                }
                _ => {}
            },
        }
        j += 1;
    }
    None
}

fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn count_lines(slice: &[u8], line: &mut usize) {
    *line += slice.iter().filter(|&&b| b == b'\n').count();
}

/// Text with its character references and the five predefined entities decoded.
/// `None` when it uses an entity the document has to declare.
pub(super) fn decode_entities(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        // A bare `&` is not well-formed XML; keep it as a character.
        let Some((name, after)) = rest.split_once(';').filter(|(n, _)| is_reference(n)) else {
            out.push('&');
            continue;
        };
        let code = name.strip_prefix('#').map(|n| match n.strip_prefix('x') {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => n.parse(),
        });
        match (code, name) {
            (Some(code), _) => out.push(
                code.ok()
                    .and_then(char::from_u32)
                    .unwrap_or(char::REPLACEMENT_CHARACTER),
            ),
            (None, "amp") => out.push('&'),
            (None, "lt") => out.push('<'),
            (None, "gt") => out.push('>'),
            (None, "quot") => out.push('"'),
            (None, "apos") => out.push('\''),
            (None, _) => return None,
        }
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// Whether the text between `&` and `;` is a reference: no space or markup.
fn is_reference(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(|c: char| c.is_whitespace() || matches!(c, '&' | '<' | '"' | '\''))
}

/// The readable text inside one markup construct: attribute values, the bodies of
/// comments, CDATA sections and processing instructions, and the quoted strings
/// and comments of a DOCTYPE's internal subset.
pub(super) fn markup_text(construct: &str) -> Vec<&str> {
    let body = |open: &str, close: &str| {
        construct
            .strip_prefix(open)
            .map(|rest| rest.strip_suffix(close).unwrap_or(rest))
    };
    if let Some(text) = body("<!--", "-->").or_else(|| body("<![CDATA[", "]]>")) {
        return vec![text];
    }
    if let Some(text) = body("<?", "?>") {
        let (target, data) = text.split_once(is_xml_ws_char).unwrap_or((text, ""));
        return if target == "xml" { vec![] } else { vec![data] };
    }
    if construct.starts_with("<!") {
        // The external id before `[` names the format; the subset holds content.
        return construct
            .split_once('[')
            .map(|(_, subset)| quoted_and_comments(subset))
            .unwrap_or_default();
    }
    attribute_values(construct)
}

pub(super) fn is_xml_ws_char(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn quoted_and_comments(subset: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = subset;
    while let Some(at) = rest.find(['"', '\'', '<']) {
        rest = &rest[at..];
        let (open, close) = if rest.starts_with("<!--") {
            (4, "-->")
        } else if rest.starts_with('<') {
            rest = &rest[1..];
            continue;
        } else {
            (1, &rest[..1])
        };
        let text = &rest[open..];
        let end = text.find(close).unwrap_or(text.len());
        out.push(&text[..end]);
        rest = text.get(end + close.len()..).unwrap_or("");
    }
    out
}

/// The values of a start tag's attributes, except `xmlns` declarations.
fn attribute_values(tag: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = tag;
    while let Some(at) = rest.find(['"', '\'']) {
        let name = rest[..at].trim_end_matches(|c| c == '=' || is_xml_ws_char(c));
        let name = name.rsplit(is_xml_ws_char).next().unwrap_or(name);
        let text = &rest[at + 1..];
        let end = text.find(&rest[at..=at]).unwrap_or(text.len());
        if name != "xmlns" && !name.starts_with("xmlns:") {
            out.push(&text[..end]);
        }
        rest = text.get(end + 1..).unwrap_or("");
    }
    out
}

/// Redacted word → the line of the first markup construct that repeats it.
///
/// `words` are the committed word ranges in order. A word split by inline markup
/// (`<b>S</b>mith`) is looked up whole as well as in its pieces, and a redacted
/// word that uses a declared entity (`&who;`) counts as repeated: its text is in
/// the declaration.
fn markup_copies(
    bytes: &[u8],
    words: &[(usize, usize)],
    redacted: &HashSet<u32>,
) -> Result<BTreeMap<u32, u32>, SegmentError> {
    let malformed = || SegmentError::Malformed {
        format: "xml-word",
        detail: "invalid UTF-8 or unterminated markup".to_owned(),
    };
    let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let slice = |start: usize, end: usize| text.get(start..end).ok_or_else(malformed);

    let mut index = CopyIndex::default();
    let mut found = BTreeMap::new();
    let mut needles = Needles::new();
    let mut add = |text: &str, ids: &[u32]| {
        let needle = tokens(text).concat();
        if needle.chars().count() >= 2 {
            needles.entry(needle).or_default().extend(ids);
        }
    };

    // Walk the gaps between words, where all markup is. `joined` is the text of
    // the words since the last white space.
    let mut joined = String::new();
    let mut pieces = 0usize;
    let mut joined_ids: Vec<u32> = Vec::new();
    let mut line = 1usize;
    let mut at = 0usize;
    for id in 0..=words.len() {
        let (start, end) = words.get(id).copied().unwrap_or((bytes.len(), bytes.len()));
        while at < start {
            if bytes[at] == b'<' {
                let first_line = u32::try_from(line).unwrap_or(u32::MAX);
                let next = skip_markup(bytes, at, &mut line).ok_or_else(malformed)?;
                for text in markup_text(slice(at, next)?) {
                    index.add(
                        first_line,
                        &decode_entities(text).unwrap_or_else(|| text.into()),
                    );
                }
                at = next;
            } else {
                // White space, or the byte-order mark.
                line += usize::from(bytes[at] == b'\n');
                if pieces > 1 {
                    add(&joined, &joined_ids);
                }
                (joined, joined_ids, pieces) = (String::new(), Vec::new(), 0);
                at += 1;
            }
        }
        let Some(id) = u32::try_from(id).ok().filter(|_| start < end) else {
            break;
        };
        let word = slice(start, end)?;
        let is_redacted = redacted.contains(&id);
        match decode_entities(word) {
            Some(shown) => {
                if is_redacted {
                    add(&shown, &[id]);
                }
                joined.push_str(&shown);
            }
            None if is_redacted => {
                found.insert(id, u32::try_from(line).unwrap_or(u32::MAX));
            }
            None => {}
        }
        if is_redacted {
            joined_ids.push(id);
        }
        pieces += 1;
        at = end;
    }
    if pieces > 1 {
        add(&joined, &joined_ids);
    }
    for (id, line) in index.find(&needles)? {
        found.entry(id).or_insert(line);
    }
    Ok(found)
}

/// `skeleton_preimage = lp(run_0) || … || lp(run_K)` over the runs **between**
/// word spans (RFC-0001's framing, applied to the whole document). `K = W`, so
/// there are `W + 1` runs; the elision count is pinned structurally by the run
/// count, and no byte value is special.
pub fn skeleton_preimage(bytes: &[u8], words: &[WordSpan]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 4 * (words.len() + 1));
    let mut pos = 0usize;
    for &(start, end, _) in words {
        out.extend_from_slice(&lp(&bytes[pos..start]));
        pos = end;
    }
    out.extend_from_slice(&lp(&bytes[pos..]));
    out
}

/// Describe every committed segment for the producer UI (RFC-0002).
///
/// **Presentation only** — recomputed on demand from the uploaded bytes, never
/// persisted, never part of the commitment, exactly like
/// [`crate::zk::pdf_describe`] and `pdf_textrun::describe_segments`.
///
/// The id assignment MUST match [`XmlWordSegmenter::extract`]: words first in
/// document order (`0..W-1`), then the one skeleton (`W`). The API layer also
/// asserts the described id set equals the committed set, so a tokenizer drift
/// fails closed instead of sliding every label onto the wrong word.
///
/// There is no PDF indirect object and no page behind an XML word, so `obj_id`
/// is `0` and `page` is `None`; `WordSelect` then shows the words as one
/// unpaged group. `text` is the word's UTF-8 text (capped), which is what makes
/// the list searchable — the persisted manifest label deliberately carries no
/// plaintext.
pub fn describe_segments(bytes: &[u8]) -> Result<Vec<SegmentDescription>, SegmentError> {
    let words = scan_word_spans(bytes)?;
    if words.is_empty() {
        return Err(SegmentError::Unsupported("xml-word"));
    }
    let n = words.len() + 1;

    let mut out = Vec::with_capacity(n);
    for (idx, &(start, end, _)) in words.iter().enumerate() {
        out.push(SegmentDescription {
            segment_id: idx as u32,
            kind: "word",
            redactable: true,
            obj_id: 0,
            page: None,
            text: word_text(&bytes[start..end]),
            byte_length: (end - start) as u64,
            group: None,
            shown: None,
            location: None,
            block: None,
            section: None,
        });
    }
    out.push(SegmentDescription {
        segment_id: words.len() as u32,
        kind: "skeleton",
        redactable: false,
        obj_id: 0,
        page: None,
        text: None,
        // Matches the manifest's skeleton row: the whole original document, not
        // the elided preimage the leaf commits to.
        byte_length: bytes.len() as u64,
        group: None,
        shown: None,
        location: None,
        block: None,
        section: None,
    });
    Ok(out)
}

/// The word's UTF-8 text for the producer list, capped at
/// [`WORD_TEXT_CHARS`]; `None` for an empty or control-character-containing
/// word so the UI shows the id alone rather than a broken glyph.
pub(super) fn word_text(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    let mut out = String::new();
    for c in s.chars() {
        if out.chars().count() >= WORD_TEXT_CHARS {
            break;
        }
        if c.is_control() {
            return None;
        }
        out.push(c);
    }
    (!out.is_empty()).then_some(out)
}

/// A short, single-line operator label: `L<line> word #<id>`.
///
/// It deliberately carries **no bytes of the word**. A label is persisted in
/// `redaction_segment_manifests` and served by `GET /redaction/manifest`, so a
/// preview would keep the first N bytes of every word at rest and defeat the
/// redaction for them; `pdf-textrun` words carry `label: None` for the same
/// reason. The V3 bundle carries no labels (only `ooxml-part` binds one into a
/// leaf). Line + id are enough to pick a row.
fn word_label(line: usize, segment_id: u32) -> String {
    format!("L{line} word #{segment_id}")
}

/// The XML word segmenter (RFC-0002).
pub struct XmlWordSegmenter;

impl XmlWordSegmenter {
    /// Re-emit with `redacted_ids` replaced by the fixed token, and report every
    /// segment's span **in the produced artifact** (ADR-0030 §2a). The skeleton
    /// span is the whole artifact: it is the complement of the word spans, not a
    /// sub-range, and the verifier re-derives it from the artifact anyway.
    fn reemit(
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        let n = manifest.segments.len();
        if n < 2
            || manifest
                .segments
                .iter()
                .enumerate()
                .any(|(idx, seg)| seg.segment_id as usize != idx)
        {
            return Err(SegmentError::Malformed {
                format: "xml-word",
                detail: "manifest ids are not dense 0..N-1".to_owned(),
            });
        }
        let skeleton_id = (n - 1) as u32;
        let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
        for &id in &redacted {
            if id >= skeleton_id {
                return Err(SegmentError::UnknownSegment(id));
            }
        }

        let words: Vec<(usize, usize)> = manifest.segments[..n - 1]
            .iter()
            .map(|seg| {
                let start = usize::try_from(seg.byte_offset).ok()?;
                let end = start.checked_add(usize::try_from(seg.byte_length).ok()?)?;
                (end <= bytes.len()).then_some((start, end))
            })
            .zip(0u32..)
            .map(|(range, id)| range.ok_or(SegmentError::OutOfBounds(id)))
            .collect::<Result<_, _>>()?;
        if !redacted.is_empty() {
            let copies = markup_copies(bytes, &words, &redacted)?;
            if let Some((&id, &line)) = copies.first_key_value() {
                return Err(SegmentError::RedactedTextInMarkup {
                    id,
                    line,
                    count: copies.len(),
                });
            }
        }

        let mut out = Vec::with_capacity(bytes.len());
        let mut pos = 0usize;
        let mut spans = vec![
            SegmentSpan {
                segment_id: 0,
                artifact_offset: 0,
                artifact_length: 0,
            };
            n
        ];
        for seg in &manifest.segments[..n - 1] {
            let (start, end) = words[seg.segment_id as usize];
            if start < pos {
                return Err(SegmentError::OutOfBounds(seg.segment_id));
            }
            out.extend_from_slice(&bytes[pos..start]);
            let artifact_offset = out.len() as u64;
            if redacted.contains(&seg.segment_id) {
                out.extend_from_slice(REDACTED_XML_WORD);
            } else {
                out.extend_from_slice(&bytes[start..end]);
            }
            spans[seg.segment_id as usize] = SegmentSpan {
                segment_id: seg.segment_id,
                artifact_offset,
                artifact_length: out.len() as u64 - artifact_offset,
            };
            pos = end;
        }
        out.extend_from_slice(&bytes[pos..]);
        spans[skeleton_id as usize] = SegmentSpan {
            segment_id: skeleton_id,
            artifact_offset: 0,
            artifact_length: out.len() as u64,
        };
        Ok((out, spans))
    }
}

impl Segmenter for XmlWordSegmenter {
    fn format(&self) -> SegmentFormat {
        SegmentFormat::XmlWord
    }

    fn extract(
        &self,
        bytes: &[u8],
        blind: BlindInput<'_>,
    ) -> Result<SegmentManifest, SegmentError> {
        // Blinding is keyed by the ORIGINAL file's content hash (ADR-0026), so
        // re-ingesting the same bytes under the same secret reproduces the root.
        let content_hash = blake3::hash(bytes);
        let words = scan_word_spans(bytes)?;
        // The skeleton is the second leaf, so one word already gives N = 2 (the
        // ADR-0030 §1 minimum). No words means there is nothing to redact.
        if words.is_empty() {
            return Err(SegmentError::Unsupported("xml-word"));
        }
        let n = words.len() + 1;

        let mut segments: Vec<Segment> = Vec::with_capacity(n);
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(n);
        for (idx, &(start, end, line)) in words.iter().enumerate() {
            let segment_id = idx as u32;
            let leaf = blind.leaf(
                self.format(),
                content_hash.as_bytes(),
                segment_id,
                &bytes[start..end],
            );
            leaves.push(leaf);
            segments.push(Segment {
                segment_id,
                label: Some(word_label(line, segment_id)),
                generation: 0,
                byte_offset: start as u64,
                byte_length: (end - start) as u64,
                leaf_hex: hex::encode(leaf),
            });
        }

        // The skeleton: id W, one leaf over the runs between the words. It is
        // committed over the ORIGINAL document and must reproduce from the
        // redacted artifact, which it does because a redacted word's token sits
        // inside the same elided span.
        let skeleton_id = words.len() as u32;
        let preimage = skeleton_preimage(bytes, &words);
        let skeleton_leaf = blind.leaf(
            self.format(),
            content_hash.as_bytes(),
            skeleton_id,
            &preimage,
        );
        leaves.push(skeleton_leaf);
        segments.push(Segment {
            segment_id: skeleton_id,
            label: Some("markup + spacing skeleton".to_owned()),
            generation: 0,
            byte_offset: 0,
            byte_length: bytes.len() as u64,
            leaf_hex: hex::encode(skeleton_leaf),
        });

        let root = variable_depth_fold_root(&leaves)?;
        let (tree_depth, max_leaves) = variable_geometry(n);
        Ok(SegmentManifest {
            format: SegmentFormat::XmlWord,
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
        Ok(Self::reemit(bytes, manifest, redacted_ids)?.0)
    }

    fn apply_redaction_with_spans(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        Self::reemit(bytes, manifest, redacted_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: BlindInput<'static> = BlindInput {
        secret: &[0x5au8; 32],
        shard_id: "test-shard",
    };

    fn words(doc: &[u8]) -> Vec<(usize, usize)> {
        scan_word_spans(doc)
            .unwrap()
            .into_iter()
            .map(|(s, e, _)| (s, e))
            .collect()
    }

    fn word_bytes(doc: &[u8]) -> Vec<Vec<u8>> {
        words(doc)
            .into_iter()
            .map(|(s, e)| doc[s..e].to_vec())
            .collect()
    }

    #[test]
    fn word_scan_reserves_a_segment_for_the_skeleton() {
        let mut doc = b"a ".repeat(MAX_REDACTION_SEGMENTS - 1);
        assert_eq!(
            scan_word_spans(&doc).unwrap().len(),
            MAX_REDACTION_SEGMENTS - 1
        );

        doc.extend_from_slice(b"a<");
        assert!(matches!(
            scan_word_spans(&doc),
            Err(SegmentError::TooManySegments { found, max })
                if found == MAX_REDACTION_SEGMENTS + 1 && max == MAX_REDACTION_SEGMENTS
        ));
    }

    #[test]
    fn splits_character_data_on_xml_whitespace() {
        let doc = b"<?xml version=\"1.0\"?><r><a>Hello brave  world</a></r>";
        assert_eq!(
            word_bytes(doc),
            vec![b"Hello".to_vec(), b"brave".to_vec(), b"world".to_vec()]
        );
    }

    #[test]
    fn markup_is_never_a_word_source() {
        // Attribute values, comment text, CDATA and PI bodies contain words that
        // must NOT become segments; the skeleton binds them instead.
        let doc = b"<?xml version=\"1.0\"?><r a=\"alpha beta\"><!-- gamma --><!---->\
                    <![CDATA[delta epsilon]]><p>zulu</p></r>";
        assert_eq!(word_bytes(doc), vec![b"zulu".to_vec()]);
    }

    #[test]
    fn quoted_angle_bracket_does_not_end_a_tag() {
        let doc = b"<r a=\"> not a tag <\" b='x>y'>one</r>";
        assert_eq!(word_bytes(doc), vec![b"one".to_vec()]);
    }

    #[test]
    fn doctype_with_internal_subset_is_skipped() {
        let doc = b"<?xml version=\"1.0\"?><!DOCTYPE r [ <!ELEMENT r (#PCDATA)> ]><r>hi</r>";
        assert_eq!(word_bytes(doc), vec![b"hi".to_vec()]);
    }

    #[test]
    fn entities_are_left_as_bytes() {
        let doc = b"<r>a&amp;b is one word</r>";
        assert_eq!(
            word_bytes(doc)
                .into_iter()
                .map(|w| String::from_utf8(w).unwrap())
                .collect::<Vec<_>>(),
            vec![
                "a&amp;b".to_string(),
                "is".to_string(),
                "one".to_string(),
                "word".to_string()
            ]
        );
    }

    #[test]
    fn unterminated_markup_is_rejected_not_silently_truncated() {
        // A markup *token* that never closes is a parse error. Element nesting is
        // deliberately NOT validated: this is a tokenizer, not a well-formedness
        // checker, and a malformed input\'s bytes are still fully bound by the
        // skeleton (only word spans change).
        assert!(
            scan_word_spans(b"<r>ok</r").is_err(),
            "unterminated end tag"
        );
        assert!(
            scan_word_spans(b"<r>ok").is_ok(),
            "unclosed element is not a tokenizer error"
        );
        assert!(scan_word_spans(b"<r ok").is_err(), "unterminated start tag");
        assert!(
            scan_word_spans(b"<r><!-- x</r>").is_err(),
            "unterminated comment"
        );
        assert!(
            scan_word_spans(b"<r><![CDATA[x</r>").is_err(),
            "unterminated cdata"
        );
    }

    #[test]
    fn bom_is_skeleton_bytes_not_a_word() {
        let doc = b"\xEF\xBB\xBF<?xml version=\"1.0\"?><r>hi</r>";
        let words = scan_word_spans(doc).unwrap();
        assert_eq!(words.len(), 1, "the BOM is not a word");
        assert_eq!(&doc[words[0].0..words[0].1], b"hi");
        // The BOM is in run_0 (the prefix before the first word), so the
        // skeleton binds it and no leaf can hide it.
        let pre = skeleton_preimage(doc, &words);
        assert_eq!(pre[..4], (words[0].0 as u32).to_be_bytes());
        assert_eq!(&pre[4..7], &doc[..3]);
    }

    #[test]
    fn tab_cr_and_lf_separate_words_and_count_lines() {
        let doc = b"<r>a\tb\rc\nd</r>";
        assert_eq!(
            word_bytes(doc),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
        // Labels advance on LF only (a CRLF is one line). A lone CR does not
        // change a label; labels are UI metadata and never committed.
        assert_eq!(
            scan_word_spans(doc)
                .unwrap()
                .iter()
                .map(|w| w.2)
                .collect::<Vec<_>>(),
            vec![1, 1, 1, 2]
        );
    }

    #[test]
    fn non_breaking_space_is_not_a_separator() {
        // The whitespace set is the four XML `S` bytes, not Unicode White_Space.
        // A JS `\s` split would differ on NBSP, so this pins the shared rule.
        let doc = "<r>a\u{00A0}b c</r>".as_bytes();
        assert_eq!(
            word_bytes(doc),
            vec!["a\u{00A0}b".as_bytes().to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn doctype_quoted_subset_delimiters_are_not_markup() {
        let doc = b"<?xml version=\"1.0\"?><!DOCTYPE r [ <!ENTITY x \"]>\"> ]><r>hi</r>";
        assert_eq!(word_bytes(doc), vec![b"hi".to_vec()]);
    }

    #[test]
    fn line_numbers_are_one_based_and_track_newlines_inside_markup() {
        let doc = b"<r>\n  <a>first</a>\n  <b>second</b></r>";
        let spans = scan_word_spans(doc).unwrap();
        assert_eq!(
            spans.iter().map(|w| w.2).collect::<Vec<_>>(),
            vec![2, 3],
            "words on the 2nd and 3rd source lines"
        );
    }

    #[test]
    fn extract_is_deterministic_and_root_recomputes() {
        let doc = b"<?xml version=\"1.0\"?><r><a>alpha</a><b>beta</b></r>";
        let m1 = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let m2 = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        assert_eq!(m1.original_root_hex, m2.original_root_hex);
        assert_eq!(m1.format, SegmentFormat::XmlWord);
        assert_eq!(m1.segments.len(), 3, "two words + one skeleton");
        assert_eq!(m1.segments[2].segment_id, 2);
        assert_eq!(m1.recompute_root().unwrap(), m1.original_root_hex);
        assert_eq!(m1.max_leaves, 3);
        assert_eq!(m1.tree_depth, 2);
    }

    #[test]
    fn root_changes_with_secret_and_content() {
        let doc = b"<r>alpha beta</r>";
        let base = XmlWordSegmenter
            .extract(doc, SECRET)
            .unwrap()
            .original_root_hex;
        let other_secret = XmlWordSegmenter
            .extract(
                doc,
                BlindInput {
                    secret: &[0xCDu8; 32],
                    ..SECRET
                },
            )
            .unwrap()
            .original_root_hex;
        let other_doc = XmlWordSegmenter
            .extract(b"<r>alpha gamma</r>", SECRET)
            .unwrap()
            .original_root_hex;
        assert_ne!(base, other_secret, "blinding binds the secret");
        assert_ne!(base, other_doc, "content binds the leaf");
    }

    #[test]
    fn redaction_replaces_only_the_target_word() {
        let doc = b"<r><a>keep HIDE keep</a></r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        assert_eq!(m.segments[1].label.as_deref(), Some("L1 word #1"));
        let out = XmlWordSegmenter.apply_redaction(doc, &m, &[1]).unwrap();
        assert_eq!(out, b"<r><a>keep REDACTED keep</a></r>");
        assert!(
            !out.windows(4).any(|w| w == b"HIDE"),
            "hidden plaintext must not survive"
        );
    }

    /// Redact `ids` of `doc`, returning the refused word, its line and the count.
    fn refused(doc: &str, ids: &[u32]) -> Option<(u32, u32, usize)> {
        let m = XmlWordSegmenter.extract(doc.as_bytes(), SECRET).unwrap();
        match XmlWordSegmenter.apply_redaction_with_spans(doc.as_bytes(), &m, ids) {
            Ok(_) => None,
            Err(SegmentError::RedactedTextInMarkup { id, line, count }) => Some((id, line, count)),
            Err(e) => panic!("{doc}: {e}"),
        }
    }

    #[test]
    fn a_copy_in_markup_refuses_the_redaction() {
        for (place, markup) in [
            ("attribute", "<p by=\"smith\"/>"),
            ("single-quoted attribute", "<p by = 'J. Smith' id='1'/>"),
            ("character reference", "<p by='&#83;mi&#x74;h'/>"),
            ("comment", "<!-- ask Smith -->"),
            ("CDATA", "<![CDATA[<Smith>]]>"),
            ("processing instruction", "<?print for Smith?>"),
        ] {
            let doc = format!("<?xml version=\"1.0\"?>\n<r>{markup}\n<a>Smith</a> paid</r>");
            assert_eq!(refused(&doc, &[0]), Some((0, 2, 1)), "{place}");
            assert_eq!(refused(&doc, &[1]), None, "{place}: `paid` has no copy");
        }
        let doc = "<!DOCTYPE r [\n<!ENTITY a \"Smith\"><!-- Jones -->]><r>Smith Jones</r>";
        assert_eq!(refused(doc, &[0, 1]), Some((0, 1, 2)), "internal subset");
    }

    #[test]
    fn a_word_using_a_declared_entity_is_refused() {
        let doc = "<!DOCTYPE r [<!ENTITY who \"Jane\">]>\n<r>&who; paid R&amp;D</r>";
        assert_eq!(refused(doc, &[0]), Some((0, 2, 1)));
        assert_eq!(refused(doc, &[1, 2]), None);
    }

    #[test]
    fn a_word_split_by_inline_markup_is_checked_whole() {
        let doc = "<r t='Smith'><b>S</b>mith <i>paid</i></r>";
        assert_eq!(refused(doc, &[1]), Some((1, 1, 1)));
        assert_eq!(refused(doc, &[2]), None);
        // Adjacent elements hold separate words: each is checked by itself too.
        let doc = "<r t='Li'><first>Bo</first><last>Li</last></r>";
        assert_eq!(refused(doc, &[1]), Some((1, 1, 1)));
    }

    #[test]
    fn names_of_the_format_are_not_copies() {
        let doc = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                   <!DOCTYPE note PUBLIC \"-//X//DTD\" \"note.dtd\">\
                   <note xmlns=\"urn:x\" xmlns:v=\"urn:v\" lang=\"en\">\
                   note 1.0 urn:x v lang DTD</note>";
        assert_eq!(refused(doc, &[0, 1, 2, 3, 4, 5]), None);
    }

    #[test]
    fn token_length_is_independent_of_hidden_content() {
        let short = b"<r>a X b</r>";
        let long = b"<r>a XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXV b</r>";
        let ms = XmlWordSegmenter.extract(short, SECRET).unwrap();
        let ml = XmlWordSegmenter.extract(long, SECRET).unwrap();
        let os = XmlWordSegmenter.apply_redaction(short, &ms, &[1]).unwrap();
        let ol = XmlWordSegmenter.apply_redaction(long, &ml, &[1]).unwrap();
        assert_eq!(os.len(), short.len() - 1 + REDACTED_XML_WORD.len());
        let hidden = ml.segments[1].byte_length as usize;
        assert_eq!(ol.len(), long.len() - hidden + REDACTED_XML_WORD.len());
    }

    /// The load-bearing property of the whole design: the skeleton leaf committed
    /// over the ORIGINAL document must reproduce from the REDACTED artifact,
    /// because the token is inside the same elided span. This is what lets one
    /// leaf bind all the markup while words change length.
    #[test]
    fn skeleton_leaf_is_invariant_under_redaction() {
        let doc = b"<?xml version=\"1.0\"?>\n<r>\n  <a x='1'>alpha beta</a>\n  <!-- note -->\n  <b>gamma</b>\n</r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let n = m.segments.len();
        let (artifact, _) = XmlWordSegmenter
            .apply_redaction_with_spans(doc, &m, &[0, 2])
            .unwrap();

        let artifact_words = scan_word_spans(&artifact).expect("artifact still parses");
        assert_eq!(artifact_words.len(), n - 1, "the token is a word too");
        let preimage = skeleton_preimage(&artifact, &artifact_words);
        let recomputed = SECRET.leaf(
            SegmentFormat::XmlWord,
            blake3::hash(doc).as_bytes(),
            (n - 1) as u32,
            &preimage,
        );
        assert_eq!(
            hex::encode(recomputed),
            m.segments[n - 1].leaf_hex,
            "skeleton leaf committed at ingest must reproduce from the redacted artifact"
        );
    }

    #[test]
    fn redacted_word_leaf_is_not_the_token_leaf() {
        // A redacted word's leaf is the *hiding* commitment over the original
        // secret bytes; it must not equal the leaf of the token under the same id
        // (that would make the redaction reveal the token as if it were content).
        let doc = b"<r>alpha beta</r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let token_leaf = SECRET.leaf(
            SegmentFormat::XmlWord,
            blake3::hash(doc).as_bytes(),
            0u32,
            REDACTED_XML_WORD,
        );
        assert_ne!(m.segments[0].leaf_hex, hex::encode(token_leaf));
    }

    #[test]
    fn spans_positions_match_the_reemitted_artifact() {
        let doc = b"<r><a>one two three</a></r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let (artifact, spans) = XmlWordSegmenter
            .apply_redaction_with_spans(doc, &m, &[1])
            .unwrap();
        let skeleton_id = (m.segments.len() - 1) as u32;
        for (seg, span) in m.segments.iter().zip(&spans) {
            let off = span.artifact_offset as usize;
            let len = span.artifact_length as usize;
            assert_eq!(span.segment_id, seg.segment_id);
            let slice = &artifact[off..off + len];
            if seg.segment_id == skeleton_id {
                continue;
            }
            if seg.segment_id == 1 {
                assert_eq!(slice, REDACTED_XML_WORD, "the hidden word is the token");
            } else {
                let src = seg.byte_offset as usize;
                assert_eq!(
                    slice,
                    &doc[src..src + seg.byte_length as usize],
                    "revealed words stay byte-identical"
                );
            }
        }
        // The skeleton span covers the whole artifact.
        let sk = spans.last().unwrap();
        assert_eq!(sk.artifact_offset, 0);
        assert_eq!(sk.artifact_length as usize, artifact.len());
    }

    #[test]
    fn skeleton_cannot_be_redacted() {
        let doc = b"<r>alpha beta</r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let skeleton_id = (m.segments.len() - 1) as u32;
        let err = XmlWordSegmenter
            .apply_redaction(doc, &m, &[skeleton_id])
            .unwrap_err();
        assert!(matches!(err, SegmentError::UnknownSegment(id) if id == skeleton_id));
    }

    #[test]
    fn a_document_without_words_is_refused() {
        let docs: [&[u8]; 3] = [
            &b""[..],
            b"<?xml version=\"1.0\"?><r/>",
            b"<?xml version=\"1.0\"?><r>   </r>",
        ];
        for doc in docs {
            assert!(
                XmlWordSegmenter.extract(doc, SECRET).is_err(),
                "no words means nothing to redact and N < 2"
            );
        }
    }

    #[test]
    fn invalid_utf8_is_refused() {
        assert!(XmlWordSegmenter
            .extract(b"<r>\xff\xfe</r>", SECRET)
            .is_err());
    }

    #[test]
    fn one_word_plus_skeleton_meets_the_minimum() {
        let m = XmlWordSegmenter.extract(b"<r>x</r>", SECRET).unwrap();
        assert_eq!(m.segments.len(), 2);
        assert_eq!(m.tree_depth, 1);
    }

    #[test]
    fn describe_matches_the_committed_manifest() {
        let doc = b"<?xml version=\"1.0\"?>\n<r><a>one two</a></r>";
        let m = XmlWordSegmenter.extract(doc, SECRET).unwrap();
        let desc = describe_segments(doc).unwrap();
        assert_eq!(desc.len(), m.segments.len(), "one row per committed id");
        for (d, seg) in desc.iter().zip(&m.segments) {
            assert_eq!(d.segment_id, seg.segment_id);
            assert_eq!(d.byte_length, seg.byte_length);
        }
        assert_eq!(desc[0].kind, "word");
        assert_eq!(desc[0].text.as_deref(), Some("one"));
        assert!(desc[0].redactable);
        assert_eq!(desc[desc.len() - 1].kind, "skeleton");
        assert!(!desc[desc.len() - 1].redactable);
        assert_eq!(desc[desc.len() - 1].byte_length, doc.len() as u64);
    }
}
