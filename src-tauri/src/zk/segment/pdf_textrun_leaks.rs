// SPDX-License-Identifier: Apache-2.0
//! Redacted words that also survive outside the word leaves (V8 audit).
//!
//! `pdf-textrun` hides a word by replacing its bytes inside a text-show
//! operand. The same text can sit in places no word leaf covers, and those
//! places are copied into the artifact verbatim:
//!
//!   * a marked-content property dict in the page itself, such as
//!     `/Span << /ActualText (Jane Smith) >> BDC`, which copy-paste and screen
//!     readers return in place of the shown glyphs, or an `/Alt` entry;
//!   * any other object's strings: the `/Info` dict, outline titles,
//!     annotation `/Contents`, form field values;
//!   * XMP metadata streams and the content of form XObjects.
//!
//! Hiding the shown word while one of those copies stays readable is a leak
//! the redactor cannot see, so [`redacted_text_leaks`] looks for every redacted
//! word's text in all of them, and the segmenter refuses the redaction when it
//! finds one. The fix for the person redacting is to commit the document at
//! object granularity, where the object holding the copy can be hidden.
//!
//! Matching is by whole tokens, case-insensitive, on decoded text (PDF string
//! escapes, hex strings, UTF-16BE and UTF-8 text strings). A redacted word with
//! fewer than two letters or digits is not checked: it would match almost any
//! document, and one character discloses little. Copies in other *word*
//! segments are not leaks; the redactor sees and chooses those.
//!
//! Not covered: page thumbnails and images (pixels), embedded files and other
//! binary streams, which are not text this check can read. A stream that does
//! not decode within the shared inflate budget is skipped.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{decode_content_stream, find, is_ws, scan_literal_string, ContentObj, WordKind};

/// A redacted word whose text also appears outside the word leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextLeak {
    /// The redacted word's segment id.
    pub(crate) segment_id: u32,
    /// The object holding a readable copy.
    pub(crate) object_id: u32,
}

/// Content ranges (delimiters excluded) of every PDF string in `b`, literal
/// `( … )` and hex `< … >`, including strings inside dictionaries. Comments are
/// skipped.
fn pdf_strings(b: &[u8]) -> Vec<(usize, usize, WordKind)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'(' => {
                let end = scan_literal_string(b, i).min(b.len());
                let close = if end > i + 1 && b[end - 1] == b')' {
                    end - 1
                } else {
                    end
                };
                out.push((i + 1, close.max(i + 1), WordKind::Literal));
                i = end.max(i + 1);
            }
            b'<' if b.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                let open = i + 1;
                let mut j = open;
                while j < b.len() && b[j] != b'>' {
                    j += 1;
                }
                out.push((open, j, WordKind::Hex));
                i = (j + 1).min(b.len());
            }
            b'%' => {
                while i < b.len() && b[i] != b'\r' && b[i] != b'\n' {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// The bytes a PDF string's content stands for (ISO 32000-1 §7.3.4).
fn decode_string(content: &[u8], kind: WordKind) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len());
    match kind {
        WordKind::Literal => {
            let mut i = 0usize;
            while i < content.len() {
                if content[i] != b'\\' || i + 1 >= content.len() {
                    out.push(content[i]);
                    i += 1;
                    continue;
                }
                match content[i + 1] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'0'..=b'7' => {
                        let mut val: u32 = 0;
                        let mut j = i + 1;
                        while j < content.len() && j - i <= 3 && (b'0'..=b'7').contains(&content[j])
                        {
                            val = val * 8 + u32::from(content[j] - b'0');
                            j += 1;
                        }
                        out.push(val as u8);
                        i = j;
                        continue;
                    }
                    // A backslash before an end of line continues the string.
                    b'\r' => {
                        i += if content.get(i + 2) == Some(&b'\n') {
                            3
                        } else {
                            2
                        };
                        continue;
                    }
                    b'\n' => {}
                    c => out.push(c),
                }
                i += 2;
            }
        }
        WordKind::Hex => {
            let digits: Vec<u8> = content.iter().copied().filter(|b| !is_ws(*b)).collect();
            for pair in digits.chunks(2) {
                let hi = (pair[0] as char).to_digit(16);
                let lo = pair.get(1).map_or(Some(0), |&b| (b as char).to_digit(16));
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                }
            }
        }
    }
    out
}

/// Text of a decoded PDF text string: UTF-16BE or UTF-8 when it carries the
/// byte-order mark, otherwise one character per byte.
fn text_of(raw: &[u8]) -> String {
    if let Some(rest) = raw.strip_prefix(&[0xfe, 0xff]) {
        let units = rest
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    } else if let Some(rest) = raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        raw.iter().map(|&b| char::from(b)).collect()
    }
}

/// Lower-cased runs of letters and digits.
fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
}

/// Tokens of all readable text outside the word leaves, with the object each
/// came from.
#[derive(Default)]
struct Haystack {
    tokens: Vec<String>,
    owner: Vec<u32>,
}

impl Haystack {
    fn add(&mut self, object_id: u32, text: &str) {
        for t in tokens(text) {
            self.tokens.push(t);
            self.owner.push(object_id);
        }
    }

    fn add_strings(&mut self, object_id: u32, b: &[u8], skip: &[(usize, usize, WordKind)]) {
        // `skip` (the word ranges) is in stream order and non-overlapping, so a
        // single forward pointer finds the strings that hold a word.
        let mut w = 0usize;
        for (s, e, kind) in pdf_strings(b) {
            while w < skip.len() && skip[w].1 <= s {
                w += 1;
            }
            if w < skip.len() && skip[w].0 < e {
                continue; // a show string: its words are the word leaves
            }
            self.add(object_id, &text_of(&decode_string(&b[s..e], kind)));
        }
    }
}

/// Every redacted word whose text also appears where no word leaf covers it.
///
/// `objs` are the document's word-bearing content objects in segment order
/// (word ids are assigned from them), `bodies` every logical object, and
/// `remaining` the call's shared inflate budget.
pub(crate) fn redacted_text_leaks(
    objs: &[ContentObj],
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    remaining: &mut usize,
) -> Vec<TextLeak> {
    if redacted.is_empty() {
        return Vec::new();
    }
    let mut hay = Haystack::default();
    let content_ids: HashSet<u32> = objs.iter().map(|co| co.obj_id).collect();
    for co in objs {
        hay.add_strings(co.obj_id, &co.content, &co.words);
    }
    for (&obj_id, (_, body)) in bodies {
        if content_ids.contains(&obj_id) {
            continue; // its dict is re-emitted fresh; its content is scanned above
        }
        let Some(stream_at) = find(body, b"stream") else {
            hay.add_strings(obj_id, body, &[]);
            continue;
        };
        let dict = &body[..stream_at];
        hay.add_strings(obj_id, dict, &[]);
        let is_xmp = find(dict, b"/Metadata").is_some() || find(dict, b"/XML").is_some();
        let is_form = find(dict, b"/Form").is_some();
        if is_xmp || is_form {
            if let Some(data) = decode_content_stream(body, remaining) {
                if is_xmp {
                    hay.add(obj_id, &String::from_utf8_lossy(&data));
                } else {
                    hay.add_strings(obj_id, &data, &[]);
                }
            }
        }
    }

    let mut at: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, t) in hay.tokens.iter().enumerate() {
        at.entry(t.as_str()).or_default().push(i);
    }

    let mut leaks = Vec::new();
    let mut id = 0u32;
    for co in objs {
        for group in &co.pieces {
            let this = id;
            id += 1;
            if !redacted.contains(&this) {
                continue;
            }
            let raw: Vec<u8> = group
                .iter()
                .flat_map(|&(s, e, kind)| decode_string(&co.content[s..e], kind))
                .collect();
            let needle: Vec<String> = tokens(&text_of(&raw)).collect();
            if needle.iter().map(|t| t.chars().count()).sum::<usize>() < 2 {
                continue;
            }
            let found = at.get(needle[0].as_str()).and_then(|starts| {
                starts.iter().copied().find(|&p| {
                    needle
                        .iter()
                        .enumerate()
                        .all(|(k, t)| hay.tokens.get(p + k) == Some(t))
                })
            });
            if let Some(p) = found {
                leaks.push(TextLeak {
                    segment_id: this,
                    object_id: hay.owner[p],
                });
            }
        }
    }
    leaks
}

#[cfg(test)]
mod tests {
    use super::super::{content_objects, PdfTextRunSegmenter};
    use super::*;
    use crate::zk::segment::{SegmentError, Segmenter, MAX_INFLATE};

    const SECRET: &[u8] = &[0x5au8; 32];

    fn stream(dict: &str, data: &[u8]) -> Vec<u8> {
        let mut b = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
        b.extend_from_slice(data);
        b.extend_from_slice(b"\nendstream");
        b
    }

    /// An xref-stream PDF whose objects are `1..=n` in order: catalog, pages,
    /// one page with `/Contents 4 0 R`, then `content` as object 4 and `extra`
    /// as objects 5 onward. The xref stream is the last object.
    fn pdf(content: &[u8], extra: &[Vec<u8>]) -> Vec<u8> {
        let mut bodies: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            stream("", content),
        ];
        bodies.extend(extra.iter().cloned());
        let mut buf = b"%PDF-1.7\n".to_vec();
        let mut rows = vec![0u8, 0, 0, 0, 0, 0xff, 0xff];
        for (i, body) in bodies.iter().enumerate() {
            rows.push(1);
            rows.extend_from_slice(&(buf.len() as u32).to_be_bytes());
            rows.extend_from_slice(&[0, 0]);
            buf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            buf.extend_from_slice(body);
            buf.extend_from_slice(b"\nendobj\n");
        }
        let xref_id = bodies.len() + 1;
        let xref_at = buf.len();
        rows.push(1);
        rows.extend_from_slice(&(xref_at as u32).to_be_bytes());
        rows.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(format!("{xref_id} 0 obj\n").as_bytes());
        // The xref stream parser always inflates.
        let rows = {
            use std::io::Write;
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            z.write_all(&rows).unwrap();
            z.finish().unwrap()
        };
        buf.extend_from_slice(&stream(
            &format!(
                "/Type /XRef /Size {} /W [1 4 2] /Root 1 0 R /Filter /FlateDecode",
                xref_id + 1
            ),
            &rows,
        ));
        buf.extend_from_slice(format!("\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
        buf
    }

    fn leaks(pdf: &[u8], redact: &[u32]) -> Vec<TextLeak> {
        let bodies = crate::zk::segment::pdf_xref::logical_objects(pdf).unwrap();
        let mut remaining = MAX_INFLATE;
        let objs = content_objects(&bodies, &mut remaining);
        redacted_text_leaks(
            &objs,
            &bodies,
            &redact.iter().copied().collect(),
            &mut remaining,
        )
    }

    const PAGE: &[u8] =
        b"BT /F1 12 Tf 72 720 Td /Span << /ActualText (Jane Smith) >> BDC (Jane Smith) Tj EMC (public) Tj ET";

    #[test]
    fn actual_text_copy_of_a_redacted_word_is_found() {
        let doc = pdf(PAGE, &[]);
        assert_eq!(
            leaks(&doc, &[1]),
            vec![TextLeak {
                segment_id: 1,
                object_id: 4
            }]
        );
        assert!(leaks(&doc, &[2]).is_empty(), "public has no hidden copy");
    }

    #[test]
    fn the_segmenter_refuses_a_redaction_that_leaves_a_copy() {
        let doc = pdf(PAGE, &[]);
        let m = PdfTextRunSegmenter.extract(&doc, SECRET).unwrap();
        let refused = PdfTextRunSegmenter.apply_redaction_with_spans(&doc, &m, &[0, 1]);
        assert!(
            matches!(
                refused,
                Err(SegmentError::RedactedTextElsewhere {
                    id: 0,
                    object: 4,
                    count: 2
                })
            ),
            "{refused:?}"
        );
        // A word with no other copy still redacts.
        PdfTextRunSegmenter
            .apply_redaction_with_spans(&doc, &m, &[2])
            .unwrap();
    }

    #[test]
    fn utf16_hex_actual_text_and_alt_are_decoded() {
        let page = b"BT /Span << /ActualText <FEFF0053006D006900740068> >> BDC (Smith) Tj EMC \
                     /Figure << /Alt (\\112ane) >> BDC (Jane) Tj EMC ET";
        let doc = pdf(page, &[]);
        assert_eq!(leaks(&doc, &[0]).len(), 1, "UTF-16BE hex ActualText");
        assert_eq!(leaks(&doc, &[1]).len(), 1, "octal-escaped /Alt");
    }

    #[test]
    fn copies_in_other_objects_are_found() {
        let content = b"BT (Jane Smith Acme) Tj ET";
        let info = b"<< /Author (jane smith) /Title (Report) >>".to_vec();
        let xmp = stream(
            "/Type /Metadata /Subtype /XML",
            b"<x:xmpmeta><dc:creator>Acme Corp</dc:creator></x:xmpmeta>",
        );
        let doc = pdf(content, &[info, xmp]);
        let found = leaks(&doc, &[1, 2]);
        assert_eq!(
            found,
            vec![
                TextLeak {
                    segment_id: 1,
                    object_id: 5
                },
                TextLeak {
                    segment_id: 2,
                    object_id: 6
                },
            ],
            "Info dict (case-insensitive) and XMP"
        );
    }

    #[test]
    fn revealed_copies_and_short_words_are_not_leaks() {
        // The same word shown again is a word segment the redactor can see.
        let doc = pdf(b"BT (Smith Smith) Tj ET", &[]);
        assert!(leaks(&doc, &[0]).is_empty());
        // A single letter would match nearly any document.
        let doc = pdf(
            b"BT /Span << /ActualText (A) >> BDC (A) Tj EMC (B) Tj ET",
            &[],
        );
        assert!(leaks(&doc, &[0]).is_empty());
    }

    #[test]
    fn binary_streams_are_not_read_as_text() {
        let font = stream("/Subtype /Type1C", b"Smith");
        let doc = pdf(b"BT (Smith) Tj (x) Tj ET", &[font]);
        assert!(leaks(&doc, &[0]).is_empty());
    }

    #[test]
    fn a_joined_tj_word_matches_its_whole_text() {
        let doc = pdf(
            b"BT /Span << /ActualText (Alpha) >> BDC [(Al) -15 (pha)] TJ EMC (x) Tj ET",
            &[],
        );
        assert_eq!(leaks(&doc, &[0]).len(), 1);
    }

    #[test]
    fn string_decoding() {
        assert_eq!(
            decode_string(b"a\\(b\\)\\101\\\nc", WordKind::Literal),
            b"a(b)Ac"
        );
        assert_eq!(decode_string(b"48 65 6", WordKind::Hex), b"He`");
        assert_eq!(text_of(&[0xfe, 0xff, 0x00, b'J']), "J");
        assert_eq!(
            pdf_strings(b"<< /A (x) /B <41> >> % (no)\n(y)")
                .iter()
                .map(|&(s, e, _)| (s, e))
                .collect::<Vec<_>>(),
            vec![(7, 8), (14, 16), (29, 30)]
        );
    }
}
