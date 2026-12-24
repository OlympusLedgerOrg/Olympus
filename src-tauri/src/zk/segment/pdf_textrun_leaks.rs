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
//! **The needle is the text a reader sees.** Show strings are read through their
//! font (`pdf_textrun_fonts.rs`), because a composite font shows glyph numbers
//! that match nothing until its `/ToUnicode` map turns them into letters. The
//! raw bytes are checked as text too. A visual word can span several committed
//! words (a kerned `TJ` array of hex pieces); if any of them is redacted, the
//! whole visual word is looked up. A redacted word whose font does not say which
//! letters it shows is reported in [`RedactedText::unreadable`], and the
//! segmenter refuses it: "no copy found" would not be true of a word nobody
//! could read.
//!
//! Matching starts and ends at token edges in the copy and ignores case, accents
//! and the spaces between tokens, so `JaneSmith` (a run whose word gaps are only
//! kerning) matches `Jane Smith`. Copies are read from PDF string escapes, hex
//! strings, and UTF-16BE and UTF-8 text strings. A word with fewer than two
//! letters or digits is not checked: it would match almost any document, and one
//! character discloses little. Neighbouring redacted single letters are checked
//! together. Copies in other *word* segments are not leaks; the redactor sees and
//! chooses those.
//!
//! Not covered:
//!   * page thumbnails and images (pixels), embedded files, scripts and other
//!     binary streams, and PDF names, which are not text this check reads;
//!   * a stream that does not decode within the shared inflate budget;
//!   * a copy run together with other letters (`JaneSmithCV`), or a word whose
//!     pieces are placed one by one and are longer than one letter;
//!   * a font set by an `/ExtGState` instead of `Tf`;
//!   * a one-byte font with no `/ToUnicode` whose codes are neither Latin-1 nor
//!     named in `/Differences`: its bytes are read as Latin-1.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::fonts::{FontTable, Read};
use super::{
    decode_content_stream, find, is_ws, scan_literal_string, show_string_groups, ContentObj,
    WordKind,
};
use crate::zk::segment::text_copies::{tokens, CopyIndex, TooMuchWork};

/// A redacted word whose text also appears outside the word leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextLeak {
    /// The redacted word's segment id.
    pub(crate) segment_id: u32,
    /// The object holding a readable copy.
    pub(crate) object_id: u32,
}

/// What the check found for a set of redacted words.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RedactedText {
    /// Redacted words with a readable copy, in segment order.
    pub(crate) copies: Vec<TextLeak>,
    /// Redacted words whose text could not be read, in segment order.
    pub(crate) unreadable: Vec<u32>,
}

/// A `TJ` adjustment at or below this (in thousandths of an em) is a word gap.
/// Kerning stays well under it and a space is about 200 to 330 wide.
const WORD_GAP: f32 = -160.0;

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

/// The bytes a PDF string's content stands for (ISO 32000-1 §7.3.4), each with
/// the offset in `content` it came from.
pub(super) fn decode_string_at(content: &[u8], kind: WordKind) -> Vec<(u8, usize)> {
    let mut out = Vec::with_capacity(content.len());
    match kind {
        WordKind::Literal => {
            let mut i = 0usize;
            while i < content.len() {
                if content[i] != b'\\' || i + 1 >= content.len() {
                    out.push((content[i], i));
                    i += 1;
                    continue;
                }
                match content[i + 1] {
                    b'n' => out.push((b'\n', i)),
                    b'r' => out.push((b'\r', i)),
                    b't' => out.push((b'\t', i)),
                    b'b' => out.push((0x08, i)),
                    b'f' => out.push((0x0c, i)),
                    b'0'..=b'7' => {
                        let mut val: u32 = 0;
                        let mut j = i + 1;
                        while j < content.len() && j - i <= 3 && (b'0'..=b'7').contains(&content[j])
                        {
                            val = val * 8 + u32::from(content[j] - b'0');
                            j += 1;
                        }
                        out.push((val as u8, i));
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
                    c => out.push((c, i)),
                }
                i += 2;
            }
        }
        WordKind::Hex => {
            let digits: Vec<(usize, u8)> = content
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, b)| !is_ws(*b))
                .collect();
            for pair in digits.chunks(2) {
                let hi = (pair[0].1 as char).to_digit(16);
                let lo = pair
                    .get(1)
                    .map_or(Some(0), |&(_, b)| (b as char).to_digit(16));
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(((hi * 16 + lo) as u8, pair[0].0));
                }
            }
        }
    }
    out
}

fn decode_string(content: &[u8], kind: WordKind) -> Vec<u8> {
    decode_string_at(content, kind)
        .into_iter()
        .map(|(b, _)| b)
        .collect()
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

/// Readable text outside the word leaves, by the object it came from.
#[derive(Default)]
struct Haystack(CopyIndex);

impl Haystack {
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
            self.0
                .add(object_id, &text_of(&decode_string(&b[s..e], kind)));
        }
    }
}

/// One character of the shown text, or the gap a `TJ` adjustment leaves.
#[derive(Clone, Copy)]
enum Shown {
    Char {
        /// `None` when the font does not say which character this is.
        text: Option<char>,
        /// The committed word the character belongs to.
        segment: Option<u32>,
    },
    Gap,
}

/// Total of the `TJ` adjustments between two show strings, given the bytes from
/// the end of one to the start of the next. When the strings belong to
/// different operators, only the numbers inside each one's array count.
fn adjustment(between: &[u8]) -> f32 {
    let close = between.iter().position(|&b| b == b']');
    let open = between
        .iter()
        .rposition(|&b| b == b'[')
        .filter(|&open| close.is_none_or(|close| open > close));
    // Two strings of one array have only numbers between them.
    let parts = if between.iter().any(u8::is_ascii_alphabetic) {
        [
            close.map_or(&[][..], |close| &between[..close]),
            open.map_or(&[][..], |open| &between[open + 1..]),
        ]
    } else {
        [between, &[][..]]
    };
    parts
        .iter()
        .flat_map(|part| part.split(|&b| is_ws(b)))
        .filter_map(|n| std::str::from_utf8(n).ok()?.parse::<f32>().ok())
        .sum()
}

/// The redacted words as text to look for.
#[derive(Default)]
struct Needles {
    texts: crate::zk::segment::text_copies::Needles,
    unreadable: BTreeSet<u32>,
}

/// Collects the visual words of one content object in one reading.
struct WordReader<'a> {
    redacted: &'a HashSet<u32>,
    needles: &'a mut Needles,
    word: Vec<(Option<char>, Option<u32>)>,
    /// Neighbouring redacted words of one letter each, joined.
    letters: Vec<Option<char>>,
    letter_segments: BTreeSet<u32>,
}

impl WordReader<'_> {
    fn read(&mut self, shown: &[Shown], gaps_are_spaces: bool) {
        for item in shown {
            match *item {
                Shown::Gap if gaps_are_spaces => self.end_word(),
                Shown::Gap => {}
                Shown::Char { text, .. } if text.is_some_and(char::is_whitespace) => {
                    self.end_word();
                }
                Shown::Char { text, segment } => self.word.push((text, segment)),
            }
        }
        self.end_word();
    }

    fn end_word(&mut self) {
        let word = std::mem::take(&mut self.word);
        if word.is_empty() {
            return;
        }
        let segments: BTreeSet<u32> = word
            .iter()
            .filter_map(|&(_, segment)| segment)
            .filter(|segment| self.redacted.contains(segment))
            .collect();
        let shown: String = word.iter().filter_map(|&(c, _)| c).collect();
        let text = tokens(&shown).concat();
        let unknown = word.iter().filter(|(c, _)| c.is_none()).count();
        let letters = text.chars().count() + unknown;
        if segments.is_empty() || letters != 1 {
            self.end_letters();
        }
        if segments.is_empty() {
            return;
        }
        if letters < 2 {
            self.letters.extend(text.chars().map(Some));
            self.letters.extend((0..unknown).map(|_| None));
            self.letter_segments.extend(&segments);
        } else if unknown > 0 {
            self.needles.unreadable.extend(&segments);
        } else {
            self.add_fragments(&word);
            self.needles.texts.entry(text).or_default().extend(segments);
        }
    }

    /// Also look for each redacted piece of a longer visual word by itself, in
    /// case the pieces are words set close together. Short pieces are kerning
    /// fragments (`in` + `formation`) and would match unrelated text.
    fn add_fragments(&mut self, word: &[(Option<char>, Option<u32>)]) {
        for piece in word.chunk_by(|a, b| a.1 == b.1) {
            let Some(segment) = piece[0].1.filter(|s| self.redacted.contains(s)) else {
                continue;
            };
            let shown: String = piece.iter().filter_map(|&(c, _)| c).collect();
            let text = tokens(&shown).concat();
            if piece.len() < word.len() && text.chars().count() >= 4 {
                self.needles.texts.entry(text).or_default().insert(segment);
            }
        }
    }

    fn end_letters(&mut self) {
        let letters = std::mem::take(&mut self.letters);
        let segments = std::mem::take(&mut self.letter_segments);
        if letters.len() < 2 {
            return;
        }
        match letters.into_iter().collect::<Option<String>>() {
            Some(text) => self.needles.texts.entry(text).or_default().extend(segments),
            None => self.needles.unreadable.extend(segments),
        }
    }
}

/// Add the redacted words of `co`, whose first word is segment `base`.
fn collect_needles(
    co: &ContentObj,
    base: u32,
    redacted: &HashSet<u32>,
    fonts: &mut FontTable<'_>,
    remaining: &mut usize,
    needles: &mut Needles,
) -> Result<(), TooMuchWork> {
    let segment_at = |offset: usize| co.word_at(offset).map(|index| base + index as u32);
    let is_redacted = |&(start, end, _): &(usize, usize, WordKind)| {
        let first = co.words.partition_point(|&(_, e, _)| e <= start);
        co.words[first..]
            .iter()
            .take_while(|w| w.0 < end)
            .enumerate()
            .any(|(k, _)| redacted.contains(&(base + (first + k) as u32)))
    };

    // Split the object into lines: groups the pen did not move between.
    let groups = show_string_groups(&co.content);

    // `readings[k]` is the k-th way to read the text, and `raw` its bytes as
    // one-byte text.
    let mut readings: Vec<Vec<Shown>> = vec![Vec::new()];
    let mut raw: Vec<Shown> = Vec::new();
    for line in groups.chunk_by(|_, next| next.continues) {
        if !line.iter().any(|g| g.strings.iter().any(&is_redacted)) {
            // Nothing to look up, but it separates the lines around it.
            fonts.work.charge(readings.len())?;
            for reading in readings.iter_mut().chain([&mut raw]) {
                reading.extend([REVEALED, LINE_END]);
            }
            continue;
        }
        let mut line_readings: Vec<Vec<Vec<Shown>>> = Vec::new();
        let mut previous_end: Option<usize> = None;
        for group in line {
            let name = group.font.map(|(s, e)| &co.content[s..e]);
            for &(start, end, kind) in &group.strings {
                let (from, to) = (start + 1, end.saturating_sub(1));
                let gap = previous_end
                    .is_some_and(|prev| adjustment(&co.content[prev..start]) <= WORD_GAP);
                previous_end = Some(end);
                let bytes: Vec<(u8, usize)> = match co.content.get(from..to) {
                    Some(content) => decode_string_at(content, kind)
                        .into_iter()
                        .map(|(b, at)| (b, from + at))
                        .collect(),
                    None => Vec::new(),
                };
                let shown = |read: &[Read]| {
                    let chars = read.iter().map(|&(text, at)| Shown::Char {
                        text,
                        segment: segment_at(at),
                    });
                    gap.then_some(Shown::Gap)
                        .into_iter()
                        .chain(chars)
                        .collect::<Vec<_>>()
                };
                let as_text: Vec<Read> = bytes
                    .iter()
                    .map(|&(b, at)| (Some(char::from(b)), at))
                    .collect();
                let text = fonts.readings(co.obj_id, name, &bytes, remaining)?;
                if text.one_byte_codes {
                    raw.extend(shown(&as_text));
                }
                line_readings.push(text.readings.iter().map(|read| shown(read)).collect());
            }
        }
        // A line is read with one font choice at a time. Strings with fewer
        // choices repeat their last one.
        let choices = line_readings.iter().map(Vec::len).max().unwrap_or(0);
        if readings.len() < choices {
            readings.resize(choices, Vec::new());
        }
        for (k, reading) in readings.iter_mut().enumerate() {
            fonts.work.charge(1)?;
            for options in &line_readings {
                if let Some(option) = options.get(k.min(options.len().saturating_sub(1))) {
                    fonts.work.charge(option.len())?;
                    reading.extend_from_slice(option);
                }
            }
            reading.push(LINE_END);
        }
        raw.push(LINE_END);
    }
    readings.push(raw);
    for reading in &readings {
        for gaps_are_spaces in [true, false] {
            let mut reader = WordReader {
                redacted,
                needles,
                word: Vec::new(),
                letters: Vec::new(),
                letter_segments: BTreeSet::new(),
            };
            reader.read(reading, gaps_are_spaces);
            reader.end_letters();
        }
    }
    Ok(())
}

/// Ends a word whether or not gaps count as spaces.
const LINE_END: Shown = Shown::Char {
    text: Some('\n'),
    segment: None,
};

/// Stands for a line with no redacted word.
const REVEALED: Shown = Shown::Char {
    text: Some('.'),
    segment: None,
};

/// Every redacted word whose text also appears where no word leaf covers it, and
/// every one whose text could not be read.
///
/// `objs` are the document's word-bearing content objects in segment order
/// (word ids are assigned from them), `bodies` every logical object, and
/// `remaining` the call's shared inflate budget.
pub(crate) fn redacted_text_leaks(
    objs: &[ContentObj],
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    remaining: &mut usize,
) -> Result<RedactedText, TooMuchWork> {
    if redacted.is_empty() {
        return Ok(RedactedText::default());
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
                    hay.0.add(obj_id, &String::from_utf8_lossy(&data));
                } else {
                    hay.add_strings(obj_id, &data, &[]);
                }
            }
        }
    }

    if hay.0.is_empty() {
        return Ok(RedactedText::default()); // no text anywhere that could be a copy
    }

    let mut needles = Needles::default();
    let mut fonts = FontTable::new(bodies);
    let mut base = 0u32;
    for co in objs {
        collect_needles(co, base, redacted, &mut fonts, remaining, &mut needles)?;
        base += co.words.len() as u32;
    }

    Ok(RedactedText {
        copies: hay
            .0
            .find(&needles.texts)?
            .into_iter()
            .map(|(segment_id, object_id)| TextLeak {
                segment_id,
                object_id,
            })
            .collect(),
        unreadable: needles.unreadable.into_iter().collect(),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{content_objects, PdfTextRunSegmenter};
    use super::*;
    use crate::zk::segment::{BlindInput, SegmentError, Segmenter, MAX_INFLATE};

    const SECRET: BlindInput<'static> = BlindInput {
        secret: &[0x5au8; 32],
        shard_id: "test-shard",
    };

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
        pdf_with_resources("", "", content, extra)
    }

    /// [`pdf`] with extra entries in the `/Pages` node and the page.
    pub(in super::super) fn pdf_with_resources(
        pages: &str,
        page: &str,
        content: &[u8],
        extra: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut bodies: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [3 0 R] /Count 1 {pages} >>").into_bytes(),
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R {page} >>"
            )
            .into_bytes(),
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
        let found = check(pdf, redact);
        assert_eq!(found.unreadable, Vec::<u32>::new());
        found.copies
    }

    fn check(pdf: &[u8], redact: &[u32]) -> RedactedText {
        let bodies = crate::zk::segment::pdf_xref::logical_objects(pdf).unwrap();
        let mut remaining = MAX_INFLATE;
        let objs = content_objects(&bodies, &mut remaining);
        redacted_text_leaks(
            &objs,
            &bodies,
            &redact.iter().copied().collect(),
            &mut remaining,
        )
        .unwrap()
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

    const FONT_RESOURCES: &str = "/Resources << /Font << /F1 5 0 R >> >>";

    /// A composite font as word processors embed it (object 5) and its
    /// `/ToUnicode` map (object 6): codes are glyph numbers, 29 below ASCII.
    fn glyph_font() -> Vec<Vec<u8>> {
        vec![
            b"<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEF+Calibri /Encoding /Identity-H \
              /ToUnicode 6 0 R >>"
                .to_vec(),
            stream(
                "",
                b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
                  1 beginbfrange <0003> <005F> <0020> endbfrange",
            ),
        ]
    }

    /// `text` as a hex string of [`glyph_font`] codes.
    fn glyphs(text: &str) -> String {
        let codes: String = text.bytes().map(|b| format!("{:04X}", b - 29)).collect();
        format!("<{codes}>")
    }

    /// A page showing `content` in [`glyph_font`], then `extra` from object 7.
    fn glyph_pdf(content: &str, extra: &[Vec<u8>]) -> Vec<u8> {
        let mut objects = glyph_font();
        objects.extend(extra.iter().cloned());
        let content = format!("BT /F1 12 Tf {content} ET");
        pdf_with_resources("", FONT_RESOURCES, content.as_bytes(), &objects)
    }

    fn info(title: &str) -> Vec<u8> {
        format!("<< /Title ({title}) >>").into_bytes()
    }

    #[test]
    fn glyph_words_are_matched_by_the_text_they_show() {
        let content = format!("{} Tj {} Tj", glyphs("Smith"), glyphs("public"));
        let doc = glyph_pdf(&content, &[info("Report for smith")]);
        assert_eq!(
            leaks(&doc, &[0]),
            vec![TextLeak {
                segment_id: 0,
                object_id: 7
            }]
        );
        assert!(leaks(&doc, &[1]).is_empty(), "public has no copy");
    }

    #[test]
    fn a_sentence_shown_as_one_glyph_string_is_checked_word_by_word() {
        let content = format!("{} Tj", glyphs("Paid to Jane Smith today"));
        for (title, found) in [("smith invoice", 1), ("Annual report", 0)] {
            let doc = glyph_pdf(&content, &[info(title)]);
            assert_eq!(leaks(&doc, &[0]).len(), found, "{title}");
        }
    }

    #[test]
    fn glyph_copies_are_found_in_every_readable_place() {
        let smith = glyphs("Smith");
        let xmp = stream(
            "/Type /Metadata /Subtype /XML",
            b"<dc:title>Smith</dc:title>",
        );
        let outline = b"<< /Title <FEFF0053006D006900740068> /Parent 8 0 R >>".to_vec();
        let note = b"<< /Type /Annot /Subtype /Text /Contents (ask Smith) >>".to_vec();
        for (place, extra) in [("XMP", xmp), ("outline", outline), ("annotation", note)] {
            let doc = glyph_pdf(&format!("{smith} Tj"), &[extra]);
            assert_eq!(leaks(&doc, &[0]).len(), 1, "{place}");
        }
        let marked = format!("/Span << /ActualText (Smith) >> BDC {smith} Tj EMC");
        assert_eq!(leaks(&glyph_pdf(&marked, &[]), &[0]).len(), 1, "ActualText");
    }

    #[test]
    fn a_kerned_word_is_checked_whole_even_when_one_piece_is_redacted() {
        let content = format!("[{} 18 {}] TJ", glyphs("S"), glyphs("mith"));
        let doc = glyph_pdf(&content, &[info("Smith")]);
        assert_eq!(leaks(&doc, &[0, 1]).len(), 2);
        assert_eq!(leaks(&doc, &[1]).len(), 1, "the rest is still readable");

        // The same pieces split over two operators with nothing in between.
        let content = format!("{} Tj 0 g {} Tj", glyphs("S"), glyphs("mith"));
        assert_eq!(leaks(&glyph_pdf(&content, &[info("Smith")]), &[1]).len(), 1);
    }

    #[test]
    fn wide_kerning_is_a_word_gap() {
        let content = format!("[{} -250 {}] TJ", glyphs("Jane"), glyphs("Doe"));
        for title in ["Doe", "Jane Doe", "JaneDoe"] {
            let doc = glyph_pdf(&content, &[info(title)]);
            assert!(!leaks(&doc, &[0, 1]).is_empty(), "{title}");
        }
        // A kerning fragment is not a word of its own.
        let content = format!("[{} -12 {}] TJ", glyphs("in"), glyphs("formation"));
        let doc = glyph_pdf(&content, &[info("Report in full")]);
        assert!(leaks(&doc, &[0, 1]).is_empty());
    }

    #[test]
    fn letters_placed_one_by_one_are_checked_together() {
        let content: String = "Smith"
            .chars()
            .map(|c| format!("7 0 Td {} Tj ", glyphs(&c.to_string())))
            .collect();
        let doc = glyph_pdf(&content, &[info("Smith")]);
        assert_eq!(leaks(&doc, &[0, 1, 2, 3, 4]).len(), 5);
        assert!(leaks(&doc, &[0]).is_empty(), "one letter discloses little");
    }

    #[test]
    fn a_word_that_cannot_be_read_is_refused() {
        // Glyph numbers with no `/ToUnicode`: nothing says which letters.
        let font = b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H >>".to_vec();
        let content = format!("BT /F1 12 Tf {} Tj (x) Tj ET", glyphs("Smith"));
        let doc = pdf_with_resources(
            "",
            FONT_RESOURCES,
            content.as_bytes(),
            &[font.clone(), info("Smith")],
        );
        let found = check(&doc, &[0]);
        assert_eq!((found.copies, found.unreadable), (vec![], vec![0]));

        let m = PdfTextRunSegmenter.extract(&doc, SECRET).unwrap();
        assert!(matches!(
            PdfTextRunSegmenter.apply_redaction_with_spans(&doc, &m, &[0]),
            Err(SegmentError::RedactedTextUnreadable { id: 0, count: 1 })
        ));

        // With no other text in the document there is nothing it could match.
        let doc = pdf_with_resources("", FONT_RESOURCES, content.as_bytes(), &[font]);
        assert_eq!(check(&doc, &[0]), RedactedText::default());
    }

    #[test]
    fn a_glyph_word_with_no_copy_still_redacts() {
        // The visible words use every letter of the hidden one.
        let content = format!("{} Tj {} Tj", glyphs("Smith"), glyphs("Such timber"));
        let doc = glyph_pdf(&content, &[info("Annual report")]);
        let m = PdfTextRunSegmenter.extract(&doc, SECRET).unwrap();
        let (artifact, _) = PdfTextRunSegmenter
            .apply_redaction_with_spans(&doc, &m, &[0])
            .unwrap();
        let hidden = glyphs("Smith");
        let hidden = hidden.trim_matches(['<', '>']).as_bytes();
        assert!(find(&doc, hidden).is_some());
        assert!(find(&artifact, hidden).is_none());
    }

    #[test]
    fn a_letter_only_a_hidden_word_uses_stays_in_a_subset_font() {
        let redact = |content: &str, objects: &[Vec<u8>], ids: &[u32]| {
            let content = format!("BT /F1 12 Tf {content} ET");
            let doc = pdf_with_resources("", FONT_RESOURCES, content.as_bytes(), objects);
            let m = PdfTextRunSegmenter.extract(&doc, SECRET).unwrap();
            PdfTextRunSegmenter.apply_redaction_with_spans(&doc, &m, ids)
        };
        let words = |list: &[&str]| -> String {
            list.iter().map(|w| format!("{} Tj ", glyphs(w))).collect()
        };

        // `Z` and `o` are nowhere else.
        let font = glyph_font();
        assert!(matches!(
            redact(&words(&["Zoe", "Smith", "ended"]), &font, &[0, 1]),
            Err(SegmentError::RedactedLetterInFont { id: 0, count: 2 })
        ));
        // `n` and `d` are only in `ended`.
        assert!(matches!(
            redact(&words(&["Zoe", "Smith", "ended"]), &font, &[2]),
            Err(SegmentError::RedactedLetterInFont { id: 2, count: 1 })
        ));
        redact(&words(&["Zoe", "size", "Zone"]), &font, &[0]).unwrap();

        // The same letters in a font that does not say what its codes mean.
        let mut mute = font.clone();
        mute[0] =
            b"<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEF+X /Encoding /Identity-H >>".to_vec();
        assert!(matches!(
            redact(&words(&["Zoe", "size"]), &mute, &[0]),
            Err(SegmentError::RedactedLetterInFont { .. })
        ));

        // A whole font lists every letter anyway.
        let mut whole = font;
        whole[0] = String::from_utf8(whole[0].clone())
            .unwrap()
            .replace("ABCDEF+", "")
            .into_bytes();
        redact(&words(&["Zoe", "size"]), &whole, &[0]).unwrap();
    }

    #[test]
    fn a_visible_letter_counts_only_in_its_own_font() {
        // `Smith` is also visible, but in F2.
        let simple = |name: &str| {
            format!("<< /Type /Font /Subtype /TrueType /BaseFont /{name} >>").into_bytes()
        };
        let doc = pdf_with_resources(
            "",
            "/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >>",
            b"BT /F1 12 Tf (Smith) Tj /F2 12 Tf (Smith) Tj ET",
            &[simple("ABCDEF+A"), simple("GHIJKL+B")],
        );
        let m = PdfTextRunSegmenter.extract(&doc, SECRET).unwrap();
        assert!(matches!(
            PdfTextRunSegmenter.apply_redaction_with_spans(&doc, &m, &[0]),
            Err(SegmentError::RedactedLetterInFont { id: 0, count: 1 })
        ));
    }

    #[test]
    fn fonts_are_found_wherever_the_document_defines_them() {
        let smith = glyphs("Smith");
        let mut objects = glyph_font();
        objects.push(info("Smith"));

        // Inherited from the page tree.
        let content = format!("BT /F1 12 Tf {smith} Tj ET");
        let doc = pdf_with_resources(FONT_RESOURCES, "", content.as_bytes(), &objects);
        assert_eq!(leaks(&doc, &[0]).len(), 1, "inherited");

        // Not set in this stream, so every map in the document is tried.
        let content = format!("BT {smith} Tj ET");
        let doc = pdf_with_resources("", FONT_RESOURCES, content.as_bytes(), &objects);
        assert_eq!(leaks(&doc, &[0]).len(), 1, "no Tf");

        // A form XObject has its own resources.
        objects.push(stream(
            "/Type /XObject /Subtype /Form /Resources << /Font << /G 5 0 R >> >>",
            format!("BT /G 9 Tf {smith} Tj ET").as_bytes(),
        ));
        let doc = pdf(b"/X Do", &objects);
        assert_eq!(leaks(&doc, &[0]).len(), 1, "form XObject");
    }

    #[test]
    fn restoring_the_graphics_state_restores_the_font() {
        // F2 has no text map. The word after `Q` is shown in F1 again.
        let mut objects = glyph_font();
        objects.push(info("Smith"));
        objects.push(b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H >>".to_vec());
        let content = format!(
            "BT /F1 12 Tf q /F2 9 Tf {} Tj Q {} Tj ET",
            glyphs("Jones"),
            glyphs("Smith")
        );
        let doc = pdf_with_resources(
            "",
            "/Resources << /Font << /F1 5 0 R /F2 8 0 R >> >>",
            content.as_bytes(),
            &objects,
        );
        let found = check(&doc, &[0, 1]);
        assert_eq!(found.unreadable, vec![0]);
        assert_eq!(found.copies.len(), 1);
        assert_eq!(found.copies[0].segment_id, 1);
    }

    #[test]
    fn two_byte_codes_in_a_literal_string_are_read_across_word_leaves() {
        // White-space bytes inside the codes cut this into several segments.
        let content = "(\\0006\\000P\\000L\\000W\\000K) Tj";
        let doc = glyph_pdf(content, &[info("Smith")]);
        let all: Vec<u32> = (0..content_words(&doc)).collect();
        assert!(!leaks(&doc, &all).is_empty());
    }

    fn content_words(pdf: &[u8]) -> u32 {
        let bodies = crate::zk::segment::pdf_xref::logical_objects(pdf).unwrap();
        let mut remaining = MAX_INFLATE;
        content_objects(&bodies, &mut remaining)
            .iter()
            .map(|co| co.words.len() as u32)
            .sum()
    }

    #[test]
    fn adjustments_count_only_inside_their_arrays() {
        assert_eq!(adjustment(b" -120.5 "), -120.5);
        assert_eq!(adjustment(b" -200] TJ 0 g 12 0 Td [ -30 "), -230.0);
        assert_eq!(adjustment(b" Tj -200 0 0 rg "), 0.0);
        assert_eq!(adjustment(b" Tj [-180 "), -180.0);
    }
}
