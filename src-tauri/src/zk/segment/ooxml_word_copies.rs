// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Refuses an Office redaction that would leave a hidden word readable.
//!
//! Office stores text in places nobody sees on the page: alternative text, authors,
//! link targets, chart caches, copies for older versions, a preview picture. The
//! artifact keeps every segment that is not hidden byte for byte, so a copy there
//! stays readable. This looks for one and names the place.
//!
//! A word that is still **shown** somewhere else is not a copy in this sense: it is
//! in the operator's list and theirs to decide.
//!
//! Most attributes are formatting (`w:val="center"`), so an attribute is searched
//! unless it is known to be formatting, not the other way round. Not searched: the
//! style, theme and font parts, printer settings, and the pixels of pictures.

use std::collections::HashSet;

use super::ooxml_word::{is_xml_part, Package};
use super::ooxml_word_text::{attributes, walk_part, Step, WordInfo, WordKind};
use super::text_copies::{tokens, CopyIndex, Needles};
use super::xml_word::{decode_entities, markup_text, scan_word_spans, WordSpan};
use super::SegmentError;

/// Words that say nothing on their own, so that hiding a sentence is not refused
/// over the "the" in a comment. None is also a name.
fn is_function_word(needle: &str) -> bool {
    const WORDS: &[&str] = &[
        "about", "all", "an", "and", "are", "as", "at", "be", "been", "but", "by", "can", "do",
        "for", "from", "had", "has", "have", "if", "in", "into", "is", "it", "its", "more", "no",
        "not", "of", "on", "or", "our", "so", "than", "that", "the", "their", "then", "there",
        "these", "they", "this", "to", "up", "was", "we", "were", "when", "which", "with", "you",
        "your",
    ];
    WORDS.binary_search(&needle).is_ok()
}

/// Embedded Office files inside embedded Office files that are still searched.
const MAX_NESTING: usize = 3;

/// The text of every place that is not shown, and what each place is called.
#[derive(Default)]
struct Hidden {
    index: CopyIndex,
    places: Vec<String>,
}

impl Hidden {
    /// Search `text` as part of the place opened last.
    fn add(&mut self, text: &str) {
        let place = self.places.len().saturating_sub(1) as u32;
        match decode_entities(text) {
            Some(decoded) => self.index.add(place, &decoded),
            None => self.index.add(place, text),
        }
    }

    fn open(&mut self, place: String) {
        self.places.push(place);
    }
}

/// Fail if a word in `redacted` is still readable outside the shown text of what
/// the redaction leaves in `package`.
pub(super) fn refuse_copies(
    package: &Package,
    info: &[WordInfo],
    redacted: &HashSet<u32>,
) -> Result<(), SegmentError> {
    let needles = needles(package, info, redacted);
    if needles.is_empty() {
        return Ok(());
    }
    let mut hidden = Hidden::default();
    let mut word_id = 0u32;
    for (part, part_id) in (0..package.parts.len()).zip(package.word_count() as u32..) {
        let ids = word_id..word_id + package.words[part].len() as u32;
        word_id = ids.end;
        let (name, payload) = &package.parts[part];
        if redacted.contains(&part_id) {
            continue;
        }
        if is_xml_part(name) {
            let words = &info[ids.start as usize..ids.end as usize];
            add_xml_part(&mut hidden, package, part, name, |word| {
                redacted.contains(&(ids.start + word as u32)) || words[word].shown
            })?;
        } else if !add_opaque(&mut hidden, name, payload, 0) {
            return Err(SegmentError::UnsearchablePart {
                id: part_id,
                label: name.clone(),
            });
        }
    }

    let found = hidden.index.find(&needles)?;
    match found.first_key_value() {
        None => Ok(()),
        Some((&id, &place)) => Err(SegmentError::RedactedTextInPackage {
            id,
            place: hidden.places[place as usize].clone(),
            count: found.len(),
        }),
    }
}

/// Fail if a word is hidden while a stored character count stays readable: the count
/// less the visible text is the hidden length.
///
/// Any hidden word asks for it, even one Office does not count (a header, a comment):
/// what is counted differs between programs, and hiding the count costs nothing.
pub(super) fn refuse_character_count(
    info: &[WordInfo],
    redacted: &HashSet<u32>,
) -> Result<(), SegmentError> {
    let is_count = |word: &WordInfo| word.kind == WordKind::CharacterCount;
    let hides_text = (0u32..)
        .zip(info)
        .any(|(id, word)| redacted.contains(&id) && !is_count(word));
    let ids: Vec<u32> = (0u32..)
        .zip(info)
        .filter(|(id, word)| is_count(word) && !redacted.contains(id))
        .map(|(id, _)| id)
        .collect();
    if hides_text && !ids.is_empty() {
        return Err(SegmentError::CharacterCount { ids });
    }
    Ok(())
}

/// What to look for: each hidden word, and each split word whole.
fn needles(package: &Package, info: &[WordInfo], redacted: &HashSet<u32>) -> Needles {
    let mut needles = Needles::new();
    let mut add = |group: u32, text: &str| {
        let needle = tokens(text).concat();
        if needle.chars().count() >= 2 && !is_function_word(&needle) {
            needles.entry(needle).or_default().insert(group);
        }
    };
    let mut whole = String::new();
    let mut words = (0u32..).zip(package.iter_words()).zip(info).peekable();
    while let Some(((id, (part, (start, end, _))), word)) = words.next() {
        // A count is no text: looking for its digits would refuse unrelated numbers.
        if !redacted.contains(&id) || word.kind == WordKind::CharacterCount {
            continue;
        }
        let raw = String::from_utf8_lossy(&package.parts[part].1[start..end]);
        whole.push_str(&decode_entities(&raw).unwrap_or_else(|| raw.into_owned()));
        if words
            .peek()
            .is_none_or(|(_, next)| next.group != word.group)
        {
            add(word.group, &whole);
            whole.clear();
        }
    }
    needles
}

/// Search an XML part: its content-bearing attributes, comments, and the words that
/// `skip` does not exclude.
fn add_xml_part(
    hidden: &mut Hidden,
    package: &Package,
    part: usize,
    label: &str,
    skip: impl Fn(usize) -> bool,
) -> Result<(), SegmentError> {
    let (name, payload) = &package.parts[part];
    if is_formatting_part(name) {
        return Ok(());
    }
    let info = package.classify_part(part, 0)?;
    hidden.open(label.to_owned());
    add_xml(hidden, payload, &package.words[part], |word| {
        skip(word)
            || matches!(
                info[word].kind,
                WordKind::Ignored | WordKind::CharacterCount
            )
    })
}

fn add_xml(
    hidden: &mut Hidden,
    payload: &[u8],
    words: &[WordSpan],
    skip: impl Fn(usize) -> bool,
) -> Result<(), SegmentError> {
    walk_part(payload, words, |step, stack| match step {
        Step::Space => {}
        Step::Markup(tag) if tag.starts_with("<!") || tag.starts_with("<?") => {
            for text in markup_text(tag) {
                hidden.add(text);
            }
        }
        Step::Markup(tag) if tag.starts_with("</") => {}
        Step::Markup(tag) => {
            let element = stack.last().map_or("", |frame| frame.name);
            let attributes = attributes(tag);
            // Only a link out of the file names anything but a part.
            if element == "Relationship" && !attributes.contains(&("TargetMode", "External")) {
                return;
            }
            for (attribute, value) in attributes {
                if !is_formatting(element, attribute, value) {
                    hidden.add(value);
                }
            }
        }
        Step::Word(word) if skip(word) => {}
        Step::Word(word) => {
            let (start, end, _) = words[word];
            let text = String::from_utf8_lossy(&payload[start..end]);
            match stack.last().map_or("", |frame| frame.name) {
                "instrText" | "delInstrText" if is_field_keyword(&text) => {}
                "f" | "formula" | "formula1" | "formula2" | "definedName" => {
                    hidden.add(&without_function_names(&text));
                }
                _ => hidden.add(&text),
            }
        }
    })
}

/// Search a part that is not XML. `false` when it may hold text that cannot be
/// read from here.
fn add_opaque(hidden: &mut Hidden, name: &str, payload: &[u8], depth: usize) -> bool {
    let lower = name.to_ascii_lowercase();
    if payload.is_empty() || lower.contains("printersettings") {
        return true;
    }
    if lower.contains("thumbnail") {
        return false;
    }
    if payload.starts_with(b"PK\x03\x04") {
        return depth < MAX_NESTING && add_embedded(hidden, name, payload, depth).is_ok();
    }
    if ["/embeddings/", "/activex/", "vbaproject", ".emz", ".wmz"]
        .iter()
        .any(|mark| lower.contains(mark))
    {
        return false;
    }
    let is_picture_or_sound = [
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".ico", ".wdp", ".jxr",
        ".mp3", ".mp4", ".m4a", ".m4v", ".mov", ".wav", ".wma", ".wmv", ".avi", ".odttf",
        ".fntdata", ".ttf",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension));
    if !is_picture_or_sound {
        hidden.open(name.to_owned());
        // VML and SVG drawings are XML under another name.
        let drawing =
            scan_word_spans(payload).and_then(|words| add_xml(hidden, payload, &words, |_| false));
        if drawing.is_err() {
            for text in strings(payload) {
                hidden.add(&text);
            }
        }
    }
    true
}

/// Search every part of an embedded Office file. Nothing in it is shown as such.
fn add_embedded(
    hidden: &mut Hidden,
    name: &str,
    payload: &[u8],
    depth: usize,
) -> Result<(), SegmentError> {
    let package = Package::read(payload)?;
    for (part, (inner, payload)) in package.parts.iter().enumerate() {
        let label = format!("{name} ({inner})");
        if is_xml_part(inner) {
            add_xml_part(hidden, &package, part, &label, |_| false)?;
        } else if !add_opaque(hidden, &label, payload, depth + 1) {
            return Err(SegmentError::Unsupported("ooxml-word"));
        }
    }
    Ok(())
}

/// The readable runs in binary data: ASCII and UTF-16 (little-endian), as drawings
/// (EMF, WMF) and legacy parts store text. Valid UTF-8 is searched as it is.
fn strings(payload: &[u8]) -> Vec<String> {
    if let Ok(text) = std::str::from_utf8(payload) {
        return vec![text.to_owned()];
    }
    let mut out = Vec::new();
    let mut run = String::new();
    let mut flush = |run: &mut String, least: usize| {
        if run.chars().count() >= least {
            out.push(run.clone());
        }
        run.clear();
    };
    for &byte in payload {
        if (0x20..0x7f).contains(&byte) {
            run.push(byte as char);
        } else {
            flush(&mut run, 4);
        }
    }
    flush(&mut run, 4);
    for offset in 0..2 {
        for pair in payload.get(offset..).unwrap_or(&[]).chunks_exact(2) {
            match char::from_u32(u32::from(u16::from_le_bytes([pair[0], pair[1]]))) {
                Some(c) if !c.is_control() => run.push(c),
                _ => flush(&mut run, 2),
            }
        }
        flush(&mut run, 2);
    }
    out
}

/// Parts that name styles, colors and fonts, not content.
fn is_formatting_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    lower == "[content_types].xml"
        || lower.contains("/theme/")
        || matches!(
            file,
            "styles.xml"
                | "styleswitheffects.xml"
                | "fonttable.xml"
                | "websettings.xml"
                | "tablestyles.xml"
                | "presprops.xml"
                | "viewprops.xml"
        )
        || (lower.contains("/charts/") && (file.starts_with("style") || file.starts_with("colors")))
        || (lower.contains("/diagrams/")
            && ["layout", "quickstyle", "colors"]
                .iter()
                .any(|kind| file.starts_with(kind)))
}

/// Whether an attribute describes format or structure and not content.
fn is_formatting(element: &str, attribute: &str, value: &str) -> bool {
    // Free text wherever it appears.
    if matches!(
        attribute,
        "descr"
            | "title"
            | "alt"
            | "author"
            | "initials"
            | "tooltip"
            | "display"
            | "displayName"
            | "displayText"
            | "caption"
            | "prompt"
            | "promptTitle"
            | "error"
            | "errorTitle"
            | "string"
            | "text"
            | "instr"
            | "totalsRowLabel"
    ) {
        return false;
    }
    match (element, attribute) {
        ("definedName", "name") if value.starts_with("_xlnm.") => return true,
        // Default object names ("Title 1", "Picture 4") are not content.
        ("cNvPr" | "docPr", "name") => {
            return value.rsplit_once(' ').is_some_and(|(kind, number)| {
                number.bytes().all(|b| b.is_ascii_digit())
                    && kind
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || b" :".contains(&b))
            })
        }
        (
            "bookmarkStart" | "docVar" | "sheet" | "definedName" | "table" | "tableColumn" | "cSld"
            | "section" | "property" | "tag" | "protectedRange" | "customWorkbookView"
            | "cacheField",
            "name",
        )
        | ("docVar" | "alias" | "tag" | "filter" | "customFilter", "val")
        | ("s" | "n" | "d", "v") => return false,
        _ => {}
    }
    if matches!(
        element,
        "pStyle"
            | "rStyle"
            | "tblStyle"
            | "rFonts"
            | "latin"
            | "ea"
            | "cs"
            | "sym"
            | "font"
            | "buFont"
            | "lang"
            | "themeFontLang"
            | "tableStyleInfo"
            | "schemaRef"
            | "compatSetting"
    ) || matches!(
        attribute,
        "Ignorable"
            | "Requires"
            | "schemaLocation"
            | "uri"
            | "lang"
            | "altLang"
            | "typeface"
            | "sqref"
            | "ref"
    ) {
        return true;
    }
    // One schema keyword (`center`, `tbRl`), number, color, id or cell reference.
    value.is_empty()
        || value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:%+#,;{}$/() ".contains(&b))
            && (value.bytes().any(|b| b.is_ascii_digit())
                || value.starts_with(|c: char| c.is_ascii_lowercase()) && !value.contains(' '))
}

/// Words Office writes into field codes itself.
fn is_field_keyword(word: &str) -> bool {
    word.starts_with('\\')
        || matches!(
            word,
            "PAGE"
                | "NUMPAGES"
                | "SECTIONPAGES"
                | "DATE"
                | "TIME"
                | "CREATEDATE"
                | "SAVEDATE"
                | "PRINTDATE"
                | "TOC"
                | "REF"
                | "PAGEREF"
                | "NOTEREF"
                | "STYLEREF"
                | "HYPERLINK"
                | "MERGEFORMAT"
                | "MERGEFIELD"
                | "SEQ"
                | "AUTHOR"
                | "TITLE"
                | "SUBJECT"
                | "FILENAME"
                | "INDEX"
                | "FORMTEXT"
                | "FORMCHECKBOX"
                | "FORMDROPDOWN"
                | "IF"
                | "CITATION"
                | "BIBLIOGRAPHY"
                | "INCLUDEPICTURE"
                | "SYMBOL"
                | "QUOTE"
                | "EMBED"
        )
}

/// A formula without the names directly before a `(`, which are functions.
fn without_function_names(formula: &str) -> String {
    let mut out = String::with_capacity(formula.len());
    for piece in formula.split_inclusive('(') {
        match piece.strip_suffix('(') {
            Some(before) => {
                let keep = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '.');
                out.push_str(keep);
                out.push(' ');
            }
            None => out.push_str(piece),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_attributes_are_not_copies() {
        for (element, attribute, value) in [
            ("jc", "val", "center"),
            ("pStyle", "val", "Title"),
            ("color", "val", "FF0000"),
            ("cNvPr", "name", "Title 1"),
            ("docPr", "name", "Picture 12"),
            ("definedName", "name", "_xlnm.Print_Area"),
            ("c", "r", "B7"),
        ] {
            assert!(
                is_formatting(element, attribute, value),
                "{element} {value}"
            );
        }
        for (element, attribute, value) in [
            ("docPr", "descr", "smith"),
            ("comment", "author", "smith"),
            ("cNvPr", "name", "Jane Smith"),
            ("tableColumn", "name", "salary"),
            ("sheet", "name", "smith"),
            ("s", "v", "smith"),
            ("person", "userId", "jane@example.com"),
            ("unheardOf", "unknown", "Smith"),
        ] {
            assert!(
                !is_formatting(element, attribute, value),
                "{element} {value}"
            );
        }
    }

    #[test]
    fn formulas_keep_their_literals() {
        let kept = without_function_names("IF(A1=\"Smith\",SUM(B1:B2),50000)");
        assert_eq!(tokens(&kept), ["a1", "smith", "b1", "b2", "50000"]);
    }

    #[test]
    fn binary_text_is_read_in_both_encodings() {
        let mut data = vec![0xff, 0x01, 0x00];
        data.extend_from_slice(b"Smith\x00\x01");
        data.extend("Jones".encode_utf16().flat_map(u16::to_le_bytes));
        let found = strings(&data);
        assert!(found.iter().any(|run| run == "Smith"), "{found:?}");
        assert!(found.iter().any(|run| run.contains("Jones")), "{found:?}");
    }

    #[test]
    fn function_words_are_sorted() {
        assert!(is_function_word("the") && is_function_word("about") && is_function_word("your"));
        assert!(!is_function_word("smith"));
    }
}
