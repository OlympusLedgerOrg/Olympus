// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! What each committed word of an Office file **is**: whether it may be hidden,
//! which words are pieces of one visible word, and where a person would look for it.
//!
//! Producer policy and presentation only. The commitment (`ooxml_word`) and the
//! verifiers treat every run of character data alike, so changing a rule here never
//! changes a leaf.

use std::collections::HashMap;

use crate::zk::pdf_describe::SegmentDescription;

use super::ooxml_word::{is_xml_part, malformed, Package};
use super::xml_word::{decode_entities, is_xml_ws_char, skip_markup, word_text, WordSpan};
use super::SegmentError;

/// What replacing a word does to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WordKind {
    /// Text. Hidden as `REDACTED`.
    Text,
    /// A value that must stay a number. Hidden as `REDACTED_NUMBER`.
    Number,
    /// The document's stored character count. Hidden as `REDACTED_COUNT`, and it has
    /// to be when text is, because it gives the hidden length away.
    CharacterCount,
    /// Cannot be hidden, but a person can read it: a formula, a formula's result, a
    /// field code. Counts as a copy of a hidden word.
    Bound,
    /// Cannot be hidden and says nothing: an index, a flag, a date stamp.
    Ignored,
}

impl WordKind {
    pub(super) fn is_redactable(self) -> bool {
        matches!(self, Self::Text | Self::Number | Self::CharacterCount)
    }
}

/// One word, in segment-id order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WordInfo {
    pub(super) kind: WordKind,
    /// The first segment of the visible word this is a piece of; its own id when it
    /// is not split.
    pub(super) group: u32,
    /// Whether the operator can see it on the page and hide it there. Any other copy
    /// of a hidden word is refused.
    pub(super) shown: bool,
}

/// An open element: its local name and its start tag.
pub(super) struct Frame<'a> {
    pub(super) name: &'a str,
    tag: &'a str,
    /// A cell with a formula, whose value is recalculated.
    has_formula: bool,
    /// A run marked as hidden text.
    vanish: bool,
}

/// One step of [`walk_part`].
pub(super) enum Step<'a> {
    /// Markup, with the stack as it is inside a start tag and after an end tag.
    Markup(&'a str),
    /// White space in character data.
    Space,
    /// The word with this index in the part.
    Word(usize),
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// The name in a start, empty or end tag.
fn tag_name(tag: &str) -> &str {
    let name = tag.trim_start_matches(['<', '/']);
    let end = name
        .find(|c| is_xml_ws_char(c) || matches!(c, '/' | '>'))
        .unwrap_or(name.len());
    &name[..end]
}

/// The attributes of a start tag as `(local name, raw value)`, without namespace
/// declarations.
pub(super) fn attributes(tag: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut rest = tag;
    while let Some(at) = rest.find(['"', '\'']) {
        let name = rest[..at].trim_end_matches(|c| c == '=' || is_xml_ws_char(c));
        let name = name.rsplit(is_xml_ws_char).next().unwrap_or(name);
        let text = &rest[at + 1..];
        let end = text.find(&rest[at..=at]).unwrap_or(text.len());
        if name != "xmlns" && !name.starts_with("xmlns:") {
            out.push((local_name(name), &text[..end]));
        }
        rest = text.get(end + 1..).unwrap_or("");
    }
    out
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    attributes(tag)
        .into_iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

/// Walk one XML part in document order. `words` are its word spans; everything
/// between them is markup and white space.
///
/// Refuses a part whose tags do not nest, because the element a word sits in decides
/// whether it may be hidden.
pub(super) fn walk_part<'a>(
    payload: &'a [u8],
    words: &[WordSpan],
    mut visit: impl FnMut(Step<'a>, &[Frame<'a>]),
) -> Result<(), SegmentError> {
    let broken = || malformed("an XML part is not well-formed".to_owned());
    let text = std::str::from_utf8(payload).map_err(|_| broken())?;
    let mut stack: Vec<Frame<'a>> = Vec::new();
    let mut at = 0usize;
    let mut line = 0usize;
    for index in 0..=words.len() {
        let (start, end) = words
            .get(index)
            .map_or((payload.len(), payload.len()), |&(start, end, _)| {
                (start, end)
            });
        while at < start {
            if payload[at] != b'<' {
                // White space, or the byte-order mark.
                visit(Step::Space, &stack);
                while at < start && payload[at] != b'<' {
                    at += 1;
                }
                continue;
            }
            let next = skip_markup(payload, at, &mut line).ok_or_else(broken)?;
            let tag = text.get(at..next).ok_or_else(broken)?;
            at = next;
            if tag.starts_with("<!") || tag.starts_with("<?") {
                visit(Step::Markup(tag), &stack);
                continue;
            }
            let name = tag_name(tag);
            if tag.starts_with("</") {
                let open = stack.pop().ok_or_else(broken)?;
                if tag_name(open.tag) != name {
                    return Err(broken());
                }
                visit(Step::Markup(tag), &stack);
                continue;
            }
            let name = local_name(name);
            if name == "f" {
                if let Some(cell) = stack.last_mut().filter(|parent| parent.name == "c") {
                    cell.has_formula = true;
                }
            }
            if name == "vanish" && !matches!(attribute(tag, "val"), Some("0" | "false" | "off")) {
                if let Some(run) = stack.iter_mut().rev().find(|frame| frame.name == "r") {
                    run.vanish = true;
                }
            }
            stack.push(Frame {
                name,
                tag,
                has_formula: false,
                vanish: false,
            });
            visit(Step::Markup(tag), &stack);
            if tag.ends_with("/>") {
                stack.pop();
            }
        }
        if index < words.len() {
            visit(Step::Word(index), &stack);
        }
        at = end;
    }
    if stack.is_empty() {
        Ok(())
    } else {
        Err(broken())
    }
}

/// What a part holds, from its name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PartClass {
    /// The document itself.
    Body,
    /// Text that is stored but not on the page as such: comments, chart caches,
    /// SmartArt data, layouts.
    Aside,
    /// `docProps/*`.
    Properties,
    /// `customXml/*`.
    CustomData,
    /// Structure with no text of its own.
    Structure,
}

fn part_class(name: &str) -> PartClass {
    let name = name.to_ascii_lowercase();
    let within = |dir: &str| name.starts_with(&dir[1..]) || name.contains(dir);
    if name.ends_with(".rels") || name == "[content_types].xml" {
        PartClass::Structure
    } else if within("/docprops/") {
        PartClass::Properties
    } else if within("/customxml/") {
        if name.contains("itemprops") {
            PartClass::Structure
        } else {
            PartClass::CustomData
        }
    } else if name.contains("comment")
        || [
            "/charts/",
            "/chartex/",
            "/diagrams/",
            "/glossary/",
            "/persons/",
            "/slidelayouts/",
            "/slidemasters/",
            "/notesmasters/",
            "/handoutmasters/",
        ]
        .iter()
        .any(|dir| within(dir))
    {
        PartClass::Aside
    } else {
        PartClass::Body
    }
}

/// Whether the word at the top of `stack` may be hidden.
fn kind_of(class: PartClass, stack: &[Frame<'_>]) -> WordKind {
    let name = |up: usize| {
        stack
            .len()
            .checked_sub(up + 1)
            .map_or("", |at| stack[at].name)
    };
    let within = |names: &[&str]| stack.iter().any(|frame| names.contains(&frame.name));
    // By element and not by part name: a relationship names the properties part.
    if stack.len() == 2
        && name(1) == "Properties"
        && matches!(name(0), "Characters" | "CharactersWithSpaces")
    {
        return WordKind::CharacterCount;
    }
    match class {
        PartClass::Structure => return WordKind::Ignored,
        PartClass::CustomData => return WordKind::Text,
        PartClass::Properties => {
            return match name(0) {
                "title" | "subject" | "creator" | "keywords" | "description" | "lastModifiedBy"
                | "category" | "contentStatus" | "Company" | "Manager" | "lpstr" | "lpwstr"
                | "bstr" => WordKind::Text,
                "HyperlinkBase" => WordKind::Bound,
                _ => WordKind::Ignored,
            }
        }
        PartClass::Body | PartClass::Aside => {}
    }
    match name(0) {
        "t" | "delText" | "text" | "author" | "oddHeader" | "oddFooter" | "evenHeader"
        | "evenFooter" | "firstHeader" | "firstFooter" => WordKind::Text,
        "v" if name(1) == "c" => {
            let cell = &stack[stack.len() - 2];
            match (attribute(cell.tag, "t").unwrap_or("n"), cell.has_formula) {
                ("s" | "b", _) => WordKind::Ignored,
                // Recalculated when the file is opened, so hiding it does nothing.
                (_, true) => WordKind::Bound,
                ("n", false) => WordKind::Number,
                ("str", false) => WordKind::Text,
                _ => WordKind::Bound,
            }
        }
        "v" | "pt" if within(&["numCache", "numLit", "numDim"]) => WordKind::Number,
        "v" | "pt" if within(&["strCache", "strLit", "multiLvlStrCache", "strDim"]) => {
            WordKind::Text
        }
        _ => WordKind::Bound,
    }
}

/// Why text in the body is not on the page, if it is not.
fn off_page(stack: &[Frame<'_>]) -> Option<&'static str> {
    stack.iter().find_map(|frame| match frame.name {
        "delText" => Some("tracked deletion"),
        "Fallback" => Some("copy for older versions"),
        "rPh" => Some("pronunciation guide"),
        _ if frame.vanish => Some("hidden text"),
        _ => None,
    })
}

/// Elements that hold one block of reading text: a paragraph (Word, PowerPoint),
/// a shared string or inline string, or a spreadsheet cell. The innermost one
/// around a word numbers it for the page view.
fn is_block(name: &str) -> bool {
    matches!(name, "p" | "si" | "is" | "c")
}

/// Elements that end a visible word when they sit inside a paragraph or cell.
fn ends_word(name: &str) -> bool {
    matches!(
        name,
        "p" | "br"
            | "cr"
            | "tab"
            | "ptab"
            | "sym"
            | "noBreakHyphen"
            | "si"
            | "is"
            | "c"
            | "tc"
            | "pt"
            | "lvl"
            | "cm"
            | "comment"
            | "text"
            | "author"
            | "drawing"
            | "pict"
            | "object"
            | "footnoteReference"
            | "endnoteReference"
            | "Choice"
            | "Fallback"
            | "delText"
            | "rPh"
    )
}

impl Package {
    /// Classify the words of part `index`, whose first word has segment id
    /// `first_id`. Empty for an opaque part.
    pub(super) fn classify_part(
        &self,
        index: usize,
        first_id: u32,
    ) -> Result<Vec<WordInfo>, SegmentError> {
        let (name, payload) = &self.parts[index];
        let words = &self.words[index];
        let mut out: Vec<WordInfo> = Vec::with_capacity(words.len());
        if !is_xml_part(name) {
            return Ok(out);
        }
        let class = part_class(name);
        // Whether the next word continues the one before it.
        let mut joined = false;
        walk_part(payload, words, |step, stack| match step {
            Step::Space => joined &= kind_of(class, stack) != WordKind::Text,
            Step::Markup(tag) => {
                joined &= matches!(class, PartClass::Body | PartClass::Aside)
                    && !tag.starts_with("<![")
                    && !ends_word(local_name(tag_name(tag)));
            }
            Step::Word(word) => {
                let kind = kind_of(class, stack);
                let group = match out.last() {
                    Some(last) if joined && kind == WordKind::Text => last.group,
                    _ => first_id + word as u32,
                };
                out.push(WordInfo {
                    kind,
                    group,
                    shown: class == PartClass::Body
                        && kind.is_redactable()
                        && off_page(stack).is_none(),
                });
                joined = kind == WordKind::Text;
            }
        })?;
        Ok(out)
    }

    /// Classify every word, in segment-id order.
    pub(super) fn classify(&self) -> Result<Vec<WordInfo>, SegmentError> {
        let mut out = Vec::with_capacity(self.word_count());
        for index in 0..self.parts.len() {
            let words = self.classify_part(index, out.len() as u32)?;
            out.extend(words);
        }
        Ok(out)
    }
}

/// `target` of a relationship of the part `source`, as a part name.
fn resolve(source: &str, target: &str) -> String {
    let mut path: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        source.split('/').rev().skip(1).collect()
    };
    if !target.starts_with('/') {
        path.reverse();
    }
    for step in target.split('/') {
        match step {
            "" | "." => {}
            ".." => {
                path.pop();
            }
            _ => path.push(step),
        }
    }
    path.join("/")
}

/// The attributes of every `element` in part `name`, in order. Empty when there is
/// no such part: these only label the list.
fn elements<'a>(package: &'a Package, name: &str, element: &str) -> Vec<HashMap<&'a str, &'a str>> {
    let mut out = Vec::new();
    let Some(at) = package.parts.iter().position(|(part, _)| part == name) else {
        return out;
    };
    let _ = walk_part(&package.parts[at].1, &package.words[at], |step, _| {
        if let Step::Markup(tag) = step {
            if !tag.starts_with("</") && local_name(tag_name(tag)) == element {
                out.push(attributes(tag).into_iter().collect());
            }
        }
    });
    out
}

/// Slides and sheets by part name, titled in the order and with the names the
/// document gives them. File numbers do not follow either.
fn titles(package: &Package) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (source, rels, element) in [
        (
            "ppt/presentation.xml",
            "ppt/_rels/presentation.xml.rels",
            "sldId",
        ),
        ("xl/workbook.xml", "xl/_rels/workbook.xml.rels", "sheet"),
    ] {
        let targets: HashMap<&str, String> = elements(package, rels, "Relationship")
            .iter()
            .filter_map(|rel| Some((*rel.get("Id")?, resolve(source, rel.get("Target")?))))
            .collect();
        // `r:id` and a plain `id` share a local name; the relationship id is last.
        for (number, item) in (1..).zip(elements(package, source, element)) {
            let Some(target) = item.get("id").and_then(|id| targets.get(id)) else {
                continue;
            };
            let title = match item.get("name") {
                Some(name) => decode_entities(name).unwrap_or_else(|| (*name).to_owned()),
                None => format!("Slide {number}"),
            };
            out.insert(target.clone(), title);
        }
    }
    out
}

fn part_title(name: &str, titles: &HashMap<String, String>) -> String {
    if let Some(title) = titles.get(name) {
        return title.clone();
    }
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let title = match part_class(name) {
        PartClass::Properties => "Document properties",
        PartClass::CustomData => "Custom XML data",
        PartClass::Structure => return name.to_owned(),
        _ if lower.contains("comment") => "Comments",
        _ if lower.contains("/charts/") || lower.contains("/chartex/") => "Chart",
        _ if lower.contains("/diagrams/") => "SmartArt",
        _ if lower.contains("/notesslides/") => "Speaker notes",
        _ if lower.contains("/slidelayouts/") || lower.contains("masters/") => "Slide layout",
        _ if file == "document.xml" => "Document",
        _ if file.starts_with("header") => "Header",
        _ if file.starts_with("footer") => "Footer",
        _ if file == "footnotes.xml" => "Footnotes",
        _ if file == "endnotes.xml" => "Endnotes",
        _ if file == "sharedstrings.xml" => "Cell text",
        _ => return name.to_owned(),
    };
    title.to_owned()
}

/// Where the first cell showing each shared string is, by string index.
fn shared_string_cells(
    package: &Package,
    titles: &HashMap<String, String>,
) -> HashMap<usize, String> {
    let mut out = HashMap::new();
    for ((name, payload), words) in package.parts.iter().zip(&package.words) {
        let Some(title) = titles.get(name) else {
            continue;
        };
        let _ = walk_part(payload, words, |step, stack| {
            let (Step::Word(index), [.., cell, value]) = (step, stack) else {
                return;
            };
            if value.name != "v" || cell.name != "c" || attribute(cell.tag, "t") != Some("s") {
                return;
            }
            let (start, end, _) = words[index];
            let string = std::str::from_utf8(&payload[start..end])
                .ok()
                .and_then(|text| text.parse().ok());
            if let (Some(string), Some(at)) = (string, attribute(cell.tag, "r")) {
                out.entry(string).or_insert_with(|| format!("{title} {at}"));
            }
        });
    }
    out
}

/// Describe every committed segment for the producer UI. Presentation only,
/// recomputed from the uploaded bytes, in segment-id order.
pub fn describe_segments(bytes: &[u8]) -> Result<Vec<SegmentDescription>, SegmentError> {
    let package = Package::read(bytes)?;
    let info = package.classify()?;
    let titles = titles(&package);
    let cells = shared_string_cells(&package, &titles);

    let mut out: Vec<SegmentDescription> = Vec::with_capacity(info.len() + package.parts.len());
    // The whole visible word, by the id of its first piece.
    let mut whole: HashMap<u32, (String, usize)> = HashMap::new();
    // Reading-order number of each block element, keyed by part and the element's
    // offset in that part, so every element gets one number however many words it
    // holds.
    let mut blocks: HashMap<(usize, usize), u32> = HashMap::new();
    for (part, ((name, payload), words)) in package.parts.iter().zip(&package.words).enumerate() {
        if words.is_empty() {
            continue;
        }
        let title = part_title(name, &titles);
        let mut string = None;
        walk_part(payload, words, |step, stack| match step {
            Step::Markup(tag)
                if tag_name(tag) == "si" && stack.last().is_some_and(|top| top.tag == tag) =>
            {
                string = Some(string.map_or(0, |at: usize| at + 1));
            }
            Step::Word(index) => {
                let id = out.len() as u32;
                let word = &info[id as usize];
                let (start, end, _) = words[index];
                let raw = String::from_utf8_lossy(&payload[start..end]);
                let shown = decode_entities(&raw).unwrap_or_else(|| raw.into_owned());
                let whole = whole.entry(word.group).or_default();
                whole.0.push_str(&shown);
                whole.1 += 1;
                let cell = stack
                    .iter()
                    .rev()
                    .find(|frame| frame.name == "c")
                    .and_then(|cell| attribute(cell.tag, "r"));
                let block = stack
                    .iter()
                    .rev()
                    .find(|frame| is_block(frame.name))
                    .map(|frame| {
                        let at = frame.tag.as_ptr() as usize - payload.as_ptr() as usize;
                        let next = blocks.len() as u32;
                        *blocks.entry((part, at)).or_insert(next)
                    });
                let place = match (string.and_then(|at| cells.get(&at)), cell) {
                    (Some(place), _) => place.clone(),
                    (None, Some(cell)) => format!("{title} {cell}"),
                    (None, None) => title.clone(),
                };
                out.push(SegmentDescription {
                    segment_id: id,
                    kind: "word",
                    redactable: word.kind.is_redactable(),
                    obj_id: 0,
                    page: None,
                    text: None,
                    byte_length: (end - start) as u64,
                    group: Some(word.group),
                    shown: Some(word.shown),
                    location: Some(match off_page(stack) {
                        _ if word.kind == WordKind::CharacterCount => {
                            format!("{place} (character count)")
                        }
                        Some(note) => format!("{place} ({note})"),
                        None => place,
                    }),
                    block,
                    section: Some(title.clone()),
                });
            }
            _ => {}
        })?;
    }
    for row in &mut out {
        if let Some((text, pieces)) = row.group.and_then(|group| whole.get(&group)) {
            row.text = word_text(text.as_bytes());
            row.group = row.group.filter(|_| *pieces > 1);
        }
    }
    for (name, payload) in &package.parts {
        out.push(SegmentDescription {
            segment_id: out.len() as u32,
            kind: "part",
            redactable: !is_xml_part(name),
            obj_id: 0,
            page: None,
            text: Some(name.clone()),
            byte_length: payload.len() as u64,
            group: None,
            shown: None,
            location: None,
            block: None,
            section: None,
        });
    }
    Ok(out)
}
