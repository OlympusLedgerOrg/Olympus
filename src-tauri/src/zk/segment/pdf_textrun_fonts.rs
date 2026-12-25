// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reads the text a PDF font shows, for the redaction copy check.
//!
//! A show string holds character codes, not text. With a composite (Type0)
//! font the codes are usually glyph numbers, and only the font's `/ToUnicode`
//! CMap says which letters they stand for. `pdf_textrun_leaks` compares the
//! text a reader sees with the readable strings elsewhere in the document, so
//! it needs that mapping.
//!
//! **Used by the check only.** Nothing here changes which bytes are committed,
//! how a word is cut, or any leaf.
//!
//! **Fail closed.** A code whose text is not known reads as `None`, never as a
//! guess, so the check can refuse a word it could not read instead of reporting
//! that the word has no copy.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use super::{decode_content_stream, is_ws};
use crate::zk::pdf_placement::FontDicts;
use crate::zk::pdf_syntax::{
    balanced_dict, dict_region, find, is_delim, name_after, refs_after, skip_ws, value_after,
};
use crate::zk::pdf_word_boxes::referenced;
use crate::zk::segment::text_copies::{TooMuchWork, Work};

/// One character read from a show string: the text (`None` when the code has no
/// known text) and the source offset of the code's first byte.
pub(super) type Read = (Option<char>, usize);

/// What one show string may say.
pub(super) struct ShownText {
    /// One reading per font the string may be shown with. Never empty.
    pub(super) readings: Vec<Vec<Read>>,
    /// The bytes may be text by themselves: some font it may be shown with takes
    /// one byte per character, or the font is not known.
    pub(super) one_byte_codes: bool,
}

/// A character code of one subset font: the font, the code's length and its value.
pub(super) type SubsetCode = (usize, u8, u32);

/// Most `bfchar` and `bfrange` entries read from one CMap. A two-byte code space
/// has 65,536 codes, so a real CMap stays below this; one past it is treated as
/// unreadable.
const MAX_CMAP_ENTRIES: usize = 1 << 17;

/// Most UTF-16 units one code may stand for (ISO 32000-1 §9.10.3: 512 bytes). A code
/// with more has no text.
const MAX_TEXT_UNITS: usize = 256;

/// A `ToUnicode` CMap: its code lengths and its code-to-text map.
#[derive(Debug, Default)]
struct CMap {
    /// `(low, high)` bounds of each code space range, equal length, 1 to 4 bytes.
    spaces: Vec<(Vec<u8>, Vec<u8>)>,
    chars: HashMap<u32, Vec<u16>>,
    /// `low → (high, text of low)`. The last unit counts up through the range.
    ranges: BTreeMap<u32, (u32, Vec<u16>)>,
}

enum Token<'a> {
    Hex(Vec<u8>),
    Open,
    Close,
    Word(&'a [u8]),
}

/// The tokens of a CMap program that matter here. Names, strings and
/// dictionaries only appear in its header, so they pass through as words.
fn cmap_tokens(b: &[u8]) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            c if is_ws(c) => i += 1,
            b'%' => {
                while i < b.len() && b[i] != b'\r' && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'<' if b.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'>')
                    .map_or(b.len(), |p| i + p);
                out.push(Token::Hex(hex_bytes(&b[i + 1..end])));
                i = end + 1;
            }
            b'[' => {
                out.push(Token::Open);
                i += 1;
            }
            b']' => {
                out.push(Token::Close);
                i += 1;
            }
            _ => {
                let start = i;
                i += 1;
                while i < b.len() && !is_delim(b[i]) {
                    i += 1;
                }
                out.push(Token::Word(&b[start..i]));
            }
        }
    }
    out
}

fn hex_bytes(digits: &[u8]) -> Vec<u8> {
    let nibbles: Vec<u8> = digits
        .iter()
        .filter_map(|&d| (d as char).to_digit(16).map(|v| v as u8))
        .collect();
    nibbles
        .chunks(2)
        .map(|p| p[0] * 16 + p.get(1).copied().unwrap_or(0))
        .collect()
}

fn code_value(code: &[u8]) -> Option<u32> {
    (1..=4)
        .contains(&code.len())
        .then(|| code.iter().fold(0, |v, &b| v << 8 | u32::from(b)))
}

/// A CMap destination as UTF-16 units. A lone byte stands for itself.
fn units(dst: &[u8]) -> Vec<u16> {
    match dst {
        [one] => vec![u16::from(*one)],
        _ => dst
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect(),
    }
}

impl CMap {
    /// `None` when the program has more entries than [`MAX_CMAP_ENTRIES`].
    fn parse(program: &[u8]) -> Option<Self> {
        #[derive(PartialEq)]
        enum Section {
            None,
            Space,
            Char,
            Range,
        }
        let mut map = Self::default();
        let mut section = Section::None;
        let mut args: Vec<Vec<u8>> = Vec::new();
        let mut list: Option<Vec<Vec<u8>>> = None;
        for token in cmap_tokens(program) {
            match token {
                Token::Word(w) => {
                    section = match w {
                        b"begincodespacerange" => Section::Space,
                        b"beginbfchar" => Section::Char,
                        b"beginbfrange" => Section::Range,
                        _ => Section::None,
                    };
                    args.clear();
                    list = None;
                    continue;
                }
                Token::Open => {
                    list = Some(Vec::new());
                    continue;
                }
                Token::Hex(h) => match list.as_mut() {
                    Some(items) => {
                        items.push(h);
                        continue;
                    }
                    None => args.push(h),
                },
                Token::Close => {}
            }
            let items = list.take();
            match section {
                Section::Space if args.len() == 2 => {
                    if args[0].len() == args[1].len() && (1..=4).contains(&args[0].len()) {
                        let high = args.pop().unwrap_or_default();
                        let low = args.pop().unwrap_or_default();
                        map.spaces.push((low, high));
                    }
                    args.clear();
                }
                Section::Char if args.len() == 2 => {
                    if let Some(code) = code_value(&args[0]) {
                        map.chars.insert(code, units(&args[1]));
                    }
                    args.clear();
                }
                Section::Range if args.len() == 2 && items.is_some() => {
                    if let Some(low) = code_value(&args[0]) {
                        for (code, dst) in (low..=u32::MAX).zip(items.unwrap_or_default()) {
                            map.chars.insert(code, units(&dst));
                        }
                    }
                    args.clear();
                }
                Section::Range if args.len() == 3 => {
                    if let (Some(low), Some(high)) = (code_value(&args[0]), code_value(&args[1])) {
                        map.ranges.insert(low, (high, units(&args[2])));
                    }
                    args.clear();
                }
                _ => {}
            }
            if map.chars.len() + map.ranges.len() + map.spaces.len() > MAX_CMAP_ENTRIES {
                return None;
            }
        }
        Some(map)
    }

    fn text(&self, code: u32) -> Option<String> {
        let short = |units: &Vec<u16>| (units.len() <= MAX_TEXT_UNITS).then(|| units.clone());
        let units = match self.chars.get(&code) {
            Some(units) => short(units)?,
            None => {
                let (low, (high, base)) = self.ranges.range(..=code).next_back()?;
                if *high < code {
                    return None;
                }
                let mut units = short(base)?;
                let last = units.last_mut()?;
                *last = last.wrapping_add((code - low) as u16);
                units
            }
        };
        readable(&String::from_utf16(&units).ok()?)
    }
}

/// `text`, unless it is empty or holds a character that names no letter: NUL,
/// the replacement character, or a private-use code.
fn readable(text: &str) -> Option<String> {
    let known = |c: char| !matches!(c, '\0' | '\u{fffd}' | '\u{e000}'..='\u{f8ff}');
    (!text.is_empty() && text.chars().all(known)).then(|| text.to_owned())
}

/// Bytes the code at the start of `bytes` takes, by code space range.
fn code_length(bytes: &[u8], spaces: &[(Vec<u8>, Vec<u8>)], default: usize) -> usize {
    (1..=4usize.min(bytes.len()))
        .find(|&n| {
            spaces.iter().any(|(low, high)| {
                low.len() == n
                    && bytes[..n]
                        .iter()
                        .zip(low.iter().zip(high))
                        .all(|(b, (l, h))| l <= b && b <= h)
            })
        })
        .unwrap_or_else(|| default.min(bytes.len()))
}

/// How a composite font cuts a show string into codes, and whether the codes
/// are themselves Unicode.
#[derive(Debug)]
enum Codes {
    /// One byte each: every simple font.
    Single,
    /// Two bytes each, meaning glyph numbers (`Identity-H`).
    Double,
    /// UTF-16BE, UTF-8 or UTF-32BE text (`UniJIS-UTF16-H`, `UniGB-UCS2-H`, …).
    Utf16,
    Utf8,
    Utf32,
    /// Cut by an embedded CMap's code space ranges.
    Spaces(Rc<CMap>),
    /// Cut by the `ToUnicode` map's own code space ranges.
    FromToUnicode,
}

/// How one font turns the bytes of a show string into text.
#[derive(Debug)]
pub(super) struct Font {
    codes: Codes,
    to_unicode: Option<Rc<CMap>>,
    /// Simple fonts: codes an `/Encoding /Differences` list renames to a glyph
    /// whose name says its letter.
    differences: HashMap<u8, char>,
    /// Simple fonts: code 32 is a space although nothing maps it.
    #[cfg_attr(not(feature = "textflow-segmenter"), allow(dead_code))]
    standard_space: bool,
    /// Identifies a font that holds only the letters the document uses; `None` for
    /// any other font.
    subset: Option<usize>,
}

impl Font {
    fn read(&self, bytes: &[(u8, usize)], work: &mut Work) -> Result<Vec<Read>, TooMuchWork> {
        let mut out = Vec::with_capacity(bytes.len());
        self.for_each_code(bytes, work, |code, at, work| {
            let Some(text) = self.text(code) else {
                out.push((None, at));
                return Ok(());
            };
            let before = out.len();
            out.extend(text.chars().map(|c| (Some(c), at)));
            work.charge((out.len() - before).saturating_sub(1))
        })?;
        Ok(out)
    }

    /// Call `visit` with each character code of a show string and the source offset of
    /// its first byte.
    fn for_each_code(
        &self,
        bytes: &[(u8, usize)],
        work: &mut Work,
        mut visit: impl FnMut(&[u8], usize, &mut Work) -> Result<(), TooMuchWork>,
    ) -> Result<(), TooMuchWork> {
        let raw: Vec<u8> = bytes.iter().map(|&(b, _)| b).collect();
        let spaces: &[_] = match &self.codes {
            Codes::Spaces(map) => &map.spaces,
            Codes::FromToUnicode => self.to_unicode.as_ref().map_or(&[], |map| &map.spaces),
            _ => &[],
        };
        let mut i = 0usize;
        while i < raw.len() {
            // Every code is compared with every range.
            work.charge(1 + spaces.len() / RANGES_PER_STEP)?;
            let rest = &raw[i..];
            let n = match &self.codes {
                Codes::Single => 1,
                Codes::Double => 2.min(rest.len()),
                Codes::Utf16 => match rest[0] {
                    0xd8..=0xdb => 4.min(rest.len()),
                    _ => 2.min(rest.len()),
                },
                Codes::Utf8 => match rest[0] {
                    0xf0..=0xf7 => 4.min(rest.len()),
                    0xe0..=0xef => 3.min(rest.len()),
                    0xc0..=0xdf => 2.min(rest.len()),
                    _ => 1,
                },
                Codes::Utf32 => 4.min(rest.len()),
                Codes::Spaces(_) | Codes::FromToUnicode => code_length(rest, spaces, 2),
            }
            .max(1);
            visit(&rest[..n], bytes[i].1, work)?;
            i += n;
        }
        Ok(())
    }

    /// Whether the font says that `code` is white space, which shows nothing. Stricter
    /// than [`Self::text`]: in a font with its own encoding, code 32 may be any glyph.
    #[cfg(feature = "textflow-segmenter")]
    pub(super) fn is_space(&self, code: &[u8]) -> bool {
        let unmapped = matches!(self.codes, Codes::Single)
            && !self.differences.contains_key(&code[0])
            && self
                .to_unicode
                .as_ref()
                .is_none_or(|map| code_value(code).and_then(|code| map.text(code)).is_none());
        if unmapped {
            return code == b" " && self.standard_space;
        }
        self.text(code)
            .is_some_and(|text| text.chars().all(char::is_whitespace))
    }

    fn text(&self, code: &[u8]) -> Option<String> {
        let mapped = self
            .to_unicode
            .as_ref()
            .and_then(|m| m.text(code_value(code)?));
        if mapped.is_some() {
            return mapped;
        }
        match &self.codes {
            Codes::Single => {
                let b = code[0];
                self.differences
                    .get(&b)
                    .copied()
                    .or_else(|| raw_char(b))
                    .map(String::from)
            }
            Codes::Utf16 => readable(&String::from_utf16(&units(code)).ok()?),
            Codes::Utf8 => readable(std::str::from_utf8(code).ok()?),
            Codes::Utf32 => readable(&char::from_u32(code_value(code)?)?.to_string()),
            Codes::Double | Codes::Spaces(_) | Codes::FromToUnicode => None,
        }
    }
}

/// A one-byte code read as text: Latin-1, with PDF white space as a space. A
/// control code names no letter, so it has no text.
fn raw_char(b: u8) -> Option<char> {
    match b {
        b'\t' | b'\r' | b'\n' | b' ' => Some(' '),
        0..=0x1f | 0x7f => None,
        _ => Some(char::from(b)),
    }
}

/// The letter an Adobe glyph name stands for, for the names that say it
/// themselves: `A`, `uni0041`, `u1F600`, `eacute`, digits and f-ligatures
/// (returned as their single-character forms). `None` for any other name.
fn glyph_char(name: &str) -> Option<char> {
    let name = name.split('.').next().unwrap_or(name);
    let mut chars = name.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return c.is_ascii_alphabetic().then_some(c);
    }
    let special = match name {
        "zero" => '0',
        "one" => '1',
        "two" => '2',
        "three" => '3',
        "four" => '4',
        "five" => '5',
        "six" => '6',
        "seven" => '7',
        "eight" => '8',
        "nine" => '9',
        "space" => ' ',
        "hyphen" => '-',
        "ff" => '\u{fb00}',
        "fi" => '\u{fb01}',
        "fl" => '\u{fb02}',
        "ffi" => '\u{fb03}',
        "ffl" => '\u{fb04}',
        "germandbls" => 'ß',
        "ae" => 'æ',
        "AE" => 'Æ',
        "oe" => 'œ',
        "OE" => 'Œ',
        "oslash" => 'ø',
        "Oslash" => 'Ø',
        "dotlessi" => 'ı',
        "lslash" => 'ł',
        "Lslash" => 'Ł',
        _ => '\0',
    };
    if special != '\0' {
        return Some(special);
    }
    const ACCENTS: [&str; 12] = [
        "grave",
        "acute",
        "circumflex",
        "tilde",
        "dieresis",
        "ring",
        "cedilla",
        "caron",
        "breve",
        "macron",
        "ogonek",
        "dotaccent",
    ];
    // `eacute` → `e`: the check folds accents away, so the base letter is enough.
    if let Some(base) = name
        .get(..1)
        .filter(|b| b.as_bytes()[0].is_ascii_alphabetic())
    {
        if ACCENTS.contains(&&name[1..]) {
            return base.chars().next();
        }
    }
    let hex = match name.strip_prefix("uni") {
        Some(rest) if rest.len() == 4 => rest,
        _ => name
            .strip_prefix('u')
            .filter(|r| (4..=6).contains(&r.len()))?,
    };
    char::from_u32(u32::from_str_radix(hex, 16).ok()?)
}

/// `code → letter` from an `/Encoding` dictionary's `/Differences` array, for the
/// glyph names [`glyph_char`] can read.
fn differences(encoding: &[u8]) -> HashMap<u8, char> {
    let mut out = HashMap::new();
    let Some(after) = value_after(encoding, b"/Differences") else {
        return out;
    };
    let mut i = skip_ws(after, 0);
    if after.get(i) != Some(&b'[') {
        return out;
    }
    i += 1;
    let mut code = 0u32;
    loop {
        i = skip_ws(after, i);
        if i >= after.len() || after[i] == b']' {
            return out;
        }
        let start = i;
        i += 1;
        while i < after.len() && !is_delim(after[i]) {
            i += 1;
        }
        let token = &after[start..i];
        if let Some(name) = token.strip_prefix(b"/") {
            if let (Ok(code), Some(c)) = (
                u8::try_from(code),
                std::str::from_utf8(name).ok().and_then(glyph_char),
            ) {
                out.insert(code, c);
            }
            code = code.saturating_add(1);
        } else if let Some(n) = std::str::from_utf8(token).ok().and_then(|t| t.parse().ok()) {
            code = n;
        }
    }
}

/// The object number of a reference (`12 0 R`) at the start of `b`.
fn leading_ref(b: &[u8]) -> Option<u32> {
    let mut parts = b.split(|&c| is_delim(c)).filter(|p| !p.is_empty()).take(3);
    if b.get(skip_ws(b, 0)).is_none_or(|c| !c.is_ascii_digit()) {
        return None;
    }
    let id = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    parts.next()?.iter().all(u8::is_ascii_digit).then_some(())?;
    (parts.next()? == b"R").then_some(id)
}

/// Every `N G R` in an array's text.
pub(super) fn refs_in(array: &[u8]) -> Vec<u32> {
    let words: Vec<&[u8]> = array
        .split(|&c| is_delim(c))
        .filter(|p| !p.is_empty())
        .collect();
    words
        .windows(3)
        .filter(|w| w[2] == b"R")
        .filter_map(|w| std::str::from_utf8(w[0]).ok()?.parse().ok())
        .collect()
}

/// The fonts one name can mean.
type Fonts = Rc<[Rc<Font>]>;

/// Code space ranges compared, or dictionary bytes scanned, in about the time one step
/// of [`Work`] takes.
const RANGES_PER_STEP: usize = 8;
pub(super) const BYTES_PER_STEP: usize = 8;

/// The document's fonts, found by resource name from each content object.
///
/// Everything is read once and kept: a small document can name one font, encoding or
/// dictionary from thousands of places.
pub(super) struct FontTable<'a> {
    bodies: &'a BTreeMap<u32, (u16, Vec<u8>)>,
    pub(super) dicts: BTreeMap<u32, &'a [u8]>,
    /// Content object, or an array object that lists several → the `/Font`
    /// dictionaries its font names can mean. Text shared by several pages has one per
    /// page.
    scopes: HashMap<u32, Vec<&'a [u8]>>,
    /// Content object → the array objects that list it.
    lists: HashMap<u32, Vec<u32>>,
    /// By content object and name.
    named: HashMap<(u32, Vec<u8>), Fonts>,
    /// By `/Font` dictionary (its place in the document) and name.
    entries: HashMap<(*const u8, Vec<u8>), Option<Rc<Font>>>,
    /// By font dictionary.
    fonts: HashMap<*const u8, Rc<Font>>,
    cmaps: HashMap<u32, Option<Rc<CMap>>>,
    /// Every `ToUnicode` map in the document, for text whose font is not known.
    all: Option<Vec<Rc<CMap>>>,
    pub(super) work: Work,
}

impl<'a> FontTable<'a> {
    pub(super) fn new(bodies: &'a BTreeMap<u32, (u16, Vec<u8>)>) -> Self {
        let dicts: BTreeMap<u32, &[u8]> = bodies
            .iter()
            .map(|(&id, (_, body))| (id, dict_region(body)))
            .collect();
        let mut font_dicts = FontDicts::default();
        let mut scopes: HashMap<u32, Vec<&[u8]>> = HashMap::new();
        for (&id, dict) in &dicts {
            // A form XObject, pattern or appearance stream has its own.
            if let Some(fonts) = font_dicts.own(dict, &dicts).flatten() {
                if find(&bodies[&id].1, b"stream").is_some() {
                    scopes.entry(id).or_default().push(fonts);
                }
            }
            if name_after(dict, b"/Type").as_deref() != Some("Page") {
                continue;
            }
            let Some(fonts) = font_dicts.of_page(id, &dicts) else {
                continue;
            };
            for content in refs_after(dict, b"/Contents") {
                scopes.entry(content).or_default().push(fonts);
            }
        }
        let mut lists: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut contents: Vec<u32> = scopes.keys().copied().collect();
        contents.sort_unstable();
        for content in contents {
            // `/Contents` may point at an array object that lists the streams.
            let array = dicts
                .get(&content)
                .filter(|d| d.get(skip_ws(d, 0)) == Some(&b'['));
            for stream in array.map(|d| refs_in(d)).unwrap_or_default() {
                let lists = lists.entry(stream).or_default();
                if lists.last() != Some(&content) {
                    lists.push(content);
                }
            }
        }
        for fonts in scopes.values_mut() {
            let mut seen = HashSet::new();
            fonts.retain(|dict| seen.insert(dict.as_ptr()));
        }
        Self {
            bodies,
            dicts,
            scopes,
            lists,
            named: HashMap::new(),
            entries: HashMap::new(),
            fonts: HashMap::new(),
            cmaps: HashMap::new(),
            all: None,
            work: Work::default(),
        }
    }

    /// What `bytes` (a decoded show string, each byte with its source offset)
    /// may say when shown in content object `obj` with the font resource `name`.
    ///
    /// One reading per font the name can mean. When the font is not known
    /// (`name` is `None`, or no resource dictionary defines it) the readings are
    /// those of every `ToUnicode` map in the document that covers all the codes,
    /// or else the bytes themselves as one-byte text.
    pub(super) fn readings(
        &mut self,
        obj: u32,
        name: Option<&[u8]>,
        bytes: &[(u8, usize)],
        remaining: &mut usize,
    ) -> Result<ShownText, TooMuchWork> {
        if let Some(name) = name {
            let fonts = self.resolve(obj, name, remaining)?;
            if !fonts.is_empty() {
                let mut readings = Vec::new();
                for font in fonts.iter() {
                    self.work.charge(1)?;
                    readings.push(font.read(bytes, &mut self.work)?);
                }
                return Ok(ShownText {
                    readings,
                    one_byte_codes: fonts.iter().any(|f| matches!(f.codes, Codes::Single)),
                });
            }
        }
        let mut out: Vec<Vec<Read>> = Vec::new();
        let mut seen = HashSet::new();
        for map in self.all_maps(remaining) {
            self.work.charge(1)?;
            let font = Font {
                codes: Codes::FromToUnicode,
                to_unicode: Some(map),
                differences: HashMap::new(),
                standard_space: false,
                subset: None,
            };
            let read = font.read(bytes, &mut self.work)?;
            if read.iter().all(|(c, _)| c.is_some()) && seen.insert(read.clone()) {
                out.push(read);
            }
        }
        if out.is_empty() {
            out.push(bytes.iter().map(|&(b, at)| (raw_char(b), at)).collect());
        }
        Ok(ShownText {
            readings: out,
            one_byte_codes: true,
        })
    }

    /// The character codes of `bytes` in every subset font it may be shown with, each
    /// with the source offset of its first byte. White space is left out.
    pub(super) fn subset_codes(
        &mut self,
        obj: u32,
        name: &[u8],
        bytes: &[(u8, usize)],
        remaining: &mut usize,
    ) -> Result<Vec<(SubsetCode, usize)>, TooMuchWork> {
        let mut out = Vec::new();
        for font in self.resolve(obj, name, remaining)?.iter() {
            self.work.charge(1)?;
            let Some(font_id) = font.subset else {
                continue;
            };
            font.for_each_code(bytes, &mut self.work, |code, at, _| {
                let is_space = font
                    .text(code)
                    .is_some_and(|text| text.chars().all(char::is_whitespace));
                // A code is at most four bytes.
                if let Some(value) = code_value(code).filter(|_| !is_space) {
                    out.push(((font_id, code.len() as u8, value), at));
                }
                Ok(())
            })?;
        }
        Ok(out)
    }

    fn resolve(
        &mut self,
        obj: u32,
        name: &[u8],
        remaining: &mut usize,
    ) -> Result<Fonts, TooMuchWork> {
        let key = (obj, name.to_vec());
        if let Some(fonts) = self.named.get(&key) {
            return Ok(Rc::clone(fonts));
        }
        let lists = self.lists.get(&obj).into_iter().flatten().copied();
        let scopes: Vec<&[u8]> = std::iter::once(obj)
            .chain(lists)
            .filter_map(|id| self.scopes.get(&id))
            .flatten()
            .copied()
            .collect();
        let mut seen = HashSet::new();
        let mut fonts = Vec::new();
        for scope in scopes {
            self.work.charge(1)?;
            let font = self.entry(scope, name, remaining)?;
            fonts.extend(font.filter(|font| seen.insert(Rc::as_ptr(font))));
        }
        let fonts: Fonts = fonts.into();
        self.named.insert(key, Rc::clone(&fonts));
        Ok(fonts)
    }

    /// The dictionary of the font `name` means in one `/Font` dictionary.
    pub(super) fn font_dict(
        &mut self,
        scope: &'a [u8],
        name: &[u8],
    ) -> Result<Option<&'a [u8]>, TooMuchWork> {
        self.work.charge(scope.len() / BYTES_PER_STEP)?;
        let after = value_after(scope, &[b"/", name].concat());
        Ok(after.and_then(|after| match leading_ref(after) {
            Some(id) => self.dicts.get(&id).copied(),
            None => balanced_dict(after, skip_ws(after, 0)),
        }))
    }

    /// The font `name` means in one `/Font` dictionary.
    pub(super) fn entry(
        &mut self,
        scope: &'a [u8],
        name: &[u8],
        remaining: &mut usize,
    ) -> Result<Option<Rc<Font>>, TooMuchWork> {
        let key = (scope.as_ptr(), name.to_vec());
        if let Some(font) = self.entries.get(&key) {
            return Ok(font.clone());
        }
        let font = match self.font_dict(scope, name)? {
            None => None,
            Some(dict) => Some(match self.fonts.get(&dict.as_ptr()) {
                Some(font) => Rc::clone(font),
                None => {
                    let font = Rc::new(self.font(dict, remaining)?);
                    self.fonts.insert(dict.as_ptr(), Rc::clone(&font));
                    font
                }
            }),
        };
        self.entries.insert(key, font.clone());
        Ok(font)
    }

    fn font(&mut self, dict: &[u8], remaining: &mut usize) -> Result<Font, TooMuchWork> {
        self.work.charge(dict.len() / BYTES_PER_STEP)?;
        // A subset's name starts with six capitals and a plus (ISO 32000-1 §9.6.4). A
        // Type 3 font lists its letters one by one.
        let is_subset = name_after(dict, b"/Subtype").as_deref() == Some("Type3")
            || name_after(dict, b"/BaseFont").is_some_and(|name| {
                name.split_once('+').is_some_and(|(tag, _)| {
                    tag.len() == 6 && tag.bytes().all(|b| b.is_ascii_uppercase())
                })
            });
        // The dictionary's place in the document names the font.
        let subset = is_subset.then_some(dict.as_ptr() as usize);
        let to_unicode = value_after(dict, b"/ToUnicode")
            .and_then(leading_ref)
            .and_then(|id| self.cmap(id, remaining));
        let encoding = value_after(dict, b"/Encoding");
        let encoding_ref = encoding.and_then(leading_ref);
        if name_after(dict, b"/Subtype").as_deref() != Some("Type0") {
            let table = encoding.and_then(|after| match encoding_ref {
                Some(id) => self.dicts.get(&id).copied(),
                None => balanced_dict(after, skip_ws(after, 0)),
            });
            self.work
                .charge(table.map_or(0, |table| table.len() / BYTES_PER_STEP))?;
            // A `/Differences` list says itself which code is the space.
            let standard_space = table.is_none()
                && (encoding.is_some()
                    || find(
                        referenced(dict, &self.dicts, b"/FontDescriptor"),
                        b"/FontFile",
                    )
                    .is_none());
            return Ok(Font {
                codes: Codes::Single,
                to_unicode,
                differences: table.map(differences).unwrap_or_default(),
                standard_space,
                subset,
            });
        }
        // `/ToUnicode /Identity-H`: the codes are already UTF-16.
        let identity_text =
            name_after(dict, b"/ToUnicode").is_some_and(|n| n.starts_with("Identity"));
        let codes = match name_after(dict, b"/Encoding") {
            _ if identity_text => Codes::Utf16,
            Some(n) if n.starts_with("Identity") => Codes::Double,
            Some(n) if n.contains("UTF16") || n.contains("UCS2") => Codes::Utf16,
            Some(n) if n.contains("UTF8") => Codes::Utf8,
            Some(n) if n.contains("UTF32") => Codes::Utf32,
            Some(_) => Codes::FromToUnicode,
            None => match encoding_ref.and_then(|id| self.cmap(id, remaining)) {
                Some(map) if !map.spaces.is_empty() => Codes::Spaces(map),
                _ => Codes::FromToUnicode,
            },
        };
        Ok(Font {
            codes,
            to_unicode,
            differences: HashMap::new(),
            standard_space: false,
            subset,
        })
    }

    fn cmap(&mut self, id: u32, remaining: &mut usize) -> Option<Rc<CMap>> {
        if let Some(map) = self.cmaps.get(&id) {
            return map.clone();
        }
        let map = self
            .bodies
            .get(&id)
            .and_then(|(_, body)| decode_content_stream(body, remaining))
            .and_then(|program| CMap::parse(&program))
            .map(Rc::new);
        self.cmaps.insert(id, map.clone());
        map
    }

    fn all_maps(&mut self, remaining: &mut usize) -> Vec<Rc<CMap>> {
        if let Some(all) = &self.all {
            return all.clone();
        }
        let mut ids = Vec::new();
        for dict in self.dicts.values() {
            let mut from = 0usize;
            while let Some(at) = find(&dict[from..], b"/ToUnicode") {
                from += at + b"/ToUnicode".len();
                ids.extend(leading_ref(&dict[from..]));
            }
        }
        ids.sort_unstable();
        ids.dedup();
        let all: Vec<Rc<CMap>> = ids
            .into_iter()
            .filter_map(|id| self.cmap(id, remaining))
            .collect();
        self.all = Some(all.clone());
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(font: &Font, bytes: &[u8]) -> Vec<Option<char>> {
        let at: Vec<(u8, usize)> = bytes.iter().copied().zip(0..).collect();
        font.read(&at, &mut Work::default())
            .unwrap()
            .into_iter()
            .map(|(c, _)| c)
            .collect()
    }

    fn text(s: &str) -> Vec<Option<char>> {
        s.chars().map(Some).collect()
    }

    fn composite(codes: Codes, cmap: &[u8]) -> Font {
        Font {
            codes,
            to_unicode: CMap::parse(cmap).map(Rc::new),
            differences: HashMap::new(),
            standard_space: false,
            subset: None,
        }
    }

    #[test]
    fn a_cmap_maps_chars_ranges_and_lists() {
        let font = composite(
            Codes::Double,
            b"/CIDInit /ProcSet findresource begin 1 begincodespacerange <0000> <FFFF> \
              endcodespacerange 2 beginbfchar <0001> <004A> <0002> <0066 0069> endbfchar \
              2 beginbfrange <0010> <0012> <0061> <0020> <0021> [<0078> <D83DDE00>] endbfrange",
        );
        assert_eq!(read(&font, &[0, 1, 0, 2]), text("Jfi"));
        assert_eq!(read(&font, &[0, 0x10, 0, 0x12]), text("ac"));
        assert_eq!(read(&font, &[0, 0x20, 0, 0x21]), text("x😀"));
        // An unmapped code has no text, and so does half a code.
        assert_eq!(read(&font, &[0, 9, 0]), vec![None, None]);
    }

    #[test]
    fn code_space_ranges_cut_mixed_length_codes() {
        let font = composite(
            Codes::FromToUnicode,
            b"2 begincodespacerange <00> <7F> <8000> <FFFF> endcodespacerange \
              2 beginbfchar <41> <0041> <8001> <00E9> endbfchar",
        );
        assert_eq!(read(&font, &[0x41, 0x80, 0x01, 0x41]), text("AéA"));
    }

    #[test]
    fn codes_that_name_no_letter_have_no_text() {
        let font = composite(
            Codes::Double,
            b"3 beginbfchar <0001> <0000> <0002> <FFFD> <0003> <F041> endbfchar",
        );
        assert_eq!(read(&font, &[0, 1, 0, 2, 0, 3]), vec![None, None, None]);
    }

    #[test]
    fn unicode_encodings_need_no_map() {
        let font = |codes| Font {
            codes,
            to_unicode: None,
            differences: HashMap::new(),
            standard_space: false,
            subset: None,
        };
        assert_eq!(read(&font(Codes::Utf16), &[0, 0x4a, 0, 0xe9]), text("Jé"));
        assert_eq!(read(&font(Codes::Utf8), "Jé".as_bytes()), text("Jé"));
        assert_eq!(read(&font(Codes::Utf32), &[0, 0, 0, 0x4a]), text("J"));
        assert_eq!(read(&font(Codes::Double), &[0, 0x4a]), vec![None]);
    }

    #[test]
    fn a_simple_font_falls_back_to_differences_then_latin1() {
        let font = Font {
            codes: Codes::Single,
            to_unicode: None,
            differences: differences(
                b"<< /Differences [1 /J /a.sc 5 /eacute /uni0042 /seven /g12] >>",
            ),
            standard_space: false,
            subset: None,
        };
        assert_eq!(read(&font, &[1, 2, 5, 6, 7]), text("JaeB7"));
        assert_eq!(read(&font, b"ok"), text("ok"));
        // Code 8 is a glyph whose name says nothing, and a control code.
        assert_eq!(read(&font, &[8]), vec![None]);
    }

    #[test]
    fn references_are_read_exactly() {
        assert_eq!(leading_ref(b" 12 0 R /Next"), Some(12));
        assert_eq!(leading_ref(b"/Name 12 0 R"), None);
        assert_eq!(leading_ref(b"12 0 obj"), None);
        assert_eq!(refs_in(b"[4 0 R 15 0 R]"), vec![4, 15]);
    }
}
