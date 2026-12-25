// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The lines and words of a PDF page, each line written back in one way. A step towards
//! `docs/rfcs/0000-pdf-text-flow.md` §1, not all of it: a gap is still one number, not a
//! base and a stretch, and pieces of a line that tags, `q`/`Q` or a raised baseline
//! separate are not joined yet. Nothing commits or serves this.
//!
//! A word holds its letters and the kerning inside it. A gap is measured from the end
//! of one word to the start of the next, so a word can change width without another
//! number changing. Every operator that is not text is kept as it was, in order.
//! Color and graphics state changes stand between the words of a line. Any other one ends
//! the line: moving it past text could cover or uncover something.
//!
//! **A word ends with the space after it**, and no glyph is left out: a glyph that reads
//! as a space may still show something. A space that starts a line or a new style starts
//! the word instead. A space the PDF sets apart from both is a word of its own, because
//! that distance can be the stretch of a justified line, which belongs to the layout.
//!
//! **Refused by name** ([`Refusal`]), so the caller can use object granularity.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::rc::Rc;

use super::fonts::{refs_in, FontTable, BYTES_PER_STEP};
use super::leaks::decode_string_at;
use super::{decode_content_stream, logical_objects};
use crate::zk::pdf_placement::FontDicts;
use crate::zk::pdf_syntax::{int_after, is_ws, name_after, refs_after, skip_ws};
use crate::zk::pdf_word_boxes::{
    font_metrics, metrics_cost, numbers, walk, FontMetrics, Operand, PageFonts, StrRef, TextState,
    Walker,
};
use crate::zk::segment::text_copies::TooMuchWork;
use crate::zk::segment::{SegmentError, MAX_INFLATE, MAX_REDACTION_SEGMENTS};

/// A wider gap starts a new line, in em (RFC §1; its unresolved question 1).
const LINE_GAP_EM: f32 = 2.0;
/// A step back of more than this starts a new line, in em. Accents step back by less.
const LINE_BACK_EM: f32 = 1.0;
/// Letters placed further apart than this are separate words, in em. A space is about
/// 0.25 wide and is seldom squeezed below 0.2.
const WORD_GAP_EM: f32 = 0.15;
/// Text this close to a line's height is on it, in em.
const BASELINE_EM: f32 = 0.005;
/// Most a baseline may rise per unit of length and still count as horizontal.
const MAX_SLOPE: f32 = 1e-5;
/// Deepest `q` nesting followed.
const MAX_SAVED: usize = 256;
/// Longest font resource name read, as written: 127 bytes (ISO 32000-1 Annex C), each of
/// which may be a `#xx` escape.
const MAX_FONT_NAME: usize = 3 * 127;
/// Longest string operand read.
const MAX_STRING: usize = 1 << 20;

/// Why a document cannot be cut into lines.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error(transparent)]
    Document(#[from] SegmentError),
    #[error("object {0} is a content stream that cannot be decoded")]
    UnreadableStream(u32),
    #[error("page object {0} has rotated, vertical or mirrored text")]
    NotHorizontal(u32),
    #[error("page object {page} shows text in font /{font}, which gives no usable widths")]
    NoWidths { page: u32, font: String },
    #[error("object {0} is a form or pattern that shows text")]
    TextInForm(u32),
    #[error("page object {0} uses text as a clipping path")]
    TextClip(u32),
    #[error("object {0} sets the font in a graphics state dictionary")]
    FontInGraphicsState(u32),
}

impl From<TooMuchWork> for Refusal {
    fn from(e: TooMuchWork) -> Self {
        Self::Document(e.into())
    }
}

/// The text settings a word is shown with. Word and letter spacing are not among them:
/// they become gaps and kerning.
#[derive(Clone, Debug, PartialEq)]
pub struct Style {
    pub font: Rc<[u8]>,
    pub size: f32,
    /// Horizontal scaling as a factor (`Tz / 100`).
    pub stretch: f32,
    pub rise: f32,
    /// Rendering mode (`Tr`).
    pub mode: u8,
}

#[derive(Debug)]
pub struct Word {
    /// Color and graphics state operators between the previous word and this one.
    pub before: Vec<u8>,
    pub style: Style,
    /// The contents of the word's `TJ` array.
    pub text: Vec<u8>,
}

#[derive(Debug)]
pub struct Line {
    /// The text matrix: scale and slant, then the start `x` and the baseline `y`.
    pub matrix: [f32; 6],
    pub words: Vec<Word>,
    /// After each word but the last, the `TJ` number that leads to the next one, in the
    /// size of the word before it.
    pub gaps: Vec<i32>,
}

#[derive(Debug)]
pub enum Item {
    Line(Line),
    /// Operators that are not text, as they were.
    Other(Vec<u8>),
}

/// One page's content, by the page's object number.
#[derive(Debug)]
pub struct Page {
    pub object: u32,
    pub items: Vec<Item>,
}

/// The lines of every page.
pub fn read_document(bytes: &[u8]) -> Result<Vec<Page>, Refusal> {
    read_objects(&logical_objects(bytes)?)
}

fn read_objects(bodies: &BTreeMap<u32, (u16, Vec<u8>)>) -> Result<Vec<Page>, Refusal> {
    let mut remaining = MAX_INFLATE;
    let mut table = FontTable::new(bodies);
    let dicts = table.dicts.clone();
    for (&id, dict) in &dicts {
        if has_font_array(dict) {
            return Err(Refusal::FontInGraphicsState(id));
        }
        let form = name_after(dict, b"/Subtype").as_deref() == Some("Form")
            || int_after(dict, b"/PatternType") == Some(1);
        if form && shows_text(id, bodies, &mut remaining)? {
            return Err(Refusal::TextInForm(id));
        }
    }

    let mut font_dicts = FontDicts::default();
    // Pages can share all of these, so each is read once. What every page still costs
    // is charged as work.
    let mut lists: HashMap<u32, Rc<[u32]>> = HashMap::new();
    let mut streams: HashMap<u32, Rc<[u8]>> = HashMap::new();
    let mut fonts = Fonts {
        table: &mut table,
        remaining: &mut remaining,
        metrics: HashMap::new(),
        faces: HashMap::new(),
    };
    let mut segments = bodies.len();
    // What all pages together may keep. Pages can share the text they are made from.
    let mut room = MAX_INFLATE;
    let mut pages = Vec::new();
    for (&page, dict) in &dicts {
        if name_after(dict, b"/Type").as_deref() != Some("Page") {
            continue;
        }
        let mut ids: Rc<[u32]> = refs_after(dict, b"/Contents").into();
        if let [id] = *ids {
            let array = dicts
                .get(&id)
                .filter(|d| d.get(skip_ws(d, 0)) == Some(&b'['));
            if let Some(array) = array {
                ids = Rc::clone(lists.entry(id).or_insert_with(|| refs_in(array).into()));
            }
        }
        fonts.table.work.charge(ids.len())?;
        // A token may run on into the next stream, so read them as one.
        let mut content = Vec::new();
        for &id in ids.iter() {
            let stream = match streams.get(&id) {
                Some(stream) => Rc::clone(stream),
                None => {
                    let body = bodies.get(&id).map(|(_, body)| body);
                    let stream: Rc<[u8]> = body
                        .and_then(|body| decode_content_stream(body, fonts.remaining))
                        .ok_or(Refusal::UnreadableStream(id))?
                        .into();
                    streams.insert(id, Rc::clone(&stream));
                    stream
                }
            };
            fonts.table.work.charge(stream.len() / BYTES_PER_STEP)?;
            content.extend_from_slice(&stream);
            content.push(b'\n');
        }
        let scope = font_dicts.of_page(page, &dicts);
        let items = read_page(
            page,
            &content,
            scope,
            &mut fonts,
            (&mut segments, &mut room),
        )?;
        pages.push(Page {
            object: page,
            items,
        });
    }
    Ok(pages)
}

/// `/Font [6 0 R 12]`, which only a graphics state dictionary has.
fn has_font_array(dict: &[u8]) -> bool {
    dict.windows(5)
        .enumerate()
        .any(|(at, key)| key == b"/Font" && dict.get(skip_ws(dict, at + key.len())) == Some(&b'['))
}

fn shows_text(
    id: u32,
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    remaining: &mut usize,
) -> Result<bool, Refusal> {
    struct Search(bool);
    impl Walker for Search {
        fn show(&mut self, _: &mut TextState<'_>, s: StrRef) -> Option<f32> {
            self.0 |= s.cs < s.ce;
            None
        }
    }
    let content =
        decode_content_stream(&bodies[&id].1, remaining).ok_or(Refusal::UnreadableStream(id))?;
    let (mut search, fonts) = (Search(false), PageFonts::new());
    let finished = walk(&content, &mut TextState::new(&fonts), &mut search);
    if !finished {
        return Err(TooMuchWork.into());
    }
    Ok(search.0)
}

// ── Fonts ─────────────────────────────────────────────────────────────────────

/// A font a page names: how wide its codes are, and which read as spaces.
struct Face {
    metrics: Rc<FontMetrics>,
    font: Rc<super::fonts::Font>,
}

struct Fonts<'t, 'a> {
    table: &'t mut FontTable<'a>,
    remaining: &'t mut usize,
    /// By font dictionary (its place in the document).
    metrics: HashMap<*const u8, Option<Rc<FontMetrics>>>,
    /// By `/Font` dictionary and name.
    faces: HashMap<(*const u8, Vec<u8>), Option<Rc<Face>>>,
}

impl<'a> Fonts<'_, 'a> {
    fn face(&mut self, scope: &'a [u8], name: &[u8]) -> Result<Option<Rc<Face>>, TooMuchWork> {
        let key = (scope.as_ptr(), name.to_vec());
        if let Some(face) = self.faces.get(&key) {
            return Ok(face.clone());
        }
        let mut face = None;
        if let Some(dict) = self.table.font_dict(scope, name)? {
            let metrics = match self.metrics.get(&dict.as_ptr()) {
                Some(metrics) => metrics.clone(),
                None => {
                    let dicts = &self.table.dicts;
                    let work = &mut self.table.work;
                    work.charge(metrics_cost(dict, dicts, None) / BYTES_PER_STEP)?;
                    let metrics = font_metrics(dict, dicts).map(Rc::new);
                    // A width kept takes the memory of a few steps' worth of content.
                    work.charge(4 * metrics_cost(dict, dicts, metrics.as_deref()))?;
                    self.metrics.insert(dict.as_ptr(), metrics.clone());
                    metrics
                }
            };
            let font = self.table.entry(scope, name, self.remaining)?;
            face = metrics
                .zip(font)
                .map(|(metrics, font)| Rc::new(Face { metrics, font }));
        }
        self.faces.insert(key, face.clone());
        Ok(face)
    }
}

// ── Reading a page ────────────────────────────────────────────────────────────

struct Reader<'r, 't, 'a> {
    page: u32,
    content: &'r [u8],
    scope: Option<&'a [u8]>,
    fonts: &'r mut Fonts<'t, 'a>,
    segments: &'r mut usize,
    /// Bytes that may still be kept.
    room: &'r mut usize,
    items: Vec<Item>,
    /// The pen of the line being read, which is the last item.
    open: Option<Pen>,
    /// Color and state operators since the open line's last word.
    pending: Vec<u8>,
    /// The end of the last operator, when it was kept as it was.
    kept_to: Option<usize>,
    font: Rc<[u8]>,
    face: Option<Rc<Face>>,
    mode: u8,
    /// What `q` saved: the text settings, the font and the rendering mode.
    saved: Vec<([f32; 6], Rc<[u8]>, u8)>,
    refusal: Option<Refusal>,
}

/// The pen at the end of the open line, on the line's own axis.
struct Pen {
    /// Where the source has it, after letter but not word spacing.
    source: f32,
    /// Where the written line has it.
    written: f32,
    /// One em of the last word.
    em: f32,
    /// The last word has a glyph that is not a space.
    has_letter: bool,
    /// The last glyph is a space.
    after_space: bool,
}

fn read_page<'a>(
    page: u32,
    content: &[u8],
    scope: Option<&'a [u8]>,
    fonts: &mut Fonts<'_, 'a>,
    (segments, room): (&mut usize, &mut usize),
) -> Result<Vec<Item>, Refusal> {
    let no_fonts = PageFonts::new();
    let mut reader = Reader {
        page,
        content,
        scope,
        fonts,
        segments,
        room,
        items: Vec::new(),
        open: None,
        pending: Vec::new(),
        kept_to: None,
        font: Rc::default(),
        face: None,
        mode: 0,
        saved: Vec::new(),
        refusal: None,
    };
    let finished = walk(content, &mut TextState::new(&no_fonts), &mut reader);
    reader.end_line();
    match reader.refusal {
        Some(refusal) => Err(refusal),
        None if !finished => Err(TooMuchWork.into()),
        None => Ok(reader.items),
    }
}

impl Walker for Reader<'_, '_, '_> {
    fn op(
        &mut self,
        op: &[u8],
        ops: &[Operand],
        at: Range<usize>,
        state: &mut TextState<'_>,
    ) -> bool {
        if self.refusal.is_some() {
            return false;
        }
        match op {
            b"BT" | b"ET" | b"Tm" | b"Td" | b"TD" | b"T*" | b"TL" | b"Tc" | b"Tw" | b"Tz"
            | b"Ts" | b"Tj" | b"TJ" | b"'" | b"\"" => {}
            b"Tf" => {
                self.face = None;
                let name = ops.iter().rev().find_map(|o| match o {
                    Operand::Name(name) => Some(name.as_slice()),
                    _ => None,
                });
                let name = name.unwrap_or_default();
                if name.len() > MAX_FONT_NAME {
                    self.refusal = Some(TooMuchWork.into());
                    return false;
                }
                // Words share it.
                self.font = name.into();
            }
            // Text that joins the clipping path has modes 4 to 7.
            b"Tr" => self.mode = numbers(ops).last().map_or(self.mode, |&mode| mode as u8),
            // Allowed between the words of a line.
            b"g" | b"G" | b"rg" | b"RG" | b"k" | b"K" | b"cs" | b"CS" | b"sc" | b"SC" | b"scn"
            | b"SCN" | b"gs" | b"ri" | b"i" | b"w" | b"J" | b"j" | b"M" | b"d"
                if self.open.is_some() =>
            {
                if !self.keep_bytes(at.len()) {
                    return false;
                }
                self.pending.extend_from_slice(&self.content[at]);
                self.pending.push(b'\n');
            }
            _ => {
                self.end_line();
                let from = self.kept_to.unwrap_or(at.start);
                if !self.keep_bytes(size_of::<Item>() + at.end - from) {
                    return false;
                }
                self.keep(at.clone());
                self.kept_to = Some(at.end);
                match op {
                    b"q" if self.saved.len() == MAX_SAVED => {
                        self.refusal = Some(TooMuchWork.into());
                        return false;
                    }
                    b"q" => {
                        let settings = state.settings().map(|setting| *setting);
                        self.saved.push((settings, self.font.clone(), self.mode));
                    }
                    b"Q" => {
                        if let Some((settings, font, mode)) = self.saved.pop() {
                            for (setting, saved) in state.settings().into_iter().zip(settings) {
                                *setting = saved;
                            }
                            (self.font, self.mode, self.face) = (font, mode, None);
                        }
                    }
                    _ => {}
                }
                return true;
            }
        }
        self.kept_to = None;
        true
    }

    fn show(&mut self, state: &mut TextState<'_>, s: StrRef) -> Option<f32> {
        self.text(state, s)
            .map_err(|refusal| self.refusal = Some(refusal))
            .ok()
    }
}

impl Reader<'_, '_, '_> {
    /// Take one shown string apart. Moves the pen itself, so the walk has nothing left to
    /// move.
    fn text(&mut self, state: &mut TextState<'_>, s: StrRef) -> Result<f32, Refusal> {
        if s.ce.saturating_sub(s.cs) > MAX_STRING {
            return Err(TooMuchWork.into());
        }
        let raw = self.content.get(s.cs..s.ce).unwrap_or_default();
        let bytes: Vec<u8> = decode_string_at(raw, s.kind)
            .into_iter()
            .map(|(byte, _)| byte)
            .collect();
        if bytes.is_empty() {
            return Ok(0.0);
        }
        let no_widths = |reader: &Self| Refusal::NoWidths {
            page: reader.page,
            font: String::from_utf8_lossy(&reader.font).into_owned(),
        };
        if self.face.is_none() {
            if let Some(scope) = self.scope {
                self.face = self.fonts.face(scope, &self.font)?;
            }
        }
        let face = self.face.clone().ok_or_else(|| no_widths(self))?;
        state.font = Some(Rc::clone(&face.metrics));
        self.fonts.table.work.charge(bytes.len())?;
        for code in bytes.chunks(face.metrics.code_bytes) {
            let value = code.iter().fold(0, |v, &b| v << 8 | u32::from(b));
            let known = code.len() == face.metrics.code_bytes;
            let (Some(width), Some(advance), true) =
                (face.metrics.width(value), state.advance(value), known)
            else {
                return Err(no_widths(self));
            };
            self.glyph(state, code, width, face.font.is_space(code))?;
            state.tm[4] += advance * state.tm[0];
            state.tm[5] += advance * state.tm[1];
        }
        Ok(0.0)
    }

    /// Add one glyph to the open line, or start the next line with it.
    fn glyph(
        &mut self,
        state: &TextState<'_>,
        code: &[u8],
        width: f32,
        is_space: bool,
    ) -> Result<(), Refusal> {
        let m = state.tm;
        let (x, em) = (m[4], state.size * state.th * m[0]);
        let is_level = |m: [f32; 6]| m[1].abs() <= MAX_SLOPE * m[0].abs();
        let is_finite = m.iter().chain(&state.ctm).all(|v| v.is_finite());
        let forward = em * state.ctm[0];
        if !(is_finite && is_level(m) && is_level(state.ctm) && forward > 0.0) {
            return Err(Refusal::NotHorizontal(self.page));
        }
        if self.mode > 3 {
            return Err(Refusal::TextClip(self.page));
        }
        let style = Style {
            font: Rc::clone(&self.font),
            size: state.size,
            stretch: state.th,
            rise: state.ts,
            mode: self.mode,
        };
        let letter_spacing = state.tc * state.th * m[0];
        if let (Some(pen), Some(Item::Line(line))) = (&mut self.open, self.items.last_mut()) {
            let on_line = line.matrix[..4] == m[..4]
                && (line.matrix[5] - m[5]).abs() <= BASELINE_EM * (state.size * m[3]).abs();
            let gap = (x - pen.written) / em;
            // In the size of the word before, whose settings are still in force.
            let number = ((pen.written - x) / pen.em * 1000.0).round();
            if on_line && (-LINE_BACK_EM..=LINE_GAP_EM).contains(&gap) && number.abs() < 1e6 {
                pen.written -= number / 1000.0 * pen.em;
                let mut added = 0;
                let step = (x - pen.source) / em;
                let joins = if is_space {
                    // Whole TJ units, so rounding is not taken for a distance.
                    (step * 1000.0).round() == 0.0
                } else if pen.after_space {
                    !pen.has_letter && (step * 1000.0).round() == 0.0
                } else {
                    step <= WORD_GAP_EM
                };
                let joins = joins && self.pending.is_empty();
                match line.words.last_mut() {
                    Some(word) if joins && word.style == style => {
                        pen.has_letter |= !is_space;
                        let before = word.text.len();
                        word.push(number as i32, code);
                        added = word.text.len() - before;
                    }
                    _ => {
                        pen.has_letter = !is_space;
                        *self.segments += 1;
                        line.gaps.push(number as i32);
                        let before = std::mem::take(&mut self.pending);
                        line.words.push(Word::new(before, style, code));
                    }
                }
                pen.written += width / 1000.0 * em;
                pen.source = x + width / 1000.0 * em + letter_spacing;
                (pen.em, pen.after_space) = (em, is_space);
                if !self.keep_bytes(added) {
                    return Err(TooMuchWork.into());
                }
                return self.check_segments();
            }
        }
        self.end_line();
        *self.segments += 2;
        self.items.push(Item::Line(Line {
            matrix: m,
            words: vec![Word::new(Vec::new(), style, code)],
            gaps: Vec::new(),
        }));
        let written = x + width / 1000.0 * em;
        self.open = Some(Pen {
            source: written + letter_spacing,
            written,
            em,
            has_letter: !is_space,
            after_space: is_space,
        });
        self.check_segments()
    }

    fn check_segments(&self) -> Result<(), Refusal> {
        let (found, max) = (*self.segments, MAX_REDACTION_SEGMENTS);
        if found > max {
            return Err(SegmentError::TooManySegments { found, max }.into());
        }
        Ok(())
    }

    /// Make room for `bytes` more, or refuse. Words are few enough not to count.
    fn keep_bytes(&mut self, bytes: usize) -> bool {
        match self.room.checked_sub(bytes) {
            Some(room) => *self.room = room,
            None => self.refusal = Some(TooMuchWork.into()),
        }
        self.refusal.is_none()
    }

    fn end_line(&mut self) {
        if self.open.take().is_some() && !self.pending.is_empty() {
            let pending = std::mem::take(&mut self.pending);
            self.items.push(Item::Other(pending));
        }
    }

    /// Keep the operator at `at` as it is, with whatever stands between it and the last
    /// one when that was kept too.
    fn keep(&mut self, at: Range<usize>) {
        match (self.items.last_mut(), self.kept_to) {
            (Some(Item::Other(kept)), Some(end)) => {
                kept.extend_from_slice(&self.content[end..at.end]);
            }
            (Some(Item::Other(kept)), None) => {
                if !kept.last().is_some_and(|&b| is_ws(b)) {
                    kept.push(b'\n');
                }
                kept.extend_from_slice(&self.content[at]);
            }
            _ => self.items.push(Item::Other(self.content[at].to_vec())),
        }
    }
}

// ── Writing ───────────────────────────────────────────────────────────────────

impl Word {
    fn new(before: Vec<u8>, style: Style, code: &[u8]) -> Self {
        let mut word = Self {
            before,
            style,
            text: Vec::new(),
        };
        word.push(0, code);
        word
    }

    /// Add a character code after `kern`. The text is a whole array at any time.
    fn push(&mut self, kern: i32, code: &[u8]) {
        let is_hex = code.len() > 1;
        let (open, close) = if is_hex { (b'<', b'>') } else { (b'(', b')') };
        if self.text.is_empty() {
            self.text.push(open);
        } else if kern == 0 {
            self.text.pop();
        } else {
            self.text.extend_from_slice(format!(" {kern} ").as_bytes());
            self.text.push(open);
        }
        for &byte in code {
            match byte {
                _ if is_hex => self
                    .text
                    .extend_from_slice(format!("{byte:02X}").as_bytes()),
                b'(' | b')' | b'\\' => self.text.extend_from_slice(&[b'\\', byte]),
                0x20..=0x7e => self.text.push(byte),
                _ => self
                    .text
                    .extend_from_slice(format!("\\{byte:03o}").as_bytes()),
            }
        }
        self.text.push(close);
    }
}

/// The settings a line starts from and leaves behind.
fn plain() -> Style {
    Style {
        font: Rc::default(),
        size: 0.0,
        stretch: 1.0,
        rise: 0.0,
        mode: 0,
    }
}

impl Style {
    /// Write what changes from `self` to `next`.
    fn write_change(&self, next: &Self, out: &mut Vec<u8>) {
        if (&self.font, self.size) != (&next.font, next.size) && !next.font.is_empty() {
            out.push(b'/');
            out.extend_from_slice(&next.font);
            out.extend_from_slice(format!(" {} Tf\n", next.size).as_bytes());
        }
        if self.stretch != next.stretch {
            out.extend_from_slice(format!("{} Tz\n", next.stretch * 100.0).as_bytes());
        }
        if self.rise != next.rise {
            out.extend_from_slice(format!("{} Ts\n", next.rise).as_bytes());
        }
        if self.mode != next.mode {
            out.extend_from_slice(format!("{} Tr\n", next.mode).as_bytes());
        }
    }
}

impl Line {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"BT\n");
        let plain = plain();
        let mut style = &plain;
        for (index, word) in self.words.iter().enumerate() {
            if let Some(gap) = index.checked_sub(1).map(|before| self.gaps[before]) {
                out.extend_from_slice(format!("[{gap}] TJ\n").as_bytes());
            }
            out.extend_from_slice(&word.before);
            style.write_change(&word.style, out);
            style = &word.style;
            if index == 0 {
                for value in self.matrix {
                    // Adding zero turns -0 into 0.
                    out.extend_from_slice(format!("{} ", value + 0.0).as_bytes());
                }
                out.extend_from_slice(b"Tm\n");
            }
            out.push(b'[');
            out.extend_from_slice(&word.text);
            out.extend_from_slice(b"] TJ\n");
        }
        style.write_change(&plain, out);
        out.extend_from_slice(b"ET\n");
    }
}

/// The page's content, each line written in its one form.
pub fn write_page(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        match item {
            Item::Line(line) => line.write(&mut out),
            Item::Other(kept) => {
                out.extend_from_slice(kept);
                out.push(b'\n');
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "pdf_textflow_lines_tests.rs"]
mod tests;
