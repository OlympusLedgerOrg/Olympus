// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The lines and words of a PDF page, each line written back in one way, as
//! `docs/rfcs/0000-pdf-text-flow.md` §1 describes. Nothing commits or serves this.
//!
//! A word holds its letters and the kerning inside it. A gap is measured from the end
//! of one word to the start of the next, so a word can change width without another
//! number changing. Its base says whether the source shows a space there that no glyph
//! makes, and its stretch is the rest.
//!
//! **A line goes on across operators that paint nothing.** Most sources write one visual
//! line in pieces, and the start of a piece would give away the width of a hidden word
//! before it. A piece joins the line when the scale, the clip and the graphics state are
//! those the line began with. Tags and color changes then stand between the words, and the
//! line ends with its first color. The other operators follow after the line, in their
//! order, so what comes later finds the state it had. Every other operator, unknown ones
//! included, ends the line, as optional content does: moving one past text could cover or
//! uncover something. Text and what is painted never change places.
//!
//! Some sources keep the font size in the text matrix. A piece whose matrix is the line's
//! times one factor has the same scale: the factor goes into its font size and rise.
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
    font_metrics, metrics_cost, numbers, walk, FontMetrics, Matrix, Operand, PageFonts, StrRef,
    TextState, Walker,
};
use crate::zk::segment::text_copies::TooMuchWork;
use crate::zk::segment::{decode_pdf_name, SegmentError, MAX_INFLATE, MAX_REDACTION_SEGMENTS};

/// A wider gap starts a new line, in em (RFC §1; its unresolved question 1).
const LINE_GAP_EM: f32 = 2.0;
/// A step back of more than this starts a new line, in em. Accents step back by less.
const LINE_BACK_EM: f32 = 1.0;
/// Letters placed further apart than this are separate words, in em. A space is about
/// 0.25 wide and is seldom squeezed below 0.2.
const WORD_GAP_EM: f32 = 0.15;
/// Text this close to a line's height is on it, in em.
const BASELINE_EM: f32 = 0.005;
/// Text raised or lowered by at most this stays on its line, in em of the line's largest
/// font size.
const MAX_RISE_EM: f32 = 0.6;
/// The base of a gap that stands for a space no glyph makes, as a `TJ` number.
const SPACE_BASE: i32 = -278;
/// A gap is that wide only from here on, as a `TJ` number: more than 0.08 em.
const SPACE_FROM: i32 = -80;
/// Most a text matrix may differ from the line's times one factor, per unit of its scale.
const MAX_SKEW: f32 = 1e-5;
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
    /// Tags and color operators between the previous word and this one.
    pub before: Vec<u8>,
    pub style: Style,
    /// The contents of the word's `TJ` array.
    pub text: Vec<u8>,
}

/// The way from the end of a word to the start of the next, in `TJ` numbers of the size of
/// the word before it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Gap {
    /// `-278` where the source shows a space that no glyph makes, else `0`.
    pub base: i32,
    /// The rest.
    pub stretch: i32,
}

impl Gap {
    /// `has_space`: a word has a space glyph at the gap.
    fn new(number: i32, has_space: bool) -> Self {
        let base = if number < SPACE_FROM && !has_space {
            SPACE_BASE
        } else {
            0
        };
        Self {
            base,
            stretch: number - base,
        }
    }
}

#[derive(Debug)]
pub struct Line {
    /// The text matrix: scale and slant, then the start `x` and the baseline `y`.
    pub matrix: [f32; 6],
    pub words: Vec<Word>,
    /// After each word but the last.
    pub gaps: Vec<Gap>,
    /// The operators that bring back the color the line began with.
    pub after: Vec<u8>,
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

// ── Graphics state ────────────────────────────────────────────────────────────

/// Names a part of the graphics state by what it was made from, so that states are compared
/// without keeping or reading it again.
type Id = u128;

/// A color, as the operators that set it.
#[derive(Clone, Copy)]
struct Color<'r> {
    /// `cs`, or an operator that sets a color space and a color at once.
    space: &'r [u8],
    /// `sc` or `scn`, when one followed.
    value: &'r [u8],
    id: Id,
}

impl<'r> Color<'r> {
    fn new(space: &'r [u8], value: &'r [u8]) -> Self {
        let id = id_of(&[space, value], &[]);
        Self { space, value, id }
    }

    /// The operators that change the fill and stroke color `from` one pair `to` another.
    fn change(from: [Self; 2], to: [Self; 2]) -> Vec<u8> {
        let mut out = Vec::new();
        for (from, to) in from.iter().zip(to) {
            for operator in [to.space, to.value] {
                if from.id != to.id && !operator.is_empty() {
                    out.extend_from_slice(operator);
                    out.push(b'\n');
                }
            }
        }
        out
    }
}

/// A `gs`, `w` or other setting in force, as the operator that made it.
#[derive(Clone, Copy)]
struct Setting<'r> {
    operator: &'r [u8],
    text: Id,
    /// With the CTM where that matters.
    id: Id,
}

/// The graphics state besides the CTM and the text settings, which `q` saves.
#[derive(Clone)]
struct Graphics<'r> {
    /// Fill and stroke.
    colors: [Color<'r>; 2],
    /// All clipping paths so far, and the last one.
    clip: Id,
    last_clip: Id,
    /// In the order they were made. A `gs` can set what another one or a `w` set before.
    settings: Rc<[Setting<'r>]>,
    settings_id: Id,
}

impl Graphics<'_> {
    fn new() -> Self {
        let none = id_of(&[], &[]);
        Self {
            colors: [Color::new(b"0 g", b""), Color::new(b"0 G", b"")],
            clip: none,
            last_clip: none,
            settings: Rc::default(),
            settings_id: none,
        }
    }
}

/// Names `parts` and the CTM they were used under. Only compared, and only on one page.
fn id_of(parts: &[&[u8]], ctm: &[f32]) -> Id {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    for value in ctm {
        hasher.update(&value.to_le_bytes());
    }
    let mut id = [0; 16];
    hasher.finalize_xof().fill(&mut id);
    Id::from_le_bytes(id)
}

/// What `q` saves besides the CTM: the text settings, the font, the rendering mode and the
/// rest.
type Saved<'r> = ([f32; 6], Rc<[u8]>, u8, Graphics<'r>);

/// The path under construction.
struct Path {
    start: usize,
    /// Only path operators so far. Viewers disagree about what others do to a path.
    is_plain: bool,
    /// `W` or `W*` makes it a clipping path.
    clips: bool,
}

/// Operators that paint nothing, read while a line is open. They follow after the line.
#[derive(Default)]
struct Held {
    bytes: Vec<u8>,
    /// Where the tags since the line's last word are.
    tags: Vec<Range<usize>>,
}

impl Held {
    /// Take the tags out, to stand between two words.
    fn take_tags(&mut self) -> Vec<u8> {
        let mut taken = Vec::new();
        let Some(first) = self.tags.first().map(|tag| tag.start) else {
            return taken;
        };
        let rest = self.bytes.split_off(first);
        let mut at = 0;
        for tag in self.tags.drain(..) {
            let (start, end) = (tag.start - first, tag.end - first);
            self.bytes.extend_from_slice(&rest[at..start]);
            taken.extend_from_slice(&rest[start..end]);
            at = end;
        }
        self.bytes.extend_from_slice(&rest[at..]);
        taken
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
    open: Option<Pen<'r>>,
    held: Held,
    /// The end of the last operator, when it was kept as it was.
    kept_to: Option<usize>,
    font: Rc<[u8]>,
    face: Option<Rc<Face>>,
    mode: u8,
    graphics: Graphics<'r>,
    path: Option<Path>,
    /// The tags that are open, and whether each is optional content.
    tags: Vec<bool>,
    saved: Vec<Saved<'r>>,
    refusal: Option<Refusal>,
}

/// The pen at the end of the open line, on the line's own axis.
struct Pen<'r> {
    /// What the line began with.
    ctm: Matrix,
    graphics: Graphics<'r>,
    /// Those of the last word.
    colors: [Color<'r>; 2],
    /// The largest font size so far.
    size: f32,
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

impl Pen<'_> {
    /// How far the CTM has moved since the line began, in the line's units. `None` when its
    /// scale changed.
    fn moved(&self, ctm: Matrix) -> Option<(f32, f32)> {
        if self.ctm == ctm {
            return Some((0.0, 0.0));
        }
        let [a, _, c, d, e, f] = self.ctm;
        let y = (ctm[5] - f) / d;
        (self.ctm[..4] == ctm[..4]).then_some(((ctm[4] - e - c * y) / a, y))
    }
}

/// How many times larger text is under `matrix` than under the line's, when that is all the
/// two differ in besides the place.
fn growth(line: Matrix, matrix: Matrix) -> Option<f32> {
    let factor = matrix[0] / line[0];
    let is_same =
        (0..4).all(|i| (matrix[i] - factor * line[i]).abs() <= MAX_SKEW * matrix[0].abs());
    (factor > 0.0 && is_same).then_some(factor)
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
        held: Held::default(),
        kept_to: None,
        font: Rc::default(),
        face: None,
        mode: 0,
        graphics: Graphics::new(),
        path: None,
        tags: Vec::new(),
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
            _ => {
                let paints_nothing = match self.follow(op, ops, &at, state) {
                    Ok(paints_nothing) => paints_nothing,
                    Err(refusal) => {
                        self.refusal = Some(refusal.into());
                        return false;
                    }
                };
                if self.open.is_none() || !paints_nothing {
                    self.end_line();
                    let from = self.kept_to.unwrap_or(at.start);
                    if !self.keep_bytes(size_of::<Item>() + at.end - from) {
                        return false;
                    }
                    self.keep(at.clone());
                    self.kept_to = Some(at.end);
                    return true;
                }
                if !self.keep_bytes(at.len()) {
                    return false;
                }
                let start = self.held.bytes.len();
                self.held.bytes.extend_from_slice(&self.content[at]);
                self.held.bytes.push(b'\n');
                if matches!(op, b"BDC" | b"BMC" | b"EMC" | b"MP" | b"DP") {
                    self.held.tags.push(start..self.held.bytes.len());
                }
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

impl<'r> Reader<'r, '_, '_> {
    /// Keep the graphics state up to date with an operator that is not text. Returns whether
    /// it paints nothing and may follow after the open line.
    fn follow(
        &mut self,
        op: &[u8],
        ops: &[Operand],
        at: &Range<usize>,
        state: &mut TextState<'_>,
    ) -> Result<bool, TooMuchWork> {
        let content = self.content;
        let text = &content[at.clone()];
        let work = &mut self.fonts.table.work;
        match op {
            b"m" | b"l" | b"c" | b"v" | b"y" | b"h" | b"re" | b"W" | b"W*" => {
                let clips = op[0] == b'W';
                let path = self.path.get_or_insert(Path {
                    start: at.start,
                    is_plain: !clips,
                    clips,
                });
                path.clips |= clips;
                return Ok(true);
            }
            b"n" | b"f" | b"F" | b"f*" | b"S" | b"s" | b"B" | b"B*" | b"b" | b"b*" => {
                if let Some(path) = self.path.take().filter(|path| path.clips) {
                    let made_by = &content[path.start..at.end];
                    // One that is not plain equals no other.
                    let place = if path.is_plain { 0 } else { 1 + path.start };
                    let last = id_of(&[made_by, &place.to_le_bytes()], &state.ctm);
                    if last != self.graphics.last_clip {
                        let before = self.graphics.clip.to_le_bytes();
                        self.graphics.clip = id_of(&[&before, &last.to_le_bytes()], &[]);
                        self.graphics.last_clip = last;
                    }
                }
                return Ok(op == b"n");
            }
            _ => {}
        }
        if let Some(path) = &mut self.path {
            path.is_plain = false;
        }
        match op {
            b"q" => {
                if self.saved.len() == MAX_SAVED {
                    return Err(TooMuchWork);
                }
                let settings = state.settings().map(|setting| *setting);
                let graphics = self.graphics.clone();
                self.saved
                    .push((settings, self.font.clone(), self.mode, graphics));
            }
            b"Q" => match self.saved.pop() {
                Some((settings, font, mode, graphics)) => {
                    for (setting, saved) in state.settings().into_iter().zip(settings) {
                        *setting = saved;
                    }
                    (self.font, self.mode, self.face) = (font, mode, None);
                    self.graphics = graphics;
                }
                // Viewers ignore it, but the walk is about to take back a CTM.
                None => state.ctm_stack.push(state.ctm),
            },
            b"cm" => {}
            b"g" | b"rg" | b"k" | b"cs" | b"sc" | b"scn" | b"G" | b"RG" | b"K" | b"CS" | b"SC"
            | b"SCN" => {
                let color = &mut self.graphics.colors[usize::from(op[0].is_ascii_uppercase())];
                let (space, value) = match op[0] {
                    b's' | b'S' => (color.space, text),
                    _ => (text, &content[..0]),
                };
                // Many values can follow one long color space.
                work.charge((space.len() + value.len()) / BYTES_PER_STEP)?;
                *color = Color::new(space, value);
            }
            b"gs" | b"ri" | b"i" | b"w" | b"J" | b"j" | b"M" | b"d" => {
                let before = &self.graphics.settings;
                work.charge(before.len())?;
                let text = id_of(&[text], &[]);
                let setting = Setting {
                    operator: &content[at.end - op.len()..at.end],
                    text,
                    // A soft mask is placed by the CTM.
                    id: match op {
                        b"gs" => id_of(&[&text.to_le_bytes()], &state.ctm),
                        _ => text,
                    },
                };
                let is_replaced =
                    |old: &Setting| old.operator == op && (op != b"gs" || old.text == text);
                let kept = before.iter().filter(|old| !is_replaced(old)).copied();
                let settings: Rc<[Setting]> = kept.chain([setting]).collect();
                let ids: Vec<u8> = settings.iter().flat_map(|s| s.id.to_le_bytes()).collect();
                self.graphics.settings_id = id_of(&[&ids], &[]);
                self.graphics.settings = settings;
            }
            b"BMC" | b"BDC" | b"MP" | b"DP" => {
                // A name that cannot be decoded might be read as `/OC`.
                let is_optional = ops.iter().any(|o| match o {
                    Operand::Name(name) => decode_pdf_name(name).is_none_or(|name| name == b"OC"),
                    _ => false,
                });
                if op[0] == b'B' {
                    self.tags.push(is_optional);
                }
                return Ok(!is_optional);
            }
            // One that nothing opened might close anything.
            b"EMC" => return Ok(self.tags.pop() == Some(false)),
            _ => return Ok(false),
        }
        Ok(true)
    }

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
        let mut style = Style {
            font: Rc::clone(&self.font),
            size: state.size,
            stretch: state.th,
            rise: state.ts,
            mode: self.mode,
        };
        let letter_spacing = state.tc * state.th * m[0];
        if let (Some(pen), Some(Item::Line(line))) = (&mut self.open, self.items.last_mut()) {
            let grown = growth(line.matrix, m);
            let same = grown.is_some()
                && pen.graphics.clip == self.graphics.clip
                && pen.graphics.settings_id == self.graphics.settings_id
                // Moving part of a path past this text could change what the path is.
                && (self.path.is_none() || self.held.bytes.is_empty());
            let moved = pen.moved(state.ctm).filter(|_| same);
            let (right, up) = moved.unwrap_or_default();
            // From here on in the line's scale.
            let grown = grown.unwrap_or(1.0);
            let (scale, slant) = (line.matrix[3], line.matrix[2]);
            let size = state.size * grown;
            let mut rise = m[5] + up - line.matrix[5];
            if rise.abs() <= BASELINE_EM * (size * scale).abs() {
                rise = 0.0;
            } else {
                rise /= scale;
            }
            let largest = pen.size.max(size.abs());
            let on_line = moved.is_some() && rise.abs() <= MAX_RISE_EM * largest;
            // A rise follows the slant of the text.
            let x = x + right - rise * slant;
            let gap = (x - pen.written) / em;
            // In the size of the word before, whose settings are still in force.
            let number = ((pen.written - x) / pen.em * 1000.0).round();
            if on_line && (-LINE_BACK_EM..=LINE_GAP_EM).contains(&gap) && number.abs() < 1e6 {
                pen.written -= number / 1000.0 * pen.em;
                let added;
                let step = (x - pen.source) / em;
                let joins = if is_space {
                    // Whole TJ units, so rounding is not taken for a distance.
                    (step * 1000.0).round() == 0.0
                } else if pen.after_space {
                    !pen.has_letter && (step * 1000.0).round() == 0.0
                } else {
                    step <= WORD_GAP_EM
                };
                let recolor = Color::change(pen.colors, self.graphics.colors);
                let joins = joins && self.held.tags.is_empty() && recolor.is_empty();
                style.size = size;
                style.rise = style.rise * grown + rise;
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
                        let has_space = is_space || pen.after_space;
                        line.gaps.push(Gap::new(number as i32, has_space));
                        let mut before = self.held.take_tags();
                        before.extend_from_slice(&recolor);
                        added = recolor.len();
                        pen.colors = self.graphics.colors;
                        line.words.push(Word::new(before, style, code));
                    }
                }
                pen.written += width / 1000.0 * em;
                pen.source = x + width / 1000.0 * em + letter_spacing;
                (pen.em, pen.size, pen.after_space) = (em, largest, is_space);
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
            after: Vec::new(),
        }));
        let written = x + width / 1000.0 * em;
        self.open = Some(Pen {
            ctm: state.ctm,
            graphics: self.graphics.clone(),
            colors: self.graphics.colors,
            size: state.size.abs(),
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

    /// Bring back the color the open line began with, and let the held operators follow.
    fn end_line(&mut self) {
        let Some(pen) = self.open.take() else {
            return;
        };
        let after = Color::change(pen.colors, pen.graphics.colors);
        // Sets the refusal.
        self.keep_bytes(after.len());
        if let Some(Item::Line(line)) = self.items.last_mut() {
            line.after = after;
        }
        let mut held = std::mem::take(&mut self.held).bytes;
        // Each ends with a line break, and the writer adds one.
        if held.pop().is_some() {
            self.items.push(Item::Other(held));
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
                out.extend_from_slice(format!("[{} {}] TJ\n", gap.base, gap.stretch).as_bytes());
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
        out.extend_from_slice(&self.after);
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
