// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0029 B-3 (backend half): **where each committed word paints on its page**.
//!
//! The producer preview renders a page and lets the operator click a word. The
//! rectangle for that click must come from here, not from the renderer: pdf.js
//! splits and joins runs by its own rules, so mapping its text order onto the
//! committed word ids in JS would silently hide the wrong word when the two
//! orders diverge. This module walks the *same* content streams with the *same*
//! word ranges the segmenter committed, and reports `segment_id` next to a rect.
//!
//! **Presentation only.** Rectangles are recomputed on demand from the uploaded
//! bytes, never persisted, never part of the commitment (ADR-0029 §A). A wrong
//! box misleads a human; it cannot change what is cut — the redact path
//! re-validates every id against the live manifest.
//!
//! **Byte-level only** — no renderer, like [`super::pdf_placement`]. The walk
//! interprets just enough of the text model to place a word: the text state
//! (`Tf`, `Tm`, `Td`, `TD`, `T*`, `TL`, `Tc`, `Tw`, `Tz`, `Ts`), the show
//! operators (`Tj`, `TJ`, `'`, `"`), and glyph advances from the font's own
//! `/Widths` table.
//!
//! **Widths come from the font itself, for every family the metrics resolve
//! for**: simple fonts (`/Widths` + `/FirstChar`, or the standard-14 metrics a
//! producer may leave `/Widths` off, which the PDF spec defines), Type3
//! (`/Widths` scaled by `/FontMatrix`), and composite Type0/CID fonts (`/W` +
//! `/DW`, with codes read through the `/Encoding` — `Identity-H`, a
//! UCS-2/UTF-16 predefined CMap, or an embedded CMap stream).
//!
//! **The standard-14 tables are keyed by StandardEncoding**, so a font that
//! does not follow a standard encoding gets no standard widths: a
//! `/Differences` list (anywhere in its `/Encoding`), an encoding name this
//! module does not model (`MacExpertEncoding`, a producer's own), or an
//! embedded font program with no `/Encoding` to override its built-in one. The
//! refusal is per font, not per code. `Symbol` and `ZapfDingbats` are not
//! tabled at all, because their glyphs are not text.
//!
//! **Fail-soft, never guess.** A non-standard simple font with no `/Widths`,
//! vertical writing, a legacy variable-length CJK CMap, an unsupported subtype,
//! or a glyph code with no width yields **no box** for the
//! affected words; they are counted in [`PageWordBoxes::omitted`] and stay
//! selectable from the word list. Once a width is missing the pen position is
//! unknown, so boxes are suppressed until the next absolute positioning
//! operator rather than emitted at a guessed x.
//!
//! Coordinates are ADR-0037 normalized page space via [`PageFrame`]: origin at
//! the bottom-left of the **displayed** page, `/Rotate` applied, clipped.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use serde::Serialize;

use crate::zk::pdf_describe::resolve_pages;
use crate::zk::pdf_page_objects::{page_frames, PageFrame};
use crate::zk::pdf_placement::{FontDicts, Placement};
use crate::zk::pdf_syntax::{
    balanced_dict, decoded_stream, dict_region, find, int_after, is_delim, is_ws, name_after,
    reals_after, refs_after, skip_ws, value_after,
};
use crate::zk::segment::pdf_textrun::{content_objects, word_group_text, ContentObj, WordKind};
use crate::zk::segment::pdf_xref::logical_objects;
use crate::zk::segment::{SegmentError, MAX_INFLATE};

/// One committed word's click target, in normalized page space.
///
/// Serialised as-is by `POST /redaction/page-words`, the same way
/// [`crate::zk::pdf_page_objects::PageObject`] is by `/redaction/page-objects`:
/// one shape, so the wire fields cannot drift from the engine's.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WordBox {
    /// Committed `segment_id` for this word.
    pub(crate) segment_id: u32,
    /// Decoded text, `None` when the bytes are not printable text (same rule as
    /// `describe`).
    pub(crate) text: Option<String>,
    /// Distance from the left edge of the normalized page.
    pub(crate) x: f32,
    /// Distance from the **bottom** edge of the normalized page.
    pub(crate) y: f32,
    pub(crate) w: f32,
    pub(crate) h: f32,
}

/// Every word box on one page.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PageWordBoxes {
    /// Zero-based page index, echoed (ADR-0037 spelling).
    pub(crate) page_num: u32,
    /// Normalized page width (post-`/Rotate`).
    pub(crate) page_width: f32,
    /// Normalized page height (post-`/Rotate`).
    pub(crate) page_height: f32,
    /// Rotation applied to reach this frame, one of `0 | 90 | 180 | 270`.
    pub(crate) rotation: u32,
    /// Boxes in `segment_id` order.
    pub(crate) words: Vec<WordBox>,
    /// Words committed to this page whose geometry could not be resolved. They
    /// are deliberately not drawn: a missing box costs a nicety, a wrong one
    /// misleads about what is hidden.
    pub(crate) omitted: usize,
}

/// Word boxes for one page, or `None` when the page (or its `/MediaBox`) does
/// not resolve.
pub(crate) fn page_word_boxes(
    bytes: &[u8],
    page_num: u32,
) -> Result<Option<PageWordBoxes>, SegmentError> {
    let bodies = logical_objects(bytes)?;
    // One cumulative inflate budget, exactly as `extract`/`describe_segments`
    // spend it — so the content set here is the set they would see.
    let mut remaining = MAX_INFLATE;
    let objs = content_objects(&bodies, &mut remaining);
    Ok(PageWalk::new(&bodies, &objs).words(page_num))
}

/// A parsed document, ready to place the words of any of its pages.
pub(crate) struct PageWalk<'a> {
    /// Zero-based page → its word-bearing content objects, each with the id of its
    /// first word.
    contents: BTreeMap<u32, Vec<(&'a ContentObj, u32)>>,
    dicts: BTreeMap<u32, &'a [u8]>,
    /// Zero-based page → its frame.
    frames: BTreeMap<u32, PageFrame>,
    /// 1-based page → its page object, whose `/Resources` name the fonts the
    /// content streams use.
    page_ids: BTreeMap<u32, u32>,
    /// Pages mostly share their fonts, so each font and each `/Font` dictionary (by its
    /// place in the document) is read once.
    font_dicts: FontDicts<'a>,
    metrics: HashMap<u32, Option<Rc<FontMetrics>>>,
    fonts: HashMap<*const u8, Rc<PageFonts>>,
}

/// The font resources visible to one page, keyed by resource name (`F1` …).
pub(crate) type PageFonts = HashMap<Vec<u8>, Rc<FontMetrics>>;

impl<'a> PageWalk<'a> {
    /// `objs` are the word-bearing content objects of `bodies`.
    pub(crate) fn new(bodies: &'a BTreeMap<u32, (u16, Vec<u8>)>, objs: &'a [ContentObj]) -> Self {
        let dicts: BTreeMap<u32, &[u8]> = bodies
            .iter()
            .map(|(&id, (_generation, body))| (id, dict_region(body.as_slice())))
            .collect();
        let page_of = resolve_pages(&dicts);
        let frames = page_frames(&dicts, &page_of);
        let mut page_ids = BTreeMap::new();
        for (&id, dict) in &dicts {
            if name_after(dict, b"/Type").as_deref() == Some("Page") {
                if let Some(&page) = page_of.get(&id) {
                    page_ids.entry(page).or_insert(id);
                }
            }
        }
        // Word ids are positional: assign them in exactly the order
        // `pdf_textrun::describe_segments` does (content object, then stream order),
        // and count the objects no page shows too.
        let mut contents: BTreeMap<u32, Vec<(&ContentObj, u32)>> = BTreeMap::new();
        let mut next_id = 0u32;
        for co in objs {
            if let Some(page) = page_of.get(&co.obj_id).and_then(|p| p.checked_sub(1)) {
                contents.entry(page).or_default().push((co, next_id));
            }
            next_id += co.words.len() as u32;
        }
        Self {
            contents,
            dicts,
            frames,
            page_ids,
            font_dicts: FontDicts::default(),
            metrics: HashMap::new(),
            fonts: HashMap::new(),
        }
    }

    fn page_fonts(&mut self, page_id: u32) -> Rc<PageFonts> {
        let Some(font_dict) = self.font_dicts.of_page(page_id, &self.dicts) else {
            return Rc::default();
        };
        if let Some(fonts) = self.fonts.get(&font_dict.as_ptr()) {
            return Rc::clone(fonts);
        }
        let mut out = PageFonts::new();
        for (name, id) in name_refs(font_dict) {
            let dicts = &self.dicts;
            let metrics = self.metrics.entry(id).or_insert_with(|| {
                dicts
                    .get(&id)
                    .and_then(|dict| font_metrics(dict, dicts))
                    .map(Rc::new)
            });
            if let Some(metrics) = metrics {
                out.insert(name, Rc::clone(metrics));
            }
        }
        let out = Rc::new(out);
        self.fonts.insert(font_dict.as_ptr(), Rc::clone(&out));
        out
    }

    /// The zero-based pages that show a word in `ids`.
    pub(crate) fn pages_of(&self, ids: &HashSet<u32>) -> BTreeSet<u32> {
        self.contents
            .iter()
            .filter(|(_, objs)| {
                objs.iter().any(|(co, base)| {
                    (*base..base + co.words.len() as u32).any(|id| ids.contains(&id))
                })
            })
            .map(|(&page, _)| page)
            .collect()
    }

    /// Word boxes for one page, or `None` when the page (or its `/MediaBox`) does
    /// not resolve.
    pub(crate) fn words(&mut self, page_num: u32) -> Option<PageWordBoxes> {
        let frame = self.frames.get(&page_num).copied()?;
        let fonts = match self.page_ids.get(&(page_num + 1)) {
            Some(&id) => self.page_fonts(id),
            None => Rc::default(),
        };

        let (page_width, page_height) = frame.normalized_size();
        let mut out = PageWordBoxes {
            page_num,
            page_width,
            page_height,
            rotation: frame.rotation,
            words: Vec::new(),
            omitted: 0,
        };

        // A joined TJ word is one id, but every piece start maps to it so the walk can
        // place the whole word.
        for &(co, base) in self.contents.get(&page_num).into_iter().flatten() {
            let mut word_at: HashMap<usize, (usize, u32)> = HashMap::new();
            for (word_index, group) in co.pieces.iter().enumerate() {
                let id = base + word_index as u32;
                for &(s, e, _) in group {
                    word_at.insert(s, (e, id));
                }
            }

            let mut boxes: Vec<(u32, (f32, f32, f32, f32))> = Vec::new();
            let mut state = TextState::new(&fonts);
            let mut walker = Boxes {
                content: &co.content,
                word_at: &word_at,
                frame: &frame,
                page: page_num + 1,
                out: &mut boxes,
            };
            // Words after a point the walk cannot pass get no box.
            walk(&co.content, &mut state, &mut walker);
            let mut placed: HashMap<u32, Vec<(f32, f32, f32, f32)>> = HashMap::new();
            for (id, rect) in boxes {
                placed.entry(id).or_default().push(rect);
            }

            for (word_index, group) in co.pieces.iter().enumerate() {
                let id = base + word_index as u32;
                let Some(rects) = placed.remove(&id) else {
                    out.omitted += 1;
                    continue;
                };
                // A joined word needs a box for every piece. One missing width
                // would otherwise produce a half-word box that misleads the click.
                if rects.len() != group.len() {
                    out.omitted += 1;
                    continue;
                }
                let mut left = f32::INFINITY;
                let mut bottom = f32::INFINITY;
                let mut right = f32::NEG_INFINITY;
                let mut top = f32::NEG_INFINITY;
                for (x, y, w, h) in rects {
                    left = left.min(x);
                    bottom = bottom.min(y);
                    right = right.max(x + w);
                    top = top.max(y + h);
                }
                out.words.push(WordBox {
                    segment_id: id,
                    text: word_group_text(&co.content, group),
                    x: left,
                    y: bottom,
                    w: right - left,
                    h: top - bottom,
                });
            }
        }

        // Keep the listing in committed segment-id order.
        out.words.sort_by_key(|w| w.segment_id);

        // `describe_segments` emits words for every content object, including the
        // ones no page resolves; `new` still counts those ids so the ids here line
        // up. Nothing else to do with them — this listing is per page.
        Some(out)
    }
}

// ── Fonts ─────────────────────────────────────────────────────────────────────

/// Ceiling on expanded width entries per font. CIDs are 16-bit by
/// specification, so this cannot truncate a valid font; it stops a malformed
/// range like `0 4294967295 500` from allocating without bound.
const MAX_CID_WIDTHS: usize = 1 << 16;

/// Inflation cap for one embedded CMap stream. Real CMaps are tens of KiB; the
/// cap only stops a decompression bomb.
const CMAP_INFLATE_CAP: u64 = 256 * 1024;

/// First code in the standard-14 width tables, which cover `32..=126` — the
/// range where the standard encodings agree on the glyph, save codes 39 and 96.
const STANDARD_FIRST: i32 = 32;

/// Adobe's standard-14 text-font widths, codes 32..=126, in 1/1000 text-space
/// units, from the Adobe Core14 AFM metrics (Apache PDFBox copy).
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 222, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 222, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
/// `Helvetica-Bold` and `Helvetica-BoldOblique`.
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 278, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 278, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];
const TIMES_ROMAN: [u16; 95] = [
    250, 333, 408, 500, 500, 833, 778, 333, 333, 333, 500, 564, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 278, 278, 564, 564, 564, 444, 921, 722, 667, 667, 722, 611,
    556, 722, 722, 333, 389, 722, 611, 889, 722, 722, 556, 722, 667, 556, 611, 722, 722, 944, 722,
    722, 611, 333, 278, 333, 469, 500, 333, 444, 500, 444, 500, 444, 333, 500, 500, 278, 278, 500,
    278, 778, 500, 500, 500, 500, 333, 389, 278, 500, 500, 722, 500, 500, 444, 480, 200, 480, 541,
];
const TIMES_BOLD: [u16; 95] = [
    250, 333, 555, 500, 500, 1000, 833, 333, 333, 333, 500, 570, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 333, 333, 570, 570, 570, 500, 930, 722, 667, 722, 722, 667,
    611, 778, 778, 389, 500, 778, 667, 944, 722, 778, 611, 778, 722, 556, 667, 722, 722, 1000, 722,
    722, 667, 333, 278, 333, 581, 500, 333, 500, 556, 444, 556, 444, 333, 500, 556, 278, 333, 556,
    278, 833, 556, 500, 556, 556, 444, 389, 333, 556, 500, 722, 500, 500, 444, 394, 220, 394, 520,
];
const TIMES_ITALIC: [u16; 95] = [
    250, 333, 420, 500, 500, 833, 778, 333, 333, 333, 500, 675, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 333, 333, 675, 675, 675, 500, 920, 611, 611, 667, 722, 611,
    611, 722, 722, 333, 444, 667, 556, 833, 667, 722, 611, 722, 611, 500, 556, 722, 611, 833, 611,
    556, 556, 389, 278, 389, 422, 500, 333, 500, 500, 444, 500, 444, 278, 500, 500, 278, 278, 444,
    278, 722, 500, 500, 500, 500, 389, 389, 278, 500, 444, 667, 444, 444, 389, 400, 275, 400, 541,
];
const TIMES_BOLD_ITALIC: [u16; 95] = [
    250, 389, 555, 500, 500, 833, 778, 333, 333, 333, 500, 570, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 333, 333, 570, 570, 570, 500, 832, 667, 667, 667, 722, 667,
    667, 722, 778, 389, 500, 667, 611, 889, 722, 722, 611, 722, 667, 556, 611, 722, 667, 889, 667,
    611, 611, 333, 278, 333, 570, 500, 333, 500, 500, 444, 500, 444, 333, 500, 556, 278, 278, 500,
    278, 778, 556, 500, 500, 500, 389, 389, 278, 556, 444, 667, 500, 444, 389, 348, 220, 348, 570,
];
/// Courier is monospaced: every glyph advances 600/1000.
const COURIER: [u16; 95] = [600; 95];

/// How one font's character codes turn into widths, in 1/1000 text-space units.
enum Widths {
    /// Simple font: one-byte codes, `/Widths` indexed from `/FirstChar`.
    Simple { first: i32, widths: Vec<f32> },
    /// Simple font with no `/Widths`: a standard-14 table for `32..=126`.
    Standard {
        table: &'static [u16; 95],
        /// Codes 39 and 96 are a different glyph under `/WinAnsiEncoding` and
        /// `/MacRomanEncoding`, so they yield no width rather than the other
        /// encoding's width.
        quoted_codes_differ: bool,
    },
    /// Type3: one-byte codes; `/Widths` are glyph-space units, scaled to text
    /// space by the font matrix's `a` component.
    Type3 {
        first: i32,
        widths: Vec<f32>,
        scale: f32,
    },
    /// Type0/CID: `code_bytes`-byte codes mapped to CIDs, widths from `/W`
    /// with `/DW` as the fallback.
    Composite {
        dw: f32,
        w: BTreeMap<u32, f32>,
        cids: CidMap,
    },
}

/// Code → CID mapping for a composite font.
enum CidMap {
    /// `Identity-H`: the code *is* the CID.
    Identity,
    /// Embedded CMap: `(code_lo, code_hi, cid_lo)` runs.
    Ranges(Vec<(u32, u32, u32)>),
}

impl CidMap {
    fn cid(&self, code: u32) -> Option<u32> {
        match self {
            CidMap::Identity => Some(code),
            CidMap::Ranges(ranges) => ranges.iter().find_map(|&(lo, hi, cid_lo)| {
                (lo..=hi)
                    .contains(&code)
                    .then(|| cid_lo.saturating_add(code - lo))
            }),
        }
    }
}

/// The metrics one font needs to advance a glyph.
pub(crate) struct FontMetrics {
    /// Bytes per character code: one for simple and Type3 fonts, more for a
    /// composite font.
    pub(crate) code_bytes: usize,
    /// Multiplier for the box height, which is the font size for a normal
    /// 1/1000 matrix and larger for a Type3 font with another `/FontMatrix`.
    height: f32,
    widths: Widths,
}

impl FontMetrics {
    /// Width in 1/1000 text-space units, or `None` when the code is outside the
    /// font's table — the caller treats that as an unresolvable position, never
    /// as zero width.
    pub(crate) fn width(&self, code: u32) -> Option<f32> {
        let raw = match &self.widths {
            Widths::Simple { first, widths } => indexed_width(*first, widths, code)?,
            Widths::Standard {
                table,
                quoted_codes_differ,
            } => {
                if *quoted_codes_differ && matches!(code, 39 | 96) {
                    return None;
                }
                let idx = usize::try_from(i64::from(code) - i64::from(STANDARD_FIRST)).ok()?;
                f32::from(*table.get(idx)?)
            }
            Widths::Type3 {
                first,
                widths,
                scale,
            } => indexed_width(*first, widths, code)? * scale * 1000.0,
            Widths::Composite { dw, w, cids } => {
                let cid = cids.cid(code)?;
                w.get(&cid).copied().unwrap_or(*dw)
            }
        };
        (raw.is_finite() && raw >= 0.0).then_some(raw)
    }
}

/// What reading [`font_metrics`] costs: the bytes it goes through before it starts, and
/// the widths it keeps, which a short `/W` range can make far more.
#[cfg(feature = "textflow-segmenter")]
pub(crate) fn metrics_cost(
    dict: &[u8],
    dicts: &BTreeMap<u32, &[u8]>,
    metrics: Option<&FontMetrics>,
) -> usize {
    if let Some(metrics) = metrics {
        return match &metrics.widths {
            Widths::Composite { w, .. } => w.len(),
            _ => 0,
        };
    }
    let descendant = descendant_dict(dict, dicts).unwrap_or_default();
    [b"/Widths".as_slice(), b"/Encoding", b"/FontDescriptor"]
        .iter()
        .map(|key| referenced(dict, dicts, key).len())
        .sum::<usize>()
        + descendant.len()
        + referenced(descendant, dicts, b"/W").len()
}

/// `/Widths` lookup for a one-byte code.
fn indexed_width(first: i32, widths: &[f32], code: u32) -> Option<f32> {
    let idx = i64::from(code) - i64::from(first);
    if idx < 0 {
        return None;
    }
    widths.get(idx as usize).copied()
}

/// Metrics for one font object, or `None` when its widths cannot be resolved.
/// `None` means "no boxes for this font", never a guessed advance.
pub(crate) fn font_metrics(dict: &[u8], dicts: &BTreeMap<u32, &[u8]>) -> Option<FontMetrics> {
    match name_after(dict, b"/Subtype")?.as_str() {
        "Type1" | "TrueType" | "MMType1" => {
            let mut widths = array_after(dict, b"/Widths", dicts).map_or_else(Vec::new, reals);
            if widths.is_empty() {
                // The spec lets a producer leave `/Widths` off a standard-14
                // font, whose metrics are defined rather than guessed at.
                return Some(FontMetrics {
                    code_bytes: 1,
                    height: 1.0,
                    widths: standard_widths(dict, dicts)?,
                });
            }
            let first = i32::try_from(int_after(dict, b"/FirstChar")?).ok()?;
            // Simple-font codes are one byte; entries beyond 255 are unused.
            widths.truncate(256);
            Some(FontMetrics {
                code_bytes: 1,
                height: 1.0,
                widths: Widths::Simple { first, widths },
            })
        }
        // Type3 widths are in glyph space, so they need `/FontMatrix`. The
        // default matrix is the usual 1/1000; a zero or negative `a` would make
        // every advance zero or mirrored, which is not something to guess at.
        "Type3" => {
            let first = i32::try_from(int_after(dict, b"/FirstChar")?).ok()?;
            let mut widths = array_after(dict, b"/Widths", dicts).map_or_else(Vec::new, reals);
            if widths.is_empty() {
                return None;
            }
            widths.truncate(256);
            let matrix = reals_after(dict, b"/FontMatrix");
            let scale = if matrix.len() >= 6 { matrix[0] } else { 0.001 };
            if !scale.is_finite() || scale <= 0.0 {
                return None;
            }
            Some(FontMetrics {
                code_bytes: 1,
                height: scale * 1000.0,
                widths: Widths::Type3 {
                    first,
                    widths,
                    scale,
                },
            })
        }
        "Type0" => type0_metrics(dict, dicts),
        _ => None,
    }
}

/// The object `key` points at, or `dict` itself when its value is inline or
/// absent, so one search covers both shapes.
pub(crate) fn referenced<'a>(
    dict: &'a [u8],
    dicts: &BTreeMap<u32, &'a [u8]>,
    key: &[u8],
) -> &'a [u8] {
    refs_after(dict, key)
        .first()
        .and_then(|id| dicts.get(id).copied())
        .unwrap_or(dict)
}

/// The array that is `key`'s value, from its `[` on, in the dictionary itself or in an
/// object of its own.
fn array_after<'a>(
    dict: &'a [u8],
    key: &[u8],
    dicts: &BTreeMap<u32, &'a [u8]>,
) -> Option<&'a [u8]> {
    let value = value_after(dict, key)?;
    let value = &value[skip_ws(value, 0)..];
    let array = match read_decimal(value, 0) {
        Some((id, _)) => dicts.get(&id).map(|body| &body[skip_ws(body, 0)..])?,
        None => value,
    };
    array.starts_with(b"[").then_some(array)
}

/// The numbers at the start of an array.
fn reals(array: &[u8]) -> Vec<f32> {
    let mut out = Vec::new();
    let mut i = skip_ws(array, 1);
    while i < array.len() {
        let (Some(value), next) = read_number(array, i) else {
            break;
        };
        out.push(value);
        i = skip_ws(array, next);
    }
    out
}

/// Standard-14 widths for a font that omits `/Widths`, or `None` when the font
/// is not one of them or does not follow a standard encoding.
fn standard_widths(dict: &[u8], dicts: &BTreeMap<u32, &[u8]>) -> Option<Widths> {
    let base = name_after(dict, b"/BaseFont")?;
    // A subset tag prefixes the real name, as in `ABCDEF+Helvetica`.
    let name = base.rsplit('+').next().unwrap_or(base.as_str());
    let table = match name {
        "Helvetica" | "Helvetica-Oblique" => &HELVETICA,
        "Helvetica-Bold" | "Helvetica-BoldOblique" => &HELVETICA_BOLD,
        "Times-Roman" => &TIMES_ROMAN,
        "Times-Bold" => &TIMES_BOLD,
        "Times-Italic" => &TIMES_ITALIC,
        "Times-BoldItalic" => &TIMES_BOLD_ITALIC,
        "Courier" | "Courier-Bold" | "Courier-Oblique" | "Courier-BoldOblique" => &COURIER,
        _ => return None,
    };
    // The tables are keyed by StandardEncoding, so the font must follow one of
    // the standard encodings and rename no code.
    let encoding = referenced(dict, dicts, b"/Encoding");
    if find(encoding, b"/Differences").is_some() {
        return None;
    }
    if let Some(named) = name_after(dict, b"/Encoding") {
        // `MacExpertEncoding` and a producer's own name renumber codes this
        // module does not model.
        if !matches!(
            named.as_str(),
            "StandardEncoding" | "WinAnsiEncoding" | "MacRomanEncoding"
        ) {
            return None;
        }
    } else if find(referenced(dict, dicts, b"/FontDescriptor"), b"/FontFile").is_some() {
        // No `/Encoding`: the font program's own applies, and this module does
        // not read programs.
        return None;
    }
    let quoted_codes_differ = find(encoding, b"/WinAnsiEncoding").is_some()
        || find(encoding, b"/MacRomanEncoding").is_some();
    Some(Widths::Standard {
        table,
        quoted_codes_differ,
    })
}

/// Composite (`Type0`) metrics: the encoding decides the code length and the
/// code→CID map; the descendant CID font carries `/W` and `/DW`.
fn type0_metrics(dict: &[u8], dicts: &BTreeMap<u32, &[u8]>) -> Option<FontMetrics> {
    let (code_bytes, cids) = encoding_map(dict, dicts)?;
    let descendant = descendant_dict(dict, dicts)?;
    let dw = match value_after(descendant, b"/DW") {
        Some(_) => real_after(descendant, b"/DW")?,
        None => 1000.0,
    };
    if !dw.is_finite() || dw < 0.0 {
        return None;
    }
    Some(FontMetrics {
        code_bytes,
        height: 1.0,
        widths: Widths::Composite {
            dw,
            w: w_array(descendant, dicts)?,
            cids,
        },
    })
}

/// Code length and CID map from a Type0 font's `/Encoding` (a predefined CMap
/// name or an embedded CMap stream).
fn encoding_map(dict: &[u8], dicts: &BTreeMap<u32, &[u8]>) -> Option<(usize, CidMap)> {
    if let Some(name) = name_after(dict, b"/Encoding") {
        // Vertical writing advances down the page and uses `/W2` widths, which
        // are not read here: no box rather than a horizontal guess.
        if name.ends_with("-V") || name == "V" {
            return None;
        }
        if name == "Identity-H" {
            return Some((2, CidMap::Identity));
        }
        // The UCS-2/UTF-16 CMaps are fixed two-byte with CID == code. Legacy
        // CJK CMaps (Shift-JIS, EUC, Big5, …) mix code lengths and cannot be
        // read off the name, so they fail soft.
        if name.contains("UCS2") || name.contains("UTF16") {
            return Some((2, CidMap::Identity));
        }
        return None;
    }
    let id = *refs_after(dict, b"/Encoding").first()?;
    let cmap = decoded_stream(dicts.get(&id).copied()?, CMAP_INFLATE_CAP)?;
    embedded_cmap(&cmap)
}

/// Code length and CID map from an embedded CMap stream.
fn embedded_cmap(cmap: &[u8]) -> Option<(usize, CidMap)> {
    // `/WMode 1` is vertical writing; its advance is not modeled.
    if w_mode(cmap).unwrap_or(0.0) != 0.0 {
        return None;
    }
    let code_bytes = cmap_code_bytes(cmap)?;
    let ranges = cmap_cid_ranges(cmap);
    let cids = if ranges.is_empty() {
        // An embedded copy of Identity-H carries no CID ranges; its codes are
        // its CIDs by definition.
        CidMap::Identity
    } else {
        CidMap::Ranges(ranges)
    };
    Some((code_bytes, cids))
}

/// `/WMode` from a CMap stream, 0 (horizontal) when absent.
fn w_mode(cmap: &[u8]) -> Option<f32> {
    let at = find(cmap, b"/WMode")? + b"/WMode".len();
    let mut i = skip_ws(cmap, at);
    let start = i;
    if i < cmap.len() && cmap[i] == b'-' {
        i += 1;
    }
    while i < cmap.len() && cmap[i].is_ascii_digit() {
        i += 1;
    }
    std::str::from_utf8(&cmap[start..i]).ok()?.parse().ok()
}

/// Fixed code length from the CMap's `begincodespacerange` entries.
///
/// Only a single length is accepted: a CMap whose ranges mix one- and two-byte
/// codes needs a per-byte decoder this walk does not have, so it yields `None`.
fn cmap_code_bytes(cmap: &[u8]) -> Option<usize> {
    let mut len: Option<usize> = None;
    let mut from = 0usize;
    while let Some(at) = find(&cmap[from..], b"begincodespacerange") {
        let mut i = from + at + b"begincodespacerange".len();
        from = i;
        loop {
            i = skip_ws(cmap, i);
            if starts_with_at(cmap, i, b"endcodespacerange") {
                break;
            }
            let (lo, lo_len, next) = read_hex_code(cmap, i)?;
            let (hi, hi_len, next2) = read_hex_code(cmap, skip_ws(cmap, next))?;
            if lo_len != hi_len || lo > hi {
                return None;
            }
            match len {
                None => len = Some(lo_len),
                Some(n) if n == lo_len => {}
                _ => return None,
            }
            i = next2;
            from = i;
        }
    }
    len.filter(|n| (1..=4).contains(n))
}

/// `(code_lo, code_hi, cid_lo)` runs from a CMap's CID blocks.
fn cmap_cid_ranges(cmap: &[u8]) -> Vec<(u32, u32, u32)> {
    let mut out: Vec<(u32, u32, u32)> = Vec::new();
    let mut from = 0usize;
    while let Some(at) = find(&cmap[from..], b"begincidrange") {
        let mut i = from + at + b"begincidrange".len();
        from = i;
        loop {
            i = skip_ws(cmap, i);
            if starts_with_at(cmap, i, b"endcidrange") {
                break;
            }
            let Some((lo, _, next)) = read_hex_code(cmap, i) else {
                break;
            };
            let Some((hi, _, next2)) = read_hex_code(cmap, skip_ws(cmap, next)) else {
                break;
            };
            let Some((cid, next3)) = read_decimal(cmap, skip_ws(cmap, next2)) else {
                break;
            };
            if lo <= hi && out.len() < MAX_CID_WIDTHS {
                out.push((lo, hi, cid));
            }
            i = next3;
            from = i;
        }
    }
    let mut from = 0usize;
    while let Some(at) = find(&cmap[from..], b"begincidchar") {
        let mut i = from + at + b"begincidchar".len();
        from = i;
        loop {
            i = skip_ws(cmap, i);
            if starts_with_at(cmap, i, b"endcidchar") {
                break;
            }
            let Some((code, _, next)) = read_hex_code(cmap, i) else {
                break;
            };
            let Some((cid, next2)) = read_decimal(cmap, skip_ws(cmap, next)) else {
                break;
            };
            if out.len() < MAX_CID_WIDTHS {
                out.push((code, code, cid));
            }
            i = next2;
            from = i;
        }
    }
    out
}

fn starts_with_at(b: &[u8], i: usize, prefix: &[u8]) -> bool {
    b.get(i..).is_some_and(|rest| rest.starts_with(prefix))
}

/// Read `<hex>` at `i` as a big-endian code: `(value, code bytes, next index)`.
fn read_hex_code(b: &[u8], i: usize) -> Option<(u32, usize, usize)> {
    if b.get(i) != Some(&b'<') {
        return None;
    }
    let mut j = i + 1;
    let mut value: u32 = 0;
    let mut digits = 0usize;
    while j < b.len() && b[j] != b'>' {
        let d = (b[j] as char).to_digit(16)?;
        value = value.checked_mul(16)?.checked_add(d)?;
        digits += 1;
        j += 1;
    }
    if j >= b.len() || digits == 0 || !digits.is_multiple_of(2) {
        return None;
    }
    Some((value, digits / 2, j + 1))
}

/// Read an unsigned decimal integer at `i`.
fn read_decimal(b: &[u8], i: usize) -> Option<(u32, usize)> {
    let mut j = i;
    let mut value: u32 = 0;
    while j < b.len() && b[j].is_ascii_digit() {
        value = value.checked_mul(10)?.checked_add(u32::from(b[j] - b'0'))?;
        j += 1;
    }
    (j > i).then_some((value, j))
}

/// Read a signed real scalar immediately after `key` — `/DW 1000`, `/DW 500.5`.
/// `reals_after` wants an array, so this covers the scalar case.
fn real_after(region: &[u8], key: &[u8]) -> Option<f32> {
    let after = value_after(region, key)?;
    let mut i = skip_ws(after, 0);
    let start = i;
    if i < after.len() && matches!(after[i], b'+' | b'-') {
        i += 1;
    }
    let digits = i;
    while i < after.len() && (after[i].is_ascii_digit() || after[i] == b'.') {
        i += 1;
    }
    if i == digits {
        return None;
    }
    std::str::from_utf8(&after[start..i]).ok()?.parse().ok()
}

/// Expand a CID font's `/W` array into `CID → width` (1/1000 text units).
///
/// Accepts both forms the spec allows — `c [w …]` and `c_first c_last w` — and
/// returns an empty map when `/W` is absent (every CID then takes `/DW`).
/// `None` when `/W` is present but cannot be parsed: the font then gets no
/// boxes rather than widths read from a half-parsed array.
fn w_array(dict: &[u8], dicts: &BTreeMap<u32, &[u8]>) -> Option<BTreeMap<u32, f32>> {
    if value_after(dict, b"/W").is_none() {
        return Some(BTreeMap::new());
    }
    let after = array_after(dict, b"/W", dicts)?;
    enum State {
        First,
        Last(u32),
        Width(u32, u32),
    }
    let mut out: BTreeMap<u32, f32> = BTreeMap::new();
    // Counts the writes, not the entries: ranges can repeat the same CIDs.
    let mut written = 0usize;
    let mut set = |cid: u32, width: f32| {
        written += 1;
        out.insert(cid, width);
        (written <= MAX_CID_WIDTHS).then_some(())
    };
    let mut state = State::First;
    let mut i = 1;
    loop {
        i = skip_ws(after, i);
        match *after.get(i)? {
            b']' => return (matches!(state, State::First)).then_some(out),
            b'[' => {
                let State::Last(start) = state else {
                    return None;
                };
                i += 1;
                let mut cid = start;
                loop {
                    i = skip_ws(after, i);
                    match *after.get(i)? {
                        b']' => {
                            i += 1;
                            break;
                        }
                        _ => {
                            let (w, next) = read_number(after, i);
                            let w = w?;
                            set(cid, w)?;
                            cid = cid.checked_add(1)?;
                            i = next;
                        }
                    }
                }
                state = State::First;
            }
            _ => {
                let (n, next) = read_number(after, i);
                let n = n?;
                i = next;
                match state {
                    State::First => state = State::Last(w_array_int(n)?),
                    State::Last(first) => state = State::Width(first, w_array_int(n)?),
                    State::Width(first, last) => {
                        for cid in first..=last {
                            set(cid, n)?;
                        }
                        state = State::First;
                    }
                }
            }
        }
    }
}

/// A `/W` array index: a non-negative integer.
fn w_array_int(n: f32) -> Option<u32> {
    (n >= 0.0 && n.fract() == 0.0 && n <= u32::MAX as f32).then_some(n as u32)
}

/// The first `/DescendantFonts` dictionary, inline or by reference. The array may be an
/// object of its own.
fn descendant_dict<'a>(dict: &'a [u8], dicts: &BTreeMap<u32, &'a [u8]>) -> Option<&'a [u8]> {
    let value = match array_after(dict, b"/DescendantFonts", dicts) {
        Some(array) => &array[1..],
        None => value_after(dict, b"/DescendantFonts")?,
    };
    let at = skip_ws(value, 0);
    balanced_dict(value, at).or_else(|| {
        let (id, _) = read_decimal(value, at)?;
        dicts.get(&id).map(|body| dict_region(body))
    })
}

/// `name → object id` pairs at the top level of a resource dictionary.
fn name_refs(dict: &[u8]) -> Vec<(Vec<u8>, u32)> {
    let mut out = Vec::new();
    let mut pending: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < dict.len() {
        let b = dict[i];
        if is_ws(b) {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < dict.len() && dict[i] != b'\n' && dict[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'/' {
            let start = i + 1;
            i = start;
            while i < dict.len() && !is_delim(dict[i]) {
                i += 1;
            }
            pending = (i > start).then(|| dict[start..i].to_vec());
            continue;
        }
        if b.is_ascii_digit() {
            // Try `N G R`; a bare number is not a reference.
            let ns = i;
            while i < dict.len() && dict[i].is_ascii_digit() {
                i += 1;
            }
            let Ok(obj_num) = std::str::from_utf8(&dict[ns..i])
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(())
            else {
                continue;
            };
            let mut j = i;
            while j < dict.len() && is_ws(dict[j]) {
                j += 1;
            }
            let gs = j;
            while j < dict.len() && dict[j].is_ascii_digit() {
                j += 1;
            }
            let has_gen = j > gs;
            while j < dict.len() && is_ws(dict[j]) {
                j += 1;
            }
            if has_gen && dict.get(j) == Some(&b'R') {
                if let Some(name) = pending.take() {
                    out.push((name, obj_num));
                }
                i = j + 1;
                continue;
            }
            i = i.max(ns + 1);
            continue;
        }
        // Any other token ends a pending name.
        pending = None;
        i += 1;
    }
    out
}

// ── Text state ────────────────────────────────────────────────────────────────

/// A 2-D affine transform in PDF's `[a b c d e f]` order.
pub(crate) type Matrix = [f32; 6];
const IDENTITY: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

/// Apply `m`, then `n` (the order `cm` and the text matrices compose in).
fn mul(m: Matrix, n: Matrix) -> Matrix {
    [
        m[0] * n[0] + m[1] * n[2],
        m[0] * n[1] + m[1] * n[3],
        m[2] * n[0] + m[3] * n[2],
        m[2] * n[1] + m[3] * n[3],
        m[4] * n[0] + m[5] * n[2] + n[4],
        m[4] * n[1] + m[5] * n[3] + n[5],
    ]
}

fn apply_point(m: Matrix, x: f32, y: f32) -> (f32, f32) {
    (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])
}

fn translate(tx: f32, ty: f32) -> Matrix {
    [1.0, 0.0, 0.0, 1.0, tx, ty]
}

/// The text and graphics state one content stream is interpreted against.
pub(crate) struct TextState<'a> {
    fonts: &'a PageFonts,
    pub(crate) font: Option<Rc<FontMetrics>>,
    pub(crate) size: f32,
    /// Character spacing.
    pub(crate) tc: f32,
    /// Word spacing (applies to code 32 only, simple fonts).
    tw: f32,
    /// Horizontal scaling as a factor (`Tz / 100`).
    pub(crate) th: f32,
    /// Leading.
    tl: f32,
    /// Rise.
    pub(crate) ts: f32,
    pub(crate) tm: Matrix,
    tlm: Matrix,
    pub(crate) ctm: Matrix,
    pub(crate) ctm_stack: Vec<Matrix>,
    /// Set when a glyph width is unknown: the pen is no longer trustworthy, so
    /// no box is emitted until an absolute positioning operator resets it.
    drift: bool,
}

impl<'a> TextState<'a> {
    pub(crate) fn new(fonts: &'a PageFonts) -> Self {
        Self {
            fonts,
            font: None,
            size: 0.0,
            tc: 0.0,
            tw: 0.0,
            th: 1.0,
            tl: 0.0,
            ts: 0.0,
            tm: IDENTITY,
            tlm: IDENTITY,
            ctm: IDENTITY,
            ctm_stack: Vec::new(),
            drift: false,
        }
    }

    /// Advance for one glyph code, in text-space units. Word spacing applies to
    /// the single-byte code 32 only, per the spec — a composite code `0x0020`
    /// is a glyph, not a space.
    pub(crate) fn advance(&self, code: u32) -> Option<f32> {
        let metrics = self.font.as_ref()?;
        let w = metrics.width(code)?;
        let word_space = metrics.code_bytes == 1 && code == 32;
        Some(
            ((w / 1000.0) * self.size + self.tc + if word_space { self.tw } else { 0.0 }) * self.th,
        )
    }

    fn set_line(&mut self, tx: f32, ty: f32) {
        self.tlm = mul(translate(tx, ty), self.tlm);
        self.tm = self.tlm;
        // An absolute position makes the pen observable again; a font whose
        // widths are still missing will set `drift` on its next glyph.
        self.drift = false;
    }

    /// The text settings besides the font, which `q` saves and `Q` puts back.
    #[cfg(feature = "textflow-segmenter")]
    pub(crate) fn settings(&mut self) -> [&mut f32; 6] {
        [
            &mut self.size,
            &mut self.tc,
            &mut self.tw,
            &mut self.th,
            &mut self.tl,
            &mut self.ts,
        ]
    }
}

/// One placed word: its committed `segment_id` and the `(x, y, w, h)` rectangle
/// in normalized page space (ADR-0037), the shape `PageFrame::map_rect` returns.
type WordRect = (u32, (f32, f32, f32, f32));

/// Collector threaded through the content-stream walk: one [`WordRect`] per
/// committed word the walk could place.
type RectSink = Vec<WordRect>;

/// One text-show string operand, by content offsets inside the decoded stream.
#[derive(Clone, Copy)]
pub(crate) struct StrRef {
    pub(crate) cs: usize,
    pub(crate) ce: usize,
    pub(crate) kind: WordKind,
}

/// Most tokens one operator may take, itself included. Real `TJ` arrays have a few hundred;
/// the cap keeps a stream of nothing but operands from filling memory.
const MAX_OPERANDS: usize = 1 << 18;

/// Deepest arrays inside arrays. No operator takes nested ones, and dropping a deep tree
/// of operands would overflow the stack.
const MAX_ARRAY_DEPTH: usize = 8;

/// What a [`walk`] over a content stream is for.
pub(crate) trait Walker {
    /// An operator, its operands and the bytes of both, before it takes effect. An
    /// inline image is one operator, `BI`. `false` stops the walk.
    fn op(&mut self, _: &[u8], _: &[Operand], _: Range<usize>, _: &mut TextState<'_>) -> bool {
        true
    }
    /// A string shown with the pen where `state` has it. Returns how far the pen moves,
    /// or `None` when that is not known.
    fn show(&mut self, state: &mut TextState<'_>, s: StrRef) -> Option<f32>;
}

/// Places the committed words of one page.
struct Boxes<'w> {
    content: &'w [u8],
    word_at: &'w HashMap<usize, (usize, u32)>,
    frame: &'w PageFrame,
    page: u32,
    out: &'w mut RectSink,
}

impl Walker for Boxes<'_> {
    fn show(&mut self, state: &mut TextState<'_>, s: StrRef) -> Option<f32> {
        show(
            state,
            s,
            self.content,
            self.word_at,
            self.frame,
            self.page,
            self.out,
        )
    }
}

/// Walk one content stream, keeping `state` and calling `walker`. Returns whether the
/// walk reached the end.
pub(crate) fn walk(content: &[u8], state: &mut TextState<'_>, walker: &mut impl Walker) -> bool {
    let mut ops: Vec<Operand> = Vec::new();
    let mut arrays: Vec<Vec<Operand>> = Vec::new();
    // Where the first operand of the next operator is, and the tokens since.
    let mut first: Option<usize> = None;
    let mut tokens = 0usize;
    let mut i = 0usize;

    while i < content.len() {
        let b = content[i];
        if is_ws(b) {
            i += 1;
            continue;
        }
        if b != b'%' {
            first.get_or_insert(i);
            tokens += 1;
            if tokens > MAX_OPERANDS {
                return false;
            }
        }
        match b {
            b'%' => {
                while i < content.len() && content[i] != b'\n' && content[i] != b'\r' {
                    i += 1;
                }
            }
            b'(' => {
                let end = scan_literal(content, i);
                let ce = end.saturating_sub(1).max(i + 1);
                push_operand(
                    &mut ops,
                    &mut arrays,
                    Operand::Str(StrRef {
                        cs: i + 1,
                        ce,
                        kind: WordKind::Literal,
                    }),
                );
                i = end;
            }
            b'<' => {
                if content.get(i + 1) == Some(&b'<') {
                    i = skip_dict(content, i);
                } else {
                    let open = i;
                    i += 1;
                    while i < content.len() && content[i] != b'>' {
                        i += 1;
                    }
                    let ce = i.min(content.len());
                    i = (i + 1).min(content.len());
                    push_operand(
                        &mut ops,
                        &mut arrays,
                        Operand::Str(StrRef {
                            cs: open + 1,
                            ce,
                            kind: WordKind::Hex,
                        }),
                    );
                }
            }
            b'[' => {
                if arrays.len() == MAX_ARRAY_DEPTH {
                    return false;
                }
                arrays.push(Vec::new());
                i += 1;
            }
            b']' => {
                let arr = arrays.pop().unwrap_or_default();
                push_operand(&mut ops, &mut arrays, Operand::Arr(arr));
                i += 1;
            }
            b'/' => {
                let start = i + 1;
                i = start;
                while i < content.len() && !is_delim(content[i]) {
                    i += 1;
                }
                ops.push(Operand::Name(content[start..i].to_vec()));
            }
            b'+' | b'-' | b'.' | b'0'..=b'9' => {
                let (v, ni) = read_number(content, i);
                if let Some(v) = v {
                    // A number inside `[ ... ]` belongs to the array: `TJ`
                    // kerning is one, and pushing it to `ops` dropped it.
                    push_operand(&mut ops, &mut arrays, Operand::Num(v));
                }
                i = ni;
            }
            b'B' if content[i..].starts_with(b"BI") => {
                i = skip_inline_image(content, i);
                if !walker.op(b"BI", &[], first.take().unwrap_or(i)..i, state) {
                    return false;
                }
            }
            _ => {
                let start = i;
                while i < content.len() && !is_ws(content[i]) && !is_delim(content[i]) {
                    i += 1;
                }
                if i == start {
                    i += 1;
                    continue;
                }
                let op = &content[start..i];
                if !walker.op(op, &ops, first.take().unwrap_or(start)..i, state) {
                    return false;
                }
                apply(op, &ops, state, walker);
                tokens = 0;
                ops.clear();
                arrays.clear();
            }
        }
    }
    true
}

fn push_operand(ops: &mut Vec<Operand>, arrays: &mut [Vec<Operand>], op: Operand) {
    match arrays.last_mut() {
        Some(arr) => arr.push(op),
        None => ops.push(op),
    }
}

pub(crate) enum Operand {
    Num(f32),
    Name(Vec<u8>),
    Str(StrRef),
    Arr(Vec<Operand>),
}

pub(crate) fn numbers(ops: &[Operand]) -> Vec<f32> {
    ops.iter()
        .filter_map(|o| match o {
            Operand::Num(n) => Some(*n),
            _ => None,
        })
        .collect()
}

fn last_str(ops: &[Operand]) -> Option<StrRef> {
    ops.iter().rev().find_map(|o| match o {
        Operand::Str(s) => Some(*s),
        _ => None,
    })
}

fn last_array(ops: &[Operand]) -> Option<&Vec<Operand>> {
    ops.iter().rev().find_map(|o| match o {
        Operand::Arr(a) => Some(a),
        _ => None,
    })
}

fn apply(op: &[u8], ops: &[Operand], state: &mut TextState<'_>, walker: &mut impl Walker) {
    let nums = numbers(ops);
    match op {
        b"q" => state.ctm_stack.push(state.ctm),
        b"Q" => state.ctm = state.ctm_stack.pop().unwrap_or(IDENTITY),
        b"cm" if nums.len() >= 6 => {
            let m: Matrix = nums[nums.len() - 6..].try_into().unwrap_or(IDENTITY);
            state.ctm = mul(m, state.ctm);
        }
        b"BT" => {
            state.tm = IDENTITY;
            state.tlm = IDENTITY;
            state.drift = false;
        }
        b"ET" => {}
        b"Tf" => {
            let name = ops.iter().rev().find_map(|o| match o {
                Operand::Name(n) => Some(n.clone()),
                _ => None,
            });
            state.font = name.and_then(|n| state.fonts.get(&n)).cloned();
            if let Some(size) = nums.last() {
                state.size = *size;
            }
        }
        b"Tm" if nums.len() >= 6 => {
            let m: Matrix = nums[nums.len() - 6..].try_into().unwrap_or(IDENTITY);
            state.tm = m;
            state.tlm = m;
            state.drift = false;
        }
        b"Td" if nums.len() >= 2 => state.set_line(nums[nums.len() - 2], nums[nums.len() - 1]),
        b"TD" if nums.len() >= 2 => {
            state.tl = -nums[nums.len() - 1];
            state.set_line(nums[nums.len() - 2], nums[nums.len() - 1]);
        }
        b"T*" => state.set_line(0.0, -state.tl),
        b"TL" => state.tl = nums.last().copied().unwrap_or(state.tl),
        b"Tc" => state.tc = nums.last().copied().unwrap_or(state.tc),
        b"Tw" => state.tw = nums.last().copied().unwrap_or(state.tw),
        b"Tz" => state.th = nums.last().copied().unwrap_or(100.0) / 100.0,
        b"Ts" => state.ts = nums.last().copied().unwrap_or(state.ts),
        b"Tj" => {
            if let Some(s) = last_str(ops) {
                advance_after_show(state, s, walker);
            }
        }
        b"'" => {
            state.set_line(0.0, -state.tl);
            if let Some(s) = last_str(ops) {
                advance_after_show(state, s, walker);
            }
        }
        b"\"" => {
            if nums.len() >= 2 {
                state.tw = nums[nums.len() - 2];
                state.tc = nums[nums.len() - 1];
            }
            state.set_line(0.0, -state.tl);
            if let Some(s) = last_str(ops) {
                advance_after_show(state, s, walker);
            }
        }
        b"TJ" => {
            if let Some(arr) = last_array(ops) {
                // Each element starts where the previous one ended. Advancing
                // only after the whole array would place every string after the
                // first at the array's start — real files split one line into
                // several strings (e.g. `[(POSITIVE CHILDHOOD AL)-4.8(LIANCE,
                // INC.)]`), so the boxes would overlap the line's first words.
                for item in arr {
                    match item {
                        Operand::Str(s) => {
                            if let Some(adv) = walker.show(state, *s) {
                                if !state.drift {
                                    state.tm = mul(translate(adv, 0.0), state.tm);
                                }
                            } else {
                                break;
                            }
                        }
                        Operand::Num(n) if state.size != 0.0 => {
                            let adj = -(n / 1000.0) * state.size * state.th;
                            if !state.drift {
                                state.tm = mul(translate(adj, 0.0), state.tm);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

/// Show one string operand and, when its width was resolvable, advance the text
/// matrix by the shown displacement — the same step `TJ` does per element.
fn advance_after_show(state: &mut TextState<'_>, s: StrRef, walker: &mut impl Walker) {
    if let Some(adv) = walker.show(state, s) {
        if !state.drift {
            state.tm = mul(translate(adv, 0.0), state.tm);
        }
    }
}

/// Show one string operand: advance glyph by glyph, emitting a box for each
/// word it contains. Returns the total advance, or `None` when a width is
/// missing (the caller then keeps `drift` set and stops trusting the pen).
fn show(
    state: &mut TextState<'_>,
    s: StrRef,
    content: &[u8],
    word_at: &HashMap<usize, (usize, u32)>,
    frame: &PageFrame,
    page: u32,
    out: &mut RectSink,
) -> Option<f32> {
    if state.font.is_none() {
        state.drift = true;
        return None;
    }
    match s.kind {
        WordKind::Literal => show_literal(state, s, content, word_at, frame, page, out),
        WordKind::Hex => show_hex(state, s, content, word_at, frame, page, out),
    }
}

#[allow(clippy::too_many_arguments)]
fn show_literal(
    state: &mut TextState<'_>,
    s: StrRef,
    content: &[u8],
    word_at: &HashMap<usize, (usize, u32)>,
    frame: &PageFrame,
    page: u32,
    out: &mut RectSink,
) -> Option<f32> {
    let code_bytes = state.font.as_ref()?.code_bytes;
    // Decode the escapes first and keep each byte's own offset: a composite
    // code spans several literal bytes, and the committed word ranges are
    // offsets into the RAW string.
    let mut bytes: Vec<(u8, usize)> = Vec::with_capacity(s.ce.saturating_sub(s.cs));
    let mut i = s.cs;
    while i < s.ce {
        let (code, len) = decode_literal(content, i);
        if let Some(code) = code {
            bytes.push((code, i));
        }
        i += len.max(1);
    }

    let mut pen = 0.0f32;
    let mut active: Option<(usize, u32, f32)> = None;
    let mut k = 0usize;
    while k < bytes.len() {
        if let Some((end, id, x0)) = active {
            if bytes[k].1 >= end {
                emit(state, frame, page, id, x0, pen, out);
                active = None;
            }
        }
        if active.is_none() {
            // A word can start inside a code: the Type0 literal `(\000H)` is the
            // single code 0x0048, and the tokenizer puts the word on the `H`.
            // Take the first word start within this code's bytes.
            let stop = (k + code_bytes).min(bytes.len());
            for &(_, off) in &bytes[k..stop] {
                if let Some(&(end, id)) = word_at.get(&off) {
                    active = Some((end, id, pen));
                    break;
                }
            }
        }
        let next = k + code_bytes;
        if next > bytes.len() {
            // A trailing partial code: its glyph, and so the pen, is unknown.
            state.drift = true;
            return None;
        }
        let mut code = 0u32;
        for &(b, _) in &bytes[k..next] {
            code = (code << 8) | u32::from(b);
        }
        let Some(adv) = state.advance(code) else {
            state.drift = true;
            return None;
        };
        pen += adv;
        k = next;
    }
    if let Some((_, id, x0)) = active {
        emit(state, frame, page, id, x0, pen, out);
    }
    Some(pen)
}

#[allow(clippy::too_many_arguments)]
fn show_hex(
    state: &mut TextState<'_>,
    s: StrRef,
    content: &[u8],
    word_at: &HashMap<usize, (usize, u32)>,
    frame: &PageFrame,
    page: u32,
    out: &mut RectSink,
) -> Option<f32> {
    let word = word_at.get(&s.cs).copied();
    // Decode the whole operand before advancing: a composite code is several
    // bytes, so codes group over the decoded bytes, not over digit pairs.
    let mut bytes: Vec<u8> = Vec::with_capacity(s.ce.saturating_sub(s.cs) / 2 + 1);
    let mut hi: Option<u8> = None;
    let mut i = s.cs;
    while i < s.ce {
        let b = content[i];
        i += 1;
        if is_ws(b) {
            continue;
        }
        let Some(v) = (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok()) else {
            state.drift = true;
            return None;
        };
        match hi.take() {
            None => hi = Some(v),
            Some(h) => bytes.push((h << 4) | v),
        }
    }
    if let Some(h) = hi {
        // Odd trailing digit is padded with `0` per the PDF spec.
        bytes.push(h << 4);
    }
    let code_bytes = state.font.as_ref()?.code_bytes;
    let mut pen = 0.0f32;
    for group in bytes.chunks(code_bytes) {
        if group.len() < code_bytes {
            state.drift = true;
            return None;
        }
        let mut code = 0u32;
        for &b in group {
            code = (code << 8) | u32::from(b);
        }
        let Some(adv) = state.advance(code) else {
            state.drift = true;
            return None;
        };
        pen += adv;
    }
    if let Some((_end, id)) = word {
        emit(state, frame, page, id, 0.0, pen, out);
    }
    Some(pen)
}

/// `a > b`, kept as a named predicate so the guard reads as a fact rather than
/// a negated partial comparison. NaN must fail it: `a <= b` would pass NaN.
fn greater(a: f32, b: f32) -> bool {
    a > b
}

/// Emit one word's box, mapping the text-space span through `Tm × CTM` and then
/// the page frame. Silently drops a degenerate or off-page box.
#[allow(clippy::too_many_arguments)]
fn emit(
    state: &TextState<'_>,
    frame: &PageFrame,
    page: u32,
    id: u32,
    x0: f32,
    x1: f32,
    out: &mut RectSink,
) {
    if state.drift || !greater(state.size, 0.0) || !greater(x1, x0) {
        return;
    }
    let m = mul(state.tm, state.ctm);
    let top = state.size * state.font.as_ref().map_or(1.0, |f| f.height);
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for (x, y) in [
        (x0, state.ts),
        (x1, state.ts),
        (x0, state.ts + top),
        (x1, state.ts + top),
    ] {
        let (ux, uy) = apply_point(m, x, y);
        if !ux.is_finite() || !uy.is_finite() {
            return;
        }
        min_x = min_x.min(ux);
        min_y = min_y.min(uy);
        max_x = max_x.max(ux);
        max_y = max_y.max(uy);
    }
    let placement = Placement {
        page,
        x: min_x,
        y: min_y,
        w: max_x - min_x,
        h: max_y - min_y,
    };
    if let Some(rect) = frame.map_rect(&placement) {
        out.push((id, rect));
    }
}

// ── Content-stream scanning ───────────────────────────────────────────────────

fn scan_literal(b: &[u8], open: usize) -> usize {
    let mut i = open + 1;
    let mut depth = 1usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    b.len()
}

fn skip_dict(b: &[u8], at: usize) -> usize {
    let mut i = at + 2;
    let mut depth = 1usize;
    while i < b.len() && depth > 0 {
        match b[i] {
            b'(' => {
                i += 1;
                let mut d = 1u32;
                while i < b.len() && d > 0 {
                    match b[i] {
                        b'\\' => i += 2,
                        b'(' => {
                            d += 1;
                            i += 1;
                        }
                        b')' => {
                            d -= 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'<' if b.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if b.get(i + 1) == Some(&b'>') => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    i
}

fn skip_inline_image(b: &[u8], at: usize) -> usize {
    let Some(id) = b[at..].windows(2).position(|w| w == b"ID") else {
        return b.len();
    };
    let mut i = at + id + 2;
    while i + 2 < b.len() {
        if b[i].is_ascii_whitespace() && &b[i + 1..i + 3] == b"EI" {
            return i + 3;
        }
        i += 1;
    }
    b.len()
}

fn read_number(b: &[u8], at: usize) -> (Option<f32>, usize) {
    let mut i = at;
    if matches!(b[i], b'+' | b'-') {
        i += 1;
    }
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
        i += 1;
    }
    let v = std::str::from_utf8(&b[at..i])
        .ok()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite());
    (v, i.max(at + 1))
}

/// Decode one literal-string byte at `i`, returning the glyph code and the raw
/// bytes consumed. `None` code for a line continuation (consumed, no glyph).
fn decode_literal(b: &[u8], i: usize) -> (Option<u8>, usize) {
    if b[i] != b'\\' || i + 1 >= b.len() {
        return (Some(b[i]), 1);
    }
    match b[i + 1] {
        b'n' => (Some(b'\n'), 2),
        b'r' => (Some(b'\r'), 2),
        b't' => (Some(b'\t'), 2),
        b'b' => (Some(0x08), 2),
        b'f' => (Some(0x0c), 2),
        b'0'..=b'7' => {
            let mut val = 0u32;
            let mut j = i + 1;
            while j < b.len() && j - i <= 3 && (b'0'..=b'7').contains(&b[j]) {
                val = val * 8 + u32::from(b[j] - b'0');
                j += 1;
            }
            (Some(val as u8), j - i)
        }
        b'\r' => {
            let mut n = 2;
            if b.get(i + 2) == Some(&b'\n') {
                n = 3;
            }
            (None, n)
        }
        b'\n' => (None, 2),
        c => (Some(c), 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zlib(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A one-page modern PDF with the given font object (object 5), so
    /// `logical_objects` (the xref-stream parser) is the code path the module
    /// actually walks. `resources_on_page` puts the font table on the page
    /// dictionary; otherwise it moves to the `/Pages` node, the inherited form
    /// most producers write.
    fn build_pdf(
        content: &[u8],
        media_box: &str,
        rotate: &str,
        font: &str,
        resources_on_page: bool,
    ) -> Vec<u8> {
        let fonts = "/Resources << /Font << /F1 5 0 R >> >>";
        let (pages_fonts, page_fonts) = if resources_on_page {
            ("", fonts)
        } else {
            (fonts, "")
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(b"%PDF-1.7\n");
        let off1 = buf.len();
        buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = buf.len();
        buf.extend_from_slice(
            format!("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 {pages_fonts} >>\nendobj\n")
                .as_bytes(),
        );
        let off3 = buf.len();
        buf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [{media_box}] /Rotate {rotate} \
                 {page_fonts} /Contents 4 0 R >>\nendobj\n"
            )
            .as_bytes(),
        );
        let comp = zlib(content);
        let off4 = buf.len();
        buf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
                comp.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&comp);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        let off5 = buf.len();
        buf.extend_from_slice(format!("5 0 obj\n{font}\nendobj\n").as_bytes());
        let off6 = buf.len();
        let mut rows: Vec<u8> = Vec::new();
        let push = |rows: &mut Vec<u8>, t: u8, f2: u32, f3: u16| {
            rows.push(t);
            rows.extend_from_slice(&f2.to_be_bytes());
            rows.extend_from_slice(&f3.to_be_bytes());
        };
        push(&mut rows, 0, 0, 65535);
        push(&mut rows, 1, off1 as u32, 0);
        push(&mut rows, 1, off2 as u32, 0);
        push(&mut rows, 1, off3 as u32, 0);
        push(&mut rows, 1, off4 as u32, 0);
        push(&mut rows, 1, off5 as u32, 0);
        push(&mut rows, 1, off6 as u32, 0);
        let xref = zlib(&rows);
        buf.extend_from_slice(
            format!(
                "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
                xref.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&xref);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        buf.extend_from_slice(format!("startxref\n{off6}\n%%EOF\n").as_bytes());
        buf
    }

    /// A one-page PDF with the font table on the page dictionary.
    fn build_pdf_with_font(content: &[u8], media_box: &str, rotate: &str, font: &str) -> Vec<u8> {
        build_pdf(content, media_box, rotate, font, true)
    }

    /// Helvetica at `10 Tf` with explicit `/Widths` (all 500), so every glyph
    /// advances 5 points.
    fn helvetica_widths_font() -> String {
        let widths = vec!["500"; 95].join(" ");
        format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
             /FirstChar 32 /LastChar 126 /Widths [{widths}] >>"
        )
    }

    /// A simple Type1 font with the given `/BaseFont`, optionally with
    /// `/Widths` (all 500).
    fn simple_pdf_named(media_box: &str, rotate: &str, base_font: &str, widths: bool) -> Vec<u8> {
        let w = if widths {
            let vals = vec!["500"; 95].join(" ");
            format!(" /FirstChar 32 /LastChar 126 /Widths [{vals}]")
        } else {
            String::new()
        };
        let font = format!("<< /Type /Font /Subtype /Type1 /BaseFont /{base_font}{w} >>");
        build_pdf_with_font(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm (Hello SECRET) Tj ET",
            media_box,
            rotate,
            &font,
        )
    }

    /// Helvetica, `10 Tf`, all widths 500 → every glyph advances 5 points.
    fn simple_pdf(media_box: &str, rotate: &str) -> Vec<u8> {
        simple_pdf_named(media_box, rotate, "Helvetica", true)
    }

    /// A Type0 font with an Identity-H encoding and an inline CID descendant.
    fn type0_pdf(content: &[u8], encoding: &str, w_array: &str, dw: &str) -> Vec<u8> {
        let font = format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /Test /Encoding /{encoding} \
             /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 \
             /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
             {dw} /W {w_array} >>] >>"
        );
        build_pdf_with_font(content, "0 0 200 100", "0", &font)
    }

    #[test]
    fn places_words_from_the_committed_ranges() {
        let pdf = simple_pdf("0 0 200 100", "0");
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!((page.page_width, page.page_height), (200.0, 100.0));
        assert_eq!(page.omitted, 0);
        assert_eq!(page.words.len(), 2);
        let hello = &page.words[0];
        assert_eq!(hello.segment_id, 0);
        assert_eq!(hello.text.as_deref(), Some("Hello"));
        assert!((hello.x - 20.0).abs() < 0.01, "x {}", hello.x);
        assert!((hello.w - 25.0).abs() < 0.01, "w {}", hello.w);
        assert!((hello.y - 50.0).abs() < 0.01, "y {}", hello.y);
        assert!((hello.h - 10.0).abs() < 0.01, "h {}", hello.h);
        let second = &page.words[1];
        assert_eq!(second.segment_id, 1);
        assert_eq!(second.text.as_deref(), Some("SECRET"));
        assert!((second.x - 50.0).abs() < 0.01, "x {}", second.x);
        assert!((second.w - 30.0).abs() < 0.01, "w {}", second.w);
    }

    #[test]
    fn tj_advances_between_strings_on_one_line() {
        // Producers split one line into several show strings: `2.pdf` has
        // `[(POSITIVE CHILDHOOD AL)-4.8(LIANCE, INC.)] TJ`. Each string must
        // start where the previous one ended, not at the line's origin.
        let pdf = build_pdf_with_font(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm [(Hello)( SECRET)] TJ ET",
            "0 0 200 100",
            "0",
            &helvetica_widths_font(),
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.words.len(), 2, "{:?}", page.words);
        let (hello, second) = (&page.words[0], &page.words[1]);
        assert_eq!(hello.text.as_deref(), Some("Hello"));
        assert!((hello.x - 20.0).abs() < 0.01, "hello x {}", hello.x);
        assert_eq!(second.text.as_deref(), Some("SECRET"));
        // 20 + Hello's 25 + the space that opens the second string.
        assert!((second.x - 50.0).abs() < 0.01, "second x {}", second.x);
    }

    #[test]
    fn tj_applies_kerning_numbers_inside_the_array() {
        // The lexer used to push every number straight to `ops`, so a number
        // inside `[ ... ]` never reached the array and every `TJ` kern was
        // dropped. `2.pdf` has `[(POSITIVE CHILDHOOD AL)-4.8(LIANCE, INC.)]`;
        // use its real value here. `-4.8` moves the pen right by
        // 4.8/1000 * 10 = 0.048 points, so SECRET starts at 50.048.
        let pdf = build_pdf_with_font(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm [(Hello)-4.8( SECRET)] TJ ET",
            "0 0 200 100",
            "0",
            &helvetica_widths_font(),
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.words.len(), 2, "{:?}", page.words);
        let second = &page.words[1];
        assert_eq!(second.text.as_deref(), Some("SECRET"));
        assert!((second.x - 50.048).abs() < 0.001, "second x {}", second.x);
    }

    #[test]
    fn tj_pieces_without_a_space_share_one_box() {
        // `[(Al) -15 (pha)]` is now one committed word. The preview draws one
        // box; the union width is `Al` + the +0.15 kerning step + `pha`.
        let pdf = build_pdf_with_font(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm [(Al) -15 (pha)] TJ ET",
            "0 0 200 100",
            "0",
            &helvetica_widths_font(),
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.words.len(), 1, "{:?}", page.words);
        let word = &page.words[0];
        assert_eq!(word.segment_id, 0);
        assert_eq!(word.text.as_deref(), Some("Alpha"));
        assert!((word.x - 20.0).abs() < 0.01, "x {}", word.x);
        assert!((word.w - 25.15).abs() < 0.01, "w {}", word.w);
    }

    #[test]
    fn rotation_is_applied_through_the_page_frame() {
        let pdf = simple_pdf("0 0 200 100", "90");
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.rotation, 90);
        // A quarter turn swaps the extent: 200x100 becomes 100x200.
        assert_eq!((page.page_width, page.page_height), (100.0, 200.0));
        let hello = &page.words[0];
        // (20, 50)-(45, 60) under a clockwise quarter turn -> (50, 155)-(60, 180).
        assert!((hello.x - 50.0).abs() < 0.01, "x {}", hello.x);
        assert!((hello.y - 155.0).abs() < 0.01, "y {}", hello.y);
        assert!((hello.w - 10.0).abs() < 0.01, "w {}", hello.w);
        assert!((hello.h - 25.0).abs() < 0.01, "h {}", hello.h);
    }

    #[test]
    fn missing_widths_yields_no_box_and_counts_it() {
        // Arial is not a standard-14 font, so nothing defines its widths.
        let pdf = simple_pdf_named("0 0 200 100", "0", "ArialMT", false);
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert!(page.words.is_empty(), "{:?}", page.words);
        assert_eq!(page.omitted, 2);
    }

    #[test]
    fn standard_font_metrics_stand_in_for_missing_widths() {
        // Helvetica without `/Widths`: the spec's own metrics apply, so
        // `Hello` is 2278/1000 and `SECRET` 4056/1000 at size 10.
        let pdf = simple_pdf_named("0 0 200 100", "0", "Helvetica", false);
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert_eq!(page.words.len(), 2);
        let hello = &page.words[0];
        assert!((hello.x - 20.0).abs() < 0.01, "x {}", hello.x);
        assert!((hello.w - 22.78).abs() < 0.01, "w {}", hello.w);
        let second = &page.words[1];
        // 20 + 22.78 + the 278/1000 space.
        assert!((second.x - 45.56).abs() < 0.01, "x {}", second.x);
        assert!((second.w - 40.56).abs() < 0.01, "w {}", second.w);
    }

    #[test]
    fn standard_metrics_skip_the_codes_an_encoding_renames() {
        // Courier advances 600 for every glyph, so a placed box says which width
        // was used. Codes 39 and 96 are `quoteright` and `quoteleft` in the
        // tables, but a straight quote and a grave in these two encodings.
        let content = b"BT /F1 10 Tf 1 0 0 1 20 50 Tm (A) Tj (') Tj (`) Tj ET";
        for (encoding, words, omitted) in [
            ("/Encoding /StandardEncoding", 3, 0),
            ("/Encoding /WinAnsiEncoding", 1, 2),
            ("/Encoding /MacRomanEncoding", 1, 2),
        ] {
            let font = format!("<< /Type /Font /Subtype /Type1 /BaseFont /Courier {encoding} >>");
            let pdf = build_pdf_with_font(content, "0 0 200 100", "0", &font);
            let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
            assert_eq!(page.words.len(), words, "{encoding}: {:?}", page.words);
            assert_eq!(page.omitted, omitted, "{encoding}");
            for word in &page.words {
                assert!((word.w - 6.0).abs() < 0.01, "{encoding}: w {}", word.w);
            }
        }
    }

    #[test]
    fn fonts_without_a_standard_encoding_get_no_standard_widths() {
        // Each of these would otherwise fall back on the tables and place a box:
        // `standard_font_metrics_stand_in_for_missing_widths` shows the same
        // Helvetica gets one when nothing renames its codes.
        for (why, font) in [
            (
                // A `/Differences` list can move any code onto another glyph.
                "differences",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
                 /Encoding << /Type /Encoding /Differences [65 /B] >> >>",
            ),
            (
                // A producer's own name lands on the same arm.
                "unmodelled encoding",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman \
                 /Encoding /MacExpertEncoding >>",
            ),
            (
                // An embedded program carries its own encoding, and no
                // `/Encoding` overrides it here.
                "embedded program",
                "<< /Type /Font /Subtype /TrueType /BaseFont /ABCDEF+Helvetica \
                 /FontDescriptor << /Type /FontDescriptor \
                 /FontName /ABCDEF+Helvetica /FontFile2 9 0 R >> >>",
            ),
        ] {
            let pdf = build_pdf_with_font(
                b"BT /F1 10 Tf 1 0 0 1 20 50 Tm (A) Tj ET",
                "0 0 200 100",
                "0",
                font,
            );
            let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
            assert!(page.words.is_empty(), "{why}: {:?}", page.words);
            assert_eq!(page.omitted, 1, "{why}");
        }
    }

    #[test]
    fn subset_tag_still_finds_the_standard_metrics() {
        let pdf = simple_pdf_named("0 0 200 100", "0", "ABCDEF+Times-Roman", false);
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        // Times `Hello` is 722+444+278+278+500 = 2222/1000 at size 10.
        assert!(
            (page.words[0].w - 22.22).abs() < 0.01,
            "w {}",
            page.words[0].w
        );
    }

    #[test]
    fn resources_inherited_from_the_pages_node_still_place_words() {
        // `/Resources` may live on the ancestor `/Pages` node, leaving the page
        // dictionary without one. Missing that walk put every word in
        // `omitted`, so this is the all-or-nothing case for ordinary documents.
        let pdf = build_pdf(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm (Hello SECRET) Tj ET",
            "0 0 200 100",
            "0",
            &helvetica_widths_font(),
            false,
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert_eq!(page.words.len(), 2);
        assert!(
            (page.words[0].x - 20.0).abs() < 0.01,
            "x {}",
            page.words[0].x
        );
        assert!(
            (page.words[0].w - 25.0).abs() < 0.01,
            "w {}",
            page.words[0].w
        );
        assert!(
            (page.words[1].x - 50.0).abs() < 0.01,
            "x {}",
            page.words[1].x
        );
    }

    #[test]
    fn unknown_page_is_none() {
        let pdf = simple_pdf("0 0 200 100", "0");
        assert!(page_word_boxes(&pdf, 3).expect("parse").is_none());
    }

    #[test]
    fn composite_font_widths_come_from_the_w_array() {
        // Two-byte Identity-H codes 0x0003 and 0x0004, widths 600 and 250.
        let pdf = type0_pdf(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm <0003> Tj <0004> Tj ET",
            "Identity-H",
            "[3 [600 250]]",
            "/DW 500",
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert_eq!(page.words.len(), 2);
        let first = &page.words[0];
        assert!((first.x - 20.0).abs() < 0.01, "x {}", first.x);
        assert!((first.w - 6.0).abs() < 0.01, "w {}", first.w);
        assert!((first.h - 10.0).abs() < 0.01, "h {}", first.h);
        let second = &page.words[1];
        assert!((second.x - 26.0).abs() < 0.01, "x {}", second.x);
        assert!((second.w - 2.5).abs() < 0.01, "w {}", second.w);
    }

    /// The width of code 3 in a Type0 font.
    fn width_of_code_3(font: &str, objects: &[(u32, &str)]) -> Option<f32> {
        let dicts = objects.iter().map(|&(id, d)| (id, d.as_bytes())).collect();
        let font = format!("<< /Subtype /Type0 /Encoding /Identity-H {font} >>");
        font_metrics(font.as_bytes(), &dicts)?.width(3)
    }

    #[test]
    fn width_arrays_in_objects_of_their_own_are_read() {
        // As Word writes them. Missing either one gave every code the default width.
        let objects = [
            (7, "[8 0 R]"),
            (8, "<< /Subtype /CIDFontType2 /DW 1000 /W 9 0 R >>"),
            (9, " [3 [250]]"),
        ];
        assert_eq!(
            width_of_code_3("/DescendantFonts 7 0 R", &objects),
            Some(250.0)
        );
        assert_eq!(
            width_of_code_3("/DescendantFonts [8 0 R]", &objects),
            Some(250.0)
        );
        assert_eq!(
            width_of_code_3("/DescendantFonts [8 0 R]", &objects[..2]),
            None
        );
        let simple = b"<< /Subtype /TrueType /FirstChar 3 /Widths 9 0 R >>";
        let dicts = BTreeMap::from([(9, b"[250 300]".as_slice())]);
        assert_eq!(font_metrics(simple, &dicts).unwrap().width(4), Some(300.0));
    }

    #[test]
    fn width_ranges_that_repeat_are_refused_soon() {
        let start = std::time::Instant::now();
        let widths = "0 65534 500 ".repeat(80_000);
        let font = format!("/DescendantFonts [<< /W [{widths}] >>]");
        assert_eq!(width_of_code_3(&font, &[]), None);
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn arrays_nested_too_deep_stop_the_walk() {
        // Balanced, within the token cap, and once deep enough to overflow the stack.
        let nested = |depth| {
            format!(
                "BT /F1 10 Tf 1 0 0 1 20 50 Tm (AB) Tj {}{} TJ (CD) Tj ET",
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        for (depth, placed) in [(MAX_ARRAY_DEPTH, 2), (MAX_ARRAY_DEPTH + 1, 1), (100_000, 1)] {
            let font = helvetica_widths_font();
            let pdf = build_pdf_with_font(nested(depth).as_bytes(), "0 0 200 100", "0", &font);
            let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
            assert_eq!(
                (page.words.len(), page.omitted),
                (placed, 2 - placed),
                "{depth}"
            );
        }
    }

    #[test]
    fn composite_font_range_form_falls_back_to_dw() {
        // `3 4 800` is the c_first c_last w form; CID 5 has no entry → /DW.
        let pdf = type0_pdf(
            b"BT /F1 10 Tf 1 0 0 1 10 10 Tm <0003> Tj <0005> Tj ET",
            "Identity-H",
            "[3 4 800]",
            "/DW 500",
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert!(
            (page.words[0].w - 8.0).abs() < 0.01,
            "w {}",
            page.words[0].w
        );
        assert!(
            (page.words[1].w - 5.0).abs() < 0.01,
            "w {}",
            page.words[1].w
        );
    }

    #[test]
    fn composite_font_reads_a_two_byte_literal() {
        // `(\000A)` is the single code 0x0041; the tokenizer puts the word on
        // the `A`, so the box must start at the code that contains it.
        let pdf = type0_pdf(
            b"BT /F1 10 Tf 1 0 0 1 30 40 Tm (\\000A) Tj ET",
            "Identity-H",
            "[0 65535 700]",
            "/DW 500",
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert_eq!(page.words.len(), 1);
        assert!((page.words[0].x - 30.0).abs() < 0.01);
        assert!(
            (page.words[0].w - 7.0).abs() < 0.01,
            "w {}",
            page.words[0].w
        );
    }

    #[test]
    fn type3_widths_are_scaled_by_the_font_matrix() {
        let font = "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
                    /FontMatrix [0.002 0 0 0.002 0 0] /CharProcs << >> \
                    /Encoding << /Type /Encoding /Differences [] >> \
                    /FirstChar 65 /LastChar 66 /Widths [500 250] >>";
        let pdf = build_pdf_with_font(
            b"BT /F1 10 Tf 1 0 0 1 20 50 Tm (AB) Tj ET",
            "0 0 200 100",
            "0",
            font,
        );
        let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
        assert_eq!(page.omitted, 0, "{:?}", page.words);
        assert_eq!(page.words.len(), 1);
        // 500 glyph units x 0.002 = 1 text unit; B is half that. 15 at size 10.
        assert!(
            (page.words[0].w - 15.0).abs() < 0.01,
            "w {}",
            page.words[0].w
        );
        assert!(
            (page.words[0].h - 20.0).abs() < 0.01,
            "h {}",
            page.words[0].h
        );
    }

    #[test]
    fn embedded_cmap_gives_the_code_length_and_cid_ranges() {
        let cmap = b"/CIDInit /ProcSet findresource begin\n\
                     1 begincodespacerange <0000> <FFFF> endcodespacerange\n\
                     2 begincidrange <0000> <00FF> 0 <0100> <01FF> 300 endcidrange\n";
        let (code_bytes, cids) = embedded_cmap(cmap).expect("cmap");
        assert_eq!(code_bytes, 2);
        assert_eq!(cids.cid(0x0010), Some(0x10));
        assert_eq!(cids.cid(0x0100), Some(300));
    }

    #[test]
    fn variable_length_cmap_yields_nothing() {
        // Control: the same shape with one code length is accepted.
        let uniform = b"1 begincodespacerange <00> <FF> endcodespacerange";
        assert_eq!(cmap_code_bytes(uniform), Some(1));
        assert_eq!(
            embedded_cmap(uniform).map(|(code_bytes, _)| code_bytes),
            Some(1)
        );
        // Mixed one- and two-byte ranges: refused for the code length,
        // which is the only reason this CMap yields nothing.
        let cmap = b"2 begincodespacerange <00> <80> <8140> <9FFC> endcodespacerange";
        assert_eq!(cmap_code_bytes(cmap), None);
        assert!(embedded_cmap(cmap).is_none());
    }

    #[test]
    fn unmodelled_encodings_yield_no_box() {
        let content = b"BT /F1 10 Tf 1 0 0 1 20 50 Tm <0003> Tj ET";
        for encoding in ["Identity-V", "90ms-RKSJ-H"] {
            let pdf = type0_pdf(content, encoding, "[3 [600]]", "/DW 500");
            let page = page_word_boxes(&pdf, 0).expect("parse").expect("page");
            assert!(page.words.is_empty(), "{encoding}: {:?}", page.words);
            assert_eq!(page.omitted, 1, "{encoding}");
        }
    }
}
