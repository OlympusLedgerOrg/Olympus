//! Format-agnostic redaction *segment* abstraction (ADR-0026 §2).
//!
//! A **segment** is a format-defined, independently-redactable unit of a
//! document: a PDF indirect object, a plain-text line-block, or an OOXML
//! package part. Each segment yields exactly one **hiding** leaf
//! (`olympus_crypto::redaction_v4::leaf_for_segment`, a blinded BLAKE3
//! commitment), and the leaves fold into the ADR-0030 **variable-depth**
//! BLAKE3 commitment the V4 signed-Merkle bundle proves over (ADR-0048 step 7).
//!
//! The whole crypto stack downstream of a segment is format-agnostic: the
//! variable-depth fold, the bundle signature, and both offline verifiers consume
//! opaque 32-byte leaves + published blindings — they never see document
//! structure. So **only two operations are format-specific**: parsing bytes into
//! segments ([`Segmenter::extract`]) and producing the redacted artifact
//! ([`Segmenter::apply_redaction`]). Everything else — the Merkle fold, root
//! recompute — lives here once and is shared by every format.
//!
//! The per-segment leaf (identical construction for every format, ADR-0048
//! step 7):
//! ```text
//! content_i = BLAKE3("OLY:REDACT:CONTENT:V1" || lp(u32be(id_i)) || lp(segment_bytes_i))
//! b_i       = BLAKE3_keyed(derive_key("OLY:REDACT:BLIND:V2", secret),
//!                          lp(format) || lp(shard_id) || lp(content_hash) || lp(u32be(id_i)))
//! C_i       = BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content_i) || lp(b_i))
//! leaf_i    = BLAKE3("OLY:REDACT:LEAF:V1" || C_i)
//! ```
//! `id_i` is the segment's `segment_id`: for PDF the indirect-object number,
//! for text the block index. The length-prefix framing (ADR-0005) means
//! part-name / line-index / obj-id keys cannot collide by boundary shifting.
//! The blinding is bound to the manifest's format and shard as well as the
//! document ([`BlindInput`]), because ids repeat across segmentations of one
//! document: object 5 and word 5 must never share a blinding (deep audit
//! A3-P1-1).

use olympus_crypto::redaction_v4::{derive_blinding, leaf_for_segment, BlindingScope};
use thiserror::Error;

#[path = "segment/ooxml.rs"]
pub mod ooxml;
/// Office word segmentation: one leaf per word of every XML part plus one leaf per
/// package part.
#[cfg(feature = "ooxml-word-segmenter")]
#[path = "segment/ooxml_word.rs"]
pub mod ooxml_word;
#[cfg(feature = "ooxml-word-segmenter")]
#[path = "segment/ooxml_word_copies.rs"]
mod ooxml_word_copies;
#[cfg(feature = "ooxml-word-segmenter")]
#[path = "segment/ooxml_word_text.rs"]
pub mod ooxml_word_text;
/// ADR-0029 Phase B word-run segmentation (next-phase; gated, not yet wired into
/// ingest/dispatch — see `docs/plans/visual-box-redaction.md`).
#[cfg(feature = "textrun-segmenter")]
#[path = "segment/pdf_textrun.rs"]
pub mod pdf_textrun;
#[path = "segment/pdf_xref.rs"]
pub mod pdf_xref;
#[path = "segment/text.rs"]
pub mod text;
#[cfg(any(feature = "textrun-segmenter", feature = "xml-segmenter"))]
#[path = "segment/text_copies.rs"]
mod text_copies;
/// RFC-0002 XML word-run segmentation: one leaf per word in character data plus
/// one skeleton leaf over the whole document with the word spans elided.
#[cfg(feature = "xml-segmenter")]
#[path = "segment/xml_word.rs"]
pub mod xml_word;

/// Upper bound on committed segments for the **ADR-0030 V3** variable-depth fold.
/// Pinned (migration-class): a change must land in this module, both offline
/// verifiers, and the cross-language vectors together. Bounds the fold at about
/// 131k node hashes / depth 16 so a pathological document cannot force
/// unbounded work or allocation in the producer or offline verifiers.
/// Operational cap for a single signed-redaction bundle.
///
/// The old 2^20 limit allowed an unauthenticated bundle to force roughly two
/// million node hashes in every offline verifier.  2^16 still leaves
/// ample room for real documents while bounding CPU and allocation costs across
/// the Rust, JavaScript, and in-app verifiers.
pub const MAX_REDACTION_SEGMENTS: usize = 1 << 16; // 65_536
/// Hard cap on bytes any single decompression may produce (PDF FlateDecode of an
/// xref stream / ObjStm, or a ZIP package entry) — a decompression-bomb guard
/// shared by the modern-PDF and OOXML segmenters. Over-cap → `SegmentError`,
/// which routes to the non-redactable chunk fallback at the ingest call site.
pub(crate) const MAX_INFLATE: usize = 64 * 1024 * 1024;

// ── Format tag ────────────────────────────────────────────────────────────────

/// The commitment format persisted on `redaction_segment_manifests.format` and
/// used to dispatch [`apply_redaction`]. Fail-closed: an unrecognised tag is
/// rejected by [`SegmentFormat::from_tag`] rather than defaulting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentFormat {
    /// Traditional-xref PDF; one segment per indirect object (`pdf_objects`).
    PdfObject,
    /// PDF 1.5+ with cross-reference streams / object streams; one segment per
    /// logical indirect object ([`crate::zk::segment::pdf_xref`], ADR-0028).
    PdfXrefStream,
    /// UTF-8 text / Markdown; one segment per line-block ([`text`]).
    TextLine,
    /// OOXML package part ([`ooxml`], ADR-0026 Phase 3).
    OoxmlPart,
    /// PDF word-run granularity — one segment per text word in a page content
    /// stream (ADR-0029 Phase B; `pdf_textrun`). Next-phase: a `pdf-textrun`
    /// manifest/bundle is only produced when the `textrun-segmenter` feature is
    /// built; the tag itself round-trips regardless.
    PdfTextRun,
    /// XML word granularity — one segment per word in character data, plus one
    /// skeleton leaf over the whole document with the word spans elided
    /// (RFC-0002; [`xml_word`]). A manifest is only produced when the
    /// `xml-segmenter` feature is built; the tag itself round-trips regardless.
    XmlWord,
    /// Office word granularity — one segment per word of every XML part, plus one
    /// per package part ([`ooxml_word`]). A manifest is only produced when the
    /// `ooxml-word-segmenter` feature is built; the tag itself round-trips
    /// regardless.
    OoxmlWord,
}

impl SegmentFormat {
    /// The DB / wire tag string. Frozen — these are persisted in
    /// `redaction_segment_manifests.format` and read back across releases.
    pub fn as_tag(&self) -> &'static str {
        match self {
            SegmentFormat::PdfObject => "pdf-object",
            SegmentFormat::PdfXrefStream => "pdf-xref-stream",
            SegmentFormat::TextLine => "text-line",
            SegmentFormat::OoxmlPart => "ooxml-part",
            SegmentFormat::PdfTextRun => "pdf-textrun",
            SegmentFormat::XmlWord => "xml-word",
            SegmentFormat::OoxmlWord => "ooxml-word",
        }
    }

    /// Parse a persisted tag. Returns `None` for an unknown tag (fail-closed).
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "pdf-object" => Some(SegmentFormat::PdfObject),
            "pdf-xref-stream" => Some(SegmentFormat::PdfXrefStream),
            "text-line" => Some(SegmentFormat::TextLine),
            "ooxml-part" => Some(SegmentFormat::OoxmlPart),
            "pdf-textrun" => Some(SegmentFormat::PdfTextRun),
            "xml-word" => Some(SegmentFormat::XmlWord),
            "ooxml-word" => Some(SegmentFormat::OoxmlWord),
            _ => None,
        }
    }
}

// ── Segment + manifest ──────────────────────────────────────────────────────

/// One independently-redactable unit of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Stable segment identifier. **Also the content/blinding key** — the leaf
    /// is keyed by `segment_id.to_be_bytes()`, so this value MUST be the same at
    /// extraction time and when re-deriving a revealed blinding in the bundle.
    /// PDF: the indirect-object number. Text: the 0-based block index.
    pub segment_id: u32,
    /// Optional human-facing label for the producer UI (e.g. a text block's
    /// `"lines 12–18"`, or later an OOXML part name). PDF leaves it `None`
    /// because the obj-id is already the label.
    pub label: Option<String>,
    /// PDF indirect-object generation.  Zero for non-PDF formats and compressed
    /// object-stream members.  This is persisted because a rebuilt traditional
    /// PDF must retain the generation named by its xref table and references.
    pub generation: u16,
    /// Byte offset of the segment in the *original* artifact.
    pub byte_offset: u64,
    /// Byte length of the segment in the *original* artifact.
    pub byte_length: u64,
    /// Lower-hex 32-byte BLAKE3 hiding leaf of the segment.
    pub leaf_hex: String,
}

/// A document's full segment commitment: ordered segments + the ADR-0030
/// variable-depth Merkle root the V3 signed-Merkle bundle proves over.
/// Generalises ADR-0025's `PdfObjectManifest` across formats.
#[derive(Debug, Clone)]
pub struct SegmentManifest {
    pub format: SegmentFormat,
    /// The shard this manifest is committed to. Every leaf's blinding is bound
    /// to it, so the producer must derive revealed blindings with the same
    /// shard ([`SegmentManifest::blinding`]).
    pub shard_id: String,
    /// In commitment order (PDF: obj-id ascending; text: block index ascending).
    /// `segment_id`s are strictly ascending and unique.
    pub segments: Vec<Segment>,
    /// 64-char lower-hex variable-depth Merkle root over the segment leaves —
    /// the ledger leaf and the bundle's `original_root`.
    pub original_root_hex: String,
    /// `⌈log2 N⌉` for `N` segments (ADR-0030 §1).
    pub tree_depth: u8,
    /// The real segment count `N` (ADR-0030 §1 — no fixed padding).
    pub max_leaves: usize,
}

/// `(tree_depth, max_leaves)` for an `N`-segment ADR-0030 variable-depth fold:
/// `depth = ⌈log2 N⌉` and `max_leaves = N` (the real count, no fixed padding).
/// `N` must be `>= 2` (the redactable minimum, ADR-0030 §1).
pub(crate) fn variable_geometry(n: usize) -> (u8, usize) {
    debug_assert!(n >= 2);
    let depth = n.next_power_of_two().trailing_zeros() as u8;
    (depth, n)
}

#[derive(Debug, Error)]
pub enum SegmentError {
    #[error("document could not be parsed as {0}")]
    Unsupported(&'static str),
    #[error("malformed {format} document: {detail}")]
    Malformed {
        format: &'static str,
        detail: String,
    },
    #[error("segment id {0} is not present in the manifest")]
    UnknownSegment(u32),
    #[error("segment {0} byte range is out of bounds for the supplied artifact")]
    OutOfBounds(u32),
    #[error(
        "document has {found} segments, exceeding the {max}-leaf commitment capacity; \
         it cannot be sealed for object-level redaction (ADR-0025)"
    )]
    TooManySegments { found: usize, max: usize },
    #[error(
        "document has {found} redactable segment(s); object-level redaction needs \
         at least {min} (a single-segment document offers no reveal/hide partition) \
         — it routes to the chunk fallback (ADR-0030 §1)"
    )]
    TooFewSegments { found: usize, min: usize },
    #[error("leaf computation failed: {0}")]
    LeafComputationFailed(String),
    #[error(
        "object {id} is a structural PDF object ({kind}); redacting it would corrupt \
         the document — a redacted object is replaced with `null`, and a page-tree \
         node or document root that resolves to `null` is an invalid PDF (strict \
         readers reject it; lenient ones silently drop the page). Object-level \
         redaction targets content objects (images, content streams, fonts), not the \
         page-tree skeleton."
    )]
    StructuralObject { id: u32, kind: &'static str },
    #[error(
        "segment {id} is the structural OOXML part {label:?}; emptying it would \
         produce an invalid Office document"
    )]
    StructuralPart { id: u32, label: String },
    /// A redacted word's text is also readable where no word leaf covers it,
    /// such as a `/ActualText` or `/Alt` entry, document metadata or an
    /// annotation (V8 audit).
    #[error(
        "redacted word segment {id} also appears as readable text in object {object} \
         (for example /ActualText, /Alt, document metadata or an annotation), which \
         word-level redaction cannot hide; {count} redacted word(s) have such a copy. \
         Commit the document at object granularity and redact that object instead"
    )]
    RedactedTextElsewhere { id: u32, object: u32, count: usize },
    /// A redacted word's font does not say which letters its codes stand for, so
    /// the check for readable copies cannot be made.
    #[error(
        "redacted word segment {id} uses a font with no usable text mapping \
         (/ToUnicode), so Olympus cannot tell whether its text also appears elsewhere \
         in the document; {count} redacted word(s) are affected. Commit the document \
         at object granularity and redact whole objects instead"
    )]
    RedactedTextUnreadable { id: u32, count: usize },
    /// A redacted word uses a letter that no visible text uses, in an embedded font
    /// that holds only the letters the document uses.
    #[error(
        "redacted word segment {id} uses a letter that appears nowhere else in its \
         embedded font, and the font would still list that letter; {count} redacted \
         word(s) are affected. Export the document again with complete fonts embedded, \
         or commit it at object granularity and redact the text and its font instead"
    )]
    RedactedLetterInFont { id: u32, count: usize },
    /// Checking what the redaction would leave readable takes too many steps
    /// (`text_copies::MAX_WORK`).
    #[error(
        "this document is too complex to check for what it would still show of the \
         hidden text, for example because many pages share one text in different fonts, \
         so it was not redacted; commit it at object granularity and redact whole objects \
         instead"
    )]
    TooMuchToCheck,
    /// A redacted XML word is also readable in markup, which the skeleton leaf
    /// binds and no word leaf can hide.
    #[error(
        "redacted word segment {id} also appears in the markup on line {line} (an \
         attribute value, comment, CDATA section, processing instruction or entity \
         declaration), which word-level redaction cannot hide; {count} redacted \
         word(s) have such a copy. Remove the copy from the document and commit the \
         edited document instead"
    )]
    RedactedTextInMarkup { id: u32, line: u32, count: usize },
    /// A word of an Office file that a reader recalculates or needs as it is.
    #[error(
        "word segment {id} is a formula, a formula's result, a field code or part of \
         the file's structure, and cannot be hidden"
    )]
    ProtectedText { id: u32 },
    /// Only some pieces of a word that an Office file stores in several runs.
    #[error(
        "word segment {id} is one piece of a visible word that starts at segment \
         {first}; hide all of its pieces or none"
    )]
    SplitWord { id: u32, first: u32 },
    /// A hidden word of an Office file is still readable where the page does not
    /// show it.
    #[error(
        "redacted word segment {id} is also stored in {place}, where it would stay \
         readable; {count} redacted word(s) have such a copy. Hide that copy too if it \
         is listed, or remove it from the document and commit the edited document"
    )]
    RedactedTextInPackage {
        id: u32,
        place: String,
        count: usize,
    },
    /// A part that can repeat hidden words and cannot be searched for them.
    #[error(
        "{label} may show the hidden words and cannot be searched for them (a preview \
         picture, an embedded object or macros); hide segment {id} as well"
    )]
    UnsearchablePart { id: u32, label: String },
    /// The stored character count of an Office file, less the visible text, is the
    /// length of the hidden text.
    #[error(
        "the document properties store how many characters the document has, which \
         gives away the length of the hidden text; hide segment(s) {ids:?} as well"
    )]
    CharacterCount { ids: Vec<u32> },
}

// ── structural-object guard (PDF) ─────────────────────────────────────────────

/// Classify a PDF indirect object's logical body as a *structural* object whose
/// redaction would corrupt the document rather than hide content.
///
/// Both PDF segmenters destroy a redacted object's content by re-emitting it as
/// the literal `null` — the modern path (`pdf_xref`) and the traditional path
/// (`pdf_objects`, ADR-0034 width-hiding rebuild) alike. That is safe for **content**
/// leaves (image XObjects, content streams, fonts, annotations) but catastrophic
/// for the document's structural skeleton:
/// - a `/Type /Page` or `/Type /Pages` node nulled out leaves the page tree
///   pointing at a non-dictionary — strict readers (Adobe, Chrome, Edge) report
///   the file as corrupt; lenient ones (qpdf) silently drop the page;
/// - a nulled `/Type /Catalog` removes the document root entirely.
///
/// Returns the offending kind (for the error message) when `body` is one of those
/// three, so the redaction producer can fail closed **before** emitting a broken
/// artifact. This is a deliberately conservative, fail-closed heuristic: it keys
/// off the object's declared `/Type` (always present on Catalog/Pages/Page from
/// real-world producers). A false positive merely asks the operator to pick a
/// different object; it never lets a structural object through.
pub(crate) fn pdf_structural_object_type(body: &[u8]) -> Option<&'static str> {
    match pdf_object_type_name(body) {
        PdfObjectType::Named(name) => match name.as_slice() {
            b"Catalog" => Some("Catalog — the document root"),
            b"Pages" => Some("Pages — a page-tree node"),
            b"Page" => Some("Page — a whole page"),
            _ => None,
        },
        // Refuse rather than fall through to "not structural": an object whose
        // dictionary we could not walk may well BE a Catalog/Pages/Page, and
        // letting it through is exactly the artifact-corrupting outcome this
        // gate exists to prevent.
        PdfObjectType::Unparseable => Some("unparseable — dictionary nesting exceeds the cap"),
        PdfObjectType::Absent => None,
    }
}

/// Maximum nesting depth walked by [`pdf_object_type_name`]. Alternating
/// dict/array nesting recurses; without this cap `[<<[<<…` overflows the stack.
/// Matches `MAX_PAGE_TREE_DEPTH` in `pdf_describe.rs` and `MAX_PDF_VALUE_DEPTH`
/// in `pdf_objects.rs`.
const MAX_PDF_DICT_DEPTH: usize = 64;

/// Outcome of reading an object's `/Type` ([`pdf_object_type_name`]).
///
/// `Absent` and `Unparseable` are deliberately distinct. Callers that require a
/// specific type (`Catalog`, `XRef`, …) may treat both as "not it", but callers
/// deciding whether an object is *safe to redact* must not: `Absent` means the
/// object is known not to be structural, while `Unparseable` means nothing is
/// known and the only safe answer is to refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PdfObjectType {
    /// `/Type` read as a complete, `#xx`-decoded name token.
    Named(Vec<u8>),
    /// The leading dictionary was walked and declared no usable `/Type`.
    Absent,
    /// The dictionary nests past [`MAX_PDF_DICT_DEPTH`] and was not walked.
    Unparseable,
}

impl PdfObjectType {
    /// Whether the object declares exactly this `/Type`. `Unparseable` answers
    /// `false`, so a caller demanding a specific type fails closed.
    pub(crate) fn is(&self, name: &[u8]) -> bool {
        matches!(self, PdfObjectType::Named(n) if n.as_slice() == name)
    }
}

/// Decode one PDF name token (without its leading slash). PDF names may encode
/// any byte as `#xx`; comparisons on the raw spelling therefore create parser
/// differentials such as `/C#61talog` versus `/Catalog`.
pub(crate) fn decode_pdf_name(raw: &[u8]) -> Option<Vec<u8>> {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'#' {
            let hi = hex(*raw.get(i + 1)?)?;
            let lo = hex(*raw.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Read the `/Type` name value from a PDF object's leading dictionary as a
/// complete, delimiter-terminated token, returned WITHOUT its leading `/`.
///
/// Parsing the value as a full name token (not a substring `find`) is what keeps
/// `/Page` from matching the prefix of `/Pages`. The first `/Type` occurrence is
/// the object's own type in real PDFs (a stream object's `/Type` lives in the dict
/// that precedes the `stream` keyword), so scanning the whole body is sufficient.
pub(crate) fn pdf_object_type_name(body: &[u8]) -> PdfObjectType {
    fn is_ws(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x00)
    }
    fn is_delim(b: u8) -> bool {
        matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
    }
    /// Index of the next token byte, skipping whitespace AND `%` comments.
    ///
    /// Comments are legal anywhere a token may appear, including between a key
    /// and its value inside a dictionary. Skipping whitespace only (the former
    /// behaviour of this helper) left the walk pointing at the `%`, where
    /// [`skip_value`]'s fallback arm consumed a single byte and resumed INSIDE
    /// the comment text — so comment bytes were parsed as dictionary structure.
    /// The sibling tokenizers in `pdf_objects.rs` and `segment/pdf_xref.rs`
    /// have always skipped comments here; this one was the outlier.
    fn skip_ws_comments(b: &[u8], mut i: usize) -> usize {
        loop {
            while i < b.len() && is_ws(b[i]) {
                i += 1;
            }
            if b.get(i) != Some(&b'%') {
                return i;
            }
            while i < b.len() && !matches!(b[i], b'\r' | b'\n') {
                i += 1;
            }
        }
    }
    /// Index just past a name token whose `/` is at `i-1` (i.e. `i` points at the
    /// first name char). Runs until whitespace or a delimiter.
    fn name_end(b: &[u8], mut i: usize) -> usize {
        while i < b.len() && !is_ws(b[i]) && !is_delim(b[i]) {
            i += 1;
        }
        i
    }
    /// Index just past a `(...)` literal string starting at `i` (`b[i] == '('`),
    /// honouring `\`-escapes and balanced inner parens.
    fn skip_lit_str(b: &[u8], mut i: usize) -> usize {
        i += 1;
        let mut depth = 1usize;
        while i < b.len() && depth > 0 {
            match b[i] {
                b'\\' => i += 2,
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        i
    }
    /// Skip a bracketed group starting at `i` — a dict `<<…>>` (`array == false`)
    /// or an array `[…]` (`array == true`) — recursing into nested groups of
    /// EITHER kind and honouring literal strings, hex strings, and comments, so a
    /// `>>`/`]` inside a string or a differently-typed nested group can't end it
    /// early.
    ///
    /// Same-kind nesting is counted iteratively by `depth`, but alternating kinds
    /// (`[<<[<<…`) recurse across the dict/array boundary — one frame per ~1.5
    /// input bytes. `frames` caps that recursion at [`MAX_PDF_DICT_DEPTH`];
    /// exceeding it returns `None`, which the caller must treat as *unparseable*
    /// rather than as an absent `/Type` (see [`PdfObjectType::Unparseable`]).
    fn skip_group(b: &[u8], mut i: usize, array: bool, frames: usize) -> Option<usize> {
        if frames > MAX_PDF_DICT_DEPTH {
            return None;
        }
        i += if array { 1 } else { 2 };
        let mut depth = 1usize;
        while i < b.len() && depth > 0 {
            let c = b[i];
            if c == b'<' && b.get(i + 1) == Some(&b'<') {
                if array {
                    i = skip_group(b, i, false, frames + 1)?; // nested dict inside an array
                } else {
                    depth += 1;
                    i += 2;
                }
            } else if c == b'>' && b.get(i + 1) == Some(&b'>') {
                if array {
                    i += 2;
                } else {
                    depth -= 1;
                    i += 2;
                }
            } else if c == b'[' {
                if array {
                    depth += 1;
                    i += 1;
                } else {
                    i = skip_group(b, i, true, frames + 1)?; // nested array inside a dict
                }
            } else if c == b']' {
                if array {
                    depth -= 1;
                    i += 1;
                } else {
                    i += 1;
                }
            } else if c == b'(' {
                i = skip_lit_str(b, i);
            } else if c == b'<' {
                i += 1;
                while i < b.len() && b[i] != b'>' {
                    i += 1;
                }
                i += 1;
            } else if c == b'%' {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        Some(i)
    }
    /// Index just past ONE dictionary value object beginning at `i`. `None` when
    /// the value nests past [`MAX_PDF_DICT_DEPTH`].
    fn skip_value(b: &[u8], i: usize) -> Option<usize> {
        let i = skip_ws_comments(b, i);
        if i >= b.len() {
            return Some(i);
        }
        Some(match b[i] {
            b'/' => name_end(b, i + 1),
            b'(' => skip_lit_str(b, i),
            b'<' if b.get(i + 1) == Some(&b'<') => skip_group(b, i, false, 1)?,
            b'<' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'>' {
                    j += 1;
                }
                j + 1
            }
            b'[' => skip_group(b, i, true, 1)?,
            c if c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.') => {
                // a number, possibly the head of an `N G R` indirect reference
                let num = |b: &[u8], mut i: usize| {
                    while i < b.len()
                        && (b[i].is_ascii_digit()
                            || matches!(b[i], b'+' | b'-' | b'.' | b'e' | b'E'))
                    {
                        i += 1;
                    }
                    i
                };
                let e = num(b, i);
                let g = skip_ws_comments(b, e);
                if g < b.len() && b[g].is_ascii_digit() {
                    let g2 = num(b, g);
                    let r = skip_ws_comments(b, g2);
                    if b.get(r) == Some(&b'R')
                        && (r + 1 >= b.len() || is_ws(b[r + 1]) || is_delim(b[r + 1]))
                    {
                        return Some(r + 1); // consumed `N G R`
                    }
                }
                e
            }
            // bool / null keyword
            _ => {
                let mut j = i;
                while j < b.len() && b[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > i {
                    j
                } else {
                    i + 1
                }
            }
        })
    }

    // Walk the OUTER dictionary's key→value pairs. `/Type` matched here is the
    // object's own type; a `/Type` inside a value (nested dict/array), a literal
    // string, a hex string, a comment, or the stream payload (after `>>`) is
    // skipped by `skip_value` / never reached.
    let open = match body.windows(2).position(|w| w == b"<<") {
        Some(p) => p + 2,
        None => return PdfObjectType::Absent,
    };
    let mut i = open;
    loop {
        i = skip_ws_comments(body, i);
        if i >= body.len() {
            return PdfObjectType::Absent;
        }
        match body[i] {
            // dict closed, no /Type
            b'>' if body.get(i + 1) == Some(&b'>') => return PdfObjectType::Absent,
            b'%' => {
                while i < body.len() && body[i] != b'\n' && body[i] != b'\r' {
                    i += 1;
                }
            }
            b'/' => {
                let ks = i + 1;
                let ke = name_end(body, ks);
                if decode_pdf_name(&body[ks..ke]).as_deref() == Some(b"Type") {
                    let vi = skip_ws_comments(body, ke);
                    if vi < body.len() && body[vi] == b'/' {
                        let vs = vi + 1;
                        return match decode_pdf_name(&body[vs..name_end(body, vs)]) {
                            Some(name) => PdfObjectType::Named(name),
                            // an invalid `#xx` escape — not a decodable name
                            None => PdfObjectType::Absent,
                        };
                    }
                    return PdfObjectType::Absent; // `/Type` present, value is not a name
                }
                // Skip this key's value and land on the next key. A `None` here is
                // the depth cap, NOT an absent `/Type`: reporting `Absent` would
                // classify the object as non-structural and let a redaction
                // through, so it gets its own outcome.
                match skip_value(body, ke) {
                    Some(next) => i = next,
                    None => return PdfObjectType::Unparseable,
                }
            }
            _ => return PdfObjectType::Absent, // expected a key name; malformed dict
        }
    }
}

/// Whether a PDF indirect object is a structural container (object stream or
/// cross-reference stream) that must never be committed or re-emitted.
///
/// Classification is by **shape, not declared type alone** (audit Slice 2 H1):
/// a container whose first `/Type` reads `/Annot`, whose `/Type` is absent or
/// non-name, or which sits in a traditional xref table was previously committed
/// as ordinary content and re-emitted verbatim, carrying a redacted member's
/// packed plaintext through inside its compressed stream. An object is a
/// container when **any** outer `/Type` value (duplicate keys included) decodes
/// to `ObjStm`/`XRef`, or its outer dict carries the ObjStm shape (`/N` +
/// `/First` integers and a stream) or the xref-stream shape (`/W` + `/Size`
/// and a stream) regardless of `/Type`. Duplicate `/Type` keys are tolerated
/// only in the fail-closed direction: every value is scanned, so a benign
/// first value cannot shadow a container second one.
///
/// `None` means the outer dictionary could not be walked (nesting past
/// [`MAX_PDF_DICT_DEPTH`] or malformed); callers must reject rather than treat
/// the object as content, mirroring [`PdfObjectType::Unparseable`].
pub(crate) fn pdf_object_is_structural_container(body: &[u8]) -> Option<bool> {
    fn is_ws(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x00)
    }
    fn is_delim(b: u8) -> bool {
        matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
    }
    fn skip_ws_comments(b: &[u8], mut i: usize) -> usize {
        loop {
            while i < b.len() && is_ws(b[i]) {
                i += 1;
            }
            if b.get(i) != Some(&b'%') {
                return i;
            }
            while i < b.len() && !matches!(b[i], b'\r' | b'\n') {
                i += 1;
            }
        }
    }
    fn name_end(b: &[u8], mut i: usize) -> usize {
        while i < b.len() && !is_ws(b[i]) && !is_delim(b[i]) {
            i += 1;
        }
        i
    }
    /// Skip one value starting at `i`, tracking bracket depth iteratively and
    /// honouring literal/hex strings and comments. `None` for malformed values
    /// or when the depth cap is exceeded.
    fn skip_value(b: &[u8], mut i: usize) -> Option<usize> {
        i = skip_ws_comments(b, i);
        match b.get(i) {
            None | Some(b']' | b'>') => None,
            Some(b'/') => Some(name_end(b, i + 1)),
            Some(b'(') => {
                i += 1;
                let mut depth = 1usize;
                while i < b.len() && depth > 0 {
                    match b[i] {
                        b'\\' => i += 2,
                        b'(' => {
                            depth += 1;
                            i += 1;
                        }
                        b')' => {
                            depth -= 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                (depth == 0).then_some(i)
            }
            Some(b'<') if b.get(i + 1) != Some(&b'<') => {
                while i < b.len() && b[i] != b'>' {
                    i += 1;
                }
                (i < b.len()).then_some(i + 1)
            }
            Some(b'<') | Some(b'[') => {
                let mut closers = [0; MAX_PDF_DICT_DEPTH];
                let mut depth = 0usize;
                while i < b.len() {
                    match b[i] {
                        b'<' if b.get(i + 1) == Some(&b'<') => {
                            *closers.get_mut(depth)? = b'>';
                            depth += 1;
                            i += 2;
                        }
                        b'[' => {
                            *closers.get_mut(depth)? = b']';
                            depth += 1;
                            i += 1;
                        }
                        c @ (b'>' | b']') => {
                            depth = depth.checked_sub(1)?;
                            if closers[depth] != c || (c == b'>' && b.get(i + 1) != Some(&b'>')) {
                                return None;
                            }
                            i += if c == b'>' { 2 } else { 1 };
                            if depth == 0 {
                                return Some(i);
                            }
                        }
                        b'(' => i = skip_value(b, i)?,
                        b'<' => i = skip_value(b, i)?,
                        b'%' => i = skip_ws_comments(b, i),
                        _ => i += 1,
                    }
                }
                None
            }
            Some(_) => {
                // Number (possibly an `N G R` reference), bool, or null: one
                // token, plus the reference tail when present.
                let start = i;
                while i < b.len() && !is_ws(b[i]) && !is_delim(b[i]) {
                    i += 1;
                }
                if i == start {
                    return Some(i + 1);
                }
                let g = skip_ws_comments(b, i);
                let mut g2 = g;
                while g2 < b.len() && b[g2].is_ascii_digit() {
                    g2 += 1;
                }
                if g2 > g {
                    let r = skip_ws_comments(b, g2);
                    if b.get(r) == Some(&b'R')
                        && (r + 1 >= b.len() || is_ws(b[r + 1]) || is_delim(b[r + 1]))
                    {
                        return Some(r + 1);
                    }
                }
                Some(i)
            }
        }
    }

    // No dictionary at all (a number, string, array, …) cannot be a container.
    let start = skip_ws_comments(body, 0);
    if body.get(start..start + 2) != Some(b"<<") {
        return Some(false);
    }
    let mut i = start + 2;
    let (mut type_container, mut has_n, mut has_first, mut has_w, mut has_size) =
        (false, false, false, false, false);
    loop {
        i = skip_ws_comments(body, i);
        if body.get(i..i + 2) == Some(b">>") {
            let after = skip_ws_comments(body, i + 2);
            let has_stream = body[after..].starts_with(b"stream")
                && body.get(after + 6).is_some_and(|&c| is_ws(c) || c == b'%');
            return Some(
                type_container || (has_stream && ((has_n && has_first) || (has_w && has_size))),
            );
        }
        if body.get(i) != Some(&b'/') {
            return None; // malformed outer dict — cannot show non-container
        }
        let ks = i + 1;
        let ke = name_end(body, ks);
        let key = decode_pdf_name(&body[ks..ke])?;
        let vi = skip_ws_comments(body, ke);
        // Capture the value's shape before skipping it: a name, a bare
        // non-negative integer (not an `N G R` reference), or an array.
        let value_name = (body.get(vi) == Some(&b'/'))
            .then(|| decode_pdf_name(&body[vi + 1..name_end(body, vi + 1)]))
            .flatten();
        let digits = vi + usize::from(body.get(vi) == Some(&b'+'));
        let mut ve = digits;
        while ve < body.len() && body[ve].is_ascii_digit() {
            ve += 1;
        }
        let next = skip_value(body, vi)?;
        let bare_int = ve > digits && next == ve;
        match key.as_slice() {
            b"Type" => {
                if matches!(value_name.as_deref(), Some(b"ObjStm") | Some(b"XRef")) {
                    type_container = true;
                }
            }
            b"N" => has_n |= bare_int,
            b"First" => has_first |= bare_int,
            b"W" => has_w |= body.get(vi) == Some(&b'['),
            b"Size" => has_size |= bare_int,
            _ => {}
        }
        i = next;
    }
}

// ── The per-format contract ───────────────────────────────────────────────────

/// The byte span of one segment in the **produced (redacted) artifact** —
/// the `artifact_offset` / `artifact_length` the ADR-0030 §2a V3 bundle ships per
/// segment so a recipient verifier reconstructs each revealed leaf by a direct
/// slice (`artifact[offset .. offset + length]`) and the per-format
/// `content_bytes` rule (ADR-0030 §3). Returned for **every** segment (revealed
/// and redacted) by [`Segmenter::apply_redaction_with_spans`], in the manifest's
/// ascending `segment_id` order. The span of a redacted segment points at its
/// destroyed region (its `leaf_hex` is authoritative, the bytes are advisory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentSpan {
    pub segment_id: u32,
    pub artifact_offset: u64,
    pub artifact_length: u64,
}

/// What a segmenter needs to blind its leaves: the deployment's redaction
/// blind secret and the shard the manifest will be committed to. The segmenter
/// adds its own format tag and the document's content hash, so every blinding
/// is bound to the whole [`BlindingScope`] (deep audit A3-P1-1).
#[derive(Clone, Copy)]
pub struct BlindInput<'a> {
    pub secret: &'a [u8],
    pub shard_id: &'a str,
}

impl std::fmt::Debug for BlindInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindInput")
            .field("secret", &"<redacted>")
            .field("shard_id", &self.shard_id)
            .finish()
    }
}

impl BlindInput<'_> {
    /// The blinding scope for one manifest of `format` over the document whose
    /// raw content hash is `content_hash`.
    pub fn scope<'s>(&'s self, format: SegmentFormat, content_hash: &'s [u8]) -> BlindingScope<'s> {
        BlindingScope {
            format_tag: format.as_tag(),
            shard_id: self.shard_id,
            content_hash,
        }
    }

    /// The hiding leaf of segment `segment_id` with bytes `segment_bytes`.
    pub fn leaf(
        &self,
        format: SegmentFormat,
        content_hash: &[u8],
        segment_id: u32,
        segment_bytes: &[u8],
    ) -> [u8; 32] {
        leaf_for_segment(
            segment_id,
            segment_bytes,
            self.secret,
            &self.scope(format, content_hash),
        )
    }

    /// The blinding of segment `segment_id`, secret while the segment is hidden.
    pub fn blinding(
        &self,
        format: SegmentFormat,
        content_hash: &[u8],
        segment_id: u32,
    ) -> zeroize::Zeroizing<[u8; 32]> {
        derive_blinding(self.secret, &self.scope(format, content_hash), segment_id)
    }
}

/// The format-specific operations the redaction producer needs. One impl per
/// supported format; the rest of the pipeline is format-agnostic.
pub trait Segmenter {
    /// Which [`SegmentFormat`] this segmenter produces.
    fn format(&self) -> SegmentFormat;

    /// Parse `bytes` into ordered segments, compute each hiding leaf from
    /// `blind` under this segmenter's own format tag, and fold the commitment
    /// root. Pure byte ops — no renderer, no native lib (ADR-0026 §Security).
    fn extract(&self, bytes: &[u8], blind: BlindInput<'_>)
        -> Result<SegmentManifest, SegmentError>;

    /// Produce a redacted artifact with `redacted_ids` removed/zeroed, keeping
    /// every non-redacted segment's committed leaf reproducible (PDF/text: the
    /// other segments' bytes are byte-identical to the input).
    fn apply_redaction(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<Vec<u8>, SegmentError>;

    /// Like [`apply_redaction`](Segmenter::apply_redaction) but also returns each
    /// segment's byte span in the **produced** artifact (ADR-0030 §2a), so the V3
    /// producer can publish `artifact_offset` / `artifact_length` and the offline
    /// verifier reconstructs revealed leaves byte-exactly.
    ///
    /// The default impl is the trivial in-place fallback (output span == original
    /// committed span). Under ADR-0034 **every** live format is a re-emit format —
    /// `text-line` (fixed-width token), `pdf-object` (width-hiding rebuild),
    /// `pdf-xref-stream`, and `ooxml-part` all **override** this and report the
    /// produced offsets from the rebuilt artifact. The default is retained only for
    /// a hypothetical future strictly-in-place format.
    fn apply_redaction_with_spans(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        let artifact = self.apply_redaction(bytes, manifest, redacted_ids)?;
        let spans = manifest
            .segments
            .iter()
            .map(|s| SegmentSpan {
                segment_id: s.segment_id,
                artifact_offset: s.byte_offset,
                artifact_length: s.byte_length,
            })
            .collect();
        Ok((artifact, spans))
    }
}

// ── Redaction granularity (caller opt-in) ─────────────────────────────────────

/// How finely a PDF is cut into redactable segments at ingest. **Caller-chosen,
/// not auto-detected** (ADR-0029 B1, revised): the default is the conservative
/// whole-object granularity every release has shipped; word-level is opt-in.
///
/// Non-PDF formats (text, OOXML) have a single natural granularity and ignore
/// this — it only steers the `%PDF-` dispatch in [`segment_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedactionGranularity {
    /// One segment per PDF indirect object (traditional-xref → modern fallback).
    /// The default: a whole image / content stream / font is the redactable unit,
    /// exactly as before word-level segmentation existed.
    #[default]
    Object,
    /// One segment per text **word** in a page content stream (`pdf-textrun`,
    /// ADR-0029 Phase B). Only honoured when the `textrun-segmenter` feature is
    /// built; a PDF with `< 2` extractable text runs (or an unparsable structure)
    /// fails closed back to the object schemes, so requesting `Word` never
    /// regresses a PDF the object path already handled. With the feature off,
    /// `Word` is a no-op alias for `Object`.
    Word,
}

impl RedactionGranularity {
    /// Parse the wire/form value (`"object"` | `"word"`). Fail-closed: an unknown
    /// value returns `None` so the caller can reject it rather than defaulting.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "object" => Some(RedactionGranularity::Object),
            "word" => Some(RedactionGranularity::Word),
            _ => None,
        }
    }
}

// ── Detection + dispatch ──────────────────────────────────────────────────────

/// Sniff the format of `bytes` for the *ingest* commitment path.
///
/// `%PDF-` → PDF (a malformed / cross-reference-stream PDF is still routed here
/// and surfaces its own parse error, so an unsupported PDF falls back to the
/// chunk commitment at the call site rather than being mis-segmented). A ZIP
/// carrying an OOXML `[Content_Types].xml` part → OOXML. Valid UTF-8 that is not
/// one of the above → text. Everything else (plain ZIPs, images, opaque
/// binaries) → `None`: committed but not object-redactable.
pub fn detect_format(bytes: &[u8]) -> Option<SegmentFormat> {
    if bytes.starts_with(b"%PDF-") {
        return Some(SegmentFormat::PdfObject);
    }
    if looks_like_ooxml(bytes) {
        return Some(SegmentFormat::OoxmlPart);
    }
    // RFC-0002: a UTF-8 document that opens with an `<?xml` declaration is
    // routed to word segmentation — the ONE deliberate format move this
    // feature makes: such a file committed as `text-line` before. Deliberately
    // narrow elsewhere: a declaration-less `<root>` document, HTML, and code
    // files stay on `text-line`. Gated: without the feature there is no
    // segmenter for the tag, and `segment_document_with` would panic on it.
    #[cfg(feature = "xml-segmenter")]
    {
        if looks_like_xml(bytes) {
            return Some(SegmentFormat::XmlWord);
        }
    }
    if std::str::from_utf8(bytes).is_ok() && !bytes.is_empty() {
        return Some(SegmentFormat::TextLine);
    }
    None
}

/// RFC-0002 detection: optional UTF-8 BOM, optional leading XML whitespace, then
/// an `<?xml` declaration. The delimiter check stops `<?xmlfoo` matching.
#[cfg(feature = "xml-segmenter")]
fn looks_like_xml(bytes: &[u8]) -> bool {
    let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut i = 0usize;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    let rest = &b[i..];
    // Valid UTF-8 is part of the sniff, not just the prefix: the XML segmenter
    // refuses non-UTF-8, and falling through to "no segmenter" here saves the
    // caller from fetching a blind secret for bytes that can only end as a
    // chunk commitment anyway.
    std::str::from_utf8(bytes).is_ok()
        && rest.starts_with(b"<?xml")
        && rest
            .get(5)
            .copied()
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'?'))
}

/// Cheap OOXML sniff: a ZIP (`PK\x03\x04`) that names an OOXML content-types
/// part. The segmenter does the authoritative parse; a false positive here just
/// routes to the OOXML extractor, which errors and falls back to chunk.
fn looks_like_ooxml(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"PK\x03\x04") {
        return false;
    }
    // `[Content_Types].xml` is mandatory in every OPC/OOXML package and is
    // conventionally the first entry; its name appears verbatim in the ZIP.
    bytes
        .windows(b"[Content_Types].xml".len())
        .any(|w| w == b"[Content_Types].xml")
}

/// The [`Segmenter`] for a format — used to dispatch [`apply_redaction`] from a
/// loaded manifest's `format`.
pub fn segmenter_for(format: SegmentFormat) -> Option<Box<dyn Segmenter>> {
    match format {
        SegmentFormat::PdfObject => Some(Box::new(crate::zk::pdf_objects::PdfSegmenter)),
        SegmentFormat::PdfXrefStream => Some(Box::new(pdf_xref::ModernPdfSegmenter)),
        SegmentFormat::TextLine => Some(Box::new(text::TextSegmenter)),
        SegmentFormat::OoxmlPart => Some(Box::new(ooxml::OoxmlSegmenter)),
        #[cfg(feature = "textrun-segmenter")]
        SegmentFormat::PdfTextRun => Some(Box::new(pdf_textrun::PdfTextRunSegmenter)),
        #[cfg(not(feature = "textrun-segmenter"))]
        SegmentFormat::PdfTextRun => None,
        #[cfg(feature = "xml-segmenter")]
        SegmentFormat::XmlWord => Some(Box::new(xml_word::XmlWordSegmenter)),
        #[cfg(not(feature = "xml-segmenter"))]
        SegmentFormat::XmlWord => None,
        #[cfg(feature = "ooxml-word-segmenter")]
        SegmentFormat::OoxmlWord => Some(Box::new(ooxml_word::OoxmlWordSegmenter)),
        #[cfg(not(feature = "ooxml-word-segmenter"))]
        SegmentFormat::OoxmlWord => None,
    }
}

/// Segment a document for the **ingest** commitment at the default
/// ([`RedactionGranularity::Object`]) granularity. Thin wrapper over
/// [`segment_document_with`] for the common caller that does not opt into
/// word-level segmentation.
pub fn segment_document(
    bytes: &[u8],
    blind: BlindInput<'_>,
) -> Result<SegmentManifest, SegmentError> {
    segment_document_with(bytes, blind, RedactionGranularity::default())
}

/// Segment a document for the **ingest** commitment: detect the format and run
/// the matching segmenter at the caller-chosen `granularity`.
///
/// For a `%PDF-` file the granularity is **opt-in, not auto-detected**
/// (ADR-0029 B1, revised):
/// - [`RedactionGranularity::Object`] (default) runs the object schemes only —
///   **traditional-xref** first, then **modern** cross-reference-stream / ObjStm
///   (ADR-0028) — exactly as before word-level segmentation existed.
/// - [`RedactionGranularity::Word`] prefers the word-run segmenter
///   (`pdf-textrun`, ADR-0029 Phase B; only when the `textrun-segmenter` feature
///   is built) so sub-page text can be redacted, then **fails closed** to the
///   same object schemes for a PDF with no extractable text runs.
///
/// Non-PDF formats (text, OOXML, XML) have one natural granularity and ignore
/// the parameter. The format tag recorded on the returned manifest reflects
/// whichever scheme succeeded, so the producer dispatches the right redaction
/// path.
///
/// **XML fallback (RFC-0002).** An `<?xml` document that `xml-word` cannot take
/// (no words to hide, over the segment cap, or an unparsable token) is committed
/// as `text-line` instead, exactly as it was before the XML format existed. That
/// is deliberate: detection is a sniff, not a promise, and a word-granularity
/// failure must not demote an upload below the format it used to get. Bytes that
/// are not valid UTF-8 cannot be `text-line` either and fall through to the
/// caller's chunk commitment. Any other error (unsupported, malformed,
/// over-capacity) is returned to the caller, which falls back to the chunk
/// commitment.
pub fn segment_document_with(
    bytes: &[u8],
    blind: BlindInput<'_>,
    granularity: RedactionGranularity,
) -> Result<SegmentManifest, SegmentError> {
    match detect_format(bytes) {
        Some(SegmentFormat::PdfObject) => pdf_segment(bytes, blind, granularity),
        #[cfg(feature = "xml-segmenter")]
        Some(SegmentFormat::XmlWord) => match xml_word::XmlWordSegmenter.extract(bytes, blind) {
            Ok(manifest) => Ok(manifest),
            Err(xml_err) => {
                if std::str::from_utf8(bytes).is_ok() && !bytes.is_empty() {
                    tracing::info!(
                        error = %xml_err,
                        "xml-word extraction failed; committing the document as text-line"
                    );
                    text::TextSegmenter.extract(bytes, blind)
                } else {
                    Err(xml_err)
                }
            }
        },
        // An Office file whose words cannot be committed keeps the part granularity
        // it had before the word format existed, for the reason given above.
        #[cfg(feature = "ooxml-word-segmenter")]
        Some(SegmentFormat::OoxmlPart) => ooxml_word::OoxmlWordSegmenter
            .extract(bytes, blind)
            .or_else(|word_error| {
                tracing::info!(
                    %word_error,
                    "ooxml-word extraction failed; committing the document as ooxml-part"
                );
                ooxml::OoxmlSegmenter.extract(bytes, blind)
            }),
        Some(other) => segmenter_for(other)
            .expect("detected format always has a segmenter")
            .extract(bytes, blind),
        None => Err(SegmentError::Unsupported("unknown")),
    }
}

/// PDF segmentation dispatch. `Object` runs the object ladder only (traditional
/// → modern); `Word` prefers the word-run segmenter (when built) and fails closed
/// to that same object ladder. Word-level extraction fails closed for a PDF with
/// no (or `< 2`) text runs or an unparsable structure, so the `or_else` chain
/// transparently demotes such documents to the object schemes — opting into
/// `Word` never regresses a PDF the object path already handled. With the feature
/// off, `Word` is compiled down to the object ladder.
///
/// **The demotion is logged with its cause.** It used to be an `or_else` that
/// discarded the word-path error, which left an operator whose `granularity=word`
/// request came back at object granularity with no signal anywhere — not in the
/// response, which carries no format, and not in the logs. The surrounding call
/// site in `api::ingest::files::snapshot` says of its own fallback that it is
/// "explicit, never silent"; this one was the exception. The reasons are
/// routine and benign (a scanned PDF with no text, a document past
/// [`MAX_REDACTION_SEGMENTS`]), which is exactly why they are `info!` rather than
/// an error — but "benign" is not the same as "not worth recording", and the
/// operator's expectation was not met either way.
fn pdf_segment(
    bytes: &[u8],
    blind: BlindInput<'_>,
    granularity: RedactionGranularity,
) -> Result<SegmentManifest, SegmentError> {
    let object = || {
        crate::zk::pdf_objects::PdfSegmenter
            .extract(bytes, blind)
            .or_else(|_| pdf_xref::ModernPdfSegmenter.extract(bytes, blind))
    };
    match granularity {
        RedactionGranularity::Object => object(),
        RedactionGranularity::Word => {
            #[cfg(feature = "textrun-segmenter")]
            {
                match pdf_textrun::PdfTextRunSegmenter.extract(bytes, blind) {
                    Ok(manifest) => Ok(manifest),
                    Err(word_error) => {
                        tracing::info!(
                            %word_error,
                            "granularity=word requested but word segmentation declined; \
                             demoting to the object scheme"
                        );
                        object()
                    }
                }
            }
            #[cfg(not(feature = "textrun-segmenter"))]
            {
                // Not a demotion to report: without the feature there is no word
                // segmenter to decline, so `Word` *is* the object ladder.
                object()
            }
        }
    }
}

/// Produce the redacted artifact for an already-loaded manifest, dispatching on
/// its `format`. The single entry point the producer endpoints call.
pub fn apply_redaction(
    bytes: &[u8],
    manifest: &SegmentManifest,
    redacted_ids: &[u32],
) -> Result<Vec<u8>, SegmentError> {
    let segmenter = segmenter_for(manifest.format)
        .ok_or(SegmentError::Unsupported(manifest.format.as_tag()))?;
    segmenter.apply_redaction(bytes, manifest, redacted_ids)
}

/// Produce the redacted artifact **and** each segment's byte span in it
/// (ADR-0030 §2a), dispatching on `manifest.format`. The entry point the V3
/// `/redaction/redact` producer calls to populate the bundle's per-segment
/// `artifact_offset` / `artifact_length`.
pub fn apply_redaction_with_spans(
    bytes: &[u8],
    manifest: &SegmentManifest,
    redacted_ids: &[u32],
) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
    let segmenter = segmenter_for(manifest.format)
        .ok_or(SegmentError::Unsupported(manifest.format.as_tag()))?;
    segmenter.apply_redaction_with_spans(bytes, manifest, redacted_ids)
}

// ── Shared Merkle math (format-agnostic) ──────────────────────────────────────

impl SegmentManifest {
    /// The blinding of segment `segment_id`, derived under this manifest's
    /// format and shard. The producer publishes it for a revealed segment, so
    /// it must reproduce the blinding the segmenter used for that leaf.
    pub fn blinding(
        &self,
        blind_secret: &[u8],
        content_hash: &[u8],
        segment_id: u32,
    ) -> zeroize::Zeroizing<[u8; 32]> {
        BlindInput {
            secret: blind_secret,
            shard_id: &self.shard_id,
        }
        .blinding(self.format, content_hash, segment_id)
    }

    /// Decode the `leaf_hex` of every segment into the `N` **real** leaves (no
    /// padding) in commitment order. Each leaf is a raw 32-byte BLAKE3 output
    /// (ADR-0048 step 7), so a persisted `leaf_hex` that does not decode to
    /// exactly 32 bytes fails closed rather than being padded or truncated.
    /// Rejects `> MAX_REDACTION_SEGMENTS` segments.
    pub(crate) fn leaves(&self) -> Result<Vec<[u8; 32]>, SegmentError> {
        if self.segments.len() > MAX_REDACTION_SEGMENTS {
            return Err(SegmentError::TooManySegments {
                found: self.segments.len(),
                max: MAX_REDACTION_SEGMENTS,
            });
        }
        self.segments
            .iter()
            .map(|s| {
                let bytes = hex::decode(&s.leaf_hex)
                    .map_err(|e| SegmentError::LeafComputationFailed(e.to_string()))?;
                <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                    SegmentError::LeafComputationFailed(format!(
                        "leaf_hex decodes to {} bytes (want 32)",
                        bytes.len()
                    ))
                })
            })
            .collect()
    }

    /// Recompute the commitment root from the segment leaves and return it as
    /// lower-hex: the variable-depth BLAKE3 fold. Callers that load a persisted
    /// manifest MUST assert this equals `original_root_hex` before issuing a
    /// bundle (F-RD-2).
    pub fn recompute_root(&self) -> Result<String, SegmentError> {
        Ok(hex::encode(variable_depth_fold_root(&self.leaves()?)?))
    }
}

/// The variable-depth commitment fold the V5 redaction bundle proves over
/// (ADR-0030 §1 shape, ADR-0048 step 7 hashes).
///
/// Pads the `N` real leaves (already in ascending `segment_id` order) up to
/// `2^⌈log2 N⌉` with 32 zero bytes, folds pairs with
/// `BLAKE3("OLY:REDACT:NODE:V1" || left || right)`, and binds `N` over the top
/// node with `BLAKE3("OLY:REDACT:ROOT:V1" || u32be(N) || top)`; see
/// [`olympus_crypto::redaction_v4::fold_root`].
///
/// Rejects `N < 2` ([`SegmentError::TooFewSegments`] → chunk fallback) and
/// `N > MAX_REDACTION_SEGMENTS` ([`SegmentError::TooManySegments`]).
pub(crate) fn variable_depth_fold_root(leaves: &[[u8; 32]]) -> Result<[u8; 32], SegmentError> {
    use olympus_crypto::redaction_v4::{fold_root, RedactionFoldError};
    fold_root(leaves).map_err(|e| match e {
        RedactionFoldError::TooFewSegments { found, min } => {
            SegmentError::TooFewSegments { found, min }
        }
        RedactionFoldError::TooManySegments { found, max } => {
            SegmentError::TooManySegments { found, max }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BLIND: BlindInput<'static> = BlindInput {
        secret: &[0x5au8; 32],
        shard_id: "test-shard",
    };

    /// Alternating `[<<[<<…` nesting is capped, not a stack overflow — and the
    /// cap REFUSES the object rather than reporting "no /Type". Reporting absence
    /// would classify it as non-structural and permit the redaction, which is the
    /// opposite of the fail-closed direction this gate exists for.
    /// Audit Slice 2 H1: container classification is by shape. Every
    /// shadowing variant that leaked in the PoC must classify as a container,
    /// and ordinary content (including a stream dict with only one of
    /// `/N`/`/First`, and a nested `/Type /ObjStm`) must not.
    #[test]
    fn structural_container_classification_is_by_shape() {
        let stream = b"stream\nx\nendstream";
        for dict in [
            &b"<< /Type /ObjStm /N 1 /First 4 >>"[..],
            b"<< /Type /Annot /Type /ObjStm /N 1 /First 4 >>",
            b"<< /Type 123 /Type /ObjStm /N 1 /First 4 >>",
            b"<< /N 1 /First 4 >>",
            b" % ignored <<\r\n<< /N +1 /First +4 >>",
            b"<< /Type /Annot /Type /ObjStm >>",
            b"<< /X << /Type /Annot >> /N 1 /First 4 >>",
            b"<< /Type /XRef /Size 7 /W [1 4 2] >>",
            b"<< /Size 7 /W [1 4 2] >>",
        ] {
            let mut body = dict.to_vec();
            body.push(b'\n');
            body.extend_from_slice(stream);
            assert_eq!(
                pdf_object_is_structural_container(&body),
                Some(true),
                "container shape must classify: {}",
                String::from_utf8_lossy(dict)
            );
        }
        for body in [
            &b"<< /Type /Annot /Contents (x) >>"[..],
            b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 >>\nstream\nx\nendstream",
            b"<< /N 1 >>\nstream\nx\nendstream",
            b"<< /First 4 >>\nstream\nx\nendstream",
            b"<< /X << /Type /ObjStm >> >>",
            b"42",
            b"(a string)",
            b"(a literal <<)",
            b"% << /Type /ObjStm >>\n42",
            b"<< /N +1 0 R /First +4 >>\nstream\nx\nendstream",
            b"<< /N -1 /First +4 >>\nstream\nx\nendstream",
        ] {
            assert_eq!(
                pdf_object_is_structural_container(body),
                Some(false),
                "content must not classify: {}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn structural_container_walk_checks_delimiters_and_depth() {
        assert_eq!(
            pdf_object_is_structural_container(b"<< /A [<< /B (text) >>] >>"),
            Some(false)
        );
        for body in [&b"<< /A [>> >>"[..], b"<< /A << /B 1 ] >>", b"<< /A [1"] {
            assert_eq!(
                pdf_object_is_structural_container(body),
                None,
                "malformed value must be refused: {body:?}"
            );
        }
        for depth in [MAX_PDF_DICT_DEPTH, MAX_PDF_DICT_DEPTH + 1] {
            let mut body = b"<< /A ".to_vec();
            body.extend(std::iter::repeat_n(b'[', depth));
            body.extend(std::iter::repeat_n(b']', depth));
            body.extend(b" >>");
            assert_eq!(
                pdf_object_is_structural_container(&body),
                (depth == MAX_PDF_DICT_DEPTH).then_some(false)
            );
        }
    }

    #[test]
    fn object_type_nesting_is_capped_and_refuses() {
        let mut body = b"<< /A ".to_vec();
        for _ in 0..100_000 {
            body.extend_from_slice(b"[<<");
        }
        assert_eq!(
            pdf_object_type_name(&body),
            PdfObjectType::Unparseable,
            "over-deep nesting must be Unparseable, never Absent"
        );
        assert!(
            pdf_structural_object_type(&body).is_some(),
            "an unparseable object must be refused for redaction"
        );
    }

    /// The cap does not reject nesting a real PDF could contain, and an object
    /// that genuinely declares no `/Type` is still `Absent` (redactable).
    #[test]
    fn object_type_below_the_cap_is_unaffected() {
        let mut body = b"<< /A ".to_vec();
        for _ in 0..(MAX_PDF_DICT_DEPTH / 2 - 1) {
            body.extend_from_slice(b"[<<");
        }
        for _ in 0..(MAX_PDF_DICT_DEPTH / 2 - 1) {
            body.extend_from_slice(b">>]");
        }
        body.extend_from_slice(b" /Type /Page >>");
        assert_eq!(
            pdf_object_type_name(&body),
            PdfObjectType::Named(b"Page".to_vec()),
            "nesting below the cap must still parse through to /Type"
        );
        assert_eq!(
            pdf_object_type_name(b"<< /Length 42 >>"),
            PdfObjectType::Absent
        );
    }

    #[test]
    fn format_tag_roundtrips() {
        for f in [
            SegmentFormat::PdfObject,
            SegmentFormat::PdfXrefStream,
            SegmentFormat::TextLine,
            SegmentFormat::OoxmlPart,
            SegmentFormat::PdfTextRun,
            SegmentFormat::XmlWord,
            SegmentFormat::OoxmlWord,
        ] {
            assert_eq!(SegmentFormat::from_tag(f.as_tag()), Some(f));
        }
        assert_eq!(SegmentFormat::from_tag("bogus"), None);
    }

    #[test]
    fn detect_pdf_text_and_binary() {
        assert_eq!(
            detect_format(b"%PDF-1.7\n..."),
            Some(SegmentFormat::PdfObject)
        );
        assert_eq!(
            detect_format(b"hello\nworld\n"),
            Some(SegmentFormat::TextLine)
        );
        // ZIP magic is binary → falls through to the chunk path (None).
        assert_eq!(detect_format(b"PK\x03\x04\x00\x00\xff\xfe"), None);
        assert_eq!(detect_format(b""), None);
    }

    #[test]
    fn every_format_has_a_segmenter() {
        assert!(segmenter_for(SegmentFormat::PdfObject).is_some());
        assert!(segmenter_for(SegmentFormat::TextLine).is_some());
        assert!(segmenter_for(SegmentFormat::OoxmlPart).is_some());
        #[cfg(feature = "xml-segmenter")]
        assert!(segmenter_for(SegmentFormat::XmlWord).is_some());
        #[cfg(not(feature = "xml-segmenter"))]
        assert!(segmenter_for(SegmentFormat::XmlWord).is_none());
        assert_eq!(
            segmenter_for(SegmentFormat::OoxmlWord).is_some(),
            cfg!(feature = "ooxml-word-segmenter")
        );
    }

    #[test]
    fn detect_xml_requires_a_declaration() {
        #[cfg(feature = "xml-segmenter")]
        assert_eq!(
            detect_format(b"<?xml version=\"1.0\"?><r>x</r>"),
            Some(SegmentFormat::XmlWord)
        );
        #[cfg(not(feature = "xml-segmenter"))]
        assert_eq!(
            detect_format(b"<?xml version=\"1.0\"?><r>x</r>"),
            Some(SegmentFormat::TextLine)
        );
        // No declaration: stays on the text scheme, so no existing upload
        // silently changes format.
        assert_eq!(detect_format(b"<r>x</r>"), Some(SegmentFormat::TextLine));
        // A near-miss must not match the declaration sniff.
        assert_eq!(detect_format(b"<?xmlfoo"), Some(SegmentFormat::TextLine));
        // A declaration-prefixed binary is not an XML document: no segmenter,
        // so it goes to the chunk commitment without needing a blind secret.
        assert_eq!(detect_format(b"<?xml version=\"1.0\"?>\xff\xfe"), None);
    }

    #[cfg(feature = "xml-segmenter")]
    #[test]
    fn xml_without_words_falls_back_to_text_line() {
        // RFC-0002: detection is a sniff. A declaration-bearing document that
        // has no word to hide must not be demoted below the `text-line` format
        // it got before the XML segmenter existed.
        let doc = b"<?xml version=\"1.0\"?>\n<r>\n</r>\n";
        let m = segment_document(doc, TEST_BLIND).unwrap();
        assert_eq!(m.format, SegmentFormat::TextLine);
        assert!(m.recompute_root().is_ok());

        // A document with a word still takes the XML word path.
        let word_doc = b"<?xml version=\"1.0\"?>\n<r>hidden</r>\n";
        assert_eq!(
            segment_document(word_doc, TEST_BLIND).unwrap().format,
            SegmentFormat::XmlWord
        );
    }

    #[test]
    fn non_pdf_manifest_recompute_matches_committed_root() {
        // The segment→fold bridge is format-agnostic: a text manifest's real
        // leaves must fold (ADR-0030 §1 variable-depth) to its committed root.
        // This is the V3 producer's F-RD-2 cross-check, for a NON-PDF format.
        let doc = b"alpha line\nbeta line\ngamma line\ndelta line\n";
        let m = text::TextSegmenter.extract(doc, TEST_BLIND).unwrap();
        assert_eq!(
            m.recompute_root().unwrap(),
            m.original_root_hex,
            "text manifest leaves fold to its committed variable-depth root"
        );
    }

    #[test]
    fn detect_distinguishes_ooxml_from_plain_zip() {
        // A ZIP that names the OOXML content-types part → OOXML.
        let mut docx = b"PK\x03\x04".to_vec();
        docx.extend_from_slice(b"....[Content_Types].xml....");
        assert_eq!(detect_format(&docx), Some(SegmentFormat::OoxmlPart));
        // A plain ZIP without it (binary, non-UTF-8) stays in the chunk fallback.
        assert_eq!(detect_format(b"PK\x03\x04\x14\x00\xff\xfe\xab\xcd"), None);
    }

    fn leaf_segment(id: u32, leaf_hex: String) -> Segment {
        Segment {
            segment_id: id,
            label: None,
            generation: 0,
            byte_offset: 0,
            byte_length: 0,
            leaf_hex,
        }
    }

    #[test]
    fn leaves_reject_oversized_leaf_hex_without_panic() {
        // A leaf_hex decoding to anything but 32 bytes must error, not be padded.
        // (Two segments so the variable-depth fold's N>=2 guard isn't what fires.)
        let (depth, max_leaves) = variable_geometry(2);
        let m = SegmentManifest {
            format: SegmentFormat::TextLine,
            shard_id: TEST_BLIND.shard_id.to_owned(),
            segments: vec![
                leaf_segment(0, "ab".repeat(40)), // 40 bytes
                leaf_segment(1, "00".repeat(32)),
            ],
            original_root_hex: "00".repeat(32),
            tree_depth: depth,
            max_leaves,
        };
        assert!(matches!(
            m.recompute_root(),
            Err(SegmentError::LeafComputationFailed(_))
        ));
    }

    // ── ADR-0030 §1 variable-depth fold ───────────────────────────────────────

    #[test]
    fn variable_depth_fold_rejects_n_below_two() {
        // N=0 and N=1 are non-redactable (no reveal/hide partition) → chunk fallback.
        assert!(matches!(
            variable_depth_fold_root(&[]),
            Err(SegmentError::TooFewSegments { found: 0, min: 2 })
        ));
        assert!(matches!(
            variable_depth_fold_root(&[[1u8; 32]]),
            Err(SegmentError::TooFewSegments { found: 1, min: 2 })
        ));
    }

    #[test]
    fn variable_depth_fold_rejects_over_cap() {
        // len() is checked before any folding, so this errors immediately.
        let leaves = vec![[0u8; 32]; MAX_REDACTION_SEGMENTS + 1];
        assert!(matches!(
            variable_depth_fold_root(&leaves),
            Err(SegmentError::TooManySegments { found, max })
                if found == MAX_REDACTION_SEGMENTS + 1 && max == MAX_REDACTION_SEGMENTS
        ));
    }

    #[test]
    fn pdf_type_name_ignores_type1_before_real_type_key() {
        assert_eq!(
            pdf_structural_object_type(
                b"<< /Type1 /Font /Subtype /Type1 /Type /Page /MediaBox [0 0 1 1] >>"
            ),
            Some("Page — a whole page")
        );
    }

    #[test]
    fn pdf_type_name_ignores_stream_payload_type_bytes() {
        assert_eq!(
            pdf_structural_object_type(b"<< /Length 11 >>\nstream\n/Type /Page\nendstream"),
            None
        );
    }

    #[test]
    fn pdf_type_name_ignores_fake_types_inside_strings_and_comments() {
        assert_eq!(
            pdf_structural_object_type(
                b"<< /Note (/Type /Font fake \\(nested\\)) % /Type /Font fake\r\n /Type /Page >>"
            ),
            Some("Page — a whole page")
        );
        assert_eq!(
            pdf_structural_object_type(
                b"<< /Note (/Type /Page fake) % /Type /Page fake\n /Type /Font >>"
            ),
            None
        );
    }

    #[test]
    fn pdf_type_name_decodes_name_escapes_for_key_and_value() {
        assert_eq!(
            pdf_structural_object_type(b"<< /Ty#70e /C#61talog /Pages 2 0 R >>"),
            Some("Catalog — the document root")
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Pa#67es /Kids [] >>"),
            Some("Pages — a page-tree node")
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /P#61ge /Parent 2 0 R >>"),
            Some("Page — a whole page")
        );
    }

    #[test]
    fn variable_depth_fold_n2_is_single_node() {
        use olympus_crypto::redaction_v4::{node, root};
        let leaves = [[5u8; 32], [6u8; 32]];
        assert_eq!(
            variable_depth_fold_root(&leaves).unwrap(),
            root(2, &node(&[5u8; 32], &[6u8; 32]))
        );
    }

    #[test]
    fn variable_depth_fold_pads_non_power_of_two_with_zero_bytes() {
        // N=3 → width 4, padded with one all-zero leaf; two node levels. Pins the
        // pad value (NOT the OLY:EMPTY-LEAF sentinel) and the fold shape.
        use olympus_crypto::redaction_v4::{node, root};
        let leaves = [[7u8; 32], [8u8; 32], [9u8; 32]];
        let l0 = node(&[7u8; 32], &[8u8; 32]);
        let l1 = node(&[9u8; 32], &[0u8; 32]);
        assert_eq!(
            variable_depth_fold_root(&leaves).unwrap(),
            root(3, &node(&l0, &l1))
        );
    }

    #[test]
    fn variable_depth_fold_at_exact_power_of_two_needs_no_padding() {
        // N == 1024 is an exact power of two → depth 10, no padding. Pin the
        // result against an independent level-by-level recomputation of the same
        // fold over exactly the 1024 leaves.
        use olympus_crypto::redaction_v4::{node, root};
        let leaves: Vec<[u8; 32]> = (0..1024u32)
            .map(|i| {
                let mut l = [0u8; 32];
                l[28..].copy_from_slice(&i.to_be_bytes());
                l
            })
            .collect();
        let mut level = leaves.clone();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
        }
        assert_eq!(
            variable_depth_fold_root(&leaves).unwrap(),
            root(1024, &level[0])
        );
        assert_eq!(variable_geometry(1024), (10, 1024));
    }

    /// `pdf_object_type_name`'s doc comment claims a `/Type` inside "a literal
    /// string, a hex string, a comment ... is skipped by `skip_value` / never
    /// reached". Comments in KEY position are handled by the walk loop's `%`
    /// arm, but `skip_value` calls `skip_ws`, which skips whitespace ONLY — so
    /// a comment in VALUE position is not skipped, and the walk resumes INSIDE
    /// the comment body.
    #[test]
    fn type_inside_a_value_position_comment_is_not_read_as_the_object_type() {
        // Control: the same dict with the comment removed is genuinely Absent.
        let no_comment = b"<< /Foo 1 /Bar 2 >>";
        assert_eq!(pdf_object_type_name(no_comment), PdfObjectType::Absent);

        // Control: a comment in KEY position is skipped correctly (the `%` arm).
        let key_position = b"<< %/Type /Page\n /Foo 1 >>";
        assert_eq!(pdf_object_type_name(key_position), PdfObjectType::Absent);

        // The claim under test: `/Type /Page` appears ONLY inside a comment that
        // sits where a value is expected. Per the doc comment it must not be
        // reached.
        let value_position = b"<< /Foo %/Type /Page\n 1 /Bar 2 >>";
        assert_eq!(
            pdf_object_type_name(value_position),
            PdfObjectType::Absent,
            "a /Type inside a value-position comment was read as the object's type"
        );
    }

    /// The dangerous direction of the same defect. A GENUINE `/Page` object
    /// whose dictionary contains a comment in value position *before* `/Type`
    /// derails the walk inside the comment body, so the real `/Type /Page` is
    /// never reached and the object reports `Absent`.
    ///
    /// `pdf_structural_object_type` maps `Absent` to `None` = "not structural",
    /// which lets a redaction through on a real page object — the exact
    /// artifact-corrupting outcome that gate documents itself as preventing.
    #[test]
    fn a_real_page_object_with_a_comment_is_still_refused_as_structural() {
        // Control: without the comment the gate correctly refuses.
        let plain = b"<< /Foo 1 /Type /Page >>";
        assert_eq!(
            pdf_object_type_name(plain),
            PdfObjectType::Named(b"Page".to_vec())
        );
        assert_eq!(
            pdf_structural_object_type(plain),
            Some("Page — a whole page")
        );

        // Same object, with a comment sitting in value position before /Type.
        let with_comment = b"<< /Foo %note\n 1 /Type /Page >>";
        assert_eq!(
            pdf_structural_object_type(with_comment),
            Some("Page — a whole page"),
            "a real /Page object was not recognised as structural, so redaction \
             would be allowed on it"
        );
    }
}
