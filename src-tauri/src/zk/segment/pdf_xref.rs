//! Modern-PDF (PDF 1.5+) cross-reference-stream + object-stream segmenter
//! (ADR-0028).
//!
//! Where [`crate::zk::pdf_objects`] handles *traditional* `xref` tables with
//! a width-hiding verbatim rebuild (ADR-0034), this handles the compressed forms
//! modern tooling emits:
//! **cross-reference streams** (a FlateDecode'd, optionally PNG-predicted binary
//! table) and **object streams** (`ObjStm` — many objects DEFLATE-packed into
//! one). Objects inside an `ObjStm` have no independent file byte range, so the
//! leaf binds each object's **logical body** (the trimmed bytes that *are* the
//! object's content) rather than a file span, and redaction rebuilds the PDF in
//! a normalised traditional-xref form with redacted bodies blanked (the
//! "container rebuild" model — ADR-0028 §2).
//!
//! Pure-Rust byte parsing + `flate2` (miniz_oxide backend) only — no renderer,
//! no native lib.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

use olympus_crypto::container::pdf as container_pdf;
use olympus_crypto::container::pdf::EmittedObject;

#[cfg(test)]
use olympus_crypto::redaction_v4::{commitment, content_digest, leaf as v4_leaf};

use crate::zk::segment::{
    variable_depth_fold_root, variable_geometry, BlindInput, Segment, SegmentError, SegmentFormat,
    SegmentManifest, SegmentSpan, Segmenter, MAX_INFLATE, MAX_REDACTION_SEGMENTS,
};

/// The modern-PDF [`Segmenter`].
pub struct ModernPdfSegmenter;

fn malformed(detail: impl Into<String>) -> SegmentError {
    SegmentError::Malformed {
        format: "pdf-xref-stream",
        detail: detail.into(),
    }
}

fn checked_u32(value: u64, field: &str) -> Result<u32, SegmentError> {
    u32::try_from(value).map_err(|_| malformed(format!("{field} exceeds u32")))
}

fn checked_u16(value: u64, field: &str) -> Result<u16, SegmentError> {
    u16::try_from(value).map_err(|_| malformed(format!("{field} exceeds u16")))
}

fn checked_usize(value: u64, field: &str) -> Result<usize, SegmentError> {
    usize::try_from(value).map_err(|_| malformed(format!("{field} exceeds usize")))
}

// ── tiny byte helpers ─────────────────────────────────────────────────────────

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x00)
}

/// Read a base-10 unsigned int starting at `i` (skipping leading whitespace).
/// Returns the value and the index just past the digits.
fn read_uint(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
    while i < b.len() && is_ws(b[i]) {
        i += 1;
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&b[start..i])
        .ok()?
        .parse::<u64>()
        .ok()
        .map(|v| (v, i))
}

/// FlateDecode (zlib) `data` into at most `*remaining` bytes, decrementing the
/// shared budget by the produced length. Errors if the stream would inflate past
/// `*remaining`. Threading one `remaining` across every stream of a document
/// bounds the **cumulative** inflated bytes — a 100 MB modern PDF packing
/// thousands of ObjStm streams (each individually under [`MAX_INFLATE`]) can no
/// longer drive resident memory to tens of GB (audit A1-02). Mirrors
/// `ooxml::read_parts`' cumulative `remaining` budget.
fn inflate_within(data: &[u8], remaining: &mut usize) -> Result<Vec<u8>, SegmentError> {
    let mut out = Vec::new();
    // Read at most `remaining + 1` so an over-budget stream is detected without
    // buffering the whole bomb.
    let mut dec = flate2::read::ZlibDecoder::new(data).take(*remaining as u64 + 1);
    dec.read_to_end(&mut out)
        .map_err(|e| malformed(format!("FlateDecode failed: {e}")))?;
    if out.len() > *remaining {
        return Err(malformed("cumulative decompressed streams exceed size cap"));
    }
    *remaining -= out.len();
    Ok(out)
}

// ── PDF dict scanning (minimal, key-directed) ─────────────────────────────────

/// Find the balanced `<< … >>` dictionary that begins at or after `from`.
/// Returns the slice between (and excluding) the outer `<<`/`>>`.
fn dict_slice(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let open = find(&b[from..], b"<<")? + from;
    let mut depth = 0usize;
    let mut i = open;
    while i + 1 < b.len() {
        if &b[i..i + 2] == b"<<" {
            depth += 1;
            i += 2;
        } else if &b[i..i + 2] == b">>" {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Some((open + 2, i - 2));
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Read the integer immediately following `/Key` in `dict`.
fn dict_int(dict: &[u8], key: &[u8]) -> Option<u64> {
    let pos = find(dict, key)? + key.len();
    read_uint(dict, pos).map(|(v, _)| v)
}

/// Read the `[ a b c … ]` integer array following `/Key` in `dict`.
fn dict_int_array(dict: &[u8], key: &[u8]) -> Option<Vec<u64>> {
    let mut i = find(dict, key)? + key.len();
    while i < dict.len() && is_ws(dict[i]) {
        i += 1;
    }
    if i >= dict.len() || dict[i] != b'[' {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        while i < dict.len() && is_ws(dict[i]) {
            i += 1;
        }
        if i < dict.len() && dict[i] == b']' {
            break;
        }
        let (v, ni) = read_uint(dict, i)?;
        out.push(v);
        i = ni;
    }
    Some(out)
}

fn dict_is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn dict_skip_ws_comments(dict: &[u8], mut i: usize) -> usize {
    loop {
        while i < dict.len() && is_ws(dict[i]) {
            i += 1;
        }
        if dict.get(i) != Some(&b'%') {
            return i;
        }
        while i < dict.len() && !matches!(dict[i], b'\r' | b'\n') {
            i += 1;
        }
    }
}

fn dict_name_end(dict: &[u8], mut i: usize) -> usize {
    while i < dict.len() && !is_ws(dict[i]) && !dict_is_delim(dict[i]) {
        i += 1;
    }
    i
}

fn dict_skip_literal(dict: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    let mut depth = 1usize;
    while i < dict.len() {
        match dict[i] {
            b'\\' => i = i.checked_add(2)?.min(dict.len()),
            b'(' => {
                depth = depth.checked_add(1)?;
                if depth > 64 {
                    return None;
                }
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Skip a nested PDF array/dictionary without recursion. A small depth bound
/// keeps an attacker-controlled xref dictionary from turning parser nesting
/// into stack or allocation exhaustion.
fn dict_skip_group(dict: &[u8], i: usize) -> Option<usize> {
    let mut stack: Vec<u8> = Vec::with_capacity(8);
    let mut i = i;
    if dict.get(i..i + 2) == Some(b"<<") {
        stack.push(b'>');
        i += 2;
    } else if dict.get(i) == Some(&b'[') {
        stack.push(b']');
        i += 1;
    } else {
        return None;
    }
    while i < dict.len() {
        if dict[i] == b'(' {
            i = dict_skip_literal(dict, i)?;
        } else if dict[i] == b'%' {
            while i < dict.len() && !matches!(dict[i], b'\r' | b'\n') {
                i += 1;
            }
        } else if dict.get(i..i + 2) == Some(b"<<") {
            if stack.len() >= 64 {
                return None;
            }
            stack.push(b'>');
            i += 2;
        } else if dict[i] == b'[' {
            if stack.len() >= 64 {
                return None;
            }
            stack.push(b']');
            i += 1;
        } else if dict.get(i..i + 2) == Some(b">>") && stack.last() == Some(&b'>') {
            stack.pop();
            i += 2;
            if stack.is_empty() {
                return Some(i);
            }
        } else if dict[i] == b']' && stack.last() == Some(&b']') {
            stack.pop();
            i += 1;
            if stack.is_empty() {
                return Some(i);
            }
        } else if dict[i] == b'<' {
            // Hex string (a dictionary opener was handled above).
            i += 1;
            while i < dict.len() && dict[i] != b'>' {
                i += 1;
            }
            i = i.checked_add(1)?;
        } else {
            i += 1;
        }
    }
    None
}

fn dict_skip_value(dict: &[u8], i: usize) -> Option<usize> {
    let i = dict_skip_ws_comments(dict, i);
    match *dict.get(i)? {
        b'/' => Some(dict_name_end(dict, i + 1)),
        b'(' => dict_skip_literal(dict, i),
        b'[' => dict_skip_group(dict, i),
        b'<' if dict.get(i + 1) == Some(&b'<') => dict_skip_group(dict, i),
        b'<' => {
            let mut j = i + 1;
            while j < dict.len() && dict[j] != b'>' {
                j += 1;
            }
            (j < dict.len()).then_some(j + 1)
        }
        c if c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.') => {
            let number_end = |mut j: usize| {
                while j < dict.len()
                    && (dict[j].is_ascii_digit()
                        || matches!(dict[j], b'+' | b'-' | b'.' | b'e' | b'E'))
                {
                    j += 1;
                }
                j
            };
            let first_end = number_end(i);
            let second = dict_skip_ws_comments(dict, first_end);
            if second < dict.len() && dict[second].is_ascii_digit() {
                let second_end = number_end(second);
                let r = dict_skip_ws_comments(dict, second_end);
                if dict.get(r) == Some(&b'R')
                    && dict
                        .get(r + 1)
                        .is_none_or(|&b| is_ws(b) || dict_is_delim(b))
                {
                    return Some(r + 1);
                }
            }
            Some(first_end)
        }
        _ => {
            let mut j = i;
            while j < dict.len() && !is_ws(dict[j]) && !dict_is_delim(dict[j]) {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

/// Locate one top-level value in an already-sliced dictionary. Values belonging
/// to other keys are structurally skipped, so a matching key inside a nested
/// dictionary, array, string, hex string, or comment is invisible. Duplicate
/// keys are rejected to avoid consumer-dependent interpretations.
fn dict_outer_value<'a>(dict: &'a [u8], wanted: &[u8]) -> Result<Option<&'a [u8]>, SegmentError> {
    if dict.len() > 1 << 20 {
        return Err(malformed("xref dictionary exceeds size cap"));
    }
    let mut found = None;
    let mut i = 0usize;
    loop {
        i = dict_skip_ws_comments(dict, i);
        if i == dict.len() {
            return Ok(found);
        }
        if dict.get(i) != Some(&b'/') {
            return Err(malformed("malformed xref dictionary key"));
        }
        let name_start = i + 1;
        let name_end = dict_name_end(dict, name_start);
        let name = crate::zk::segment::decode_pdf_name(&dict[name_start..name_end])
            .ok_or_else(|| malformed("invalid PDF name escape in xref dictionary"))?;
        let value_start = dict_skip_ws_comments(dict, name_end);
        let value_end = dict_skip_value(dict, value_start)
            .ok_or_else(|| malformed("malformed xref dictionary value"))?;
        if name == wanted {
            if found.is_some() {
                return Err(malformed(format!(
                    "duplicate /{} in xref dictionary",
                    String::from_utf8_lossy(wanted)
                )));
            }
            found = Some(&dict[value_start..value_end]);
        }
        i = value_end;
    }
}

fn parse_canonical_ref(value: &[u8], field: &str) -> Result<(u32, u16), SegmentError> {
    let (n, i1) = read_uint(value, 0)
        .ok_or_else(|| malformed(format!("{field} is not an indirect reference")))?;
    let (g, i2) = read_uint(value, i1)
        .ok_or_else(|| malformed(format!("{field} is not an indirect reference")))?;
    let mut r = i2;
    while r < value.len() && is_ws(value[r]) {
        r += 1;
    }
    if value.get(r) != Some(&b'R') || r + 1 != value.len() {
        return Err(malformed(format!("{field} is not an indirect reference")));
    }
    Ok((
        checked_u32(n, &format!("{field} object id"))?,
        checked_u16(g, &format!("{field} generation"))?,
    ))
}

fn dict_outer_ref(dict: &[u8], wanted: &[u8]) -> Result<Option<Vec<u8>>, SegmentError> {
    let Some(value) = dict_outer_value(dict, wanted)? else {
        return Ok(None);
    };
    let (n, g) = parse_canonical_ref(value, "xref /Root")?;
    Ok(Some(format!("{n} {g} R").into_bytes()))
}

fn dict_outer_uint(dict: &[u8], wanted: &[u8]) -> Result<Option<u64>, SegmentError> {
    let Some(value) = dict_outer_value(dict, wanted)? else {
        return Ok(None);
    };
    let (number, end) =
        read_uint(value, 0).ok_or_else(|| malformed("xref dictionary integer is malformed"))?;
    if dict_skip_ws_comments(value, end) != value.len() {
        return Err(malformed("xref dictionary integer is malformed"));
    }
    Ok(Some(number))
}

// ── object framing ────────────────────────────────────────────────────────────

/// Parse the indirect object whose header `N G obj` is at `header_off`. Returns
/// `(dict_or_body_start, end_of_object)` where the body is everything between
/// `obj` and the matching `endobj`. Handles a `stream … endstream` payload whose
/// bytes may themselves contain `endobj`.
fn object_body_span(
    b: &[u8],
    header_off: usize,
    scan_end: usize,
    expected_id: u32,
    expected_generation: u16,
) -> Option<(usize, usize)> {
    // An attacker-controlled xref offset can exceed the file length; guard the
    // slice so it returns None (→ Malformed) instead of panicking.
    if header_off >= scan_end || scan_end > b.len() {
        return None;
    }
    let region = &b[header_off..scan_end];
    let (id, i1) = read_uint(region, 0)?;
    let (generation, i2) = read_uint(region, i1)?;
    if id != expected_id as u64 || generation != expected_generation as u64 {
        return None;
    }
    let mut kw = i2;
    while kw < region.len() && is_ws(region[kw]) {
        kw += 1;
    }
    if region.get(kw..kw + 3) != Some(b"obj") || region.get(kw + 3).is_some_and(|&c| !is_ws(c)) {
        return None;
    }
    let obj_kw = kw + b"obj".len();
    let stream_kw = find(region, b"stream");
    let first_endobj = find(region, b"endobj");
    let end_rel = match (stream_kw, first_endobj) {
        (Some(s), Some(e)) if s < e => {
            let after = s + b"stream".len();
            let es = find(&region[after..], b"endstream")?;
            let after_es = after + es + b"endstream".len();
            find(&region[after_es..], b"endobj").map(|r| after_es + r)?
        }
        (_, Some(e)) => e,
        _ => return None,
    };
    Some((header_off + obj_kw, header_off + end_rel))
}

/// Trim leading/trailing ASCII whitespace — the canonical logical body the leaf
/// binds, so framing whitespace introduced by re-serialisation is irrelevant.
fn trim_body(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && is_ws(b[s]) {
        s += 1;
    }
    while e > s && is_ws(b[e - 1]) {
        e -= 1;
    }
    &b[s..e]
}

// ── cross-reference-stream parsing ─────────────────────────────────────────────

#[derive(Clone, Copy)]
enum XrefEntry {
    /// Free.
    Free,
    /// In file at `offset` with generation `gen` (type 1). The generation is
    /// preserved so the rebuilt PDF re-emits `N G obj` / `N G R` references
    /// faithfully for objects with a non-zero generation.
    Direct { offset: u64, generation: u16 },
    /// In object stream `stream_obj`, at `index` within it (type 2). Compressed
    /// objects are always generation 0 per the PDF spec.
    InStream { stream_obj: u32, index: u32 },
}

struct XrefStream {
    entries: BTreeMap<u32, XrefEntry>,
    /// `/Root` reference bytes (for the rebuilt trailer).
    root_ref: Option<Vec<u8>>,
    /// Structural objects that physically hold OTHER objects' bytes — every
    /// `/ObjStm` container (referenced as `stream_obj` by a type-2 entry) and the
    /// cross-reference-stream object(s) themselves. These are NOT document content
    /// and MUST be excluded from the committed segments and dropped from the
    /// rebuilt artifact: re-emitting an `/ObjStm` container verbatim would leak the
    /// plaintext of any redacted member packed inside its compressed stream
    /// (CRITICAL — the contained objects are committed/redacted standalone).
    container_ids: HashSet<(u32, u16)>,
}

/// Reverse a PNG "up" predictor (predictor >= 10; row filter byte per row). Only
/// the common case is implemented; other predictors error → chunk fallback.
fn undo_png_predictor(data: &[u8], columns: usize) -> Result<Vec<u8>, SegmentError> {
    if columns == 0 {
        return Err(malformed("xref predictor /Columns is zero"));
    }
    // `0usize.is_multiple_of(row)` is true, so an EMPTY decoded stream would
    // otherwise pass the row-width check below with an arbitrarily large
    // `columns` and reach `vec![0u8; columns]` (multi-GB OOM). Reject it up front.
    if data.is_empty() {
        return Err(malformed("xref predictor on empty stream"));
    }
    // `columns` is attacker-controlled (the /Columns dict int). Bound it BEFORE
    // `columns + 1` so the add can't overflow usize (→ `row` wraps to 0 →
    // `data.chunks(0)` panic) and so `vec![0u8; columns]` can't over-allocate. A
    // predictor row can't be wider than the stream it filters.
    if columns > data.len() {
        return Err(malformed("xref predictor /Columns wider than the stream"));
    }
    let row = columns + 1; // 1 filter-tag byte + `columns` data bytes
    if !data.len().is_multiple_of(row) {
        return Err(malformed("xref predictor data not a multiple of row width"));
    }
    // `columns <= data.len() <= MAX_INFLATE` bounds this allocation.
    let mut prev = vec![0u8; columns];
    let mut out = Vec::with_capacity(data.len() / row * columns);
    for chunk in data.chunks(row) {
        let tag = chunk[0];
        let mut cur = chunk[1..].to_vec();
        match tag {
            0 => {} // None
            2 => {
                // Up: add the byte above.
                for i in 0..columns {
                    cur[i] = cur[i].wrapping_add(prev[i]);
                }
            }
            _ => return Err(malformed(format!("unsupported PNG predictor filter {tag}"))),
        }
        out.extend_from_slice(&cur);
        prev = cur;
    }
    Ok(out)
}

/// Most cross-reference sections one `/Prev` chain may hold (V8 audit). Each
/// incremental update adds one section, so real files stay far below this.
const MAX_XREF_SECTIONS: usize = 1024;

/// Largest cross-reference stream dictionary the walker reads (V8 audit). Real
/// ones are a few hundred bytes; the cap keeps an unterminated `<<` from
/// costing a scan to the end of the file on every hop of a `/Prev` chain.
const MAX_XREF_DICT_BYTES: usize = 64 * 1024;

/// Byte positions of one cross-reference stream object.
struct XrefStreamFrame {
    id: u32,
    generation: u16,
    /// Dictionary contents, between (and excluding) `<<` and `>>`.
    dict: (usize, usize),
    /// Stream payload, exactly `/Length` bytes.
    payload: (usize, usize),
    /// First byte after the `endstream` keyword.
    end: usize,
}

/// Frame the cross-reference stream object at `off` without searching the
/// file (V8 audit, xref `/Prev` chain). The old walk looked for `stream` and
/// `endstream` from each section to the end of the file, so a chain of small
/// sections sharing one distant stream cost O(file size) per hop and
/// O(file size²) in all.
///
/// Every position is now fixed by the object itself: the `N G obj` header is
/// at `off`, the dictionary opens right after it and closes within
/// [`MAX_XREF_DICT_BYTES`], the `stream` keyword follows the dictionary, the
/// payload is exactly the direct `/Length` bytes (PDF 32000-1 §7.5.8.2 keeps
/// cross-reference stream dictionary values direct), and `endstream` follows
/// the payload after optional whitespace. Anything else is malformed, which
/// routes the document to the chunk fallback.
fn xref_stream_frame(b: &[u8], off: usize) -> Result<XrefStreamFrame, SegmentError> {
    let (id, after_id) =
        read_uint(b, off).ok_or_else(|| malformed("xref stream: no object header"))?;
    let (generation, after_generation) =
        read_uint(b, after_id).ok_or_else(|| malformed("xref stream object has no generation"))?;
    let kw = dict_skip_ws_comments(b, after_generation);
    if b.get(kw..kw + 3) != Some(b"obj".as_slice()) {
        return Err(malformed("xref stream: no `obj` keyword"));
    }
    let open = dict_skip_ws_comments(b, kw + 3);
    if b.get(open..open + 2) != Some(b"<<".as_slice()) {
        return Err(malformed("xref stream: object is not a dictionary"));
    }
    let window = &b[..b.len().min(open.saturating_add(MAX_XREF_DICT_BYTES))];
    let (ds, de) = dict_slice(window, open)
        .ok_or_else(|| malformed("xref stream: dictionary unterminated or too large"))?;
    let length = dict_outer_uint(&b[ds..de], b"Length")?
        .ok_or_else(|| malformed("xref stream: no direct /Length"))?;

    let stream_kw = dict_skip_ws_comments(b, de + 2);
    if b.get(stream_kw..stream_kw + 6) != Some(b"stream".as_slice()) {
        return Err(malformed(
            "xref stream: `stream` does not follow the dictionary",
        ));
    }
    // Skip the single EOL after `stream` (CRLF or LF).
    let mut payload_start = stream_kw + b"stream".len();
    if b.get(payload_start) == Some(&b'\r') {
        payload_start += 1;
    }
    if b.get(payload_start) == Some(&b'\n') {
        payload_start += 1;
    }
    let payload_end = payload_start
        .checked_add(checked_usize(length, "xref stream /Length")?)
        .filter(|&end| end <= b.len())
        .ok_or_else(|| malformed("xref stream: /Length runs past the end of the file"))?;
    let mut endstream = payload_end;
    while endstream < b.len() && is_ws(b[endstream]) {
        endstream += 1;
    }
    if b.get(endstream..endstream + 9) != Some(b"endstream".as_slice()) {
        return Err(malformed(
            "xref stream: `endstream` does not follow the /Length bytes",
        ));
    }
    Ok(XrefStreamFrame {
        id: checked_u32(id, "xref stream object id")?,
        generation: checked_u16(generation, "xref stream object generation")?,
        dict: (ds, de),
        payload: (payload_start, payload_end),
        end: endstream + b"endstream".len(),
    })
}

/// Parse the cross-reference stream whose indirect object header is at
/// `header_off`. Records in-use entries; follows `/Prev` (xref streams only).
/// `remaining` is the shared cumulative inflate budget (audit A1-02): each
/// `/Prev`-chained xref stream's inflation draws from the same budget the
/// caller also passes to the ObjStm walk, so a chain of fat xref streams can't
/// bypass the document-wide cap either.
fn parse_xref_stream(
    b: &[u8],
    header_off: usize,
    remaining: &mut usize,
) -> Result<XrefStream, SegmentError> {
    let mut entries: BTreeMap<u32, XrefEntry> = BTreeMap::new();
    let mut root_ref: Option<Vec<u8>> = None;
    let mut container_ids: HashSet<(u32, u16)> = HashSet::new();
    let mut objstm_ids: HashSet<u32> = HashSet::new();
    // Bound TOTAL distinct xref entries — in-use AND free. A crafted /Index + tiny
    // /W (e.g. [1 0 0]) over a 64 MiB stream could otherwise insert ~64M entries
    // and amplify a ~64 KiB upload into GBs of map memory. Free entries MUST be
    // recorded (so a newer section's free shadows an older in-use one — /Prev
    // first-seen-wins), so they count toward the cap too. Generous slack over the
    // MAX_REDACTION_SEGMENTS content cap (free entries are cheap); `extract`
    // enforces the precise content limit on the committed bodies, and exceeding
    // this just routes to the chunk fallback. Bounded below MAX_INFLATE regardless.
    let entry_cap = MAX_REDACTION_SEGMENTS * 16;
    let mut next = Some(header_off);
    let mut visited: HashSet<usize> = HashSet::new();
    // Bytes the chain's sections span in total. Sections of a real file are
    // disjoint, so this never exceeds the file; sections that overlap to
    // re-read the same bytes run out of it (V8 audit).
    let mut chain_bytes = 0usize;

    while let Some(off) = next {
        if !visited.insert(off) {
            break; // /Prev cycle guard
        }
        if visited.len() > MAX_XREF_SECTIONS {
            return Err(malformed(format!(
                "xref /Prev chain longer than {MAX_XREF_SECTIONS} sections"
            )));
        }
        if off >= b.len() {
            return Err(malformed("xref offset past end of file"));
        }
        let frame = xref_stream_frame(b, off)?;
        chain_bytes = chain_bytes.saturating_add(frame.end - off);
        if chain_bytes > b.len() {
            return Err(malformed("xref sections overlap"));
        }
        // The xref-stream object is structural, not content — record its obj id.
        container_ids.insert((frame.id, frame.generation));
        let (ds, de) = frame.dict;
        let dict = &b[ds..de];
        // Encrypted input cannot be segmented soundly by byte rules: object
        // bodies are ciphertext, so committing/redacting them as plaintext
        // segments would misrepresent the document. Reject fail-closed
        // (audit Slice 2 H1); the caller routes to the chunk fallback.
        if dict_outer_value(dict, b"Encrypt")?.is_some() {
            return Err(malformed(
                "encrypted PDF (/Encrypt in xref stream dictionary) is not segmentable",
            ));
        }
        if !crate::zk::segment::pdf_object_type_name(&b[off..de + 2]).is(b"XRef") {
            return Err(malformed("startxref does not point at an /XRef stream"));
        }
        let w = dict_int_array(dict, b"/W")
            .filter(|w| w.len() == 3)
            .ok_or_else(|| malformed("xref stream: bad /W"))?;
        // A cross-reference field value fits in u64 (≤ 8 bytes); reject oversized
        // widths so `row = w0+w1+w2` can't overflow `usize` and produce an
        // out-of-bounds `&rec[..]` slice panic on the per-record reads below.
        if w.iter().any(|&x| x > 8) {
            return Err(malformed("xref stream: /W field width exceeds 8 bytes"));
        }
        let size = dict_int(dict, b"/Size").ok_or_else(|| malformed("xref stream: no /Size"))?;
        let index = dict_int_array(dict, b"/Index").unwrap_or_else(|| vec![0, size]);
        if root_ref.is_none() {
            root_ref = dict_outer_ref(dict, b"Root")?;
        }

        let (payload_start, payload_end) = frame.payload;
        let raw = &b[payload_start..payload_end];
        let mut decoded = inflate_within(raw, remaining)?;
        if let Some(pred) = dict_int(dict, b"/Predictor").filter(|&p| p >= 10) {
            let _ = pred;
            let cols = checked_usize(dict_int(dict, b"/Columns").unwrap_or(1), "/Columns")?;
            decoded = undo_png_predictor(&decoded, cols)?;
        }

        let (w0, w1, w2) = (
            checked_usize(w[0], "/W[0]")?,
            checked_usize(w[1], "/W[1]")?,
            checked_usize(w[2], "/W[2]")?,
        );
        let row = w0 + w1 + w2;
        if row == 0 {
            return Err(malformed("xref stream: zero-width /W"));
        }
        let read_field = |bytes: &[u8], width: usize, default: u64| -> u64 {
            if width == 0 {
                return default;
            }
            bytes.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64)
        };

        let mut cursor = 0usize;
        for sub in index.chunks(2) {
            if sub.len() != 2 {
                break;
            }
            let (start, count) = (checked_u32(sub[0], "/Index start")?, sub[1]);
            for k in 0..count {
                if cursor + row > decoded.len() {
                    return Err(malformed(
                        "xref stream: entries shorter than /Index implies",
                    ));
                }
                let rec = &decoded[cursor..cursor + row];
                cursor += row;
                let f1 = read_field(&rec[0..w0], w0, 1); // type defaults to 1 when W[0]==0
                let f2 = read_field(&rec[w0..w0 + w1], w1, 0);
                let f3 = read_field(&rec[w0 + w1..row], w2, 0);
                let obj_id = start
                    .checked_add(checked_u32(k, "/Index count")?)
                    .ok_or_else(|| malformed("/Index object id exceeds u32"))?;
                // First-seen wins (latest section parsed first), like the
                // traditional walker's `/Prev` precedence.
                if entries.contains_key(&obj_id) {
                    continue;
                }
                let entry = match f1 {
                    // type 1: f2 = byte offset, f3 = generation.
                    1 => XrefEntry::Direct {
                        offset: f2,
                        generation: checked_u16(f3, "xref generation")?,
                    },
                    2 => {
                        // The ObjStm that physically holds this object is a
                        // structural container — never committed/re-emitted.
                        let stream_obj = checked_u32(f2, "ObjStm object id")?;
                        objstm_ids.insert(stream_obj);
                        XrefEntry::InStream {
                            stream_obj,
                            index: checked_u32(f3, "ObjStm index")?,
                        }
                    }
                    _ => XrefEntry::Free,
                };
                // Count every distinct entry (incl. Free) toward the cap, and bail
                // before insert — this bounds map memory AND exits the record loop
                // for a flood of crafted entries.
                if entries.len() >= entry_cap {
                    return Err(SegmentError::TooManySegments {
                        found: entries.len() + 1,
                        max: MAX_REDACTION_SEGMENTS,
                    });
                }
                entries.insert(obj_id, entry);
            }
        }

        next = match dict_outer_uint(dict, b"Prev")? {
            Some(p) => Some(checked_usize(p, "/Prev")?),
            None => None,
        };
    }

    let root_ref = root_ref.ok_or_else(|| malformed("xref chain has no /Root"))?;
    for obj_id in objstm_ids {
        if let Some(XrefEntry::Direct { generation, .. }) = entries.get(&obj_id) {
            container_ids.insert((obj_id, *generation));
        }
    }
    let (root_id, root_generation) = parse_canonical_ref(&root_ref, "xref /Root")?;
    let active = match entries.get(&root_id) {
        Some(XrefEntry::Direct { generation, .. }) => *generation == root_generation,
        Some(XrefEntry::InStream { .. }) => root_generation == 0,
        _ => false,
    };
    if !active || container_ids.contains(&(root_id, root_generation)) {
        return Err(malformed(
            "xref /Root does not name an active content object",
        ));
    }

    Ok(XrefStream {
        entries,
        root_ref: Some(root_ref),
        container_ids,
    })
}

// ── object-stream (ObjStm) decoding ───────────────────────────────────────────

/// Decode an `ObjStm` object at file `header_off` into `objnum -> body bytes`.
/// `remaining` is the shared cumulative inflate budget (audit A1-02): the
/// caller threads ONE budget across every ObjStm in the document so their total
/// inflated size is bounded, not just each stream individually.
fn decode_objstm(
    b: &[u8],
    header_off: usize,
    scan_end: usize,
    remaining: &mut usize,
) -> Result<Vec<(u32, Vec<u8>)>, SegmentError> {
    if header_off >= scan_end || scan_end > b.len() {
        return Err(malformed("ObjStm: invalid object bounds"));
    }
    let bounded = &b[..scan_end];
    let (ds, de) = dict_slice(bounded, header_off).ok_or_else(|| malformed("ObjStm: no dict"))?;
    let dict = &bounded[ds..de];
    let n = checked_usize(
        dict_int(dict, b"/N").ok_or_else(|| malformed("ObjStm: no /N"))?,
        "ObjStm /N",
    )?;
    // `/N` is read from the (uncompressed) dict and drives `Vec::with_capacity`
    // below; the MAX_INFLATE cap on the stream does NOT bound it. A single ObjStm
    // cannot legitimately hold more objects than the commitment capacity, so
    // reject an oversized count before allocating (else `/N 9999999999` → OOM).
    if n > MAX_REDACTION_SEGMENTS {
        return Err(malformed("ObjStm: /N exceeds segment capacity"));
    }
    let first = checked_usize(
        dict_int(dict, b"/First").ok_or_else(|| malformed("ObjStm: no /First"))?,
        "ObjStm /First",
    )?;

    let s_kw = find(&bounded[de..], b"stream").ok_or_else(|| malformed("ObjStm: no `stream`"))?
        + de
        + b"stream".len();
    let mut payload_start = s_kw;
    if bounded.get(payload_start) == Some(&b'\r') {
        payload_start += 1;
    }
    if bounded.get(payload_start) == Some(&b'\n') {
        payload_start += 1;
    }
    let es = find(&bounded[payload_start..], b"endstream")
        .ok_or_else(|| malformed("ObjStm: no `endstream`"))?
        + payload_start;
    let decoded = inflate_within(&bounded[payload_start..es], remaining)?;
    if first > decoded.len() {
        return Err(malformed("ObjStm: /First past end of decoded stream"));
    }

    // Header: N pairs of (objnum, rel_offset).
    let mut pairs: Vec<(u32, usize)> = Vec::with_capacity(n);
    let mut i = 0usize;
    for _ in 0..n {
        let (objnum, i1) = read_uint(&decoded[..first], i)
            .ok_or_else(|| malformed("ObjStm: bad header objnum"))?;
        let (rel, i2) = read_uint(&decoded[..first], i1)
            .ok_or_else(|| malformed("ObjStm: bad header offset"))?;
        pairs.push((
            checked_u32(objnum, "ObjStm header objnum")?,
            checked_usize(rel, "ObjStm header offset")?,
        ));
        i = i2;
    }

    let mut out = Vec::with_capacity(pairs.len());
    let mut seen = HashSet::with_capacity(pairs.len());
    for k in 0..pairs.len() {
        let (objnum, rel) = pairs[k];
        // `rel` is attacker-controlled; use checked_add so a near-usize::MAX value
        // can't wrap (release) or panic (debug) before the bounds check.
        let start = first
            .checked_add(rel)
            .ok_or_else(|| malformed("ObjStm: object offset overflow"))?;
        let end = if k + 1 < pairs.len() {
            first
                .checked_add(pairs[k + 1].1)
                .ok_or_else(|| malformed("ObjStm: object offset overflow"))?
        } else {
            decoded.len()
        };
        if start > decoded.len() || end > decoded.len() || start > end {
            return Err(malformed("ObjStm: object slice out of bounds"));
        }
        if !seen.insert(objnum) {
            return Err(malformed("ObjStm: duplicate object number"));
        }
        out.push((objnum, trim_body(&decoded[start..end]).to_vec()));
    }
    Ok(out)
}

// ── logical-object extraction (the leaf inputs) ────────────────────────────────

/// Parse a modern PDF into `obj_id -> (generation, trimmed logical body)` for
/// every in-use indirect object (type-1 directly in the file; type-2 inside an
/// ObjStm). Structural containers (ObjStm / xref stream) are excluded.
pub(crate) fn logical_objects(b: &[u8]) -> Result<BTreeMap<u32, (u16, Vec<u8>)>, SegmentError> {
    let sx = rfind(b, b"startxref").ok_or_else(|| malformed("no startxref"))?;
    let (xref_off, _) = read_uint(b, sx + b"startxref".len())
        .ok_or_else(|| malformed("no offset after startxref"))?;
    // Cumulative inflate budget for the WHOLE document (audit A1-02). Declared
    // OUTSIDE the ObjStm walk so it persists across every `decode_objstm` call:
    // the SUM of all xref-stream + ObjStm inflations is bounded by MAX_INFLATE,
    // not just each stream individually. Over-budget → Malformed → chunk fallback.
    let mut remaining = MAX_INFLATE;
    let xref = parse_xref_stream(
        b,
        checked_usize(xref_off, "startxref offset")?,
        &mut remaining,
    )?;

    // Resolve disjoint scan windows for every active direct object. The former
    // implementation searched from each xref offset to EOF, producing
    // O(object_count × file_size) work on adversarial inputs.
    let mut direct_offsets: Vec<(usize, u32, u16)> = xref
        .entries
        .iter()
        .filter_map(|(&id, entry)| match *entry {
            XrefEntry::Direct { offset, generation } => {
                Some(checked_usize(offset, "xref object offset").map(|off| (off, id, generation)))
            }
            _ => None,
        })
        .collect::<Result<Vec<_>, SegmentError>>()?;
    direct_offsets.sort_unstable_by_key(|&(off, _, _)| off);
    if direct_offsets.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(malformed("duplicate/overlapping direct-object offsets"));
    }
    let mut direct_bounds: BTreeMap<u32, (usize, usize, u16)> = BTreeMap::new();
    for (idx, &(start, id, generation)) in direct_offsets.iter().enumerate() {
        let end = direct_offsets.get(idx + 1).map_or(b.len(), |x| x.0);
        if start >= end || end > b.len() {
            return Err(malformed("direct-object offset outside file"));
        }
        direct_bounds.insert(id, (start, end, generation));
    }

    // Cache decoded object streams so multiple type-2 objects in the same ObjStm
    // decode it once. Header order is retained so xref type-2 indices are checked.
    let mut objstm_cache: BTreeMap<u32, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
    // obj_id -> (generation, trimmed logical body). Generation is preserved so the
    // rebuilt PDF re-emits `N G obj` faithfully (compressed ObjStm members are
    // always generation 0).
    let mut bodies: BTreeMap<u32, (u16, Vec<u8>)> = BTreeMap::new();

    for (&obj_id, entry) in &xref.entries {
        // Structural containers (the /ObjStm holding type-2 objects, the xref
        // stream itself) are NOT document content and must never be committed or
        // re-emitted — re-emitting an /ObjStm verbatim would carry a redacted
        // member's plaintext through inside its compressed stream (CRITICAL). The
        // contained objects are extracted standalone via their InStream entries.
        let generation = match entry {
            XrefEntry::Direct { generation, .. } => *generation,
            XrefEntry::InStream { .. } => 0,
            XrefEntry::Free => continue,
        };
        if xref.container_ids.contains(&(obj_id, generation)) {
            continue;
        }
        match *entry {
            XrefEntry::Free => {}
            XrefEntry::Direct { offset, generation } => {
                let &(start, scan_end, bound_generation) = direct_bounds
                    .get(&obj_id)
                    .ok_or_else(|| malformed("missing direct-object bounds"))?;
                if generation != bound_generation {
                    return Err(malformed("direct-object generation mismatch"));
                }
                let (s, e) = object_body_span(b, start, scan_end, obj_id, generation)
                    .ok_or_else(|| malformed(format!("object {obj_id}: unframed at {offset}")))?;
                let body = trim_body(&b[s..e]);
                // Every active ObjStm is a structural container, even when all of
                // its old type-2 members were shadowed by newer direct/free xref
                // entries. Re-emitting such an unreferenced container verbatim
                // would otherwise leak the shadowed plaintext. Classification is
                // by shape, not first `/Type` (audit Slice 2 H1): a duplicate,
                // absent, or non-name `/Type` cannot shadow the container shape.
                match crate::zk::segment::pdf_object_is_structural_container(body) {
                    Some(true) => continue,
                    Some(false) => {}
                    // An object whose dictionary we could not walk cannot be
                    // shown to be a non-container, and treating it as content
                    // would re-emit it verbatim — the leak this check exists
                    // to prevent. Reject.
                    None => {
                        return Err(malformed(format!(
                            "object {obj_id}: dictionary could not be walked to exclude containers"
                        )));
                    }
                }
                bodies.insert(obj_id, (generation, body.to_vec()));
            }
            XrefEntry::InStream { stream_obj, index } => {
                let stream = match objstm_cache.entry(stream_obj) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(v) => {
                        let (off, scan_end) = match xref.entries.get(&stream_obj) {
                            Some(XrefEntry::Direct { .. }) => {
                                let &(off, end, _) =
                                    direct_bounds.get(&stream_obj).ok_or_else(|| {
                                        malformed("ObjStm container has no direct bounds")
                                    })?;
                                (off, end)
                            }
                            _ => {
                                return Err(malformed(format!(
                                    "ObjStm container {stream_obj} is not a direct object"
                                )))
                            }
                        };
                        v.insert(decode_objstm(b, off, scan_end, &mut remaining)?)
                    }
                };
                let (header_id, body) = stream.get(index as usize).ok_or_else(|| {
                    malformed(format!("ObjStm {stream_obj} index {index} is out of range"))
                })?;
                if *header_id != obj_id {
                    return Err(malformed(format!(
                        "xref object {obj_id} disagrees with ObjStm {stream_obj} index {index} ({header_id})"
                    )));
                }
                bodies.insert(obj_id, (0, body.clone()));
            }
        }
    }
    if bodies.is_empty() {
        return Err(malformed("no in-use objects found"));
    }
    let root_ref = xref
        .root_ref
        .as_deref()
        .ok_or_else(|| malformed("xref chain has no /Root"))?;
    let (root_id, root_generation) = parse_canonical_ref(root_ref, "xref /Root")?;
    let (generation, body) = bodies
        .get(&root_id)
        .ok_or_else(|| malformed("xref /Root object was not extracted"))?;
    if *generation != root_generation
        || !crate::zk::segment::pdf_object_type_name(body).is(b"Catalog")
    {
        return Err(malformed("xref /Root object is not the active Catalog"));
    }
    Ok(bodies)
}

// ── redaction rebuild (to traditional-xref) ────────────────────────────────────

/// Re-serialise `bodies` (obj_id → (generation, logical body)) as a normalised
/// traditional-xref PDF. Objects in `redacted` get a `null` body (content
/// destroyed; entry preserved). The output re-parses with the traditional
/// logical-body rule to the same revealed bodies, so revealed leaves recompute
/// (ADR-0028 §2). The xref is emitted as **sparse subsections** over the in-use
/// object numbers, so a sparse high obj-id (e.g. one object numbered 4 billion)
/// costs one subsection, not a multi-GB dense table.
/// A rebuilt traditional-xref PDF: the artifact bytes, plus one
/// `(obj_id, artifact_offset, artifact_length)` span per emitted object.
type RebuiltPdf = (Vec<u8>, Vec<container_pdf::ObjectSpan>);

fn rebuild_traditional(
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    root_ref: Option<&[u8]>,
) -> Result<Vec<u8>, SegmentError> {
    Ok(rebuild_traditional_with_spans(bodies, redacted, root_ref)?.0)
}

/// Like [`rebuild_traditional`] but also returns each emitted object's output span
/// `(obj_id, artifact_offset, artifact_length)` covering its full
/// `N G obj … endobj` framing in the produced artifact (ADR-0030 §2a /§3
/// `pdf-xref-stream`): the verifier slices that span and locates
/// `inner = slice[find("obj")+3 .. rfind("endobj")]` to reconstruct the leaf.
pub(crate) fn rebuild_traditional_with_spans(
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    root_ref: Option<&[u8]>,
) -> Result<RebuiltPdf, SegmentError> {
    // `bodies` is a BTreeMap, so this is already ascending by object id — the
    // order `write_traditional_xref` requires.
    let objects: Vec<EmittedObject> = bodies
        .iter()
        .map(|(&id, (generation, body))| {
            let body: &[u8] = if redacted.contains(&id) {
                container_pdf::NULL_BODY
            } else {
                body
            };
            EmittedObject {
                id,
                generation: *generation,
                bytes: container_pdf::frame_object(id, *generation, body),
            }
        })
        .collect();

    // `bodies` is a BTreeMap so ids are already ascending and unique; the writer
    // re-checks (and also rejects the reserved id 0 / generation 65535) so a
    // malformed xref can never reach an artifact.
    container_pdf::write_traditional_xref(&objects, root_ref)
        .map_err(|e| malformed(format!("rebuild traditional xref: {e}")))
}

/// Best-effort `/Root` indirect reference for the rebuilt trailer — `None` if the
/// xref stream doesn't parse. Used by the (gated) word-run rebuild path; the
/// modern segmenter gets `root_ref` from `prepare_rebuild` directly.
#[cfg(feature = "textrun-segmenter")]
pub(crate) fn extract_root_ref(bytes: &[u8]) -> Option<Vec<u8>> {
    let sx = rfind(bytes, b"startxref")?;
    let (xref_off, _) = read_uint(bytes, sx + b"startxref".len())?;
    let mut remaining = MAX_INFLATE;
    parse_xref_stream(
        bytes,
        checked_usize(xref_off, "startxref offset").ok()?,
        &mut remaining,
    )
    .ok()
    .and_then(|x| x.root_ref)
}

// ── Segmenter impl ──────────────────────────────────────────────────────────────

/// Parse the modern PDF's logical objects, validate `redacted_ids` against the
/// committed manifest + the uploaded artifact, and resolve the `/Root` ref — the
/// shared prelude of [`ModernPdfSegmenter::apply_redaction`] and its spans variant.
#[allow(clippy::type_complexity)]
fn prepare_rebuild(
    bytes: &[u8],
    manifest: &SegmentManifest,
    redacted_ids: &[u32],
) -> Result<(BTreeMap<u32, (u16, Vec<u8>)>, HashSet<u32>, Option<Vec<u8>>), SegmentError> {
    let bodies = logical_objects(bytes)?;
    // The manifest and the rebuilt artifact must describe the same object set.
    // An old manifest may also name a structural container excluded by extraction.
    let mut manifest_ids = HashSet::with_capacity(manifest.segments.len());
    for segment in &manifest.segments {
        let id = segment.segment_id;
        if !manifest_ids.insert(id) {
            return Err(malformed(format!("duplicate object {id} in manifest")));
        }
        if !bodies.contains_key(&id) {
            return Err(malformed(format!(
                "object {id} present in manifest but not in the uploaded artifact"
            )));
        }
    }
    if bodies.len() != manifest_ids.len() {
        return Err(malformed(
            "logical object count differs from the committed manifest",
        ));
    }
    // Validate the redaction set against the committed manifest.
    for &id in redacted_ids {
        if !manifest_ids.contains(&id) {
            return Err(SegmentError::UnknownSegment(id));
        }
        let (_generation, body) = &bodies[&id];
        // Fail closed BEFORE the rebuild if a selected object is the structural
        // skeleton (Catalog / Pages / Page): nulling it produces a corrupt PDF
        // rather than hiding content. See `segment::pdf_structural_object_type`.
        if let Some(kind) = crate::zk::segment::pdf_structural_object_type(body) {
            return Err(SegmentError::StructuralObject { id, kind });
        }
    }
    // The /Root ref for the rebuilt trailer.
    let sx = rfind(bytes, b"startxref").ok_or_else(|| malformed("no startxref"))?;
    let (xref_off, _) = read_uint(bytes, sx + b"startxref".len())
        .ok_or_else(|| malformed("no offset after startxref"))?;
    // Fresh cumulative inflate budget for this single xref-stream parse (incl.
    // any `/Prev` chain) — bounds decompression on the rebuild path too.
    let mut remaining = MAX_INFLATE;
    let xref = parse_xref_stream(
        bytes,
        checked_usize(xref_off, "startxref offset")?,
        &mut remaining,
    )?;
    let redacted: HashSet<u32> = redacted_ids.iter().copied().collect();
    Ok((bodies, redacted, xref.root_ref))
}

impl Segmenter for ModernPdfSegmenter {
    fn format(&self) -> SegmentFormat {
        SegmentFormat::PdfXrefStream
    }

    fn extract(
        &self,
        bytes: &[u8],
        blind: BlindInput<'_>,
    ) -> Result<SegmentManifest, SegmentError> {
        let content_hash = blake3::hash(bytes);
        let bodies = logical_objects(bytes)?;
        if bodies.len() > MAX_REDACTION_SEGMENTS {
            return Err(SegmentError::TooManySegments {
                found: bodies.len(),
                max: MAX_REDACTION_SEGMENTS,
            });
        }
        let mut segments = Vec::with_capacity(bodies.len());
        let mut leaves = Vec::with_capacity(bodies.len());
        for (&obj_id, (generation, body)) in &bodies {
            let seg_id: u32 = obj_id;
            let leaf_fr = blind.leaf(self.format(), content_hash.as_bytes(), seg_id, body);
            leaves.push(leaf_fr);
            segments.push(Segment {
                segment_id: obj_id,
                label: None,
                generation: *generation,
                byte_offset: 0,
                byte_length: body.len() as u64,
                leaf_hex: hex::encode(leaf_fr),
            });
        }
        // ADR-0030 §1 variable-depth fold over the real logical-object leaves.
        // A PDF with a single in-use object (N=1) surfaces as `TooFewSegments`,
        // routing the ingest caller to the (non-redactable) chunk fallback.
        let root = variable_depth_fold_root(&leaves)?;
        let (tree_depth, max_leaves) = variable_geometry(segments.len());
        Ok(SegmentManifest {
            format: SegmentFormat::PdfXrefStream,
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
        let (bodies, redacted, root_ref) = prepare_rebuild(bytes, manifest, redacted_ids)?;
        rebuild_traditional(&bodies, &redacted, root_ref.as_deref())
    }

    /// The output spans are the rebuilt traditional-xref PDF's per-object offsets
    /// (ADR-0030 §2a / §3 `pdf-xref-stream`): each span covers the full
    /// `N G obj … endobj` framing, which the verifier slices and locates
    /// `inner = slice[find("obj")+3 .. rfind("endobj")]` to reconstruct the leaf.
    fn apply_redaction_with_spans(
        &self,
        bytes: &[u8],
        manifest: &SegmentManifest,
        redacted_ids: &[u32],
    ) -> Result<(Vec<u8>, Vec<SegmentSpan>), SegmentError> {
        let (bodies, redacted, root_ref) = prepare_rebuild(bytes, manifest, redacted_ids)?;
        let (artifact, obj_spans) =
            rebuild_traditional_with_spans(&bodies, &redacted, root_ref.as_deref())?;
        let span_map: BTreeMap<u32, (u64, u64)> = obj_spans
            .into_iter()
            .map(|(id, off, len)| (id, (off, len)))
            .collect();
        let spans = manifest
            .segments
            .iter()
            .map(|s| {
                let &(offset, length) = span_map.get(&s.segment_id).ok_or_else(|| {
                    malformed(format!(
                        "object {} in the manifest is absent from the rebuilt artifact",
                        s.segment_id
                    ))
                })?;
                Ok(SegmentSpan {
                    segment_id: s.segment_id,
                    artifact_offset: offset,
                    artifact_length: length,
                })
            })
            .collect::<Result<Vec<_>, SegmentError>>()?;
        Ok((artifact, spans))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const SECRET: BlindInput<'static> = BlindInput {
        secret: &[0x5au8; 32],
        shard_id: "test-shard",
    };

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// Build a minimal modern PDF: object 1 is a direct catalog, object 2 is an
    /// ObjStm packing objects 3 and 4, and the cross-reference is a /XRef stream
    /// (object 5) with /W [1 4 2] and no predictor. Returns the bytes.
    fn build_modern_pdf() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"%PDF-1.7\n");

        // obj 1: catalog (direct).
        let off1 = buf.len();
        buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n");

        // obj 2: ObjStm packing objects 3, 4, 5. The page tree is structurally
        // valid — Pages(3) → Page(4), and the Page carries a widget Annot(5). The
        // redactable *content* leaf is the Annot (5), distinct from the structural
        // Catalog(1) / Pages(3) / Page(4) the guard forbids redacting.
        let o3 = b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_vec();
        let o4 =
            b"<< /Note (/Type /Font fake) % /Type /Font fake\n /Type /Page /Parent 3 0 R /Annots [5 0 R] >>"
                .to_vec();
        let o5 = b"<< /Type /Annot /Subtype /Widget /Secret (classified) >>".to_vec();
        // ObjStm header: `objnum rel_off` pairs (offsets relative to /First).
        let first = format!("3 0 4 {} 5 {} ", o3.len(), o3.len() + o4.len());
        let mut objstm_body = first.clone().into_bytes();
        let first_len = objstm_body.len();
        objstm_body.extend_from_slice(&o3);
        objstm_body.extend_from_slice(&o4);
        objstm_body.extend_from_slice(&o5);
        let objstm_compressed = zlib(&objstm_body);
        let off2 = buf.len();
        buf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Type /ObjStm /N 3 /First {first_len} /Length {} /Filter /FlateDecode >>\nstream\n",
                objstm_compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&objstm_compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");

        // Cross-reference stream (obj 6), /W [1 4 2].
        // entries for objs 0..=6:
        //   0: free            (0, 0, 65535)
        //   1: direct off1     (1, off1, 0)
        //   2: direct off2     (1, off2, 0)
        //   3: in stream 2 #0  (2, 2, 0)
        //   4: in stream 2 #1  (2, 2, 1)
        //   5: in stream 2 #2  (2, 2, 2)
        //   6: direct off6     (1, off6, 0)   ← the xref stream itself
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
        push(&mut rows, 2, 2, 0);
        push(&mut rows, 2, 2, 1);
        push(&mut rows, 2, 2, 2);
        push(&mut rows, 1, off6 as u32, 0);
        let xref_compressed = zlib(&rows);
        buf.extend_from_slice(
            format!(
                "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
                xref_compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&xref_compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");

        buf.extend_from_slice(format!("startxref\n{off6}\n%%EOF\n").as_bytes());
        buf
    }

    /// Build a modern PDF whose active xref contains an ObjStm container but no
    /// type-2 entry refers to it.  This models an incremental update shadowing
    /// every packed object while leaving the old container active.  Re-emitting
    /// that container would preserve the shadowed plaintext invisibly.
    fn build_shadowed_objstm_pdf() -> Vec<u8> {
        let mut buf = b"%PDF-1.7\n".to_vec();

        let off1 = buf.len();
        buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");

        let shadow = b"99 0 << /Type /Annot /Secret (shadowed-plaintext) >>";
        let compressed = zlib(shadow);
        let off2 = buf.len();
        // Escape both the /Type key and /ObjStm value: the structural classifier
        // must decode PDF #xx name escapes before deciding this is a container.
        buf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Ty#70e /Obj#53tm /N 1 /First 5 /Length {} /Filter /FlateDecode >>\nstream\n",
                compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");

        let off3 = buf.len();
        buf.extend_from_slice(b"3 0 obj\n<< /Type /Annot /Secret (current) >>\nendobj\n");

        let off4 = buf.len();
        let mut rows = Vec::new();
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
        let xref = zlib(&rows);
        buf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
                xref.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&xref);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        buf.extend_from_slice(format!("startxref\n{off4}\n%%EOF\n").as_bytes());
        buf
    }

    #[test]
    fn extracts_content_objects_excluding_structural_containers() {
        let pdf = build_modern_pdf();
        let m = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        assert_eq!(m.format, SegmentFormat::PdfXrefStream);
        // Content objects only: 1 (catalog), 3/4/5 unpacked from the ObjStm
        // (Pages, Page, Annot). The /ObjStm container (obj 2) and the xref-stream
        // object (obj 6) are structural and MUST NOT be committed as redactable
        // segments — otherwise redacting a packed object would leak via the
        // verbatim container.
        let ids: Vec<u32> = m.segments.iter().map(|s| s.segment_id).collect();
        assert_eq!(ids, vec![1, 3, 4, 5]);
        assert_eq!(m.recompute_root().unwrap(), m.original_root_hex);
    }

    #[test]
    fn shadowed_objstm_container_is_never_reemitted() {
        let pdf = build_shadowed_objstm_pdf();
        let bodies = logical_objects(&pdf).unwrap();
        assert_eq!(bodies.keys().copied().collect::<Vec<_>>(), vec![1, 3]);
        assert!(
            !bodies.contains_key(&2),
            "escaped ObjStm must be structural"
        );

        let manifest = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        let artifact = ModernPdfSegmenter
            .apply_redaction(&pdf, &manifest, &[3])
            .unwrap();
        assert!(find(&artifact, b"2 0 obj").is_none());
        assert!(find(&artifact, b"Obj#53tm").is_none());
        assert!(find(&artifact, b"shadowed-plaintext").is_none());
        assert!(find(&artifact, b"3 0 obj\nnull\nendobj").is_some());
    }

    /// Audit Slice 2 H1 (modern path): a shadowed ObjStm container packing a
    /// copy of the redacted object must be excluded however its `/Type` is
    /// shadowed — duplicate benign-first, absent, non-name first, or nested.
    /// Before the shape-based exclusion each variant was committed as segment
    /// 5 and re-emitted verbatim, leaking the secret inside its stream.
    #[test]
    fn shadowed_container_variants_are_never_committed_or_reemitted() {
        for dict_prefix in [
            "/Type /ObjStm",
            "/Type /Annot /Type /ObjStm",
            "",
            "/Type 123 /Type /ObjStm",
            "/X << /Type /Annot >>",
        ] {
            let secret = b"H1SECRET-plaintext";
            let packed = format!(
                "4 0 << /Type /Annot /Contents ({}) >>",
                String::from_utf8_lossy(secret)
            );
            let compressed = zlib(packed.as_bytes());
            let mut buf = b"%PDF-1.7\n".to_vec();
            let mut offsets = Vec::new();
            for body in [
                "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
                "<< /Type /Page /Parent 2 0 R /Annots [4 0 R] >>".to_string(),
                format!(
                    "<< /Type /Annot /Contents ({}) >>",
                    String::from_utf8_lossy(secret)
                ),
            ] {
                offsets.push(buf.len());
                buf.extend_from_slice(
                    format!("{} 0 obj\n{body}\nendobj\n", offsets.len()).as_bytes(),
                );
            }
            offsets.push(buf.len());
            buf.extend_from_slice(
                format!(
                    "5 0 obj\n<< {dict_prefix} /N 1 /First 4 /Length {} \
                     /Filter /FlateDecode >>\nstream\n",
                    compressed.len()
                )
                .as_bytes(),
            );
            buf.extend_from_slice(&compressed);
            buf.extend_from_slice(b"\nendstream\nendobj\n");
            let xref_off = buf.len();
            let mut rows = Vec::new();
            let mut push = |t: u8, f2: u32, f3: u16| {
                rows.push(t);
                rows.extend_from_slice(&f2.to_be_bytes());
                rows.extend_from_slice(&f3.to_be_bytes());
            };
            push(0, 0, 65535);
            for off in &offsets {
                push(1, *off as u32, 0);
            }
            push(1, xref_off as u32, 0);
            let xref = zlib(&rows);
            buf.extend_from_slice(
                format!(
                    "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R \
                     /Length {} /Filter /FlateDecode >>\nstream\n",
                    xref.len()
                )
                .as_bytes(),
            );
            buf.extend_from_slice(&xref);
            buf.extend_from_slice(b"\nendstream\nendobj\n");
            buf.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());

            let manifest = ModernPdfSegmenter.extract(&buf, SECRET).unwrap();
            let ids: Vec<u32> = manifest.segments.iter().map(|s| s.segment_id).collect();
            assert_eq!(ids, vec![1, 2, 3, 4], "prefix {dict_prefix:?}");
            let artifact = ModernPdfSegmenter
                .apply_redaction(&buf, &manifest, &[4])
                .unwrap();
            assert!(
                find(&artifact, b"5 0 obj").is_none(),
                "prefix {dict_prefix:?}"
            );
            assert!(find(&artifact, secret).is_none(), "prefix {dict_prefix:?}");
            assert!(
                find(&artifact, &compressed).is_none(),
                "container payload must not survive, prefix {dict_prefix:?}"
            );
        }
    }

    #[test]
    fn nested_or_string_root_cannot_substitute_modern_catalog() {
        let mut pdf = build_modern_pdf();
        let root = find(&pdf, b"/Root 1 0 R").unwrap();
        pdf.splice(
            root..root,
            b"/Info << /Root 5 0 R /Prev 0 >> /Note (/Root 5 0 R /Prev 0) "
                .iter()
                .copied(),
        );

        let manifest = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        let artifact = ModernPdfSegmenter
            .apply_redaction(&pdf, &manifest, &[5])
            .unwrap();
        assert!(find(&artifact, b"/Root 1 0 R").is_some());
        assert!(find(&artifact, b"/Root 5 0 R").is_none());

        let mut duplicate = build_modern_pdf();
        let root = find(&duplicate, b"/Root 1 0 R").unwrap();
        duplicate.splice(root..root, b"/Root 5 0 R ".iter().copied());
        assert!(matches!(
            ModernPdfSegmenter.extract(&duplicate, SECRET),
            Err(SegmentError::Malformed { detail, .. }) if detail.contains("duplicate /Root")
        ));

        let mut non_catalog = build_modern_pdf();
        let root = find(&non_catalog, b"/Root 1 0 R").unwrap() + b"/Root ".len();
        non_catalog[root] = b'5';
        assert!(matches!(
            ModernPdfSegmenter.extract(&non_catalog, SECRET),
            Err(SegmentError::Malformed { detail, .. }) if detail.contains("active Catalog")
        ));
    }

    #[test]
    fn logical_body_of_objstm_object_is_its_content() {
        let pdf = build_modern_pdf();
        let bodies = logical_objects(&pdf).unwrap();
        assert_eq!(
            bodies.get(&4).map(|(_gen, b)| b.as_slice()),
            Some(
                b"<< /Note (/Type /Font fake) % /Type /Font fake\n /Type /Page /Parent 3 0 R /Annots [5 0 R] >>"
                    .as_slice()
            )
        );
        assert_eq!(
            bodies.get(&5).map(|(_gen, b)| b.as_slice()),
            Some(b"<< /Type /Annot /Subtype /Widget /Secret (classified) >>".as_slice())
        );
    }

    #[test]
    fn redaction_rebuilds_and_revealed_leaves_recompute() {
        let pdf = build_modern_pdf();
        let m = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        let content_hash = blake3::hash(&pdf);
        // Redact object 5 (the widget annotation with the secret), which lives in
        // the ObjStm — a content leaf, so the structural guard permits it.
        let redacted_artifact = ModernPdfSegmenter.apply_redaction(&pdf, &m, &[5]).unwrap();

        // SECURITY (the assertion that would have caught the container leak): the
        // redacted plaintext must be ABSENT from the output bytes, and no /ObjStm
        // or /XRef container may survive to carry it through compressed.
        assert!(
            find(&redacted_artifact, b"(classified)").is_none(),
            "redacted plaintext must not appear in the artifact"
        );
        assert!(
            find(&redacted_artifact, b"/ObjStm").is_none(),
            "the ObjStm container (which packed the secret) must be dropped"
        );
        assert!(
            find(&redacted_artifact, b"/XRef").is_none(),
            "the xref-stream container must be dropped (rebuilt as traditional xref)"
        );

        // The rebuilt artifact is a traditional-xref PDF the traditional walker
        // can read; re-extract its logical bodies and check revealed leaves.
        let spans = crate::zk::pdf_objects::extract_object_spans(&redacted_artifact)
            .expect("rebuilt PDF parses as traditional xref");
        let mut rebuilt: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for s in &spans {
            let body = trim_body(&redacted_artifact[s.byte_start..s.byte_end]);
            // Strip the `N G obj` / `endobj` framing the traditional span includes.
            let inner = {
                let obj_kw = find(body, b"obj").unwrap() + b"obj".len();
                let endo = rfind(body, b"endobj").unwrap();
                trim_body(&body[obj_kw..endo]).to_vec()
            };
            rebuilt.insert(s.obj_id, inner);
        }
        for seg in &m.segments {
            let seg_id: u32 = seg.segment_id;
            let body = rebuilt
                .get(&seg.segment_id)
                .expect("object survives rebuild");
            if seg.segment_id == 5 {
                assert_eq!(body.as_slice(), b"null", "redacted object body destroyed");
                continue;
            }
            let content = content_digest(seg_id, body);
            let blinding = *SECRET.blinding(
                SegmentFormat::PdfXrefStream,
                content_hash.as_bytes(),
                seg_id,
            );
            let leaf = hex::encode(v4_leaf(&commitment(&content, &blinding)));
            assert_eq!(
                leaf, seg.leaf_hex,
                "revealed object {} leaf recomputes",
                seg.segment_id
            );
        }
    }

    #[test]
    fn spans_locate_revealed_object_leaves() {
        // ADR-0030 §2a/§3 `pdf-xref-stream`: each span covers the full
        // `N G obj … endobj` framing in the rebuilt traditional-xref PDF; the
        // verifier slices it, takes `inner = slice[find("obj")+3 .. rfind("endobj")]`,
        // trims with the pinned whitespace set, and recomputes the committed leaf.
        let pdf = build_modern_pdf();
        let m = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        let content_hash = blake3::hash(&pdf);
        let (artifact, spans) = ModernPdfSegmenter
            .apply_redaction_with_spans(&pdf, &m, &[5])
            .unwrap();
        assert_eq!(spans.len(), m.segments.len());
        for (seg, span) in m.segments.iter().zip(&spans) {
            assert_eq!(span.segment_id, seg.segment_id);
            let s = span.artifact_offset as usize;
            let e = s + span.artifact_length as usize;
            let slice = &artifact[s..e];
            let obj_kw = find(slice, b"obj").expect("obj keyword in span") + b"obj".len();
            let endo = rfind(slice, b"endobj").expect("endobj keyword in span");
            let inner = trim_body(&slice[obj_kw..endo]);
            if seg.segment_id == 5 {
                assert_eq!(inner, b"null", "redacted object body is the null token");
                continue;
            }
            let seg_id: u32 = seg.segment_id;
            let content = content_digest(seg_id, inner);
            let blinding = *SECRET.blinding(
                SegmentFormat::PdfXrefStream,
                content_hash.as_bytes(),
                seg_id,
            );
            let leaf = hex::encode(v4_leaf(&commitment(&content, &blinding)));
            assert_eq!(
                leaf, seg.leaf_hex,
                "revealed object {} leaf recomputes from artifact span",
                seg.segment_id
            );
        }
    }

    #[test]
    fn unknown_segment_id_rejected() {
        let pdf = build_modern_pdf();
        let m = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        assert!(matches!(
            ModernPdfSegmenter.apply_redaction(&pdf, &m, &[999]),
            Err(SegmentError::UnknownSegment(999))
        ));
    }

    #[test]
    fn both_rebuild_paths_require_the_same_object_set() {
        let pdf = build_modern_pdf();
        let manifest = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();
        let mut missing = manifest.clone();
        missing.segments.last_mut().unwrap().segment_id = u32::MAX;
        let mut shorter = manifest.clone();
        shorter.segments.pop();
        for (stale, reason) in [
            (missing, "not in the uploaded artifact"),
            (shorter, "logical object count differs"),
        ] {
            for err in [
                ModernPdfSegmenter
                    .apply_redaction(&pdf, &stale, &[])
                    .unwrap_err(),
                ModernPdfSegmenter
                    .apply_redaction_with_spans(&pdf, &stale, &[])
                    .unwrap_err(),
            ] {
                assert!(err.to_string().contains(reason), "unexpected error: {err}");
            }
        }
    }

    #[test]
    fn redacting_structural_objects_is_rejected() {
        // Regression: redacting the Catalog (1), the Pages node (3), or a Page (4)
        // would null it out and orphan the page tree → corrupt PDF. The guard fails
        // closed BEFORE the rebuild. (The widget Annot, object 5, stays redactable.)
        let pdf = build_modern_pdf();
        let m = ModernPdfSegmenter.extract(&pdf, SECRET).unwrap();

        for id in [1u32, 3, 4] {
            assert!(
                matches!(
                    ModernPdfSegmenter.apply_redaction(&pdf, &m, &[id]),
                    Err(SegmentError::StructuralObject { id: got, .. }) if got == id
                ),
                "structural object {id} must be rejected"
            );
        }
        // The spans variant funnels through the same guard (Page 4 here).
        assert!(matches!(
            ModernPdfSegmenter.apply_redaction_with_spans(&pdf, &m, &[4]),
            Err(SegmentError::StructuralObject { id: 4, .. })
        ));
        // A content object (the widget Annot, 5) is still redactable.
        assert!(ModernPdfSegmenter.apply_redaction(&pdf, &m, &[5]).is_ok());
    }

    #[test]
    fn structural_type_classifier_distinguishes_page_from_pages() {
        use crate::zk::segment::pdf_structural_object_type;
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Page /MediaBox [0 0 1 1] >>"),
            Some("Page — a whole page")
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Pages /Kids [4 0 R] >>"),
            Some("Pages — a page-tree node")
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Catalog /Pages 3 0 R >>"),
            Some("Catalog — the document root")
        );
        // Content objects pass the guard.
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /XObject /Subtype /Image /Width 699 >>"),
            None
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Length 42 >>stream\n...."),
            None
        );
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Annot /Subtype /Widget >>"),
            None
        );
        // robustness: a `/Type` inside a NESTED dict is not the object's own type.
        assert_eq!(
            pdf_structural_object_type(b"<< /Resources << /Type /XObject >> /Type /Page >>"),
            Some("Page — a whole page"),
        );
        // a `/Type` inside a literal string is ignored (real type wins).
        assert_eq!(
            pdf_structural_object_type(b"<< /Note (/Type /Page hidden) /Type /Font >>"),
            None,
        );
        // a `/Type` in the stream payload (after `>>`) is never read.
        assert_eq!(
            pdf_structural_object_type(b"<< /Type /Font >>stream\n/Type /Page\nendstream"),
            None,
        );
        // an indirect-ref value (`N G R`) before `/Type` does not desync the walk.
        assert_eq!(
            pdf_structural_object_type(b"<< /Contents 7 0 R /Type /Page >>"),
            Some("Page — a whole page"),
        );
        // a name value that is a `/Type…` prefix is not confused with the key.
        assert_eq!(
            pdf_structural_object_type(b"<< /Subtype /Type1 /BaseFont /Helvetica >>"),
            None,
        );
        // deeply nested groups (array → dict → array) in a value don't desync the
        // walk — a `]` inside the inner array must not end the outer array early.
        assert_eq!(
            pdf_structural_object_type(b"<< /K [ << /A [1 2] >> 3 ] /Type /Page >>"),
            Some("Page — a whole page"),
        );
    }

    #[test]
    fn traditional_xref_pdf_is_not_handled_here() {
        // A traditional-xref PDF has no /XRef stream → this segmenter errors
        // (the ingest two-try uses the traditional segmenter for those).
        let trad = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n30\n%%EOF\n";
        assert!(ModernPdfSegmenter.extract(trad, SECRET).is_err());
    }

    // ── DoS-guard regressions (attacker-controlled parser inputs) ──────────────

    #[test]
    fn objstm_huge_n_is_rejected_before_allocating() {
        // /N drives Vec::with_capacity; an oversized count must error, not OOM.
        // The /N cap is checked before the stream is even read.
        let obj =
            b"0 0 obj\n<< /Type /ObjStm /N 9999999999 /First 4 >>\nstream\n\nendstream\nendobj\n";
        let mut remaining = MAX_INFLATE;
        assert!(matches!(
            decode_objstm(obj, 0, obj.len(), &mut remaining),
            Err(SegmentError::Malformed { .. })
        ));
    }

    #[test]
    fn xref_oversized_w_width_is_rejected() {
        // /W field width > 8 would overflow `row` and OOB-slice; reject it.
        let obj = b"0 0 obj\n<< /Type /XRef /W [99 1 1] /Size 1 /Length 0 >>\nstream\n\nendstream\nendobj\n";
        let mut remaining = MAX_INFLATE;
        assert!(matches!(
            parse_xref_stream(obj, 0, &mut remaining),
            Err(SegmentError::Malformed { .. })
        ));
    }

    fn malformed_detail(result: Result<XrefStream, SegmentError>) -> String {
        match result {
            Err(SegmentError::Malformed { detail, .. }) => detail,
            Err(other) => panic!("expected Malformed, got {other:?}"),
            Ok(_) => panic!("expected Malformed, got Ok"),
        }
    }

    /// Append cross-reference stream object `id` at the end of `buf` with one
    /// type-1 row per `(object id, offset)`, and return its offset.
    fn push_xref_section(
        buf: &mut Vec<u8>,
        id: u32,
        rows: &[(u32, u32)],
        prev: Option<usize>,
    ) -> usize {
        let off = buf.len();
        let mut data = Vec::new();
        let mut index = String::new();
        for &(obj, offset) in rows {
            data.push(1u8);
            data.extend_from_slice(&offset.to_be_bytes());
            data.extend_from_slice(&0u16.to_be_bytes());
            index.push_str(&format!("{obj} 1 "));
        }
        let compressed = zlib(&data);
        let prev = prev.map(|p| format!(" /Prev {p}")).unwrap_or_default();
        buf.extend_from_slice(
            format!(
                "{id} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2] /Index [{index}] \
                 /Root 1 0 R{prev} /Length {} /Filter /FlateDecode >>\nstream\n",
                id + 1,
                compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        off
    }

    /// A catalog at offset 9 and `sections` xref streams chained by /Prev.
    /// Returns the file and the newest section's offset.
    fn xref_chain(sections: u32) -> (Vec<u8>, usize) {
        let mut buf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
        let mut prev = None;
        for i in 0..sections {
            let id = i + 2;
            let off = buf.len() as u32;
            let rows: Vec<(u32, u32)> = if i == 0 {
                vec![(1, 9), (id, off)]
            } else {
                vec![(id, off)]
            };
            prev = Some(push_xref_section(&mut buf, id, &rows, prev));
        }
        (buf, prev.expect("at least one section"))
    }

    /// V8 audit: an incremental /Prev chain still parses, newest section first.
    #[test]
    fn xref_prev_chain_parses_with_newest_entry_first() {
        let mut buf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
        let a = buf.len();
        push_xref_section(&mut buf, 2, &[(1, 9), (2, a as u32)], None);
        let b_off = buf.len();
        push_xref_section(&mut buf, 3, &[(1, 77), (3, b_off as u32)], Some(a));
        let mut remaining = MAX_INFLATE;
        let xref = parse_xref_stream(&buf, b_off, &mut remaining).expect("valid chain");
        assert!(matches!(
            xref.entries.get(&1),
            Some(XrefEntry::Direct { offset: 77, .. })
        ));
        assert!(xref.container_ids.contains(&(2, 0)));
        assert!(xref.container_ids.contains(&(3, 0)));
    }

    /// V8 audit: the chain is capped at MAX_XREF_SECTIONS sections.
    #[test]
    fn xref_prev_chain_is_capped() {
        let (buf, newest) = xref_chain(MAX_XREF_SECTIONS as u32);
        let mut remaining = MAX_INFLATE;
        assert!(parse_xref_stream(&buf, newest, &mut remaining).is_ok());

        let (buf, newest) = xref_chain(MAX_XREF_SECTIONS as u32 + 1);
        let mut remaining = MAX_INFLATE;
        let detail = malformed_detail(parse_xref_stream(&buf, newest, &mut remaining));
        assert!(detail.contains("longer than"), "{detail}");
    }

    /// V8 audit: each section is framed by its own bytes. The old walk searched
    /// for `stream` and `endstream` to the end of the file, so a chain of small
    /// dictionaries sharing one distant stream took time quadratic in the file
    /// size. Each of these shapes is now refused without a search.
    #[test]
    fn xref_stream_is_framed_without_searching_the_file() {
        let cases: [(&[u8], &str); 5] = [
            (
                b"7 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] /Length 3 >>\n%%pad\n\
                  8 0 obj\nstream\nabc\nendstream\n",
                "`stream` does not follow",
            ),
            (
                b"7 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] /Length 5 0 R >>\nstream\nabc\nendstream\n",
                "integer is malformed",
            ),
            (
                b"7 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] >>\nstream\nabc\nendstream\n",
                "no direct /Length",
            ),
            (
                b"7 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] /Length 999 >>\nstream\nabc\nendstream\n",
                "past the end",
            ),
            (
                b"7 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] /Length 1 >>\nstream\nabc\nendstream\n",
                "`endstream` does not follow",
            ),
        ];
        for (obj, want) in cases {
            let mut remaining = MAX_INFLATE;
            let detail = malformed_detail(parse_xref_stream(obj, 0, &mut remaining));
            assert!(detail.contains(want), "{want:?} not in {detail:?}");
        }

        // An unterminated dictionary stops at the cap, not the end of the file.
        let mut obj = b"7 0 obj\n<< /Type /XRef ".to_vec();
        obj.resize(MAX_XREF_DICT_BYTES * 4, b' ');
        let mut remaining = MAX_INFLATE;
        let detail = malformed_detail(parse_xref_stream(&obj, 0, &mut remaining));
        assert!(detail.contains("too large"), "{detail}");
    }

    #[test]
    fn predictor_on_empty_stream_is_rejected() {
        // Empty data + huge /Columns previously passed `0.is_multiple_of(row)` and
        // hit `vec![0u8; columns]` (multi-GB OOM). Must error instead.
        assert!(undo_png_predictor(b"", 9_999_999_999).is_err());
        assert!(undo_png_predictor(&[], 1).is_err());
    }

    #[test]
    fn objstm_offset_overflow_is_rejected() {
        // A header offset near usize::MAX must not wrap/panic in the slice math.
        let header = format!("1 {} ", u64::MAX); // objnum 1, rel = u64::MAX
        let first = header.len();
        let mut body = header.into_bytes();
        body.extend_from_slice(b"x");
        let compressed = zlib(&body);
        let mut obj = format!(
            "0 0 obj\n<< /Type /ObjStm /N 1 /First {first} /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        obj.extend_from_slice(&compressed);
        obj.extend_from_slice(b"\nendstream\nendobj\n");
        let mut remaining = MAX_INFLATE;
        assert!(matches!(
            decode_objstm(&obj, 0, obj.len(), &mut remaining),
            Err(SegmentError::Malformed { .. })
        ));
    }

    #[test]
    fn out_of_bounds_xref_offset_does_not_panic() {
        // A Direct offset past EOF must surface as a None/Err, never a slice panic.
        assert!(object_body_span(b"%PDF-1.7\n", 9999, 10, 1, 0).is_none());
    }

    fn build_direct_xref_entry_pdf(
        index_start: u64,
        generation: u64,
        generation_width: usize,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"%PDF-1.7\n");

        let off1 = buf.len() as u64;
        buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");

        let off2 = buf.len();
        let mut rows = Vec::new();
        let mut push_field = |value: u64, width: usize| {
            assert!(width <= 8);
            for shift in (0..width).rev() {
                rows.push(((value >> (shift * 8)) & 0xff) as u8);
            }
        };
        push_field(1, 1);
        push_field(off1, 4);
        push_field(generation, generation_width);

        let xref_compressed = zlib(&rows);
        buf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Type /XRef /Size {} /W [1 4 {generation_width}] \
                 /Index [{index_start} 1] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
                index_start.saturating_add(1),
                xref_compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&xref_compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        buf.extend_from_slice(format!("startxref\n{off2}\n%%EOF\n").as_bytes());
        buf
    }

    #[test]
    fn xref_index_object_id_above_u32_is_rejected() {
        let pdf = build_direct_xref_entry_pdf(u64::from(u32::MAX) + 1, 0, 2);

        assert!(matches!(
            logical_objects(&pdf),
            Err(SegmentError::Malformed { detail, .. }) if detail.contains("/Index start")
        ));
    }

    #[test]
    fn xref_generation_above_u16_is_rejected() {
        let pdf = build_direct_xref_entry_pdf(1, u64::from(u16::MAX) + 1, 8);

        assert!(matches!(
            logical_objects(&pdf),
            Err(SegmentError::Malformed { detail, .. }) if detail.contains("generation")
        ));
    }

    #[test]
    fn rebuild_preserves_generation_and_uses_sparse_xref() {
        // A direct object with a NON-ZERO generation must re-emit as `N G obj`
        // (not `N 0 obj`), and a SPARSE high object number must not allocate a
        // dense table (a dense `vec![0; max_id+1]` would OOM here).
        let mut bodies: BTreeMap<u32, (u16, Vec<u8>)> = BTreeMap::new();
        bodies.insert(1, (0, b"<< /Type /Catalog >>".to_vec()));
        bodies.insert(7, (3, b"<< /Note (keep) >>".to_vec())); // gen 3
        bodies.insert(4_000_000_000, (0, b"<< /Note (huge id) >>".to_vec()));
        let redacted: HashSet<u32> = HashSet::new();
        let out = rebuild_traditional(&bodies, &redacted, Some(b"1 0 R")).expect("rebuild");

        assert!(
            find(&out, b"7 3 obj").is_some(),
            "non-zero generation must be re-emitted"
        );
        assert!(find(&out, b"7 0 obj").is_none());
        // /Size = max obj number + 1.
        assert!(find(&out, b"/Size 4000000001").is_some());
        // Re-parses as a valid traditional-xref PDF (sparse subsections).
        let spans = crate::zk::pdf_objects::extract_object_spans(&out)
            .expect("sparse-xref rebuild parses traditionally");
        let ids: Vec<u32> = spans.iter().map(|s| s.obj_id).collect();
        assert_eq!(ids, vec![1, 7, 4_000_000_000]);
        assert_eq!(spans.iter().find(|s| s.obj_id == 7).unwrap().generation, 3);
    }

    #[test]
    fn predictor_huge_columns_does_not_overflow() {
        // /Columns near usize::MAX previously overflowed `columns + 1` → row 0 →
        // `chunks(0)` panic. Must error instead.
        assert!(undo_png_predictor(b"some data bytes", usize::MAX).is_err());
        assert!(undo_png_predictor(b"abc", 1_000_000).is_err());
    }

    // NOTE: the `entry_cap` total-entry DoS guard (`MAX_REDACTION_SEGMENTS * 16`)
    // is still too large (≈1.0M) to cross in a unit test without allocating that
    // many entries. The crafted-flood regression is subsumed by the MAX_INFLATE
    // (64 MiB) decoded-stream bound — a `/W [1 0 0]` row=1 stream can hold at most
    // ~64M records, and inflation past the cap errors first — exercised by the
    // other DoS-guard regressions above (oversized /W, huge /N, predictor bombs).

    /// Build a modern PDF with `n_streams` ObjStm containers, each holding ONE
    /// object whose body inflates to ~`per_stream_inflated` bytes (a single PDF
    /// string of highly compressible repeated bytes, so the on-disk PDF stays
    /// tiny). The cross-reference is a /XRef stream referencing every container
    /// directly plus each packed object as type-2. Choosing
    /// `per_stream_inflated < MAX_INFLATE` keeps each stream under the per-stream
    /// cap while `n_streams * per_stream_inflated > MAX_INFLATE` makes the
    /// CUMULATIVE inflation a decompression bomb (audit A1-02).
    fn build_objstm_bomb_pdf(n_streams: usize, per_stream_inflated: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"%PDF-1.7\n");

        // obj 1: catalog (direct).
        let off1 = buf.len();
        buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");

        // Container obj ids start at 2; each container packs one content object.
        // Content object ids are placed in a separate high range so they never
        // collide with container ids.
        let mut container_offsets: Vec<(u32, usize)> = Vec::new(); // (obj_id, file_off)
        let mut packed: Vec<(u32, u32, u32)> = Vec::new(); // (content_id, container_id, index)
        for s in 0..n_streams {
            let container_id = 2 + s as u32;
            let content_id = 1_000 + s as u32;
            // The packed object body: `<< /Pad (xxxx…) >>`, padded so the decoded
            // ObjStm stream is ~per_stream_inflated bytes (under MAX_INFLATE).
            let pad = vec![b'x'; per_stream_inflated];
            let mut body = Vec::with_capacity(pad.len() + 16);
            body.extend_from_slice(b"<< /Pad (");
            body.extend_from_slice(&pad);
            body.extend_from_slice(b") >>");

            let header = format!("{content_id} 0 "); // one (objnum rel_off) pair, rel_off = 0
            let first_len = header.len();
            let mut objstm_body = header.into_bytes();
            objstm_body.extend_from_slice(&body);
            let compressed = zlib(&objstm_body);

            let off = buf.len();
            buf.extend_from_slice(
                format!(
                    "{container_id} 0 obj\n<< /Type /ObjStm /N 1 /First {first_len} /Length {} /Filter /FlateDecode >>\nstream\n",
                    compressed.len()
                )
                .as_bytes(),
            );
            buf.extend_from_slice(&compressed);
            buf.extend_from_slice(b"\nendstream\nendobj\n");
            container_offsets.push((container_id, off));
            packed.push((content_id, container_id, 0));
        }

        // Cross-reference stream: /W [1 4 2]. The xref-stream object id is the
        // next free id after the highest content id so /Index/Size cover all.
        let xref_id = 2_000u32;
        let off_xref = buf.len();
        let max_id = xref_id;
        // Dense entries 0..=max_id; defaults to Free, then overwrite the live ones.
        let mut entries: Vec<(u8, u32, u16)> = vec![(0u8, 0u32, 65535u16); (max_id + 1) as usize];
        entries[1] = (1, off1 as u32, 0); // catalog
        for &(cid, off) in &container_offsets {
            entries[cid as usize] = (1, off as u32, 0); // container (type-1 direct)
        }
        for &(content_id, container_id, index) in &packed {
            entries[content_id as usize] = (2, container_id, index as u16); // type-2
        }
        entries[xref_id as usize] = (1, off_xref as u32, 0); // the xref stream itself

        let mut rows: Vec<u8> = Vec::new();
        for &(t, f2, f3) in &entries {
            rows.push(t);
            rows.extend_from_slice(&f2.to_be_bytes());
            rows.extend_from_slice(&f3.to_be_bytes());
        }
        let xref_compressed = zlib(&rows);
        buf.extend_from_slice(
            format!(
                "{xref_id} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2] /Root 1 0 R /Length {} /Filter /FlateDecode >>\nstream\n",
                max_id + 1,
                xref_compressed.len()
            )
            .as_bytes(),
        );
        buf.extend_from_slice(&xref_compressed);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
        buf.extend_from_slice(format!("startxref\n{off_xref}\n%%EOF\n").as_bytes());
        buf
    }

    #[test]
    fn cumulative_objstm_inflation_bomb_is_rejected() {
        // SECURITY (audit A1-02): the per-stream MAX_INFLATE cap alone does NOT
        // bound a modern PDF that packs MANY ObjStm containers — each under the
        // 64 MiB cap, but summing to tens of GB inflated. The shared cumulative
        // `remaining` budget threaded through `logical_objects` must error before
        // retaining/decoding them all. Here: 6 streams × ~16 MiB = ~96 MiB > 64
        // MiB MAX_INFLATE, with each individual stream WELL under the per-stream
        // cap.
        let per_stream = MAX_INFLATE / 4; // 16 MiB — comfortably under the per-stream cap
        let n_streams = 6; // 6 × 16 MiB = 96 MiB cumulative > 64 MiB MAX_INFLATE
        assert!(
            per_stream < MAX_INFLATE,
            "each stream is under the per-stream cap"
        );
        assert!(
            n_streams * per_stream > MAX_INFLATE,
            "the SUM exceeds the cumulative cap"
        );

        let pdf = build_objstm_bomb_pdf(n_streams, per_stream);
        // The on-disk PDF is tiny (repeated bytes compress to ~nothing): the bomb
        // is purely in the inflation, so this never allocates the full ~96 MiB
        // for all streams — `logical_objects` bails once the shared budget is
        // exhausted.
        assert!(
            pdf.len() < 1024 * 1024,
            "the compressed bomb PDF is tiny ({} bytes)",
            pdf.len()
        );
        assert!(matches!(
            logical_objects(&pdf),
            Err(SegmentError::Malformed {
                format: "pdf-xref-stream",
                ..
            })
        ));
        // The public segmenter entry also rejects it (does not OOM).
        assert!(ModernPdfSegmenter.extract(&pdf, SECRET).is_err());
    }

    #[test]
    fn single_large_objstm_under_the_cap_still_decodes() {
        // Sanity: ONE ObjStm whose inflation is comfortably under MAX_INFLATE is
        // accepted — the cumulative budget must not reject legitimate documents.
        let pdf = build_objstm_bomb_pdf(1, MAX_INFLATE / 8);
        let bodies = logical_objects(&pdf).expect("a single under-cap ObjStm decodes");
        // Content object 1000 (the packed object) is present.
        assert!(bodies.contains_key(&1_000));
    }
}
