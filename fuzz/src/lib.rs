// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The desktop crate's document parsers, mounted for the parser fuzz targets.
//!
//! The segmenters, the PDF object/xref parsers and the describe/placement walk
//! live in `src-tauri/src/zk/`, inside the `olympus-desktop` crate. Depending on
//! that crate would drag Tauri, GTK4/WebKitGTK, sqlx, RISC Zero and the
//! workspace's `[patch.crates-io]` Tauri fork into a sanitizer build, and would
//! need its own copy of those patches and of the workspace lockfile. The parser
//! modules need none of that: they reference only each other, `olympus-crypto`
//! and a handful of byte-level crates. So this library compiles the very same
//! source files, by path, as `olympus_fuzz::zk`. No source is copied and nothing
//! in `src-tauri` changes; `crate::zk::…` paths inside those files resolve to
//! this module because it sits at the same place in this crate.
//!
//! What is mounted is the transitive closure of the fuzzed entry points:
//! `segment` (with its `ooxml`, `pdf_textrun`, `pdf_xref`, `text` and
//! `xml_word` submodules), `pdf_objects`, `pdf_describe`, `pdf_placement`,
//! `pdf_syntax`, and `pdf_word_boxes` with the `pdf_page_objects` it uses. If one of them starts importing a desktop module outside that
//! set, this crate stops compiling and the `cargo-fuzz-parsers` CI job, which
//! runs on every change under `src-tauri/src/zk/`, fails loudly; mount the new
//! module here (or fuzz through it) rather than stubbing it.
//!
//! The `textrun-segmenter` and `xml-segmenter` features mirror the desktop
//! crate's default features of the same names, so the `#[cfg(feature = …)]`
//! gates inside the mounted files select the code a shipped build runs.

// Items only the desktop's other modules (or the mounted files' own unit tests)
// call are unused here; that is expected, not dead code to remove.
#[allow(dead_code, unused_imports)]
#[path = "../../src-tauri/src/zk"]
pub mod zk {
    pub mod pdf_describe;
    pub mod pdf_objects;
    pub(crate) mod pdf_page_objects;
    pub mod pdf_placement;
    pub(crate) mod pdf_syntax;
    pub(crate) mod pdf_word_boxes;
    pub mod segment;
}

/// Fixed blinding secret and shard for the fuzz targets. They only key the
/// hiding leaves; the parsers' control flow never depends on their values.
pub const FUZZ_BLIND_SECRET: zk::segment::BlindInput<'static> = zk::segment::BlindInput {
    secret: b"olympus-fuzz-blind-secret-32-byt",
    shard_id: "fuzz",
};

/// Pick the segments to redact from one selector byte: segment `i` (counting
/// from 0 in manifest order) is redacted when bit `i % 8` of `selector` is set,
/// and segment 0 is always kept when `selector` is zero so a manifest with any
/// segments always exercises the redaction path on at least one of them.
pub fn redaction_selection(segment_ids: &[u32], selector: u8) -> Vec<u32> {
    let selector = if selector == 0 { 1 } else { selector };
    segment_ids
        .iter()
        .enumerate()
        .filter(|(i, _)| selector & (1 << (i % 8)) != 0)
        .map(|(_, id)| *id)
        .collect()
}

/// Invariants every segmenter documents for the manifest it returns: segment
/// IDs strictly ascending (hence unique), `max_leaves` is the real segment
/// count, and the stored root is the fold of the stored leaves.
pub fn check_manifest(manifest: &zk::segment::SegmentManifest) {
    assert!(
        manifest
            .segments
            .windows(2)
            .all(|w| w[0].segment_id < w[1].segment_id),
        "segment ids must be strictly ascending"
    );
    assert_eq!(
        manifest.max_leaves,
        manifest.segments.len(),
        "max_leaves must be the real segment count"
    );
    if let Ok(root) = manifest.recompute_root() {
        assert_eq!(
            root, manifest.original_root_hex,
            "stored root must be the fold of the stored leaves"
        );
    }
}

/// Largest document a parser target feeds in. Far above anything the fuzzer
/// builds under the CI `-max_len`; it only stops a hand-fed giant input from
/// turning a run into a memory test.
pub const MAX_DOCUMENT_LEN: usize = 4 * 1024 * 1024;

/// A selector byte derived from the document itself, so seed files stay plain
/// documents (a leading control byte would stop `%PDF-` / ZIP / `<?xml` sniffing
/// on every seed) while mutation still varies which segments get redacted.
pub fn selector_for(document: &[u8]) -> u8 {
    document.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))
}

/// Run one segmenter over `document`: extract, check the manifest invariants,
/// then redact a selector-chosen subset of the segments and produce the
/// artifact with its spans. Errors are expected and ignored; panics, hangs and
/// broken invariants are the findings.
pub fn exercise_segmenter(segmenter: &dyn zk::segment::Segmenter, document: &[u8], selector: u8) {
    let Ok(manifest) = segmenter.extract(document, FUZZ_BLIND_SECRET) else {
        return;
    };
    assert_eq!(
        manifest.format,
        segmenter.format(),
        "a segmenter must tag its manifest with its own format"
    );
    check_manifest(&manifest);
    redact_with_fallback(&manifest, selector, |ids| {
        segmenter
            .apply_redaction_with_spans(document, &manifest, ids)
            .is_ok()
    });
}

/// Look for hidden PDF words that can still be measured, as `/redaction/redact` does
/// after a redaction. Only hidden words may be reported.
#[cfg(feature = "textrun-segmenter")]
pub fn exercise_width_check(document: &[u8], selector: u8) {
    use zk::segment::{pdf_textrun, Segmenter};
    let Ok(manifest) = pdf_textrun::PdfTextRunSegmenter.extract(document, FUZZ_BLIND_SECRET) else {
        return;
    };
    let ids: Vec<u32> = manifest.segments.iter().map(|s| s.segment_id).collect();
    let hidden = redaction_selection(&ids, selector).into_iter().collect();
    if let Ok(words) = pdf_textrun::measurable_words(document, &hidden) {
        assert!(
            words.iter().all(|id| hidden.contains(id)),
            "a visible word was reported as hidden"
        );
    }
}

/// Read the lines of every page and write them back, as `pdf-textflow` will at ingest.
/// Refusals are expected.
#[cfg(feature = "textflow-segmenter")]
pub fn exercise_lines(document: &[u8]) {
    use zk::segment::pdf_textrun::textflow_lines::{read_document, write_page, Item};
    let Ok(pages) = read_document(document) else {
        return;
    };
    for page in pages {
        for item in &page.items {
            if let Item::Line(line) = item {
                assert_eq!(
                    line.words.len(),
                    line.gaps.len() + 1,
                    "one gap between words"
                );
            }
        }
        write_page(&page.items);
    }
}

/// Redact a selector-chosen subset through `redact`, which reports success.
///
/// The PDF and OOXML segmenters refuse the whole request when it names a
/// structural segment (the catalog, a page-tree node, `[Content_Types].xml`),
/// and those are usually the first segments, so most selections would stop at
/// that check. When the subset is refused, try up to four of its segments one
/// at a time, last first, so the rewrite path still runs on most inputs.
pub fn redact_with_fallback(
    manifest: &zk::segment::SegmentManifest,
    selector: u8,
    mut redact: impl FnMut(&[u32]) -> bool,
) {
    let ids: Vec<u32> = manifest.segments.iter().map(|s| s.segment_id).collect();
    let selected = redaction_selection(&ids, selector);
    if redact(&selected) {
        return;
    }
    for id in selected.iter().rev().take(4) {
        if redact(&[*id]) {
            return;
        }
    }
}
