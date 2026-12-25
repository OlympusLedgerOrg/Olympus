// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the three PDF segmenters: traditional-xref objects (ADR-0025),
//! cross-reference-stream / object-stream objects (ADR-0028) and word runs
//! (ADR-0029 Phase B), each through extract and then redaction.
//!
//! Invariants (see `olympus_fuzz::exercise_segmenter`):
//! 1. Arbitrary bytes never panic or hang `extract` or
//!    `apply_redaction_with_spans`; malformed input is a typed error.
//! 2. A returned manifest carries its segmenter's format tag, strictly
//!    ascending segment IDs, `max_leaves == segments.len()`, and a root that is
//!    the fold of its leaves.
//! 3. The check for hidden words that can still be measured never panics or hangs,
//!    and names hidden words only (`olympus_fuzz::exercise_width_check`).
//! 4. Cutting the pages into lines and writing them back never panics or hangs
//!    (`olympus_fuzz::exercise_lines`).
//!
//! Audit V8 (fuzz coverage): no PDF parser had a fuzz target. Run with a
//! per-input `-timeout` so a super-linear parse shows up as a finding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_fuzz::zk::pdf_objects::PdfSegmenter;
use olympus_fuzz::zk::segment::pdf_textrun::PdfTextRunSegmenter;
use olympus_fuzz::zk::segment::pdf_xref::ModernPdfSegmenter;
use olympus_fuzz::{
    exercise_lines, exercise_segmenter, exercise_width_check, selector_for, MAX_DOCUMENT_LEN,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DOCUMENT_LEN {
        return;
    }
    let selector = selector_for(data);
    exercise_segmenter(&PdfSegmenter, data, selector);
    exercise_segmenter(&ModernPdfSegmenter, data, selector);
    exercise_segmenter(&PdfTextRunSegmenter, data, selector);
    exercise_width_check(data, selector);
    exercise_lines(data);
});
