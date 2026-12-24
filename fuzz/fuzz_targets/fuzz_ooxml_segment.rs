// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the OOXML part segmenter (ADR-0026) and the `ooxml-word` segmenter: ZIP container parsing, the
//! `[Content_Types].xml` read and part canonicalization, then redaction.
//!
//! Invariants: as `fuzz_pdf_segment` — no panic or hang on arbitrary bytes,
//! and a returned manifest is well formed (`olympus_fuzz::check_manifest`).
//!
//! Mutating ZIP bytes mostly breaks CRCs and offsets, so the seeds in
//! `fuzz/corpus/fuzz_ooxml_segment/` are small valid `.docx` containers
//! (stored and deflated) to start from. Each carries one binary media part,
//! the only kind of part a non-empty redaction may remove.
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_fuzz::zk::segment::ooxml::OoxmlSegmenter;
use olympus_fuzz::zk::segment::ooxml_word::OoxmlWordSegmenter;
use olympus_fuzz::zk::segment::ooxml_word_text::describe_segments;
use olympus_fuzz::{exercise_segmenter, selector_for, MAX_DOCUMENT_LEN};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DOCUMENT_LEN {
        return;
    }
    exercise_segmenter(&OoxmlSegmenter, data, selector_for(data));
    let _ = describe_segments(data);
    exercise_segmenter(&OoxmlWordSegmenter, data, selector_for(data));
});
