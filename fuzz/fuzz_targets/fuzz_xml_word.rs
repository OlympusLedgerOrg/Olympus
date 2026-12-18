// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the RFC-0002 XML word segmenter: the markup scanner that finds word
//! spans in character data, the skeleton preimage with those spans elided, the
//! describe path, and extract-then-redact.
//!
//! Invariants:
//! 1. No panic or hang on arbitrary bytes.
//! 2. Word spans returned by `scan_word_spans` lie inside the input, are
//!    non-empty and are in ascending, non-overlapping order.
//! 3. A returned manifest is well formed (`olympus_fuzz::check_manifest`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_fuzz::zk::segment::xml_word::{
    describe_segments, scan_word_spans, skeleton_preimage, XmlWordSegmenter,
};
use olympus_fuzz::{exercise_segmenter, selector_for, MAX_DOCUMENT_LEN};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DOCUMENT_LEN {
        return;
    }
    if let Ok(words) = scan_word_spans(data) {
        let mut previous_end = 0usize;
        for &(start, end, _line) in &words {
            assert!(start < end, "a word span must be non-empty");
            assert!(end <= data.len(), "a word span must lie inside the input");
            assert!(
                start >= previous_end,
                "word spans must ascend without overlap"
            );
            previous_end = end;
        }
        let _ = skeleton_preimage(data, &words);
    }
    let _ = describe_segments(data);
    exercise_segmenter(&XmlWordSegmenter, data, selector_for(data));
});
