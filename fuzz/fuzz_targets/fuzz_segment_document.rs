// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the ingest dispatch: `detect_format` sniffing and
//! `segment_document_with` at both granularities (the object ladder, the
//! word-first ladder, and the XML → text-line fallback), then the
//! format-dispatched `apply_redaction_with_spans` the producer calls. This is
//! also the target that reaches the text-line segmenter.
//!
//! Invariants:
//! 1. No panic or hang on arbitrary bytes.
//! 2. A returned manifest is well formed (`olympus_fuzz::check_manifest`).
//! 3. A PDF is never committed under a non-PDF format, and a document that
//!    `detect_format` rejects is never segmented.
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_fuzz::zk::segment::{
    apply_redaction_with_spans, detect_format, segment_document_with, RedactionGranularity,
    SegmentFormat,
};
use olympus_fuzz::{
    check_manifest, redact_with_fallback, selector_for, FUZZ_BLIND_SECRET, MAX_DOCUMENT_LEN,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DOCUMENT_LEN {
        return;
    }
    let detected = detect_format(data);
    let selector = selector_for(data);
    for granularity in [RedactionGranularity::Object, RedactionGranularity::Word] {
        let Ok(manifest) = segment_document_with(data, FUZZ_BLIND_SECRET, granularity) else {
            continue;
        };
        assert!(
            detected.is_some(),
            "an undetected document must not be segmented"
        );
        if detected == Some(SegmentFormat::PdfObject) {
            assert!(
                matches!(
                    manifest.format,
                    SegmentFormat::PdfObject
                        | SegmentFormat::PdfXrefStream
                        | SegmentFormat::PdfTextRun
                ),
                "a PDF must be committed under a PDF format"
            );
        }
        check_manifest(&manifest);
        redact_with_fallback(&manifest, selector, |ids| {
            apply_redaction_with_spans(data, &manifest, ids).is_ok()
        });
    }
});
