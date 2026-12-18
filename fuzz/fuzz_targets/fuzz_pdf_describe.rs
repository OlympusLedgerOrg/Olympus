// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the producer-side PDF describe path: object classification, page
//! resolution and the placement walk over page content and form XObjects
//! (`pdf_describe` → `pdf_placement`), for both xref schemes, plus the
//! word-run describe that labels `pdf-textrun` segments.
//!
//! Invariant: arbitrary bytes never panic or hang `describe_objects`,
//! `describe_objects_xref_stream` or `pdf_textrun::describe_segments`.
//!
//! Audit V8 P1 (the form-XObject placement walk with no breadth budget) sits on
//! this path and is a hang, not a crash, so this target is only useful run with
//! a per-input `-timeout`. The seeds in `fuzz/corpus/fuzz_pdf_describe/`
//! include a page that draws a form XObject, so mutation starts inside the walk.
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_fuzz::zk::pdf_describe::{describe_objects, describe_objects_xref_stream};
use olympus_fuzz::zk::segment::pdf_textrun;
use olympus_fuzz::MAX_DOCUMENT_LEN;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DOCUMENT_LEN {
        return;
    }
    let _ = describe_objects(data);
    let _ = describe_objects_xref_stream(data);
    let _ = pdf_textrun::describe_segments(data);
});
