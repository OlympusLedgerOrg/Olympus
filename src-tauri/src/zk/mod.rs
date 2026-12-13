// Pure-Rust in-process prover / verifier stack (Phase 4B — no Node required).
// The Phase 4A Node.js sidecar (`bridge.rs`) was retired: it was never wired
// into any live HTTP handler or Tauri command and retained a `Command::new(
// node_bin)` shell-exec surface for no benefit. Audit finding F-9.
pub mod canonicalization;
pub mod chunk;
pub mod field_validation;
pub mod pedersen;
// PDF object-level redaction commitment (ADR-0025): traditional-xref object
// extraction + in-place zero-fill redaction. Replaces the chunk scheme's
// commitment construction. Under ADR-0030 the Groth16 `redaction_validity`
// circuit is dropped; the per-segment hiding leaves fold into the
// variable-depth Poseidon commitment the V3 signed-Merkle bundle proves over.
pub mod pdf_describe;
pub mod pdf_objects;
// ADR-0037's coordinate contract: `pdf_placement`'s user-space rects normalized
// into one stable, rotation-applied, zero-based-page frame for object selection.
pub(crate) mod pdf_page_objects;
pub mod pdf_placement;
// ADR-0037's backend-derived warnings ("dangerous object relationships") for
// the object redaction staging flow.
pub(crate) mod pdf_redaction_warnings;
pub(crate) mod pdf_syntax;
// ADR-0029 B-3 (backend half): committed word boxes for the producer preview.
// Presentation only, and behind the word segmenter because it walks the same
// content-stream word ranges that segmenter commits.
#[cfg(feature = "textrun-segmenter")]
// No caller yet: this commit stages the engine, and the route that consumes it
// follows. Clippy runs `-D warnings` on each commit alone, so the dead-code
// allow keeps this one green and is removed by the route commit.
#[allow(dead_code)]
pub(crate) mod pdf_word_boxes;
pub mod poseidon;
pub mod proof;
// Format-agnostic redaction segment abstraction (ADR-0026 §2): the `Segmenter`
// trait + `SegmentManifest` that generalise the PDF object scheme to text and
// OOXML over the ADR-0030 variable-depth Poseidon redaction commitment.
pub mod segment;
// Olympus-owned in-place byte-blank redactor (legacy chunk scheme). Always
// compiled (pure byte ops + chunk math; no prover/ark-circom).
pub mod redact;
pub mod snapshot;
pub mod witness;
