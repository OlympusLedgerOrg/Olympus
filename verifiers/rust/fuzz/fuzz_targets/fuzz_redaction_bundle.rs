//! Fuzz target for the redaction bundle verifier (V5, ADR-0048 step 5).
//!
//! The target deliberately feeds arbitrary, often-invalid bundle shapes into
//! `verify_bundle`. The contract is panic freedom: malformed artifacts, segment
//! tables, encodings, signatures, and offsets must reject with `Err`, never
//! unwind in the offline verifier.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use olympus_verifier::redaction::{
    redaction_pq_key_id, verify_bundle, Bundle, PqIssuerSignature, Segment, REDACTION_PQ_SUITE,
};
use olympus_verifier::slh_dsa::PUBLIC_KEY_LEN;

#[derive(Arbitrary, Debug)]
struct FuzzSegment {
    segment_id: u32,
    redacted: bool,
    artifact_offset: u64,
    artifact_length: u64,
    label: Option<String>,
    blinding_decimal: Option<String>,
    blinding_hex: Option<String>,
    leaf_hex: Option<String>,
}

#[derive(Arbitrary, Debug)]
struct FuzzSignature {
    suite: Option<String>,
    /// `true` names the pinned key, so the input can reach the signature check.
    pinned_key_id: bool,
    key_id_hex: String,
    signature_hex: String,
}

#[derive(Arbitrary, Debug)]
struct FuzzBundle {
    original_root: String,
    format: String,
    segment_count: u64,
    recipient_id: String,
    artifact_hex: Option<String>,
    segments: Vec<FuzzSegment>,
    nullifier: String,
    slh_dsa: Option<FuzzSignature>,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|input: FuzzBundle| {
    let pinned = [7u8; PUBLIC_KEY_LEN];

    let segments: Vec<Segment> = input
        .segments
        .into_iter()
        .take(64)
        .map(|s| Segment {
            segment_id: s.segment_id,
            redacted: s.redacted,
            artifact_offset: s.artifact_offset,
            artifact_length: s.artifact_length,
            label: s.label,
            blinding_decimal: s.blinding_decimal,
            blinding_hex: s.blinding_hex,
            leaf_hex: s.leaf_hex,
        })
        .collect();

    let slh_dsa = input.slh_dsa.map(|s| PqIssuerSignature {
        suite: s.suite.unwrap_or_else(|| REDACTION_PQ_SUITE.to_string()),
        key_id_hex: if s.pinned_key_id {
            to_hex(&redaction_pq_key_id(&pinned))
        } else {
            s.key_id_hex
        },
        signature_hex: s.signature_hex,
    });

    let bundle = Bundle {
        original_root: input.original_root,
        format: input.format,
        segment_count: input.segment_count.min(64),
        recipient_id: input.recipient_id,
        artifact_hex: input.artifact_hex,
        segments,
        nullifier: input.nullifier,
        slh_dsa,
    };

    let _ = verify_bundle(&bundle, &[pinned], true);
});
