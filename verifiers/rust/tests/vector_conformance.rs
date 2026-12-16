// SPDX-License-Identifier: Apache-2.0
//! Conformance gate for the root `test_vectors/proofs/end_to_end.json`
//! golden file, a **legacy** pipeline vector published with no CI consumer, so
//! nothing failed if it drifted from the implementations it claims to pin.
//!
//! The Merkle-leaf → root → proof legs are recomputed against the live
//! verifier here; the `input_record` → `canonicalized_bytes_hex` leg is
//! recomputed against the live encoder in
//! `crates/olympus-crypto/tests/vector_conformance.rs` (this standalone
//! verifier deliberately carries no canonical-JSON encoder). The `record_hash`
//! and `ledger.*` fields were produced by the retired Python pipeline (note the
//! `canonical_v1` / `pikepdf` canonicalizer tags) and are reproducible by **no
//! current implementation** — they are frozen by the whole-file pin below, not
//! re-derived. Regenerating the file is a deliberate act: update the pin.
//!
//! `test_vectors/federation_event_v1.json` used to be checked here too, with
//! this crate's Baby Jubjub EdDSA verifier. That verifier was retired in
//! ADR-0048 step 8; the vector stays pinned by `olympus-crypto`'s own test
//! until the Baby Jubjub crate goes.

use olympus_verifier::{compute_blake3, merkle_leaf_hash, verify_merkle_proof, MerkleProof};

const END_TO_END_PATH: &str = "../../test_vectors/proofs/end_to_end.json";

/// BLAKE3 of the committed `end_to_end.json` bytes. The `record_hash` and
/// `ledger` fields inside are retired-Python legacy values that cannot be
/// recomputed; this pin is what makes the file tamper-evident. If you
/// regenerate the vector intentionally, update this constant in the same
/// commit and say why in the commit message.
const END_TO_END_FILE_BLAKE3: &str =
    "142c6cb5b237b967194bdfdfe168ddc2daed2b391bd404d0345e5ea6306087cf";

#[test]
fn end_to_end_vector_live_legs_recompute() {
    let raw = std::fs::read(END_TO_END_PATH).expect("read fixture");

    // Whole-file freeze: the record_hash / ledger fields are legacy values the
    // retired Python pipeline produced; nothing current can recompute them, so
    // the file is pinned byte-for-byte instead.
    assert_eq!(
        hex::encode(compute_blake3(&raw)),
        END_TO_END_FILE_BLAKE3,
        "end_to_end.json changed — if intentional, update the pin and justify"
    );

    let v: serde_json::Value = serde_json::from_slice(&raw).expect("parse fixture");
    let canonical =
        hex::decode(v["canonicalized_bytes_hex"].as_str().expect("hex")).expect("canonical hex");

    // Live leg 1: Merkle leaf over the canonical bytes.
    let leaf = merkle_leaf_hash(&canonical);
    let leaf_hex = v["merkle"]["leaf_hash_hex"].as_str().expect("leaf hex");
    assert_eq!(hex::encode(leaf), leaf_hex, "merkle_leaf_hash drifted");

    // Live leg 2: single-leaf tree — root is the leaf hash.
    let root_hex = v["merkle"]["root_hex"].as_str().expect("root hex");
    assert_eq!(leaf_hex, root_hex, "single-leaf root must equal the leaf");

    // Live leg 3: the inclusion proof verifies, and a mutated canonical byte
    // breaks it (binding, not just agreement).
    let proof = MerkleProof {
        leaf_hash: leaf,
        siblings: vec![],
        root_hash: root_hex.to_owned(),
    };
    assert_eq!(verify_merkle_proof(&proof), Ok(true));

    let mut mutated = canonical.clone();
    mutated[0] ^= 0x01;
    let bad = MerkleProof {
        leaf_hash: merkle_leaf_hash(&mutated),
        siblings: vec![],
        root_hash: root_hex.to_owned(),
    };
    assert_eq!(
        verify_merkle_proof(&bad),
        Ok(false),
        "a mutated canonical byte must change the leaf and miss the pinned root"
    );
}
