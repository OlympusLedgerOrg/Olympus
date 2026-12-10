//! Cross-crate parity: the desktop's snapshot producer (`zk::snapshot`, what
//! ingest stores) against the standalone verifier API in
//! `olympus_crypto::snapshot_tree` (what every relying party runs).
//!
//! The producer takes stored hex fields and a chunk-tree root; the verifier
//! takes raw bytes. A drift in leaf framing, hex handling or bit order would
//! otherwise surface only when real evidence stopped verifying. Negative
//! controls make sure an always-true verifier would fail here too.

use olympus_crypto::snapshot_tree::{self, leaf_hash, Hash32};
use olympus_tauri_lib::zk::chunk::{chunk_tree_from_bytes, fr_to_hex};
use olympus_tauri_lib::zk::snapshot::{parse_hash, record_leaf, snapshot_new_record};

fn h(label: &str) -> Hash32 {
    *blake3::hash(label.as_bytes()).as_bytes()
}

#[test]
fn desktop_snapshot_verifies_in_olympus_crypto() {
    let prior: Vec<Hash32> = (0..3)
        .map(|i| leaf_hash(&h(&format!("c{i}")), &h(&format!("o{i}"))))
        .collect();
    let tree = chunk_tree_from_bytes(b"cross-crate parity doc").expect("chunk tree");
    let content_hash = "5a".repeat(32);
    let original_root_hex = fr_to_hex(tree.original_root);

    // The desktop leaf is the crypto leaf over the decoded fields.
    let leaf = record_leaf(&content_hash, &original_root_hex).unwrap();
    assert_eq!(
        leaf,
        leaf_hash(
            &hex::decode(&content_hash).unwrap().try_into().unwrap(),
            &hex::decode(&original_root_hex).unwrap().try_into().unwrap(),
        )
    );

    let snap = snapshot_new_record(&prior, leaf).expect("snapshot");
    assert_eq!((snap.snapshot_index, snap.snapshot_size), (3, 4));
    let siblings: Vec<Hash32> = snap
        .path_elements_hex
        .iter()
        .map(|s| parse_hash(s, "sibling").unwrap())
        .collect();
    let root = parse_hash(&snap.snapshot_root, "root").unwrap();
    let bits = &snap.path_indices;

    snapshot_tree::verify_inclusion(&leaf, &siblings, bits, 3, 4, &root)
        .expect("olympus-crypto must accept the desktop's stored path");
    let prior_root = snapshot_tree::compute_root(&prior).unwrap();
    snapshot_tree::verify_append(&leaf, &siblings, bits, 3, 4, &prior_root, &root)
        .expect("the stored path is also the append witness from the prior root");

    // Negative controls, each refused for its own reason.
    let other = record_leaf(&"99".repeat(32), &original_root_hex).unwrap();
    assert_eq!(
        snapshot_tree::verify_inclusion(&other, &siblings, bits, 3, 4, &root)
            .unwrap_err()
            .code(),
        "root_mismatch"
    );
    assert_eq!(
        snapshot_tree::verify_inclusion(&leaf, &siblings, bits, 2, 4, &root)
            .unwrap_err()
            .code(),
        "index_mismatch"
    );
    let mut bad_root = root;
    bad_root[0] ^= 1;
    assert_eq!(
        snapshot_tree::verify_append(&leaf, &siblings, bits, 3, 4, &bad_root, &root)
            .unwrap_err()
            .code(),
        "prior_root_mismatch"
    );
}
