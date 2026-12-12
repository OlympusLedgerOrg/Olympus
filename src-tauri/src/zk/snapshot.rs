//! Append-only BLAKE3 ledger snapshot (ADR-0048 step 4).
//!
//! Each shard's records form a depth-32 BLAKE3 tree (ADR-0050)
//! ([`olympus_crypto::snapshot_tree`]): leaf `i` is
//! `BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))` for the
//! record at `snapshot_index = i`. At commit time a record gets the next free
//! index and the path to the root as it stands just after the record lands.
//!
//! A record carries **no signature of its own**. It becomes signed evidence
//! once a checkpoint covers it: the checkpoint's single SLH-DSA signature
//! covers the root statement, and the exporter recomputes the record's path
//! under that signed root (ADR-0048 *Snapshot tree and record statement*). The
//! path frozen at commit time is kept only so the checkpoint producer can
//! cross-check the stored chain against a rebuild.
//!
//! Rows written before this format carry `snapshot_suite IS NULL` (Poseidon)
//! and are a separate, retired lineage: ingest refuses to append to a shard
//! that holds them (see `api::ingest::files::snapshot`).

use olympus_crypto::snapshot_tree::{self, Hash32, SnapshotTreeError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Depth of the snapshot tree (2^32 leaves).
pub const DEPTH: usize = snapshot_tree::SNAPSHOT_DEPTH;

/// `ingest_records.snapshot_suite` value for this format. Matches the version
/// in the `OLY:SNAP:ROOT:V3` statement domain.
pub const SNAPSHOT_SUITE_BLAKE3: i16 = 3;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot tree: {0}")]
    Tree(#[from] SnapshotTreeError),
    #[error("{field} must be 64 lowercase hex characters")]
    BadHash { field: &'static str },
}

/// The snapshot a record is committed with.
///
/// `path_elements_hex[i]` is the sibling at level `i` (leaf to root) and
/// `path_indices[i]` is `1` when the record's branch is the right child there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    pub snapshot_root: String,
    pub snapshot_index: u64,
    pub snapshot_size: u64,
    pub path_elements_hex: Vec<String>,
    pub path_indices: Vec<u8>,
}

/// Decode a 32-byte hash given as exactly 64 lowercase hex characters.
pub fn parse_hash(s: &str, field: &'static str) -> Result<Hash32, SnapshotError> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SnapshotError::BadHash { field });
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| SnapshotError::BadHash { field })?;
    Ok(out)
}

/// The tree leaf for a record, from its stored hex fields.
pub fn record_leaf(content_hash: &str, original_root: &str) -> Result<Hash32, SnapshotError> {
    Ok(snapshot_tree::leaf_hash(
        &parse_hash(content_hash, "content_hash")?,
        &parse_hash(original_root, "original_root")?,
    ))
}

/// The snapshot for a record appended after `existing_leaves`, whose leaf is
/// `new_leaf`. The new record's index is `existing_leaves.len()`.
pub fn snapshot_new_record(
    existing_leaves: &[Hash32],
    new_leaf: Hash32,
) -> Result<LedgerSnapshot, SnapshotError> {
    let mut leaves = Vec::with_capacity(existing_leaves.len() + 1);
    leaves.extend_from_slice(existing_leaves);
    leaves.push(new_leaf);
    path_for(&leaves, existing_leaves.len() as u64)
}

/// The snapshot of the record at `index` in the tree whose leaves are exactly
/// `leaves` (so `snapshot_size == leaves.len()`).
pub fn path_for(leaves: &[Hash32], index: u64) -> Result<LedgerSnapshot, SnapshotError> {
    let (root, siblings, bits) = snapshot_tree::compute_path(leaves, index)?;
    Ok(LedgerSnapshot {
        snapshot_root: hex::encode(root),
        snapshot_index: index,
        snapshot_size: leaves.len() as u64,
        path_elements_hex: siblings.iter().map(hex::encode).collect(),
        path_indices: bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(label: &str) -> String {
        blake3::hash(label.as_bytes()).to_hex().to_string()
    }

    fn leaf(i: usize) -> Hash32 {
        record_leaf(&h(&format!("c{i}")), &h(&format!("o{i}"))).unwrap()
    }

    #[test]
    fn first_record_is_index_zero_of_size_one() {
        let snap = snapshot_new_record(&[], leaf(0)).unwrap();
        assert_eq!((snap.snapshot_index, snap.snapshot_size), (0, 1));
        assert_eq!(snap.path_elements_hex.len(), DEPTH);
        assert_eq!(snap.path_indices, vec![0; DEPTH]);
    }

    #[test]
    fn appended_path_verifies_and_links_to_the_prior_root() {
        let existing: Vec<Hash32> = (0..6).map(leaf).collect();
        let new = leaf(6);
        let snap = snapshot_new_record(&existing, new).unwrap();
        let sibs: Vec<Hash32> = snap
            .path_elements_hex
            .iter()
            .map(|s| parse_hash(s, "sibling").unwrap())
            .collect();
        let root = parse_hash(&snap.snapshot_root, "root").unwrap();
        snapshot_tree::verify_inclusion(&new, &sibs, &snap.path_indices, 6, 7, &root).unwrap();
        let prior = snapshot_tree::compute_root(&existing).unwrap();
        snapshot_tree::verify_append(&new, &sibs, &snap.path_indices, 6, 7, &prior, &root).unwrap();
    }

    #[test]
    fn leaf_binds_content_hash_and_original_root() {
        let a = record_leaf(&h("c"), &h("o")).unwrap();
        assert_ne!(a, record_leaf(&h("c2"), &h("o")).unwrap());
        assert_ne!(a, record_leaf(&h("c"), &h("o2")).unwrap());
    }

    #[test]
    fn hashes_must_be_canonical_lowercase_hex() {
        let upper = h("c").to_uppercase();
        assert!(matches!(
            record_leaf(&upper, &h("o")),
            Err(SnapshotError::BadHash {
                field: "content_hash"
            })
        ));
        assert!(matches!(
            record_leaf(&h("c"), "01"),
            Err(SnapshotError::BadHash {
                field: "original_root"
            })
        ));
    }
}
