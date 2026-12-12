// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4 BLAKE3 snapshot tree: an independent Rust re-derivation of
//! `olympus_crypto::snapshot_tree`, sharing no code with the producer.
//!
//! ```text
//! leaf           = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
//! node           = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
//! empty[0]       = BLAKE3("OLY:SNAP:EMPTY:V1"), empty[d+1] = node(empty[d], empty[d])
//! root_statement = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
//!                         || u64be(size) || u64be(signed_at_unix))
//! ```
//!
//! Checks run in the order the shared vectors pin (path length, direction
//! bits, index, size, root), and each failure carries the same `code()` as the
//! producer crate, so `verifiers/test_vectors/snapshot_tree_vectors.json` can
//! hold both to one rejection reason.

/// Tree height; capacity is `2^20` records.
pub const SNAPSHOT_DEPTH: usize = 20;
/// Largest legal tree size.
pub const SNAPSHOT_CAPACITY: u64 = 1 << SNAPSHOT_DEPTH;

const LEAF_DOMAIN: &[u8] = b"OLY:SNAP:LEAF:V1";
const NODE_DOMAIN: &[u8] = b"OLY:SNAP:NODE:V1";
const EMPTY_DOMAIN: &[u8] = b"OLY:SNAP:EMPTY:V1";
const ROOT_DOMAIN_V3: &[u8] = b"OLY:SNAP:ROOT:V3";

/// One raw 32-byte BLAKE3 output.
pub type Hash32 = [u8; 32];

/// Why a path or append transition was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotTreeError {
    #[error("path has {siblings} siblings and {bits} direction bits; both must be 20")]
    PathLength { siblings: usize, bits: usize },
    #[error("direction bit at level {0} is not 0 or 1")]
    InvalidDirectionBit(usize),
    #[error("direction bits encode index {derived}, not the claimed index {claimed}")]
    IndexMismatch { derived: u64, claimed: u64 },
    #[error("tree size {0} exceeds capacity 2^20")]
    SizeTooLarge(u64),
    #[error("index {index} is not below tree size {size}")]
    IndexOutOfRange { index: u64, size: u64 },
    #[error("append path addresses index {index}; a size-{size} append must address size - 1")]
    NotAppendPosition { index: u64, size: u64 },
    #[error("path folds to a root that differs from the signed root")]
    RootMismatch,
    #[error("path folded with the empty leaf does not reproduce the prior root")]
    PriorRootMismatch,
    #[error(
        "sibling at level {level} covers only slots at or after size {size} \
         but is not the canonical empty subtree"
    )]
    NonCanonicalPadding { level: usize, size: u64 },
}

impl SnapshotTreeError {
    /// Stable reason code, identical to the producer crate's.
    pub fn code(&self) -> &'static str {
        match self {
            Self::PathLength { .. } => "path_length",
            Self::InvalidDirectionBit(_) => "invalid_direction_bit",
            Self::IndexMismatch { .. } => "index_mismatch",
            Self::SizeTooLarge(_) => "size_too_large",
            Self::IndexOutOfRange { .. } => "index_out_of_range",
            Self::NotAppendPosition { .. } => "not_append_position",
            Self::RootMismatch => "root_mismatch",
            Self::PriorRootMismatch => "prior_root_mismatch",
            Self::NonCanonicalPadding { .. } => "non_canonical_padding",
        }
    }
}

fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// The leaf for one record.
pub fn leaf_hash(content_hash: &Hash32, original_root: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(LEAF_DOMAIN);
    h.update(&lp(content_hash));
    h.update(&lp(original_root));
    *h.finalize().as_bytes()
}

/// An internal node.
pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Empty-subtree roots for heights 0 to 20.
pub fn empty_hashes() -> Vec<Hash32> {
    let mut out = vec![*blake3::hash(EMPTY_DOMAIN).as_bytes()];
    for d in 0..SNAPSHOT_DEPTH {
        out.push(node_hash(&out[d], &out[d]));
    }
    out
}

/// The checkpoint's statement over a snapshot root.
pub fn root_statement(
    shard_id: &str,
    snapshot_root: &Hash32,
    size: u64,
    signed_at_unix: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(ROOT_DOMAIN_V3);
    h.update(&lp(shard_id.as_bytes()));
    h.update(&lp(snapshot_root));
    h.update(&size.to_be_bytes());
    h.update(&signed_at_unix.to_be_bytes());
    *h.finalize().as_bytes()
}

fn check_shape(siblings: &[Hash32], bits: &[u8], index: u64) -> Result<(), SnapshotTreeError> {
    if siblings.len() != SNAPSHOT_DEPTH || bits.len() != SNAPSHOT_DEPTH {
        return Err(SnapshotTreeError::PathLength {
            siblings: siblings.len(),
            bits: bits.len(),
        });
    }
    let mut derived = 0u64;
    for (level, &bit) in bits.iter().enumerate() {
        if bit > 1 {
            return Err(SnapshotTreeError::InvalidDirectionBit(level));
        }
        derived |= u64::from(bit) << level;
    }
    if derived != index {
        return Err(SnapshotTreeError::IndexMismatch {
            derived,
            claimed: index,
        });
    }
    Ok(())
}

/// Canonical empty padding where this path proves it: a sibling subtree
/// whose slot range starts at or after `size` must be `empty[level]`.
/// Straddling sibling ranges cannot be decomposed from one path.
fn check_canonical_padding(
    siblings: &[Hash32],
    index: u64,
    size: u64,
) -> Result<(), SnapshotTreeError> {
    let empty = empty_hashes();
    for (level, sibling) in siblings.iter().enumerate() {
        let sibling_start = ((index >> level) ^ 1) << level;
        if sibling_start >= size && *sibling != empty[level] {
            return Err(SnapshotTreeError::NonCanonicalPadding { level, size });
        }
    }
    Ok(())
}

fn fold(leaf: &Hash32, siblings: &[Hash32], bits: &[u8]) -> Hash32 {
    let mut acc = *leaf;
    for (sib, &bit) in siblings.iter().zip(bits) {
        acc = if bit == 0 {
            node_hash(&acc, sib)
        } else {
            node_hash(sib, &acc)
        };
    }
    acc
}

/// Verify `leaf` at `index` in the size-`size` tree with root `root`.
pub fn verify_inclusion(
    leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
    size: u64,
    root: &Hash32,
) -> Result<(), SnapshotTreeError> {
    check_shape(siblings, bits, index)?;
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
    if index >= size {
        return Err(SnapshotTreeError::IndexOutOfRange { index, size });
    }
    check_canonical_padding(siblings, index, size)?;
    if fold(leaf, siblings, bits) != *root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    Ok(())
}

/// Verify that appending `leaf` turns `prior_root` (size `size - 1`) into
/// `new_root` (size `size`).
pub fn verify_append(
    leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
    size: u64,
    prior_root: &Hash32,
    new_root: &Hash32,
) -> Result<(), SnapshotTreeError> {
    check_shape(siblings, bits, index)?;
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
    if size == 0 || index != size - 1 {
        return Err(SnapshotTreeError::NotAppendPosition { index, size });
    }
    check_canonical_padding(siblings, index, size)?;
    if fold(&empty_hashes()[0], siblings, bits) != *prior_root {
        return Err(SnapshotTreeError::PriorRootMismatch);
    }
    if fold(leaf, siblings, bits) != *new_root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    Ok(())
}
