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

/// Tree height; capacity is `2^32` records (ADR-0050).
pub const SNAPSHOT_DEPTH: usize = 32;
/// Largest legal tree size.
pub const SNAPSHOT_CAPACITY: u64 = 1 << SNAPSHOT_DEPTH;

const LEAF_DOMAIN: &[u8] = b"OLY:SNAP:LEAF:V1";
const NODE_DOMAIN: &[u8] = b"OLY:SNAP:NODE:V1";
const EMPTY_DOMAIN: &[u8] = b"OLY:SNAP:EMPTY:V1";
const ROOT_DOMAIN_V3: &[u8] = b"OLY:SNAP:ROOT:V3";
const CONSISTENCY_DOMAIN_V1: &[u8] = b"OLY:SNAP:CONSISTENCY:V1";

/// One raw 32-byte BLAKE3 output.
pub type Hash32 = [u8; 32];

/// Why a path or append transition was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotTreeError {
    #[error("path has {siblings} siblings and {bits} direction bits; both must be 32")]
    PathLength { siblings: usize, bits: usize },
    #[error("direction bit at level {0} is not 0 or 1")]
    InvalidDirectionBit(usize),
    #[error("direction bits encode index {derived}, not the claimed index {claimed}")]
    IndexMismatch { derived: u64, claimed: u64 },
    #[error("tree size {0} exceeds capacity 2^32")]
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
    #[error("consistency proof sizes out of order: prior size {prior} exceeds size {size}")]
    ConsistencySizeOrder { prior: u64, size: u64 },
    #[error("consistency proof has {actual} nodes; sizes derive exactly {expected}")]
    ConsistencyNodeCount { expected: usize, actual: usize },
    #[error("consistency envelope digest does not bind this shard, sizes, roots and nodes")]
    ConsistencyDigestMismatch,
    #[error("leaf is the empty-slot value empty[0], which no record can hash to")]
    EmptyLeaf,
    #[error("node at height {height} covers occupied slots but is the empty subtree hash")]
    EmptyOccupiedNode { height: usize },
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
            Self::ConsistencySizeOrder { .. } => "consistency_size_order",
            Self::ConsistencyNodeCount { .. } => "consistency_node_count",
            Self::ConsistencyDigestMismatch => "consistency_digest_mismatch",
            Self::EmptyLeaf => "empty_leaf",
            Self::EmptyOccupiedNode { .. } => "empty_occupied_node",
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

/// Empty-subtree roots for heights 0 to 32.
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

/// No empty-slot value where the path claims an occupied slot: the leaf
/// must not be `empty[0]`, and a sibling whose range starts below `size`
/// must not be `empty[level]`. Without this a signer can append `empty[0]`
/// and present one root at two sizes (deep audit C1-P3-2, V2-P3-1).
fn check_no_empty_in_occupied(
    leaf: &Hash32,
    siblings: &[Hash32],
    index: u64,
    size: u64,
) -> Result<(), SnapshotTreeError> {
    let empty = empty_hashes();
    if *leaf == empty[0] {
        return Err(SnapshotTreeError::EmptyLeaf);
    }
    for (level, sibling) in siblings.iter().enumerate() {
        let sibling_start = ((index >> level) ^ 1) << level;
        if sibling_start < size && *sibling == empty[level] {
            return Err(SnapshotTreeError::EmptyOccupiedNode { height: level });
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
    check_no_empty_in_occupied(leaf, siblings, index, size)?;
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
    check_no_empty_in_occupied(leaf, siblings, index, size)?;
    if fold(&empty_hashes()[0], siblings, bits) != *prior_root {
        return Err(SnapshotTreeError::PriorRootMismatch);
    }
    if fold(leaf, siblings, bits) != *new_root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    Ok(())
}

/// Minimal aligned-subtree partition of `[start, end)` as `(start, height)`
/// pairs; positions derive from the range alone, never from the wire.
fn cover_positions(start: u64, end: u64) -> Vec<(u64, usize)> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let mut height = if pos == 0 {
            SNAPSHOT_DEPTH
        } else {
            pos.trailing_zeros() as usize
        };
        while pos + (1u64 << height) > end {
            height -= 1;
        }
        out.push((pos, height));
        pos += 1u64 << height;
    }
    out
}

/// Fold an ordered cover of `[0, size)` plus canonical empty padding.
fn fold_cover(nodes: &[Hash32], positions: &[(u64, usize)], size: u64) -> Hash32 {
    let empty = empty_hashes();
    let mut stack: Vec<(usize, Hash32)> = Vec::new();
    let push = |stack: &mut Vec<(usize, Hash32)>, height: usize, hash: Hash32| {
        let mut height = height;
        let mut hash = hash;
        while let Some(&(top_height, top_hash)) = stack.last() {
            if top_height != height {
                break;
            }
            stack.pop();
            hash = node_hash(&top_hash, &hash);
            height += 1;
        }
        stack.push((height, hash));
    };
    for (node, &(_, height)) in nodes.iter().zip(positions) {
        push(&mut stack, height, *node);
    }
    for (_, height) in cover_positions(size, SNAPSHOT_CAPACITY) {
        push(&mut stack, height, empty[height]);
    }
    stack[0].1
}

/// Consistency envelope digest binding shard, sizes, roots and ordered
/// nodes under `OLY:SNAP:CONSISTENCY:V1`. Binds; does not authenticate.
pub fn consistency_digest(
    shard_id: &str,
    prior_size: u64,
    prior_root: &Hash32,
    size: u64,
    root: &Hash32,
    nodes: &[Hash32],
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(CONSISTENCY_DOMAIN_V1);
    h.update(&lp(shard_id.as_bytes()));
    h.update(&prior_size.to_be_bytes());
    h.update(&size.to_be_bytes());
    h.update(&lp(prior_root));
    h.update(&lp(root));
    h.update(&(nodes.len() as u64).to_be_bytes());
    for node in nodes {
        h.update(node);
    }
    *h.finalize().as_bytes()
}

/// Verify the size-`size` tree extends the size-`prior_size` tree:
/// frontier cover of `[0, prior_size)` then suffix cover of
/// `[prior_size, size)`, exact node count, envelope digest, no node equal
/// to the empty subtree at its height (every node covers occupied slots),
/// both folds with canonical empty padding. Roots must already be
/// authenticated.
#[allow(clippy::too_many_arguments)]
pub fn verify_consistency(
    shard_id: &str,
    prior_size: u64,
    prior_root: &Hash32,
    size: u64,
    root: &Hash32,
    nodes: &[Hash32],
    digest: &Hash32,
) -> Result<(), SnapshotTreeError> {
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
    if prior_size > size {
        return Err(SnapshotTreeError::ConsistencySizeOrder {
            prior: prior_size,
            size,
        });
    }
    let frontier = cover_positions(0, prior_size);
    let expected = if prior_size == size {
        0
    } else {
        frontier.len() + cover_positions(prior_size, size).len()
    };
    if nodes.len() != expected {
        return Err(SnapshotTreeError::ConsistencyNodeCount {
            expected,
            actual: nodes.len(),
        });
    }
    if consistency_digest(shard_id, prior_size, prior_root, size, root, nodes) != *digest {
        return Err(SnapshotTreeError::ConsistencyDigestMismatch);
    }
    if prior_size == size {
        // The empty proof never folds, so a size-0 prior root is checked
        // against the canonical empty root here, not left to the fold.
        if prior_size == 0 && *prior_root != empty_hashes()[SNAPSHOT_DEPTH] {
            return Err(SnapshotTreeError::PriorRootMismatch);
        }
        if prior_root != root {
            return Err(SnapshotTreeError::RootMismatch);
        }
        return Ok(());
    }
    let empty = empty_hashes();
    let suffix = cover_positions(prior_size, size);
    for (node, &(_, height)) in nodes.iter().zip(frontier.iter().chain(&suffix)) {
        if *node == empty[height] {
            return Err(SnapshotTreeError::EmptyOccupiedNode { height });
        }
    }
    if fold_cover(&nodes[..frontier.len()], &frontier, prior_size) != *prior_root {
        return Err(SnapshotTreeError::PriorRootMismatch);
    }
    let mut positions = frontier;
    positions.extend(suffix);
    if fold_cover(nodes, &positions, size) != *root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    Ok(())
}
