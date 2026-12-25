// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4: the ledger snapshot tree over BLAKE3, depth 32 since
//! ADR-0050 (it was depth 20 when ADR-0048 introduced it).
//!
//! This replaces the depth-20 Poseidon append tree in `zk::snapshot` and the
//! retired `ledger_snapshot` module. The desktop producer does not emit it yet.
//! `checkpoint_v6` and `clients/cli`'s ledger-evidence check (`leaf_hash`)
//! consume it, and this module pins the byte layout and the fold/verify rules
//! so every reader can be checked against one set of vectors before the
//! producer switches.
//!
//! ```text
//! leaf           = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
//! node           = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
//! empty[0]       = BLAKE3("OLY:SNAP:EMPTY:V1")
//! empty[d+1]     = node(empty[d], empty[d])
//! root_statement = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
//!                         || u64be(size) || u64be(signed_at_unix))
//! ```
//!
//! `lp(x)` is a four-byte big-endian length followed by `x`
//! ([`crate::length_prefixed`]). Domain tags are raw ASCII with no prefix or
//! separator; nodes take two raw 32-byte children. No field reduction takes
//! part in any hash.
//!
//! Tree shape: depth [`SNAPSHOT_DEPTH`], zero-based indices, leaves filled left
//! to right. A tree of `size` leaves keeps every slot `>= size` at `empty[0]`,
//! so its root is the fold of the occupied prefix padded with `empty[d]`
//! subtrees. A path is 32 siblings plus 32 direction bits in leaf-to-root
//! order; bit `d` is bit `d` of the index (`1` = this node is the right child).
//!
//! Security note (ADR-0048 *Acceptance scope*): every claim that rests on a
//! 256-bit BLAKE3 collision carries the ~85-bit generic quantum collision bound.

use crate::length_prefixed;

/// Height of the snapshot tree. Capacity is `2^32` = 4,294,967,296 records
/// per shard (ADR-0050; depth 20 capped a shard at 1,048,576).
pub const SNAPSHOT_DEPTH: usize = 32;

/// Largest legal tree size (`2^32`).
pub const SNAPSHOT_CAPACITY: u64 = 1 << SNAPSHOT_DEPTH;

/// Leaf domain: binds a record's `content_hash` to its `original_root`.
pub const SNAP_LEAF_DOMAIN: &[u8] = b"OLY:SNAP:LEAF:V1";
/// Internal-node domain.
pub const SNAP_NODE_DOMAIN: &[u8] = b"OLY:SNAP:NODE:V1";
/// Empty-slot domain (the value of `empty[0]`).
pub const SNAP_EMPTY_DOMAIN: &[u8] = b"OLY:SNAP:EMPTY:V1";
/// Root-statement domain: the checkpoint's signed statement over the root.
pub const SNAP_ROOT_DOMAIN_V3: &[u8] = b"OLY:SNAP:ROOT:V3";
/// Consistency-proof envelope domain (Phase 2 core; wire format not frozen
/// until the Phase 3 acceptance design is reviewed — decision D1).
pub const SNAP_CONSISTENCY_DOMAIN_V1: &[u8] = b"OLY:SNAP:CONSISTENCY:V1";

/// One raw 32-byte BLAKE3 output.
pub type Hash32 = [u8; 32];

/// Why a path, transition or tree request was refused. Each variant names one
/// rule so a negative test can assert the reason, not just the verdict.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotTreeError {
    #[error(
        "path has {siblings} siblings and {bits} direction bits; both must be {SNAPSHOT_DEPTH}"
    )]
    PathLength { siblings: usize, bits: usize },
    #[error("direction bit at level {0} is not 0 or 1")]
    InvalidDirectionBit(usize),
    #[error("direction bits encode index {derived}, not the claimed index {claimed}")]
    IndexMismatch { derived: u64, claimed: u64 },
    #[error("tree size {0} exceeds capacity 2^{SNAPSHOT_DEPTH}")]
    SizeTooLarge(u64),
    #[error("index {index} is not below tree size {size}")]
    IndexOutOfRange { index: u64, size: u64 },
    #[error(
        "append path addresses index {index}, but a size-{size} append must address {expected}"
    )]
    NotAppendPosition {
        index: u64,
        size: u64,
        expected: u64,
    },
    #[error("path folds to a root that differs from the signed root")]
    RootMismatch,
    #[error("path folded with the empty leaf does not reproduce the prior root")]
    PriorRootMismatch,
    #[error(
        "sibling at level {level} covers only slots at or after size {size}          but is not the canonical empty subtree"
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
    /// Stable machine-readable reason. `every_error_has_its_pinned_code`
    /// fixes these strings; the shared vector file added next in this stack
    /// pins them per case so every reader rejects for the same reason.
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

/// `BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))`.
pub fn leaf_hash(content_hash: &Hash32, original_root: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(SNAP_LEAF_DOMAIN);
    h.update(&length_prefixed(content_hash));
    h.update(&length_prefixed(original_root));
    *h.finalize().as_bytes()
}

/// `BLAKE3("OLY:SNAP:NODE:V1" || left || right)`.
pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(SNAP_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// `empty[0..=SNAPSHOT_DEPTH]`: the root of an all-empty subtree of each
/// height. `empty[SNAPSHOT_DEPTH]` is the root of the size-0 tree.
pub fn empty_hashes() -> [Hash32; SNAPSHOT_DEPTH + 1] {
    let mut out = [[0u8; 32]; SNAPSHOT_DEPTH + 1];
    out[0] = *blake3::hash(SNAP_EMPTY_DOMAIN).as_bytes();
    for d in 0..SNAPSHOT_DEPTH {
        out[d + 1] = node_hash(&out[d], &out[d]);
    }
    out
}

/// The checkpoint statement over a snapshot root:
/// `BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root) || u64be(size) || u64be(signed_at_unix))`.
///
/// `size` and `signed_at_unix` are bare fixed-width integers. This digest is
/// what the checkpoint's single SLH-DSA signature covers (ADR-0046 §3); it is
/// never signed alone.
pub fn root_statement(
    shard_id: &str,
    snapshot_root: &Hash32,
    size: u64,
    signed_at_unix: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(SNAP_ROOT_DOMAIN_V3);
    h.update(&length_prefixed(shard_id.as_bytes()));
    h.update(&length_prefixed(snapshot_root));
    h.update(&size.to_be_bytes());
    h.update(&signed_at_unix.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Check the path's shape and that its direction bits derive `index`.
fn check_path_shape(siblings: &[Hash32], bits: &[u8], index: u64) -> Result<(), SnapshotTreeError> {
    if siblings.len() != SNAPSHOT_DEPTH || bits.len() != SNAPSHOT_DEPTH {
        return Err(SnapshotTreeError::PathLength {
            siblings: siblings.len(),
            bits: bits.len(),
        });
    }
    let mut derived = 0u64;
    for (level, &bit) in bits.iter().enumerate() {
        match bit {
            0 => {}
            1 => derived |= 1 << level,
            _ => return Err(SnapshotTreeError::InvalidDirectionBit(level)),
        }
    }
    if derived != index {
        return Err(SnapshotTreeError::IndexMismatch {
            derived,
            claimed: index,
        });
    }
    Ok(())
}

/// Start of the sibling subtree at `level` on the path from `index`.
fn sibling_range_start(index: u64, level: usize) -> u64 {
    ((index >> level) ^ 1) << level
}

/// Require canonical empty padding wherever the path itself proves it.
///
/// At level `d`, the sibling subtree covers a contiguous range of
/// `2^d` slots. When that range starts at or after `size`, every slot in
/// it is unoccupied in a canonical tree, so the sibling must be
/// `empty[d]`. A sibling range that straddles `size` contains both
/// occupied and unoccupied slots; this one path cannot decompose it, so
/// no equality is available there. Append verification closes the
/// boundary at the appended slot, and consistency proofs (Phase 2) are
/// what bind the straddling subtrees across checkpoints.
fn check_canonical_padding(
    siblings: &[Hash32],
    index: u64,
    size: u64,
) -> Result<(), SnapshotTreeError> {
    let empty = empty_hashes();
    for (level, sibling) in siblings.iter().enumerate() {
        let sibling_start = sibling_range_start(index, level);
        if sibling_start >= size && *sibling != empty[level] {
            return Err(SnapshotTreeError::NonCanonicalPadding { level, size });
        }
    }
    Ok(())
}

/// Refuse the empty-slot value wherever a path claims an occupied slot.
///
/// The checkpoint signature does not cover the appended leaf, so without
/// this rule a signer could append `empty[0]` and sign `(size + 1, root)`
/// right after `(size, root)`: one root "consistent" at two sizes. A real
/// leaf is a domain-separated hash and never equals `empty[0]`, and a
/// subtree holding at least one real leaf never equals `empty[height]`, so
/// both are refused: the leaf itself, and every sibling whose range starts
/// below `size` (it holds at least one occupied slot). Deep audit C1-P3-2.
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
        if sibling_range_start(index, level) < size && *sibling == empty[level] {
            return Err(SnapshotTreeError::EmptyOccupiedNode { height: level });
        }
    }
    Ok(())
}

/// Fold `leaf` up a path. The caller has already checked the path's shape.
fn fold(leaf: &Hash32, siblings: &[Hash32], bits: &[u8]) -> Hash32 {
    siblings
        .iter()
        .zip(bits)
        .fold(*leaf, |acc, (sib, &bit)| match bit {
            0 => node_hash(&acc, sib),
            _ => node_hash(sib, &acc),
        })
}

/// Verify that `leaf` sits at `index` in the size-`size` tree whose root is
/// `root`. Checks, in order: path length, direction bits are binary and derive
/// `index`, `size <= 2^32`, `index < size`, canonical padding, the fold equals
/// `root`, and no empty value at an occupied position (the leaf, then
/// siblings). The last rule runs after the fold, so a proof that fails for
/// another reason keeps that reason's code.
pub fn verify_inclusion(
    leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
    size: u64,
    root: &Hash32,
) -> Result<(), SnapshotTreeError> {
    check_path_shape(siblings, bits, index)?;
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
    check_no_empty_in_occupied(leaf, siblings, index, size)?;
    Ok(())
}

/// Verify that appending `leaf` to the size-`size - 1` tree with root
/// `prior_root` yields the size-`size` tree with root `new_root`.
///
/// The path must address `index == size - 1`. Folding it with `empty[0]` must
/// give `prior_root` and folding it with `leaf` must give `new_root`: the same
/// siblings serve both roots because every slot right of the appended one is
/// empty in both trees. The appended leaf must not be `empty[0]`, or the two
/// roots would be equal and one root would stand for two sizes.
pub fn verify_append(
    leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
    size: u64,
    prior_root: &Hash32,
    new_root: &Hash32,
) -> Result<(), SnapshotTreeError> {
    check_path_shape(siblings, bits, index)?;
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
    if size == 0 || index != size - 1 {
        return Err(SnapshotTreeError::NotAppendPosition {
            index,
            size,
            expected: size.saturating_sub(1),
        });
    }
    check_canonical_padding(siblings, index, size)?;
    let empty_leaf = empty_hashes()[0];
    if fold(&empty_leaf, siblings, bits) != *prior_root {
        return Err(SnapshotTreeError::PriorRootMismatch);
    }
    if fold(leaf, siblings, bits) != *new_root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    check_no_empty_in_occupied(leaf, siblings, index, size)?;
    Ok(())
}

/// The producer-side capacity gate every leaf-slice function shares. It
/// takes the bare count so the `2^32` boundary is testable without
/// allocating a 128 GiB leaf slice.
fn check_leaf_count(len: usize) -> Result<u64, SnapshotTreeError> {
    let size = len as u64;
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
    Ok(size)
}

/// Producer side: the root of the tree whose occupied slots are `leaves`, in
/// index order. `O(len)` hashes plus one empty-subtree hash per level.
pub fn compute_root(leaves: &[Hash32]) -> Result<Hash32, SnapshotTreeError> {
    let (root, _) = build(leaves, None)?;
    Ok(root)
}

/// Producer side: the root and the path (siblings, bits) for `index` in the
/// tree whose occupied slots are `leaves`. Recomputing a path under a later
/// root is how an exporter pairs a record with the root a checkpoint signed.
pub fn compute_path(
    leaves: &[Hash32],
    index: u64,
) -> Result<(Hash32, Vec<Hash32>, Vec<u8>), SnapshotTreeError> {
    let size = check_leaf_count(leaves.len())?;
    if index >= size {
        return Err(SnapshotTreeError::IndexOutOfRange { index, size });
    }
    let (root, path) = build(leaves, Some(index))?;
    let siblings = path.unwrap_or_default();
    let bits = (0..SNAPSHOT_DEPTH)
        .map(|d| ((index >> d) & 1) as u8)
        .collect();
    Ok((root, siblings, bits))
}

/// Minimal aligned-subtree partition of `[start, end)` as `(start, height)`
/// pairs in left-to-right order. Positions are a pure function of the range,
/// so a proof carries hashes only, never indices.
fn cover_positions(start: u64, end: u64) -> Vec<(u64, usize)> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        // Largest aligned subtree at `pos` that does not pass `end`.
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

/// Fold an ordered cover of `[0, size)` plus canonical empty padding for
/// `[size, capacity)` up to the depth-[`SNAPSHOT_DEPTH`] root.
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
    debug_assert_eq!(stack.len(), 1);
    stack[0].1
}

/// Hash of the aligned subtree `leaves[start..start + 2^height]`.
fn subtree_hash(leaves: &[Hash32], start: u64, height: usize) -> Hash32 {
    let mut level: Vec<Hash32> =
        leaves[start as usize..start as usize + (1usize << height)].to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| node_hash(&pair[0], &pair[1]))
            .collect();
    }
    level[0]
}

/// Producer side (decision D2): the frontier cover of a size-`leaves.len()`
/// tree — the ordered subtree hashes partitioning `[0, size)`, at most
/// [`SNAPSHOT_DEPTH`] hashes. This is the per-checkpoint data Phase 3
/// persists (positions derive from `size` alone, so storage is the bare
/// ordered hash list, ≤1024 bytes); the DB schema itself is Phase 3 wiring.
pub fn frontier_cover(leaves: &[Hash32]) -> Result<Vec<Hash32>, SnapshotTreeError> {
    let size = check_leaf_count(leaves.len())?;
    Ok(cover_positions(0, size)
        .into_iter()
        .map(|(start, height)| subtree_hash(leaves, start, height))
        .collect())
}

/// Producer side: consistency-proof nodes proving the size-`leaves.len()`
/// tree extends its size-`prior_size` prefix: frontier cover of
/// `[0, prior_size)` followed by suffix cover of `[prior_size, size)`.
/// At most `2 * SNAPSHOT_DEPTH` (64) hashes; empty when `prior_size == size`.
pub fn consistency_nodes(
    leaves: &[Hash32],
    prior_size: u64,
) -> Result<Vec<Hash32>, SnapshotTreeError> {
    let size = check_leaf_count(leaves.len())?;
    if prior_size > size {
        return Err(SnapshotTreeError::ConsistencySizeOrder {
            prior: prior_size,
            size,
        });
    }
    if prior_size == size {
        return Ok(Vec::new());
    }
    let mut nodes = frontier_cover(&leaves[..prior_size as usize])?;
    for (start, height) in cover_positions(prior_size, size) {
        nodes.push(subtree_hash(leaves, start, height));
    }
    Ok(nodes)
}

/// The consistency envelope digest:
/// `BLAKE3("OLY:SNAP:CONSISTENCY:V1" || lp(shard_id) || u64be(prior_size)
/// || u64be(size) || lp(prior_root) || lp(root) || u64be(node_count)
/// || nodes…)`, so a proof cannot be transplanted across shards, sizes or
/// checkpoint pairs. The digest binds; it does not authenticate — Phase 3
/// must carry it over an authenticated channel (signed push / cosignature)
/// or take shard and roots from signature-bound checkpoints.
pub fn consistency_digest(
    shard_id: &str,
    prior_size: u64,
    prior_root: &Hash32,
    size: u64,
    root: &Hash32,
    nodes: &[Hash32],
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(SNAP_CONSISTENCY_DOMAIN_V1);
    h.update(&length_prefixed(shard_id.as_bytes()));
    h.update(&prior_size.to_be_bytes());
    h.update(&size.to_be_bytes());
    h.update(&length_prefixed(prior_root));
    h.update(&length_prefixed(root));
    h.update(&(nodes.len() as u64).to_be_bytes());
    for node in nodes {
        h.update(node);
    }
    *h.finalize().as_bytes()
}

/// Verify that the size-`size` tree with `root` is an append-only extension
/// of the size-`prior_size` tree with `prior_root`, given proof `nodes`
/// (frontier cover then suffix cover; positions derived from the sizes) and
/// the envelope `digest` binding shard, sizes, roots and nodes.
///
/// Checks, in order: `size <= 2^32`, `prior_size <= size`, exact node count
/// derived from the sizes, envelope digest, frontier folds (with canonical
/// empty padding) to `prior_root`, frontier+suffix folds to `root`, and no
/// node equals the empty subtree hash at its height (every node covers
/// occupied slots, so one that does is an empty leaf posing as a record).
/// `prior_size == size` is the empty proof and requires equal roots;
/// `prior_size == 0` requires `prior_root == empty[32]`, via the fold or,
/// for the empty 0 -> 0 proof, by a direct comparison.
/// Both roots must already be authenticated by the caller (checkpoint
/// signatures); this proves extension, not checkpoint authenticity.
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
    let suffix = cover_positions(prior_size, size);
    if fold_cover(&nodes[..frontier.len()], &frontier, prior_size) != *prior_root {
        return Err(SnapshotTreeError::PriorRootMismatch);
    }
    let mut positions = frontier;
    positions.extend(suffix);
    if fold_cover(nodes, &positions, size) != *root {
        return Err(SnapshotTreeError::RootMismatch);
    }
    let empty = empty_hashes();
    for (node, &(_, height)) in nodes.iter().zip(&positions) {
        if *node == empty[height] {
            return Err(SnapshotTreeError::EmptyOccupiedNode { height });
        }
    }
    Ok(())
}

fn build(
    leaves: &[Hash32],
    want: Option<u64>,
) -> Result<(Hash32, Option<Vec<Hash32>>), SnapshotTreeError> {
    check_leaf_count(leaves.len())?;
    let empty = empty_hashes();
    let mut level: Vec<Hash32> = leaves.to_vec();
    let mut siblings = want.map(|_| Vec::with_capacity(SNAPSHOT_DEPTH));
    let mut pos = want.unwrap_or(0) as usize;
    for (d, empty_d) in empty.iter().take(SNAPSHOT_DEPTH).enumerate() {
        if let Some(sibs) = siblings.as_mut() {
            let sib = pos ^ 1;
            sibs.push(level.get(sib).copied().unwrap_or(*empty_d));
            pos >>= 1;
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&empty[d]);
            next.push(node_hash(&pair[0], right));
        }
        level = next;
    }
    let root = level.first().copied().unwrap_or(empty[SNAPSHOT_DEPTH]);
    Ok((root, siblings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|i| {
                let ch = *blake3::hash(format!("content-{i}").as_bytes()).as_bytes();
                let or = *blake3::hash(format!("original-{i}").as_bytes()).as_bytes();
                leaf_hash(&ch, &or)
            })
            .collect()
    }

    /// Independent reference: recurse top-down from the root, splitting
    /// every subtree that holds a leaf and taking `empty[h]` for one that
    /// holds none. `build` instead folds bottom-up level by level, so the
    /// two share only `node_hash` and the empty table. (At depth 32 the
    /// 2^32-slot materialisation this replaced would need 128 GiB.)
    fn naive_root(leaves: &[Hash32]) -> Hash32 {
        fn rec(leaves: &[Hash32], empty: &[Hash32], lo: u64, height: usize) -> Hash32 {
            if lo >= leaves.len() as u64 {
                return empty[height];
            }
            if height == 0 {
                return leaves[lo as usize];
            }
            let half = 1u64 << (height - 1);
            node_hash(
                &rec(leaves, empty, lo, height - 1),
                &rec(leaves, empty, lo + half, height - 1),
            )
        }
        rec(leaves, &empty_hashes(), 0, SNAPSHOT_DEPTH)
    }

    /// `u[h]` is the hash of any full aligned height-`h` subtree whose every
    /// slot holds `leaf`. Capacity-boundary tests use it to build roots,
    /// paths and covers of trees of up to 2^32 leaves without the leaves.
    fn uniform_levels(leaf: Hash32) -> Vec<Hash32> {
        let mut u = vec![leaf];
        for h in 0..SNAPSHOT_DEPTH {
            u.push(node_hash(&u[h], &u[h]));
        }
        u
    }

    /// Top-down reference root of the size-`size` tree whose occupied slots
    /// all hold the leaf behind `u`: a fully occupied subtree is `u[h]`, an
    /// empty one `empty[h]`, and only the one straddling `size` per level
    /// is split, so this costs `O(SNAPSHOT_DEPTH)` hashes at any size.
    fn uniform_root(u: &[Hash32], size: u64) -> Hash32 {
        fn rec(u: &[Hash32], empty: &[Hash32], lo: u64, height: usize, size: u64) -> Hash32 {
            if lo >= size {
                return empty[height];
            }
            if lo + (1u64 << height) <= size {
                return u[height];
            }
            let half = 1u64 << (height - 1);
            node_hash(
                &rec(u, empty, lo, height - 1, size),
                &rec(u, empty, lo + half, height - 1, size),
            )
        }
        rec(u, &empty_hashes(), 0, SNAPSHOT_DEPTH, size)
    }

    #[test]
    fn domains_are_pinned() {
        assert_eq!(SNAP_LEAF_DOMAIN, b"OLY:SNAP:LEAF:V1");
        assert_eq!(SNAP_NODE_DOMAIN, b"OLY:SNAP:NODE:V1");
        assert_eq!(SNAP_EMPTY_DOMAIN, b"OLY:SNAP:EMPTY:V1");
        assert_eq!(SNAP_ROOT_DOMAIN_V3, b"OLY:SNAP:ROOT:V3");
    }

    #[test]
    fn leaf_preimage_is_domain_then_length_prefixed_fields() {
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let mut pre = b"OLY:SNAP:LEAF:V1".to_vec();
        pre.extend_from_slice(&32u32.to_be_bytes());
        pre.extend_from_slice(&a);
        pre.extend_from_slice(&32u32.to_be_bytes());
        pre.extend_from_slice(&b);
        assert_eq!(leaf_hash(&a, &b), *blake3::hash(&pre).as_bytes());
        // Field order binds: swapping the two inputs changes the leaf.
        assert_ne!(leaf_hash(&a, &b), leaf_hash(&b, &a));
    }

    #[test]
    fn node_and_empty_preimages() {
        let l = [1u8; 32];
        let r = [2u8; 32];
        let mut pre = b"OLY:SNAP:NODE:V1".to_vec();
        pre.extend_from_slice(&l);
        pre.extend_from_slice(&r);
        assert_eq!(node_hash(&l, &r), *blake3::hash(&pre).as_bytes());
        let e = empty_hashes();
        assert_eq!(e[0], *blake3::hash(b"OLY:SNAP:EMPTY:V1").as_bytes());
        assert_eq!(e[1], node_hash(&e[0], &e[0]));
        assert_eq!(compute_root(&[]).unwrap(), e[SNAPSHOT_DEPTH]);
    }

    #[test]
    fn root_statement_preimage_and_field_binding() {
        let root = [7u8; 32];
        let mut pre = b"OLY:SNAP:ROOT:V3".to_vec();
        pre.extend_from_slice(&5u32.to_be_bytes());
        pre.extend_from_slice(b"files");
        pre.extend_from_slice(&32u32.to_be_bytes());
        pre.extend_from_slice(&root);
        pre.extend_from_slice(&3u64.to_be_bytes());
        pre.extend_from_slice(&1_700_000_000u64.to_be_bytes());
        let base = root_statement("files", &root, 3, 1_700_000_000);
        assert_eq!(base, *blake3::hash(&pre).as_bytes());
        assert_ne!(base, root_statement("filez", &root, 3, 1_700_000_000));
        assert_ne!(base, root_statement("files", &[8u8; 32], 3, 1_700_000_000));
        assert_ne!(base, root_statement("files", &root, 4, 1_700_000_000));
        assert_ne!(base, root_statement("files", &root, 3, 1_700_000_001));
    }

    #[test]
    fn sparse_root_matches_full_materialisation() {
        for n in [0usize, 1, 2, 3, 5, 8, 9, 16, 17, 64, 100] {
            let ls = leaves(n);
            assert_eq!(compute_root(&ls).unwrap(), naive_root(&ls), "n={n}");
        }
    }

    #[test]
    fn uniform_reference_agrees_with_the_producer() {
        // The capacity tests trust `uniform_root`; pin it to `compute_root`
        // wherever both can run.
        let leaf = [3u8; 32];
        let u = uniform_levels(leaf);
        for n in 0..=33usize {
            assert_eq!(
                compute_root(&vec![leaf; n]).unwrap(),
                uniform_root(&u, n as u64),
                "n={n}"
            );
        }
    }

    #[test]
    fn every_path_verifies_for_small_trees() {
        for n in 1..=9usize {
            let ls = leaves(n);
            let root = compute_root(&ls).unwrap();
            for i in 0..n {
                let (r, sibs, bits) = compute_path(&ls, i as u64).unwrap();
                assert_eq!(r, root);
                verify_inclusion(&ls[i], &sibs, &bits, i as u64, n as u64, &root).unwrap();
            }
        }
    }

    #[test]
    fn inclusion_rejections_name_their_rule() {
        let ls = leaves(3);
        assert_eq!(
            compute_path(&ls, 3),
            Err(SnapshotTreeError::IndexOutOfRange { index: 3, size: 3 })
        );
        let (root, sibs, bits) = compute_path(&ls, 1).unwrap();
        let ok = |l: &Hash32, s: &[Hash32], b: &[u8], i: u64, n: u64, r: &Hash32| {
            verify_inclusion(l, s, b, i, n, r)
        };
        assert_eq!(
            ok(&ls[1], &sibs[..19], &bits, 1, 3, &root),
            Err(SnapshotTreeError::PathLength {
                siblings: 19,
                bits: SNAPSHOT_DEPTH
            })
        );
        let mut bad_bits = bits.clone();
        bad_bits[4] = 2;
        assert_eq!(
            ok(&ls[1], &sibs, &bad_bits, 1, 3, &root),
            Err(SnapshotTreeError::InvalidDirectionBit(4))
        );
        assert_eq!(
            ok(&ls[1], &sibs, &bits, 2, 3, &root),
            Err(SnapshotTreeError::IndexMismatch {
                derived: 1,
                claimed: 2
            })
        );
        assert_eq!(
            ok(&ls[1], &sibs, &bits, 1, 1, &root),
            Err(SnapshotTreeError::IndexOutOfRange { index: 1, size: 1 })
        );
        assert_eq!(
            ok(&ls[1], &sibs, &bits, 1, SNAPSHOT_CAPACITY + 1, &root),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        assert_eq!(
            ok(&ls[0], &sibs, &bits, 1, 3, &root),
            Err(SnapshotTreeError::RootMismatch)
        );
        let mut bad_sibs = sibs.clone();
        bad_sibs[19][0] ^= 1;
        assert_eq!(
            ok(&ls[1], &bad_sibs, &bits, 1, 3, &root),
            Err(SnapshotTreeError::NonCanonicalPadding { level: 19, size: 3 })
        );
    }

    #[test]
    fn append_links_consecutive_roots() {
        for n in 1..=9usize {
            let ls = leaves(n);
            let prior = compute_root(&ls[..n - 1]).unwrap();
            let (new_root, sibs, bits) = compute_path(&ls, (n - 1) as u64).unwrap();
            verify_append(
                &ls[n - 1],
                &sibs,
                &bits,
                (n - 1) as u64,
                n as u64,
                &prior,
                &new_root,
            )
            .unwrap();
        }
    }

    #[test]
    fn append_rejections_name_their_rule() {
        let ls = leaves(4);
        let prior = compute_root(&ls[..3]).unwrap();
        let (new_root, sibs, bits) = compute_path(&ls, 3).unwrap();
        // A non-final index is not an append, even with a valid inclusion path.
        let (_, sibs2, bits2) = compute_path(&ls, 2).unwrap();
        assert_eq!(
            verify_append(&ls[2], &sibs2, &bits2, 2, 4, &prior, &new_root),
            Err(SnapshotTreeError::NotAppendPosition {
                index: 2,
                size: 4,
                expected: 3
            })
        );
        // Prior root from a different history.
        let other_prior = compute_root(&leaves(2)).unwrap();
        assert_eq!(
            verify_append(&ls[3], &sibs, &bits, 3, 4, &other_prior, &new_root),
            Err(SnapshotTreeError::PriorRootMismatch)
        );
        // Wrong appended leaf.
        assert_eq!(
            verify_append(&ls[0], &sibs, &bits, 3, 4, &prior, &new_root),
            Err(SnapshotTreeError::RootMismatch)
        );
        assert_eq!(
            verify_append(&ls[3], &sibs, &bits, 3, 0, &prior, &new_root),
            Err(SnapshotTreeError::NotAppendPosition {
                index: 3,
                size: 0,
                expected: 0
            })
        );
    }

    /// Deep audit C1-P3-2: appending `empty[0]` leaves the root unchanged, so
    /// without the rule one root verifies at sizes `n` and `n + 1`.
    #[test]
    fn an_empty_leaf_cannot_make_one_root_stand_for_two_sizes() {
        let empty = empty_hashes();
        let ls = leaves(4);
        let root4 = compute_root(&ls).unwrap();
        let mut padded = ls.clone();
        padded.push(empty[0]);
        let (root5, sibs, bits) = compute_path(&padded, 4).unwrap();
        assert_eq!(
            root5, root4,
            "the empty leaf really leaves the root unchanged"
        );

        assert_eq!(
            verify_append(&empty[0], &sibs, &bits, 4, 5, &root4, &root5),
            Err(SnapshotTreeError::EmptyLeaf)
        );
        assert_eq!(
            verify_inclusion(&empty[0], &sibs, &bits, 4, 5, &root5),
            Err(SnapshotTreeError::EmptyLeaf)
        );
        // A real leaf of the same tree, whose path now crosses the empty slot.
        let (_, sibs3, bits3) = compute_path(&padded, 3).unwrap();
        assert_eq!(
            verify_inclusion(&ls[3], &sibs3, &bits3, 3, 5, &root5),
            Err(SnapshotTreeError::EmptyOccupiedNode { height: 2 }),
            "the height-2 sibling covers slots 4..8; slot 4 is inside size 5 but empty"
        );
        // The same root is still fine at its honest size.
        let (_, honest, honest_bits) = compute_path(&ls, 3).unwrap();
        verify_inclusion(&ls[3], &honest, &honest_bits, 3, 4, &root4).unwrap();
    }

    #[test]
    fn a_consistency_proof_cannot_extend_by_empty_leaves() {
        let empty = empty_hashes();
        let ls = leaves(6);
        let root6 = compute_root(&ls).unwrap();
        for extra in [1usize, 2] {
            let mut padded = ls.clone();
            padded.extend(std::iter::repeat_n(empty[0], extra));
            let size = padded.len() as u64;
            let root = compute_root(&padded).unwrap();
            assert_eq!(root, root6, "empty leaves leave the root unchanged");
            let nodes = consistency_nodes(&padded, 6).unwrap();
            let digest = consistency_digest("files", 6, &root6, size, &root, &nodes);
            assert_eq!(
                verify_consistency("files", 6, &root6, size, &root, &nodes, &digest),
                Err(SnapshotTreeError::EmptyOccupiedNode {
                    height: extra.trailing_zeros() as usize
                }),
                "6 -> {size} over {extra} empty leaves"
            );
        }
        // An honest extension still verifies.
        let more = leaves(8);
        let root8 = compute_root(&more).unwrap();
        let nodes = consistency_nodes(&more, 6).unwrap();
        let digest = consistency_digest("files", 6, &root6, 8, &root8, &nodes);
        verify_consistency("files", 6, &root6, 8, &root8, &nodes, &digest).unwrap();
    }

    #[test]
    fn every_error_has_its_pinned_code() {
        use SnapshotTreeError::*;
        let cases = [
            (
                PathLength {
                    siblings: 0,
                    bits: 0,
                },
                "path_length",
            ),
            (InvalidDirectionBit(0), "invalid_direction_bit"),
            (
                IndexMismatch {
                    derived: 0,
                    claimed: 1,
                },
                "index_mismatch",
            ),
            (SizeTooLarge(0), "size_too_large"),
            (IndexOutOfRange { index: 0, size: 0 }, "index_out_of_range"),
            (
                NotAppendPosition {
                    index: 0,
                    size: 0,
                    expected: 0,
                },
                "not_append_position",
            ),
            (RootMismatch, "root_mismatch"),
            (PriorRootMismatch, "prior_root_mismatch"),
            (
                NonCanonicalPadding { level: 0, size: 1 },
                "non_canonical_padding",
            ),
            (
                ConsistencySizeOrder { prior: 2, size: 1 },
                "consistency_size_order",
            ),
            (
                ConsistencyNodeCount {
                    expected: 1,
                    actual: 0,
                },
                "consistency_node_count",
            ),
            (ConsistencyDigestMismatch, "consistency_digest_mismatch"),
            (EmptyLeaf, "empty_leaf"),
            (EmptyOccupiedNode { height: 0 }, "empty_occupied_node"),
        ];
        for (err, code) in cases {
            assert_eq!(err.code(), code);
        }
    }

    #[test]
    fn sibling_ranges_flip_the_path_branch_at_each_level() {
        assert_eq!(sibling_range_start(2, 0), 3);
        assert_eq!(sibling_range_start(3, 0), 2);
        assert_eq!(sibling_range_start(5, 1), 6);
        assert_eq!(sibling_range_start(6, 1), 4);
        assert_eq!(sibling_range_start(9, 2), 12);
        assert_eq!(sibling_range_start(12, 2), 8);
    }

    #[test]
    fn hidden_leaf_witnesses_are_refused_as_non_canonical_padding() {
        // Inclusion: size 3, index 2. The level-0 sibling is slot 3,
        // entirely at/after size, so a hidden leaf there must be refused
        // even when the supplied root folds from that hidden leaf.
        let ls = leaves(4);
        let (hidden_root, sibs, bits) = compute_path(&ls, 2).unwrap();
        assert_eq!(
            verify_inclusion(&ls[2], &sibs, &bits, 2, 3, &hidden_root),
            Err(SnapshotTreeError::NonCanonicalPadding { level: 0, size: 3 })
        );

        // Append: the same hidden slot is the appended slot's sibling.
        // Prior/new roots are exactly the folds of this witness, so only
        // canonical-padding enforcement can refuse it.
        let prior_root = fold(&empty_hashes()[0], &sibs, &bits);
        assert_eq!(
            verify_append(&ls[2], &sibs, &bits, 2, 3, &prior_root, &hidden_root),
            Err(SnapshotTreeError::NonCanonicalPadding { level: 0, size: 3 })
        );

        // Boundary sizes around powers of two still verify canonically,
        // and producer roots are the canonical roots (unchanged).
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9] {
            let ls = leaves(n);
            let root = compute_root(&ls).unwrap();
            let (path_root, sibs, bits) = compute_path(&ls, (n - 1) as u64).unwrap();
            assert_eq!(path_root, root);
            verify_inclusion(&ls[n - 1], &sibs, &bits, (n - 1) as u64, n as u64, &root).unwrap();
            let prior = compute_root(&ls[..n - 1]).unwrap();
            verify_append(
                &ls[n - 1],
                &sibs,
                &bits,
                (n - 1) as u64,
                n as u64,
                &prior,
                &root,
            )
            .unwrap();
        }
    }

    #[test]
    fn full_capacity_is_the_largest_legal_tree() {
        // A full 2^32-leaf tree cannot be built in a test (128 GiB of
        // leaves), so the path of its last slot is assembled from uniform
        // subtree hashes: every sibling of slot 2^32 - 1 is a full left
        // subtree, `u[level]`.
        let leaf = [3u8; 32];
        let u = uniform_levels(leaf);
        let last = SNAPSHOT_CAPACITY - 1;
        let sibs: Vec<Hash32> = u[..SNAPSHOT_DEPTH].to_vec();
        let bits = vec![1u8; SNAPSHOT_DEPTH];
        let root = uniform_root(&u, SNAPSHOT_CAPACITY);
        assert_eq!(root, u[SNAPSHOT_DEPTH]);
        verify_inclusion(&leaf, &sibs, &bits, last, SNAPSHOT_CAPACITY, &root).unwrap();
        let prior = uniform_root(&u, last);
        verify_append(&leaf, &sibs, &bits, last, SNAPSHOT_CAPACITY, &prior, &root).unwrap();
        assert_eq!(
            verify_inclusion(&leaf, &sibs, &bits, last, SNAPSHOT_CAPACITY + 1, &root),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        assert_eq!(
            verify_append(
                &leaf,
                &sibs,
                &bits,
                last,
                SNAPSHOT_CAPACITY + 1,
                &prior,
                &root
            ),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        // The producer gate every leaf-slice function shares, at the boundary.
        assert_eq!(
            check_leaf_count(SNAPSHOT_CAPACITY as usize),
            Ok(SNAPSHOT_CAPACITY)
        );
        assert_eq!(
            check_leaf_count(SNAPSHOT_CAPACITY as usize + 1),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
    }

    #[test]
    fn high_indices_keep_their_padding_rule() {
        // Index 2^31 sits at the start of the right half: every sibling
        // below the top covers slots at or after a size of 2^31 + 1, so
        // each must be canonical empty padding, and only the top sibling
        // (the full left half) is free. A reader that computes sibling
        // ranges in 32-bit signed integers loses this rule exactly here.
        let leaf = [5u8; 32];
        let u = uniform_levels(leaf);
        let empty = empty_hashes();
        let index = 1u64 << 31;
        let size = index + 1;
        let mut sibs: Vec<Hash32> = empty[..SNAPSHOT_DEPTH - 1].to_vec();
        sibs.push(u[SNAPSHOT_DEPTH - 1]);
        let mut bits = vec![0u8; SNAPSHOT_DEPTH];
        bits[SNAPSHOT_DEPTH - 1] = 1;
        let root = fold(&leaf, &sibs, &bits);
        assert_eq!(root, uniform_root(&u, size));
        verify_inclusion(&leaf, &sibs, &bits, index, size, &root).unwrap();
        let mut hidden = sibs.clone();
        hidden[5] = u[5];
        let hidden_root = fold(&leaf, &hidden, &bits);
        assert_eq!(
            verify_inclusion(&leaf, &hidden, &bits, index, size, &hidden_root),
            Err(SnapshotTreeError::NonCanonicalPadding { level: 5, size })
        );
    }

    #[test]
    fn last_slot_of_a_full_tree_is_addressable() {
        // Index 2^32 - 1 sets every direction bit; check without building the tree.
        let bits = vec![1u8; SNAPSHOT_DEPTH];
        let sibs = vec![[0u8; 32]; SNAPSHOT_DEPTH];
        let leaf = [9u8; 32];
        let root = fold(&leaf, &sibs, &bits);
        verify_inclusion(
            &leaf,
            &sibs,
            &bits,
            SNAPSHOT_CAPACITY - 1,
            SNAPSHOT_CAPACITY,
            &root,
        )
        .unwrap();
    }
    fn consistency_case(
        ls: &[Hash32],
        m: usize,
        n: usize,
    ) -> (Hash32, Hash32, Vec<Hash32>, Hash32) {
        let prior_root = compute_root(&ls[..m]).unwrap();
        let root = compute_root(&ls[..n]).unwrap();
        let nodes = consistency_nodes(&ls[..n], m as u64).unwrap();
        let digest = consistency_digest("files", m as u64, &prior_root, n as u64, &root, &nodes);
        (prior_root, root, nodes, digest)
    }

    #[test]
    fn consistency_exhaustive_small_sizes() {
        let ls = leaves(64);
        for n in 0..=64usize {
            for m in 0..=n {
                let (prior_root, root, nodes, digest) = consistency_case(&ls, m, n);
                assert!(nodes.len() <= 40, "m={m} n={n} nodes={}", nodes.len());
                verify_consistency(
                    "files",
                    m as u64,
                    &prior_root,
                    n as u64,
                    &root,
                    &nodes,
                    &digest,
                )
                .unwrap_or_else(|e| panic!("m={m} n={n}: {e}"));
                // Frontier alone folds to the prior root (D2 persisted form).
                if m < n {
                    let frontier = frontier_cover(&ls[..m]).unwrap();
                    assert_eq!(&nodes[..frontier.len()], &frontier[..]);
                }
            }
        }
    }

    #[test]
    fn consistency_single_append_agrees_with_verify_append() {
        let ls = leaves(9);
        for n in 1..=9usize {
            let (prior_root, root, nodes, digest) = consistency_case(&ls, n - 1, n);
            verify_consistency(
                "files",
                (n - 1) as u64,
                &prior_root,
                n as u64,
                &root,
                &nodes,
                &digest,
            )
            .unwrap();
            let (_, sibs, bits) = compute_path(&ls[..n], (n - 1) as u64).unwrap();
            verify_append(
                &ls[n - 1],
                &sibs,
                &bits,
                (n - 1) as u64,
                n as u64,
                &prior_root,
                &root,
            )
            .unwrap();
        }
    }

    #[test]
    fn consistency_rejections_name_their_rule() {
        let ls = leaves(8);
        let (prior_root, root, nodes, digest) = consistency_case(&ls, 3, 8);
        let verify =
            |shard: &str, m: u64, pr: &Hash32, n: u64, r: &Hash32, ns: &[Hash32], d: &Hash32| {
                verify_consistency(shard, m, pr, n, r, ns, d)
            };
        // m > n, and size beyond capacity.
        assert_eq!(
            verify("files", 9, &prior_root, 8, &root, &nodes, &digest),
            Err(SnapshotTreeError::ConsistencySizeOrder { prior: 9, size: 8 })
        );
        assert_eq!(
            verify(
                "files",
                3,
                &prior_root,
                SNAPSHOT_CAPACITY + 1,
                &root,
                &nodes,
                &digest
            ),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        // Truncated and extended node lists.
        assert_eq!(
            verify(
                "files",
                3,
                &prior_root,
                8,
                &root,
                &nodes[..nodes.len() - 1],
                &digest
            ),
            Err(SnapshotTreeError::ConsistencyNodeCount {
                expected: nodes.len(),
                actual: nodes.len() - 1
            })
        );
        let mut extended = nodes.clone();
        extended.push([0u8; 32]);
        assert_eq!(
            verify("files", 3, &prior_root, 8, &root, &extended, &digest),
            Err(SnapshotTreeError::ConsistencyNodeCount {
                expected: nodes.len(),
                actual: nodes.len() + 1
            })
        );
        // Wrong shard / swapped roots: envelope digest refuses transplant.
        assert_eq!(
            verify("other", 3, &prior_root, 8, &root, &nodes, &digest),
            Err(SnapshotTreeError::ConsistencyDigestMismatch)
        );
        assert_eq!(
            verify("files", 3, &root, 8, &prior_root, &nodes, &digest),
            Err(SnapshotTreeError::ConsistencyDigestMismatch)
        );
        // Rewritten leaf inside [0, m): frontier no longer folds to prior root.
        let mut forked = ls.clone();
        forked[1] = [0xabu8; 32];
        let fork_nodes = consistency_nodes(&forked, 3).unwrap();
        let fork_digest = consistency_digest("files", 3, &prior_root, 8, &root, &fork_nodes);
        assert_eq!(
            verify("files", 3, &prior_root, 8, &root, &fork_nodes, &fork_digest),
            Err(SnapshotTreeError::PriorRootMismatch)
        );
        // Hidden leaf beyond n: a root folding from a leaf at slot 8 is not
        // the size-8 root, and the suffix cover cannot smuggle it in.
        let hidden_root = compute_root(&leaves(9)).unwrap();
        let hidden_digest = consistency_digest("files", 3, &prior_root, 8, &hidden_root, &nodes);
        assert_eq!(
            verify(
                "files",
                3,
                &prior_root,
                8,
                &hidden_root,
                &nodes,
                &hidden_digest
            ),
            Err(SnapshotTreeError::RootMismatch)
        );
        // m == n with different roots is equivocation, not consistency.
        let eq_digest = consistency_digest("files", 8, &root, 8, &prior_root, &[]);
        assert_eq!(
            verify("files", 8, &root, 8, &prior_root, &[], &eq_digest),
            Err(SnapshotTreeError::RootMismatch)
        );
        // Genesis: prior root must be the empty root.
        let (genesis_prior, genesis_root, genesis_nodes, genesis_digest) =
            consistency_case(&ls, 0, 8);
        assert_eq!(genesis_prior, empty_hashes()[SNAPSHOT_DEPTH]);
        verify(
            "files",
            0,
            &genesis_prior,
            8,
            &genesis_root,
            &genesis_nodes,
            &genesis_digest,
        )
        .unwrap();
        let bad_genesis_digest =
            consistency_digest("files", 0, &root, 8, &genesis_root, &genesis_nodes);
        assert_eq!(
            verify(
                "files",
                0,
                &root,
                8,
                &genesis_root,
                &genesis_nodes,
                &bad_genesis_digest
            ),
            Err(SnapshotTreeError::PriorRootMismatch)
        );
    }

    #[test]
    fn frontier_cover_at_capacity_boundary() {
        // A full tree is one aligned subtree: its frontier is the bare root.
        assert_eq!(
            cover_positions(0, SNAPSHOT_CAPACITY),
            vec![(0, SNAPSHOT_DEPTH)]
        );
        // A power-of-two size below capacity is likewise one subtree.
        let u = uniform_levels([3u8; 32]);
        assert_eq!(frontier_cover(&[[3u8; 32]; 64]).unwrap(), vec![u[6]]);
        // One short of capacity sets every bit of the size: one hash per level.
        let below = cover_positions(0, SNAPSHOT_CAPACITY - 1);
        assert_eq!(below.len(), SNAPSHOT_DEPTH);
        assert_eq!(SNAPSHOT_DEPTH * 32, 1024, "frontier storage bound");
    }

    #[test]
    fn consistency_at_capacity_boundary() {
        // Uniform leaves make every aligned subtree `u[h]`, so the proof
        // nodes and both roots of any (m, 2^32) pair cost O(depth) hashes.
        let leaf = [3u8; 32];
        let u = uniform_levels(leaf);
        let root = uniform_root(&u, SNAPSHOT_CAPACITY);
        for m in [
            0u64,
            1,
            (1 << 20) + 1,
            SNAPSHOT_CAPACITY / 2 - 1,
            SNAPSHOT_CAPACITY / 2 + 3,
            SNAPSHOT_CAPACITY - 1,
        ] {
            let prior_root = uniform_root(&u, m);
            let mut positions = cover_positions(0, m);
            positions.extend(cover_positions(m, SNAPSHOT_CAPACITY));
            let nodes: Vec<Hash32> = positions.iter().map(|&(_, h)| u[h]).collect();
            assert!(
                nodes.len() <= 2 * SNAPSHOT_DEPTH,
                "m={m} nodes={}",
                nodes.len()
            );
            let digest =
                consistency_digest("files", m, &prior_root, SNAPSHOT_CAPACITY, &root, &nodes);
            verify_consistency(
                "files",
                m,
                &prior_root,
                SNAPSHOT_CAPACITY,
                &root,
                &nodes,
                &digest,
            )
            .unwrap();
        }
    }

    #[test]
    fn consistency_proofs_stay_within_twice_the_depth() {
        // The widest proofs: a one-leaf prior against a size one short of
        // capacity, and a prior with every low bit set.
        for (m, n) in [
            (1u64, SNAPSHOT_CAPACITY - 1),
            ((1 << 31) - 1, SNAPSHOT_CAPACITY - 1),
            (SNAPSHOT_CAPACITY - 1, SNAPSHOT_CAPACITY),
        ] {
            let count = cover_positions(0, m).len() + cover_positions(m, n).len();
            assert!(count <= 2 * SNAPSHOT_DEPTH, "m={m} n={n} count={count}");
        }
        assert_eq!(
            cover_positions(0, 1).len() + cover_positions(1, SNAPSHOT_CAPACITY - 1).len(),
            2 * SNAPSHOT_DEPTH - 1
        );
    }
}
