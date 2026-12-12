// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4: the depth-20 ledger snapshot tree over BLAKE3.
//!
//! This replaces the depth-20 Poseidon append tree in `zk::snapshot` and
//! [`crate::ledger_snapshot`]. Nothing produces or consumes it yet: this module
//! only pins the byte layout and the fold/verify rules so every reader can be
//! checked against one set of vectors before the producer switches.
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
//! subtrees. A path is 20 siblings plus 20 direction bits in leaf-to-root
//! order; bit `d` is bit `d` of the index (`1` = this node is the right child).
//!
//! Security note (ADR-0048 *Acceptance scope*): every claim that rests on a
//! 256-bit BLAKE3 collision carries the ~85-bit generic quantum collision bound.

use crate::length_prefixed;

/// Height of the snapshot tree. Capacity is `2^20` = 1,048,576 records.
pub const SNAPSHOT_DEPTH: usize = 20;

/// Largest legal tree size (`2^20`).
pub const SNAPSHOT_CAPACITY: u64 = 1 << SNAPSHOT_DEPTH;

/// Leaf domain: binds a record's `content_hash` to its `original_root`.
pub const SNAP_LEAF_DOMAIN: &[u8] = b"OLY:SNAP:LEAF:V1";
/// Internal-node domain.
pub const SNAP_NODE_DOMAIN: &[u8] = b"OLY:SNAP:NODE:V1";
/// Empty-slot domain (the value of `empty[0]`).
pub const SNAP_EMPTY_DOMAIN: &[u8] = b"OLY:SNAP:EMPTY:V1";
/// Root-statement domain: the checkpoint's signed statement over the root.
pub const SNAP_ROOT_DOMAIN_V3: &[u8] = b"OLY:SNAP:ROOT:V3";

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
/// `index`, `size <= 2^20`, `index < size`, and the fold equals `root`.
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
    Ok(())
}

/// Verify that appending `leaf` to the size-`size - 1` tree with root
/// `prior_root` yields the size-`size` tree with root `new_root`.
///
/// The path must address `index == size - 1`. Folding it with `empty[0]` must
/// give `prior_root` and folding it with `leaf` must give `new_root`: the same
/// siblings serve both roots because every slot right of the appended one is
/// empty in both trees.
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
    Ok(())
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
    let size = leaves.len() as u64;
    if size > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(size));
    }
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

fn build(
    leaves: &[Hash32],
    want: Option<u64>,
) -> Result<(Hash32, Option<Vec<Hash32>>), SnapshotTreeError> {
    if leaves.len() as u64 > SNAPSHOT_CAPACITY {
        return Err(SnapshotTreeError::SizeTooLarge(leaves.len() as u64));
    }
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

    /// Independent full-tree reference: materialise all 2^20 slots once per
    /// level without the sparse shortcut. Slow, so used on one size only.
    fn naive_root(leaves: &[Hash32]) -> Hash32 {
        let empty0 = empty_hashes()[0];
        let mut level: Vec<Hash32> = (0..SNAPSHOT_CAPACITY as usize)
            .map(|i| leaves.get(i).copied().unwrap_or(empty0))
            .collect();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| node_hash(&p[0], &p[1])).collect();
        }
        level[0]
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
        let ls = leaves(5);
        assert_eq!(compute_root(&ls).unwrap(), naive_root(&ls));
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
                bits: 20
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
    fn full_capacity_is_the_largest_buildable_tree() {
        let mut ls = vec![[3u8; 32]; SNAPSHOT_CAPACITY as usize];
        let last = SNAPSHOT_CAPACITY - 1;
        let (root, sibs, bits) = compute_path(&ls, last).unwrap();
        verify_inclusion(&ls[0], &sibs, &bits, last, SNAPSHOT_CAPACITY, &root).unwrap();
        let prior = compute_root(&ls[..ls.len() - 1]).unwrap();
        verify_append(&ls[0], &sibs, &bits, last, SNAPSHOT_CAPACITY, &prior, &root).unwrap();
        ls.push([3u8; 32]);
        assert_eq!(
            compute_root(&ls),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        assert_eq!(
            compute_path(&ls, 0),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
        assert_eq!(
            verify_append(
                &ls[0],
                &sibs,
                &bits,
                last,
                SNAPSHOT_CAPACITY + 1,
                &prior,
                &root
            ),
            Err(SnapshotTreeError::SizeTooLarge(SNAPSHOT_CAPACITY + 1))
        );
    }

    #[test]
    fn last_slot_of_a_full_tree_is_addressable() {
        // Index 2^20 - 1 sets every direction bit; check without building 1M leaves.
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
}
