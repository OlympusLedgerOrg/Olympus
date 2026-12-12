// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Consistency-proof generation/verification cost measurement
//! (Phase 3 PR-2, plan §4.2/§9).
//!
//! Measures, at 10k/100k/1M leaves, the two anchor shapes serving must
//! handle: genesis (`0 -> n`, served from the persisted frontier — no
//! suffix hashing) and a mid-tree anchor with a large jump
//! (`n/2 -> n`, suffix cover computed from the suffix leaves, the
//! O(n - m) worst case). Generation here mirrors the serving path:
//! persisted frontier of `m` plus suffix cover of `[m, n)` assembled
//! from aligned blocks via `frontier_cover`, then self-verified.
//! Leaf generation and root computation are outside the timed spans.
//!
//! Run: `cargo run --release -p olympus-crypto --features snapshot-tree --example consistency_cost`

use std::time::Instant;

use olympus_crypto::snapshot_tree::{
    compute_root, consistency_digest, empty_hashes, frontier_cover, verify_consistency, Hash32,
    SNAPSHOT_DEPTH,
};

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| *blake3::hash(format!("consistency-cost-leaf-{i}").as_bytes()).as_bytes())
        .collect()
}

/// Suffix cover of `[prior, size)` from the suffix leaves, mirroring
/// `anchoring::consistency_serving::suffix_cover` in the desktop crate.
fn suffix_cover(suffix: &[Hash32], prior: u64, size: u64) -> Vec<Hash32> {
    assert_eq!(suffix.len() as u64, size - prior);
    let mut nodes = Vec::new();
    let mut start = prior;
    while start < size {
        let remaining = size - start;
        let align = if start == 0 {
            1 << 20
        } else {
            start & start.wrapping_neg()
        };
        let fits = 1u64 << (63 - remaining.leading_zeros());
        let block = align.min(fits);
        let offset = (start - prior) as usize;
        let cover = frontier_cover(&suffix[offset..offset + block as usize]).unwrap();
        assert_eq!(cover.len(), 1);
        nodes.push(cover[0]);
        start += block;
    }
    nodes
}

fn measure(shard: &str, all: &[Hash32], prior: usize, label: &str) {
    let size = all.len();
    let root = compute_root(all).unwrap();
    let prior_root = if prior == 0 {
        empty_hashes()[SNAPSHOT_DEPTH]
    } else {
        compute_root(&all[..prior]).unwrap()
    };
    // Persisted frontier, read before the timed span in production.
    let frontier = if prior == 0 {
        frontier_cover(all).unwrap()
    } else {
        frontier_cover(&all[..prior]).unwrap()
    };

    let t = Instant::now();
    let nodes: Vec<Hash32> = if prior == 0 {
        frontier.clone()
    } else {
        let mut nodes = frontier.clone();
        nodes.extend(suffix_cover(&all[prior..], prior as u64, size as u64));
        nodes
    };
    let digest = consistency_digest(shard, prior as u64, &prior_root, size as u64, &root, &nodes);
    let gen = t.elapsed();

    let t = Instant::now();
    verify_consistency(
        shard,
        prior as u64,
        &prior_root,
        size as u64,
        &root,
        &nodes,
        &digest,
    )
    .unwrap();
    let verify = t.elapsed();

    println!(
        "size={size:>8} prior={prior:>8} ({label:<7}) nodes={:>2} \
         proof_bytes={:>4} generate={:>9.3?} verify={:>9.3?}",
        nodes.len(),
        nodes.len() * 32,
        gen,
        verify,
    );
}

fn main() {
    for size in [10_000usize, 100_000, 1_000_000] {
        let all = leaves(size);
        measure("cost-shard", &all, 0, "genesis");
        measure("cost-shard", &all, size / 2, "mid");
        // Unaligned mid anchor: suffix decomposition has more blocks.
        measure("cost-shard", &all, size / 3, "mid-1/3");
    }
}
