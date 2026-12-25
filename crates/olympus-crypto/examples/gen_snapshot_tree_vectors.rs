// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/snapshot_tree_vectors.json`, the shared
//! fixture for the ADR-0048 step 4 BLAKE3 snapshot tree
//! (`olympus_crypto::snapshot_tree`).
//!
//! Run: `cargo run -p olympus-crypto --example gen_snapshot_tree_vectors --features snapshot-tree`
//!
//! Every reader (the Rust, JavaScript and Python verifiers, and the in-app
//! TypeScript verifier) must reproduce each hash here and reject each negative
//! case with the same `expect_error` code. Each case is run through the
//! production functions before it is written, and the generator panics if a
//! positive fails or a negative is rejected for any other reason, so the file
//! never records a verdict the crate does not give.
//!
//! Determinism: every input derives from a fixed label, so two runs write an
//! identical file.

use std::fs;
use std::path::PathBuf;

use olympus_crypto::snapshot_tree::{
    compute_path, compute_root, consistency_digest, consistency_nodes, empty_hashes, leaf_hash,
    node_hash, root_statement, verify_append, verify_consistency, verify_inclusion, Hash32,
    SNAPSHOT_CAPACITY, SNAPSHOT_DEPTH, SNAP_CONSISTENCY_DOMAIN_V1, SNAP_EMPTY_DOMAIN,
    SNAP_LEAF_DOMAIN, SNAP_NODE_DOMAIN, SNAP_ROOT_DOMAIN_V3,
};
use serde_json::{json, Value};

fn h(label: &str) -> Hash32 {
    *blake3::hash(label.as_bytes()).as_bytes()
}

fn hx(b: &Hash32) -> String {
    hex::encode(b)
}

fn record(i: usize) -> (Hash32, Hash32) {
    (h(&format!("content-{i}")), h(&format!("original-{i}")))
}

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| {
            let (c, o) = record(i);
            leaf_hash(&c, &o)
        })
        .collect()
}

struct Case {
    note: &'static str,
    leaf: Hash32,
    siblings: Vec<Hash32>,
    bits: Vec<u8>,
    index: u64,
    size: u64,
    root: Hash32,
    prior_root: Option<Hash32>,
    expect_error: Option<&'static str>,
}

impl Case {
    fn check_and_emit(&self) -> Value {
        let got = match self.prior_root {
            None => verify_inclusion(
                &self.leaf,
                &self.siblings,
                &self.bits,
                self.index,
                self.size,
                &self.root,
            ),
            Some(prior) => verify_append(
                &self.leaf,
                &self.siblings,
                &self.bits,
                self.index,
                self.size,
                &prior,
                &self.root,
            ),
        };
        match (self.expect_error, &got) {
            (None, Ok(())) => {}
            (Some(code), Err(e)) if e.code() == code => {}
            _ => panic!(
                "case {:?}: expected {:?}, got {got:?}",
                self.note, self.expect_error
            ),
        }
        let mut v = json!({
            "note": self.note,
            "leaf": hx(&self.leaf),
            "siblings": self.siblings.iter().map(hx).collect::<Vec<_>>(),
            "bits": self.bits,
            "index": self.index,
            "size": self.size,
            "root": hx(&self.root),
            "expect_valid": self.expect_error.is_none(),
            "expect_error": self.expect_error,
        });
        if let Some(prior) = self.prior_root {
            v["prior_root"] = json!(hx(&prior));
        }
        v
    }
}

struct ConsistencyCase {
    note: &'static str,
    shard_id: &'static str,
    prior_size: u64,
    prior_root: Hash32,
    size: u64,
    root: Hash32,
    nodes: Vec<Hash32>,
    digest: Hash32,
    expect_error: Option<&'static str>,
}

impl ConsistencyCase {
    fn check_and_emit(&self) -> Value {
        let got = verify_consistency(
            self.shard_id,
            self.prior_size,
            &self.prior_root,
            self.size,
            &self.root,
            &self.nodes,
            &self.digest,
        );
        match (self.expect_error, &got) {
            (None, Ok(())) => {}
            (Some(code), Err(e)) if e.code() == code => {}
            _ => panic!(
                "case {:?}: expected {:?}, got {got:?}",
                self.note, self.expect_error
            ),
        }
        json!({
            "note": self.note,
            "shard_id": self.shard_id,
            "prior_size": self.prior_size,
            "prior_root": hx(&self.prior_root),
            "size": self.size,
            "root": hx(&self.root),
            "nodes": self.nodes.iter().map(hx).collect::<Vec<_>>(),
            "digest": hx(&self.digest),
            "expect_valid": self.expect_error.is_none(),
            "expect_error": self.expect_error,
        })
    }
}

/// A consistency case over `ls[..size]` extending `ls[..prior_size]`,
/// with the envelope digest computed over the presented fields.
fn consistency_case(
    note: &'static str,
    ls: &[Hash32],
    prior_size: usize,
    size: usize,
    expect_error: Option<&'static str>,
) -> ConsistencyCase {
    let prior_root = compute_root(&ls[..prior_size]).unwrap();
    let root = compute_root(&ls[..size]).unwrap();
    let nodes = consistency_nodes(&ls[..size], prior_size as u64).unwrap();
    let digest = consistency_digest(
        "files",
        prior_size as u64,
        &prior_root,
        size as u64,
        &root,
        &nodes,
    );
    ConsistencyCase {
        note,
        shard_id: "files",
        prior_size: prior_size as u64,
        prior_root,
        size: size as u64,
        root,
        nodes,
        digest,
        expect_error,
    }
}

fn fold_path(leaf: &Hash32, siblings: &[Hash32], bits: &[u8]) -> Hash32 {
    siblings.iter().zip(bits).fold(*leaf, |acc, (sib, &bit)| {
        if bit == 0 {
            node_hash(&acc, sib)
        } else {
            node_hash(sib, &acc)
        }
    })
}

/// `u[h]` is the hash of a full aligned height-`h` subtree whose every slot
/// holds `leaf`: the stand-in for trees too large to build.
fn uniform_levels(leaf: Hash32) -> Vec<Hash32> {
    let mut u = vec![leaf];
    for d in 0..SNAPSHOT_DEPTH {
        u.push(node_hash(&u[d], &u[d]));
    }
    u
}

/// Root of the size-`size` tree of uniform leaves, top-down: only the
/// subtree straddling `size` is split at each level.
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

/// Minimal aligned cover of `[start, end)` as subtree heights, left to right.
fn cover_heights(start: u64, end: u64) -> Vec<usize> {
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
        out.push(height);
        pos += 1u64 << height;
    }
    out
}

/// A consistency case over uniform trees of sizes `m` and `n`.
fn uniform_consistency_case(
    note: &'static str,
    u: &[Hash32],
    m: u64,
    n: u64,
    expect_error: Option<&'static str>,
) -> ConsistencyCase {
    let prior_root = uniform_root(u, m);
    let root = uniform_root(u, n);
    let mut heights = cover_heights(0, m);
    heights.extend(cover_heights(m, n));
    let nodes: Vec<Hash32> = heights.iter().map(|&h| u[h]).collect();
    let digest = consistency_digest("files", m, &prior_root, n, &root, &nodes);
    ConsistencyCase {
        note,
        shard_id: "files",
        prior_size: m,
        prior_root,
        size: n,
        root,
        nodes,
        digest,
        expect_error,
    }
}

fn main() {
    let empty = empty_hashes();

    let leaf_cases: Vec<Value> = (0..3)
        .map(|i| {
            let (c, o) = record(i);
            json!({ "content_hash": hx(&c), "original_root": hx(&o), "leaf": hx(&leaf_hash(&c, &o)) })
        })
        .collect();

    let (l, r) = (h("left"), h("right"));
    let node_cases =
        vec![json!({ "left": hx(&l), "right": hx(&r), "node": hx(&node_hash(&l, &r)) })];

    let statement_cases: Vec<Value> = [
        ("files", h("root-a"), 1u64, 1_765_000_000u64),
        ("files", h("root-a"), 2, 1_765_000_000),
        ("records", h("root-a"), 1, 1_765_000_000),
        ("files", h("root-a"), 1, 1_765_000_001),
        ("", empty[SNAPSHOT_DEPTH], 0, 0),
    ]
    .iter()
    .map(|(shard, root, size, at)| {
        json!({
            "shard_id": shard, "snapshot_root": hx(root), "size": size,
            "signed_at_unix": at, "statement": hx(&root_statement(shard, root, *size, *at)),
        })
    })
    .collect();

    // Full trees: every path of every size from 1 to 9 (covers odd tails and a
    // power-of-two boundary), plus the empty tree.
    let mut trees =
        vec![json!({ "size": 0, "root": hx(&compute_root(&[]).unwrap()), "paths": [] })];
    for n in 1..=9usize {
        let ls = leaves(n);
        let root = compute_root(&ls).unwrap();
        let paths: Vec<Value> = (0..n)
            .map(|i| {
                let (r, sibs, bits) = compute_path(&ls, i as u64).unwrap();
                assert_eq!(r, root);
                verify_inclusion(&ls[i], &sibs, &bits, i as u64, n as u64, &root).unwrap();
                let (c, o) = record(i);
                json!({
                    "index": i, "content_hash": hx(&c), "original_root": hx(&o),
                    "leaf": hx(&ls[i]), "siblings": sibs.iter().map(hx).collect::<Vec<_>>(),
                    "bits": bits,
                })
            })
            .collect();
        trees.push(json!({ "size": n, "root": hx(&root), "paths": paths }));
    }

    // Inclusion cases on the size-5 tree, index 3.
    let ls = leaves(5);
    let (root5, sibs, bits) = compute_path(&ls, 3).unwrap();
    let base = |note| Case {
        note,
        leaf: ls[3],
        siblings: sibs.clone(),
        bits: bits.clone(),
        index: 3,
        size: 5,
        root: root5,
        prior_root: None,
        expect_error: None,
    };
    let mut inclusion = vec![base("valid: index 3 of 5")];
    inclusion.push(Case {
        siblings: sibs[..19].to_vec(),
        expect_error: Some("path_length"),
        ..base("19 siblings")
    });
    inclusion.push(Case {
        bits: bits[..19].to_vec(),
        expect_error: Some("path_length"),
        ..base("19 direction bits")
    });
    let mut b2 = bits.clone();
    b2[7] = 2;
    inclusion.push(Case {
        bits: b2,
        expect_error: Some("invalid_direction_bit"),
        ..base("direction bit 2 at level 7")
    });
    inclusion.push(Case {
        index: 2,
        expect_error: Some("index_mismatch"),
        ..base("claimed index 2, bits say 3")
    });
    inclusion.push(Case {
        size: 3,
        expect_error: Some("index_out_of_range"),
        ..base("index 3 in a size-3 tree")
    });
    inclusion.push(Case {
        size: SNAPSHOT_CAPACITY + 1,
        expect_error: Some("size_too_large"),
        ..base("size 2^32 + 1")
    });
    inclusion.push(Case {
        leaf: ls[2],
        expect_error: Some("root_mismatch"),
        ..base("another record's leaf")
    });
    let mut s2 = sibs.clone();
    s2[0][31] ^= 1;
    inclusion.push(Case {
        siblings: s2,
        expect_error: Some("root_mismatch"),
        ..base("level-0 sibling bit flipped")
    });
    let mut s3 = sibs.clone();
    s3[19][0] ^= 0x80;
    inclusion.push(Case {
        siblings: s3,
        expect_error: Some("non_canonical_padding"),
        ..base("level-19 sibling bit flipped")
    });
    // The top sibling's range starts at 2^31: a reader that derives sibling
    // ranges with 32-bit signed shifts sees a negative start there and
    // skips the padding rule, answering root_mismatch instead.
    let mut s4 = sibs.clone();
    s4[SNAPSHOT_DEPTH - 1][0] ^= 0x80;
    inclusion.push(Case {
        siblings: s4,
        expect_error: Some("non_canonical_padding"),
        ..base("level-31 sibling bit flipped")
    });
    // Hidden leaf: a six-leaf tree presented as size 5 at index 4. The
    // level-0 sibling is the hidden slot 5, and the root really folds
    // from it; only canonical-padding enforcement refuses the witness.
    let ls6 = leaves(6);
    let (hidden_root, hidden_sibs, hidden_bits) = compute_path(&ls6, 4).unwrap();
    inclusion.push(Case {
        note: "hidden leaf at slot 5 presented as size 5",
        leaf: ls6[4],
        siblings: hidden_sibs.clone(),
        bits: hidden_bits.clone(),
        index: 4,
        size: 5,
        root: hidden_root,
        prior_root: None,
        expect_error: Some("non_canonical_padding"),
    });
    let mut wrong_root = root5;
    wrong_root[0] ^= 1;
    inclusion.push(Case {
        root: wrong_root,
        expect_error: Some("root_mismatch"),
        ..base("signed root bit flipped")
    });
    let swapped = leaf_hash(&record(3).1, &record(3).0);
    inclusion.push(Case {
        leaf: swapped,
        expect_error: Some("root_mismatch"),
        ..base("leaf fields swapped")
    });
    // The last slot of a full tree (every direction bit set) is addressable.
    let full_bits = vec![1u8; SNAPSHOT_DEPTH];
    let full_sibs: Vec<Hash32> = (0..SNAPSHOT_DEPTH)
        .map(|d| h(&format!("full-sib-{d}")))
        .collect();
    let full_leaf = h("full-leaf");
    let full_root = full_sibs
        .iter()
        .fold(full_leaf, |acc, s| node_hash(s, &acc));
    inclusion.push(Case {
        note: "valid: last slot of a full tree",
        leaf: full_leaf,
        siblings: full_sibs,
        bits: full_bits,
        index: SNAPSHOT_CAPACITY - 1,
        size: SNAPSHOT_CAPACITY,
        root: full_root,
        prior_root: None,
        expect_error: None,
    });

    // High indices (ADR-0050): slot 2^31 of a size-(2^31 + 1) tree, built
    // from uniform subtree hashes since the tree itself is too large to
    // build. Every sibling below the top covers slots past the size and
    // must be canonical padding; the top sibling is the full left half.
    let high_leaf = h("high-leaf");
    let high_u = uniform_levels(high_leaf);
    let high_index = 1u64 << 31;
    let mut high_sibs: Vec<Hash32> = empty[..SNAPSHOT_DEPTH - 1].to_vec();
    high_sibs.push(high_u[SNAPSHOT_DEPTH - 1]);
    let mut high_bits = vec![0u8; SNAPSHOT_DEPTH];
    high_bits[SNAPSHOT_DEPTH - 1] = 1;
    let high_root = fold_path(&high_leaf, &high_sibs, &high_bits);
    assert_eq!(high_root, uniform_root(&high_u, high_index + 1));
    let high = |note| Case {
        note,
        leaf: high_leaf,
        siblings: high_sibs.clone(),
        bits: high_bits.clone(),
        index: high_index,
        size: high_index + 1,
        root: high_root,
        prior_root: None,
        expect_error: None,
    };
    inclusion.push(high("valid: index 2^31 of 2^31 + 1"));
    let mut hidden_high = high_sibs.clone();
    hidden_high[5] = high_u[5];
    inclusion.push(Case {
        root: fold_path(&high_leaf, &hidden_high, &high_bits),
        siblings: hidden_high,
        expect_error: Some("non_canonical_padding"),
        ..high("index 2^31: level-5 padding replaced by occupied slots")
    });

    // Empty-slot value at an occupied position (deep audit C1-P3-2). Five
    // slots whose last holds empty[0]: the root equals the size-4 root, so
    // without the rule one root verifies at two sizes.
    let mut padded5 = ls[..4].to_vec();
    padded5.push(empty[0]);
    let (padded_root, padded_sibs, padded_bits) = compute_path(&padded5, 4).unwrap();
    assert_eq!(padded_root, compute_root(&ls[..4]).unwrap());
    inclusion.push(Case {
        note: "empty leaf at index 4 of 5 (the root is the size-4 root)",
        leaf: empty[0],
        siblings: padded_sibs.clone(),
        bits: padded_bits.clone(),
        index: 4,
        size: 5,
        root: padded_root,
        prior_root: None,
        expect_error: Some("empty_leaf"),
    });
    let (_, crossing_sibs, crossing_bits) = compute_path(&padded5, 3).unwrap();
    inclusion.push(Case {
        note: "index 3 of 5 whose height-2 sibling covers an empty slot 4",
        leaf: ls[3],
        siblings: crossing_sibs,
        bits: crossing_bits,
        index: 3,
        size: 5,
        root: padded_root,
        prior_root: None,
        expect_error: Some("empty_occupied_node"),
    });

    // Append cases: 4 -> 5.
    let prior4 = compute_root(&ls[..4]).unwrap();
    let (root5b, asibs, abits) = compute_path(&ls, 4).unwrap();
    let abase = |note| Case {
        note,
        leaf: ls[4],
        siblings: asibs.clone(),
        bits: abits.clone(),
        index: 4,
        size: 5,
        root: root5b,
        prior_root: Some(prior4),
        expect_error: None,
    };
    let (_, sibs3, bits3) = compute_path(&ls, 3).unwrap();
    let first = leaves(1);
    let (root1, sibs0, bits0) = compute_path(&first, 0).unwrap();
    let mut append = vec![
        abase("valid: append index 4, size 4 -> 5"),
        Case {
            leaf: first[0],
            siblings: sibs0,
            bits: bits0,
            index: 0,
            size: 1,
            root: root1,
            prior_root: Some(empty[SNAPSHOT_DEPTH]),
            ..abase("valid: first append, empty tree -> size 1")
        },
        Case {
            leaf: ls[3],
            siblings: sibs3,
            bits: bits3,
            index: 3,
            expect_error: Some("not_append_position"),
            ..abase("inclusion path for index 3 presented as the size-5 append")
        },
        Case {
            prior_root: Some(compute_root(&ls[..3]).unwrap()),
            expect_error: Some("prior_root_mismatch"),
            ..abase("prior root from size 3")
        },
        Case {
            leaf: ls[0],
            expect_error: Some("root_mismatch"),
            ..abase("different appended leaf")
        },
        Case {
            size: 0,
            expect_error: Some("not_append_position"),
            ..abase("size 0 cannot be an append")
        },
        // The 2^31 -> 2^31 + 1 append over the high-index path above.
        Case {
            note: "valid: append index 2^31, size 2^31 -> 2^31 + 1",
            leaf: high_leaf,
            siblings: high_sibs.clone(),
            bits: high_bits.clone(),
            index: high_index,
            size: high_index + 1,
            root: high_root,
            prior_root: Some(uniform_root(&high_u, high_index)),
            expect_error: None,
        },
        // Hidden-leaf append witness: prior/new roots are the exact folds
        // of the six-leaf path, presented as the size 4 -> 5 append.
        Case {
            note: "hidden leaf at slot 5 in append witness",
            leaf: ls6[4],
            siblings: hidden_sibs.clone(),
            bits: hidden_bits.clone(),
            index: 4,
            size: 5,
            root: hidden_root,
            prior_root: Some(hidden_sibs.iter().zip(&hidden_bits).fold(
                empty[0],
                |acc, (sib, &bit)| {
                    if bit == 0 {
                        node_hash(&acc, sib)
                    } else {
                        node_hash(sib, &acc)
                    }
                },
            )),
            expect_error: Some("non_canonical_padding"),
        },
    ];

    append.push(Case {
        note: "append of the empty leaf: 4 -> 5 with an unchanged root",
        leaf: empty[0],
        siblings: padded_sibs.clone(),
        bits: padded_bits.clone(),
        index: 4,
        size: 5,
        root: padded_root,
        prior_root: Some(padded_root),
        expect_error: Some("empty_leaf"),
    });
    let empty_first = vec![empty[0], ls[1]];
    let (empty_first_root, empty_first_sibs, empty_first_bits) =
        compute_path(&empty_first, 1).unwrap();
    append.push(Case {
        note: "append 1 -> 2 over an empty slot-0 leaf",
        leaf: ls[1],
        siblings: empty_first_sibs,
        bits: empty_first_bits,
        index: 1,
        size: 2,
        root: empty_first_root,
        prior_root: Some(empty[SNAPSHOT_DEPTH]),
        expect_error: Some("empty_occupied_node"),
    });

    // Consistency-proof cases (Phase 2 core): frontier+suffix covers with
    // the OLY:SNAP:CONSISTENCY:V1 envelope digest.
    let ls8 = leaves(8);
    let mut consistency = vec![
        consistency_case("valid: genesis 0 -> 8", &ls8, 0, 8, None),
        consistency_case("valid: 3 -> 8", &ls8, 3, 8, None),
        consistency_case("valid: single append 7 -> 8", &ls8, 7, 8, None),
        consistency_case("valid: equal sizes 8 -> 8 empty proof", &ls8, 8, 8, None),
    ];
    {
        // Prior size past size.
        let mut c = consistency_case(
            "prior size exceeds size",
            &ls8,
            3,
            8,
            Some("consistency_size_order"),
        );
        c.prior_size = 9;
        consistency.push(c);
        // Size past capacity.
        let mut c = consistency_case("size exceeds capacity", &ls8, 3, 8, Some("size_too_large"));
        c.size = SNAPSHOT_CAPACITY + 1;
        consistency.push(c);
        // Truncated / extended node lists.
        let mut c = consistency_case(
            "truncated node list",
            &ls8,
            3,
            8,
            Some("consistency_node_count"),
        );
        c.nodes.pop();
        consistency.push(c);
        let mut c = consistency_case(
            "extended node list",
            &ls8,
            3,
            8,
            Some("consistency_node_count"),
        );
        c.nodes.push([0u8; 32]);
        consistency.push(c);
        // Envelope transplanted to another shard.
        let mut c = consistency_case(
            "wrong shard envelope",
            &ls8,
            3,
            8,
            Some("consistency_digest_mismatch"),
        );
        c.shard_id = "other";
        consistency.push(c);
        // Rewritten leaf inside [0, prior_size): frontier folds elsewhere.
        let mut forked = ls8.clone();
        forked[1] = h("forked-leaf");
        let mut c = consistency_case(
            "rewritten prior leaf",
            &ls8,
            3,
            8,
            Some("prior_root_mismatch"),
        );
        c.nodes = consistency_nodes(&forked, 3).unwrap();
        c.digest = consistency_digest("files", 3, &c.prior_root, 8, &c.root, &c.nodes);
        consistency.push(c);
        // Hidden leaf beyond size: root of the 9-leaf tree at size 8.
        let mut c = consistency_case("hidden leaf beyond size", &ls8, 3, 8, Some("root_mismatch"));
        c.root = compute_root(&leaves(9)).unwrap();
        c.digest = consistency_digest("files", 3, &c.prior_root, 8, &c.root, &c.nodes);
        consistency.push(c);
        // Equal sizes, different roots: equivocation, not consistency.
        let mut c = consistency_case(
            "equal sizes different roots",
            &ls8,
            8,
            8,
            Some("root_mismatch"),
        );
        c.root = compute_root(&ls8[..7]).unwrap();
        c.digest = consistency_digest("files", 8, &c.prior_root, 8, &c.root, &c.nodes);
        consistency.push(c);
        // Size 0 to 0 with matching but non-empty roots: the empty proof
        // never folds, so the size-0 root must equal the canonical empty root.
        let mut c = consistency_case(
            "size 0 to 0 with a non-empty prior root",
            &ls8,
            0,
            0,
            Some("prior_root_mismatch"),
        );
        c.prior_root = [0u8; 32];
        c.root = [0u8; 32];
        c.digest = consistency_digest("files", 0, &c.prior_root, 0, &c.root, &c.nodes);
        consistency.push(c);
        // Extension by empty leaves (deep audit C1-P3-2): the root does not
        // change, and the suffix node is the empty subtree at its height.
        let mut padded8 = ls8[..7].to_vec();
        padded8.push(empty[0]);
        consistency.push(consistency_case(
            "single append of the empty leaf 7 -> 8, unchanged root",
            &padded8,
            7,
            8,
            Some("empty_occupied_node"),
        ));
        let mut padded8 = ls8[..6].to_vec();
        padded8.extend([empty[0], empty[0]]);
        consistency.push(consistency_case(
            "two empty leaves 6 -> 8, unchanged root",
            &padded8,
            6,
            8,
            Some("empty_occupied_node"),
        ));
    }
    // Large sizes (ADR-0050), built from uniform subtree hashes. Covers that
    // start at or past 2^31 are where 32-bit signed bit tricks go wrong.
    {
        let u = uniform_levels(h("uniform-leaf"));
        for (note, m, n) in [
            (
                "valid: uniform 2^31 + 3 -> 2^32 - 1",
                (1u64 << 31) + 3,
                SNAPSHOT_CAPACITY - 1,
            ),
            (
                "valid: uniform 1 -> 2^32 (widest suffix)",
                1,
                SNAPSHOT_CAPACITY,
            ),
            (
                "valid: uniform 2^31 - 1 -> 2^32 - 1 (widest frontier)",
                (1u64 << 31) - 1,
                SNAPSHOT_CAPACITY - 1,
            ),
        ] {
            consistency.push(uniform_consistency_case(note, &u, m, n, None));
        }
        let mut c = uniform_consistency_case(
            "uniform 2^31 + 3 -> 2^32 - 1, last node dropped",
            &u,
            (1u64 << 31) + 3,
            SNAPSHOT_CAPACITY - 1,
            Some("consistency_node_count"),
        );
        c.nodes.pop();
        c.digest = consistency_digest(
            "files",
            c.prior_size,
            &c.prior_root,
            c.size,
            &c.root,
            &c.nodes,
        );
        consistency.push(c);
        let mut c = uniform_consistency_case(
            "uniform 2^31 + 3 -> 2^32 - 1, suffix node from another tree",
            &u,
            (1u64 << 31) + 3,
            SNAPSHOT_CAPACITY - 1,
            Some("root_mismatch"),
        );
        let last = c.nodes.len() - 1;
        c.nodes[last] = h("not-a-subtree");
        c.digest = consistency_digest(
            "files",
            c.prior_size,
            &c.prior_root,
            c.size,
            &c.root,
            &c.nodes,
        );
        consistency.push(c);
    }

    let fixture = json!({
        "description": "ADR-0048 step 4 BLAKE3 snapshot tree. Reproduce every hash; verify each inclusion case with olympus_crypto::snapshot_tree::verify_inclusion and each append case with verify_append, checking in the order path length, direction bits, index, size, canonical padding, root, then no empty value at an occupied position (the leaf, then siblings whose range starts below size); and each consistency case checking, after both folds, that no node equals the empty subtree hash at its height. A negative must fail with exactly its expect_error code.",
        "generator": "cargo run -p olympus-crypto --example gen_snapshot_tree_vectors --features snapshot-tree",
        "depth": SNAPSHOT_DEPTH,
        "capacity": SNAPSHOT_CAPACITY,
        "domains": {
            "leaf": String::from_utf8_lossy(SNAP_LEAF_DOMAIN),
            "node": String::from_utf8_lossy(SNAP_NODE_DOMAIN),
            "empty": String::from_utf8_lossy(SNAP_EMPTY_DOMAIN),
            "root_statement": String::from_utf8_lossy(SNAP_ROOT_DOMAIN_V3),
            "consistency": String::from_utf8_lossy(SNAP_CONSISTENCY_DOMAIN_V1),
        },
        "empty_hashes": empty.iter().map(hx).collect::<Vec<_>>(),
        "leaf_cases": leaf_cases,
        "node_cases": node_cases,
        "root_statement_cases": statement_cases,
        "trees": trees,
        "inclusion_cases": inclusion.iter().map(Case::check_and_emit).collect::<Vec<_>>(),
        "append_cases": append.iter().map(Case::check_and_emit).collect::<Vec<_>>(),
        "consistency_cases": consistency.iter().map(ConsistencyCase::check_and_emit).collect::<Vec<_>>(),
    });

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/snapshot_tree_vectors.json");
    let text = serde_json::to_string_pretty(&fixture).expect("fixture serialises");
    fs::write(&out, format!("{text}\n")).expect("write vectors");
    eprintln!("wrote {}", out.display());
}
