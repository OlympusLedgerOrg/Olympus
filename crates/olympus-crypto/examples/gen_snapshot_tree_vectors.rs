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
    compute_path, compute_root, empty_hashes, leaf_hash, node_hash, root_statement, verify_append,
    verify_inclusion, Hash32, SNAPSHOT_CAPACITY, SNAPSHOT_DEPTH, SNAP_EMPTY_DOMAIN,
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
        ..base("size 2^20 + 1")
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
    let append = [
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

    let fixture = json!({
        "description": "ADR-0048 step 4 BLAKE3 snapshot tree. Reproduce every hash; verify each inclusion case with olympus_crypto::snapshot_tree::verify_inclusion and each append case with verify_append, checking in the order path length, direction bits, index, size, canonical padding, root. A negative must fail with exactly its expect_error code.",
        "generator": "cargo run -p olympus-crypto --example gen_snapshot_tree_vectors --features snapshot-tree",
        "depth": SNAPSHOT_DEPTH,
        "capacity": SNAPSHOT_CAPACITY,
        "domains": {
            "leaf": String::from_utf8_lossy(SNAP_LEAF_DOMAIN),
            "node": String::from_utf8_lossy(SNAP_NODE_DOMAIN),
            "empty": String::from_utf8_lossy(SNAP_EMPTY_DOMAIN),
            "root_statement": String::from_utf8_lossy(SNAP_ROOT_DOMAIN_V3),
        },
        "empty_hashes": empty.iter().map(hx).collect::<Vec<_>>(),
        "leaf_cases": leaf_cases,
        "node_cases": node_cases,
        "root_statement_cases": statement_cases,
        "trees": trees,
        "inclusion_cases": inclusion.iter().map(Case::check_and_emit).collect::<Vec<_>>(),
        "append_cases": append.iter().map(Case::check_and_emit).collect::<Vec<_>>(),
    });

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/snapshot_tree_vectors.json");
    let text = serde_json::to_string_pretty(&fixture).expect("fixture serialises");
    fs::write(&out, format!("{text}\n")).expect("write vectors");
    eprintln!("wrote {}", out.display());
}
