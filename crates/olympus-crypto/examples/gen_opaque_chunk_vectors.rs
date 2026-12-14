// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/opaque_chunk_vectors.json`, the shared
//! fixture for the ADR-0048 step 4 opaque-file chunk commitment
//! (`olympus_crypto::opaque_chunk`).
//!
//! Run: `cargo run -p olympus-crypto --example gen_opaque_chunk_vectors --features snapshot-tree`
//!
//! Each case pins the chunking (every chunk's byte range), the length, the
//! absence of padding and both domains. Inputs derive from fixed labels, so
//! two runs write an identical file.

use std::fs;
use std::path::PathBuf;

use olympus_crypto::opaque_chunk::{
    chunk_range, opaque_chunk_tree, CHUNK_LEAF_DOMAIN, CHUNK_ROOT_DOMAIN, OPAQUE_CHUNK_COUNT,
};
use serde_json::{json, Value};

/// `len` deterministic bytes: BLAKE3's extendable output over `label`.
fn file(label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new()
        .update(label.as_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

fn case(note: &str, bytes: &[u8]) -> Value {
    let tree = opaque_chunk_tree(bytes).expect("non-empty vector input");
    // One line per case: "start..end" for each chunk, space-separated.
    let ranges: Vec<String> = (0..OPAQUE_CHUNK_COUNT)
        .map(|i| {
            let r = chunk_range(bytes.len(), i);
            format!("{}..{}", r.start, r.end)
        })
        .collect();
    json!({
        "note": note,
        "file_hex": hex::encode(bytes),
        "len": bytes.len(),
        "chunk_ranges": ranges.join(" "),
        "chunks": tree.chunks.iter().map(hex::encode).collect::<Vec<_>>(),
        "root": hex::encode(tree.root),
    })
}

fn main() {
    let mut cases = vec![
        case("one byte: chunk 0 holds it, 1..15 are empty", b"x"),
        case("five bytes: one byte each in chunks 0..4", b"hello"),
        case("trailing zero byte is not padding", b"abc\0"),
    ];
    for len in [16usize, 17, 31, 32, 33, 100] {
        cases.push(case(
            &format!("{len} bytes"),
            &file(&format!("opaque-{len}"), len),
        ));
    }
    let out = json!({
        "description": "ADR-0048 step 4 opaque-file chunk commitment (olympus_crypto::opaque_chunk). \
                        size = ceil(len/16); bytes_i = file[min(i*size,len)..min((i+1)*size,len)]; \
                        chunk_i = BLAKE3(leaf_domain || u32be(i) || lp(bytes_i)); \
                        root = BLAKE3(root_domain || u64be(len) || u32be(16) || chunk_0..chunk_15). \
                        lp is a u32be length prefix. No padding; an empty file has no commitment.",
        "generator": "cargo run -p olympus-crypto --example gen_opaque_chunk_vectors --features snapshot-tree",
        "chunk_count": OPAQUE_CHUNK_COUNT,
        "domains": {
            "leaf": String::from_utf8(CHUNK_LEAF_DOMAIN.to_vec()).unwrap(),
            "root": String::from_utf8(CHUNK_ROOT_DOMAIN.to_vec()).unwrap(),
        },
        "cases": cases,
    });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/opaque_chunk_vectors.json");
    fs::write(&path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    println!("wrote {}", path.display());
}
