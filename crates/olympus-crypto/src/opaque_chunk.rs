// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4: the BLAKE3 commitment over an opaque file's chunks.
//!
//! This is the root file ingest records as `original_root` for a file it
//! cannot segment (opaque binary, or a document whose segmenter refuses it),
//! which the snapshot leaf ([`crate::snapshot_tree::leaf_hash`]) then binds.
//! It replaces the depth-4 Poseidon root over field-reduced chunk digests.
//!
//! ```text
//! size     = ceil(len / 16)
//! bytes_i  = file[min(i*size, len) .. min((i+1)*size, len)]      i = 0..16
//! chunk_i  = BLAKE3("OLY:CHUNK:LEAF:V1" || u32be(i) || lp(bytes_i))
//! root     = BLAKE3("OLY:CHUNK:ROOT:V1" || u64be(len) || u32be(16)
//!                   || chunk_0 || ... || chunk_15)
//! ```
//!
//! `lp(x)` is a four-byte big-endian length followed by `x`
//! ([`crate::length_prefixed`]). There is no padding: a short file leaves its
//! trailing chunks empty, and `lp` keeps an empty chunk distinct from any
//! other. The file length and the chunk count are both bound in the root, so
//! a commitment to one file cannot be read as a commitment to another of a
//! different length or chunking. An empty file has no commitment.
//!
//! Security note (ADR-0048 *Acceptance scope*): binding rests on a 256-bit
//! BLAKE3 collision and carries the ~85-bit generic quantum collision bound.

use crate::length_prefixed;

/// Number of chunks every opaque file is split into.
pub const OPAQUE_CHUNK_COUNT: usize = 16;

/// Chunk-digest domain.
pub const CHUNK_LEAF_DOMAIN: &[u8] = b"OLY:CHUNK:LEAF:V1";
/// Root domain.
pub const CHUNK_ROOT_DOMAIN: &[u8] = b"OLY:CHUNK:ROOT:V1";

/// One raw 32-byte BLAKE3 output.
pub type Hash32 = [u8; 32];

/// Why a file has no opaque-chunk commitment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpaqueChunkError {
    #[error("an empty file has no chunk commitment")]
    EmptyInput,
}

/// The 16 chunk digests and the root over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueChunkTree {
    /// `chunk_0 .. chunk_15`, in order.
    pub chunks: [Hash32; OPAQUE_CHUNK_COUNT],
    /// The root, stored as the record's `original_root`.
    pub root: Hash32,
}

/// `BLAKE3("OLY:CHUNK:LEAF:V1" || u32be(index) || lp(bytes))`.
pub fn chunk_hash(index: u32, bytes: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(CHUNK_LEAF_DOMAIN);
    h.update(&index.to_be_bytes());
    h.update(&length_prefixed(bytes));
    *h.finalize().as_bytes()
}

/// `BLAKE3("OLY:CHUNK:ROOT:V1" || u64be(len) || u32be(16) || chunk_0 || ... || chunk_15)`.
pub fn chunk_root(len: u64, chunks: &[Hash32; OPAQUE_CHUNK_COUNT]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(CHUNK_ROOT_DOMAIN);
    h.update(&len.to_be_bytes());
    h.update(&(OPAQUE_CHUNK_COUNT as u32).to_be_bytes());
    for chunk in chunks {
        h.update(chunk);
    }
    *h.finalize().as_bytes()
}

/// The `index`-th chunk's byte range in a file of `len` bytes.
pub fn chunk_range(len: usize, index: usize) -> std::ops::Range<usize> {
    let size = len.div_ceil(OPAQUE_CHUNK_COUNT);
    let start = index.saturating_mul(size).min(len);
    let end = start.saturating_add(size).min(len);
    start..end
}

/// Split `bytes` into 16 chunks and commit to them.
pub fn opaque_chunk_tree(bytes: &[u8]) -> Result<OpaqueChunkTree, OpaqueChunkError> {
    if bytes.is_empty() {
        return Err(OpaqueChunkError::EmptyInput);
    }
    let mut chunks = [[0u8; 32]; OPAQUE_CHUNK_COUNT];
    for (i, chunk) in chunks.iter_mut().enumerate() {
        *chunk = chunk_hash(i as u32, &bytes[chunk_range(bytes.len(), i)]);
    }
    let root = chunk_root(bytes.len() as u64, &chunks);
    Ok(OpaqueChunkTree { chunks, root })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_cover_the_file_in_order_without_padding() {
        for len in [1usize, 5, 15, 16, 17, 31, 32, 33, 1000] {
            let mut next = 0;
            for i in 0..OPAQUE_CHUNK_COUNT {
                let r = chunk_range(len, i);
                assert_eq!(
                    r.start, next,
                    "len {len} chunk {i} starts where the last ended"
                );
                assert!(r.end <= len);
                next = r.end;
            }
            assert_eq!(next, len, "len {len}: the chunks cover every byte");
        }
    }

    #[test]
    fn short_file_leaves_trailing_chunks_empty() {
        assert_eq!(chunk_range(5, 4), 4..5);
        assert_eq!(chunk_range(5, 5), 5..5);
        assert_eq!(chunk_range(5, 15), 5..5);
    }

    #[test]
    fn trailing_zero_bytes_change_the_root() {
        // The retired scheme zero-padded the last chunk, so these collided in
        // the chunk digests; the length binding and `lp` keep them apart.
        let a = opaque_chunk_tree(b"abc").unwrap();
        let b = opaque_chunk_tree(b"abc\0").unwrap();
        assert_ne!(a.root, b.root);
    }

    #[test]
    fn every_field_is_bound() {
        let base = chunk_hash(0, b"x");
        assert_ne!(base, chunk_hash(1, b"x"), "index");
        assert_ne!(base, chunk_hash(0, b"y"), "bytes");
        let chunks = [base; OPAQUE_CHUNK_COUNT];
        let root = chunk_root(16, &chunks);
        assert_ne!(root, chunk_root(17, &chunks), "length");
        let mut swapped = chunks;
        swapped[3] = chunk_hash(3, b"x");
        assert_ne!(root, chunk_root(16, &swapped), "chunk digest");
    }

    #[test]
    fn deterministic_and_rejects_empty() {
        let bytes = b"hello, olympus".repeat(50);
        assert_eq!(
            opaque_chunk_tree(&bytes).unwrap(),
            opaque_chunk_tree(&bytes).unwrap()
        );
        assert_eq!(opaque_chunk_tree(b""), Err(OpaqueChunkError::EmptyInput));
    }
}
