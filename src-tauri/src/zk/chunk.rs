//! The opaque-file fallback commitment, and the `Fr` hex helper the
//! segmenters still use.
//!
//! File ingest commits a file it cannot segment (opaque binary, or a document
//! whose segmenter refuses it) under the ADR-0048 step 4 BLAKE3 chunk root:
//! [`olympus_crypto::opaque_chunk`] splits it into 16 chunks with no padding
//! and commits to the ordered chunk digests, the file length and the chunk
//! count. That root is the record's `original_root`, and the 16 chunk digests
//! are kept in `chunk_hashes`. It replaced a depth-4 Poseidon root over
//! field-reduced chunk digests; nothing redacts at chunk granularity any more.

use ark_bn254::Fr;
use olympus_crypto::opaque_chunk::{opaque_chunk_tree, OpaqueChunkError};

/// An opaque file's 16 chunk digests and the root over them, hex-encoded for
/// the `chunk_hashes` and `original_root` columns.
pub struct ChunkTree {
    /// 16 lower-hex chunk digests, in order. Persisted on the record.
    pub chunk_hashes_hex: Vec<String>,
    /// Lower-hex root. This is the record's `original_root`.
    pub original_root_hex: String,
}

/// Split `bytes` into 16 chunks and commit to them.
pub fn chunk_tree_from_bytes(bytes: &[u8]) -> Result<ChunkTree, OpaqueChunkError> {
    let tree = opaque_chunk_tree(bytes)?;
    Ok(ChunkTree {
        chunk_hashes_hex: tree.chunks.iter().map(hex::encode).collect(),
        original_root_hex: hex::encode(tree.root),
    })
}

/// Convert an `Fr` to a canonical lower-hex 64-character string for
/// storage in TEXT columns (`original_root`, `snapshot_root`, etc.).  The
/// inverse is `crate::zk::proof::parse_fr`.
pub fn fr_to_hex(f: Fr) -> String {
    use ark_ff::{BigInteger, PrimeField};
    let bytes = f.into_bigint().to_bytes_be();
    let mut hex = String::with_capacity(64);
    let pad = 32 - bytes.len();
    for _ in 0..pad {
        hex.push_str("00");
    }
    for b in &bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_olympus_crypto() {
        let bytes = b"hello, olympus".repeat(50);
        let tree = chunk_tree_from_bytes(&bytes).unwrap();
        let crypto = opaque_chunk_tree(&bytes).unwrap();
        assert_eq!(tree.original_root_hex, hex::encode(crypto.root));
        assert_eq!(tree.chunk_hashes_hex.len(), 16);
        for (stored, chunk) in tree.chunk_hashes_hex.iter().zip(crypto.chunks.iter()) {
            assert_eq!(stored, &hex::encode(chunk));
        }
    }

    #[test]
    fn differs_for_different_bytes() {
        let a = chunk_tree_from_bytes(b"alpha").unwrap();
        let b = chunk_tree_from_bytes(b"beta").unwrap();
        assert_ne!(a.original_root_hex, b.original_root_hex);
    }

    #[test]
    fn rejects_empty_input() {
        assert!(matches!(
            chunk_tree_from_bytes(b""),
            Err(OpaqueChunkError::EmptyInput)
        ));
    }

    #[test]
    fn fr_hex_is_64_chars() {
        let hex = fr_to_hex(Fr::from(7u64));
        assert_eq!(hex.len(), 64);
        assert!(hex.ends_with("07"));
    }
}
