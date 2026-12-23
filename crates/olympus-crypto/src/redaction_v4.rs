// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 7: the BLAKE3 redaction commitment and the V4 signed-Merkle
//! bundle encoders.
//!
//! This replaces the Pedersen-on-Baby-Jubjub leaf and the Poseidon fold in
//! `crate::redaction` (ADR-0025/0026/0030 V3). The segmenters, the segment
//! order, the signed table and the variable-depth fold rules stay as they are;
//! only the hash under them changes.
//!
//! ```text
//! content  = BLAKE3("OLY:REDACT:CONTENT:V1" || lp(segment_id) || lp(bytes))
//! key      = BLAKE3.derive_key("OLY:REDACT:BLIND:V1", blind_secret)
//! blinding = BLAKE3.keyed(key, lp(content_hash) || lp(segment_id))
//! C        = BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content) || lp(blinding))
//! leaf     = BLAKE3("OLY:REDACT:LEAF:V1" || C)
//! node     = BLAKE3("OLY:REDACT:NODE:V1" || left || right)
//! root     = BLAKE3("OLY:REDACT:ROOT:V1" || u32be(N) || top)
//! ```
//!
//! `segment_id` is the segment's `u32` id as four big-endian bytes, and
//! `content_hash` is the document's raw 32-byte content hash. `lp(x)` is a
//! four-byte big-endian length followed by `x` ([`crate::length_prefixed`]).
//!
//! The fold pads the `N` leaves to the next power of two with 32 zero bytes
//! and folds pairs with the node hash, for `2 <= N <= 65,536`; `top` is the
//! last node standing. The root then commits to `N` itself, because the pad
//! and the tree shape alone do not: without it, three leaves fold to the same
//! value as those three plus a zero "pad" leaf, and four redacted leaves fold
//! to the same value as two "leaves" that are really their parent nodes. A
//! verifier is handed redacted leaves as opaque hashes, so neither forgery is
//! caught by the leaf and node domains; binding `N` into the root is what
//! stops a bundle claiming a segment count other than the one anchored.
//!
//! Security (ADR-0048 *Redaction and credential commitments*): hiding rests on
//! the blinding being pseudorandom, on custody of `blind_secret`, and on hidden
//! openings never leaving in a bundle. Binding rests on BLAKE3 collision
//! resistance (~85-bit generic quantum bound). The commitment is not additive:
//! nothing may rely on adding two commitments together.

use zeroize::Zeroizing;

use crate::length_prefixed as lp;

/// Content-digest domain.
pub const REDACT_CONTENT_DOMAIN: &[u8] = b"OLY:REDACT:CONTENT:V1";
/// BLAKE3 `derive_key` context for the per-deployment blinding key.
pub const REDACT_BLIND_CONTEXT: &str = "OLY:REDACT:BLIND:V1";
/// Commitment domain.
pub const REDACT_COMMIT_DOMAIN: &[u8] = b"OLY:REDACT:COMMIT:V1";
/// Leaf domain.
pub const REDACT_LEAF_DOMAIN: &[u8] = b"OLY:REDACT:LEAF:V1";
/// Fold node domain.
pub const REDACT_NODE_DOMAIN: &[u8] = b"OLY:REDACT:NODE:V1";
/// Fold root domain: binds the segment count over the top node.
pub const REDACT_ROOT_DOMAIN: &[u8] = b"OLY:REDACT:ROOT:V1";
/// Signed V4 bundle payload domain.
pub const REDACTION_BUNDLE_V4_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V4";
/// V4 segment-table digest domain.
pub const REDACTION_TABLE_V4_PREFIX: &[u8] = b"OLY:REDACTION:TABLE:V4";
/// Bundle nullifier domain. Its inputs are raw 32-byte values, so it carries
/// over from V3 unchanged.
pub const REDACTION_NULLIFIER_V1_PREFIX: &[u8] = b"OLY:REDACTION:NULLIFIER:V1";

/// Fewest segments a redactable document can have: one segment offers no
/// reveal/hide split.
pub const MIN_REDACTION_SEGMENTS: usize = 2;
/// Most segments the fold accepts (the DoS bound).
pub const MAX_REDACTION_SEGMENTS: usize = 1 << 16;
/// The pad leaf that fills the fold out to a power of two.
pub const PAD_LEAF: Hash32 = [0u8; 32];

/// One raw 32-byte BLAKE3 output.
pub type Hash32 = [u8; 32];

/// Why a set of leaves has no fold root.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactionFoldError {
    #[error("{found} segment(s); a redaction commitment needs at least {min}")]
    TooFewSegments { found: usize, min: usize },
    #[error("{found} segments exceed the {max}-segment limit")]
    TooManySegments { found: usize, max: usize },
}

/// `BLAKE3("OLY:REDACT:CONTENT:V1" || lp(segment_id) || lp(bytes))`.
pub fn content_digest(segment_id: u32, segment_bytes: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACT_CONTENT_DOMAIN);
    h.update(&lp(&segment_id.to_be_bytes()));
    h.update(&lp(segment_bytes));
    *h.finalize().as_bytes()
}

/// The keyed-BLAKE3 blinding for one segment of one document.
///
/// The returned value is secret while the segment is hidden; a revealed
/// segment publishes it in its bundle.
pub fn derive_blinding(
    blind_secret: &[u8],
    content_hash: &[u8],
    segment_id: u32,
) -> Zeroizing<Hash32> {
    let key = Zeroizing::new(blake3::derive_key(REDACT_BLIND_CONTEXT, blind_secret));
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(&lp(content_hash));
    h.update(&lp(&segment_id.to_be_bytes()));
    Zeroizing::new(*h.finalize().as_bytes())
}

/// `BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content) || lp(blinding))`.
pub fn commitment(content: &Hash32, blinding: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACT_COMMIT_DOMAIN);
    h.update(&lp(content));
    h.update(&lp(blinding));
    *h.finalize().as_bytes()
}

/// `BLAKE3("OLY:REDACT:LEAF:V1" || C)`.
pub fn leaf(commitment: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACT_LEAF_DOMAIN);
    h.update(commitment);
    *h.finalize().as_bytes()
}

/// The leaf a verifier recomputes for a revealed segment from its bytes and
/// published blinding.
pub fn revealed_leaf(segment_id: u32, segment_bytes: &[u8], blinding: &Hash32) -> Hash32 {
    leaf(&commitment(
        &content_digest(segment_id, segment_bytes),
        blinding,
    ))
}

/// The producer's leaf for one segment, deriving the blinding from the
/// deployment secret.
pub fn leaf_for_segment(
    segment_id: u32,
    segment_bytes: &[u8],
    blind_secret: &[u8],
    content_hash: &[u8],
) -> Hash32 {
    let blinding = derive_blinding(blind_secret, content_hash, segment_id);
    revealed_leaf(segment_id, segment_bytes, &blinding)
}

/// `BLAKE3("OLY:REDACT:NODE:V1" || left || right)`.
pub fn node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACT_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// `⌈log2 N⌉` for an `N`-segment fold.
pub fn tree_depth(n: usize) -> u8 {
    n.next_power_of_two().trailing_zeros() as u8
}

/// `BLAKE3("OLY:REDACT:ROOT:V1" || u32be(segment_count) || top)`: the fold
/// root, committing to the segment count as well as the top node.
pub fn root(segment_count: u32, top: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACT_ROOT_DOMAIN);
    h.update(&segment_count.to_be_bytes());
    h.update(top);
    *h.finalize().as_bytes()
}

/// The variable-depth fold: pad the `N` leaves (in ascending `segment_id`
/// order) to `2^⌈log2 N⌉` with [`PAD_LEAF`], fold pairs with [`node`], and
/// bind `N` over the top node with [`root`].
pub fn fold_root(leaves: &[Hash32]) -> Result<Hash32, RedactionFoldError> {
    let n = leaves.len();
    if n < MIN_REDACTION_SEGMENTS {
        return Err(RedactionFoldError::TooFewSegments {
            found: n,
            min: MIN_REDACTION_SEGMENTS,
        });
    }
    if n > MAX_REDACTION_SEGMENTS {
        return Err(RedactionFoldError::TooManySegments {
            found: n,
            max: MAX_REDACTION_SEGMENTS,
        });
    }
    let mut level: Vec<Hash32> = Vec::with_capacity(n.next_power_of_two());
    level.extend_from_slice(leaves);
    level.resize(n.next_power_of_two(), PAD_LEAF);
    while level.len() > 1 {
        level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
    }
    // `n <= MAX_REDACTION_SEGMENTS` (2^16), checked above, so it fits a u32.
    Ok(root(n as u32, &level[0]))
}

/// One row of the V4 signed segment table. `value_hex` is the segment's
/// lower-hex leaf when `redacted`, and its lower-hex blinding when revealed.
/// `label` is the UTF-8 part name for `ooxml-part` and empty otherwise.
/// Callers pass rows in strictly ascending, unique `segment_id` order; the
/// digest neither sorts nor deduplicates.
#[derive(Debug, Clone, Copy)]
pub struct RedactionTableEntryV4<'a> {
    pub segment_id: u32,
    pub redacted: bool,
    pub artifact_offset: u64,
    pub artifact_length: u64,
    pub label: &'a [u8],
    pub value_hex: &'a str,
}

/// `BLAKE3("OLY:REDACTION:TABLE:V4" || for each row: u32be(segment_id) ||
/// u8(redacted) || u64be(artifact_offset) || u64be(artifact_length) ||
/// lp(label) || lp(value_hex))`.
pub fn table_hash_v4(entries: &[RedactionTableEntryV4]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACTION_TABLE_V4_PREFIX);
    for e in entries {
        h.update(&e.segment_id.to_be_bytes());
        h.update(&[u8::from(e.redacted)]);
        h.update(&e.artifact_offset.to_be_bytes());
        h.update(&e.artifact_length.to_be_bytes());
        h.update(&lp(e.label));
        h.update(&lp(e.value_hex.as_bytes()));
    }
    *h.finalize().as_bytes()
}

/// The signed V4 payload: `"OLY:REDACTION_BUNDLE:V4" || lp(original_root_hex)
/// || lp(format) || u32be(segment_count) || lp(recipient_id) || table_hash`.
/// `table_hash` is the fixed-width final field and carries no length prefix.
pub fn signing_message_v4(
    original_root_hex: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    table_hash: &Hash32,
) -> Vec<u8> {
    signing_message_with_prefix(
        REDACTION_BUNDLE_V4_PREFIX,
        original_root_hex,
        format,
        segment_count,
        recipient_id,
        table_hash,
    )
}

/// The V4 payload layout under `prefix`. V5 reuses it with its own domain.
pub(crate) fn signing_message_with_prefix(
    prefix: &[u8],
    original_root_hex: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    table_hash: &Hash32,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(&lp(original_root_hex.as_bytes()));
    out.extend_from_slice(&lp(format.as_bytes()));
    out.extend_from_slice(&segment_count.to_be_bytes());
    out.extend_from_slice(&lp(recipient_id.as_bytes()));
    out.extend_from_slice(table_hash);
    out
}

/// The bundle nullifier: `BLAKE3("OLY:REDACTION:NULLIFIER:V1" ||
/// original_root || table_hash || lp(recipient_id))` over the raw 32-byte root
/// and table digest. A derived, recompute-and-check field, not replay
/// protection on its own.
pub fn redaction_nullifier(
    original_root: &Hash32,
    table_hash: &Hash32,
    recipient_id: &str,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(REDACTION_NULLIFIER_V1_PREFIX);
    h.update(original_root);
    h.update(table_hash);
    h.update(&lp(recipient_id.as_bytes()));
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by_hand(parts: &[&[u8]]) -> Hash32 {
        let mut h = blake3::Hasher::new();
        for p in parts {
            h.update(p);
        }
        *h.finalize().as_bytes()
    }

    #[test]
    fn each_hash_matches_its_written_layout() {
        let id = 7u32;
        let bytes = b"segment body";
        let content = content_digest(id, bytes);
        assert_eq!(
            content,
            by_hand(&[
                REDACT_CONTENT_DOMAIN,
                &[0, 0, 0, 4, 0, 0, 0, 7],
                &[0, 0, 0, 12],
                bytes
            ])
        );

        let secret = [0x5a; 32];
        let doc = [0x11; 32];
        let key = blake3::derive_key(REDACT_BLIND_CONTEXT, &secret);
        let mut expect = Vec::new();
        expect.extend_from_slice(&[0, 0, 0, 32]);
        expect.extend_from_slice(&doc);
        expect.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 7]);
        let blinding = derive_blinding(&secret, &doc, id);
        assert_eq!(*blinding, *blake3::keyed_hash(&key, &expect).as_bytes());

        let c = commitment(&content, &blinding);
        assert_eq!(
            c,
            by_hand(&[
                REDACT_COMMIT_DOMAIN,
                &[0, 0, 0, 32],
                &content,
                &[0, 0, 0, 32],
                &blinding[..]
            ])
        );
        assert_eq!(leaf(&c), by_hand(&[REDACT_LEAF_DOMAIN, &c]));
        assert_eq!(leaf_for_segment(id, bytes, &secret, &doc), leaf(&c));
        assert_eq!(
            node(&content, &c),
            by_hand(&[REDACT_NODE_DOMAIN, &content, &c])
        );
    }

    #[test]
    fn blinding_binds_secret_document_and_segment() {
        let base = derive_blinding(&[1; 32], &[2; 32], 3);
        assert_ne!(*base, *derive_blinding(&[9; 32], &[2; 32], 3));
        assert_ne!(*base, *derive_blinding(&[1; 32], &[9; 32], 3));
        assert_ne!(*base, *derive_blinding(&[1; 32], &[2; 32], 4));
    }

    #[test]
    fn fold_pads_with_zero_leaves_to_a_power_of_two() {
        let l = |b: u8| [b; 32];
        assert_eq!(
            fold_root(&[l(1), l(2)]).unwrap(),
            root(2, &node(&l(1), &l(2)))
        );
        assert_eq!(
            fold_root(&[l(1), l(2), l(3)]).unwrap(),
            root(3, &node(&node(&l(1), &l(2)), &node(&l(3), &PAD_LEAF)))
        );
        let four = [l(1), l(2), l(3), l(4)];
        assert_eq!(
            fold_root(&four).unwrap(),
            root(4, &node(&node(&l(1), &l(2)), &node(&l(3), &l(4))))
        );
        assert_eq!(tree_depth(2), 1);
        assert_eq!(tree_depth(3), 2);
        assert_eq!(tree_depth(1024), 10);
        assert_eq!(tree_depth(1025), 11);
    }

    #[test]
    fn root_layout_is_domain_count_then_top_node() {
        let top = [7u8; 32];
        let mut want = REDACT_ROOT_DOMAIN.to_vec();
        want.extend_from_slice(&5u32.to_be_bytes());
        want.extend_from_slice(&top);
        assert_eq!(root(5, &top), *blake3::hash(&want).as_bytes());
    }

    // C1-P3-4 / V2-P3-2: before the count was bound, each pair below folded
    // to one root, so an issuer could sign a bundle under the anchored root
    // that claimed a segment count other than the document's.
    #[test]
    fn a_zero_pad_leaf_cannot_pose_as_an_extra_hidden_segment() {
        let leaves = [
            leaf_for_segment(1, b"alpha", &[1; 32], &[2; 32]),
            leaf_for_segment(2, b"beta", &[1; 32], &[2; 32]),
            leaf_for_segment(3, b"gamma", &[1; 32], &[2; 32]),
        ];
        let anchored = fold_root(&leaves).unwrap();
        let mut padded = leaves.to_vec();
        padded.push(PAD_LEAF);
        assert_ne!(
            fold_root(&padded).unwrap(),
            anchored,
            "a 4th all-zero 'redacted' leaf reproduced the 3-segment root"
        );
    }

    #[test]
    fn parent_nodes_cannot_pose_as_a_shallower_all_redacted_tree() {
        let leaves: Vec<Hash32> = (1..=4u32)
            .map(|id| leaf_for_segment(id, &[id as u8; 8], &[1; 32], &[2; 32]))
            .collect();
        let anchored = fold_root(&leaves).unwrap();
        let parents = [node(&leaves[0], &leaves[1]), node(&leaves[2], &leaves[3])];
        assert_ne!(
            fold_root(&parents).unwrap(),
            anchored,
            "two parent nodes posed as a 2-segment document under the 4-segment root"
        );
    }

    #[test]
    fn fold_refuses_too_few_and_too_many_segments() {
        assert_eq!(
            fold_root(&[]),
            Err(RedactionFoldError::TooFewSegments { found: 0, min: 2 })
        );
        assert_eq!(
            fold_root(&[[1; 32]]),
            Err(RedactionFoldError::TooFewSegments { found: 1, min: 2 })
        );
        let over = vec![[1u8; 32]; MAX_REDACTION_SEGMENTS + 1];
        assert_eq!(
            fold_root(&over),
            Err(RedactionFoldError::TooManySegments {
                found: MAX_REDACTION_SEGMENTS + 1,
                max: MAX_REDACTION_SEGMENTS
            })
        );
        assert!(fold_root(&vec![[1u8; 32]; MAX_REDACTION_SEGMENTS]).is_ok());
    }

    #[test]
    fn table_and_signing_layouts_are_framed() {
        let rows = [
            RedactionTableEntryV4 {
                segment_id: 1,
                redacted: false,
                artifact_offset: 0,
                artifact_length: 5,
                label: b"",
                value_hex: "ab",
            },
            RedactionTableEntryV4 {
                segment_id: 2,
                redacted: true,
                artifact_offset: 5,
                artifact_length: 0,
                label: b"word/document.xml",
                value_hex: "cd",
            },
        ];
        let mut body = Vec::new();
        body.extend_from_slice(REDACTION_TABLE_V4_PREFIX);
        for (id, red, off, len, label, v) in [
            (1u32, 0u8, 0u64, 5u64, &b""[..], "ab"),
            (2, 1, 5, 0, &b"word/document.xml"[..], "cd"),
        ] {
            body.extend_from_slice(&id.to_be_bytes());
            body.push(red);
            body.extend_from_slice(&off.to_be_bytes());
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(&lp(label));
            body.extend_from_slice(&lp(v.as_bytes()));
        }
        let t = table_hash_v4(&rows);
        assert_eq!(t, *blake3::hash(&body).as_bytes());

        let msg = signing_message_v4("ff", "text-line", 2, "42", &t);
        let mut want = REDACTION_BUNDLE_V4_PREFIX.to_vec();
        want.extend_from_slice(&lp(b"ff"));
        want.extend_from_slice(&lp(b"text-line"));
        want.extend_from_slice(&2u32.to_be_bytes());
        want.extend_from_slice(&lp(b"42"));
        want.extend_from_slice(&t);
        assert_eq!(msg, want);

        let root = [3u8; 32];
        let mut nb = REDACTION_NULLIFIER_V1_PREFIX.to_vec();
        nb.extend_from_slice(&root);
        nb.extend_from_slice(&t);
        nb.extend_from_slice(&lp(b"42"));
        assert_eq!(
            redaction_nullifier(&root, &t, "42"),
            *blake3::hash(&nb).as_bytes()
        );
    }

    #[test]
    fn domains_are_distinct() {
        let all: [&[u8]; 9] = [
            REDACT_CONTENT_DOMAIN,
            REDACT_BLIND_CONTEXT.as_bytes(),
            REDACT_COMMIT_DOMAIN,
            REDACT_LEAF_DOMAIN,
            REDACT_NODE_DOMAIN,
            REDACT_ROOT_DOMAIN,
            REDACTION_BUNDLE_V4_PREFIX,
            REDACTION_TABLE_V4_PREFIX,
            REDACTION_NULLIFIER_V1_PREFIX,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
