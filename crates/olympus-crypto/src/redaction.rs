// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The redaction commitment (ADR-0048 step 7) and the V5 bundle payload with
//! its post-quantum issuer signature (ADR-0048 step 5).
//!
//! This replaces the Pedersen-on-Baby-Jubjub leaf and the Poseidon fold of
//! the retired V3 redaction module (ADR-0025/0026/0030). The segmenters, the segment
//! order, the signed table and the variable-depth fold rules stay as they are;
//! only the hash under them changes.
//!
//! ```text
//! content  = BLAKE3("OLY:REDACT:CONTENT:V1" || lp(segment_id) || lp(bytes))
//! key      = BLAKE3.derive_key("OLY:REDACT:BLIND:V2", blind_secret)
//! blinding = BLAKE3.keyed(key, lp(format) || lp(shard_id) || lp(content_hash) || lp(segment_id))
//! C        = BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content) || lp(blinding))
//! leaf     = BLAKE3("OLY:REDACT:LEAF:V1" || C)
//! node     = BLAKE3("OLY:REDACT:NODE:V1" || left || right)
//! root     = BLAKE3("OLY:REDACT:ROOT:V1" || u32be(N) || top)
//! ```
//!
//! `segment_id` is the segment's `u32` id as four big-endian bytes, and
//! `content_hash` is the document's raw 32-byte content hash. `format` is the
//! manifest's UTF-8 format tag (`pdf-object`, `pdf-textrun`, ...) and
//! `shard_id` the UTF-8 shard the manifest is committed to; together with
//! `content_hash` they are the [`BlindingScope`]. `lp(x)` is a four-byte
//! big-endian length followed by `x` ([`crate::length_prefixed`]).
//!
//! The blinding binds the whole scope, not only the document, because segment
//! ids are reused across segmentations: object 5 of a PDF and word 5 of the
//! same PDF share an id. When the blinding keyed only on `(content_hash,
//! segment_id)`, committing one PDF at two granularities gave both segments the
//! same blinding, so a bundle revealing one published the blinding that hides
//! the other, and the hidden segment could be guessed offline (deep audit
//! A3-P1-1). With the format and shard in the input, two manifests of one
//! document share no blinding unless they share format and shard, and
//! ingest keeps one manifest per `(content_hash, shard_id)`.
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
//!
//! # The V5 bundle
//!
//! A bundle signs the segment table ([`table_hash_v4`]) under the V5 payload
//! domain with an SLH-DSA-SHA2-256s issuer key. The nullifier is not in the
//! signed bytes: a verifier recomputes it with [`redaction_nullifier`] and
//! checks it against the bundle.
//!
//! ```text
//! payload = "OLY:REDACTION_BUNDLE:V5" || lp(original_root_hex) || lp(format)
//!           || u32be(segment_count) || lp(recipient_id) || table_hash
//! key_id  = BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public_key)
//! digest  = BLAKE3("OLY:REDACTION:PQ:V1" || lp(key_id) || BLAKE3(payload))
//! ```
//!
//! The issuer signs `digest` with the hedged FIPS 205 variant, using
//! `OLY:REDACTION:PQ:V1` as the context too. The digest binds the signer's
//! key ID, so a signature cannot be presented under another key. A verifier
//! supplies the public key from its own pinned set and never trusts one
//! carried in a bundle.
//!
//! The segment table keeps the `OLY:REDACTION:TABLE:V4` tag it was introduced
//! with: every V5 bundle signs it, so it does not change. The Ed25519-signed V4
//! bundle is retired; its payload domain stays pinned
//! ([`REDACTION_BUNDLE_V4_PREFIX`]) so nothing reuses it.

use zeroize::Zeroizing;

use crate::length_prefixed as lp;
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

/// Content-digest domain.
pub const REDACT_CONTENT_DOMAIN: &[u8] = b"OLY:REDACT:CONTENT:V1";
/// BLAKE3 `derive_key` context for the per-deployment blinding key. `V2`
/// added the format and shard to the blinding input (deep audit A3-P1-1); the
/// `V1` derivation is retired and nothing derives under it.
pub const REDACT_BLIND_CONTEXT: &str = "OLY:REDACT:BLIND:V2";
/// Commitment domain.
pub const REDACT_COMMIT_DOMAIN: &[u8] = b"OLY:REDACT:COMMIT:V1";
/// Leaf domain.
pub const REDACT_LEAF_DOMAIN: &[u8] = b"OLY:REDACT:LEAF:V1";
/// Fold node domain.
pub const REDACT_NODE_DOMAIN: &[u8] = b"OLY:REDACT:NODE:V1";
/// Fold root domain: binds the segment count over the top node.
pub const REDACT_ROOT_DOMAIN: &[u8] = b"OLY:REDACT:ROOT:V1";
/// Retired: the payload domain of the Ed25519-signed V4 bundle. Nothing signs
/// or verifies under it; it stays pinned so no new statement reuses it.
pub const REDACTION_BUNDLE_V4_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V4";
/// Segment-table digest domain. Its `:V4` is part of every V5 bundle's signed
/// bytes.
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

/// What one manifest's blindings are bound to: the segmentation format, the
/// shard, and the document. Two manifests derive the same blinding for a
/// segment id only when all three match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindingScope<'a> {
    /// The manifest's format tag, e.g. `pdf-object` or `pdf-textrun`.
    pub format_tag: &'a str,
    /// The shard the manifest is committed to.
    pub shard_id: &'a str,
    /// The document's raw 32-byte content hash.
    pub content_hash: &'a [u8],
}

/// The keyed-BLAKE3 blinding for one segment of one manifest.
///
/// The returned value is secret while the segment is hidden; a revealed
/// segment publishes it in its bundle.
pub fn derive_blinding(
    blind_secret: &[u8],
    scope: &BlindingScope<'_>,
    segment_id: u32,
) -> Zeroizing<Hash32> {
    let key = Zeroizing::new(blake3::derive_key(REDACT_BLIND_CONTEXT, blind_secret));
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(&lp(scope.format_tag.as_bytes()));
    h.update(&lp(scope.shard_id.as_bytes()));
    h.update(&lp(scope.content_hash));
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
    scope: &BlindingScope<'_>,
) -> Hash32 {
    let blinding = derive_blinding(blind_secret, scope, segment_id);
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

/// One row of the signed segment table. `value_hex` is the segment's
/// lower-hex leaf when `redacted`, and its lower-hex blinding when revealed.
/// `label` is the UTF-8 part name for `ooxml-part` and the part leaves of
/// `ooxml-word`, and empty otherwise.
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

/// The bundle payload layout under `prefix`: `prefix || lp(original_root_hex)
/// || lp(format) || u32be(segment_count) || lp(recipient_id) || table_hash`.
/// `table_hash` is the fixed-width final field and carries no length prefix.
fn signing_message_with_prefix(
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

// ── The V5 bundle (ADR-0048 step 5) ──────────────────────────────────────────

/// Domain of the signed V5 payload.
pub const REDACTION_BUNDLE_V5_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V5";
/// Stable wire name of the only suite V5 accepts.
pub const REDACTION_PQ_SUITE: &str = "slh-dsa-sha2-256s";
/// Key-ID domain of a redaction issuer key.
pub const REDACTION_PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:REDACTION:PQ:KEY:V1";
/// Digest domain and FIPS 205 context of a V5 issuer signature.
pub const REDACTION_PQ_DOMAIN_V1: &[u8] = b"OLY:REDACTION:PQ:V1";

/// An SLH-DSA-SHA2-256s redaction issuer public key.
pub type RedactionPqPublicKey = [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];

/// A V5 issuer signature and the key ID that names its signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionPqSignature {
    pub key_id: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RedactionPqVerificationError {
    #[error("invalid SLH-DSA-SHA2-256s redaction issuer public key")]
    MalformedPublicKey,
    #[error("redaction key ID does not match the pinned SLH-DSA key")]
    KeyIdMismatch,
    #[error("invalid SLH-DSA-SHA2-256s redaction signature encoding")]
    MalformedSignature,
    #[error("SLH-DSA-SHA2-256s redaction signature verification failed")]
    InvalidSignature,
}

/// The signed V5 payload: the bundle payload layout under
/// `OLY:REDACTION_BUNDLE:V5`.
pub fn signing_message_v5(
    original_root_hex: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    table_hash: &Hash32,
) -> Vec<u8> {
    signing_message_with_prefix(
        REDACTION_BUNDLE_V5_PREFIX,
        original_root_hex,
        format,
        segment_count,
        recipient_id,
        table_hash,
    )
}

/// `BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public_key)`.
pub fn redaction_pq_key_id(public_key: &RedactionPqPublicKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REDACTION_PQ_KEY_DOMAIN_V1);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("OLY:REDACTION:PQ:V1" || lp(key_id) || BLAKE3(payload))`: the
/// 32 bytes the issuer signs.
pub fn redaction_pq_digest(key_id: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REDACTION_PQ_DOMAIN_V1);
    hasher.update(&lp(key_id));
    hasher.update(blake3::hash(payload).as_bytes());
    *hasher.finalize().as_bytes()
}

/// Sign a V5 payload with the hedged FIPS 205 variant. Supply fresh OS
/// randomness for each call.
pub fn sign_redaction_v5(
    key: &SlhDsaSigningKey,
    payload: &[u8],
    randomizer: &[u8; 32],
) -> Result<RedactionPqSignature, SlhDsaSigningError> {
    let public_key: RedactionPqPublicKey = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| SlhDsaSigningError)?;
    let key_id = redaction_pq_key_id(&public_key);
    let digest = redaction_pq_digest(&key_id, payload);
    let signature = key.sign_hedged(&digest, REDACTION_PQ_DOMAIN_V1, randomizer)?;
    Ok(RedactionPqSignature { key_id, signature })
}

/// Verify a V5 signature over `payload` against the caller's pinned key.
pub fn verify_redaction_v5(
    trusted_public_key: &[u8],
    payload: &[u8],
    signed: &RedactionPqSignature,
) -> Result<(), RedactionPqVerificationError> {
    use RedactionPqVerificationError::*;

    let trusted_public_key: &RedactionPqPublicKey = trusted_public_key
        .try_into()
        .map_err(|_| MalformedPublicKey)?;
    if redaction_pq_key_id(trusted_public_key) != signed.key_id {
        return Err(KeyIdMismatch);
    }
    if signed.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return Err(MalformedSignature);
    }
    let key = VerifyingKey::<Sha2_256s>::try_from(trusted_public_key.as_slice())
        .map_err(|_| MalformedPublicKey)?;
    let signature = Signature::<Sha2_256s>::try_from(signed.signature.as_slice())
        .map_err(|_| MalformedSignature)?;
    let digest = redaction_pq_digest(&signed.key_id, payload);
    key.try_verify_with_context(&digest, REDACTION_PQ_DOMAIN_V1, &signature)
        .map_err(|_| InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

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
        let scope = BlindingScope {
            format_tag: "text-line",
            shard_id: "files",
            content_hash: &doc,
        };
        let key = blake3::derive_key(REDACT_BLIND_CONTEXT, &secret);
        let mut expect = Vec::new();
        expect.extend_from_slice(&[0, 0, 0, 9]);
        expect.extend_from_slice(b"text-line");
        expect.extend_from_slice(&[0, 0, 0, 5]);
        expect.extend_from_slice(b"files");
        expect.extend_from_slice(&[0, 0, 0, 32]);
        expect.extend_from_slice(&doc);
        expect.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 7]);
        let blinding = derive_blinding(&secret, &scope, id);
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
        assert_eq!(leaf_for_segment(id, bytes, &secret, &scope), leaf(&c));
        assert_eq!(
            node(&content, &c),
            by_hand(&[REDACT_NODE_DOMAIN, &content, &c])
        );
    }

    fn scope<'a>(format_tag: &'a str, shard_id: &'a str, doc: &'a [u8]) -> BlindingScope<'a> {
        BlindingScope {
            format_tag,
            shard_id,
            content_hash: doc,
        }
    }

    #[test]
    fn blinding_binds_secret_format_shard_document_and_segment() {
        let base = derive_blinding(&[1; 32], &scope("pdf-object", "a", &[2; 32]), 3);
        for (what, other) in [
            (
                "secret",
                derive_blinding(&[9; 32], &scope("pdf-object", "a", &[2; 32]), 3),
            ),
            (
                "format",
                derive_blinding(&[1; 32], &scope("pdf-textrun", "a", &[2; 32]), 3),
            ),
            (
                "shard",
                derive_blinding(&[1; 32], &scope("pdf-object", "b", &[2; 32]), 3),
            ),
            (
                "document",
                derive_blinding(&[1; 32], &scope("pdf-object", "a", &[9; 32]), 3),
            ),
            (
                "segment",
                derive_blinding(&[1; 32], &scope("pdf-object", "a", &[2; 32]), 4),
            ),
        ] {
            assert_ne!(
                *base, *other,
                "changing the {what} must change the blinding"
            );
        }
    }

    #[test]
    fn format_and_shard_are_framed_so_bytes_cannot_move_between_them() {
        // Without the length prefixes, ("pdf-objecta", "") and ("pdf-object",
        // "a") would hash the same bytes.
        let doc = [2; 32];
        assert_ne!(
            *derive_blinding(&[1; 32], &scope("pdf-objecta", "", &doc), 3),
            *derive_blinding(&[1; 32], &scope("pdf-object", "a", &doc), 3)
        );
    }

    /// Deep audit A3-P1-1. One document committed twice, once per object and
    /// once per word, in two shards. Segment 5 is a whole object in one
    /// manifest and the word "Smith" in the other. A bundle from the first
    /// manifest reveals segment 5 and publishes its blinding; a bundle from the
    /// second hides segment 5 and publishes its leaf. The holder of both tries
    /// candidate words against the hidden leaf with the published blinding.
    /// Before the fix both segments had the same blinding, and the guess
    /// "Smith" reproduced the hidden leaf.
    #[test]
    fn a_revealed_blinding_from_one_segmentation_does_not_open_another() {
        let secret = [0x5a; 32];
        let doc = [0x11; 32];
        let id = 5;
        let object_scope = scope("pdf-object", "shard-a", &doc);
        let word_scope = scope("pdf-textrun", "shard-b", &doc);

        let published = derive_blinding(&secret, &object_scope, id);
        let hidden_leaf = leaf_for_segment(id, b"Smith", &secret, &word_scope);

        let guesses: [&[u8]; 4] = [b"Jones", b"Smith", b"Brown", b"Taylor"];
        let recovered = guesses
            .iter()
            .find(|g| revealed_leaf(id, g, &published) == hidden_leaf);
        assert_eq!(recovered, None, "the hidden word was recovered offline");

        // The guess works with the hidden segment's own blinding, so the
        // check above fails for the right reason: the blindings differ.
        let own = derive_blinding(&secret, &word_scope, id);
        assert_eq!(revealed_leaf(id, b"Smith", &own), hidden_leaf);

        // Only a change of format, or only a change of shard, is enough.
        for other in [
            scope("pdf-textrun", "shard-a", &doc),
            scope("pdf-object", "shard-b", &doc),
        ] {
            let blinding = derive_blinding(&secret, &other, id);
            assert_ne!(*blinding, *published);
            assert_ne!(
                revealed_leaf(id, b"Smith", &published),
                leaf_for_segment(id, b"Smith", &secret, &other)
            );
        }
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

    const FOLD_SCOPE: BlindingScope<'static> = BlindingScope {
        format_tag: "text-line",
        shard_id: "files",
        content_hash: &[2; 32],
    };

    // C1-P3-4 / V2-P3-2: before the count was bound, each pair below folded
    // to one root, so an issuer could sign a bundle under the anchored root
    // that claimed a segment count other than the document's.
    #[test]
    fn a_zero_pad_leaf_cannot_pose_as_an_extra_hidden_segment() {
        let leaves = [
            leaf_for_segment(1, b"alpha", &[1; 32], &FOLD_SCOPE),
            leaf_for_segment(2, b"beta", &[1; 32], &FOLD_SCOPE),
            leaf_for_segment(3, b"gamma", &[1; 32], &FOLD_SCOPE),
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
            .map(|id| leaf_for_segment(id, &[id as u8; 8], &[1; 32], &FOLD_SCOPE))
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

        let msg = signing_message_v5("ff", "text-line", 2, "42", &t);
        let mut want = REDACTION_BUNDLE_V5_PREFIX.to_vec();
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
        let all: [&[u8]; 12] = [
            REDACT_CONTENT_DOMAIN,
            REDACT_BLIND_CONTEXT.as_bytes(),
            REDACT_COMMIT_DOMAIN,
            REDACT_LEAF_DOMAIN,
            REDACT_NODE_DOMAIN,
            REDACT_ROOT_DOMAIN,
            REDACTION_BUNDLE_V4_PREFIX,
            REDACTION_TABLE_V4_PREFIX,
            REDACTION_NULLIFIER_V1_PREFIX,
            REDACTION_BUNDLE_V5_PREFIX,
            REDACTION_PQ_KEY_DOMAIN_V1,
            REDACTION_PQ_DOMAIN_V1,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/redaction_v5_pq_vectors.json"
        ))
        .unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    fn digest32(value: &Value) -> [u8; 32] {
        bytes(value).try_into().unwrap()
    }

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
    }

    #[test]
    fn digest_matches_its_written_layout() {
        let key_id = [0x44; 32];
        let payload = b"payload";
        let mut expect = Vec::new();
        expect.extend_from_slice(REDACTION_PQ_DOMAIN_V1);
        expect.extend_from_slice(&[0, 0, 0, 32]);
        expect.extend_from_slice(&key_id);
        expect.extend_from_slice(blake3::hash(payload).as_bytes());
        assert_eq!(
            redaction_pq_digest(&key_id, payload),
            *blake3::hash(&expect).as_bytes()
        );
    }

    #[test]
    fn shared_vector_verifies_and_every_bound_field_is_bound() {
        let v = vector();
        assert_eq!(v["suite"], REDACTION_PQ_SUITE);
        let issuer = key(v["issuer_seed"].as_u64().unwrap() as u8);
        let pinned = bytes(&v["issuer_public_key_hex"]);
        assert_eq!(pinned, issuer.public_key_bytes());
        let key_id = digest32(&v["issuer_key_id_hex"]);
        assert_eq!(
            redaction_pq_key_id(&pinned.clone().try_into().unwrap()),
            key_id
        );

        let table_hash = digest32(&v["table_hash_hex"]);
        let payload = signing_message_v5(
            v["original_root_hex"].as_str().unwrap(),
            v["format"].as_str().unwrap(),
            v["segment_count"].as_u64().unwrap() as u32,
            v["recipient_id"].as_str().unwrap(),
            &table_hash,
        );
        assert_eq!(payload, bytes(&v["payload_hex"]));
        assert_eq!(
            redaction_pq_digest(&key_id, &payload),
            digest32(&v["digest_hex"])
        );

        let signed = RedactionPqSignature {
            key_id,
            signature: bytes(&v["signature_hex"]),
        };
        let randomizer = digest32(&v["randomizer_hex"]);
        assert_eq!(
            sign_redaction_v5(&issuer, &payload, &randomizer).unwrap(),
            signed,
            "signing is deterministic for a fixed randomizer"
        );
        verify_redaction_v5(&pinned, &payload, &signed).unwrap();

        let mut other_payload = payload.clone();
        *other_payload.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_redaction_v5(&pinned, &other_payload, &signed),
            Err(RedactionPqVerificationError::InvalidSignature)
        );
        let other = key(v["issuer_seed"].as_u64().unwrap() as u8 + 40);
        assert_eq!(
            verify_redaction_v5(&other.public_key_bytes(), &payload, &signed),
            Err(RedactionPqVerificationError::KeyIdMismatch)
        );
        let mut bad_sig = signed.clone();
        bad_sig.signature[100] ^= 1;
        assert_eq!(
            verify_redaction_v5(&pinned, &payload, &bad_sig),
            Err(RedactionPqVerificationError::InvalidSignature)
        );
        bad_sig.signature.pop();
        assert_eq!(
            verify_redaction_v5(&pinned, &payload, &bad_sig),
            Err(RedactionPqVerificationError::MalformedSignature)
        );
        assert_eq!(
            verify_redaction_v5(&pinned[1..], &payload, &signed),
            Err(RedactionPqVerificationError::MalformedPublicKey)
        );
    }

    #[test]
    fn a_retired_v4_payload_does_not_verify_as_v5() {
        let issuer = key(7);
        let table_hash = [0x33; 32];
        let v4 = signing_message_with_prefix(
            REDACTION_BUNDLE_V4_PREFIX,
            "ab",
            "text-line",
            3,
            "r",
            &table_hash,
        );
        let v5 = signing_message_v5("ab", "text-line", 3, "r", &table_hash);
        let signed = sign_redaction_v5(&issuer, &v4, &[0x5a; 32]).unwrap();
        assert_eq!(
            verify_redaction_v5(&issuer.public_key_bytes(), &v5, &signed),
            Err(RedactionPqVerificationError::InvalidSignature)
        );
    }
}
