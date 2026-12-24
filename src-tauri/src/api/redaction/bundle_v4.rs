// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 7 **V4 redaction bundle** crypto core: the signed segment
//! table, the signed payload, the nullifier, and Ed25519 sign/verify.
//!
//! This is the producer-side assembler plus a signature/structure verifier that
//! does **not** need the redacted artifact (the artifact-based fold
//! reconstruction is the offline recipient verifier — ADR-0030 §3). It checks
//! that the issuer authorized *exactly* this segment table for this recipient.
//!
//! V4 keeps the ADR-0030 V3 table shape and swaps the commitment: leaves, the
//! fold root and revealed blindings are raw 32-byte BLAKE3 outputs rendered as
//! lowercase 64-hex. Values are signed as those canonical text renderings, and
//! malleability is closed by the reject rules below. Encodings (byte layout in
//! `olympus_crypto::redaction_v4`):
//!
//! ```text
//! signed payload = OLY:REDACTION_BUNDLE:V4 || lp(original_root_hex) || lp(format)
//!                  || u32_be(N) || lp(recipient_id_dec) || table_hash(32 raw)
//! table_hash     = BLAKE3( OLY:REDACTION:TABLE:V4
//!                    || for each segment in ascending segment_id:
//!                         u32_be(segment_id) || u8(redacted) || u64_be(offset)
//!                         || u64_be(length) || lp(label) || lp(redacted ? leaf_hex : blinding_hex) )
//! nullifier      = BLAKE3( OLY:REDACTION:NULLIFIER:V1 || original_root(32 raw)
//!                    || table_hash(32 raw) || lp(recipient_id_dec) )
//! ```
//!
//! The JSON carries `"version": 4`. That field is not itself signed; the
//! version is bound by the `:V4` payload and table domains, so a bundle that
//! claims another version cannot carry a valid V4 signature. Readers still
//! refuse any value other than 4 before checking the signature.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use num_bigint::BigUint;
use olympus_crypto::redaction_v4::{
    redaction_nullifier, signing_message_v4, table_hash_v4, RedactionTableEntryV4,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::types::bn254_fr_modulus;

/// Frozen format tags — mirror `crate::zk::segment::SegmentFormat::as_tag`.
const FORMAT_TAGS: [&str; 7] = [
    "pdf-object",
    "pdf-xref-stream",
    "text-line",
    "ooxml-part",
    "pdf-textrun",
    "xml-word",
    "ooxml-word",
];

/// `recipient_id` is a BN254 scalar-field element in decimal: at most 78
/// digits. 90 gives slack before `BigUint::parse_bytes`.
const MAX_DECIMAL_LEN: usize = 90;

/// Operational DoS bound on bundle segment count (ADR-0030 §1, SR-5).
/// The Groth16 `redaction_validity` circuit's 1,024-leaf cap was a circuit
/// *implementation* constraint, removed by ADR-0030. This constant is the
/// normative protocol replacement. It is implementation defense-in-depth, not
/// a circuit constraint, and may be raised in a future ADR if operational
/// evidence warrants.
const MAX_REDACTION_SEGMENTS: u32 = crate::zk::segment::MAX_REDACTION_SEGMENTS as u32;

/// The only bundle version this module mints or accepts.
pub const BUNDLE_VERSION: u32 = 4;

/// One segment row of a V4 bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V4Segment {
    pub segment_id: u32,
    pub redacted: bool,
    /// Byte range **into the redacted artifact** the recipient holds.
    pub artifact_offset: u64,
    pub artifact_length: u64,
    /// Present (and bound into the leaf) for `ooxml-part`, and for the part
    /// segments of `ooxml-word`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub label: Option<String>,
    /// Revealed segments only: the 64-hex blinding so the recipient recomputes
    /// the leaf.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub blinding_hex: Option<String>,
    /// Redacted segments only: the committed blinded leaf (64-char lowercase hex).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub leaf_hex: Option<String>,
}

/// A complete V4 redaction bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V4Bundle {
    /// Always [`BUNDLE_VERSION`].
    pub version: u32,
    /// 64-char lowercase hex of the committed variable-depth fold root.
    pub original_root: String,
    /// Frozen segment-format tag.
    pub format: String,
    pub segment_count: u32,
    /// Canonical decimal recipient field element.
    pub recipient_id: String,
    pub segments: Vec<V4Segment>,
    /// 64-char lowercase hex BLAKE3 nullifier (derived; recompute-and-check).
    pub nullifier: String,
    /// Ed25519 signature over the signed payload, hex.
    pub signature_hex: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum V4Error {
    #[error("bundle version {0} is not {BUNDLE_VERSION}")]
    UnsupportedVersion(u32),
    #[error("segment_count {declared} != segments.len() {actual}")]
    CountMismatch { declared: u32, actual: usize },
    #[error(
        "segment_count {found} exceeds the maximum {max} (ADR-0030 §1, MAX_REDACTION_SEGMENTS)"
    )]
    TooManySegments { found: u32, max: u32 },
    #[error("segment ids must be strictly ascending and unique (at index {0})")]
    NonAscendingIds(usize),
    #[error("ooxml-part requires dense 0..N-1 ids with a label per entry (at index {0})")]
    BadOoxmlStructure(usize),
    #[error("segment {0} is redacted but has no leaf_hex")]
    MissingLeafHex(u32),
    #[error("segment {0} is revealed but has no blinding_hex")]
    MissingBlinding(u32),
    #[error("segment {0}: a redacted segment must not carry a blinding_hex")]
    UnexpectedBlinding(u32),
    #[error("segment {0}: a revealed segment must not carry a leaf_hex")]
    UnexpectedLeafHex(u32),
    #[error("{field}: not a canonical lowercase 64-hex value")]
    NonCanonicalHex { field: &'static str },
    #[error("{field}: not a canonical base-10 integer in the required range")]
    NonCanonicalDecimal { field: &'static str },
    #[error("format tag is empty or unknown")]
    BadFormat,
    #[error("nullifier mismatch: recomputed value differs from the bundle field")]
    NullifierMismatch,
    #[error("Ed25519 signature is malformed")]
    BadSignatureEncoding,
    #[error("Ed25519 signature verification failed")]
    SignatureInvalid,
}

// ── Canonical-form validators (ADR-0030 §2 "reject, do not reduce") ───────────

/// Validate a canonical lowercase 64-hex string and return the 32 raw bytes.
/// Rejects uppercase, wrong length and non-hex. Every 32-byte value is a valid
/// BLAKE3 output, so there is no range check.
pub(super) fn validate_hex32(field: &'static str, s: &str) -> Result<[u8; 32], V4Error> {
    let ok_chars = s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !ok_chars {
        return Err(V4Error::NonCanonicalHex { field });
    }
    let raw = hex::decode(s).map_err(|_| V4Error::NonCanonicalHex { field })?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| V4Error::NonCanonicalHex { field })
}

/// True iff `s` is a canonical non-negative base-10 integer string (digits only,
/// no sign, no leading zero except the single digit "0").
fn is_canonical_decimal(s: &str) -> bool {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(s.len() > 1 && s.starts_with('0'))
}

/// `recipient_id` decimal: canonical and `< r`.
fn validate_recipient_decimal(s: &str) -> Result<(), V4Error> {
    let field = "recipient_id";
    if s.len() > MAX_DECIMAL_LEN || !is_canonical_decimal(s) {
        return Err(V4Error::NonCanonicalDecimal { field });
    }
    let v = BigUint::parse_bytes(s.as_bytes(), 10).ok_or(V4Error::NonCanonicalDecimal { field })?;
    if v >= bn254_fr_modulus() {
        return Err(V4Error::NonCanonicalDecimal { field });
    }
    Ok(())
}

/// Validate the whole segment table + scalar fields. Returns the raw 32-byte
/// `original_root`. Enforces strictly-ascending-unique ids (dense `0..N-1` with a
/// label per entry only for `ooxml-part`) and the correct optional fields.
fn validate_structure(
    version: u32,
    original_root: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    segments: &[V4Segment],
) -> Result<[u8; 32], V4Error> {
    if version != BUNDLE_VERSION {
        return Err(V4Error::UnsupportedVersion(version));
    }
    validate_table(original_root, format, segment_count, recipient_id, segments)
}

/// The version-independent part of [`validate_structure`]. V5 keeps V4's
/// segment table unchanged (ADR-0048 step 5), so `bundle_v5` applies the same
/// rules after its own version check.
pub(super) fn validate_table(
    original_root: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    segments: &[V4Segment],
) -> Result<[u8; 32], V4Error> {
    if segment_count == 0 || segment_count as usize != segments.len() {
        return Err(V4Error::CountMismatch {
            declared: segment_count,
            actual: segments.len(),
        });
    }
    if segment_count > MAX_REDACTION_SEGMENTS {
        return Err(V4Error::TooManySegments {
            found: segment_count,
            max: MAX_REDACTION_SEGMENTS,
        });
    }
    if !FORMAT_TAGS.contains(&format) {
        return Err(V4Error::BadFormat);
    }
    let root_raw = validate_hex32("original_root", original_root)?;
    validate_recipient_decimal(recipient_id)?;

    let ooxml = format == "ooxml-part";
    let mut prev: Option<u32> = None;
    for (i, s) in segments.iter().enumerate() {
        if let Some(p) = prev {
            if s.segment_id <= p {
                return Err(V4Error::NonAscendingIds(i));
            }
        }
        prev = Some(s.segment_id);

        if ooxml && (s.segment_id as usize != i || s.label.as_deref().is_none_or(str::is_empty)) {
            return Err(V4Error::BadOoxmlStructure(i));
        }

        if s.redacted {
            let leaf = s
                .leaf_hex
                .as_deref()
                .ok_or(V4Error::MissingLeafHex(s.segment_id))?;
            validate_hex32("leaf_hex", leaf)?;
            if s.blinding_hex.is_some() {
                return Err(V4Error::UnexpectedBlinding(s.segment_id));
            }
        } else {
            let b = s
                .blinding_hex
                .as_deref()
                .ok_or(V4Error::MissingBlinding(s.segment_id))?;
            validate_hex32("blinding_hex", b)?;
            if s.leaf_hex.is_some() {
                return Err(V4Error::UnexpectedLeafHex(s.segment_id));
            }
        }
    }
    Ok(root_raw)
}

// ── Encodings ────────────────────────────────────────────────────────────────
//
// The byte layout is the single source of truth in `olympus_crypto::redaction_v4`
// (the producer and both offline verifiers consume the identical encoders); this
// module only maps the wire `V4Segment` onto `RedactionTableEntryV4`.

/// `table_hash` over `segments` in the given (ascending) order. Only called after
/// [`validate_structure`], so the required `leaf_hex`/`blinding_hex` are present.
/// `value_hex` is `leaf_hex` when redacted, else `blinding_hex`; an absent
/// `label` frames as empty.
pub(super) fn table_hash(segments: &[V4Segment]) -> [u8; 32] {
    let entries: Vec<RedactionTableEntryV4> = segments
        .iter()
        .map(|s| RedactionTableEntryV4 {
            segment_id: s.segment_id,
            redacted: s.redacted,
            artifact_offset: s.artifact_offset,
            artifact_length: s.artifact_length,
            label: s.label.as_deref().unwrap_or("").as_bytes(),
            value_hex: if s.redacted {
                s.leaf_hex.as_deref().unwrap_or("")
            } else {
                s.blinding_hex.as_deref().unwrap_or("")
            },
        })
        .collect();
    table_hash_v4(&entries)
}

// ── Assemble + verify ────────────────────────────────────────────────────────

/// Build a signed V4 bundle from validated segments: validate, compute
/// `table_hash` + `nullifier`, and Ed25519-sign the payload.
pub fn assemble_and_sign(
    original_root: &str,
    format: &str,
    recipient_id: &str,
    segments: Vec<V4Segment>,
    signing_key: &[u8; 32],
) -> Result<V4Bundle, V4Error> {
    let n = segments.len() as u32;
    let root_raw = validate_structure(
        BUNDLE_VERSION,
        original_root,
        format,
        n,
        recipient_id,
        &segments,
    )?;
    let th = table_hash(&segments);
    let payload = signing_message_v4(original_root, format, n, recipient_id, &th);
    let sk = SigningKey::from_bytes(signing_key);
    let signature_hex = hex::encode(sk.sign(&payload).to_bytes());
    let nullifier = hex::encode(redaction_nullifier(&root_raw, &th, recipient_id));
    Ok(V4Bundle {
        version: BUNDLE_VERSION,
        original_root: original_root.to_string(),
        format: format.to_string(),
        segment_count: n,
        recipient_id: recipient_id.to_string(),
        segments,
        nullifier,
        signature_hex,
    })
}

/// Verify a V4 bundle's structure + Ed25519 signature + nullifier against an
/// issuer verifying key. Does **not** reconstruct leaves from an artifact (that is
/// the offline recipient verifier, ADR-0030 §3).
///
/// The in-process producer mints bundles via [`assemble_and_sign`]; this
/// structure/signature verifier is exercised by the unit tests below and is the
/// seam the verifiers milestone builds the artifact-fold recipient check on, so
/// it has no production caller yet.
#[allow(dead_code)]
pub fn verify(bundle: &V4Bundle, vk: &VerifyingKey) -> Result<(), V4Error> {
    let root_raw = validate_structure(
        bundle.version,
        &bundle.original_root,
        &bundle.format,
        bundle.segment_count,
        &bundle.recipient_id,
        &bundle.segments,
    )?;
    let th = table_hash(&bundle.segments);
    let payload = signing_message_v4(
        &bundle.original_root,
        &bundle.format,
        bundle.segment_count,
        &bundle.recipient_id,
        &th,
    );

    if bundle.signature_hex.len() != 128
        || !bundle
            .signature_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(V4Error::BadSignatureEncoding);
    }
    let sig_bytes: [u8; 64] = hex::decode(&bundle.signature_hex)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .ok_or(V4Error::BadSignatureEncoding)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&payload, &sig)
        .map_err(|_| V4Error::SignatureInvalid)?;

    // Recompute + check the nullifier (well-formedness; SR-DEC-2 reverted — kept).
    let expected = hex::encode(redaction_nullifier(&root_raw, &th, &bundle.recipient_id));
    if expected != bundle.nullifier {
        return Err(V4Error::NullifierMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn rev(id: u32, blinding: &str) -> V4Segment {
        V4Segment {
            segment_id: id,
            redacted: false,
            artifact_offset: 0,
            artifact_length: 10,
            label: None,
            blinding_hex: Some(blinding.to_string()),
            leaf_hex: None,
        }
    }

    fn red(id: u32, leaf: &str) -> V4Segment {
        V4Segment {
            segment_id: id,
            redacted: true,
            artifact_offset: 0,
            artifact_length: 0,
            label: None,
            blinding_hex: None,
            leaf_hex: Some(leaf.to_string()),
        }
    }

    fn leaf_hex(n: u8) -> String {
        format!("{n:064x}")
    }

    fn blind(n: u8) -> String {
        hex::encode([n; 32])
    }

    fn sample() -> V4Bundle {
        let segs = vec![
            rev(0, &blind(42)),
            red(1, &leaf_hex(7)),
            rev(2, &blind(100)),
        ];
        assemble_and_sign(&leaf_hex(5), "text-line", "12345", segs, &key().to_bytes()).unwrap()
    }

    #[test]
    fn assemble_then_verify_roundtrips() {
        let b = sample();
        assert_eq!(verify(&b, &key().verifying_key()), Ok(()));
    }

    #[test]
    fn table_hash_binds_id_flag_range_label_and_value() {
        let base = table_hash(&[rev(0, &blind(42)), red(1, &leaf_hex(7))]);
        // Different id.
        assert_ne!(
            base,
            table_hash(&[rev(0, &blind(42)), red(2, &leaf_hex(7))])
        );
        // Flipped reveal/redact role (the partition).
        assert_ne!(
            base,
            table_hash(&[red(0, &leaf_hex(9)), red(1, &leaf_hex(7))])
        );
        // Different byte range.
        let mut moved = rev(0, &blind(42));
        moved.artifact_offset = 5;
        assert_ne!(base, table_hash(&[moved, red(1, &leaf_hex(7))]));
        // Different leaf value.
        assert_ne!(
            base,
            table_hash(&[rev(0, &blind(42)), red(1, &leaf_hex(8))])
        );
    }

    #[test]
    fn signature_binds_the_partition_flag() {
        // Mandatory regression: flip a segment's revealed→redacted role on an
        // otherwise-valid bundle (kept structurally valid) and assert the signature
        // check fails — the table_hash changes, so the old signature no longer verifies.
        let mut b = sample();
        b.segments[0] = red(0, &leaf_hex(3)); // was revealed id 0
        assert_eq!(
            verify(&b, &key().verifying_key()),
            Err(V4Error::SignatureInvalid)
        );
    }

    #[test]
    fn nullifier_tamper_is_detected() {
        let mut b = sample();
        b.nullifier = leaf_hex(0xaa); // valid hex, wrong value
        assert_eq!(
            verify(&b, &key().verifying_key()),
            Err(V4Error::NullifierMismatch)
        );
    }

    #[test]
    fn wrong_key_fails() {
        let b = sample();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert_eq!(
            verify(&b, &other.verifying_key()),
            Err(V4Error::SignatureInvalid)
        );
    }

    #[test]
    fn rejects_noncanonical_leaf_hex() {
        // Uppercase hex is non-canonical. Use a value with hex LETTERS (0xab) so
        // to_uppercase() actually changes it (an all-digit value would be a no-op).
        let upper = leaf_hex(0xab).to_uppercase();
        assert!(upper.contains('A'), "test value must contain a hex letter");
        let segs = vec![rev(0, &blind(42)), red(1, &upper)];
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "text-line", "12345", segs, &key().to_bytes()),
            Err(V4Error::NonCanonicalHex { field: "leaf_hex" })
        ));
    }

    #[test]
    fn rejects_noncanonical_blinding_and_recipient() {
        // Uppercase blinding.
        let segs = vec![rev(0, &blind(0xab).to_uppercase()), rev(1, &blind(7))];
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "text-line", "12345", segs, &key().to_bytes()),
            Err(V4Error::NonCanonicalHex {
                field: "blinding_hex"
            })
        ));
        // Short blinding.
        let segs = vec![rev(0, "42"), rev(1, &blind(7))];
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "text-line", "12345", segs, &key().to_bytes()),
            Err(V4Error::NonCanonicalHex {
                field: "blinding_hex"
            })
        ));
        // Leading-zero recipient.
        let segs = vec![rev(0, &blind(42)), rev(1, &blind(7))];
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "text-line", "0123", segs, &key().to_bytes()),
            Err(V4Error::NonCanonicalDecimal {
                field: "recipient_id"
            })
        ));
    }

    #[test]
    fn accepts_any_32_byte_root_and_leaf() {
        // V4 values are BLAKE3 outputs, not field elements: an all-0xff root and
        // leaf (>= the BN254 modulus) are canonical.
        let ff = "f".repeat(64);
        let segs = vec![rev(0, &blind(1)), red(1, &ff)];
        let b = assemble_and_sign(&ff, "text-line", "1", segs, &key().to_bytes()).unwrap();
        assert_eq!(verify(&b, &key().verifying_key()), Ok(()));
    }

    #[test]
    fn rejects_other_versions() {
        let mut b = sample();
        b.version = 3;
        assert_eq!(
            verify(&b, &key().verifying_key()),
            Err(V4Error::UnsupportedVersion(3))
        );
    }

    #[test]
    fn json_carries_version_and_hex_blindings() {
        let v = serde_json::to_value(sample()).unwrap();
        assert_eq!(v["version"], 4);
        assert_eq!(v["segments"][0]["blinding_hex"], blind(42));
        assert!(v["segments"][0].get("blinding_decimal").is_none());
    }

    #[test]
    fn rejects_wrong_optional_fields_and_ordering() {
        // Redacted segment carrying a blinding.
        let mut bad = red(1, &leaf_hex(7));
        bad.blinding_hex = Some(blind(9));
        assert!(matches!(
            assemble_and_sign(
                &leaf_hex(5),
                "text-line",
                "1",
                vec![rev(0, &blind(1)), bad],
                &key().to_bytes()
            ),
            Err(V4Error::UnexpectedBlinding(1))
        ));
        // Non-ascending ids.
        assert!(matches!(
            assemble_and_sign(
                &leaf_hex(5),
                "text-line",
                "1",
                vec![rev(1, &blind(1)), rev(1, &blind(2))],
                &key().to_bytes()
            ),
            Err(V4Error::NonAscendingIds(1))
        ));
    }

    #[test]
    fn ooxml_requires_dense_ids_and_labels() {
        // Sparse ids are rejected for ooxml-part.
        let mut a = rev(0, &blind(1));
        a.label = Some("[Content_Types].xml".to_string());
        let mut b = rev(2, &blind(2));
        b.label = Some("word/document.xml".to_string());
        assert!(matches!(
            assemble_and_sign(
                &leaf_hex(5),
                "ooxml-part",
                "1",
                vec![a, b],
                &key().to_bytes()
            ),
            Err(V4Error::BadOoxmlStructure(1))
        ));
        // Empty-string label is also rejected (same as None for the hash).
        let mut c = rev(0, &blind(1));
        c.label = Some("".to_string());
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "ooxml-part", "1", vec![c], &key().to_bytes()),
            Err(V4Error::BadOoxmlStructure(0))
        ));
    }

    #[test]
    fn rejects_zero_segments() {
        assert!(matches!(
            assemble_and_sign(&leaf_hex(5), "text-line", "1", vec![], &key().to_bytes()),
            Err(V4Error::CountMismatch {
                declared: 0,
                actual: 0
            })
        ));
    }

    #[test]
    fn cap_boundary() {
        // Pin the operational verifier cap (resource-exhaustion guard).
        assert_eq!(MAX_REDACTION_SEGMENTS, 65_536);
        assert_eq!(MAX_REDACTION_SEGMENTS, 1u32 << 16);

        // Verify the error variant and message for an over-cap count.
        let e = V4Error::TooManySegments {
            found: MAX_REDACTION_SEGMENTS + 1,
            max: MAX_REDACTION_SEGMENTS,
        };
        let msg = e.to_string();
        assert!(msg.contains("65537"), "found count must appear: {msg}");
        assert!(msg.contains("65536"), "max must appear: {msg}");
    }

    #[test]
    fn bundle_json_roundtrips() {
        use olympus_crypto::canonical::canonicalize_bytes;
        let b = sample();
        let json = serde_json::to_vec(&b).unwrap();
        let canonical = canonicalize_bytes(&json).unwrap();
        let back: V4Bundle = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(b, back);
        assert_eq!(verify(&back, &key().verifying_key()), Ok(()));
    }
}
