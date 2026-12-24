// SPDX-License-Identifier: Apache-2.0

//! The ADR-0030 **redaction segment table** that every V5 bundle signs: the
//! wire segment row, the canonical-form rules a table must meet, and the table
//! hash.
//!
//! Leaves, the fold root and revealed blindings are raw 32-byte BLAKE3 outputs
//! rendered as lowercase 64-hex. Values are signed as those canonical text
//! renderings, and malleability is closed by the reject rules below. The byte
//! layout lives in `olympus_crypto::redaction_v4`; the `:V4` domain tag below
//! is that table's own name and is part of every V5 bundle's signed bytes, so
//! it must not change:
//!
//! ```text
//! table_hash = BLAKE3( OLY:REDACTION:TABLE:V4
//!                || for each segment in ascending segment_id:
//!                     u32_be(segment_id) || u8(redacted) || u64_be(offset)
//!                     || u64_be(length) || lp(label) || lp(redacted ? leaf_hex : blinding_hex) )
//! nullifier  = BLAKE3( OLY:REDACTION:NULLIFIER:V1 || original_root(32 raw)
//!                || table_hash(32 raw) || lp(recipient_id_dec) )
//! ```
//!
//! The signed bundle itself is V5 ([`super::bundle_v5`]). The Ed25519-signed
//! V4 bundle that used to wrap this table is retired, and no verifier accepts
//! it any more.

use num_bigint::BigUint;
use olympus_crypto::redaction_v4::{redaction_nullifier, table_hash_v4, RedactionTableEntryV4};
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

/// One row of a redaction segment table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSegment {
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

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TableError {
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
}

// ── Canonical-form validators (ADR-0030 §2 "reject, do not reduce") ───────────

/// Validate a canonical lowercase 64-hex string and return the 32 raw bytes.
/// Rejects uppercase, wrong length and non-hex. Every 32-byte value is a valid
/// BLAKE3 output, so there is no range check.
pub(super) fn validate_hex32(field: &'static str, s: &str) -> Result<[u8; 32], TableError> {
    let ok_chars = s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !ok_chars {
        return Err(TableError::NonCanonicalHex { field });
    }
    let raw = hex::decode(s).map_err(|_| TableError::NonCanonicalHex { field })?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| TableError::NonCanonicalHex { field })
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
fn validate_recipient_decimal(s: &str) -> Result<(), TableError> {
    let field = "recipient_id";
    if s.len() > MAX_DECIMAL_LEN || !is_canonical_decimal(s) {
        return Err(TableError::NonCanonicalDecimal { field });
    }
    let v =
        BigUint::parse_bytes(s.as_bytes(), 10).ok_or(TableError::NonCanonicalDecimal { field })?;
    if v >= bn254_fr_modulus() {
        return Err(TableError::NonCanonicalDecimal { field });
    }
    Ok(())
}

/// Validate the whole segment table + scalar fields and return the raw
/// 32-byte `original_root`. Enforces strictly-ascending-unique ids (dense
/// `0..N-1` with a label per entry only for `ooxml-part`) and the correct
/// optional fields. `bundle_v5` applies these rules after its own version
/// check.
pub(super) fn validate_table(
    original_root: &str,
    format: &str,
    segment_count: u32,
    recipient_id: &str,
    segments: &[TableSegment],
) -> Result<[u8; 32], TableError> {
    if segment_count == 0 || segment_count as usize != segments.len() {
        return Err(TableError::CountMismatch {
            declared: segment_count,
            actual: segments.len(),
        });
    }
    if segment_count > MAX_REDACTION_SEGMENTS {
        return Err(TableError::TooManySegments {
            found: segment_count,
            max: MAX_REDACTION_SEGMENTS,
        });
    }
    if !FORMAT_TAGS.contains(&format) {
        return Err(TableError::BadFormat);
    }
    let root_raw = validate_hex32("original_root", original_root)?;
    validate_recipient_decimal(recipient_id)?;

    let ooxml = format == "ooxml-part";
    let mut prev: Option<u32> = None;
    for (i, s) in segments.iter().enumerate() {
        if let Some(p) = prev {
            if s.segment_id <= p {
                return Err(TableError::NonAscendingIds(i));
            }
        }
        prev = Some(s.segment_id);

        if ooxml && (s.segment_id as usize != i || s.label.as_deref().is_none_or(str::is_empty)) {
            return Err(TableError::BadOoxmlStructure(i));
        }

        if s.redacted {
            let leaf = s
                .leaf_hex
                .as_deref()
                .ok_or(TableError::MissingLeafHex(s.segment_id))?;
            validate_hex32("leaf_hex", leaf)?;
            if s.blinding_hex.is_some() {
                return Err(TableError::UnexpectedBlinding(s.segment_id));
            }
        } else {
            let b = s
                .blinding_hex
                .as_deref()
                .ok_or(TableError::MissingBlinding(s.segment_id))?;
            validate_hex32("blinding_hex", b)?;
            if s.leaf_hex.is_some() {
                return Err(TableError::UnexpectedLeafHex(s.segment_id));
            }
        }
    }
    Ok(root_raw)
}

// ── Encodings ────────────────────────────────────────────────────────────────
//
// The byte layout is the single source of truth in `olympus_crypto::redaction_v4`
// (the producer and both offline verifiers consume the identical encoders); this
// module only maps the wire `TableSegment` onto `RedactionTableEntryV4`.

/// `table_hash` over `segments` in the given (ascending) order. Only called after
/// [`validate_table`], so the required `leaf_hex`/`blinding_hex` are present.
/// `value_hex` is `leaf_hex` when redacted, else `blinding_hex`; an absent
/// `label` frames as empty.
pub(super) fn table_hash(segments: &[TableSegment]) -> [u8; 32] {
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

// ── Unsigned tables (test-vector fixtures) ───────────────────────────────────

/// A validated segment table with its nullifier and no signature: every field
/// of a V5 bundle except `version` and `slh_dsa`. The cross-language fixture
/// generators write these, and `olympus-crypto`'s
/// `gen_redaction_v5_bundle_vectors` signs them as V5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedTable {
    /// 64-char lowercase hex of the committed variable-depth fold root.
    pub original_root: String,
    /// Frozen segment-format tag.
    pub format: String,
    pub segment_count: u32,
    /// Canonical decimal recipient field element.
    pub recipient_id: String,
    pub segments: Vec<TableSegment>,
    /// 64-char lowercase hex BLAKE3 nullifier.
    pub nullifier: String,
}

/// Validate `segments` under the table rules and compute the nullifier.
pub fn unsigned_table(
    original_root: &str,
    format: &str,
    recipient_id: &str,
    segments: Vec<TableSegment>,
) -> Result<UnsignedTable, TableError> {
    let n = segments.len() as u32;
    let root_raw = validate_table(original_root, format, n, recipient_id, &segments)?;
    let th = table_hash(&segments);
    let nullifier = hex::encode(redaction_nullifier(&root_raw, &th, recipient_id));
    Ok(UnsignedTable {
        original_root: original_root.to_string(),
        format: format.to_string(),
        segment_count: n,
        recipient_id: recipient_id.to_string(),
        segments,
        nullifier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(id: u32, blinding: &str) -> TableSegment {
        TableSegment {
            segment_id: id,
            redacted: false,
            artifact_offset: 0,
            artifact_length: 10,
            label: None,
            blinding_hex: Some(blinding.to_string()),
            leaf_hex: None,
        }
    }

    fn red(id: u32, leaf: &str) -> TableSegment {
        TableSegment {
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

    fn check(
        root: &str,
        format: &str,
        recipient: &str,
        segs: Vec<TableSegment>,
    ) -> Result<UnsignedTable, TableError> {
        unsigned_table(root, format, recipient, segs)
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
        // Different label.
        let mut labelled = rev(0, &blind(42));
        labelled.label = Some("x".to_string());
        assert_ne!(base, table_hash(&[labelled, red(1, &leaf_hex(7))]));
    }

    #[test]
    fn nullifier_binds_root_table_and_recipient() {
        let segs = || vec![rev(0, &blind(42)), red(1, &leaf_hex(7))];
        let base = check(&leaf_hex(5), "text-line", "12345", segs()).unwrap();
        assert_ne!(
            base.nullifier,
            check(&leaf_hex(6), "text-line", "12345", segs())
                .unwrap()
                .nullifier
        );
        assert_ne!(
            base.nullifier,
            check(&leaf_hex(5), "text-line", "12346", segs())
                .unwrap()
                .nullifier
        );
        let other = vec![rev(0, &blind(43)), red(1, &leaf_hex(7))];
        assert_ne!(
            base.nullifier,
            check(&leaf_hex(5), "text-line", "12345", other)
                .unwrap()
                .nullifier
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
            check(&leaf_hex(5), "text-line", "12345", segs),
            Err(TableError::NonCanonicalHex { field: "leaf_hex" })
        ));
    }

    #[test]
    fn rejects_noncanonical_blinding_and_recipient() {
        // Uppercase blinding.
        let segs = vec![rev(0, &blind(0xab).to_uppercase()), rev(1, &blind(7))];
        assert!(matches!(
            check(&leaf_hex(5), "text-line", "12345", segs),
            Err(TableError::NonCanonicalHex {
                field: "blinding_hex"
            })
        ));
        // Short blinding.
        let segs = vec![rev(0, "42"), rev(1, &blind(7))];
        assert!(matches!(
            check(&leaf_hex(5), "text-line", "12345", segs),
            Err(TableError::NonCanonicalHex {
                field: "blinding_hex"
            })
        ));
        // Leading-zero recipient.
        let segs = vec![rev(0, &blind(42)), rev(1, &blind(7))];
        assert!(matches!(
            check(&leaf_hex(5), "text-line", "0123", segs),
            Err(TableError::NonCanonicalDecimal {
                field: "recipient_id"
            })
        ));
    }

    #[test]
    fn accepts_any_32_byte_root_and_leaf() {
        // Table values are BLAKE3 outputs, not field elements: an all-0xff root
        // and leaf (>= the BN254 modulus) are canonical.
        let ff = "f".repeat(64);
        let segs = vec![rev(0, &blind(1)), red(1, &ff)];
        assert!(check(&ff, "text-line", "1", segs).is_ok());
    }

    #[test]
    fn json_carries_hex_blindings_and_no_version() {
        let segs = vec![rev(0, &blind(42)), red(1, &leaf_hex(7))];
        let v = serde_json::to_value(check(&leaf_hex(5), "text-line", "1", segs).unwrap()).unwrap();
        assert_eq!(v["segments"][0]["blinding_hex"], blind(42));
        assert!(v["segments"][0].get("blinding_decimal").is_none());
        assert!(v.get("version").is_none());
        assert!(v.get("signature_hex").is_none());
    }

    #[test]
    fn rejects_wrong_optional_fields_and_ordering() {
        // Redacted segment carrying a blinding.
        let mut bad = red(1, &leaf_hex(7));
        bad.blinding_hex = Some(blind(9));
        assert!(matches!(
            check(&leaf_hex(5), "text-line", "1", vec![rev(0, &blind(1)), bad]),
            Err(TableError::UnexpectedBlinding(1))
        ));
        // Non-ascending ids.
        assert!(matches!(
            check(
                &leaf_hex(5),
                "text-line",
                "1",
                vec![rev(1, &blind(1)), rev(1, &blind(2))]
            ),
            Err(TableError::NonAscendingIds(1))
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
            check(&leaf_hex(5), "ooxml-part", "1", vec![a, b]),
            Err(TableError::BadOoxmlStructure(1))
        ));
        // Empty-string label is also rejected (same as None for the hash).
        let mut c = rev(0, &blind(1));
        c.label = Some("".to_string());
        assert!(matches!(
            check(&leaf_hex(5), "ooxml-part", "1", vec![c]),
            Err(TableError::BadOoxmlStructure(0))
        ));
    }

    #[test]
    fn rejects_zero_segments_and_unknown_formats() {
        assert!(matches!(
            check(&leaf_hex(5), "text-line", "1", vec![]),
            Err(TableError::CountMismatch {
                declared: 0,
                actual: 0
            })
        ));
        assert!(matches!(
            check(&leaf_hex(5), "pdf", "1", vec![rev(0, &blind(1))]),
            Err(TableError::BadFormat)
        ));
    }

    #[test]
    fn cap_boundary() {
        // Pin the operational verifier cap (resource-exhaustion guard).
        assert_eq!(MAX_REDACTION_SEGMENTS, 65_536);
        assert_eq!(MAX_REDACTION_SEGMENTS, 1u32 << 16);

        // Verify the error variant and message for an over-cap count.
        let e = TableError::TooManySegments {
            found: MAX_REDACTION_SEGMENTS + 1,
            max: MAX_REDACTION_SEGMENTS,
        };
        let msg = e.to_string();
        assert!(msg.contains("65537"), "found count must appear: {msg}");
        assert!(msg.contains("65536"), "max must appear: {msg}");
    }

    #[test]
    fn unsigned_table_json_roundtrips() {
        use olympus_crypto::canonical::canonicalize_bytes;
        let segs = vec![rev(0, &blind(42)), red(1, &leaf_hex(7))];
        let t = check(&leaf_hex(5), "text-line", "12345", segs).unwrap();
        let json = serde_json::to_vec(&t).unwrap();
        let canonical = canonicalize_bytes(&json).unwrap();
        let back: UnsignedTable = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(t, back);
    }
}
