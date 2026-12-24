// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 5 **V5 redaction bundle**: the ADR-0030 segment table,
//! payload and nullifier, signed by a dedicated SLH-DSA-SHA2-256s redaction
//! issuer key. It replaced the Ed25519-signed V4 bundle, which is retired.
//!
//! The table rules, the table hash and the nullifier live in
//! [`super::table`]; the payload domain is `OLY:REDACTION_BUNDLE:V5`. The byte layout of the payload, the key ID and
//! the signed digest lives in `olympus_crypto::redaction_v5`:
//!
//! ```text
//! payload = OLY:REDACTION_BUNDLE:V5 || lp(original_root_hex) || lp(format)
//!           || u32_be(N) || lp(recipient_id_dec) || table_hash(32 raw)
//! key_id  = BLAKE3(OLY:REDACTION:PQ:KEY:V1 || public_key)
//! digest  = BLAKE3(OLY:REDACTION:PQ:V1 || lp(key_id) || BLAKE3(payload))
//! ```
//!
//! The JSON carries `"version": 5` and an `slh_dsa` block with the suite, the
//! signer's key ID and the signature. A verifier looks the key ID up in its
//! own pinned key set and never trusts a key carried in the bundle; the
//! bundle carries none.
//!
//! The direct and staged redaction endpoints both issue this format.

use olympus_crypto::redaction_v4::redaction_nullifier;
use olympus_crypto::redaction_v5::{
    sign_redaction_v5, signing_message_v5, verify_redaction_v5, RedactionPqPublicKey,
    RedactionPqSignature, RedactionPqVerificationError, REDACTION_PQ_SUITE,
};
use olympus_crypto::signature_envelope::{SlhDsaSigningKey, SLH_DSA_SHA2_256S_SIGNATURE_LEN};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use super::table::{table_hash, validate_hex32, validate_table, TableError, TableSegment};

/// The only bundle version this module mints or accepts.
pub const BUNDLE_VERSION: u32 = 5;

/// The issuer's post-quantum signature over the V5 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V5IssuerSignature {
    /// Always [`REDACTION_PQ_SUITE`].
    pub suite: String,
    /// 64-char lowercase hex key ID of the signer.
    pub key_id_hex: String,
    /// Lowercase hex SLH-DSA-SHA2-256s signature.
    pub signature_hex: String,
}

/// A complete V5 redaction bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V5Bundle {
    /// Always [`BUNDLE_VERSION`].
    pub version: u32,
    /// 64-char lowercase hex of the committed variable-depth fold root.
    pub original_root: String,
    /// Frozen segment-format tag.
    pub format: String,
    pub segment_count: u32,
    /// Canonical decimal recipient field element.
    pub recipient_id: String,
    pub segments: Vec<TableSegment>,
    /// 64-char lowercase hex BLAKE3 nullifier (derived; recompute-and-check).
    pub nullifier: String,
    pub slh_dsa: V5IssuerSignature,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum V5Error {
    #[error("bundle version {0} is not {BUNDLE_VERSION}")]
    UnsupportedVersion(u32),
    /// The segment table or a scalar field breaks a table rule.
    #[error(transparent)]
    Table(#[from] TableError),
    #[error("signature suite {0:?} is not {REDACTION_PQ_SUITE}")]
    UnsupportedSuite(String),
    #[error("SLH-DSA signature is not canonical lowercase hex of the right length")]
    BadSignatureEncoding,
    #[error("redaction key ID is not pinned")]
    UntrustedKey,
    #[error(transparent)]
    Signature(#[from] RedactionPqVerificationError),
    #[error("nullifier mismatch: recomputed value differs from the bundle field")]
    NullifierMismatch,
    #[error("SLH-DSA signing failed: {0}")]
    Signing(String),
}

/// Build a signed V5 bundle: validate the table, compute `table_hash` and the
/// nullifier, and sign with fresh OS randomness (hedged FIPS 205).
pub fn assemble_and_sign(
    original_root: &str,
    format: &str,
    recipient_id: &str,
    segments: Vec<TableSegment>,
    signing_key: &SlhDsaSigningKey,
) -> Result<V5Bundle, V5Error> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| V5Error::Signing(format!("OS randomness unavailable: {e}")))?;
    assemble_and_sign_with(
        original_root,
        format,
        recipient_id,
        segments,
        signing_key,
        &randomizer,
    )
}

fn assemble_and_sign_with(
    original_root: &str,
    format: &str,
    recipient_id: &str,
    segments: Vec<TableSegment>,
    signing_key: &SlhDsaSigningKey,
    randomizer: &[u8; 32],
) -> Result<V5Bundle, V5Error> {
    let n = segments.len() as u32;
    let root_raw = validate_table(original_root, format, n, recipient_id, &segments)?;
    let th = table_hash(&segments);
    let payload = signing_message_v5(original_root, format, n, recipient_id, &th);
    let signed = sign_redaction_v5(signing_key, &payload, randomizer)
        .map_err(|e| V5Error::Signing(e.to_string()))?;
    let nullifier = hex::encode(redaction_nullifier(&root_raw, &th, recipient_id));
    Ok(V5Bundle {
        version: BUNDLE_VERSION,
        original_root: original_root.to_string(),
        format: format.to_string(),
        segment_count: n,
        recipient_id: recipient_id.to_string(),
        segments,
        nullifier,
        slh_dsa: V5IssuerSignature {
            suite: REDACTION_PQ_SUITE.to_string(),
            key_id_hex: hex::encode(signed.key_id),
            signature_hex: hex::encode(signed.signature),
        },
    })
}

/// Verify a V5 bundle's structure, SLH-DSA signature and nullifier against
/// the verifier's pinned redaction keys (key ID → public key, as
/// [`super::pq::trusted_keys`] returns them). Does **not** rebuild leaves from
/// an artifact; that is the offline recipient verifier (ADR-0030 §3).
pub fn verify(
    bundle: &V5Bundle,
    trusted: &[([u8; 32], RedactionPqPublicKey)],
) -> Result<(), V5Error> {
    if bundle.version != BUNDLE_VERSION {
        return Err(V5Error::UnsupportedVersion(bundle.version));
    }
    let root_raw = validate_table(
        &bundle.original_root,
        &bundle.format,
        bundle.segment_count,
        &bundle.recipient_id,
        &bundle.segments,
    )?;
    let sig = &bundle.slh_dsa;
    if sig.suite != REDACTION_PQ_SUITE {
        return Err(V5Error::UnsupportedSuite(sig.suite.clone()));
    }
    let key_id = validate_hex32("slh_dsa.key_id_hex", &sig.key_id_hex)?;
    let signature = decode_signature(&sig.signature_hex)?;
    let public_key = trusted
        .iter()
        .find(|(id, _)| *id == key_id)
        .map(|(_, pk)| pk)
        .ok_or(V5Error::UntrustedKey)?;

    let th = table_hash(&bundle.segments);
    let payload = signing_message_v5(
        &bundle.original_root,
        &bundle.format,
        bundle.segment_count,
        &bundle.recipient_id,
        &th,
    );
    verify_redaction_v5(
        public_key,
        &payload,
        &RedactionPqSignature { key_id, signature },
    )?;

    let expected = hex::encode(redaction_nullifier(&root_raw, &th, &bundle.recipient_id));
    if expected != bundle.nullifier {
        return Err(V5Error::NullifierMismatch);
    }
    Ok(())
}

/// Canonical lowercase hex of exactly one SLH-DSA-SHA2-256s signature.
fn decode_signature(s: &str) -> Result<Vec<u8>, V5Error> {
    let canonical = s.len() == 2 * SLH_DSA_SHA2_256S_SIGNATURE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !canonical {
        return Err(V5Error::BadSignatureEncoding);
    }
    hex::decode(s).map_err(|_| V5Error::BadSignatureEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::redaction::pq::public_key_of;
    use std::sync::OnceLock;

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
    }

    fn pins(seed: u8) -> Vec<([u8; 32], RedactionPqPublicKey)> {
        let (pk, id) = public_key_of(&key(seed)).unwrap();
        vec![(id, pk)]
    }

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

    fn h(n: u8) -> String {
        hex::encode([n; 32])
    }

    /// SLH-DSA-SHA2-256s signing is slow, so the tests share one bundle.
    fn sample() -> &'static V5Bundle {
        static SAMPLE: OnceLock<V5Bundle> = OnceLock::new();
        SAMPLE.get_or_init(|| {
            let segs = vec![rev(0, &h(42)), red(1, &h(7)), rev(2, &h(100))];
            assemble_and_sign_with(&h(5), "text-line", "12345", segs, &key(3), &[0x5a; 32]).unwrap()
        })
    }

    #[test]
    fn assemble_then_verify_roundtrips_through_json() {
        let b = sample();
        assert_eq!(verify(b, &pins(3)), Ok(()));
        let json = serde_json::to_value(b).unwrap();
        assert_eq!(json["version"], 5);
        assert_eq!(json["slh_dsa"]["suite"], REDACTION_PQ_SUITE);
        assert!(json.get("signature_hex").is_none());
        let back: V5Bundle = serde_json::from_value(json).unwrap();
        assert_eq!(verify(&back, &pins(3)), Ok(()));
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_bundle_level() {
        // Audit L6: bundle, issuer-signature block and segment rows are
        // deny_unknown_fields; the round-trip above is the positive control.
        let json = serde_json::to_value(sample()).unwrap();
        for mutate in [
            |j: &mut serde_json::Value| j["extra"] = serde_json::json!(1),
            |j: &mut serde_json::Value| j["slh_dsa"]["extra"] = serde_json::json!(1),
            |j: &mut serde_json::Value| j["segments"][0]["extra"] = serde_json::json!(1),
        ] {
            let mut bad = json.clone();
            mutate(&mut bad);
            let err = serde_json::from_value::<V5Bundle>(bad).unwrap_err();
            assert!(err.to_string().contains("unknown field `extra`"), "{err}");
        }
    }

    #[test]
    fn rejects_a_key_that_is_not_pinned() {
        assert_eq!(verify(sample(), &pins(9)), Err(V5Error::UntrustedKey));
        assert_eq!(verify(sample(), &[]), Err(V5Error::UntrustedKey));
    }

    #[test]
    fn a_pin_under_the_wrong_key_id_fails_the_key_id_check() {
        let (other_pk, _) = public_key_of(&key(9)).unwrap();
        let (_, id) = public_key_of(&key(3)).unwrap();
        assert_eq!(
            verify(sample(), &[(id, other_pk)]),
            Err(V5Error::Signature(
                RedactionPqVerificationError::KeyIdMismatch
            ))
        );
    }

    #[test]
    fn signature_binds_the_partition_flag_and_the_version_domain() {
        let mut b = sample().clone();
        b.segments[0] = red(0, &h(3));
        assert_eq!(
            verify(&b, &pins(3)),
            Err(V5Error::Signature(
                RedactionPqVerificationError::InvalidSignature
            ))
        );

        let mut b = sample().clone();
        b.version = 4;
        assert_eq!(verify(&b, &pins(3)), Err(V5Error::UnsupportedVersion(4)));
    }

    #[test]
    fn nullifier_tamper_is_detected() {
        let mut b = sample().clone();
        b.nullifier = h(0xaa);
        assert_eq!(verify(&b, &pins(3)), Err(V5Error::NullifierMismatch));
    }

    #[test]
    fn rejects_noncanonical_signature_fields() {
        let mut b = sample().clone();
        b.slh_dsa.suite = "ed25519".into();
        assert_eq!(
            verify(&b, &pins(3)),
            Err(V5Error::UnsupportedSuite("ed25519".into()))
        );

        let mut b = sample().clone();
        b.slh_dsa.signature_hex = b.slh_dsa.signature_hex.to_uppercase();
        assert_eq!(verify(&b, &pins(3)), Err(V5Error::BadSignatureEncoding));

        let mut b = sample().clone();
        b.slh_dsa.signature_hex.truncate(64);
        assert_eq!(verify(&b, &pins(3)), Err(V5Error::BadSignatureEncoding));

        let mut b = sample().clone();
        b.slh_dsa.key_id_hex = b.slh_dsa.key_id_hex.to_uppercase();
        assert!(matches!(
            verify(&b, &pins(3)),
            Err(V5Error::Table(TableError::NonCanonicalHex {
                field: "slh_dsa.key_id_hex"
            }))
        ));
    }

    #[test]
    fn applies_the_table_rules() {
        let segs = vec![rev(1, &h(1)), rev(1, &h(2))];
        assert_eq!(
            assemble_and_sign_with(&h(5), "text-line", "1", segs, &key(3), &[0; 32]),
            Err(V5Error::Table(TableError::NonAscendingIds(1)))
        );
    }
}
