// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 5: the V5 redaction bundle payload and its post-quantum
//! issuer signature.
//!
//! The segment table, the table hash and the nullifier are V4's
//! ([`crate::redaction_v4`]). Only the payload domain changes, and the
//! Ed25519 signature becomes an SLH-DSA-SHA2-256s one:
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

use crate::length_prefixed as lp;
use crate::redaction_v4::{signing_message_with_prefix, Hash32};
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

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

/// The signed V5 payload. Same layout as
/// [`crate::redaction_v4::signing_message_v4`] under the V5 domain.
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
    use crate::redaction_v4::signing_message_v4;
    use serde_json::Value;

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
    fn payload_is_the_v4_layout_under_the_v5_domain() {
        let table_hash = [0x33; 32];
        let v4 = signing_message_v4("ab", "text-line", 3, "r", &table_hash);
        let v5 = signing_message_v5("ab", "text-line", 3, "r", &table_hash);
        assert_eq!(
            &v5[REDACTION_BUNDLE_V5_PREFIX.len()..],
            &v4[b"OLY:REDACTION_BUNDLE:V4".len()..]
        );
        assert!(v5.starts_with(REDACTION_BUNDLE_V5_PREFIX));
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
    fn a_v4_payload_does_not_verify_as_v5() {
        let issuer = key(7);
        let table_hash = [0x33; 32];
        let v4 = signing_message_v4("ab", "text-line", 3, "r", &table_hash);
        let v5 = signing_message_v5("ab", "text-line", 3, "r", &table_hash);
        let signed = sign_redaction_v5(&issuer, &v4, &[0x5a; 32]).unwrap();
        assert_eq!(
            verify_redaction_v5(&issuer.public_key_bytes(), &v5, &signed),
            Err(RedactionPqVerificationError::InvalidSignature)
        );
    }
}
