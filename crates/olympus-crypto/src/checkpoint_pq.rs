// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0046 SLH-DSA-SHA2-256s checkpoint signing and pinned-key verification.

use crate::length_prefixed;
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

pub const CHECKPOINT_PQ_SUITE: &str = "slh-dsa-sha2-256s";
const CHECKPOINT_PQ_DOMAIN_V1: &[u8] = b"OLY:CHECKPOINT:PQ:V1";
const CHECKPOINT_PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:CHECKPOINT:PQ:KEY:V1";

/// Unreduced BLAKE3 digests reconstructed from the checkpoint and attestations.
pub struct CheckpointPqDigests {
    pub statement: [u8; 32],
    pub transition: [u8; 32],
    pub smt_root: [u8; 32],
}

impl CheckpointPqDigests {
    fn message(&self, key_id: &[u8; 32]) -> [u8; 32] {
        checkpoint_pq_message(
            CHECKPOINT_PQ_SUITE,
            key_id,
            &self.statement,
            &self.transition,
            &self.smt_root,
        )
    }
}

/// Signature and key ID. The verifier supplies the trusted public key separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointPqSignature {
    pub key_id: [u8; 32],
    pub signature: Vec<u8>,
}

/// BLAKE3 of the V1 key domain followed by the fixed 64-byte FIPS 205 public key.
pub fn checkpoint_pq_key_id(public_key: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHECKPOINT_PQ_KEY_DOMAIN_V1);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// Sign a checkpoint with the hedged FIPS 205 variant. Supply fresh OS
/// randomness for each call. The v1 digest domain is also the FIPS 205 context.
pub fn sign_checkpoint_pq(
    key: &SlhDsaSigningKey,
    digests: &CheckpointPqDigests,
    randomizer: &[u8; 32],
) -> Result<CheckpointPqSignature, SlhDsaSigningError> {
    let key_id = checkpoint_pq_key_id(
        &key.public_key_bytes()
            .try_into()
            .map_err(|_| SlhDsaSigningError)?,
    );
    let signature = key.sign_hedged(
        &digests.message(&key_id),
        CHECKPOINT_PQ_DOMAIN_V1,
        randomizer,
    )?;
    Ok(CheckpointPqSignature { key_id, signature })
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CheckpointPqVerificationError {
    #[error("invalid SLH-DSA-SHA2-256s checkpoint public key")]
    MalformedPublicKey,
    #[error("checkpoint key ID does not match the trusted SLH-DSA key")]
    KeyIdMismatch,
    #[error("invalid SLH-DSA-SHA2-256s checkpoint signature encoding")]
    MalformedSignature,
    #[error("SLH-DSA-SHA2-256s checkpoint signature verification failed")]
    InvalidSignature,
}

/// Verify the SLH-DSA leg against the caller's eligible, independently trusted
/// key. The caller also verifies the BJJ signatures and applies trust policy.
pub fn verify_checkpoint_pq(
    trusted_public_key: &[u8],
    digests: &CheckpointPqDigests,
    signed: &CheckpointPqSignature,
) -> Result<(), CheckpointPqVerificationError> {
    use CheckpointPqVerificationError::*;

    let trusted_public_key: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] = trusted_public_key
        .try_into()
        .map_err(|_| MalformedPublicKey)?;
    if checkpoint_pq_key_id(trusted_public_key) != signed.key_id {
        return Err(KeyIdMismatch);
    }
    if signed.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return Err(MalformedSignature);
    }
    let key = VerifyingKey::<Sha2_256s>::try_from(trusted_public_key.as_slice())
        .map_err(|_| MalformedPublicKey)?;
    let signature = Signature::<Sha2_256s>::try_from(signed.signature.as_slice())
        .map_err(|_| MalformedSignature)?;
    key.try_verify_with_context(
        &digests.message(&signed.key_id),
        CHECKPOINT_PQ_DOMAIN_V1,
        &signature,
    )
    .map_err(|_| InvalidSignature)
}

/// Commit to the pinned signature suite and key ID, the scoped checkpoint
/// statement, and both attestation messages.
///
/// The preimage is the domain tag, the UTF-8 suite with a u32 big-endian
/// length prefix, then the key ID, statement digest, transition digest and
/// SMT root attestation digest (each exactly 32 bytes, in that order).
/// Use the unreduced BLAKE3 digests before conversion to Baby Jubjub scalars.
/// Callers resolve the key through trusted policy and reconstruct the three
/// digests from the checkpoint and attestations they are verifying.
pub fn checkpoint_pq_message(
    suite: &str,
    key_id: &[u8; 32],
    statement_digest: &[u8; 32],
    transition_digest: &[u8; 32],
    smt_root_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHECKPOINT_PQ_DOMAIN_V1);
    hasher.update(&length_prefixed(suite.as_bytes()));
    hasher.update(key_id);
    hasher.update(statement_digest);
    hasher.update(transition_digest);
    hasher.update(smt_root_digest);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_signature_matches_shared_vector_and_requires_the_pin() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/checkpoint_pq_v1.json"
        ))
        .unwrap();
        let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
        let mut digests = CheckpointPqDigests {
            statement: bytes("statement_v2_digest_hex").try_into().unwrap(),
            transition: bytes("transition_digest_hex").try_into().unwrap(),
            smt_root: bytes("smt_root_digest_hex").try_into().unwrap(),
        };
        let pinned_key = bytes("public_key_hex");
        let expected = CheckpointPqSignature {
            key_id: bytes("key_id_hex").try_into().unwrap(),
            signature: bytes("signature_hex"),
        };
        verify_checkpoint_pq(&pinned_key, &digests, &expected).unwrap();

        let raw =
            slh_dsa::SigningKey::<Sha2_256s>::slh_keygen_internal(&[1; 32], &[2; 32], &[3; 32]);
        let key = SlhDsaSigningKey::from_bytes(raw.to_bytes().as_slice()).unwrap();
        assert_eq!(
            sign_checkpoint_pq(&key, &digests, &[4; 32]).unwrap(),
            expected
        );

        let mut other_key = pinned_key.clone();
        other_key[0] ^= 1;
        assert_eq!(
            verify_checkpoint_pq(&other_key, &digests, &expected),
            Err(CheckpointPqVerificationError::KeyIdMismatch)
        );
        let mut changed = expected.clone();
        changed.key_id[0] ^= 1;
        assert_eq!(
            verify_checkpoint_pq(&pinned_key, &digests, &changed),
            Err(CheckpointPqVerificationError::KeyIdMismatch)
        );
        for length in [
            0,
            expected.signature.len() - 1,
            expected.signature.len() + 1,
        ] {
            let mut malformed = expected.clone();
            malformed.signature.resize(length, 0);
            assert_eq!(
                verify_checkpoint_pq(&pinned_key, &digests, &malformed),
                Err(CheckpointPqVerificationError::MalformedSignature)
            );
        }

        changed = expected.clone();
        changed.signature[0] ^= 1;
        assert_eq!(
            verify_checkpoint_pq(&pinned_key, &digests, &changed),
            Err(CheckpointPqVerificationError::InvalidSignature)
        );
        digests.transition[0] ^= 1;
        assert_eq!(
            verify_checkpoint_pq(&pinned_key, &digests, &expected),
            Err(CheckpointPqVerificationError::InvalidSignature)
        );
    }
    use serde_json::Value;

    #[test]
    fn checkpoint_pq_message_matches_shared_vector_and_binds_each_input() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/checkpoint_pq_v1.json"
        ))
        .unwrap();
        let suite = vector["suite"].as_str().unwrap();
        let decode_digest = |field: &str| -> [u8; 32] {
            hex::decode(vector[field].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let key_id = decode_digest("key_id_hex");
        let statement = decode_digest("statement_v2_digest_hex");
        let transition = decode_digest("transition_digest_hex");
        let smt = decode_digest("smt_root_digest_hex");
        let expected = decode_digest("digest_hex");
        let preimage = hex::decode(vector["preimage_hex"].as_str().unwrap()).unwrap();
        assert_eq!(*blake3::hash(&preimage).as_bytes(), expected);
        assert_eq!(
            checkpoint_pq_message(suite, &key_id, &statement, &transition, &smt),
            expected
        );

        let mut changed_suite = suite.as_bytes().to_vec();
        changed_suite[0] ^= 1;
        let changed_suite = std::str::from_utf8(&changed_suite).unwrap();
        assert_ne!(
            checkpoint_pq_message(changed_suite, &key_id, &statement, &transition, &smt),
            expected
        );
        let fields = [key_id, statement, transition, smt];
        for index in 0..fields.len() {
            let mut changed = fields;
            changed[index][0] ^= 1;
            let [key_id, statement, transition, smt] = changed;
            assert_ne!(
                checkpoint_pq_message(suite, &key_id, &statement, &transition, &smt),
                expected,
                "digest must bind field {index}"
            );
        }
    }
}
