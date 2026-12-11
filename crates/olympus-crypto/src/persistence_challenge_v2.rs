// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Persistence-challenge answers over format-3 checkpoints
//! (`OLY:PERSISTENCE:CHALLENGE:V2`, ADR-0031 §4 on ADR-0048 step 4).
//!
//! The V1 answer (crate root, [`crate::persistence_challenge_message`]) was
//! signed with Baby Jubjub and bound the checkpoint by its database ID, its
//! Poseidon `ledger_root` decimal string and a Poseidon ingest receipt. A
//! format-3 checkpoint has none of those: one SLH-DSA signature covers its
//! message ([`crate::checkpoint_pq::checkpoint_pq_message`]), which already
//! commits to the signer's key ID, the shard, the snapshot root and size, the
//! time, the prior root and the shard's SMT root. The V2 answer binds that one
//! 32-byte message instead, and is signed with SLH-DSA-SHA2-256s:
//!
//! ```text
//! message = BLAKE3("OLY:PERSISTENCE:CHALLENGE:V2"
//!     || u16be(challenge_version) || lp(status) || lp(reason)
//!     || lp(nonce) || lp(content_hash) || lp(shard_id)
//!     || u8(has_checkpoint) || [checkpoint_message (32 bytes)]
//!     || lp("slh-dsa-sha2-256s") || answer_key_id (32 bytes)
//!     || u64be(answered_at))
//! ```
//!
//! `lp` is a `u32` big-endian length prefix; `reason` is the empty string on a
//! verdict. The answer key is named by its checkpoint key ID
//! (`BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || pk)`), because the node answers with
//! its checkpoint key, and the key ID is inside the signed message so an
//! answer cannot be re-attributed. The domain is also the FIPS 205 context, so
//! an answer signature is never a checkpoint or quorum signature. As with V1,
//! the public key comes from the verifier's own pin, never from the answer.

use crate::checkpoint_pq::{checkpoint_pq_key_id, CheckpointPqSignature, CHECKPOINT_PQ_SUITE};
use crate::length_prefixed;
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use crate::{PersistenceChallengeReason, PersistenceChallengeStatus};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

/// Domain tag and FIPS 205 context of every V2 answer signature.
pub const PERSISTENCE_CHALLENGE_V2_DOMAIN: &[u8] = b"OLY:PERSISTENCE:CHALLENGE:V2";

/// A V2 persistence-challenge answer: every field the signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceChallengeAnswerV2<'a> {
    pub challenge_version: u16,
    pub status: PersistenceChallengeStatus,
    /// `None` on a verdict; `Some` only on [`PersistenceChallengeStatus::Pending`].
    pub reason: Option<PersistenceChallengeReason>,
    pub nonce: &'a str,
    pub content_hash: &'a str,
    pub shard_id: &'a str,
    /// The `checkpoint_pq_message` of the format-3 checkpoint the answer is
    /// relative to, when the shard has one.
    pub checkpoint_message: Option<[u8; 32]>,
    pub answered_at: u64,
}

/// Why an answer is refused.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum PersistenceChallengeV2Error {
    #[error("a reason is only allowed on a pending answer, and a pending answer needs one")]
    ReasonMismatch,
    #[error("invalid SLH-DSA-SHA2-256s answer public key")]
    MalformedPublicKey,
    #[error("the answer names a key other than the pinned one")]
    KeyIdMismatch,
    #[error("invalid SLH-DSA-SHA2-256s answer signature encoding")]
    MalformedSignature,
    #[error("SLH-DSA-SHA2-256s answer signature verification failed")]
    InvalidSignature,
}

impl PersistenceChallengeV2Error {
    /// Stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ReasonMismatch => "reason_mismatch",
            Self::MalformedPublicKey => "malformed_public_key",
            Self::KeyIdMismatch => "key_id_mismatch",
            Self::MalformedSignature => "malformed_signature",
            Self::InvalidSignature => "invalid_signature",
        }
    }
}

/// Signing can fail on the answer's shape or in the signer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PersistenceChallengeV2SigningError {
    #[error(transparent)]
    Answer(#[from] PersistenceChallengeV2Error),
    #[error(transparent)]
    Signing(#[from] SlhDsaSigningError),
}

fn check_reason(
    answer: &PersistenceChallengeAnswerV2<'_>,
) -> Result<(), PersistenceChallengeV2Error> {
    let pending = answer.status == PersistenceChallengeStatus::Pending;
    if pending != answer.reason.is_some() {
        return Err(PersistenceChallengeV2Error::ReasonMismatch);
    }
    Ok(())
}

/// The 32-byte message an answer signs, under the answering key's ID.
///
/// Refuses a reason on a verdict, or a pending answer without one, instead of
/// signing a pairing that V1 only `debug_assert!`ed.
pub fn persistence_challenge_v2_message(
    answer: &PersistenceChallengeAnswerV2<'_>,
    answer_key_id: &[u8; 32],
) -> Result<[u8; 32], PersistenceChallengeV2Error> {
    check_reason(answer)?;
    let mut h = blake3::Hasher::new();
    h.update(PERSISTENCE_CHALLENGE_V2_DOMAIN);
    h.update(&answer.challenge_version.to_be_bytes());
    h.update(&length_prefixed(answer.status.as_str().as_bytes()));
    h.update(&length_prefixed(
        answer.reason.map_or("", |r| r.as_str()).as_bytes(),
    ));
    h.update(&length_prefixed(answer.nonce.as_bytes()));
    h.update(&length_prefixed(answer.content_hash.as_bytes()));
    h.update(&length_prefixed(answer.shard_id.as_bytes()));
    match &answer.checkpoint_message {
        Some(message) => {
            h.update(&[1]);
            h.update(message);
        }
        None => {
            h.update(&[0]);
        }
    }
    h.update(&length_prefixed(CHECKPOINT_PQ_SUITE.as_bytes()));
    h.update(answer_key_id);
    h.update(&answer.answered_at.to_be_bytes());
    Ok(*h.finalize().as_bytes())
}

/// Sign an answer with the hedged FIPS 205 variant. Supply fresh OS randomness
/// for each call.
pub fn sign_persistence_challenge_v2(
    key: &SlhDsaSigningKey,
    answer: &PersistenceChallengeAnswerV2<'_>,
    randomizer: &[u8; 32],
) -> Result<CheckpointPqSignature, PersistenceChallengeV2SigningError> {
    let public_key: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| SlhDsaSigningError)?;
    let key_id = checkpoint_pq_key_id(&public_key);
    let message = persistence_challenge_v2_message(answer, &key_id)?;
    let signature = key.sign_hedged(&message, PERSISTENCE_CHALLENGE_V2_DOMAIN, randomizer)?;
    Ok(CheckpointPqSignature { key_id, signature })
}

/// Verify an answer under the caller's pinned key. Same order as
/// [`crate::checkpoint_pq::verify_checkpoint_pq`]: key length, key ID,
/// signature length, then the answer's shape and the FIPS 205 verification.
pub fn verify_persistence_challenge_v2(
    trusted_public_key: &[u8],
    answer: &PersistenceChallengeAnswerV2<'_>,
    signed: &CheckpointPqSignature,
) -> Result<(), PersistenceChallengeV2Error> {
    use PersistenceChallengeV2Error::*;

    let trusted_public_key: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] = trusted_public_key
        .try_into()
        .map_err(|_| MalformedPublicKey)?;
    if checkpoint_pq_key_id(trusted_public_key) != signed.key_id {
        return Err(KeyIdMismatch);
    }
    if signed.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return Err(MalformedSignature);
    }
    let message = persistence_challenge_v2_message(answer, &signed.key_id)?;
    let key = VerifyingKey::<Sha2_256s>::try_from(trusted_public_key.as_slice())
        .map_err(|_| MalformedPublicKey)?;
    let signature = Signature::<Sha2_256s>::try_from(signed.signature.as_slice())
        .map_err(|_| MalformedSignature)?;
    key.try_verify_with_context(&message, PERSISTENCE_CHALLENGE_V2_DOMAIN, &signature)
        .map_err(|_| InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(
            &[seed; 32],
            &[seed.wrapping_add(1); 32],
            &[seed.wrapping_add(2); 32],
        )
    }

    fn answer() -> PersistenceChallengeAnswerV2<'static> {
        PersistenceChallengeAnswerV2 {
            challenge_version: 3,
            status: PersistenceChallengeStatus::Proven,
            reason: None,
            nonce: "0011223344556677889900aabbccddeeff0011223344556677889900aabbccdd",
            content_hash: "abababababababababababababababababababababababababababababababab",
            shard_id: "files",
            checkpoint_message: Some([0x5a; 32]),
            answered_at: 1_765_000_000,
        }
    }

    /// The preimage rebuilt byte by byte, independently of the function.
    fn preimage(a: &PersistenceChallengeAnswerV2<'_>, key_id: &[u8; 32]) -> Vec<u8> {
        let lp = |b: &[u8]| {
            let mut v = (b.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(b);
            v
        };
        let mut out = b"OLY:PERSISTENCE:CHALLENGE:V2".to_vec();
        out.extend_from_slice(&a.challenge_version.to_be_bytes());
        out.extend(lp(a.status.as_str().as_bytes()));
        out.extend(lp(a.reason.map_or("", |r| r.as_str()).as_bytes()));
        out.extend(lp(a.nonce.as_bytes()));
        out.extend(lp(a.content_hash.as_bytes()));
        out.extend(lp(a.shard_id.as_bytes()));
        match a.checkpoint_message {
            Some(m) => {
                out.push(1);
                out.extend_from_slice(&m);
            }
            None => out.push(0),
        }
        out.extend(lp(b"slh-dsa-sha2-256s"));
        out.extend_from_slice(key_id);
        out.extend_from_slice(&a.answered_at.to_be_bytes());
        out
    }

    #[test]
    fn message_matches_the_documented_framing_and_a_golden_digest() {
        let a = answer();
        let key_id = [0x11; 32];
        let message = persistence_challenge_v2_message(&a, &key_id).unwrap();
        assert_eq!(message, *blake3::hash(&preimage(&a, &key_id)).as_bytes());
        // Pinned from an independent Python (blake3) computation of the
        // documented preimage, so a framing change cannot pass silently.
        assert_eq!(
            hex::encode(message),
            "8443c2f7186b3270a306fffc40c99723cc015ccb7d79cff987aa5e8c04bd32e4"
        );
        let mut none = a.clone();
        none.checkpoint_message = None;
        assert_eq!(
            persistence_challenge_v2_message(&none, &key_id).unwrap(),
            *blake3::hash(&preimage(&none, &key_id)).as_bytes()
        );
        assert_ne!(
            persistence_challenge_v2_message(&none, &key_id).unwrap(),
            message
        );
    }

    #[test]
    fn every_field_is_bound() {
        let base = answer();
        let key_id = [0x11; 32];
        let m = persistence_challenge_v2_message(&base, &key_id).unwrap();
        let mut variants: Vec<PersistenceChallengeAnswerV2<'static>> = Vec::new();
        let mut v = base.clone();
        v.challenge_version = 4;
        variants.push(v);
        let mut v = base.clone();
        v.status = PersistenceChallengeStatus::NotFound;
        variants.push(v);
        let mut v = base.clone();
        v.status = PersistenceChallengeStatus::Pending;
        v.reason = Some(PersistenceChallengeReason::UntrustedAttestation);
        variants.push(v.clone());
        v.reason = Some(PersistenceChallengeReason::AwaitingCheckpoint);
        variants.push(v);
        let mut v = base.clone();
        v.nonce = "00";
        variants.push(v);
        let mut v = base.clone();
        v.content_hash = "cd";
        variants.push(v);
        let mut v = base.clone();
        v.shard_id = "other";
        variants.push(v);
        let mut v = base.clone();
        v.checkpoint_message = Some([0x5b; 32]);
        variants.push(v);
        let mut v = base.clone();
        v.answered_at += 1;
        variants.push(v);
        for v in &variants {
            assert_ne!(
                persistence_challenge_v2_message(v, &key_id).unwrap(),
                m,
                "{v:?}"
            );
        }
        assert_ne!(
            persistence_challenge_v2_message(&base, &[0x12; 32]).unwrap(),
            m
        );
    }

    #[test]
    fn reason_must_pair_with_pending() {
        let mut a = answer();
        a.reason = Some(PersistenceChallengeReason::NoAttestation);
        assert_eq!(
            persistence_challenge_v2_message(&a, &[0; 32]),
            Err(PersistenceChallengeV2Error::ReasonMismatch)
        );
        a.status = PersistenceChallengeStatus::Pending;
        a.reason = None;
        assert_eq!(
            persistence_challenge_v2_message(&a, &[0; 32]),
            Err(PersistenceChallengeV2Error::ReasonMismatch)
        );
    }

    #[test]
    fn sign_and_verify_under_the_pinned_key_only() {
        let k = key(7);
        let pk = k.public_key_bytes();
        let a = answer();
        let signed = sign_persistence_challenge_v2(&k, &a, &[9; 32]).unwrap();
        assert_eq!(
            signed.key_id,
            checkpoint_pq_key_id(&pk.clone().try_into().unwrap())
        );
        verify_persistence_challenge_v2(&pk, &a, &signed).expect("verifies");

        // A different answer, a different pinned key, a corrupted or short
        // signature: each refused for its own reason.
        let mut other = a.clone();
        other.status = PersistenceChallengeStatus::NotFound;
        assert_eq!(
            verify_persistence_challenge_v2(&pk, &other, &signed),
            Err(PersistenceChallengeV2Error::InvalidSignature)
        );
        assert_eq!(
            verify_persistence_challenge_v2(&key(8).public_key_bytes(), &a, &signed),
            Err(PersistenceChallengeV2Error::KeyIdMismatch)
        );
        assert_eq!(
            verify_persistence_challenge_v2(&pk[..32], &a, &signed),
            Err(PersistenceChallengeV2Error::MalformedPublicKey)
        );
        let mut flipped = signed.clone();
        flipped.signature[0] ^= 1;
        assert_eq!(
            verify_persistence_challenge_v2(&pk, &a, &flipped),
            Err(PersistenceChallengeV2Error::InvalidSignature)
        );
        let mut short = signed.clone();
        short.signature.truncate(100);
        assert_eq!(
            verify_persistence_challenge_v2(&pk, &a, &short),
            Err(PersistenceChallengeV2Error::MalformedSignature)
        );
    }

    #[test]
    fn an_answer_signature_is_not_a_checkpoint_signature() {
        use crate::checkpoint_pq::{verify_checkpoint_pq, CheckpointPqDigests};
        let k = key(7);
        let pk = k.public_key_bytes();
        let a = answer();
        let signed = sign_persistence_challenge_v2(&k, &a, &[9; 32]).unwrap();
        // The answer key is the checkpoint key, so its signature must not
        // pass as a checkpoint signature: the domain (and FIPS 205 context)
        // differ.
        let digests = CheckpointPqDigests {
            statement: [0x5a; 32],
            transition: [0; 32],
            smt_root: [0; 32],
        };
        assert!(verify_checkpoint_pq(&pk, &digests, &signed).is_err());
    }

    #[test]
    fn reason_codes_are_stable() {
        use PersistenceChallengeV2Error as E;
        let pinned = [
            (E::ReasonMismatch, "reason_mismatch"),
            (E::MalformedPublicKey, "malformed_public_key"),
            (E::KeyIdMismatch, "key_id_mismatch"),
            (E::MalformedSignature, "malformed_signature"),
            (E::InvalidSignature, "invalid_signature"),
        ];
        for (error, code) in pinned {
            assert_eq!(error.code(), code, "{error:?}");
        }
    }
}
