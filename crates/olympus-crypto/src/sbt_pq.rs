// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 3: SLH-DSA-SHA2-256s signatures for soulbound credentials.
//!
//! Three statements, each with its own digest domain, which is also the FIPS
//! 205 signing context:
//!
//! ```text
//! key_id   = BLAKE3("OLY:SBT:PQ:KEY:V1" || public_key)
//! issue    = BLAKE3("OLY:SBT:PQ:ISSUE:V1"  || lp(suite) || key_id || commit_id)
//! revoke   = BLAKE3("OLY:SBT:PQ:REVOKE:V1" || lp(suite) || key_id || commit_id
//!                   || i64be(revoked_at_unix))
//! approval = BLAKE3("OLY:SBT:QUORUM:V3" || lp(claim_id) || u32be(threshold)
//!                   || u32be(roster_size) || Σ lp(suite) || lp(public_key))
//! ```
//!
//! `commit_id` and `claim_id` are the credential's raw 32-byte commitment
//! (`OLY:SBT:V1` or `OLY:SBT:COMMIT:V1`), not its hex form. The issue and
//! revocation digests bind the signer's key ID, as the checkpoint leg does. The
//! quorum approval follows ADR-0048 *Quorum approvals* exactly: the roster is
//! deduplicated and sorted by its encoded entry, and every member signs the same
//! message, so the approval binds the threshold and the roster but no key ID.
//!
//! These are the only credential signatures: Baby Jubjub signs no credential
//! (ADR-0048 step 3). Issuance and revocation use an independently pinned
//! issuer key. Quorum verification checks approvals against the supplied
//! roster and requires at least one counted key in the independently pinned
//! issuer set; other roster keys need not be independently pinned.

use crate::length_prefixed;
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

/// Stable wire name of the only suite this format accepts.
pub const SBT_PQ_SUITE: &str = "slh-dsa-sha2-256s";
const SBT_PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:SBT:PQ:KEY:V1";
/// Digest domain and FIPS 205 context of an issuer signature.
pub const SBT_PQ_ISSUE_DOMAIN_V1: &[u8] = b"OLY:SBT:PQ:ISSUE:V1";
/// Digest domain and FIPS 205 context of a revocation signature.
pub const SBT_PQ_REVOKE_DOMAIN_V1: &[u8] = b"OLY:SBT:PQ:REVOKE:V1";
/// Digest domain and FIPS 205 context of a quorum approval (ADR-0048).
pub const SBT_QUORUM_V3_DOMAIN: &[u8] = b"OLY:SBT:QUORUM:V3";
/// Largest SBT quorum roster (distinct members) issuance or verification
/// accepts. Bounds the worst-case bundle: 10 approvals is ~598 KB of wire
/// JSON. Approvals presented beyond the roster size are likewise refused.
pub const SBT_QUORUM_V3_MAX_ROSTER: usize = 10;

/// An SLH-DSA-SHA2-256s public key.
pub type SbtPqPublicKey = [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];

/// A signature and the key ID that names its signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbtPqSignature {
    pub key_id: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SbtPqVerificationError {
    #[error("invalid SLH-DSA-SHA2-256s credential public key")]
    MalformedPublicKey,
    #[error("credential key ID does not match the trusted SLH-DSA key")]
    KeyIdMismatch,
    #[error("invalid SLH-DSA-SHA2-256s credential signature encoding")]
    MalformedSignature,
    #[error("SLH-DSA-SHA2-256s credential signature verification failed")]
    InvalidSignature,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SbtQuorumV3Error {
    #[error("SBT quorum roster needs at least two distinct members, got {0}")]
    RosterTooSmall(usize),
    #[error("SBT quorum roster has {0} distinct members, over the maximum of 10")]
    RosterTooLarge(usize),
    #[error("SBT quorum threshold {threshold} is outside 2..={roster_size}")]
    ThresholdOutOfRange { threshold: u32, roster_size: usize },
    #[error("SBT quorum presents {approvals} approvals for a roster of {roster_size}")]
    TooManyApprovals {
        approvals: usize,
        roster_size: usize,
    },
    #[error("SBT quorum verification requires a non-empty trusted-issuer set")]
    MissingTrustedIssuers,
}

/// BLAKE3 of the key domain followed by the 64-byte FIPS 205 public key.
pub fn sbt_pq_key_id(public_key: &SbtPqPublicKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SBT_PQ_KEY_DOMAIN_V1);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// The issuer-signature digest. See the module docs for the preimage.
pub fn sbt_pq_issue_message(suite: &str, key_id: &[u8; 32], commit_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SBT_PQ_ISSUE_DOMAIN_V1);
    hasher.update(&length_prefixed(suite.as_bytes()));
    hasher.update(key_id);
    hasher.update(commit_id);
    *hasher.finalize().as_bytes()
}

/// The revocation-signature digest. See the module docs for the preimage.
pub fn sbt_pq_revoke_message(
    suite: &str,
    key_id: &[u8; 32],
    commit_id: &[u8; 32],
    revoked_at_unix: i64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SBT_PQ_REVOKE_DOMAIN_V1);
    hasher.update(&length_prefixed(suite.as_bytes()));
    hasher.update(key_id);
    hasher.update(commit_id);
    hasher.update(&revoked_at_unix.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Deduplicate and sort a roster by its encoded entry, as ADR-0048 requires.
fn canonical_roster(roster: &[SbtPqPublicKey]) -> Vec<SbtPqPublicKey> {
    // Every entry has the same suite and key length, so ordering encoded
    // entries is ordering the keys themselves.
    let set: std::collections::BTreeSet<SbtPqPublicKey> = roster.iter().copied().collect();
    set.into_iter().collect()
}

/// Check ADR-0048's `2 <= M <= N <= 10`, `N >= 2` bound on the deduplicated
/// roster.
fn check_quorum_bounds(threshold: u32, roster_size: usize) -> Result<(), SbtQuorumV3Error> {
    if roster_size < 2 {
        return Err(SbtQuorumV3Error::RosterTooSmall(roster_size));
    }
    if roster_size > SBT_QUORUM_V3_MAX_ROSTER {
        return Err(SbtQuorumV3Error::RosterTooLarge(roster_size));
    }
    if threshold < 2 || threshold as usize > roster_size {
        return Err(SbtQuorumV3Error::ThresholdOutOfRange {
            threshold,
            roster_size,
        });
    }
    Ok(())
}

/// The `OLY:SBT:QUORUM:V3` approval every roster member signs.
///
/// The roster is canonicalized here, so callers may pass it in any order and
/// with duplicates. A roster or threshold outside ADR-0048's bound is refused
/// rather than hashed, so issuance and verification reject it the same way.
pub fn sbt_quorum_v3_message(
    claim_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
) -> Result<[u8; 32], SbtQuorumV3Error> {
    let roster = canonical_roster(roster);
    check_quorum_bounds(threshold, roster.len())?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(SBT_QUORUM_V3_DOMAIN);
    hasher.update(&length_prefixed(claim_id));
    hasher.update(&threshold.to_be_bytes());
    hasher.update(&(roster.len() as u32).to_be_bytes());
    for key in &roster {
        hasher.update(&length_prefixed(SBT_PQ_SUITE.as_bytes()));
        hasher.update(&length_prefixed(key));
    }
    Ok(*hasher.finalize().as_bytes())
}

fn sign(
    key: &SlhDsaSigningKey,
    domain: &[u8],
    message: impl FnOnce(&[u8; 32]) -> [u8; 32],
    randomizer: &[u8; 32],
) -> Result<SbtPqSignature, SlhDsaSigningError> {
    let public_key: SbtPqPublicKey = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| SlhDsaSigningError)?;
    let key_id = sbt_pq_key_id(&public_key);
    let signature = key.sign_hedged(&message(&key_id), domain, randomizer)?;
    Ok(SbtPqSignature { key_id, signature })
}

fn verify(
    trusted_public_key: &[u8],
    domain: &[u8],
    message: impl FnOnce(&[u8; 32]) -> [u8; 32],
    signed: &SbtPqSignature,
) -> Result<(), SbtPqVerificationError> {
    use SbtPqVerificationError::*;

    let trusted_public_key: &SbtPqPublicKey = trusted_public_key
        .try_into()
        .map_err(|_| MalformedPublicKey)?;
    if sbt_pq_key_id(trusted_public_key) != signed.key_id {
        return Err(KeyIdMismatch);
    }
    if signed.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return Err(MalformedSignature);
    }
    let key = VerifyingKey::<Sha2_256s>::try_from(trusted_public_key.as_slice())
        .map_err(|_| MalformedPublicKey)?;
    let signature = Signature::<Sha2_256s>::try_from(signed.signature.as_slice())
        .map_err(|_| MalformedSignature)?;
    key.try_verify_with_context(&message(&signed.key_id), domain, &signature)
        .map_err(|_| InvalidSignature)
}

/// Sign a credential's `commit_id` as its issuer, with the hedged FIPS 205
/// variant. Supply fresh OS randomness for each call.
pub fn sign_sbt_issue(
    key: &SlhDsaSigningKey,
    commit_id: &[u8; 32],
    randomizer: &[u8; 32],
) -> Result<SbtPqSignature, SlhDsaSigningError> {
    sign(
        key,
        SBT_PQ_ISSUE_DOMAIN_V1,
        |key_id| sbt_pq_issue_message(SBT_PQ_SUITE, key_id, commit_id),
        randomizer,
    )
}

/// Verify an issuer signature against the caller's independently pinned key.
pub fn verify_sbt_issue(
    trusted_public_key: &[u8],
    commit_id: &[u8; 32],
    signed: &SbtPqSignature,
) -> Result<(), SbtPqVerificationError> {
    verify(
        trusted_public_key,
        SBT_PQ_ISSUE_DOMAIN_V1,
        |key_id| sbt_pq_issue_message(SBT_PQ_SUITE, key_id, commit_id),
        signed,
    )
}

/// Sign a revocation of `commit_id` at `revoked_at_unix`.
pub fn sign_sbt_revoke(
    key: &SlhDsaSigningKey,
    commit_id: &[u8; 32],
    revoked_at_unix: i64,
    randomizer: &[u8; 32],
) -> Result<SbtPqSignature, SlhDsaSigningError> {
    sign(
        key,
        SBT_PQ_REVOKE_DOMAIN_V1,
        |key_id| sbt_pq_revoke_message(SBT_PQ_SUITE, key_id, commit_id, revoked_at_unix),
        randomizer,
    )
}

/// Verify a revocation signature against the caller's independently pinned key.
pub fn verify_sbt_revoke(
    trusted_public_key: &[u8],
    commit_id: &[u8; 32],
    revoked_at_unix: i64,
    signed: &SbtPqSignature,
) -> Result<(), SbtPqVerificationError> {
    verify(
        trusted_public_key,
        SBT_PQ_REVOKE_DOMAIN_V1,
        |key_id| sbt_pq_revoke_message(SBT_PQ_SUITE, key_id, commit_id, revoked_at_unix),
        signed,
    )
}

/// Sign a quorum approval as one roster member. The signer must be on the
/// roster; [`verify_sbt_quorum_v3`] ignores approvals from anyone else.
pub fn sign_sbt_quorum_v3(
    key: &SlhDsaSigningKey,
    claim_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    randomizer: &[u8; 32],
) -> Result<SbtPqSignature, SbtQuorumV3SigningError> {
    let message = sbt_quorum_v3_message(claim_id, threshold, roster)?;
    Ok(sign(key, SBT_QUORUM_V3_DOMAIN, |_| message, randomizer)?)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SbtQuorumV3SigningError {
    #[error(transparent)]
    Quorum(#[from] SbtQuorumV3Error),
    #[error(transparent)]
    Signing(#[from] SlhDsaSigningError),
}

/// How many distinct roster members approved, out of how many required, and
/// whether one of them is a trusted issuer. The verdict is
/// [`SbtQuorumV3Outcome::accepts`]: threshold alone never accepts, because a
/// threshold-meeting roster nobody trusted attested to is a graft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbtQuorumV3Outcome {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
    /// A counted approval came from a member of the caller's trusted-issuer
    /// set: a trusted issuer attested to this exact roster and threshold.
    pub issuer_anchored: bool,
}

impl SbtQuorumV3Outcome {
    /// At least `threshold` distinct roster members approved.
    pub fn threshold_met(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }

    /// Threshold met and issuer-anchored: the only accepting verdict.
    pub fn accepts(&self) -> bool {
        self.threshold_met() && self.issuer_anchored
    }
}

/// A bare approval count, with no trust judgement. Not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbtQuorumV3Count {
    pub valid_approvals: usize,
    pub roster_size: usize,
}

/// Count the distinct roster members whose approval verifies, returning the
/// counted members. Caps are enforced here so every caller inherits them: a
/// roster over [`SBT_QUORUM_V3_MAX_ROSTER`], or more approvals presented
/// than roster members, is an error before any signature is checked.
fn count_quorum_approvals(
    claim_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    approvals: &[SbtPqSignature],
) -> Result<(std::collections::BTreeSet<SbtPqPublicKey>, usize), SbtQuorumV3Error> {
    let message = sbt_quorum_v3_message(claim_id, threshold, roster)?;
    let roster = canonical_roster(roster);
    if approvals.len() > roster.len() {
        return Err(SbtQuorumV3Error::TooManyApprovals {
            approvals: approvals.len(),
            roster_size: roster.len(),
        });
    }
    let mut counted = std::collections::BTreeSet::new();
    for approval in approvals {
        let Some(member) = roster
            .iter()
            .find(|key| sbt_pq_key_id(key) == approval.key_id)
        else {
            continue;
        };
        if counted.contains(member) {
            continue;
        }
        if verify(member, SBT_QUORUM_V3_DOMAIN, |_| message, approval).is_ok() {
            counted.insert(*member);
        }
    }
    Ok((counted, roster.len()))
}

/// Count distinct roster approvals **without** any issuer-anchor check.
///
/// This is not a verification verdict and must never accept a credential:
/// a grafted roster can meet threshold with no trusted issuer behind it.
/// It exists for callers that apply their own trust policy around the count
/// (the server's status reporting, single-approval collection checks).
/// Offline verifiers use [`verify_sbt_quorum_v3`].
pub fn count_sbt_quorum_v3_approvals_unanchored(
    claim_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    approvals: &[SbtPqSignature],
) -> Result<SbtQuorumV3Count, SbtQuorumV3Error> {
    let (counted, roster_size) = count_quorum_approvals(claim_id, threshold, roster, approvals)?;
    Ok(SbtQuorumV3Count {
        valid_approvals: counted.len(),
        roster_size,
    })
}

/// Verify a quorum credential: count distinct roster approvals and require
/// the issuer anchor.
///
/// `threshold` and `roster` must come from the pinned credential row, never
/// from values carried beside the approvals. `trusted_issuers` is the
/// caller's independently pinned set of keys trusted to issue (already
/// role- and time-filtered by the caller, as the server does); it must be
/// non-empty — an absent trust set fails closed with
/// [`SbtQuorumV3Error::MissingTrustedIssuers`] rather than reporting an
/// unanchored count a caller might accept. Each approval names its signer
/// by key ID; one that names no roster member, repeats a member already
/// counted, or fails to verify is not counted. A roster or threshold
/// outside ADR-0048's bound, a roster over the cap, or more approvals than
/// roster members is an error, so none can report an accepted quorum.
pub fn verify_sbt_quorum_v3(
    claim_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    approvals: &[SbtPqSignature],
    trusted_issuers: &[SbtPqPublicKey],
) -> Result<SbtQuorumV3Outcome, SbtQuorumV3Error> {
    if trusted_issuers.is_empty() {
        return Err(SbtQuorumV3Error::MissingTrustedIssuers);
    }
    let (counted, roster_size) = count_quorum_approvals(claim_id, threshold, roster, approvals)?;
    Ok(SbtQuorumV3Outcome {
        valid_approvals: counted.len(),
        threshold,
        roster_size,
        issuer_anchored: counted
            .iter()
            .any(|member| trusted_issuers.contains(member)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/sbt_pq_v1.json"
        ))
        .unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    fn digest(value: &Value) -> [u8; 32] {
        bytes(value).try_into().unwrap()
    }

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
    }

    fn public(key: &SlhDsaSigningKey) -> SbtPqPublicKey {
        key.public_key_bytes().try_into().unwrap()
    }

    fn signature(value: &Value) -> SbtPqSignature {
        SbtPqSignature {
            key_id: digest(&value["key_id_hex"]),
            signature: bytes(&value["signature_hex"]),
        }
    }

    #[test]
    fn issue_and_revoke_match_the_shared_vector_and_require_the_pin() {
        let v = vector();
        assert_eq!(v["suite"], SBT_PQ_SUITE);
        let issuer = key(v["issuer_seed"].as_u64().unwrap() as u8);
        let pinned = bytes(&v["issuer_public_key_hex"]);
        assert_eq!(pinned, issuer.public_key_bytes());
        let commit_id = digest(&v["commit_id_hex"]);
        let key_id = digest(&v["issuer_key_id_hex"]);
        assert_eq!(sbt_pq_key_id(&public(&issuer)), key_id);
        let randomizer = digest(&v["randomizer_hex"]);

        let issue = &v["issue"];
        assert_eq!(
            sbt_pq_issue_message(SBT_PQ_SUITE, &key_id, &commit_id),
            digest(&issue["digest_hex"])
        );
        let issued = signature(issue);
        assert_eq!(
            sign_sbt_issue(&issuer, &commit_id, &randomizer).unwrap(),
            issued
        );
        verify_sbt_issue(&pinned, &commit_id, &issued).unwrap();

        let revoke = &v["revoke"];
        let at = revoke["revoked_at_unix"].as_i64().unwrap();
        assert_eq!(
            sbt_pq_revoke_message(SBT_PQ_SUITE, &key_id, &commit_id, at),
            digest(&revoke["digest_hex"])
        );
        let revoked = signature(revoke);
        assert_eq!(
            sign_sbt_revoke(&issuer, &commit_id, at, &randomizer).unwrap(),
            revoked
        );
        verify_sbt_revoke(&pinned, &commit_id, at, &revoked).unwrap();

        // Each statement rejects the other's signature: the domains differ.
        assert_eq!(
            verify_sbt_issue(&pinned, &commit_id, &revoked),
            Err(SbtPqVerificationError::InvalidSignature)
        );
        assert_eq!(
            verify_sbt_revoke(&pinned, &commit_id, at, &issued),
            Err(SbtPqVerificationError::InvalidSignature)
        );
        // The revocation binds its time and the issue binds its credential.
        assert_eq!(
            verify_sbt_revoke(&pinned, &commit_id, at + 1, &revoked),
            Err(SbtPqVerificationError::InvalidSignature)
        );
        let mut other = commit_id;
        other[31] ^= 1;
        assert_eq!(
            verify_sbt_issue(&pinned, &other, &issued),
            Err(SbtPqVerificationError::InvalidSignature)
        );

        // A different pinned key is refused by key ID before any SLH-DSA work,
        // and a forged key ID that names the pin still fails the signature.
        let mut wrong_pin = pinned.clone();
        wrong_pin[0] ^= 1;
        assert_eq!(
            verify_sbt_issue(&wrong_pin, &commit_id, &issued),
            Err(SbtPqVerificationError::KeyIdMismatch)
        );
        assert_eq!(
            verify_sbt_issue(&pinned[1..], &commit_id, &issued),
            Err(SbtPqVerificationError::MalformedPublicKey)
        );
        for length in [0, issued.signature.len() - 1, issued.signature.len() + 1] {
            let mut malformed = issued.clone();
            malformed.signature.resize(length, 0);
            assert_eq!(
                verify_sbt_issue(&pinned, &commit_id, &malformed),
                Err(SbtPqVerificationError::MalformedSignature)
            );
        }
        let mut flipped = issued.clone();
        flipped.signature[100] ^= 1;
        assert_eq!(
            verify_sbt_issue(&pinned, &commit_id, &flipped),
            Err(SbtPqVerificationError::InvalidSignature)
        );
    }

    #[test]
    fn issue_and_revoke_digests_bind_every_field() {
        let base = sbt_pq_issue_message(SBT_PQ_SUITE, &[1; 32], &[2; 32]);
        assert_ne!(
            base,
            sbt_pq_issue_message("slh-dsa-sha2-192s", &[1; 32], &[2; 32])
        );
        assert_ne!(base, sbt_pq_issue_message(SBT_PQ_SUITE, &[9; 32], &[2; 32]));
        assert_ne!(base, sbt_pq_issue_message(SBT_PQ_SUITE, &[1; 32], &[9; 32]));
        let revoke = sbt_pq_revoke_message(SBT_PQ_SUITE, &[1; 32], &[2; 32], 7);
        assert_ne!(revoke, base);
        assert_ne!(
            revoke,
            sbt_pq_revoke_message("slh-dsa-sha2-192s", &[1; 32], &[2; 32], 7)
        );
        assert_ne!(
            revoke,
            sbt_pq_revoke_message(SBT_PQ_SUITE, &[9; 32], &[2; 32], 7)
        );
        assert_ne!(
            revoke,
            sbt_pq_revoke_message(SBT_PQ_SUITE, &[1; 32], &[9; 32], 7)
        );
        assert_ne!(
            revoke,
            sbt_pq_revoke_message(SBT_PQ_SUITE, &[1; 32], &[2; 32], 8)
        );
    }

    #[test]
    fn quorum_matches_the_shared_vector_and_counts_distinct_members() {
        let v = vector();
        let q = &v["quorum"];
        let claim_id = digest(&v["commit_id_hex"]);
        let threshold = q["threshold"].as_u64().unwrap() as u32;
        let seeds: Vec<u8> = q["member_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_u64().unwrap() as u8)
            .collect();
        let keys: Vec<SlhDsaSigningKey> = seeds.iter().map(|s| key(*s)).collect();
        let roster: Vec<SbtPqPublicKey> = keys.iter().map(public).collect();
        let expected_roster: Vec<Vec<u8>> = q["canonical_roster_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect();
        assert_eq!(
            canonical_roster(&roster)
                .iter()
                .map(|k| k.to_vec())
                .collect::<Vec<_>>(),
            expected_roster
        );
        let message = digest(&q["digest_hex"]);
        assert_eq!(
            sbt_quorum_v3_message(&claim_id, threshold, &roster).unwrap(),
            message
        );
        let preimage = bytes(&q["preimage_hex"]);
        assert_eq!(*blake3::hash(&preimage).as_bytes(), message);

        // Order and duplicates do not change the message.
        let mut shuffled = roster.clone();
        shuffled.reverse();
        shuffled.push(roster[0]);
        assert_eq!(
            sbt_quorum_v3_message(&claim_id, threshold, &shuffled).unwrap(),
            message
        );

        let approvals: Vec<SbtPqSignature> = q["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .map(signature)
            .collect();
        let randomizer = digest(&v["randomizer_hex"]);
        for (approval, signer) in approvals.iter().zip(&keys) {
            assert_eq!(
                &sign_sbt_quorum_v3(signer, &claim_id, threshold, &roster, &randomizer).unwrap(),
                approval
            );
        }
        let outcome = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &roster,
            &approvals,
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, threshold as usize);
        assert!(outcome.threshold_met());
        assert!(outcome.issuer_anchored && outcome.accepts());

        // A repeated approval counts once, so one member cannot fill a quorum.
        let repeated = vec![approvals[0].clone(), approvals[0].clone()];
        let outcome = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &roster,
            &repeated,
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, 1);
        assert!(!outcome.threshold_met() && !outcome.accepts());

        // The approvals are over this threshold and roster: changing either
        // after the fact invalidates every one of them.
        let lowered = verify_sbt_quorum_v3(
            &claim_id,
            threshold + 1,
            &roster,
            &approvals,
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(lowered.valid_approvals, 0);
        let mut swapped = roster.clone();
        swapped[2] = public(&key(200));
        let swapped = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &swapped,
            &approvals,
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(swapped.valid_approvals, 0);

        // An approval from outside the roster is not counted, even if valid
        // for the message under its own key.
        let outsider = key(200);
        let foreign =
            sign_sbt_quorum_v3(&outsider, &claim_id, threshold, &roster, &randomizer).unwrap();
        let outcome = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &roster,
            &[approvals[0].clone(), foreign],
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, 1);

        // A tampered approval is not counted.
        let mut tampered = approvals.clone();
        tampered[1].signature[100] ^= 1;
        let outcome = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &roster,
            &tampered,
            &[public(&keys[0])],
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, 1);

        // Threshold met but no counted approval from a trusted issuer: the
        // grafted-roster shape. It must not accept.
        let unanchored = verify_sbt_quorum_v3(
            &claim_id,
            threshold,
            &roster,
            &approvals,
            &[public(&keys[2])],
        )
        .unwrap();
        assert!(unanchored.threshold_met());
        assert!(!unanchored.issuer_anchored && !unanchored.accepts());

        // No trust set at all fails closed, never an unanchored verdict.
        assert_eq!(
            verify_sbt_quorum_v3(&claim_id, threshold, &roster, &approvals, &[]),
            Err(SbtQuorumV3Error::MissingTrustedIssuers)
        );
    }

    #[test]
    fn quorum_rejects_rosters_and_thresholds_outside_the_bound() {
        let a = [1; 64];
        let b = [2; 64];
        assert_eq!(
            sbt_quorum_v3_message(&[0; 32], 2, &[a, a]),
            Err(SbtQuorumV3Error::RosterTooSmall(1))
        );
        assert_eq!(
            sbt_quorum_v3_message(&[0; 32], 1, &[a, b]),
            Err(SbtQuorumV3Error::ThresholdOutOfRange {
                threshold: 1,
                roster_size: 2
            })
        );
        assert_eq!(
            sbt_quorum_v3_message(&[0; 32], 3, &[a, b]),
            Err(SbtQuorumV3Error::ThresholdOutOfRange {
                threshold: 3,
                roster_size: 2
            })
        );
        assert_eq!(
            verify_sbt_quorum_v3(&[0; 32], 1, &[a, b], &[], &[a]),
            Err(SbtQuorumV3Error::ThresholdOutOfRange {
                threshold: 1,
                roster_size: 2
            })
        );
        assert!(sbt_quorum_v3_message(&[0; 32], 2, &[a, b]).is_ok());

        // Roster cap: 10 distinct members is in bounds, 11 is refused at
        // message construction, so issuance and verification agree.
        let roster10: Vec<SbtPqPublicKey> = (0..10u8).map(|i| [i; 64]).collect();
        assert!(sbt_quorum_v3_message(&[0; 32], 10, &roster10).is_ok());
        let mut roster11 = roster10.clone();
        roster11.push([10; 64]);
        assert_eq!(
            sbt_quorum_v3_message(&[0; 32], 2, &roster11),
            Err(SbtQuorumV3Error::RosterTooLarge(11))
        );

        // Approvals presented beyond the roster size are refused before any
        // signature work; exactly roster-size approvals are in bounds (here
        // malformed, so none count, but the bundle is not cap-rejected).
        let approval = SbtPqSignature {
            key_id: [0; 32],
            signature: Vec::new(),
        };
        assert_eq!(
            verify_sbt_quorum_v3(&[0; 32], 2, &[a, b], &vec![approval.clone(); 3], &[a]),
            Err(SbtQuorumV3Error::TooManyApprovals {
                approvals: 3,
                roster_size: 2
            })
        );
        let at_cap =
            verify_sbt_quorum_v3(&[0; 32], 10, &roster10, &vec![approval; 10], &[roster10[0]])
                .unwrap();
        assert_eq!(at_cap.roster_size, 10);
        assert_eq!(at_cap.valid_approvals, 0);
        assert!(!at_cap.accepts());
    }
}
