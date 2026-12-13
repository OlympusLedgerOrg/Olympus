// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0033 checkpoint quorum, moved to SLH-DSA-SHA2-256s (ADR-0048 step 4).
//!
//! A federation peer co-signs another node's format-3 checkpoint by signing
//! one approval digest with its own checkpoint key. The digest domain is also
//! the FIPS 205 signing context:
//!
//! ```text
//! approval = BLAKE3("OLY:CHECKPOINT:QUORUM:V3"
//!                   || checkpoint_pq_message(suite, origin_key_id,
//!                                            statement, transition, smt_root)
//!                   || u32be(threshold) || u32be(roster_size)
//!                   || Σ lp(suite) || lp(public_key))
//! ```
//!
//! The 32-byte `checkpoint_pq_message` is exactly the digest the origin node
//! signed under `OLY:CHECKPOINT:PQ:V1`, so an approval binds the origin's key
//! ID and every field of the checkpoint (shard, snapshot root, size, signing
//! time, prior root and parser-SMT root). The roster is deduplicated and sorted
//! by its encoded entry, as `OLY:SBT:QUORUM:V3` does, and the threshold and
//! roster are bound so neither can be changed after collection (the R3-01
//! binding).
//!
//! An approval is never a checkpoint signature. It uses its own domain and
//! FIPS 205 context, so a peer's co-signature over node A's `files` shard can
//! never verify as that peer's own checkpoint for a shard of the same name.
//!
//! The caps core fixes `2 <= M <= N <= 16`, `N >= 2`: a single key
//! makes no quorum claim. The verifier supplies every roster key from
//! independently pinned trust and the threshold from the stored row, never
//! from values carried beside the approvals.

use crate::checkpoint_pq::{
    checkpoint_pq_key_id, checkpoint_pq_message, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
};
use crate::checkpoint_v6::CheckpointV6;
use crate::length_prefixed;
use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

/// Digest domain and FIPS 205 context of a checkpoint quorum approval.
pub const CHECKPOINT_QUORUM_V3_DOMAIN: &[u8] = b"OLY:CHECKPOINT:QUORUM:V3";

/// Largest checkpoint-quorum roster (distinct members) signing or
/// verification accepts. Sixteen approvals are about 955 KB of hex-JSON
/// wire data; a larger federation selects a witness subset. Approvals
/// presented beyond the roster size are likewise refused before any
/// signature is checked.
pub const CHECKPOINT_QUORUM_V3_MAX_ROSTER: usize = 16;

/// An SLH-DSA-SHA2-256s checkpoint public key.
pub type CheckpointPqPublicKey = [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];

/// Why a roster and threshold cannot form a checkpoint quorum.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointQuorumV3Error {
    #[error("checkpoint quorum roster needs at least two distinct members, got {0}")]
    RosterTooSmall(usize),
    #[error("checkpoint quorum roster has {0} distinct members, over the maximum of 16")]
    RosterTooLarge(usize),
    #[error("checkpoint quorum threshold {threshold} is outside 2..={roster_size}")]
    ThresholdOutOfRange { threshold: u32, roster_size: usize },
    #[error("checkpoint quorum presents {approvals} approvals for a roster of {roster_size}")]
    TooManyApprovals {
        approvals: usize,
        roster_size: usize,
    },
}

impl CheckpointQuorumV3Error {
    /// Stable reason code shared with the offline verifiers' vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RosterTooSmall(_) => "roster_too_small",
            Self::RosterTooLarge(_) => "roster_too_large",
            Self::ThresholdOutOfRange { .. } => "threshold_out_of_range",
            Self::TooManyApprovals { .. } => "too_many_approvals",
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CheckpointQuorumV3SigningError {
    #[error(transparent)]
    Quorum(#[from] CheckpointQuorumV3Error),
    #[error("the signing key is not on the checkpoint quorum roster")]
    NotOnRoster,
    #[error(transparent)]
    Signing(#[from] SlhDsaSigningError),
}

/// How many distinct roster members approved, out of how many required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointQuorumV3Outcome {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
    /// Approvals naming a roster member already attempted. Each member gets
    /// one attempt: a later approval is never verified, even if the first
    /// attempt was invalid.
    pub duplicate_approvals: usize,
    /// Approvals not examined because the threshold was already met.
    pub not_checked: usize,
}

impl CheckpointQuorumV3Outcome {
    pub fn satisfied(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }
}

fn canonical_roster(roster: &[CheckpointPqPublicKey]) -> Vec<CheckpointPqPublicKey> {
    // Every entry has the same suite and key length, so ordering encoded
    // entries is ordering the keys themselves.
    let set: std::collections::BTreeSet<CheckpointPqPublicKey> = roster.iter().copied().collect();
    set.into_iter().collect()
}

fn check_bounds(threshold: u32, roster_size: usize) -> Result<(), CheckpointQuorumV3Error> {
    if roster_size < 2 {
        return Err(CheckpointQuorumV3Error::RosterTooSmall(roster_size));
    }
    if roster_size > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
        return Err(CheckpointQuorumV3Error::RosterTooLarge(roster_size));
    }
    if threshold < 2 || threshold as usize > roster_size {
        return Err(CheckpointQuorumV3Error::ThresholdOutOfRange {
            threshold,
            roster_size,
        });
    }
    Ok(())
}

/// The `OLY:CHECKPOINT:QUORUM:V3` approval every roster member signs.
///
/// `origin_key_id` names the key that signed the checkpoint itself. The roster
/// is canonicalized here, so callers may pass it in any order and with
/// duplicates. A roster or threshold outside ADR-0048's bound is refused
/// rather than hashed, so collection and verification reject it the same way.
pub fn checkpoint_quorum_v3_message(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
) -> Result<[u8; 32], CheckpointQuorumV3Error> {
    let roster = canonical_roster(roster);
    check_bounds(threshold, roster.len())?;
    let d = checkpoint.digests();
    let signed = checkpoint_pq_message(
        CHECKPOINT_PQ_SUITE,
        origin_key_id,
        &d.statement,
        &d.transition,
        &d.smt_root,
    );
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHECKPOINT_QUORUM_V3_DOMAIN);
    hasher.update(&signed);
    hasher.update(&threshold.to_be_bytes());
    hasher.update(&(roster.len() as u32).to_be_bytes());
    for key in &roster {
        hasher.update(&length_prefixed(CHECKPOINT_PQ_SUITE.as_bytes()));
        hasher.update(&length_prefixed(key));
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Sign a quorum approval as one roster member, with the hedged FIPS 205
/// variant. Supply fresh OS randomness for each call. A key that is not on
/// the roster is refused: its approval would never be counted.
pub fn sign_checkpoint_quorum_v3(
    key: &SlhDsaSigningKey,
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    randomizer: &[u8; 32],
) -> Result<CheckpointPqSignature, CheckpointQuorumV3SigningError> {
    let message = checkpoint_quorum_v3_message(checkpoint, origin_key_id, threshold, roster)?;
    let public_key: CheckpointPqPublicKey = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| SlhDsaSigningError)?;
    if !roster.contains(&public_key) {
        return Err(CheckpointQuorumV3SigningError::NotOnRoster);
    }
    let signature = key.sign_hedged(&message, CHECKPOINT_QUORUM_V3_DOMAIN, randomizer)?;
    Ok(CheckpointPqSignature {
        key_id: checkpoint_pq_key_id(&public_key),
        signature,
    })
}

fn approval_verifies(
    member: &CheckpointPqPublicKey,
    message: &[u8; 32],
    approval: &CheckpointPqSignature,
) -> bool {
    if approval.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return false;
    }
    let Ok(key) = VerifyingKey::<Sha2_256s>::try_from(member.as_slice()) else {
        return false;
    };
    let Ok(signature) = Signature::<Sha2_256s>::try_from(approval.signature.as_slice()) else {
        return false;
    };
    key.try_verify_with_context(message, CHECKPOINT_QUORUM_V3_DOMAIN, &signature)
        .is_ok()
}

/// Count the distinct roster members whose approval verifies.
///
/// `threshold` and `roster` must come from pinned trust and the stored row,
/// never from values carried beside the approvals. Each approval names its
/// signer by key ID; one that names no roster member is not counted. Each
/// roster member gets one attempt, so a later approval naming an attempted
/// member is reported as a duplicate and never verified, even when the first
/// attempt was invalid. The origin's approval is attempted first, then the
/// remaining approvals in presented order; verification stops once the
/// threshold is met and reports the unexamined remainder as `not_checked`.
/// A roster over the cap, a threshold outside the bound, or more approvals
/// than roster members is an error before any signature is checked, so none
/// can report a satisfied quorum. This is a counting outcome, not anchored
/// acceptance: the trusted-witness anchor is a separate package step.
pub fn verify_checkpoint_quorum_v3(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
) -> Result<CheckpointQuorumV3Outcome, CheckpointQuorumV3Error> {
    let roster = canonical_roster(roster);
    check_bounds(threshold, roster.len())?;
    if approvals.len() > roster.len() {
        return Err(CheckpointQuorumV3Error::TooManyApprovals {
            approvals: approvals.len(),
            roster_size: roster.len(),
        });
    }
    let message = checkpoint_quorum_v3_message(checkpoint, origin_key_id, threshold, &roster)?;
    // Origin first, stable for the rest. The anchor package will insert
    // trusted non-origin members between those two groups; until then no
    // trusted set exists at this layer to order by.
    let ordered: Vec<&CheckpointPqSignature> = approvals
        .iter()
        .filter(|a| &a.key_id == origin_key_id)
        .chain(approvals.iter().filter(|a| &a.key_id != origin_key_id))
        .collect();
    let mut attempted = std::collections::BTreeSet::new();
    let mut counted = std::collections::BTreeSet::new();
    let mut duplicate_approvals = 0usize;
    let mut not_checked = 0usize;
    for (index, approval) in ordered.iter().enumerate() {
        if counted.len() >= threshold as usize {
            not_checked = ordered.len() - index;
            break;
        }
        let Some(member) = roster
            .iter()
            .find(|key| checkpoint_pq_key_id(key) == approval.key_id)
        else {
            continue;
        };
        if !attempted.insert(*member) {
            duplicate_approvals += 1;
            continue;
        }
        if approval_verifies(member, &message, approval) {
            counted.insert(*member);
        }
    }
    Ok(CheckpointQuorumV3Outcome {
        valid_approvals: counted.len(),
        threshold,
        roster_size: roster.len(),
        duplicate_approvals,
        not_checked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint_v6::sign_checkpoint;
    use serde_json::Value;

    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/checkpoint_quorum_v3_vectors.json"
        ))
        .unwrap()
    }

    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn h32(v: &Value) -> [u8; 32] {
        bytes(v).try_into().unwrap()
    }

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
    }

    fn public(key: &SlhDsaSigningKey) -> CheckpointPqPublicKey {
        key.public_key_bytes().try_into().unwrap()
    }

    fn checkpoint(b: &Value) -> CheckpointV6 {
        CheckpointV6 {
            shard_id: b["shard_id"].as_str().unwrap().to_owned(),
            snapshot_root: h32(&b["snapshot_root"]),
            size: b["size"].as_u64().unwrap(),
            signed_at_unix: b["signed_at_unix"].as_u64().unwrap(),
            prior_root: h32(&b["prior_root"]),
            blake3_smt_root: h32(&b["blake3_smt_root"]),
        }
    }

    fn roster(b: &Value) -> Vec<CheckpointPqPublicKey> {
        b["roster"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| bytes(k).try_into().unwrap())
            .collect()
    }

    fn approvals(b: &Value) -> Vec<CheckpointPqSignature> {
        b["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| CheckpointPqSignature {
                key_id: h32(&a["key_id"]),
                signature: bytes(&a["signature"]),
            })
            .collect()
    }

    #[test]
    fn approvals_match_the_shared_vector() {
        let v = vector();
        let b = &v["base"];
        let cp = checkpoint(b);
        let origin = h32(&b["origin_key_id"]);
        let threshold = b["threshold"].as_u64().unwrap() as u32;
        let roster = roster(b);
        let randomizer = h32(&v["randomizer"]);
        let message = checkpoint_quorum_v3_message(&cp, &origin, threshold, &roster).unwrap();
        assert_eq!(message, h32(&b["approval_digest"]));

        // The generator's seeds reproduce the committed signatures byte for byte.
        let seeds: Vec<u8> = v["approver_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_u64().unwrap() as u8)
            .collect();
        let expected = approvals(b);
        for (seed, approval) in seeds.iter().zip(&expected) {
            let signed = sign_checkpoint_quorum_v3(
                &key(*seed),
                &cp,
                &origin,
                threshold,
                &roster,
                &randomizer,
            )
            .unwrap();
            assert_eq!(&signed, approval);
        }
        let outcome =
            verify_checkpoint_quorum_v3(&cp, &origin, threshold, &roster, &expected).unwrap();
        assert_eq!(outcome.valid_approvals, expected.len());
        assert!(outcome.satisfied());
    }

    fn slot<'a>(root: &'a mut Value, path: &str) -> &'a mut Value {
        path.split('.')
            .fold(root, |v, seg| match seg.parse::<usize>() {
                Ok(i) => &mut v[i],
                Err(_) => &mut v[seg],
            })
    }

    /// The vector file's mutation language (see the generator's docs).
    fn apply(base: &Value, mutations: &Value) -> Value {
        let mut out = base.clone();
        for m in mutations.as_array().unwrap() {
            if let Some(path) = m.get("set").and_then(Value::as_str) {
                *slot(&mut out, path) = m["value"].clone();
            } else if let Some(path) = m.get("flip").and_then(Value::as_str) {
                let target = slot(&mut out, path);
                let mut b = bytes(target);
                b[m["byte"].as_u64().unwrap() as usize] ^= 1;
                *target = Value::String(hex::encode(b));
            } else if let Some(path) = m.get("truncate").and_then(Value::as_str) {
                let target = slot(&mut out, path);
                let b = bytes(target);
                *target = Value::String(hex::encode(&b[..m["bytes"].as_u64().unwrap() as usize]));
            } else if let Some(from) = m.get("copy").and_then(Value::as_str) {
                let value = slot(&mut out, from).clone();
                *slot(&mut out, m["to"].as_str().unwrap()) = value;
            } else {
                panic!("unknown mutation {m}");
            }
        }
        out
    }

    #[test]
    fn every_shared_case_gives_its_pinned_verdict() {
        let v = vector();
        for case in v["cases"].as_array().unwrap() {
            let fields = apply(&v["base"], &case["mutations"]);
            let f = &fields;
            let result = verify_checkpoint_quorum_v3(
                &checkpoint(f),
                &h32(&f["origin_key_id"]),
                f["threshold"].as_u64().unwrap() as u32,
                &roster(f),
                &approvals(f),
            );
            let name = case["name"].as_str().unwrap();
            match case["expect_error"].as_str() {
                Some(code) => assert_eq!(result.unwrap_err().code(), code, "{name}"),
                None => {
                    let outcome = result.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(
                        outcome.valid_approvals as u64,
                        case["expect_valid_approvals"].as_u64().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.satisfied(),
                        case["expect_satisfied"].as_bool().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.duplicate_approvals as u64,
                        case["expect_duplicate_approvals"].as_u64().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.not_checked as u64,
                        case["expect_not_checked"].as_u64().unwrap(),
                        "{name}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_approval_is_not_a_checkpoint_signature() {
        let v = vector();
        let b = &v["base"];
        let cp = checkpoint(b);
        let roster = roster(b);
        let threshold = b["threshold"].as_u64().unwrap() as u32;
        let approver = key(v["approver_seeds"][0].as_u64().unwrap() as u8);
        let randomizer = [9u8; 32];
        // The approver signs its own checkpoint over the same fields; that
        // signature names the approver as origin, so it is not an approval.
        let own = sign_checkpoint(&approver, &cp, &randomizer).unwrap();
        let outcome = verify_checkpoint_quorum_v3(
            &cp,
            &own.key_id,
            threshold,
            &roster,
            std::slice::from_ref(&own),
        )
        .unwrap();
        assert_eq!(
            outcome.valid_approvals, 0,
            "a checkpoint signature counted as an approval"
        );
        // And an approval does not verify as the approver's checkpoint.
        let approval = &approvals(b)[0];
        assert_eq!(
            crate::checkpoint_pq::verify_checkpoint_pq(
                &public(&approver),
                &cp.digests().into(),
                approval
            ),
            Err(crate::checkpoint_pq::CheckpointPqVerificationError::InvalidSignature)
        );
    }

    #[test]
    fn a_valid_signature_by_a_key_off_the_roster_is_not_counted() {
        let v = vector();
        let b = &v["base"];
        let cp = checkpoint(b);
        let origin = h32(&b["origin_key_id"]);
        let threshold = b["threshold"].as_u64().unwrap() as u32;
        let roster = roster(b);
        let message = checkpoint_quorum_v3_message(&cp, &origin, threshold, &roster).unwrap();
        let outsider = key(200);
        let forged = CheckpointPqSignature {
            key_id: checkpoint_pq_key_id(&public(&outsider)),
            signature: outsider
                .sign_hedged(&message, CHECKPOINT_QUORUM_V3_DOMAIN, &[3; 32])
                .unwrap(),
        };
        let mut approvals = approvals(b);
        approvals[1] = forged;
        let outcome =
            verify_checkpoint_quorum_v3(&cp, &origin, threshold, &roster, &approvals).unwrap();
        assert_eq!(outcome.valid_approvals, 1);
        assert!(!outcome.satisfied());
    }

    #[test]
    fn a_key_off_the_roster_cannot_sign() {
        let v = vector();
        let b = &v["base"];
        let outsider = key(200);
        assert_eq!(
            sign_checkpoint_quorum_v3(
                &outsider,
                &checkpoint(b),
                &h32(&b["origin_key_id"]),
                b["threshold"].as_u64().unwrap() as u32,
                &roster(b),
                &[0; 32],
            ),
            Err(CheckpointQuorumV3SigningError::NotOnRoster)
        );
    }

    #[test]
    fn a_roster_at_the_cap_is_accepted_and_one_more_is_refused() {
        let v = vector();
        let b = &v["base"];
        let cp = checkpoint(b);
        let origin = h32(&b["origin_key_id"]);
        let roster = |n: usize| -> Vec<CheckpointPqPublicKey> {
            (0..n).map(|i| [i as u8 + 100; 64]).collect()
        };
        assert!(checkpoint_quorum_v3_message(
            &cp,
            &origin,
            2,
            &roster(CHECKPOINT_QUORUM_V3_MAX_ROSTER)
        )
        .is_ok());
        assert_eq!(
            checkpoint_quorum_v3_message(
                &cp,
                &origin,
                2,
                &roster(CHECKPOINT_QUORUM_V3_MAX_ROSTER + 1)
            ),
            Err(CheckpointQuorumV3Error::RosterTooLarge(
                CHECKPOINT_QUORUM_V3_MAX_ROSTER + 1
            ))
        );
    }

    #[test]
    fn early_exit_counts_every_approval_left_unexamined() {
        // Threshold 2 met by the first two of five approvals: the other
        // three are reported as not checked (5 - 2), never verified.
        let v = vector();
        let b = &v["base"];
        let cp = checkpoint(b);
        let origin = h32(&b["origin_key_id"]);
        let signers: Vec<SlhDsaSigningKey> = v["approver_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| key(s.as_u64().unwrap() as u8))
            .collect();
        let others: Vec<CheckpointPqPublicKey> = (0..3).map(|i| [i as u8 + 100; 64]).collect();
        let roster: Vec<CheckpointPqPublicKey> = signers
            .iter()
            .map(public)
            .chain(others.iter().copied())
            .collect();
        let mut approvals: Vec<CheckpointPqSignature> = signers
            .iter()
            .map(|k| sign_checkpoint_quorum_v3(k, &cp, &origin, 2, &roster, &[5; 32]).unwrap())
            .collect();
        approvals.extend(others.iter().map(|k| CheckpointPqSignature {
            key_id: checkpoint_pq_key_id(k),
            signature: vec![0; 8],
        }));
        let outcome = verify_checkpoint_quorum_v3(&cp, &origin, 2, &roster, &approvals).unwrap();
        assert_eq!(outcome.valid_approvals, 2);
        assert_eq!(outcome.not_checked, 3);
    }
}
