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
//!
//! Counting is not acceptance. [`verify_checkpoint_quorum_v3`] (offline)
//! and [`verify_checkpoint_quorum_v3_federation`] additionally require an
//! explicit, non-empty trusted-witness set, the origin on the roster with
//! a counted approval, and at least one counted non-origin trusted
//! witness; offline the roster must be a subset of `trusted ∪ {origin}`
//! (a grafted roster fails), in federation it must exactly match the
//! pinned roster. The bare count survives only as
//! [`count_checkpoint_quorum_v3_approvals_unanchored`], named
//! non-authoritative. Quorum is a witness layer: anchored here means
//! witness-anchored, never a substitute for consistency anchoring.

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
    #[error("checkpoint quorum verification requires a non-empty trusted-witness set")]
    MissingTrustedWitnesses,
}

impl CheckpointQuorumV3Error {
    /// Stable reason code shared with the offline verifiers' vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RosterTooSmall(_) => "roster_too_small",
            Self::RosterTooLarge(_) => "roster_too_large",
            Self::ThresholdOutOfRange { .. } => "threshold_out_of_range",
            Self::TooManyApprovals { .. } => "too_many_approvals",
            Self::MissingTrustedWitnesses => "empty_trusted_witness_set",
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

/// A bare approval count, with no trust judgement. Not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointQuorumV3Count {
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

impl CheckpointQuorumV3Count {
    /// At least `threshold` distinct roster members approved. Counting
    /// only: a grafted roster can meet the threshold unanchored.
    pub fn threshold_met(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }
}

/// Why a counted quorum is not witness-anchored. Stable reason codes
/// shared with the offline verifiers' vectors; check order is the
/// declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointQuorumV3AnchorRejection {
    /// The expected origin is not a roster member.
    OriginNotOnRoster,
    /// Offline: a non-origin roster member is outside the trusted set.
    RosterNotSubsetOfTrusted,
    /// Federation: the roster does not exactly match the pinned roster.
    RosterPinMismatch,
    /// The origin's approval is absent or did not verify.
    OriginApprovalMissing,
    /// No counted non-origin approval came from the trusted set (for
    /// example the only trusted witness was blocked and removed).
    NoTrustedWitnessCounted,
}

impl CheckpointQuorumV3AnchorRejection {
    pub fn code(&self) -> &'static str {
        match self {
            Self::OriginNotOnRoster => "origin_not_on_roster",
            Self::RosterNotSubsetOfTrusted => "roster_not_subset_of_trusted",
            Self::RosterPinMismatch => "roster_pin_mismatch",
            Self::OriginApprovalMissing => "origin_approval_missing",
            Self::NoTrustedWitnessCounted => "no_trusted_witness_counted",
        }
    }
}

/// The witness-anchored verdict: counting plus the anchor conditions.
/// `accepts()` is the only accepting judgement; threshold alone never
/// accepts, because a threshold-meeting roster nobody trusted attested
/// to is a graft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointQuorumV3Outcome {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
    pub duplicate_approvals: usize,
    pub not_checked: usize,
    /// The origin is on the roster and its approval counted.
    pub origin_approved: bool,
    /// Counted non-origin approvals from the trusted-witness set.
    pub trusted_counted: usize,
    /// Every anchor condition held (origin, roster trust, trusted
    /// witness). Witness-anchored only; consistency anchoring is a
    /// separate verdict this never substitutes for.
    pub anchored: bool,
    /// First failed anchor condition, if any.
    pub rejection: Option<CheckpointQuorumV3AnchorRejection>,
}

impl CheckpointQuorumV3Outcome {
    pub fn threshold_met(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }

    /// Threshold met and witness-anchored.
    pub fn accepts(&self) -> bool {
        self.threshold_met() && self.anchored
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

struct Counted {
    counted: std::collections::BTreeSet<CheckpointPqPublicKey>,
    duplicate_approvals: usize,
    not_checked: usize,
}

/// Counting core shared by the unanchored count and the anchored
/// verdicts. Ordering is origin first, then trusted non-origin members,
/// then the rest, so early exit at the threshold can only happen after
/// every anchor-relevant approval has been attempted: a trusted witness
/// presented late is never skipped by untrusted approvals presented
/// early. `trusted` is empty only on the unanchored counting path.
fn count_approvals(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
    trusted: &[CheckpointPqPublicKey],
) -> Result<Counted, CheckpointQuorumV3Error> {
    let roster = canonical_roster(roster);
    check_bounds(threshold, roster.len())?;
    if approvals.len() > roster.len() {
        return Err(CheckpointQuorumV3Error::TooManyApprovals {
            approvals: approvals.len(),
            roster_size: roster.len(),
        });
    }
    let message = checkpoint_quorum_v3_message(checkpoint, origin_key_id, threshold, &roster)?;
    let member_of = |approval: &CheckpointPqSignature| {
        roster
            .iter()
            .find(|key| checkpoint_pq_key_id(key) == approval.key_id)
    };
    let group = |approval: &CheckpointPqSignature| {
        if &approval.key_id == origin_key_id {
            0
        } else if member_of(approval).is_some_and(|member| trusted.contains(member)) {
            1
        } else {
            2
        }
    };
    let mut ordered: Vec<&CheckpointPqSignature> = approvals.iter().collect();
    ordered.sort_by_key(|approval| group(approval));
    let mut attempted = std::collections::BTreeSet::new();
    let mut counted = std::collections::BTreeSet::new();
    let mut duplicate_approvals = 0usize;
    let mut not_checked = 0usize;
    for (index, approval) in ordered.iter().enumerate() {
        if counted.len() >= threshold as usize {
            not_checked = ordered.len() - index;
            break;
        }
        let Some(member) = member_of(approval) else {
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
    Ok(Counted {
        counted,
        duplicate_approvals,
        not_checked,
    })
}

/// Count distinct roster approvals **without** any witness-anchor check.
///
/// This is not a verification verdict and must never accept a checkpoint
/// as witnessed: a grafted roster can meet threshold with no trusted
/// witness behind it. It exists for collection bookkeeping (single-
/// approval checks, collector early-exit) that applies its own trust
/// policy around the count. Acceptance surfaces use
/// [`verify_checkpoint_quorum_v3`] or
/// [`verify_checkpoint_quorum_v3_federation`].
///
/// `threshold` and `roster` must come from pinned trust and the stored
/// row, never from values carried beside the approvals. Each member
/// gets one attempt; the origin is attempted first; verification stops
/// at the threshold. Caps are errors before any signature is checked.
pub fn count_checkpoint_quorum_v3_approvals_unanchored(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
) -> Result<CheckpointQuorumV3Count, CheckpointQuorumV3Error> {
    let counted = count_approvals(checkpoint, origin_key_id, threshold, roster, approvals, &[])?;
    Ok(CheckpointQuorumV3Count {
        valid_approvals: counted.counted.len(),
        threshold,
        roster_size: canonical_roster(roster).len(),
        duplicate_approvals: counted.duplicate_approvals,
        not_checked: counted.not_checked,
    })
}

fn anchored_outcome(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
    trusted_witnesses: &[CheckpointPqPublicKey],
    roster_rejection: Option<CheckpointQuorumV3AnchorRejection>,
) -> Result<CheckpointQuorumV3Outcome, CheckpointQuorumV3Error> {
    if trusted_witnesses.is_empty() {
        return Err(CheckpointQuorumV3Error::MissingTrustedWitnesses);
    }
    let trusted = canonical_roster(trusted_witnesses);
    let roster = canonical_roster(roster);
    let counted = count_approvals(
        checkpoint,
        origin_key_id,
        threshold,
        &roster,
        approvals,
        &trusted,
    )?;
    let origin_member = roster
        .iter()
        .find(|key| checkpoint_pq_key_id(key) == *origin_key_id);
    let origin_approved = origin_member.is_some_and(|member| counted.counted.contains(member));
    let trusted_counted = counted
        .counted
        .iter()
        .filter(|member| Some(*member) != origin_member && trusted.contains(member))
        .count();
    let rejection = if origin_member.is_none() {
        Some(CheckpointQuorumV3AnchorRejection::OriginNotOnRoster)
    } else if roster_rejection.is_some() {
        roster_rejection
    } else if !origin_approved {
        Some(CheckpointQuorumV3AnchorRejection::OriginApprovalMissing)
    } else if trusted_counted == 0 {
        Some(CheckpointQuorumV3AnchorRejection::NoTrustedWitnessCounted)
    } else {
        None
    };
    Ok(CheckpointQuorumV3Outcome {
        valid_approvals: counted.counted.len(),
        threshold,
        roster_size: roster.len(),
        duplicate_approvals: counted.duplicate_approvals,
        not_checked: counted.not_checked,
        origin_approved,
        trusted_counted,
        anchored: rejection.is_none(),
        rejection,
    })
}

/// Verify a checkpoint quorum offline: count distinct roster approvals
/// and require the witness anchor.
///
/// `trusted_witnesses` is the caller's independently pinned witness set
/// (never from the wire or bundle); it must be non-empty — an absent
/// trust set fails closed rather than reporting an unanchored count a
/// caller might accept. The origin must be on the roster with a counted
/// approval, at least one counted non-origin approval must come from
/// the trusted set, and every non-origin roster member must be trusted:
/// a grafted roster of attacker keys with a self-made M-of-N counts but
/// does not anchor. Blocked witnesses are removed from the trusted set
/// by the caller; their approvals then do not count toward anchoring.
pub fn verify_checkpoint_quorum_v3(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
    trusted_witnesses: &[CheckpointPqPublicKey],
) -> Result<CheckpointQuorumV3Outcome, CheckpointQuorumV3Error> {
    let trusted = canonical_roster(trusted_witnesses);
    let members = canonical_roster(roster);
    let subset = members
        .iter()
        .all(|member| checkpoint_pq_key_id(member) == *origin_key_id || trusted.contains(member));
    anchored_outcome(
        checkpoint,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        (!subset).then_some(CheckpointQuorumV3AnchorRejection::RosterNotSubsetOfTrusted),
    )
}

/// Verify a checkpoint quorum for federation acceptance: as
/// [`verify_checkpoint_quorum_v3`], except the roster must **exactly
/// match** `pinned_roster` (the insert-only pin) instead of being a
/// subset of the trusted set. `trusted_witnesses` comes from local
/// trusted-peer pins plus the local key, never from the wire.
pub fn verify_checkpoint_quorum_v3_federation(
    checkpoint: &CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
    approvals: &[CheckpointPqSignature],
    trusted_witnesses: &[CheckpointPqPublicKey],
    pinned_roster: &[CheckpointPqPublicKey],
) -> Result<CheckpointQuorumV3Outcome, CheckpointQuorumV3Error> {
    let exact = canonical_roster(roster) == canonical_roster(pinned_roster);
    anchored_outcome(
        checkpoint,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        (!exact).then_some(CheckpointQuorumV3AnchorRejection::RosterPinMismatch),
    )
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

    fn keys(b: &Value, field: &str) -> Vec<CheckpointPqPublicKey> {
        b[field]
            .as_array()
            .map(|a| a.iter().map(|k| bytes(k).try_into().unwrap()).collect())
            .unwrap_or_default()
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
        let outcome = verify_checkpoint_quorum_v3(
            &cp,
            &origin,
            threshold,
            &roster,
            &expected,
            &keys(b, "trusted_witnesses"),
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, expected.len());
        assert!(outcome.origin_approved && outcome.anchored && outcome.accepts());
        assert_eq!(outcome.trusted_counted, 1);
        assert_eq!(outcome.rejection, None);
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
            let trusted = keys(f, "trusted_witnesses");
            let result = if case["mode"].as_str() == Some("federation") {
                verify_checkpoint_quorum_v3_federation(
                    &checkpoint(f),
                    &h32(&f["origin_key_id"]),
                    f["threshold"].as_u64().unwrap() as u32,
                    &roster(f),
                    &approvals(f),
                    &trusted,
                    &keys(f, "pinned_roster"),
                )
            } else {
                verify_checkpoint_quorum_v3(
                    &checkpoint(f),
                    &h32(&f["origin_key_id"]),
                    f["threshold"].as_u64().unwrap() as u32,
                    &roster(f),
                    &approvals(f),
                    &trusted,
                )
            };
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
                        outcome.threshold_met(),
                        case["expect_satisfied"].as_bool().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.origin_approved,
                        case["expect_origin_approved"].as_bool().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.trusted_counted as u64,
                        case["expect_trusted_counted"].as_u64().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.anchored,
                        case["expect_anchored"].as_bool().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.accepts(),
                        case["expect_accepts"].as_bool().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        outcome.rejection.map(|r| r.code()),
                        case["expect_rejection"].as_str(),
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
        let outcome = count_checkpoint_quorum_v3_approvals_unanchored(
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
        let outcome = count_checkpoint_quorum_v3_approvals_unanchored(
            &cp, &origin, threshold, &roster, &approvals,
        )
        .unwrap();
        assert_eq!(outcome.valid_approvals, 1);
        assert!(!outcome.threshold_met());
        // The same set anchored: origin counted, no trusted witness did.
        let anchored = verify_checkpoint_quorum_v3(
            &cp,
            &origin,
            threshold,
            &roster,
            &approvals,
            &keys(b, "trusted_witnesses"),
        )
        .unwrap();
        assert!(!anchored.anchored && !anchored.accepts());
        assert_eq!(
            anchored.rejection.map(|r| r.code()),
            Some("no_trusted_witness_counted")
        );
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
        let outcome =
            count_checkpoint_quorum_v3_approvals_unanchored(&cp, &origin, 2, &roster, &approvals)
                .unwrap();
        assert_eq!(outcome.valid_approvals, 2);
        assert_eq!(outcome.not_checked, 3);
        assert!(outcome.threshold_met());
    }
}
