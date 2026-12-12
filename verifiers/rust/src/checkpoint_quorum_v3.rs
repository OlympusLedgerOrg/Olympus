// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `OLY:CHECKPOINT:QUORUM:V3` checkpoint co-signatures (ADR-0033 on ADR-0048
//! step 4): an independent Rust re-derivation of
//! `olympus_crypto::checkpoint_quorum`, sharing no code with the producer.
//!
//! ```text
//! signed   = checkpoint_v6::pq_message(origin_key_id, checkpoint.digests())
//! approval = BLAKE3("OLY:CHECKPOINT:QUORUM:V3" || signed || u32be(M) || u32be(N)
//!                   || for each key of the sorted, deduplicated roster:
//!                      lp("slh-dsa-sha2-256s") || lp(public_key))
//! ```
//!
//! Each approval is one SLH-DSA-SHA2-256s signature over `approval`, with the
//! domain as the FIPS 205 context, by a roster member named by its checkpoint
//! key ID ([`checkpoint_v6::key_id`]). `signed` is the origin's own checkpoint
//! message, so an approval is never a checkpoint signature.
//!
//! The threshold and roster must come from the caller's pin, never from the
//! approvals. `2 ≤ M ≤ N ≤ 16` and `N ≥ 2` (after deduplication) are
//! enforced, with the producer's error codes; more approvals than roster
//! members is refused before any signature is checked. Each member gets one
//! attempt, the origin is attempted first, then trusted non-origin
//! members, then the rest, and verification stops at the threshold,
//! reporting duplicates and the unexamined remainder. A malformed
//! or invalid approval is not counted rather than returned as an error, as in
//! the producer.
//!
//! Counting is not acceptance: [`verify_quorum_v3`] (offline, roster a
//! subset of `trusted ∪ {origin}`) and [`verify_quorum_v3_federation`]
//! (roster exactly the pin) require an explicit non-empty
//! trusted-witness set, the origin on the roster with a counted
//! approval, and a counted non-origin trusted witness. The bare count
//! is [`count_quorum_v3_approvals_unanchored`], named non-authoritative.

use std::collections::BTreeSet;

use crate::checkpoint_v6::{self, CheckpointV6, PQ_SUITE};
use crate::slh_dsa;
use crate::snapshot_tree::Hash32;

/// Domain tag and FIPS 205 context of every approval.
pub const QUORUM_DOMAIN_V3: &[u8] = b"OLY:CHECKPOINT:QUORUM:V3";

/// Largest roster (distinct members) verification accepts, as in the producer.
pub const MAX_ROSTER: usize = 16;

/// Why a threshold and roster were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
    /// Stable reason code, identical to the producer crate's.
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

/// One roster member's approval, named by its checkpoint key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub key_id: Hash32,
    pub signature: Vec<u8>,
}

/// A bare approval count, with no trust judgement. Not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumCount {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
    /// Approvals naming a roster member already attempted; never verified.
    pub duplicate_approvals: usize,
    /// Approvals not examined because the threshold was already met.
    pub not_checked: usize,
}

impl QuorumCount {
    pub fn threshold_met(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }
}

/// Why a counted quorum is not witness-anchored; codes and check order
/// identical to the producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumAnchorRejection {
    OriginNotOnRoster,
    RosterNotSubsetOfTrusted,
    RosterPinMismatch,
    OriginApprovalMissing,
    NoTrustedWitnessCounted,
}

impl QuorumAnchorRejection {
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

/// The witness-anchored verdict. `accepts()` is the only accepting
/// judgement; threshold alone never accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumOutcome {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
    pub duplicate_approvals: usize,
    pub not_checked: usize,
    pub origin_approved: bool,
    pub trusted_counted: usize,
    pub anchored: bool,
    pub rejection: Option<QuorumAnchorRejection>,
}

impl QuorumOutcome {
    pub fn threshold_met(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
    }

    pub fn accepts(&self) -> bool {
        self.threshold_met() && self.anchored
    }
}

fn canonical_roster(
    roster: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
) -> Vec<[u8; slh_dsa::PUBLIC_KEY_LEN]> {
    roster
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

// Same order as the producer's `check_bounds`: roster size, then threshold.
fn check_bounds(threshold: u32, roster_size: usize) -> Result<(), CheckpointQuorumV3Error> {
    if roster_size < 2 {
        return Err(CheckpointQuorumV3Error::RosterTooSmall(roster_size));
    }
    if roster_size > MAX_ROSTER {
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

fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// The 32-byte message every approval signs.
pub fn quorum_v3_message(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
) -> Result<Hash32, CheckpointQuorumV3Error> {
    let members = canonical_roster(roster);
    check_bounds(threshold, members.len())?;
    let signed = checkpoint_v6::pq_message(origin_key_id, &checkpoint.digests());
    let mut h = blake3::Hasher::new();
    h.update(QUORUM_DOMAIN_V3);
    h.update(&signed);
    h.update(&threshold.to_be_bytes());
    h.update(&(members.len() as u32).to_be_bytes());
    for key in &members {
        h.update(&lp(PQ_SUITE.as_bytes()));
        h.update(&lp(key));
    }
    Ok(*h.finalize().as_bytes())
}

type PublicKey = [u8; slh_dsa::PUBLIC_KEY_LEN];

struct Counted {
    counted: BTreeSet<PublicKey>,
    duplicate_approvals: usize,
    not_checked: usize,
}

/// Counting core: origin first, then trusted non-origin members, then
/// the rest, so early exit at the threshold never skips an
/// anchor-relevant approval. `trusted` is empty only unanchored.
fn count_approvals(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[PublicKey],
    approvals: &[Approval],
    trusted: &[PublicKey],
) -> Result<Counted, CheckpointQuorumV3Error> {
    let members = canonical_roster(roster);
    check_bounds(threshold, members.len())?;
    if approvals.len() > members.len() {
        return Err(CheckpointQuorumV3Error::TooManyApprovals {
            approvals: approvals.len(),
            roster_size: members.len(),
        });
    }
    let message = quorum_v3_message(checkpoint, origin_key_id, threshold, &members)?;
    let member_of = |approval: &Approval| {
        members
            .iter()
            .find(|key| checkpoint_v6::key_id(key.as_slice()) == approval.key_id)
    };
    let group = |approval: &Approval| {
        if &approval.key_id == origin_key_id {
            0
        } else if member_of(approval).is_some_and(|member| trusted.contains(member)) {
            1
        } else {
            2
        }
    };
    let mut ordered: Vec<&Approval> = approvals.iter().collect();
    ordered.sort_by_key(|approval| group(approval));
    let mut attempted = BTreeSet::new();
    let mut counted = BTreeSet::new();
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
        if slh_dsa::verify_sha2_256s(member, &message, QUORUM_DOMAIN_V3, &approval.signature)
            .is_ok()
        {
            counted.insert(*member);
        }
    }
    Ok(Counted {
        counted,
        duplicate_approvals,
        not_checked,
    })
}

/// Count distinct roster approvals **without** any witness-anchor
/// check. Not a verdict; never accept a checkpoint as witnessed on it.
pub fn count_quorum_v3_approvals_unanchored(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[PublicKey],
    approvals: &[Approval],
) -> Result<QuorumCount, CheckpointQuorumV3Error> {
    let counted = count_approvals(checkpoint, origin_key_id, threshold, roster, approvals, &[])?;
    Ok(QuorumCount {
        valid_approvals: counted.counted.len(),
        threshold,
        roster_size: canonical_roster(roster).len(),
        duplicate_approvals: counted.duplicate_approvals,
        not_checked: counted.not_checked,
    })
}

fn anchored_outcome(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[PublicKey],
    approvals: &[Approval],
    trusted_witnesses: &[PublicKey],
    roster_rejection: Option<QuorumAnchorRejection>,
) -> Result<QuorumOutcome, CheckpointQuorumV3Error> {
    if trusted_witnesses.is_empty() {
        return Err(CheckpointQuorumV3Error::MissingTrustedWitnesses);
    }
    let trusted = canonical_roster(trusted_witnesses);
    let members = canonical_roster(roster);
    let counted = count_approvals(
        checkpoint,
        origin_key_id,
        threshold,
        &members,
        approvals,
        &trusted,
    )?;
    let origin_member = members
        .iter()
        .find(|key| checkpoint_v6::key_id(key.as_slice()) == *origin_key_id);
    let origin_approved = origin_member.is_some_and(|member| counted.counted.contains(member));
    let trusted_counted = counted
        .counted
        .iter()
        .filter(|member| Some(*member) != origin_member && trusted.contains(member))
        .count();
    let rejection = if origin_member.is_none() {
        Some(QuorumAnchorRejection::OriginNotOnRoster)
    } else if roster_rejection.is_some() {
        roster_rejection
    } else if !origin_approved {
        Some(QuorumAnchorRejection::OriginApprovalMissing)
    } else if trusted_counted == 0 {
        Some(QuorumAnchorRejection::NoTrustedWitnessCounted)
    } else {
        None
    };
    Ok(QuorumOutcome {
        valid_approvals: counted.counted.len(),
        threshold,
        roster_size: members.len(),
        duplicate_approvals: counted.duplicate_approvals,
        not_checked: counted.not_checked,
        origin_approved,
        trusted_counted,
        anchored: rejection.is_none(),
        rejection,
    })
}

/// Verify offline: explicit non-empty trusted-witness set, origin on
/// the roster with a counted approval, a counted non-origin trusted
/// witness, and every non-origin roster member trusted — a grafted
/// roster counts but does not anchor.
pub fn verify_quorum_v3(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[PublicKey],
    approvals: &[Approval],
    trusted_witnesses: &[PublicKey],
) -> Result<QuorumOutcome, CheckpointQuorumV3Error> {
    let trusted = canonical_roster(trusted_witnesses);
    let subset = canonical_roster(roster).iter().all(|member| {
        checkpoint_v6::key_id(member.as_slice()) == *origin_key_id || trusted.contains(member)
    });
    anchored_outcome(
        checkpoint,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        (!subset).then_some(QuorumAnchorRejection::RosterNotSubsetOfTrusted),
    )
}

/// Verify for federation: as [`verify_quorum_v3`], except the roster
/// must exactly match `pinned_roster`.
pub fn verify_quorum_v3_federation(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[PublicKey],
    approvals: &[Approval],
    trusted_witnesses: &[PublicKey],
    pinned_roster: &[PublicKey],
) -> Result<QuorumOutcome, CheckpointQuorumV3Error> {
    let exact = canonical_roster(roster) == canonical_roster(pinned_roster);
    anchored_outcome(
        checkpoint,
        origin_key_id,
        threshold,
        roster,
        approvals,
        trusted_witnesses,
        (!exact).then_some(QuorumAnchorRejection::RosterPinMismatch),
    )
}
