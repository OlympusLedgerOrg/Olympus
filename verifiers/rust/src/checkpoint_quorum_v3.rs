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
//! approvals. `N ≥ 2` (after deduplication) and `2 ≤ M ≤ N` are enforced, with
//! the producer's error codes; a malformed or invalid approval is not counted
//! rather than returned as an error, as in the producer.

use std::collections::BTreeSet;

use crate::checkpoint_v6::{self, CheckpointV6, PQ_SUITE};
use crate::slh_dsa;
use crate::snapshot_tree::Hash32;

/// Domain tag and FIPS 205 context of every approval.
pub const QUORUM_DOMAIN_V3: &[u8] = b"OLY:CHECKPOINT:QUORUM:V3";

/// Why a threshold and roster were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointQuorumV3Error {
    #[error("checkpoint quorum roster needs at least two distinct members, got {0}")]
    RosterTooSmall(usize),
    #[error("checkpoint quorum threshold {threshold} is outside 2..={roster_size}")]
    ThresholdOutOfRange { threshold: u32, roster_size: usize },
}

impl CheckpointQuorumV3Error {
    /// Stable reason code, identical to the producer crate's.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RosterTooSmall(_) => "roster_too_small",
            Self::ThresholdOutOfRange { .. } => "threshold_out_of_range",
        }
    }
}

/// One roster member's approval, named by its checkpoint key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub key_id: Hash32,
    pub signature: Vec<u8>,
}

/// How many distinct roster members approved, against the pinned threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumOutcome {
    pub valid_approvals: usize,
    pub threshold: u32,
    pub roster_size: usize,
}

impl QuorumOutcome {
    /// At least `threshold` distinct roster members approved.
    pub fn satisfied(&self) -> bool {
        self.valid_approvals >= self.threshold as usize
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

/// Count the distinct roster members whose approval verifies.
pub fn verify_quorum_v3(
    checkpoint: &CheckpointV6,
    origin_key_id: &Hash32,
    threshold: u32,
    roster: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
    approvals: &[Approval],
) -> Result<QuorumOutcome, CheckpointQuorumV3Error> {
    let message = quorum_v3_message(checkpoint, origin_key_id, threshold, roster)?;
    let members = canonical_roster(roster);
    let mut counted = BTreeSet::new();
    for approval in approvals {
        let Some(member) = members
            .iter()
            .find(|key| checkpoint_v6::key_id(key.as_slice()) == approval.key_id)
        else {
            continue;
        };
        if counted.contains(member) {
            continue;
        }
        if slh_dsa::verify_sha2_256s(member, &message, QUORUM_DOMAIN_V3, &approval.signature)
            .is_ok()
        {
            counted.insert(*member);
        }
    }
    Ok(QuorumOutcome {
        valid_approvals: counted.len(),
        threshold,
        roster_size: members.len(),
    })
}
