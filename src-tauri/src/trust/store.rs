// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Append-only persistence for ADR-0041 trust-list transitions
//! (migration `0063`): immutable candidates, lifecycle events, and the
//! monotonic accepted chain.
//!
//! # Lifecycle
//!
//! * [`stage_candidate`] validates a signed transition file — canonical
//!   encoding, snapshot invariants, freshness plausibility, and approval
//!   signatures under the **currently accepted** snapshot's policies — and
//!   inserts one immutable candidate row. Staging reserves no sequence slot
//!   (ADR-0041 §3): any number of candidates may target the same successor
//!   slot.
//! * [`accept_candidate`] is the single serialised commitment point. Inside
//!   one transaction under a dedicated `pg_advisory_xact_lock` (the H-4
//!   pattern `smt::backend` established: `READ COMMITTED` pinned so the
//!   post-lock reads observe the prior writer's commit, `lock_timeout` so a
//!   stuck peer surfaces as an error rather than a hang), it re-validates
//!   authorization against the chain tip *as of the lock*, acquires the
//!   successor-uniqueness constraints, appends the `accepted` event, and
//!   advances the accepted-state marker. A losing candidate gets a terminal
//!   event — `superseded` with the winning candidate's reference, or
//!   `rejected` with the stable reason — and its immutable row is never
//!   touched.
//! * [`activate_transition`] appends the `activated` event once ADR-0041
//!   §3's six activation preconditions hold. Startup reconciliation
//!   ([`super::reconcile`]) drives it in sequence order.
//! * [`load_accepted_chain`] reconstructs current trust state from the
//!   immutable rows alone (security invariant 14) and **re-verifies**
//!   everything on every load: per-link digest recomputation from the
//!   decoded snapshot (never trusting stored JSON bytes or digest columns),
//!   chain contiguity and predecessor linkage, nondecreasing signed
//!   `activation_at`, and every link's approval signatures under its
//!   predecessor's policies. A database that has drifted from what was
//!   signed fails closed here, before any trust decision sees it.
//!
//! # Authorization rules (resolved ADR ambiguities are called out)
//!
//! A rotation is authorized under the **prior** snapshot's policies, never
//! the candidate's own (ADR-0041 §2 — self-authorization is structurally
//! impossible because the candidate's policies are simply never consulted).
//! "Affected role" is defined as any role whose canonical per-role
//! projection (`project_role`, ADR-0041 §7) differs between predecessor and
//! candidate. Two cases the ADR does not spell out are pinned here, both
//! fail-closed:
//!
//! * **Role introduction** — an affected role with no policy in the prior
//!   snapshot (the role is being introduced) cannot be authorized by its own
//!   not-yet-accepted policy, and a vacuous pass would let anyone graft new
//!   role content. Such a transition instead requires the approval set to
//!   satisfy **every** role policy active in the prior snapshot: expanding
//!   the governed role set is a whole-system decision.
//! * **Envelope-only rotations** — a rotation whose projections all match
//!   the predecessor's (only `issued_at`/`expires_at`/`activation_at`
//!   moved) re-freshens the list for every role, so it likewise requires
//!   every prior active role's policy. Without this, an expiry extension
//!   would need no signatures at all — a freshness-reset bypass.

use std::collections::BTreeMap;

use olympus_crypto::trust_approval::{
    count_trust_genesis_approvals_v2, count_trust_recovery_approval_v2,
    count_trust_rotation_approvals_v2, TrustApprovalCount,
};
use olympus_crypto::trust_list::{
    project_role_v2, snapshot_digest_v2, HistoryNotCarriedForward, PqKeyError, PqPubKey,
    RotationPolicy, RotationPolicyProfile, TrustApprovalV2, TrustListError, TrustListSnapshotV2,
    TrustRole, TrustTransitionKind,
};
use olympus_crypto::trust_wire::{
    PqPubKeyWire, ThresholdPolicyWireV2, TrustApprovalWireV2, TrustSnapshotWireV2,
    TrustTransitionFileV2, TrustWireV2Error,
};
use sqlx::{PgConnection, PgPool};
use thiserror::Error;
use uuid::Uuid;

use super::config::{snapshot_freshness_violation, FreshnessViolation, TrustFreshnessConfig};
use super::scheduler::POLL_SECS;

/// Advisory-lock key serialising trust-transition acceptance + activation.
/// Same distinctive range as `smt::backend::SMT_WRITE_LOCK_KEY`
/// (`…5330`, "OLYMPUS0"); this is "OLYMPUS1" so the two subsystems never
/// contend with each other.
pub(crate) const TRUST_ACCEPT_LOCK_KEY: i64 = 0x4F4C_594D_5055_5331_u64 as i64;

/// Typed failure reasons. Negative tests assert these variants — the stable
/// reason codes ADR-0041 §11 asks the logs to carry are the variant names.
#[derive(Debug, Error)]
pub enum TrustTransitionError {
    // ── candidate / wire integrity ────────────────────────────────────────
    #[error("snapshot validation failed: {0}")]
    SnapshotInvalid(#[from] TrustListError),
    #[error("{0} (ADR-0041 Amendment 2)")]
    HistoryNotCarriedForward(#[from] HistoryNotCarriedForward),
    #[error("stored transition JSON failed to decode: {0}")]
    WireInvalid(#[from] TrustWireV2Error),
    #[error(
        "candidate {candidate_id} stores a format-1 (Baby JubJub) snapshot; ADR-0041 \
         amendment 1 accepts only format 2, so a format-1 trust store must be rebuilt \
         from a new genesis"
    )]
    LegacyFormatV1 { candidate_id: Uuid },
    #[error("stored transition JSON failed to deserialize: {0}")]
    StoredJsonInvalid(#[from] serde_json::Error),
    #[error("no trust-transition candidate {0} exists")]
    CandidateNotFound(Uuid),
    #[error(
        "candidate {candidate_id} stored digest {stored} disagrees with the digest \
         recomputed from its canonical snapshot body ({recomputed}) — storage corruption"
    )]
    CandidateDigestMismatch {
        candidate_id: Uuid,
        stored: String,
        recomputed: String,
    },
    #[error("sequence {0} exceeds the storable range")]
    SequenceOutOfRange(u64),

    // ── transition-shape rejections (ADR-0041 §4) ─────────────────────────
    #[error("no accepted genesis exists; only a genesis transition can be first")]
    NoAcceptedGenesis,
    #[error("an accepted genesis already exists (accepted sequence {accepted_sequence})")]
    GenesisAlreadyExists { accepted_sequence: u64 },
    #[error("genesis snapshot must have sequence 1 (got {sequence})")]
    GenesisSequenceNotOne { sequence: u64 },
    #[error("candidate sequence {candidate} does not advance beyond accepted sequence {accepted}")]
    RollbackToOlderSequence { candidate: u64, accepted: u64 },
    #[error(
        "candidate sequence {candidate} skips ahead of accepted sequence {accepted} \
         (successors must increment by exactly one)"
    )]
    SkippedSequence { candidate: u64, accepted: u64 },
    #[error(
        "candidate proposes sequence {sequence}, which is already accepted with a \
         different snapshot digest (same-sequence equivocation)"
    )]
    SameSequenceEquivocation { sequence: u64 },
    #[error(
        "candidate names predecessor digest {named:?} but the accepted predecessor \
         digest is {expected}"
    )]
    WrongPredecessorDigest {
        expected: String,
        named: Option<String>,
    },
    #[error(
        "signed activation_at {candidate} is earlier than the predecessor's signed \
         activation_at {predecessor} (retroactive activation ordering)"
    )]
    DecreasingActivationTime { predecessor: i64, candidate: i64 },
    #[error("snapshot fails the freshness window: {0}")]
    SnapshotNotFresh(#[from] FreshnessViolation),
    #[error(
        "the snapshot could not be relied on to activate: a node may need until {deadline}, \
         {POLL_SECS} s after it falls due, and by then it would fail the freshness window: \
         {violation}"
    )]
    UnusableAtActivation {
        deadline: i64,
        violation: FreshnessViolation,
    },
    #[error(
        "accepted sequence {sequence} is still pending and cannot activate, so no successor \
         can either: {reason}"
    )]
    PendingPredecessorBlocked {
        sequence: u64,
        reason: Box<TrustTransitionError>,
    },

    // ── authorization rejections ──────────────────────────────────────────
    #[error("pinned recovery key is invalid: {0}")]
    RecoveryKeyInvalid(#[from] PqKeyError),
    #[error(
        "production refuses active role {role} governed by a local_only rotation policy \
         (ADR-0041 §2)"
    )]
    LocalOnlyPolicyInProduction { role: &'static str },
    #[error("production refuses a local_only genesis approval policy (ADR-0041 §8)")]
    LocalOnlyGenesisPolicyInProduction,
    #[error(
        "approvals satisfy {valid} of the {required} required signatures for role {role} \
         under the prior snapshot's policy"
    )]
    InsufficientRoleApprovals {
        role: &'static str,
        valid: usize,
        required: usize,
    },
    #[error(
        "rotation has no authorizing prior policy: the prior snapshot has no active \
         roles, so neither an affected policy-less role nor an envelope-only change \
         can be authorized"
    )]
    RotationHasNoAuthorizingPolicy,
    #[error("genesis approvals satisfy {valid} of the required {required} signatures")]
    InsufficientGenesisApprovals { valid: usize, required: usize },
    #[error("genesis transition carries no approval policy")]
    MissingGenesisApprovalPolicy,
    #[error("recovery transition carries no role/reason")]
    MissingRecoveryFields,
    #[error("prior snapshot pins no recovery key for role {role}")]
    RecoveryKeyNotPinned { role: &'static str },
    #[error("recovery approval for role {role} does not verify under the pinned recovery key")]
    InsufficientRecoveryApproval { role: &'static str },
    #[error(
        "recovery for role {recovering} modifies unrelated role {modified}'s canonical \
         projection (ADR-0041 §7 scope violation)"
    )]
    RecoveryScopeViolation {
        recovering: &'static str,
        modified: &'static str,
    },
    #[error(
        "recovery for role {recovering} keeps an issuer window for role {unrelated} \
         that starts before the recovery snapshot's issuance; a role's recovery key \
         cannot renew another role's trust (ADR-0041 Amendment 2)"
    )]
    RecoveryRenewsUnrelatedRole {
        recovering: &'static str,
        unrelated: &'static str,
    },

    // ── acceptance / activation lifecycle ─────────────────────────────────
    #[error("candidate {candidate_id} is already accepted")]
    CandidateAlreadyAccepted { candidate_id: Uuid },
    #[error(
        "candidate {candidate_id} already carries a terminal {event_kind} event; \
         re-stage a new candidate instead (candidates are immutable, ADR-0041 §6)"
    )]
    CandidateTerminal {
        candidate_id: Uuid,
        event_kind: String,
    },
    #[error(
        "successor slot at sequence {sequence} is already owned by accepted candidate \
         {winner}; this candidate was superseded"
    )]
    SupersededByAcceptedWinner { winner: Uuid, sequence: u64 },
    #[error("candidate {candidate_id} is not accepted; only accepted transitions activate")]
    NotAccepted { candidate_id: Uuid },
    #[error("candidate {candidate_id} is already active")]
    AlreadyActivated { candidate_id: Uuid },
    #[error("predecessor at sequence {predecessor_sequence} is not the current Active snapshot")]
    PredecessorNotActive { predecessor_sequence: u64 },
    #[error("signed activation_at {activation_at} has not been reached (now {now})")]
    ActivationTimeNotReached { activation_at: i64, now: i64 },

    // ── accepted-chain integrity (reconstruction) ─────────────────────────
    #[error("accepted chain does not start with a genesis at sequence 1 (first is {first})")]
    ChainMissingGenesis { first: u64 },
    #[error("accepted chain has a gap: expected sequence {expected}, found {found}")]
    ChainSequenceGap { expected: u64, found: u64 },
    #[error("accepted chain linkage broken at sequence {sequence}: predecessor digest mismatch")]
    ChainLinkageBroken { sequence: u64 },
    #[error(
        "accepted row at sequence {sequence} disagrees with its signed snapshot on {field} — \
         no unsigned database field may override the signed value"
    )]
    ChainRowDisagreesWithSignedSnapshot { sequence: u64, field: &'static str },
    #[error("accepted chain violates nondecreasing signed activation_at at sequence {sequence}")]
    ChainActivationOrderViolation { sequence: u64 },
    #[error(
        "accepted chain has an activation gap at sequence {sequence}: a successor is \
         activated while its predecessor is not"
    )]
    ChainActivationGap { sequence: u64 },
    #[error("accepted link at sequence {sequence} fails authorization re-verification: {reason}")]
    ChainAuthorizationInvalid { sequence: u64, reason: String },

    // ── startup reconciliation ────────────────────────────────────────────
    #[error("required trust freshness configuration is missing or invalid in production: {0:?}")]
    MissingFreshnessConfig(Vec<String>),
    #[error(
        "no fresh Active trust snapshot could be established \
         (earliest pending activation_at: {earliest_pending_activation:?})"
    )]
    NoFreshActiveSnapshot {
        earliest_pending_activation: Option<i64>,
    },

    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// Result of [`stage_candidate`].
#[derive(Debug, Clone)]
pub struct StagedCandidate {
    pub candidate_id: Uuid,
    pub next_sequence: u64,
    pub next_snapshot_digest: [u8; 32],
}

/// One accepted (and possibly activated) link of the trust chain, fully
/// re-verified by [`load_accepted_chain`].
#[derive(Debug, Clone)]
pub struct AcceptedLink {
    pub candidate_id: Uuid,
    pub kind: TrustTransitionKind,
    pub sequence: u64,
    pub digest: [u8; 32],
    pub previous_digest: Option<[u8; 32]>,
    pub activation_at: i64,
    pub snapshot: TrustListSnapshotV2,
    pub activated: bool,
}

/// The reconstructed accepted chain, ordered by sequence starting at 1.
#[derive(Debug, Clone, Default)]
pub struct AcceptedChain {
    pub links: Vec<AcceptedLink>,
}

impl AcceptedChain {
    /// The accepted tip — the snapshot new transitions are authorized under
    /// (ADR-0041 §2's "currently accepted snapshot"), Active or not.
    pub fn tip(&self) -> Option<&AcceptedLink> {
        self.links.last()
    }

    /// Number of activated links. The loader guarantees activation is a
    /// prefix of the chain, so this doubles as the index of the next link
    /// eligible for activation.
    pub fn active_len(&self) -> usize {
        self.links.iter().take_while(|l| l.activated).count()
    }

    /// The current Active snapshot: the last link of the activated prefix.
    pub fn active(&self) -> Option<&AcceptedLink> {
        match self.active_len() {
            0 => None,
            n => Some(&self.links[n - 1]),
        }
    }
}

/// ADR-0041 §2: the wire tag of the first *active* role governed by a
/// `local_only` rotation policy in `snapshot`, if any. Production refuses to
/// operate under such a role — a locally-verified policy has no quorum peers
/// to catch a compromised or careless single operator. Shared by every
/// checkpoint that must enforce this in production: candidate validation
/// ([`validate_transition`]), activation ([`activate_transition`]), and
/// startup reconciliation's final judgment of an already-Active snapshot
/// ([`super::reconcile::reconcile_at_startup`]) — the three checkpoints
/// together cover a role that starts, stays, or is discovered LocalOnly,
/// since none of them re-runs another's work.
pub(crate) fn local_only_active_role(snapshot: &TrustListSnapshotV2) -> Option<&'static str> {
    snapshot
        .rotation_policies
        .iter()
        .find_map(|(role, policy)| {
            (snapshot.active_roles.contains(role)
                && policy.profile == RotationPolicyProfile::LocalOnly)
                .then(|| role.wire_tag())
        })
}

fn hex_digest(digest: &[u8; 32]) -> String {
    hex::encode(digest)
}

fn sequence_to_db(sequence: u64) -> Result<i64, TrustTransitionError> {
    i64::try_from(sequence).map_err(|_| TrustTransitionError::SequenceOutOfRange(sequence))
}

/// The verification record ADR-0041 §6 asks a candidate to carry: the
/// threshold, the signer-set size, and the exact keys whose approvals counted.
fn count_json(count: &TrustApprovalCount) -> serde_json::Value {
    serde_json::json!({
        "threshold": count.threshold,
        "signers": count.signers,
        "valid_signatures": count.counted.len(),
        "satisfied": count.threshold_met(),
        "duplicate_approvals": count.duplicate_approvals,
        "outside_signer_set": count.outside_signer_set,
        "valid_signer_ids": count.counted.iter().map(PqPubKeyWire::from_key).collect::<Vec<_>>(),
    })
}

// ── Pure validation core ──────────────────────────────────────────────────

/// The prior policies a rotation must satisfy, per the rules in the module
/// docs: every affected role's prior policy; widened to every prior active
/// role's policy for role introductions and envelope-only rotations.
fn required_rotation_policies<'prev>(
    prev: &'prev TrustListSnapshotV2,
    next: &TrustListSnapshotV2,
) -> Result<BTreeMap<TrustRole, &'prev RotationPolicy<PqPubKey>>, TrustTransitionError> {
    let affected: Vec<TrustRole> = TrustRole::ALL
        .into_iter()
        .filter(|role| project_role_v2(prev, *role) != project_role_v2(next, *role))
        .collect();

    let mut require_full_prior_set = affected.is_empty();
    let mut required: BTreeMap<TrustRole, &RotationPolicy<PqPubKey>> = BTreeMap::new();
    for role in &affected {
        match prev.rotation_policies.get(role) {
            Some(policy) => {
                required.insert(*role, policy);
            }
            None => require_full_prior_set = true,
        }
    }
    if require_full_prior_set {
        if prev.active_roles.is_empty() {
            return Err(TrustTransitionError::RotationHasNoAuthorizingPolicy);
        }
        for role in &prev.active_roles {
            // A validated snapshot pins a policy for every active role; a
            // missing one here means the prior snapshot itself is broken.
            let policy = prev
                .rotation_policies
                .get(role)
                .ok_or(TrustListError::RoleMissingPolicy(role.wire_tag()))?;
            required.insert(*role, policy);
        }
    }
    Ok(required)
}

/// The first active role other than `recovering` that an entry of `next`
/// grants from before `next.issued_at` (ADR-0041 Amendment 2).
///
/// A recovery is authorized by one role's recovery key and may change only
/// that role (§7). Re-issuing the snapshot also renews every role's
/// freshness, which before Amendment 2 was bounded: no window could start
/// before the new issuance, so unchanged unrelated windows capped how far
/// `issued_at` could move. Past windows remove that cap, so a recovery may
/// keep a past window only for the role it recovers; renewing the others
/// takes a rotation under their own policies.
fn recovery_renewed_unrelated_role(
    next: &TrustListSnapshotV2,
    recovering: TrustRole,
) -> Option<TrustRole> {
    next.entries
        .iter()
        .filter(|entry| entry.valid_from < next.issued_at)
        .flat_map(|entry| entry.roles.intersection(&next.active_roles).copied())
        .find(|role| *role != recovering)
}

/// Successor-shape checks shared by rotation and recovery (ADR-0041 §1/§3/§4).
fn check_successor_shape(
    tip: &AcceptedLink,
    next: &TrustListSnapshotV2,
) -> Result<(), TrustTransitionError> {
    if next.sequence == tip.sequence {
        // An identical digest would be a byte-identical re-submission of the
        // accepted transition; the acceptance path reports that as
        // already-accepted/superseded with a winner reference. Here the
        // *snapshot content* differs at an accepted sequence — equivocation.
        if snapshot_digest_v2(next) != tip.digest {
            return Err(TrustTransitionError::SameSequenceEquivocation {
                sequence: next.sequence,
            });
        }
        return Err(TrustTransitionError::RollbackToOlderSequence {
            candidate: next.sequence,
            accepted: tip.sequence,
        });
    }
    if next.sequence < tip.sequence {
        return Err(TrustTransitionError::RollbackToOlderSequence {
            candidate: next.sequence,
            accepted: tip.sequence,
        });
    }
    if next.sequence > tip.sequence + 1 {
        return Err(TrustTransitionError::SkippedSequence {
            candidate: next.sequence,
            accepted: tip.sequence,
        });
    }
    if next.previous_snapshot_digest != Some(tip.digest) {
        return Err(TrustTransitionError::WrongPredecessorDigest {
            expected: hex_digest(&tip.digest),
            named: next.previous_snapshot_digest.as_ref().map(hex_digest),
        });
    }
    if next.activation_at < tip.activation_at {
        return Err(TrustTransitionError::DecreasingActivationTime {
            predecessor: tip.activation_at,
            candidate: next.activation_at,
        });
    }
    // A successor may keep the past windows that let old artifacts verify,
    // but may not grant anything the predecessor did not (ADR-0041
    // Amendment 2).
    next.check_history_carried_forward(&tip.snapshot)?;
    Ok(())
}

/// Refuse a successor to a chain whose pending links cannot all activate, now
/// or at their own signed times: links activate strictly in order, so nothing
/// behind a blocked one ever would.
pub fn check_pending_can_activate(
    chain: &AcceptedChain,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<(), TrustTransitionError> {
    for link in &chain.links[chain.active_len()..] {
        // A due link waits up to one scheduler poll for a running node, so it
        // must still activate then, as `validate_transition` requires of a
        // candidate.
        let deadline = now.max(link.activation_at).saturating_add(POLL_SECS as i64);
        check_activation_due(link, deadline, config, is_prod).map_err(|reason| {
            TrustTransitionError::PendingPredecessorBlocked {
                sequence: link.sequence,
                reason: Box::new(reason),
            }
        })?;
    }
    Ok(())
}

/// The checks [`stage_candidate`] and [`accept_candidate`] apply to `file` as
/// a successor to `chain`: the transition itself against the accepted tip,
/// then every pending link. Historical links are judged as the store loads
/// them, so a lifetime bound lowered since they were accepted applies only to
/// `file` and to links that have still to activate. `olympus-trust accept`
/// runs this before its prompt so that it refuses exactly what acceptance
/// would.
pub fn check_successor(
    chain: &AcceptedChain,
    file: &TrustTransitionFileV2,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<(), TrustTransitionError> {
    validate_successor(chain, file, now, config, is_prod).map(|_| ())
}

fn validate_successor(
    chain: &AcceptedChain,
    file: &TrustTransitionFileV2,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<ValidatedTransition, TrustTransitionError> {
    let validated = validate_transition(chain.tip(), file, now, config, is_prod)?;
    check_pending_can_activate(chain, now, config, is_prod)?;
    Ok(validated)
}

/// What a successful validation pins for the immutable candidate row:
/// the recomputed digest, plus the authorization context and verification
/// result JSON (ADR-0041 §6's required record fields).
struct ValidatedTransition {
    digest: [u8; 32],
    authorization_json: serde_json::Value,
    verification_json: serde_json::Value,
}

/// Validate `file` as a transition on top of `tip` (ADR-0041 §1–§8). Pure
/// with respect to the database — callers pass the tip they are validating
/// against, which is what makes acceptance's under-lock re-validation the
/// same code path as staging's advisory check.
fn validate_transition(
    tip: Option<&AcceptedLink>,
    file: &TrustTransitionFileV2,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<ValidatedTransition, TrustTransitionError> {
    let snapshot = &file.snapshot;
    snapshot.validate(config.max_lifetime.seconds())?;
    if let Some(violation) = snapshot_freshness_violation(snapshot, now, config) {
        return Err(violation.into());
    }
    // An accepted snapshot that never activates blocks every later one for
    // good, so it must still be fresh when its time comes, not only today. A
    // running node looks every `POLL_SECS`, so it must last that long too.
    let deadline = snapshot
        .activation_at
        .max(now)
        .saturating_add(POLL_SECS as i64);
    if let Some(violation) = snapshot_freshness_violation(snapshot, deadline, config) {
        return Err(TrustTransitionError::UnusableAtActivation {
            deadline,
            violation,
        });
    }
    if is_prod {
        // ADR-0041 §2: production rejects any *active* role governed by a
        // local_only policy. (The separately named local-only deployment
        // mode does not exist yet; when the genesis CLI lands it will thread
        // an explicit override here rather than weakening this default.)
        if let Some(role) = local_only_active_role(snapshot) {
            return Err(TrustTransitionError::LocalOnlyPolicyInProduction { role });
        }
    }

    let digest = snapshot_digest_v2(snapshot);
    let approvals = &file.approvals;

    match file.kind {
        TrustTransitionKind::Genesis => {
            if let Some(tip) = tip {
                return Err(TrustTransitionError::GenesisAlreadyExists {
                    accepted_sequence: tip.sequence,
                });
            }
            if snapshot.sequence != 1 {
                return Err(TrustTransitionError::GenesisSequenceNotOne {
                    sequence: snapshot.sequence,
                });
            }
            let policy = file
                .genesis_approval_policy
                .as_ref()
                .ok_or(TrustTransitionError::MissingGenesisApprovalPolicy)?;
            if is_prod && policy.profile == RotationPolicyProfile::LocalOnly {
                return Err(TrustTransitionError::LocalOnlyGenesisPolicyInProduction);
            }
            let count = count_trust_genesis_approvals_v2(policy, snapshot, approvals)?;
            if !count.threshold_met() {
                return Err(TrustTransitionError::InsufficientGenesisApprovals {
                    valid: count.counted.len(),
                    required: usize::from(count.threshold),
                });
            }
            Ok(ValidatedTransition {
                digest,
                authorization_json: serde_json::json!({
                    "genesis_approval_policy": ThresholdPolicyWireV2::from_genesis_policy(policy),
                }),
                // ADR-0041 §6: the candidate record must name the submitted
                // signatures AND the valid signer identities, not merely a
                // count — `valid_signer_ids` is the exact key set counted.
                verification_json: serde_json::json!({ "genesis": count_json(&count) }),
            })
        }
        TrustTransitionKind::Rotation => {
            let tip = tip.ok_or(TrustTransitionError::NoAcceptedGenesis)?;
            check_successor_shape(tip, snapshot)?;
            let required = required_rotation_policies(&tip.snapshot, snapshot)?;
            let mut statuses = Vec::with_capacity(required.len());
            for (role, policy) in &required {
                let count = count_trust_rotation_approvals_v2(
                    policy,
                    &tip.digest,
                    &digest,
                    tip.sequence,
                    snapshot.sequence,
                    snapshot.activation_at,
                    approvals,
                )?;
                if !count.threshold_met() {
                    return Err(TrustTransitionError::InsufficientRoleApprovals {
                        role: role.wire_tag(),
                        valid: count.counted.len(),
                        required: usize::from(count.threshold),
                    });
                }
                statuses.push(serde_json::json!({
                    "role": role.wire_tag(),
                    "status": count_json(&count),
                }));
            }
            Ok(ValidatedTransition {
                digest,
                authorization_json: serde_json::json!({
                    "previous_sequence": tip.sequence,
                    "previous_snapshot_digest": hex_digest(&tip.digest),
                    "required_policies": required
                        .iter()
                        .map(|(role, policy)| serde_json::json!({
                            "role": role.wire_tag(),
                            "policy": ThresholdPolicyWireV2::from_rotation_policy(policy),
                        }))
                        .collect::<Vec<_>>(),
                }),
                verification_json: serde_json::json!({ "rotation": statuses }),
            })
        }
        TrustTransitionKind::Recovery => {
            let tip = tip.ok_or(TrustTransitionError::NoAcceptedGenesis)?;
            check_successor_shape(tip, snapshot)?;
            let (role, reason) = file
                .recovery
                .ok_or(TrustTransitionError::MissingRecoveryFields)?;
            // ADR-0041 §7: a role-specific recovery key may modify only the
            // recovering role's canonical effective projection.
            for unrelated in TrustRole::ALL {
                if unrelated == role {
                    continue;
                }
                if project_role_v2(&tip.snapshot, unrelated) != project_role_v2(snapshot, unrelated)
                {
                    return Err(TrustTransitionError::RecoveryScopeViolation {
                        recovering: role.wire_tag(),
                        modified: unrelated.wire_tag(),
                    });
                }
            }
            if let Some(unrelated) = recovery_renewed_unrelated_role(snapshot, role) {
                return Err(TrustTransitionError::RecoveryRenewsUnrelatedRole {
                    recovering: role.wire_tag(),
                    unrelated: unrelated.wire_tag(),
                });
            }
            let pinned = tip.snapshot.recovery_keys.get(&role).ok_or(
                TrustTransitionError::RecoveryKeyNotPinned {
                    role: role.wire_tag(),
                },
            )?;
            let count = count_trust_recovery_approval_v2(
                pinned,
                role,
                &tip.digest,
                &digest,
                tip.sequence,
                snapshot.sequence,
                reason,
                snapshot.activation_at,
                approvals,
            )?;
            if !count.threshold_met() {
                return Err(TrustTransitionError::InsufficientRecoveryApproval {
                    role: role.wire_tag(),
                });
            }
            Ok(ValidatedTransition {
                digest,
                authorization_json: serde_json::json!({
                    "previous_sequence": tip.sequence,
                    "previous_snapshot_digest": hex_digest(&tip.digest),
                    "recovery_role": role.wire_tag(),
                    "recovery_reason": reason.wire_tag(),
                    "recovery_key": PqPubKeyWire::from_key(pinned),
                }),
                verification_json: serde_json::json!({ "recovery": count_json(&count) }),
            })
        }
    }
}

// ── Candidate rows ────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct CandidateRow {
    candidate_id: Uuid,
    kind: String,
    next_sequence: i64,
    next_snapshot_digest: String,
    snapshot_json: serde_json::Value,
    approvals_json: serde_json::Value,
    authorization_json: serde_json::Value,
    recovery_role: Option<String>,
    recovery_reason: Option<String>,
}

impl CandidateRow {
    /// Rehydrate the transition file from the immutable row, recomputing the
    /// snapshot digest from the decoded canonical body and refusing a row
    /// whose stored digest disagrees (storage corruption / tamper).
    fn decode(&self) -> Result<(TrustTransitionFileV2, [u8; 32]), TrustTransitionError> {
        let kind = TrustTransitionKind::from_wire_tag(&self.kind)
            .ok_or_else(|| TrustWireV2Error::UnknownKindTag(self.kind.clone()))?;
        // A1.7: a format-1 row is refused by name, so startup reports a
        // pre-amendment store rather than a generic decode error.
        if self.snapshot_json.get("format_version") == Some(&serde_json::json!(1)) {
            return Err(TrustTransitionError::LegacyFormatV1 {
                candidate_id: self.candidate_id,
            });
        }
        let snapshot_wire: TrustSnapshotWireV2 =
            serde_json::from_value(self.snapshot_json.clone())?;
        let snapshot = snapshot_wire.try_into_snapshot()?;
        let approvals: Vec<TrustApprovalV2> =
            serde_json::from_value::<Vec<TrustApprovalWireV2>>(self.approvals_json.clone())?
                .iter()
                .map(TrustApprovalWireV2::try_into_approval)
                .collect::<Result<_, _>>()?;
        let recovery = match (kind, &self.recovery_role, &self.recovery_reason) {
            (TrustTransitionKind::Recovery, Some(role), Some(reason)) => Some((
                TrustRole::from_wire_tag(role)
                    .ok_or_else(|| TrustWireV2Error::UnknownRoleTag(role.clone()))?,
                olympus_crypto::trust_list::RecoveryReason::from_wire_tag(reason)
                    .ok_or_else(|| TrustWireV2Error::UnknownReasonTag(reason.clone()))?,
            )),
            (TrustTransitionKind::Recovery, _, _) => {
                return Err(TrustTransitionError::MissingRecoveryFields)
            }
            _ => None,
        };
        let genesis_approval_policy = match kind {
            TrustTransitionKind::Genesis => Some(
                serde_json::from_value::<ThresholdPolicyWireV2>(
                    self.authorization_json
                        .get("genesis_approval_policy")
                        .cloned()
                        .ok_or(TrustTransitionError::MissingGenesisApprovalPolicy)?,
                )?
                .try_into_genesis_policy()?,
            ),
            _ => None,
        };

        let digest = snapshot_digest_v2(&snapshot);
        if hex_digest(&digest) != self.next_snapshot_digest {
            return Err(TrustTransitionError::CandidateDigestMismatch {
                candidate_id: self.candidate_id,
                stored: self.next_snapshot_digest.clone(),
                recomputed: hex_digest(&digest),
            });
        }
        // No unsigned column may override a signed value (ADR-0041 §3) — the
        // same rule `load_accepted_chain_conn` applies to accepted rows.
        // `accept_candidate` probes the successor slot with this unsigned
        // `next_sequence` column but inserts the signed `snapshot.sequence`;
        // if they disagreed, the slot probe would read the wrong slot and
        // surface as an untyped DB unique-constraint error instead of this
        // typed one.
        if u64::try_from(self.next_sequence).ok() != Some(snapshot.sequence) {
            return Err(TrustTransitionError::ChainRowDisagreesWithSignedSnapshot {
                sequence: snapshot.sequence,
                field: "next_sequence",
            });
        }

        Ok((
            TrustTransitionFileV2 {
                kind,
                snapshot,
                approvals,
                recovery,
                genesis_approval_policy,
            },
            digest,
        ))
    }
}

async fn fetch_candidate(
    conn: &mut PgConnection,
    candidate_id: Uuid,
) -> Result<CandidateRow, TrustTransitionError> {
    let row: Option<CandidateRow> = sqlx::query_as(
        "SELECT candidate_id, kind, next_sequence, next_snapshot_digest,
                snapshot_json, approvals_json, authorization_json,
                recovery_role, recovery_reason
           FROM trust_transition_candidates
          WHERE candidate_id = $1",
    )
    .bind(candidate_id)
    .fetch_optional(&mut *conn)
    .await?;
    row.ok_or(TrustTransitionError::CandidateNotFound(candidate_id))
}

async fn append_event(
    conn: &mut PgConnection,
    candidate_id: Uuid,
    event_kind: &str,
    reason: Option<&str>,
    winning_candidate_id: Option<Uuid>,
) -> Result<(), TrustTransitionError> {
    sqlx::query(
        "INSERT INTO trust_candidate_events
             (event_id, candidate_id, event_kind, reason, winning_candidate_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(candidate_id)
    .bind(event_kind)
    .bind(reason)
    .bind(winning_candidate_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// ── Chain loading / reconstruction ────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct AcceptedRow {
    candidate_id: Uuid,
    kind: String,
    next_sequence: i64,
    next_snapshot_digest: String,
    previous_snapshot_digest: Option<String>,
    activation_at: i64,
    snapshot_json: serde_json::Value,
    approvals_json: serde_json::Value,
    authorization_json: serde_json::Value,
    recovery_role: Option<String>,
    recovery_reason: Option<String>,
    activated: bool,
}

/// Reconstruct and fully re-verify the accepted chain from the immutable
/// rows (security invariant 14). See the module docs for everything this
/// checks; the returned links are safe to authorize against.
pub async fn load_accepted_chain(pool: &PgPool) -> Result<AcceptedChain, TrustTransitionError> {
    let mut conn = pool.acquire().await?;
    load_accepted_chain_conn(&mut conn).await
}

/// The signed transition file of every accepted link, in sequence order.
/// These are the decoded files [`load_accepted_chain`]'s checks ran on, so a
/// chain that does not verify yields none.
pub async fn load_accepted_files(
    pool: &PgPool,
) -> Result<Vec<TrustTransitionFileV2>, TrustTransitionError> {
    let mut conn = pool.acquire().await?;
    Ok(load_verified_chain(&mut conn).await?.1)
}

async fn load_accepted_chain_conn(
    conn: &mut PgConnection,
) -> Result<AcceptedChain, TrustTransitionError> {
    Ok(load_verified_chain(conn).await?.0)
}

async fn load_verified_chain(
    conn: &mut PgConnection,
) -> Result<(AcceptedChain, Vec<TrustTransitionFileV2>), TrustTransitionError> {
    let rows: Vec<AcceptedRow> = sqlx::query_as(
        "SELECT a.candidate_id, c.kind, a.next_sequence, a.next_snapshot_digest,
                a.previous_snapshot_digest, a.activation_at,
                c.snapshot_json, c.approvals_json, c.authorization_json,
                c.recovery_role, c.recovery_reason,
                EXISTS(
                    SELECT 1 FROM trust_candidate_events e
                     WHERE e.candidate_id = a.candidate_id
                       AND e.event_kind = 'activated'
                ) AS activated
           FROM trust_accepted_transitions a
           JOIN trust_transition_candidates c USING (candidate_id)
          ORDER BY a.next_sequence ASC",
    )
    .fetch_all(&mut *conn)
    .await?;

    let mut links: Vec<AcceptedLink> = Vec::with_capacity(rows.len());
    let mut files = Vec::with_capacity(rows.len());
    for row in rows {
        let candidate = CandidateRow {
            candidate_id: row.candidate_id,
            kind: row.kind.clone(),
            next_sequence: row.next_sequence,
            next_snapshot_digest: row.next_snapshot_digest.clone(),
            snapshot_json: row.snapshot_json.clone(),
            approvals_json: row.approvals_json.clone(),
            authorization_json: row.authorization_json.clone(),
            recovery_role: row.recovery_role.clone(),
            recovery_reason: row.recovery_reason.clone(),
        };
        // Decode + digest recomputation (never trust stored bytes).
        let (file, digest) = candidate.decode()?;
        let snapshot = file.snapshot.clone();
        let sequence = snapshot.sequence;

        // The accepted row's own columns must agree with the signed snapshot
        // — an unsigned column can never override a signed value (ADR-0041 §3).
        let row_sequence = u64::try_from(row.next_sequence)
            .map_err(|_| TrustTransitionError::SequenceOutOfRange(0))?;
        if row_sequence != sequence {
            return Err(TrustTransitionError::ChainRowDisagreesWithSignedSnapshot {
                sequence,
                field: "next_sequence",
            });
        }
        if row.activation_at != snapshot.activation_at {
            return Err(TrustTransitionError::ChainRowDisagreesWithSignedSnapshot {
                sequence,
                field: "activation_at",
            });
        }
        if row.previous_snapshot_digest
            != snapshot.previous_snapshot_digest.as_ref().map(hex_digest)
        {
            return Err(TrustTransitionError::ChainRowDisagreesWithSignedSnapshot {
                sequence,
                field: "previous_snapshot_digest",
            });
        }

        // Historical snapshots must still be self-consistent. Freshness is
        // deliberately NOT checked here — a superseded link being old is the
        // normal case; only the Active snapshot is freshness-gated (by the
        // resolver and reconciliation).
        snapshot
            .validate(None)
            .map_err(TrustTransitionError::SnapshotInvalid)?;

        // Chain shape.
        match links.last() {
            None => {
                if sequence != 1 || file.kind != TrustTransitionKind::Genesis {
                    return Err(TrustTransitionError::ChainMissingGenesis { first: sequence });
                }
            }
            Some(prev) => {
                if sequence != prev.sequence + 1 {
                    return Err(TrustTransitionError::ChainSequenceGap {
                        expected: prev.sequence + 1,
                        found: sequence,
                    });
                }
                if snapshot.previous_snapshot_digest != Some(prev.digest) {
                    return Err(TrustTransitionError::ChainLinkageBroken { sequence });
                }
                if snapshot.activation_at < prev.activation_at {
                    return Err(TrustTransitionError::ChainActivationOrderViolation { sequence });
                }
                snapshot.check_history_carried_forward(&prev.snapshot)?;
                if row.activated && !prev.activated {
                    return Err(TrustTransitionError::ChainActivationGap { sequence });
                }
            }
        }

        // Authorization re-verification under the predecessor (or the pinned
        // genesis policy). This is what makes reconstruction trustworthy
        // rather than merely well-formed.
        let auth_error =
            |reason: String| TrustTransitionError::ChainAuthorizationInvalid { sequence, reason };
        let approvals = &file.approvals;
        match file.kind {
            TrustTransitionKind::Genesis => {
                let policy = file
                    .genesis_approval_policy
                    .as_ref()
                    .ok_or_else(|| auth_error("missing genesis approval policy".into()))?;
                let count = count_trust_genesis_approvals_v2(policy, &snapshot, approvals)
                    .map_err(|e| auth_error(e.to_string()))?;
                if !count.threshold_met() {
                    return Err(auth_error(format!(
                        "genesis approvals: {} of {} required",
                        count.counted.len(),
                        count.threshold
                    )));
                }
            }
            TrustTransitionKind::Rotation => {
                let prev = links.last().expect("chain shape checked above");
                let required = required_rotation_policies(&prev.snapshot, &snapshot)?;
                for (role, policy) in &required {
                    let count = count_trust_rotation_approvals_v2(
                        policy,
                        &prev.digest,
                        &digest,
                        prev.sequence,
                        sequence,
                        snapshot.activation_at,
                        approvals,
                    )
                    .map_err(|e| auth_error(e.to_string()))?;
                    if !count.threshold_met() {
                        return Err(auth_error(format!(
                            "role {}: {} of {} required",
                            role.wire_tag(),
                            count.counted.len(),
                            count.threshold
                        )));
                    }
                }
            }
            TrustTransitionKind::Recovery => {
                let prev = links.last().expect("chain shape checked above");
                let (role, reason) = file
                    .recovery
                    .ok_or_else(|| auth_error("missing recovery role/reason".into()))?;
                for unrelated in TrustRole::ALL {
                    if unrelated != role
                        && project_role_v2(&prev.snapshot, unrelated)
                            != project_role_v2(&snapshot, unrelated)
                    {
                        return Err(auth_error(format!(
                            "recovery for {} modified unrelated role {}",
                            role.wire_tag(),
                            unrelated.wire_tag()
                        )));
                    }
                }
                if let Some(unrelated) = recovery_renewed_unrelated_role(&snapshot, role) {
                    return Err(auth_error(format!(
                        "recovery for {} renewed unrelated role {} through a past window",
                        role.wire_tag(),
                        unrelated.wire_tag()
                    )));
                }
                let pinned = prev
                    .snapshot
                    .recovery_keys
                    .get(&role)
                    .ok_or_else(|| auth_error("predecessor pins no recovery key".into()))?;
                let count = count_trust_recovery_approval_v2(
                    pinned,
                    role,
                    &prev.digest,
                    &digest,
                    prev.sequence,
                    sequence,
                    reason,
                    snapshot.activation_at,
                    approvals,
                )
                .map_err(|e| auth_error(e.to_string()))?;
                if !count.threshold_met() {
                    return Err(auth_error("recovery approval unsatisfied".into()));
                }
            }
        }

        links.push(AcceptedLink {
            candidate_id: row.candidate_id,
            kind: file.kind,
            sequence,
            digest,
            previous_digest: snapshot.previous_snapshot_digest,
            activation_at: snapshot.activation_at,
            snapshot,
            activated: row.activated,
        });
        files.push(file);
    }
    Ok((AcceptedChain { links }, files))
}

/// What [`validate_transition_offline`] established.
#[derive(Debug, Clone)]
pub struct OfflineValidation {
    /// The candidate's recomputed snapshot digest.
    pub digest: [u8; 32],
    /// The policies or recovery key the approvals were counted against.
    pub authorization: serde_json::Value,
    /// The approval counts, as a staged candidate row would record them.
    pub verification: serde_json::Value,
}

/// Run the staging validation ([`stage_candidate`]'s checks) without a
/// database, treating `previous` as the accepted tip. For offline review
/// (`olympus-trust verify`): it proves the file is a valid successor **of
/// the snapshot the caller supplied**, not that that snapshot is this node's
/// accepted tip. Acceptance re-validates against the real chain.
///
/// `previous` is held to the checks the store applies to an accepted link,
/// not to the current lifetime bound: a renewal is how a list longer-lived
/// than a newly lowered bound is replaced, and staging takes it.
pub fn validate_transition_offline(
    previous: Option<&TrustListSnapshotV2>,
    file: &TrustTransitionFileV2,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<OfflineValidation, TrustTransitionError> {
    let tip = match previous {
        None => None,
        Some(snapshot) => {
            snapshot.validate(None)?;
            Some(AcceptedLink {
                candidate_id: Uuid::nil(),
                kind: if snapshot.sequence == 1 {
                    TrustTransitionKind::Genesis
                } else {
                    TrustTransitionKind::Rotation
                },
                sequence: snapshot.sequence,
                digest: snapshot_digest_v2(snapshot),
                previous_digest: snapshot.previous_snapshot_digest,
                activation_at: snapshot.activation_at,
                snapshot: snapshot.clone(),
                activated: false,
            })
        }
    };
    let validated = validate_transition(tip.as_ref(), file, now, config, is_prod)?;
    Ok(OfflineValidation {
        digest: validated.digest,
        authorization: validated.authorization_json,
        verification: validated.verification_json,
    })
}

// ── Staging ───────────────────────────────────────────────────────────────

/// Validate a signed transition file and persist it as one immutable Staged
/// candidate (ADR-0041 §3/§6). Reserves no sequence slot; the advisory tip
/// read here is unlocked because acceptance re-validates under the lock.
pub async fn stage_candidate(
    pool: &PgPool,
    file: &TrustTransitionFileV2,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<StagedCandidate, TrustTransitionError> {
    let chain = load_accepted_chain(pool).await?;
    let validated = validate_successor(&chain, file, now, config, is_prod)?;

    let candidate_id = Uuid::new_v4();
    let snapshot = &file.snapshot;
    let next_sequence = sequence_to_db(snapshot.sequence)?;
    let previous_sequence = match snapshot.sequence {
        1 => None,
        s => Some(sequence_to_db(s - 1)?),
    };
    sqlx::query(
        "INSERT INTO trust_transition_candidates
             (candidate_id, kind, previous_sequence, next_sequence,
              previous_snapshot_digest, next_snapshot_digest,
              snapshot_json, approvals_json, authorization_json, verification_json,
              recovery_role, recovery_reason, activation_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(candidate_id)
    .bind(file.kind.wire_tag())
    .bind(previous_sequence)
    .bind(next_sequence)
    .bind(snapshot.previous_snapshot_digest.as_ref().map(hex_digest))
    .bind(hex_digest(&validated.digest))
    .bind(serde_json::to_value(TrustSnapshotWireV2::from_snapshot(
        snapshot,
    ))?)
    .bind(serde_json::to_value(
        file.approvals
            .iter()
            .map(TrustApprovalWireV2::from_approval)
            .collect::<Vec<_>>(),
    )?)
    .bind(&validated.authorization_json)
    .bind(&validated.verification_json)
    .bind(file.recovery.map(|(role, _)| role.wire_tag()))
    .bind(file.recovery.map(|(_, reason)| reason.wire_tag()))
    .bind(snapshot.activation_at)
    .execute(pool)
    .await?;

    Ok(StagedCandidate {
        candidate_id,
        next_sequence: snapshot.sequence,
        next_snapshot_digest: validated.digest,
    })
}

/// Refuse a candidate whose outcome, `rejected` or `superseded`, is final.
async fn refuse_terminal(
    conn: &mut PgConnection,
    candidate_id: Uuid,
) -> Result<(), TrustTransitionError> {
    let terminal: Option<(String,)> = sqlx::query_as(
        "SELECT event_kind FROM trust_candidate_events
          WHERE candidate_id = $1 AND event_kind IN ('rejected', 'superseded')
          LIMIT 1",
    )
    .bind(candidate_id)
    .fetch_optional(&mut *conn)
    .await?;
    match terminal {
        Some((event_kind,)) => Err(TrustTransitionError::CandidateTerminal {
            candidate_id,
            event_kind,
        }),
        None => Ok(()),
    }
}

/// Read one candidate for an operator to review: its signed file, and the
/// snapshot digest recomputed from it. Refuses a candidate that already has a
/// terminal outcome, as acceptance does. Acceptance checks that and decodes
/// the immutable row again under the lock.
pub async fn load_candidate(
    pool: &PgPool,
    candidate_id: Uuid,
) -> Result<(TrustTransitionFileV2, [u8; 32]), TrustTransitionError> {
    let mut conn = pool.acquire().await?;
    refuse_terminal(&mut conn, candidate_id).await?;
    fetch_candidate(&mut conn, candidate_id).await?.decode()
}

/// A staged candidate that could still be accepted.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OpenCandidate {
    pub candidate_id: Uuid,
    pub next_sequence: i64,
    pub next_snapshot_digest: String,
}

/// Candidates for the next free sequence with no outcome yet, oldest first.
/// The columns are unsigned: this is a list to choose from, and accepting one
/// decodes and verifies its row.
pub async fn open_candidates(pool: &PgPool) -> Result<Vec<OpenCandidate>, TrustTransitionError> {
    Ok(sqlx::query_as(
        "SELECT c.candidate_id, c.next_sequence, c.next_snapshot_digest
           FROM trust_transition_candidates c
          WHERE c.next_sequence >
                (SELECT COALESCE(MAX(a.next_sequence), 0) FROM trust_accepted_transitions a)
            AND NOT EXISTS (SELECT 1 FROM trust_candidate_events e
                             WHERE e.candidate_id = c.candidate_id)
          ORDER BY c.validated_at, c.candidate_id",
    )
    .fetch_all(pool)
    .await?)
}

// ── Acceptance ────────────────────────────────────────────────────────────

/// Open the serialised trust-lifecycle transaction: `READ COMMITTED` pinned
/// (the advisory wait must not snapshot early — H-4's reasoning verbatim),
/// bounded `lock_timeout`, transaction-scoped advisory lock so commit,
/// rollback, cancellation, and process death all release it.
async fn begin_locked(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, TrustTransitionError> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(TRUST_ACCEPT_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Atomically accept a staged candidate (ADR-0041 §6).
///
/// Under the advisory lock, in one transaction: re-decode the immutable
/// candidate (digest recomputation included), re-validate authorization
/// against the chain tip *as of now* — the tip may have advanced past the
/// staging-time tip — then insert the accepted row (acquiring the successor
/// uniqueness constraints) and append the `accepted` event.
///
/// On failure the candidate row is never mutated; the outcome is recorded as
/// an appended terminal event: `superseded` (a competing candidate already
/// owns the slot — the event references the winner) or `rejected` (the
/// re-validation failed — the event carries the typed reason's rendering).
/// The corresponding typed error is returned either way.
pub async fn accept_candidate(
    pool: &PgPool,
    candidate_id: Uuid,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<AcceptedLink, TrustTransitionError> {
    let mut tx = begin_locked(pool).await?;

    let row = fetch_candidate(&mut tx, candidate_id).await?;
    let (file, digest) = row.decode()?;

    // A rejected/superseded event is terminal for the candidate (ADR-0041
    // §6). Whatever failed is recorded immutably; a retry means staging a
    // fresh candidate, so the event history reads as one attempt per row.
    if let Err(terminal) = refuse_terminal(&mut tx, candidate_id).await {
        tx.rollback().await?;
        return Err(terminal);
    }

    // Slot ownership next: a candidate whose successor slot is already
    // owned is superseded regardless of how its own validation would fare.
    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT candidate_id FROM trust_accepted_transitions WHERE next_sequence = $1",
    )
    .bind(row.next_sequence)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((winner,)) = existing {
        if winner == candidate_id {
            tx.rollback().await?;
            return Err(TrustTransitionError::CandidateAlreadyAccepted { candidate_id });
        }
        let sequence = file.snapshot.sequence;
        append_event(
            &mut tx,
            candidate_id,
            "superseded",
            Some("successor slot already owned by an accepted candidate"),
            Some(winner),
        )
        .await?;
        tx.commit().await?;
        return Err(TrustTransitionError::SupersededByAcceptedWinner { winner, sequence });
    }

    let chain = load_accepted_chain_conn(&mut tx).await?;
    let validated = validate_successor(&chain, &file, now, config, is_prod);
    match validated {
        Err(error) => {
            // Record the rejection against the immutable candidate, keep the
            // candidate itself untouched, and surface the typed error.
            append_event(
                &mut tx,
                candidate_id,
                "rejected",
                Some(&error.to_string()),
                None,
            )
            .await?;
            tx.commit().await?;
            Err(error)
        }
        Ok(validated) => {
            debug_assert_eq!(validated.digest, digest);
            let snapshot = &file.snapshot;
            sqlx::query(
                "INSERT INTO trust_accepted_transitions
                     (accepted_id, candidate_id, next_sequence, next_snapshot_digest,
                      previous_snapshot_digest, activation_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(Uuid::new_v4())
            .bind(candidate_id)
            .bind(sequence_to_db(snapshot.sequence)?)
            .bind(hex_digest(&digest))
            .bind(snapshot.previous_snapshot_digest.as_ref().map(hex_digest))
            .bind(snapshot.activation_at)
            .execute(&mut *tx)
            .await?;
            append_event(&mut tx, candidate_id, "accepted", None, None).await?;
            tx.commit().await?;
            Ok(AcceptedLink {
                candidate_id,
                kind: file.kind,
                sequence: snapshot.sequence,
                digest,
                previous_digest: snapshot.previous_snapshot_digest,
                activation_at: snapshot.activation_at,
                snapshot: snapshot.clone(),
                activated: false,
            })
        }
    }
}

// ── Activation ────────────────────────────────────────────────────────────

/// Whether the next link in line may activate at `now`: ADR-0041 §3
/// preconditions 5 (the signed `activation_at` has been reached) and 6 (its
/// freshness, coverage and production-profile checks still pass; coverage is
/// part of `validate`, re-run with the current lifetime bound). Every error is
/// a fact about this link alone, not about the chain. Shared by
/// [`activate_transition`] and [`super::reconcile::forecast_startup`].
pub(crate) fn check_activation_due(
    link: &AcceptedLink,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<(), TrustTransitionError> {
    if now < link.activation_at {
        return Err(TrustTransitionError::ActivationTimeNotReached {
            activation_at: link.activation_at,
            now,
        });
    }
    if let Some(violation) = snapshot_freshness_violation(&link.snapshot, now, config) {
        return Err(violation.into());
    }
    link.snapshot.validate(config.max_lifetime.seconds())?;
    if is_prod {
        if let Some(role) = local_only_active_role(&link.snapshot) {
            return Err(TrustTransitionError::LocalOnlyPolicyInProduction { role });
        }
    }
    Ok(())
}

/// Activate an accepted transition by appending its `activated` event, only
/// when ADR-0041 §3's six preconditions hold at `now`:
///
/// 1. its predecessor is the current Active snapshot (genesis: nothing is
///    Active yet);
/// 2. its sequence is exactly predecessor + 1;
/// 3. its `previous_snapshot_digest` matches the predecessor digest;
/// 4. its signed `activation_at` is `>=` the predecessor's;
/// 5. the decision-time clock has reached the signed `activation_at`;
/// 6. freshness, coverage, and authorization checks still pass.
///
/// 2–4 and the authorization half of 6 are enforced by
/// [`load_accepted_chain`]'s integrity re-verification (a chain violating
/// them refuses to load at all); 1, 5, and the freshness/coverage half of 6
/// are evaluated here against `now`. Runs under the same advisory lock as
/// acceptance so activation is one atomic state change.
pub async fn activate_transition(
    pool: &PgPool,
    candidate_id: Uuid,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<(), TrustTransitionError> {
    let mut tx = begin_locked(pool).await?;
    let chain = load_accepted_chain_conn(&mut tx).await?;
    let index = chain
        .links
        .iter()
        .position(|link| link.candidate_id == candidate_id)
        .ok_or(TrustTransitionError::NotAccepted { candidate_id })?;
    let link = &chain.links[index];
    if link.activated {
        tx.rollback().await?;
        return Err(TrustTransitionError::AlreadyActivated { candidate_id });
    }
    // Precondition 1. The loader guarantees the activated links form a
    // prefix, so "predecessor is the current Active snapshot" is exactly
    // "this link is the first non-activated link".
    if index != chain.active_len() {
        let predecessor_sequence = chain.links[index - 1].sequence;
        tx.rollback().await?;
        return Err(TrustTransitionError::PredecessorNotActive {
            predecessor_sequence,
        });
    }
    // Preconditions 5 and 6 (authorization was re-verified by the loader).
    if let Err(refusal) = check_activation_due(link, now, config, is_prod) {
        tx.rollback().await?;
        return Err(refusal);
    }

    append_event(&mut tx, candidate_id, "activated", None, None).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests;
