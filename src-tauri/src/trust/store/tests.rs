// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::trust::config::FreshnessLimit;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::trust_approval::{sign_trust_approval_v2, TrustApprovalKind};
use olympus_crypto::trust_list::{
    genesis_approval_message_v2, trust_recovery_message_v2, trust_rotation_message_v2,
    GenesisApprovalPolicy, RecoveryReason, TrustedIssuerEntry, TRUST_PQ_PUBLIC_KEY_LEN,
    TRUST_SNAPSHOT_FORMAT_VERSION_V2,
};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

/// Deterministic SLH-DSA-SHA2-256s key for a test seed. Key generation is
/// slow, so each seed's key is built once per test binary.
fn signing_key(seed: &[u8; 32]) -> Arc<SlhDsaSigningKey> {
    static KEYS: OnceLock<Mutex<HashMap<[u8; 32], Arc<SlhDsaSigningKey>>>> = OnceLock::new();
    let mut keys = KEYS
        .get_or_init(Default::default)
        .lock()
        .expect("key cache");
    keys.entry(*seed)
        .or_insert_with(|| {
            let mut prf = *seed;
            prf[0] ^= 0xA5;
            let mut pk_seed = *seed;
            pk_seed[0] ^= 0x5A;
            Arc::new(SlhDsaSigningKey::from_seeds(seed, &prf, &pk_seed))
        })
        .clone()
}

fn trust_key_for(seed: &[u8; 32]) -> PqPubKey {
    let pk: [u8; TRUST_PQ_PUBLIC_KEY_LEN] = signing_key(seed)
        .public_key_bytes()
        .try_into()
        .expect("64-byte public key");
    PqPubKey::slh_dsa_sha2_256s(pk)
}

fn sorted_keys(seeds: &[[u8; 32]]) -> Vec<PqPubKey> {
    let mut keys: Vec<_> = seeds.iter().map(trust_key_for).collect();
    keys.sort_unstable();
    keys
}

fn approve(seed: &[u8; 32], kind: TrustApprovalKind, message: &[u8; 32]) -> TrustApprovalV2 {
    sign_trust_approval_v2(&signing_key(seed), kind, message, &[0x42; 32]).expect("sign")
}

#[allow(clippy::too_many_arguments)]
fn approve_recovery(
    seed: &[u8; 32],
    role: TrustRole,
    prev: &[u8; 32],
    next: &[u8; 32],
    prev_seq: u64,
    next_seq: u64,
    reason: RecoveryReason,
    activation_at: i64,
) -> TrustApprovalV2 {
    let message =
        trust_recovery_message_v2(role, prev, next, prev_seq, next_seq, reason, activation_at);
    approve(seed, TrustApprovalKind::Recovery, &message)
}

fn approve_rotation(
    seed: &[u8; 32],
    prev: &[u8; 32],
    next: &[u8; 32],
    prev_seq: u64,
    next_seq: u64,
    activation_at: i64,
) -> TrustApprovalV2 {
    let message = trust_rotation_message_v2(prev, next, prev_seq, next_seq, activation_at);
    approve(seed, TrustApprovalKind::Rotation, &message)
}

const ROT1: [u8; 32] = [10u8; 32];
const ROT2: [u8; 32] = [11u8; 32];
const RECOVERY: [u8; 32] = [200u8; 32];
const GEN1: [u8; 32] = [20u8; 32];
const GEN2: [u8; 32] = [21u8; 32];

fn base_snapshot(sequence: u64, previous: Option<[u8; 32]>) -> TrustListSnapshotV2 {
    let role = TrustRole::CredentialAuthority;
    let issued_at = 1_700_000_000 + (sequence as i64 - 1) * 1_000;
    TrustListSnapshotV2 {
        format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
        sequence,
        issued_at,
        expires_at: issued_at + 90_000,
        activation_at: issued_at + 500,
        previous_snapshot_digest: previous,
        active_roles: BTreeSet::from([role]),
        entries: vec![TrustedIssuerEntry {
            pubkey: trust_key_for(&[1u8; 32]),
            roles: BTreeSet::from([role]),
            valid_from: issued_at + 100,
            valid_until: issued_at + 80_000,
        }],
        rotation_policies: BTreeMap::from([(
            role,
            RotationPolicy {
                profile: RotationPolicyProfile::Production,
                signers: sorted_keys(&[ROT1, ROT2]),
                threshold: 2,
            },
        )]),
        recovery_keys: BTreeMap::from([(role, trust_key_for(&RECOVERY))]),
    }
}

fn genesis_policy() -> GenesisApprovalPolicy<PqPubKey> {
    GenesisApprovalPolicy {
        profile: RotationPolicyProfile::Production,
        signers: sorted_keys(&[GEN1, GEN2]),
        threshold: 2,
    }
}

/// The signed genesis file. Signing is slow, so it is built once.
fn genesis_file() -> TrustTransitionFileV2 {
    static FILE: OnceLock<TrustTransitionFileV2> = OnceLock::new();
    FILE.get_or_init(|| {
        let snapshot = base_snapshot(1, None);
        let policy = genesis_policy();
        let message = genesis_approval_message_v2(&snapshot, &policy);
        let approvals = [GEN1, GEN2]
            .iter()
            .map(|key| approve(key, TrustApprovalKind::Genesis, &message))
            .collect();
        TrustTransitionFileV2 {
            kind: TrustTransitionKind::Genesis,
            snapshot,
            approvals,
            recovery: None,
            genesis_approval_policy: Some(policy),
        }
    })
    .clone()
}

fn genesis_link() -> AcceptedLink {
    let file = genesis_file();
    let digest = snapshot_digest_v2(&file.snapshot);
    AcceptedLink {
        candidate_id: Uuid::new_v4(),
        kind: TrustTransitionKind::Genesis,
        sequence: 1,
        digest,
        previous_digest: None,
        activation_at: file.snapshot.activation_at,
        snapshot: file.snapshot,
        activated: true,
    }
}

fn rotation_file_on(
    tip: &AcceptedLink,
    mutate: impl FnOnce(&mut TrustListSnapshotV2),
) -> TrustTransitionFileV2 {
    let mut snapshot = base_snapshot(tip.sequence + 1, Some(tip.digest));
    mutate(&mut snapshot);
    let digest = snapshot_digest_v2(&snapshot);
    let approvals = [ROT1, ROT2]
        .iter()
        .map(|key| {
            approve_rotation(
                key,
                &tip.digest,
                &digest,
                tip.sequence,
                snapshot.sequence,
                snapshot.activation_at,
            )
        })
        .collect();
    TrustTransitionFileV2 {
        kind: TrustTransitionKind::Rotation,
        snapshot,
        approvals,
        recovery: None,
        genesis_approval_policy: None,
    }
}

/// Build a role-scoped recovery transition file on `tip`, signed by
/// `signer` under the recovery domain (`OLY:TRUST:RECOVER:V2`). Only the
/// recovering role's rotation policy is changed (fresh signers), so the
/// ADR-0041 §7 scope check on every other role's projection passes
/// trivially — `base_snapshot` has exactly one active role.
fn recovery_file_on(
    tip: &AcceptedLink,
    role: TrustRole,
    reason: RecoveryReason,
    signer: &[u8; 32],
) -> TrustTransitionFileV2 {
    recovery_file_with(tip, role, reason, signer, |_| {})
}

/// [`recovery_file_on`], with `mutate` applied to the snapshot before it is
/// signed.
fn recovery_file_with(
    tip: &AcceptedLink,
    role: TrustRole,
    reason: RecoveryReason,
    signer: &[u8; 32],
    mutate: impl FnOnce(&mut TrustListSnapshotV2),
) -> TrustTransitionFileV2 {
    let mut snapshot = tip.snapshot.clone();
    snapshot.sequence = tip.sequence + 1;
    snapshot.previous_snapshot_digest = Some(tip.digest);
    snapshot.activation_at = tip.activation_at + 100;
    snapshot.rotation_policies.insert(
        role,
        RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: sorted_keys(&[[50u8; 32], [51u8; 32]]),
            threshold: 2,
        },
    );
    mutate(&mut snapshot);
    let digest = snapshot_digest_v2(&snapshot);
    let approval = approve_recovery(
        signer,
        role,
        &tip.digest,
        &digest,
        tip.sequence,
        snapshot.sequence,
        reason,
        snapshot.activation_at,
    );
    TrustTransitionFileV2 {
        kind: TrustTransitionKind::Recovery,
        snapshot,
        approvals: vec![approval],
        recovery: Some((role, reason)),
        genesis_approval_policy: None,
    }
}

fn dev_config() -> TrustFreshnessConfig {
    TrustFreshnessConfig {
        max_age: FreshnessLimit::Unset,
        max_lifetime: FreshnessLimit::Unset,
    }
}

/// Late enough that both a sequence-1 snapshot (issued 1_700_000_000)
/// and a sequence-2 snapshot (issued 1_700_001_000, per `base_snapshot`)
/// are within their freshness windows.
const NOW: i64 = 1_700_002_000;

#[test]
fn genesis_validates_and_pins_its_policy() {
    let validated =
        validate_transition(None, &genesis_file(), NOW, &dev_config(), false).expect("valid");
    assert_eq!(
        hex::encode(validated.digest),
        hex::encode(snapshot_digest_v2(&genesis_file().snapshot))
    );
    assert!(validated.authorization_json["genesis_approval_policy"].is_object());
}

#[test]
fn genesis_on_an_existing_chain_is_rejected_as_genesis_already_exists() {
    let tip = genesis_link();
    let result = validate_transition(Some(&tip), &genesis_file(), NOW, &dev_config(), false);
    assert!(matches!(
        result,
        Err(TrustTransitionError::GenesisAlreadyExists {
            accepted_sequence: 1
        })
    ));
}

#[test]
fn genesis_without_enough_approvals_is_rejected_with_the_counts() {
    let mut file = genesis_file();
    file.approvals.truncate(1);
    let result = validate_transition(None, &file, NOW, &dev_config(), false);
    assert!(matches!(
        result,
        Err(TrustTransitionError::InsufficientGenesisApprovals {
            valid: 1,
            required: 2
        })
    ));
}

#[test]
fn candidate_policy_cannot_self_authorize() {
    // The candidate installs its OWN 1-of-1 policy under an attacker key
    // and is signed only by that key. Authorization must be evaluated
    // under the PRIOR snapshot's 2-of-2 (ADR-0041 §2), so this fails on
    // insufficient approvals for the affected role — the candidate's own
    // policy is never consulted.
    let tip = genesis_link();
    let attacker = [66u8; 32];
    let mut snapshot = base_snapshot(2, Some(tip.digest));
    snapshot.rotation_policies.insert(
        TrustRole::CredentialAuthority,
        RotationPolicy {
            profile: RotationPolicyProfile::LocalOnly,
            signers: vec![trust_key_for(&attacker)],
            threshold: 1,
        },
    );
    let digest = snapshot_digest_v2(&snapshot);
    let approvals = vec![approve_rotation(
        &attacker,
        &tip.digest,
        &digest,
        1,
        2,
        snapshot.activation_at,
    )];
    let file = TrustTransitionFileV2 {
        kind: TrustTransitionKind::Rotation,
        snapshot,
        approvals,
        recovery: None,
        genesis_approval_policy: None,
    };
    let result = validate_transition(Some(&tip), &file, NOW, &dev_config(), false);
    assert!(matches!(
        result,
        Err(TrustTransitionError::InsufficientRoleApprovals {
            role: "credential_authority",
            valid: 0,
            required: 2
        })
    ));
}

#[test]
fn successor_shape_rejections_are_typed() {
    let tip = genesis_link();

    // Rollback (sequence 1 against accepted 1 with different content).
    let mut rollback = rotation_file_on(&tip, |_| {});
    rollback.snapshot.sequence = 1;
    rollback.snapshot.previous_snapshot_digest = None;
    rollback.snapshot.issued_at += 1; // different content at the accepted sequence
    assert!(matches!(
        validate_transition(Some(&tip), &rollback, NOW, &dev_config(), false),
        Err(TrustTransitionError::SameSequenceEquivocation { sequence: 1 })
    ));

    // True rollback: a candidate whose sequence is strictly behind the
    // accepted tip. Build a sequence-2 tip so sequence 1 is "older".
    let seq2_tip = {
        let file = rotation_file_on(&tip, |_| {});
        AcceptedLink {
            candidate_id: Uuid::new_v4(),
            kind: TrustTransitionKind::Rotation,
            sequence: 2,
            digest: snapshot_digest_v2(&file.snapshot),
            previous_digest: Some(tip.digest),
            activation_at: file.snapshot.activation_at,
            snapshot: file.snapshot,
            activated: true,
        }
    };
    let old = genesis_file(); // sequence 1 against an accepted tip at 2
    let mut old_rotation = rotation_file_on(&tip, |_| {});
    old_rotation.snapshot = old.snapshot;
    old_rotation.kind = TrustTransitionKind::Rotation;
    assert!(matches!(
        validate_transition(Some(&seq2_tip), &old_rotation, NOW, &dev_config(), false),
        Err(TrustTransitionError::RollbackToOlderSequence {
            candidate: 1,
            accepted: 2
        })
    ));

    // Skipped sequence.
    let mut skipped = rotation_file_on(&tip, |_| {});
    skipped.snapshot.sequence = 3;
    assert!(matches!(
        validate_transition(Some(&tip), &skipped, NOW, &dev_config(), false),
        Err(TrustTransitionError::SkippedSequence {
            candidate: 3,
            accepted: 1
        })
    ));

    // Wrong predecessor digest.
    let mut wrong_pred = rotation_file_on(&tip, |_| {});
    wrong_pred.snapshot.previous_snapshot_digest = Some([9u8; 32]);
    assert!(matches!(
        validate_transition(Some(&tip), &wrong_pred, NOW, &dev_config(), false),
        Err(TrustTransitionError::WrongPredecessorDigest { .. })
    ));

    // Decreasing signed activation_at.
    let decreasing = rotation_file_on(&tip, |s| {
        s.issued_at = tip.snapshot.issued_at - 10_000;
        s.activation_at = tip.activation_at - 1;
        s.expires_at = tip.snapshot.expires_at;
        // keep issuer windows inside the shifted envelope
        s.entries[0].valid_from = s.issued_at + 1;
        s.entries[0].valid_until = s.expires_at - 1;
    });
    assert!(matches!(
        validate_transition(Some(&tip), &decreasing, NOW, &dev_config(), false),
        Err(TrustTransitionError::DecreasingActivationTime { .. })
    ));
}

#[test]
fn rotation_without_an_accepted_genesis_is_rejected() {
    let tip = genesis_link();
    let file = rotation_file_on(&tip, |_| {});
    assert!(matches!(
        validate_transition(None, &file, NOW, &dev_config(), false),
        Err(TrustTransitionError::NoAcceptedGenesis)
    ));
}

#[test]
fn expired_and_future_dated_snapshots_are_rejected() {
    let file = genesis_file();
    let expired_now = file.snapshot.expires_at;
    assert!(matches!(
        validate_transition(None, &file, expired_now, &dev_config(), false),
        Err(TrustTransitionError::SnapshotNotFresh(
            FreshnessViolation::Expired { .. }
        ))
    ));
    let long_before = file.snapshot.issued_at - 10_000;
    assert!(matches!(
        validate_transition(None, &file, long_before, &dev_config(), false),
        Err(TrustTransitionError::SnapshotNotFresh(
            FreshnessViolation::FutureDated { .. }
        ))
    ));
}

#[test]
fn production_rejects_local_only_policies() {
    // Active role under a local_only rotation policy.
    let mut file = genesis_file();
    file.snapshot
        .rotation_policies
        .get_mut(&TrustRole::CredentialAuthority)
        .unwrap()
        .profile = RotationPolicyProfile::LocalOnly;
    // (Re-signing is unnecessary: the profile check fires before
    // signature verification.)
    assert!(matches!(
        validate_transition(None, &file, NOW, &dev_config(), true),
        Err(TrustTransitionError::LocalOnlyPolicyInProduction {
            role: "credential_authority"
        })
    ));
    // ...but the same snapshot is fine in dev IF correctly signed — here
    // signatures no longer match the mutated body, so assert only that
    // the production gate is what fired above, not signature validity.

    // local_only genesis approval policy.
    let mut file = genesis_file();
    file.genesis_approval_policy.as_mut().unwrap().profile = RotationPolicyProfile::LocalOnly;
    assert!(matches!(
        validate_transition(None, &file, NOW, &dev_config(), true),
        Err(TrustTransitionError::LocalOnlyGenesisPolicyInProduction)
    ));
}

#[test]
fn recovery_scope_violation_is_detected_before_signature_checking() {
    // Build a 2-role genesis so a recovery for one role can illegally
    // touch the other.
    let extra_role = TrustRole::CheckpointAuthority;
    let mut genesis = base_snapshot(1, None);
    genesis.active_roles.insert(extra_role);
    genesis.entries.push(TrustedIssuerEntry {
        pubkey: trust_key_for(&[2u8; 32]),
        roles: BTreeSet::from([extra_role]),
        valid_from: genesis.issued_at + 100,
        valid_until: genesis.issued_at + 80_000,
    });
    genesis.rotation_policies.insert(
        extra_role,
        RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: sorted_keys(&[[30u8; 32], [31u8; 32]]),
            threshold: 2,
        },
    );
    genesis
        .recovery_keys
        .insert(extra_role, trust_key_for(&[201u8; 32]));
    let tip = AcceptedLink {
        candidate_id: Uuid::new_v4(),
        kind: TrustTransitionKind::Genesis,
        sequence: 1,
        digest: snapshot_digest_v2(&genesis),
        previous_digest: None,
        activation_at: genesis.activation_at,
        snapshot: genesis.clone(),
        activated: true,
    };

    // Recovery for CredentialAuthority that ALSO swaps the checkpoint
    // role's recovery key — an unrelated-projection change.
    let mut recovery_snapshot = genesis.clone();
    recovery_snapshot.sequence = 2;
    recovery_snapshot.previous_snapshot_digest = Some(tip.digest);
    recovery_snapshot.rotation_policies.insert(
        TrustRole::CredentialAuthority,
        RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: sorted_keys(&[[40u8; 32], [41u8; 32]]),
            threshold: 2,
        },
    );
    recovery_snapshot
        .recovery_keys
        .insert(extra_role, trust_key_for(&[99u8; 32]));
    let file = TrustTransitionFileV2 {
        kind: TrustTransitionKind::Recovery,
        snapshot: recovery_snapshot,
        approvals: Vec::new(),
        recovery: Some((
            TrustRole::CredentialAuthority,
            RecoveryReason::QuorumCompromise,
        )),
        genesis_approval_policy: None,
    };
    assert!(matches!(
        validate_transition(Some(&tip), &file, NOW, &dev_config(), false),
        Err(TrustTransitionError::RecoveryScopeViolation {
            recovering: "credential_authority",
            modified: "checkpoint_authority"
        })
    ));
}

// ── tsc-2: the pinned-recovery-key signature gate must be provably
// enforced in both directions — a regression that inverts or deletes it
// (store.rs's `!status.satisfied` check in the Recovery arm) would leave
// every OTHER trust test green, since none of them exercises this path.

#[test]
fn recovery_signed_by_the_pinned_key_is_accepted() {
    let tip = genesis_link();
    let file = recovery_file_on(
        &tip,
        TrustRole::CredentialAuthority,
        RecoveryReason::QuorumCompromise,
        &RECOVERY,
    );
    let validated = validate_transition(Some(&tip), &file, NOW, &dev_config(), false)
        .expect("pinned-key recovery must be accepted");
    assert_eq!(
        hex::encode(validated.digest),
        hex::encode(snapshot_digest_v2(&file.snapshot))
    );
    assert_eq!(
        validated.authorization_json["recovery_role"],
        "credential_authority"
    );
}

#[test]
fn recovery_signed_by_the_routine_rotation_quorum_is_rejected() {
    // ROT1/ROT2 are the role's ordinary 2-of-2 rotation signers, not the
    // pinned recovery key. Security invariant 12 (ADR-0041 §7): a quorum
    // of routine signers must never substitute for offline recovery.
    let tip = genesis_link();
    let mut file = recovery_file_on(
        &tip,
        TrustRole::CredentialAuthority,
        RecoveryReason::QuorumCompromise,
        &RECOVERY,
    );
    file.approvals = [ROT1, ROT2]
        .iter()
        .map(|key| {
            approve_recovery(
                key,
                TrustRole::CredentialAuthority,
                &tip.digest,
                &snapshot_digest_v2(&file.snapshot),
                tip.sequence,
                file.snapshot.sequence,
                RecoveryReason::QuorumCompromise,
                file.snapshot.activation_at,
            )
        })
        .collect();
    assert!(matches!(
        validate_transition(Some(&tip), &file, NOW, &dev_config(), false),
        Err(TrustTransitionError::InsufficientRecoveryApproval {
            role: "credential_authority"
        })
    ));
}

#[test]
fn recovery_for_a_role_with_no_pinned_recovery_key_is_rejected() {
    // `TrustListSnapshotV2::validate` unconditionally requires every
    // *active* role to carry a recovery key (crypto's
    // `RoleMissingRecoveryKey`), so a role that could reach this store-level
    // `RecoveryKeyNotPinned` check must be one that was never configured on
    // the tip snapshot at all — not merely stripped of its key. `base_snapshot`
    // only defines `CredentialAuthority`; recovering the never-configured
    // `CheckpointAuthority` hits `tip.snapshot.recovery_keys.get(&role) ==
    // None` the moment it's consulted, before any signature is checked.
    let tip = genesis_link();
    let role = TrustRole::CheckpointAuthority;
    let mut snapshot = tip.snapshot.clone();
    snapshot.sequence = tip.sequence + 1;
    snapshot.previous_snapshot_digest = Some(tip.digest);
    snapshot.activation_at = tip.activation_at + 100;
    let file = TrustTransitionFileV2 {
        kind: TrustTransitionKind::Recovery,
        snapshot,
        approvals: Vec::new(),
        recovery: Some((role, RecoveryReason::QuorumCompromise)),
        genesis_approval_policy: None,
    };
    let result = validate_transition(Some(&tip), &file, NOW, &dev_config(), false);
    let debug = result.as_ref().map(|_| ()).map_err(ToString::to_string);
    assert!(
        matches!(
            result,
            Err(TrustTransitionError::RecoveryKeyNotPinned {
                role: "checkpoint_authority"
            })
        ),
        "{debug:?}"
    );
}

#[test]
fn envelope_only_rotation_requires_every_prior_active_policy() {
    // A rotation that only extends expiry affects no role projection.
    // The resolved rule (module docs): it still requires every prior
    // active role's policy — unsigned freshness resets are not a thing.
    let tip = genesis_link();
    let mut file = rotation_file_on(&tip, |s| {
        // Same projections as the predecessor: copy issuer windows,
        // policies, recovery keys from the tip snapshot verbatim.
        s.entries = tip.snapshot.entries.clone();
        s.rotation_policies = tip.snapshot.rotation_policies.clone();
        s.recovery_keys = tip.snapshot.recovery_keys.clone();
        s.issued_at = tip.snapshot.issued_at;
        s.expires_at = tip.snapshot.expires_at + 10_000;
        s.activation_at = tip.snapshot.activation_at + 1_000;
    });
    assert!(
        validate_transition(Some(&tip), &file, NOW, &dev_config(), false).is_ok(),
        "fully quorum-signed envelope-only rotation must pass"
    );

    // With zero approvals it must fail on the credential role's policy —
    // not pass vacuously.
    file.approvals.clear();
    assert!(matches!(
        validate_transition(Some(&tip), &file, NOW, &dev_config(), false),
        Err(TrustTransitionError::InsufficientRoleApprovals {
            role: "credential_authority",
            valid: 0,
            required: 2
        })
    ));
}

#[test]
fn a_renewal_keeps_past_windows_but_cannot_back_date_a_key() {
    // ADR-0041 Amendment 2: the genesis key's window opened before the
    // renewal was issued. Keeping it is what lets that key's old artifacts
    // verify under the renewal.
    let tip = genesis_link();
    let kept = rotation_file_on(&tip, |s| {
        s.entries = tip.snapshot.entries.clone();
        assert!(s.entries[0].valid_from < s.issued_at);
    });
    assert!(
        validate_transition(Some(&tip), &kept, NOW, &dev_config(), false).is_ok(),
        "a renewal carrying the predecessor's window forward must pass"
    );

    // The same past window under a key the genesis never listed would let
    // that key vouch for history it did not sign: refused, by name, even
    // with the full rotation quorum.
    let back_dated = rotation_file_on(&tip, |s| {
        s.entries = tip.snapshot.entries.clone();
        s.entries[0].pubkey = trust_key_for(&[2u8; 32]);
    });
    assert!(matches!(
        validate_transition(Some(&tip), &back_dated, NOW, &dev_config(), false),
        Err(TrustTransitionError::HistoryNotCarriedForward(_))
    ));
}

#[test]
fn a_recovery_may_renew_only_the_role_it_recovers() {
    let role = TrustRole::CredentialAuthority;
    // Re-issue 200 s later: the genesis entry's window (opened at
    // issued_at + 100) now reaches back before the recovery's issuance.
    let reissue = |s: &mut TrustListSnapshotV2| s.issued_at += 200;

    // Recovering the only active role may keep that role's past window.
    let tip = genesis_link();
    let own = recovery_file_with(
        &tip,
        role,
        RecoveryReason::QuorumCompromise,
        &RECOVERY,
        reissue,
    );
    assert!(own.snapshot.entries[0].valid_from < own.snapshot.issued_at);
    assert!(
        validate_transition(Some(&tip), &own, NOW, &dev_config(), false).is_ok(),
        "the recovered role's own history may carry forward"
    );

    // With a second active role on the same key, the same re-issue would
    // renew revocation_authority on credential_authority's recovery key.
    let mut two_roles = tip.snapshot.clone();
    let other = TrustRole::RevocationAuthority;
    two_roles.entries[0].roles.insert(other);
    two_roles.active_roles.insert(other);
    let policy = two_roles.rotation_policies[&role].clone();
    two_roles.rotation_policies.insert(other, policy);
    two_roles
        .recovery_keys
        .insert(other, trust_key_for(&[201u8; 32]));
    two_roles
        .validate(None)
        .expect("two-role tip is well formed");
    let two_tip = AcceptedLink {
        digest: snapshot_digest_v2(&two_roles),
        snapshot: two_roles,
        ..genesis_link()
    };
    let renews_other = recovery_file_with(
        &two_tip,
        role,
        RecoveryReason::QuorumCompromise,
        &RECOVERY,
        reissue,
    );
    assert!(matches!(
        validate_transition(Some(&two_tip), &renews_other, NOW, &dev_config(), false),
        Err(TrustTransitionError::RecoveryRenewsUnrelatedRole {
            recovering: "credential_authority",
            unrelated: "revocation_authority",
        })
    ));

    // Without the re-issue, nothing reaches back, so it is not refused for that.
    let same_issue = recovery_file_on(&two_tip, role, RecoveryReason::QuorumCompromise, &RECOVERY);
    assert!(
        !matches!(
            validate_transition(Some(&two_tip), &same_issue, NOW, &dev_config(), false),
            Err(TrustTransitionError::RecoveryRenewsUnrelatedRole { .. })
        ),
        "a recovery that renews nothing is not refused for renewing"
    );
}

// ── Stored rows: format 2 only (ADR-0041 amendment 1, A1.7) ─────────────

fn candidate_row(file: &TrustTransitionFileV2, snapshot_json: serde_json::Value) -> CandidateRow {
    CandidateRow {
        candidate_id: Uuid::new_v4(),
        kind: file.kind.wire_tag().to_owned(),
        next_sequence: i64::try_from(file.snapshot.sequence).expect("small"),
        next_snapshot_digest: hex::encode(snapshot_digest_v2(&file.snapshot)),
        snapshot_json,
        approvals_json: serde_json::to_value(
            file.approvals
                .iter()
                .map(TrustApprovalWireV2::from_approval)
                .collect::<Vec<_>>(),
        )
        .expect("json"),
        authorization_json: serde_json::json!({
            "genesis_approval_policy": ThresholdPolicyWireV2::from_genesis_policy(
                file.genesis_approval_policy.as_ref().expect("genesis policy"),
            ),
        }),
        recovery_role: None,
        recovery_reason: None,
    }
}

#[test]
fn a_stored_format_2_row_decodes_to_the_signed_file() {
    let file = genesis_file();
    let snapshot_json =
        serde_json::to_value(TrustSnapshotWireV2::from_snapshot(&file.snapshot)).expect("json");
    let (decoded, digest) = candidate_row(&file, snapshot_json)
        .decode()
        .expect("decode");
    assert_eq!(decoded, file);
    assert_eq!(digest, snapshot_digest_v2(&file.snapshot));
}

#[test]
fn a_stored_format_1_row_is_refused_by_name() {
    let file = genesis_file();
    let mut snapshot_json =
        serde_json::to_value(TrustSnapshotWireV2::from_snapshot(&file.snapshot)).expect("json");
    snapshot_json["format_version"] = serde_json::json!(1);
    let row = candidate_row(&file, snapshot_json);
    let candidate_id = row.candidate_id;
    assert!(matches!(
        row.decode(),
        Err(TrustTransitionError::LegacyFormatV1 { candidate_id: id }) if id == candidate_id
    ));
}

#[test]
fn verification_records_name_the_counted_keys() {
    let validated =
        validate_transition(None, &genesis_file(), NOW, &dev_config(), false).expect("valid");
    let genesis = &validated.verification_json["genesis"];
    assert_eq!(genesis["valid_signatures"], 2);
    assert_eq!(genesis["satisfied"], true);
    let ids: Vec<PqPubKeyWire> =
        serde_json::from_value(genesis["valid_signer_ids"].clone()).expect("ids");
    let want: Vec<PqPubKeyWire> = sorted_keys(&[GEN1, GEN2])
        .iter()
        .map(PqPubKeyWire::from_key)
        .collect();
    assert_eq!(ids, want);
}
