// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! SLH-DSA trust-list approvals (ADR-0041 amendment 1, A1.3 and A2).
//!
//! A genesis, rotation or recovery approval is one SLH-DSA-SHA2-256s
//! signature, in pure mode, over the 32-byte approval message of
//! [`crate::trust_list`]. The message's domain is also the FIPS 205 context:
//!
//! ```text
//! genesis   slh_sign(sk, genesis_approval_message_v2(..), "OLY:TRUST:GENESIS:V2")
//! rotation  slh_sign(sk, trust_rotation_message_v2(..),   "OLY:TRUST:ROTATE:V2")
//! recovery  slh_sign(sk, trust_recovery_message_v2(..),   "OLY:TRUST:RECOVER:V2")
//! ```
//!
//! Nothing is reduced into a field element. An approval signed under another
//! kind's context, or over another transition's message, counts zero.
//!
//! Counting follows the shared quorum rules (ADR-0041 §5): at most one
//! approval per policy signer counts, approvals from keys outside the policy
//! are ignored, and the threshold must be met. Each policy signer gets one
//! attempt: a second approval naming the same signer is never verified, even
//! if the first was invalid. That bounds the verification work by the policy
//! size, since each SLH-DSA verification is costly. A recovery approval is
//! one signature under the role's pinned recovery key, so its threshold is 1
//! by construction and no policy can widen it.
//!
//! The verifier supplies the policy and recovery key from the previously
//! accepted snapshot, never from values carried beside the approvals.

use crate::signature_envelope::{
    SlhDsaSigningError, SlhDsaSigningKey, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use crate::trust_list::{
    genesis_approval_message_v2, trust_recovery_message_v2, trust_rotation_message_v2,
    GenesisApprovalPolicy, PqKeyError, PqPubKey, RecoveryReason, RotationPolicy, TrustApprovalV2,
    TrustListError, TrustListSnapshotV2, TrustRole, TRUST_GENESIS_V2_PREFIX,
    TRUST_RECOVER_V2_PREFIX, TRUST_ROTATE_V2_PREFIX,
};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

// Storage checks signature lengths with the dependency-free constant.
const _: () = assert!(crate::trust_list::TRUST_PQ_SIGNATURE_LEN == SLH_DSA_SHA2_256S_SIGNATURE_LEN);

/// Which trust transition an approval authorizes. Fixes the FIPS 205 context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustApprovalKind {
    Genesis,
    Rotation,
    Recovery,
}

impl TrustApprovalKind {
    /// The FIPS 205 context: the approval message's own domain.
    pub fn context(self) -> &'static [u8] {
        match self {
            Self::Genesis => TRUST_GENESIS_V2_PREFIX,
            Self::Rotation => TRUST_ROTATE_V2_PREFIX,
            Self::Recovery => TRUST_RECOVER_V2_PREFIX,
        }
    }
}

/// Why an approval could not be produced.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustApprovalSigningError {
    #[error("the signing key's public key is not a valid trust-list key: {0}")]
    Key(#[from] PqKeyError),
    #[error(transparent)]
    Signing(#[from] SlhDsaSigningError),
}

/// Sign one approval message.
///
/// `message` must be the output of the constructor for `kind`. `randomizer`
/// is FIPS 205's `opt_rand`: fresh random bytes in production, fixed bytes
/// only for reproducible vectors.
pub fn sign_trust_approval_v2(
    key: &SlhDsaSigningKey,
    kind: TrustApprovalKind,
    message: &[u8; 32],
    randomizer: &[u8; 32],
) -> Result<TrustApprovalV2, TrustApprovalSigningError> {
    let public_key: [u8; crate::trust_list::TRUST_PQ_PUBLIC_KEY_LEN] = key
        .public_key_bytes()
        .try_into()
        .map_err(|v: Vec<u8>| PqKeyError::WrongLength { got: v.len() })?;
    let signature = key.sign_hedged(message, kind.context(), randomizer)?;
    Ok(TrustApprovalV2 {
        signer: PqPubKey::slh_dsa_sha2_256s(public_key),
        signature,
    })
}

/// Whether `signature` is `signer`'s valid approval of `message` under
/// `kind`. False for a key that fails the A1.1 checks.
pub fn trust_approval_v2_verifies(
    signer: &PqPubKey,
    kind: TrustApprovalKind,
    message: &[u8; 32],
    signature: &[u8],
) -> bool {
    if signer.check().is_err() || signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return false;
    }
    let Ok(key) = VerifyingKey::<Sha2_256s>::try_from(signer.public_key.as_slice()) else {
        return false;
    };
    let Ok(signature) = Signature::<Sha2_256s>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, kind.context(), &signature)
        .is_ok()
}

/// The result of counting approvals against a signer set. A count, not a
/// verdict on anything but the threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustApprovalCount {
    pub threshold: u16,
    /// Distinct keys in the signer set.
    pub signers: usize,
    /// The signers whose approval counted, in signer-set order. These are the
    /// identities ADR-0041 §6 records for an accepted transition.
    pub counted: Vec<PqPubKey>,
    /// Approvals naming a signer that already had its one attempt.
    pub duplicate_approvals: usize,
    /// Approvals naming a key outside the signer set. Never verified.
    pub outside_signer_set: usize,
}

impl TrustApprovalCount {
    /// At least `threshold` distinct signers approved, with a threshold of at
    /// least 1.
    pub fn threshold_met(&self) -> bool {
        self.threshold >= 1 && self.counted.len() >= usize::from(self.threshold)
    }
}

/// Every policy key must pass the A1.1 checks, as every snapshot key must:
/// a malformed key is a malformed policy, not one signer that never counts.
fn check_signers(signers: &[PqPubKey]) -> Result<(), TrustListError> {
    signers
        .iter()
        .try_for_each(|k| k.check().map_err(|_| TrustListError::NonCanonicalPubKey))
}

/// The counting core. Callers validate the signer set first.
fn count(
    signers: &[PqPubKey],
    threshold: u16,
    kind: TrustApprovalKind,
    message: &[u8; 32],
    approvals: &[TrustApprovalV2],
) -> TrustApprovalCount {
    let mut attempted = vec![false; signers.len()];
    let mut valid = vec![false; signers.len()];
    let mut duplicate_approvals = 0;
    let mut outside_signer_set = 0;
    for approval in approvals {
        let Some(i) = signers.iter().position(|s| *s == approval.signer) else {
            outside_signer_set += 1;
            continue;
        };
        if attempted[i] {
            duplicate_approvals += 1;
            continue;
        }
        attempted[i] = true;
        valid[i] = trust_approval_v2_verifies(&signers[i], kind, message, &approval.signature);
    }
    TrustApprovalCount {
        threshold,
        signers: signers.len(),
        counted: signers
            .iter()
            .zip(valid)
            .filter(|(_, ok)| *ok)
            .map(|(s, _)| s.clone())
            .collect(),
        duplicate_approvals,
        outside_signer_set,
    }
}

/// Count genesis approvals against the explicit genesis approval policy
/// (ADR-0041 §8). The message is recomputed from the snapshot and the policy,
/// never taken from the caller, so an approval of another payload or another
/// policy counts zero. The policy and its keys are checked before anything is
/// counted.
pub fn count_trust_genesis_approvals_v2(
    approval_policy: &GenesisApprovalPolicy<PqPubKey>,
    snapshot: &TrustListSnapshotV2,
    approvals: &[TrustApprovalV2],
) -> Result<TrustApprovalCount, TrustListError> {
    approval_policy.validate()?;
    check_signers(&approval_policy.signers)?;
    let message = genesis_approval_message_v2(snapshot, approval_policy);
    Ok(count(
        &approval_policy.signers,
        approval_policy.threshold,
        TrustApprovalKind::Genesis,
        &message,
        approvals,
    ))
}

/// Count routine rotation approvals against one role's policy from the
/// previously accepted snapshot (ADR-0041 §5). A transition that touches
/// several roles must meet each affected role's policy: call this once per
/// role over the same approvals. The policy and its keys are checked first.
pub fn count_trust_rotation_approvals_v2(
    prior_policy: &RotationPolicy<PqPubKey>,
    previous_snapshot_digest: &[u8; 32],
    next_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    activation_at: i64,
    approvals: &[TrustApprovalV2],
) -> Result<TrustApprovalCount, TrustListError> {
    prior_policy.validate()?;
    check_signers(&prior_policy.signers)?;
    let message = trust_rotation_message_v2(
        previous_snapshot_digest,
        next_snapshot_digest,
        previous_sequence,
        next_sequence,
        activation_at,
    );
    Ok(count(
        &prior_policy.signers,
        prior_policy.threshold,
        TrustApprovalKind::Rotation,
        &message,
        approvals,
    ))
}

/// Count a role-scoped recovery approval against that role's pinned recovery
/// key from the previously accepted snapshot (ADR-0041 §7). Always 1-of-1.
#[allow(clippy::too_many_arguments)]
pub fn count_trust_recovery_approval_v2(
    pinned_recovery_key: &PqPubKey,
    role: TrustRole,
    previous_snapshot_digest: &[u8; 32],
    recovery_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    reason: RecoveryReason,
    activation_at: i64,
    approvals: &[TrustApprovalV2],
) -> Result<TrustApprovalCount, PqKeyError> {
    pinned_recovery_key.check()?;
    let message = trust_recovery_message_v2(
        role,
        previous_snapshot_digest,
        recovery_snapshot_digest,
        previous_sequence,
        next_sequence,
        reason,
        activation_at,
    );
    Ok(count(
        std::slice::from_ref(pinned_recovery_key),
        1,
        TrustApprovalKind::Recovery,
        &message,
        approvals,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_list::{
        snapshot_digest_v2, RotationPolicyProfile, TrustedIssuerEntry,
        TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::OnceLock;

    const R: [u8; 32] = [0x5C; 32];

    /// Three signing keys, derived once: key generation is cheap, signing is not.
    fn keys() -> &'static [SlhDsaSigningKey; 3] {
        static KEYS: OnceLock<[SlhDsaSigningKey; 3]> = OnceLock::new();
        KEYS.get_or_init(|| {
            [1u8, 4, 7].map(|s| SlhDsaSigningKey::from_seeds(&[s; 32], &[s + 1; 32], &[s + 2; 32]))
        })
    }

    fn public(key: &SlhDsaSigningKey) -> PqPubKey {
        PqPubKey::slh_dsa_sha2_256s(key.public_key_bytes().try_into().unwrap())
    }

    /// The three public keys in canonical (encoding) order.
    fn signers() -> Vec<PqPubKey> {
        let mut s: Vec<PqPubKey> = keys().iter().map(public).collect();
        s.sort();
        s
    }

    fn signing_key_for(pk: &PqPubKey) -> &'static SlhDsaSigningKey {
        keys().iter().find(|k| public(k) == *pk).unwrap()
    }

    fn policy(threshold: u16) -> RotationPolicy<PqPubKey> {
        RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: signers(),
            threshold,
        }
    }

    const PREV: [u8; 32] = [0xA0; 32];
    const NEXT: [u8; 32] = [0xB0; 32];

    fn rotation_message() -> [u8; 32] {
        trust_rotation_message_v2(&PREV, &NEXT, 1, 2, 1_700_000_500)
    }

    fn rotation_count(approvals: &[TrustApprovalV2]) -> TrustApprovalCount {
        count_trust_rotation_approvals_v2(&policy(2), &PREV, &NEXT, 1, 2, 1_700_000_500, approvals)
            .unwrap()
    }

    /// Rotation approvals by the first two canonical signers, signed once.
    fn two_rotation_approvals() -> &'static [TrustApprovalV2; 2] {
        static A: OnceLock<[TrustApprovalV2; 2]> = OnceLock::new();
        A.get_or_init(|| {
            let s = signers();
            [&s[0], &s[1]].map(|pk| {
                sign_trust_approval_v2(
                    signing_key_for(pk),
                    TrustApprovalKind::Rotation,
                    &rotation_message(),
                    &R,
                )
                .unwrap()
            })
        })
    }

    #[test]
    fn contexts_are_the_v2_domains() {
        assert_eq!(
            TrustApprovalKind::Genesis.context(),
            b"OLY:TRUST:GENESIS:V2"
        );
        assert_eq!(
            TrustApprovalKind::Rotation.context(),
            b"OLY:TRUST:ROTATE:V2"
        );
        assert_eq!(
            TrustApprovalKind::Recovery.context(),
            b"OLY:TRUST:RECOVER:V2"
        );
    }

    #[test]
    fn a_two_of_three_rotation_meets_the_threshold() {
        let approvals = two_rotation_approvals();
        assert_eq!(
            approvals[0].signature.len(),
            SLH_DSA_SHA2_256S_SIGNATURE_LEN
        );
        let c = rotation_count(approvals);
        assert!(c.threshold_met());
        assert_eq!(c.counted, signers()[..2].to_vec());
        assert_eq!((c.duplicate_approvals, c.outside_signer_set), (0, 0));

        let c = rotation_count(&approvals[..1]);
        assert!(!c.threshold_met());
        assert_eq!(c.counted.len(), 1);
    }

    #[test]
    fn a_repeated_signer_counts_once_and_gets_one_attempt() {
        let a = two_rotation_approvals();
        let c = rotation_count(&[a[0].clone(), a[0].clone()]);
        assert_eq!(c.counted.len(), 1);
        assert_eq!(c.duplicate_approvals, 1);
        assert!(!c.threshold_met());

        // A bad first attempt is not rescued by a good second one.
        let mut bad = a[0].clone();
        bad.signature[0] ^= 1;
        let c = rotation_count(&[bad, a[0].clone(), a[1].clone()]);
        assert_eq!(c.counted, vec![signers()[1].clone()]);
        assert_eq!(c.duplicate_approvals, 1);
    }

    #[test]
    fn a_key_outside_the_policy_never_counts() {
        let a = two_rotation_approvals();
        let narrow = RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![signers()[1].clone(), signers()[2].clone()],
            threshold: 2,
        };
        let c = count_trust_rotation_approvals_v2(&narrow, &PREV, &NEXT, 1, 2, 1_700_000_500, a)
            .unwrap();
        assert_eq!(c.counted, vec![signers()[1].clone()]);
        assert_eq!(c.outside_signer_set, 1);
        assert!(!c.threshold_met());
    }

    #[test]
    fn another_transition_or_another_context_counts_zero() {
        let a = two_rotation_approvals();
        // Same approvals, another transition: every field is bound.
        for (prev, next, ps, ns, at) in [
            (NEXT, NEXT, 1, 2, 1_700_000_500),
            (PREV, PREV, 1, 2, 1_700_000_500),
            (PREV, NEXT, 2, 2, 1_700_000_500),
            (PREV, NEXT, 1, 3, 1_700_000_500),
            (PREV, NEXT, 1, 2, 1_700_000_501),
        ] {
            let c =
                count_trust_rotation_approvals_v2(&policy(2), &prev, &next, ps, ns, at, a).unwrap();
            assert!(c.counted.is_empty());
        }
        // The right message under the wrong context.
        let s = &signers()[0];
        for kind in [TrustApprovalKind::Genesis, TrustApprovalKind::Recovery] {
            let wrong =
                sign_trust_approval_v2(signing_key_for(s), kind, &rotation_message(), &R).unwrap();
            assert!(rotation_count(&[wrong]).counted.is_empty());
        }
    }

    #[test]
    fn an_invalid_policy_fails_before_counting() {
        let a = two_rotation_approvals();
        assert_eq!(
            count_trust_rotation_approvals_v2(&policy(4), &PREV, &NEXT, 1, 2, 1_700_000_500, a),
            Err(TrustListError::ThresholdOutOfRange {
                threshold: 4,
                signers: 3
            })
        );
        let mut p = policy(2);
        p.signers[0].suite = "slh-dsa-sha2-256f".into();
        assert_eq!(
            count_trust_rotation_approvals_v2(&p, &PREV, &NEXT, 1, 2, 1_700_000_500, a),
            Err(TrustListError::NonCanonicalPubKey)
        );
    }

    #[test]
    fn the_valid_approval_verifies() {
        let a = &two_rotation_approvals()[0];
        let k = TrustApprovalKind::Rotation;
        assert!(trust_approval_v2_verifies(
            &a.signer,
            k,
            &rotation_message(),
            &a.signature
        ));
    }

    /// Rejected by the length guard, before any parsing.
    #[test]
    fn a_signature_of_the_wrong_length_does_not_verify() {
        let a = &two_rotation_approvals()[0];
        let (m, k) = (rotation_message(), TrustApprovalKind::Rotation);
        assert_ne!(a.signature.len() - 1, SLH_DSA_SHA2_256S_SIGNATURE_LEN);
        assert!(!trust_approval_v2_verifies(
            &a.signer,
            k,
            &m,
            &a.signature[1..]
        ));
        assert!(!trust_approval_v2_verifies(&a.signer, k, &m, &[]));
    }

    /// Rejected by the A1.1 key check, though the signature is valid.
    #[test]
    fn a_key_of_another_suite_does_not_verify() {
        let a = &two_rotation_approvals()[0];
        let mut other_suite = a.signer.clone();
        other_suite.suite = "slh-dsa-sha2-256f".into();
        assert_eq!(other_suite.check(), Err(PqKeyError::UnsupportedSuite));
        let (m, k) = (rotation_message(), TrustApprovalKind::Rotation);
        assert!(!trust_approval_v2_verifies(
            &other_suite,
            k,
            &m,
            &a.signature
        ));
    }

    /// Passes both guards and is rejected by SLH-DSA verification itself.
    #[test]
    fn a_tampered_signature_of_the_right_length_does_not_verify() {
        let a = &two_rotation_approvals()[0];
        let mut tampered = a.signature.clone();
        tampered[100] ^= 0x01;
        assert_eq!(tampered.len(), SLH_DSA_SHA2_256S_SIGNATURE_LEN);
        assert_eq!(a.signer.check(), Ok(()));
        let (m, k) = (rotation_message(), TrustApprovalKind::Rotation);
        assert!(!trust_approval_v2_verifies(&a.signer, k, &m, &tampered));
    }

    #[test]
    fn recovery_is_one_of_one_under_the_pinned_key_only() {
        let role = TrustRole::CheckpointAuthority;
        let reason = RecoveryReason::KeyLoss;
        let message = trust_recovery_message_v2(role, &PREV, &NEXT, 1, 2, reason, 9);
        let recovery = &signers()[2];
        let routine = &signers()[0];
        let sign = |pk: &PqPubKey| {
            sign_trust_approval_v2(
                signing_key_for(pk),
                TrustApprovalKind::Recovery,
                &message,
                &R,
            )
            .unwrap()
        };
        let good = sign(recovery);
        let by_routine = sign(routine);
        let run = |approvals: &[TrustApprovalV2], role| {
            count_trust_recovery_approval_v2(
                recovery, role, &PREV, &NEXT, 1, 2, reason, 9, approvals,
            )
            .unwrap()
        };

        let c = run(&[by_routine.clone(), good.clone()], role);
        assert!(c.threshold_met());
        assert_eq!(c.counted, vec![recovery.clone()]);
        assert_eq!((c.threshold, c.outside_signer_set), (1, 1));

        assert!(!run(&[by_routine], role).threshold_met());
        // The role is bound: the same approval does not recover another role.
        assert!(!run(&[good], TrustRole::CredentialAuthority).threshold_met());

        let mut bad_key = recovery.clone();
        bad_key.public_key.pop();
        assert_eq!(
            count_trust_recovery_approval_v2(&bad_key, role, &PREV, &NEXT, 1, 2, reason, 9, &[]),
            Err(PqKeyError::WrongLength { got: 63 })
        );
    }

    #[test]
    fn genesis_binds_the_snapshot_and_the_policy() {
        let role = TrustRole::CredentialAuthority;
        let roles: BTreeSet<_> = [role].into();
        let snapshot = TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at: 1_700_000_000,
            expires_at: 1_700_090_000,
            activation_at: 1_700_000_500,
            previous_snapshot_digest: None,
            active_roles: roles.clone(),
            entries: vec![TrustedIssuerEntry {
                pubkey: signers()[0].clone(),
                roles,
                valid_from: 1_700_000_100,
                valid_until: 1_700_080_000,
            }],
            rotation_policies: BTreeMap::from([(role, policy(2))]),
            recovery_keys: BTreeMap::from([(role, PqPubKey::slh_dsa_sha2_256s([0x77; 64]))]),
        };
        let gpolicy = |threshold| GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: signers(),
            threshold,
        };
        let message = genesis_approval_message_v2(&snapshot, &gpolicy(2));
        let approvals: Vec<_> = signers()[..2]
            .iter()
            .map(|pk| {
                sign_trust_approval_v2(
                    signing_key_for(pk),
                    TrustApprovalKind::Genesis,
                    &message,
                    &R,
                )
                .unwrap()
            })
            .collect();

        let c = count_trust_genesis_approvals_v2(&gpolicy(2), &snapshot, &approvals).unwrap();
        assert!(c.threshold_met());

        // Another threshold changes the policy encoding, so nothing counts.
        let c = count_trust_genesis_approvals_v2(&gpolicy(3), &snapshot, &approvals).unwrap();
        assert!(c.counted.is_empty());

        // Another payload: nothing counts.
        let mut other = snapshot.clone();
        other.expires_at += 1;
        assert_ne!(snapshot_digest_v2(&other), snapshot_digest_v2(&snapshot));
        let c = count_trust_genesis_approvals_v2(&gpolicy(2), &other, &approvals).unwrap();
        assert!(c.counted.is_empty());

        // A malformed key makes the whole policy invalid.
        let mut bad = gpolicy(2);
        bad.signers[0].suite = "slh-dsa-sha2-256f".into();
        assert_eq!(
            count_trust_genesis_approvals_v2(&bad, &snapshot, &approvals),
            Err(TrustListError::NonCanonicalPubKey)
        );
    }

    #[test]
    fn a_zero_threshold_is_never_met() {
        let c = TrustApprovalCount {
            threshold: 0,
            signers: 0,
            counted: vec![],
            duplicate_approvals: 0,
            outside_signer_set: 0,
        };
        assert!(!c.threshold_met());
    }
}
