// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline helpers for ADR-0041 trust-list transition files, used by the
//! `olympus-trust` command-line tool: the exact message a signer approves,
//! and adding one signer's approval to a file. Nothing here touches a
//! database or this node's accepted chain.
//!
//! Every message is computed from the file's own decoded content with the
//! `olympus_crypto::trust_list` constructors, the same ones the approval
//! counters recompute, so a signer can only ever approve what the verifier
//! will check.

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::trust_approval::{
    sign_trust_approval_v2, trust_approval_v2_verifies, TrustApprovalKind,
};
use olympus_crypto::trust_list::{
    genesis_approval_message_v2, snapshot_digest_v2, trust_recovery_message_v2,
    trust_rotation_message_v2, TrustTransitionKind,
};
use olympus_crypto::trust_wire_v2::TrustTransitionFileV2;
use thiserror::Error;

/// Why an approval message or signature could not be produced.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OfflineTrustError {
    #[error("a {kind} snapshot must name its predecessor digest")]
    MissingPredecessorDigest { kind: &'static str },
    #[error("a {kind} snapshot cannot have sequence {sequence}")]
    BadSequence { kind: &'static str, sequence: u64 },
    #[error("this key has already approved the file")]
    AlreadyApproved,
    #[error("signing failed: {0}")]
    Signing(String),
    #[error("the new approval does not verify; refusing to write it")]
    SelfCheckFailed,
}

/// The approval kind and the 32-byte message every approval of `file`
/// signs (ADR-0041 §5, §7, §8 with amendment 1's V2 domains). Genesis binds
/// the snapshot and the genesis approval policy; rotation and recovery bind
/// the predecessor digest and sequence the snapshot itself names.
pub fn approval_message(
    file: &TrustTransitionFileV2,
) -> Result<(TrustApprovalKind, [u8; 32]), OfflineTrustError> {
    let snapshot = &file.snapshot;
    let kind_tag = file.kind.wire_tag();
    match file.kind {
        TrustTransitionKind::Genesis => {
            // The wire decoder guarantees a genesis file carries its policy.
            let policy = file
                .genesis_approval_policy
                .as_ref()
                .expect("decoded genesis file carries its approval policy");
            Ok((
                TrustApprovalKind::Genesis,
                genesis_approval_message_v2(snapshot, policy),
            ))
        }
        TrustTransitionKind::Rotation | TrustTransitionKind::Recovery => {
            let previous_digest = snapshot
                .previous_snapshot_digest
                .ok_or(OfflineTrustError::MissingPredecessorDigest { kind: kind_tag })?;
            if snapshot.sequence < 2 {
                return Err(OfflineTrustError::BadSequence {
                    kind: kind_tag,
                    sequence: snapshot.sequence,
                });
            }
            let next_digest = snapshot_digest_v2(snapshot);
            let previous_sequence = snapshot.sequence - 1;
            if let Some((role, reason)) = file.recovery {
                Ok((
                    TrustApprovalKind::Recovery,
                    trust_recovery_message_v2(
                        role,
                        &previous_digest,
                        &next_digest,
                        previous_sequence,
                        snapshot.sequence,
                        reason,
                        snapshot.activation_at,
                    ),
                ))
            } else {
                Ok((
                    TrustApprovalKind::Rotation,
                    trust_rotation_message_v2(
                        &previous_digest,
                        &next_digest,
                        previous_sequence,
                        snapshot.sequence,
                        snapshot.activation_at,
                    ),
                ))
            }
        }
    }
}

/// Add `key`'s approval of `file` and return the new file. `randomizer` is
/// FIPS 205's `opt_rand`: fresh OS randomness in the tool, fixed bytes only
/// in tests. Refuses a key that has already approved, and checks the new
/// signature before returning it.
pub fn add_approval(
    file: &TrustTransitionFileV2,
    key: &SlhDsaSigningKey,
    randomizer: &[u8; 32],
) -> Result<TrustTransitionFileV2, OfflineTrustError> {
    let (kind, message) = approval_message(file)?;
    let approval = sign_trust_approval_v2(key, kind, &message, randomizer)
        .map_err(|e| OfflineTrustError::Signing(e.to_string()))?;
    if file.approvals.iter().any(|a| a.signer == approval.signer) {
        return Err(OfflineTrustError::AlreadyApproved);
    }
    if !trust_approval_v2_verifies(&approval.signer, kind, &message, &approval.signature) {
        return Err(OfflineTrustError::SelfCheckFailed);
    }
    let mut signed = file.clone();
    signed.approvals.push(approval);
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::config::{FreshnessLimit, TrustFreshnessConfig};
    use crate::trust::store::{validate_transition_offline, TrustTransitionError};
    use olympus_crypto::trust_list::{
        GenesisApprovalPolicy, PqPubKey, RotationPolicy, RotationPolicyProfile,
        TrustListSnapshotV2, TrustRole, TrustedIssuerEntry, TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };
    use std::collections::{BTreeMap, BTreeSet};

    const NOW: i64 = 1_000_000;

    fn signer(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed ^ 0x55; 32], &[seed ^ 0xAA; 32])
    }

    fn pk(key: &SlhDsaSigningKey) -> PqPubKey {
        PqPubKey::slh_dsa_sha2_256s(key.public_key_bytes().try_into().unwrap())
    }

    fn config() -> TrustFreshnessConfig {
        TrustFreshnessConfig {
            max_age: FreshnessLimit::Unset,
            max_lifetime: FreshnessLimit::Unset,
        }
    }

    /// A one-role snapshot: issuer `issuer`, routine policy 2-of-{a,b},
    /// recovery key `recovery`.
    fn snapshot(
        sequence: u64,
        previous: Option<[u8; 32]>,
        issuer: &PqPubKey,
        signers: [&PqPubKey; 2],
        recovery: &PqPubKey,
    ) -> TrustListSnapshotV2 {
        let role = TrustRole::CheckpointAuthority;
        let mut sorted = vec![signers[0].clone(), signers[1].clone()];
        sorted.sort_by_key(olympus_crypto::trust_list::enc_pq_key);
        TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence,
            issued_at: NOW - 100,
            expires_at: NOW + 100_000,
            activation_at: NOW - 50 + sequence as i64,
            previous_snapshot_digest: previous,
            active_roles: BTreeSet::from([role]),
            entries: vec![TrustedIssuerEntry {
                pubkey: issuer.clone(),
                roles: BTreeSet::from([role]),
                valid_from: NOW - 100,
                valid_until: NOW + 100_000,
            }],
            rotation_policies: BTreeMap::from([(
                role,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: sorted,
                    threshold: 2,
                },
            )]),
            recovery_keys: BTreeMap::from([(role, recovery.clone())]),
        }
    }

    struct Keys {
        a: SlhDsaSigningKey,
        b: SlhDsaSigningKey,
        outsider: SlhDsaSigningKey,
    }

    fn keys() -> Keys {
        Keys {
            a: signer(1),
            b: signer(2),
            outsider: signer(3),
        }
    }

    fn genesis(k: &Keys) -> TrustTransitionFileV2 {
        let mut signers = vec![pk(&k.a), pk(&k.b)];
        signers.sort_by_key(olympus_crypto::trust_list::enc_pq_key);
        TrustTransitionFileV2 {
            kind: TrustTransitionKind::Genesis,
            snapshot: snapshot(
                1,
                None,
                &pk(&signer(9)),
                [&pk(&k.a), &pk(&k.b)],
                &pk(&signer(8)),
            ),
            approvals: Vec::new(),
            recovery: None,
            genesis_approval_policy: Some(GenesisApprovalPolicy {
                profile: RotationPolicyProfile::Production,
                signers,
                threshold: 2,
            }),
        }
    }

    #[test]
    fn genesis_signed_by_the_policy_verifies_only_at_threshold() {
        let k = keys();
        let unsigned = genesis(&k);
        let validate =
            |f: &TrustTransitionFileV2| validate_transition_offline(None, f, NOW, &config(), true);
        assert!(matches!(
            validate(&unsigned),
            Err(TrustTransitionError::InsufficientGenesisApprovals { .. })
        ));

        let one = add_approval(&unsigned, &k.a, &[1; 32]).unwrap();
        assert!(
            validate(&one).is_err(),
            "1 of 2 must not meet the threshold"
        );
        assert_eq!(
            add_approval(&one, &k.a, &[2; 32]).unwrap_err(),
            OfflineTrustError::AlreadyApproved
        );

        let outsider = add_approval(&one, &k.outsider, &[3; 32]).unwrap();
        assert!(
            validate(&outsider).is_err(),
            "an approval from outside the policy must not count"
        );

        let two = add_approval(&one, &k.b, &[4; 32]).unwrap();
        let ok = validate(&two).expect("2 of 2 meets the genesis threshold");
        assert_eq!(ok.digest, snapshot_digest_v2(&two.snapshot));
    }

    #[test]
    fn an_approval_of_one_genesis_does_not_count_for_another() {
        let k = keys();
        let signed = add_approval(&genesis(&k), &k.a, &[1; 32]).unwrap();
        let signed = add_approval(&signed, &k.b, &[2; 32]).unwrap();
        let mut changed = signed.clone();
        changed.snapshot.expires_at += 1;
        assert!(validate_transition_offline(None, &changed, NOW, &config(), true).is_err());
    }

    #[test]
    fn rotation_is_signed_under_its_predecessor_and_counted_against_it() {
        let k = keys();
        let prior = genesis(&k).snapshot;
        let prior_digest = snapshot_digest_v2(&prior);
        // The successor swaps the issuer; the routine policy {a,b} of the
        // predecessor must authorize it.
        let next = TrustTransitionFileV2 {
            kind: TrustTransitionKind::Rotation,
            snapshot: snapshot(
                2,
                Some(prior_digest),
                &pk(&signer(10)),
                [&pk(&k.a), &pk(&k.b)],
                &pk(&signer(8)),
            ),
            approvals: Vec::new(),
            recovery: None,
            genesis_approval_policy: None,
        };
        let (kind, message) = approval_message(&next).unwrap();
        assert_eq!(kind, TrustApprovalKind::Rotation);
        assert_eq!(
            message,
            trust_rotation_message_v2(
                &prior_digest,
                &snapshot_digest_v2(&next.snapshot),
                1,
                2,
                next.snapshot.activation_at
            )
        );

        let signed = add_approval(&next, &k.a, &[5; 32]).unwrap();
        let signed = add_approval(&signed, &k.b, &[6; 32]).unwrap();
        validate_transition_offline(Some(&prior), &signed, NOW, &config(), true)
            .expect("the predecessor's 2-of-2 policy authorizes the rotation");

        // Against another predecessor the same file is refused.
        let mut other = prior.clone();
        other.activation_at -= 1;
        let err = validate_transition_offline(Some(&other), &signed, NOW, &config(), true)
            .expect_err("another predecessor must refuse the file");
        assert!(
            matches!(err, TrustTransitionError::WrongPredecessorDigest { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn a_rotation_without_a_predecessor_digest_has_no_message() {
        let k = keys();
        let mut file = genesis(&k);
        file.kind = TrustTransitionKind::Rotation;
        file.genesis_approval_policy = None;
        file.snapshot.sequence = 2;
        assert_eq!(
            approval_message(&file).unwrap_err(),
            OfflineTrustError::MissingPredecessorDigest { kind: "rotation" }
        );
    }
}
