// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The genesis authorization boundary (ADR-0041 §8, implementation step 7):
//! install a signed genesis transition file as this node's first accepted
//! trust-list snapshot.
//!
//! The §8 requirements and where each is met:
//!
//! 1. *Explicit CLI invocation* — only `olympus-trust init-genesis` calls
//!    [`install_genesis`]; neither server binary does.
//! 2. *Exclusive database access* — the caller's job: the CLI opens the
//!    embedded cluster through `db::open_existing_embedded`, whose instance
//!    lock refuses while a node holds the same data directory, and which
//!    refuses a directory holding no initialised cluster rather than
//!    creating one.
//! 3. *Absence of any prior Accepted state* — checked here before staging
//!    and by staging's advisory validation, both without a lock; the
//!    authoritative check is acceptance, which re-validates under the trust
//!    advisory lock (`begin_locked`) and refuses a genesis once any link is
//!    accepted.
//! 4. *Operator confirmation* — the caller passes the snapshot digest and the
//!    genesis approval message the operator compared out of band (as printed
//!    by `olympus-trust inspect`). Both are recomputed here and must match
//!    exactly. The approval message is `OLY:TRUST:GENESIS:V2` over the
//!    snapshot and the canonical approval policy, so confirming it confirms
//!    the policy.
//! 5. *Threshold verified in production* — staging and acceptance count the
//!    genesis approvals against the policy, in every mode.
//!
//! Genesis is accepted here, not activated. Startup reconciliation
//! activates it once its signed `activation_at` has passed, as it does every
//! accepted link.

use olympus_crypto::trust_list::{
    genesis_approval_message_v2, snapshot_digest_v2, TrustTransitionKind,
};
use olympus_crypto::trust_wire_v2::TrustTransitionFileV2;
use sqlx::PgPool;
use thiserror::Error;

use super::config::TrustFreshnessConfig;
use super::store::{
    accept_candidate, load_accepted_chain, stage_candidate, AcceptedLink, TrustTransitionError,
};

/// The two values the operator compared out of band and confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisConfirmation {
    pub snapshot_digest: [u8; 32],
    pub approval_message: [u8; 32],
}

/// Why genesis was not installed. Nothing is written in any of these cases
/// except [`GenesisInstallError::Transition`] from acceptance, which records
/// the rejection as the store always does.
#[derive(Debug, Error)]
pub enum GenesisInstallError {
    #[error("the file is a {0} transition, not genesis")]
    NotGenesis(&'static str),
    #[error(
        "an accepted trust chain already exists (tip sequence {tip_sequence}); genesis runs once"
    )]
    AlreadyInitialized { tip_sequence: u64 },
    #[error("snapshot digest mismatch: the file's is {actual}, you confirmed {confirmed}")]
    SnapshotDigestMismatch { actual: String, confirmed: String },
    #[error("approval message mismatch: the file's is {actual}, you confirmed {confirmed}")]
    ApprovalMessageMismatch { actual: String, confirmed: String },
    #[error(transparent)]
    Transition(#[from] TrustTransitionError),
}

/// The values an operator compares before confirming: the snapshot digest
/// and the genesis approval message. `None` for a file that is not genesis.
pub fn genesis_confirmation_values(file: &TrustTransitionFileV2) -> Option<GenesisConfirmation> {
    let policy = file.genesis_approval_policy.as_ref()?;
    (file.kind == TrustTransitionKind::Genesis).then(|| GenesisConfirmation {
        snapshot_digest: snapshot_digest_v2(&file.snapshot),
        approval_message: genesis_approval_message_v2(&file.snapshot, policy),
    })
}

/// Check the operator's confirmation against `file` without touching the
/// database.
pub fn check_confirmation(
    file: &TrustTransitionFileV2,
    confirmed: &GenesisConfirmation,
) -> Result<(), GenesisInstallError> {
    let actual = genesis_confirmation_values(file)
        .ok_or(GenesisInstallError::NotGenesis(file.kind.wire_tag()))?;
    if actual.snapshot_digest != confirmed.snapshot_digest {
        return Err(GenesisInstallError::SnapshotDigestMismatch {
            actual: hex::encode(actual.snapshot_digest),
            confirmed: hex::encode(confirmed.snapshot_digest),
        });
    }
    if actual.approval_message != confirmed.approval_message {
        return Err(GenesisInstallError::ApprovalMessageMismatch {
            actual: hex::encode(actual.approval_message),
            confirmed: hex::encode(confirmed.approval_message),
        });
    }
    Ok(())
}

/// Stage and accept `file` as this node's genesis. See the module docs for
/// the §8 boundary; the caller must already hold exclusive database access.
pub async fn install_genesis(
    pool: &PgPool,
    file: &TrustTransitionFileV2,
    confirmed: &GenesisConfirmation,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<AcceptedLink, GenesisInstallError> {
    check_confirmation(file, confirmed)?;
    if let Some(tip) = load_accepted_chain(pool).await?.tip() {
        return Err(GenesisInstallError::AlreadyInitialized {
            tip_sequence: tip.sequence,
        });
    }
    let staged = stage_candidate(pool, file, now, config, is_prod).await?;
    Ok(accept_candidate(pool, staged.candidate_id, now, config, is_prod).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use olympus_crypto::trust_list::{
        GenesisApprovalPolicy, RotationPolicyProfile, TrustListSnapshotV2,
        TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn file(kind: TrustTransitionKind) -> TrustTransitionFileV2 {
        TrustTransitionFileV2 {
            kind,
            snapshot: TrustListSnapshotV2 {
                format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
                sequence: 1,
                issued_at: 0,
                expires_at: 10,
                activation_at: 1,
                previous_snapshot_digest: None,
                active_roles: BTreeSet::new(),
                entries: Vec::new(),
                rotation_policies: BTreeMap::new(),
                recovery_keys: BTreeMap::new(),
            },
            approvals: Vec::new(),
            recovery: None,
            genesis_approval_policy: (kind == TrustTransitionKind::Genesis).then(|| {
                GenesisApprovalPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: Vec::new(),
                    threshold: 2,
                }
            }),
        }
    }

    #[test]
    fn confirmation_must_match_both_values_exactly() {
        let genesis = file(TrustTransitionKind::Genesis);
        let good = genesis_confirmation_values(&genesis).unwrap();
        check_confirmation(&genesis, &good).expect("exact values confirm");

        let mut wrong_digest = good.clone();
        wrong_digest.snapshot_digest[0] ^= 1;
        assert!(matches!(
            check_confirmation(&genesis, &wrong_digest),
            Err(GenesisInstallError::SnapshotDigestMismatch { .. })
        ));

        let mut wrong_message = good.clone();
        wrong_message.approval_message[31] ^= 1;
        assert!(matches!(
            check_confirmation(&genesis, &wrong_message),
            Err(GenesisInstallError::ApprovalMessageMismatch { .. })
        ));
    }

    #[test]
    fn confirming_the_approval_message_confirms_the_policy() {
        let genesis = file(TrustTransitionKind::Genesis);
        let confirmed = genesis_confirmation_values(&genesis).unwrap();
        // Same snapshot, different policy: the digest still matches, but the
        // approval message does not.
        let mut other_policy = genesis.clone();
        other_policy
            .genesis_approval_policy
            .as_mut()
            .unwrap()
            .threshold = 3;
        assert!(matches!(
            check_confirmation(&other_policy, &confirmed),
            Err(GenesisInstallError::ApprovalMessageMismatch { .. })
        ));
    }

    #[test]
    fn a_rotation_file_is_not_genesis() {
        let rotation = file(TrustTransitionKind::Rotation);
        assert!(genesis_confirmation_values(&rotation).is_none());
        let any = genesis_confirmation_values(&file(TrustTransitionKind::Genesis)).unwrap();
        assert!(matches!(
            check_confirmation(&rotation, &any),
            Err(GenesisInstallError::NotGenesis("rotation"))
        ));
    }
}
