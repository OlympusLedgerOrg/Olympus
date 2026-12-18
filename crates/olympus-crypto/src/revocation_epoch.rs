// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0052: issuer-signed monotonic revocation epochs over an SMT set root.
//!
//! Audit M8's residual: clearing both revocation columns restores the genuine
//! pre-revocation credential row, and no row-local signature can distinguish
//! that from never-revoked. The defense is state outside the row: every
//! revocation advances a monotonic epoch whose signed statement binds the
//! previous epoch digest and the root of the revoked set (an SMT shard), so
//! "not revoked" is an anchored absence claim — a non-membership proof
//! against the epoch's signed set root — never a bare column read.
//!
//! ```text
//! epoch = BLAKE3("OLY:SBT:REVOCATION-EPOCH:V1" || lp(suite) || key_id
//!                || u64be(epoch) || prev_epoch_digest || set_root
//!                || u64be(revoked_count) || i64be(issued_at_unix))
//! ```
//!
//! Freshness is retained state, stated plainly: a verifier pins the newest
//! epoch digest it has seen, and an epoch below that pin is a rollback
//! refusal by name. Replaying an old epoch to a verifier that never saw a
//! newer one yields at most [`RevocationVerdict::NotRevokedAsOf`] naming that
//! old epoch — never plain VALID (verdict-anchoring invariant). Epoch
//! digests are publishable through the checkpoint/OTS path so whole-machine
//! rollback is detectable against external evidence; that publication is a
//! producer leg, not something this module can do alone.
//!
//! The set is the `sbt-revocations` SMT shard: key =
//! `shard_record_key(SHARD, commit_id)`, value = the credential's V2 revoke
//! digest, provenance fixed below. `set_root` is the shard subtree root, so
//! absence/membership proofs verify with the shard-root verifiers and the
//! same root shape a checkpoint signs for other shards.

use crate::length_prefixed;
use crate::sbt_pq::{SbtPqSignature, SbtPqVerificationError, SBT_PQ_SUITE};
use crate::signature_envelope::SlhDsaSigningKey;
use crate::smt::{
    shard_record_key, verify_existence_proof_against_shard_root,
    verify_nonexistence_proof_against_shard_root, ExistenceProof, NonExistenceProof, Proof,
    SparseMerkleTree,
};

/// Digest domain and FIPS 205 context of a revocation-epoch statement.
pub const REVOCATION_EPOCH_DOMAIN_V1: &[u8] = b"OLY:SBT:REVOCATION-EPOCH:V1";
/// SMT shard holding the revoked set. Part of the format: changing it
/// changes every set root.
pub const REVOCATION_SHARD_ID: &str = "sbt-revocations";
/// Fixed leaf provenance for revocation-set leaves (ADR-0003/0004 fields).
pub const REVOCATION_LEAF_PARSER_ID: &str = "olympus-revocation-epoch-v1";
pub const REVOCATION_LEAF_PARSER_VERSION: &str = "v1";
pub const REVOCATION_LEAF_MODEL_HASH: &str = "none";
/// `prev_epoch_digest` of the genesis epoch (epoch 0, empty set).
pub const GENESIS_PREV_DIGEST: [u8; 32] = [0u8; 32];

/// One signed revocation epoch. `epoch` is monotonic from 0 (genesis, empty
/// set); each revocation produces exactly one new epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationEpoch {
    pub epoch: u64,
    pub prev_epoch_digest: [u8; 32],
    /// Shard subtree root of the revoked set at this epoch.
    pub set_root: [u8; 32],
    pub revoked_count: u64,
    /// Signer-claimed issuance time; verdicts name the epoch, not the clock.
    pub issued_at_unix: i64,
}

/// The epoch statement digest a signature covers. Binds the signer's key ID
/// like the issue/revoke statements do.
pub fn revocation_epoch_digest(epoch: &RevocationEpoch, key_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REVOCATION_EPOCH_DOMAIN_V1);
    hasher.update(&length_prefixed(SBT_PQ_SUITE.as_bytes()));
    hasher.update(key_id);
    hasher.update(&epoch.epoch.to_be_bytes());
    hasher.update(&epoch.prev_epoch_digest);
    hasher.update(&epoch.set_root);
    hasher.update(&epoch.revoked_count.to_be_bytes());
    hasher.update(&epoch.issued_at_unix.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Sign an epoch statement as the credential authority.
pub fn sign_revocation_epoch(
    key: &SlhDsaSigningKey,
    epoch: &RevocationEpoch,
    randomizer: &[u8; 32],
) -> Result<SbtPqSignature, crate::signature_envelope::SlhDsaSigningError> {
    crate::sbt_pq::sign_statement(
        key,
        REVOCATION_EPOCH_DOMAIN_V1,
        |key_id| Ok(revocation_epoch_digest(epoch, key_id)),
        randomizer,
    )
    .map_err(|e| match e {
        crate::sbt_pq::SbtPqSigningError::Signing(e) => e,
        // The epoch digest closure cannot fail; policy errors are unreachable.
        crate::sbt_pq::SbtPqSigningError::Policy(_) => {
            crate::signature_envelope::SlhDsaSigningError
        }
    })
}

/// Verify an epoch signature against the caller's independently pinned key.
/// Trust input is never taken from the artifact: the key is the caller's.
pub fn verify_revocation_epoch(
    trusted_public_key: &[u8],
    epoch: &RevocationEpoch,
    signed: &SbtPqSignature,
) -> Result<(), SbtPqVerificationError> {
    crate::sbt_pq::verify_statement(
        trusted_public_key,
        REVOCATION_EPOCH_DOMAIN_V1,
        |key_id| Ok(revocation_epoch_digest(epoch, key_id)),
        signed,
    )
}

/// Build the revoked-set tree from `(commit_id, revoke_digest)` records.
/// Duplicate commit IDs are refused by name: the set is a set, and a
/// duplicate means the producer's record list is not the one the epoch
/// count claims.
pub fn build_revocation_set(
    records: &[([u8; 32], [u8; 32])],
) -> Result<SparseMerkleTree, RevocationSetError> {
    let mut tree = SparseMerkleTree::new();
    let mut seen = std::collections::BTreeSet::new();
    for (commit_id, revoke_digest) in records {
        if !seen.insert(*commit_id) {
            return Err(RevocationSetError::DuplicateCommitId);
        }
        tree.update(
            shard_record_key(REVOCATION_SHARD_ID, commit_id),
            *revoke_digest,
            REVOCATION_SHARD_ID,
            REVOCATION_LEAF_PARSER_ID,
            REVOCATION_LEAF_PARSER_VERSION,
            REVOCATION_LEAF_MODEL_HASH,
        );
    }
    Ok(tree)
}

/// The set root an epoch statement binds for `records`.
pub fn revocation_set_root(
    records: &[([u8; 32], [u8; 32])],
) -> Result<[u8; 32], RevocationSetError> {
    Ok(build_revocation_set(records)?.shard_subtree_root(REVOCATION_SHARD_ID))
}

/// Proof that `commit_id` is in / not in the set `tree` commits to.
pub fn prove_revocation(tree: &SparseMerkleTree, commit_id: &[u8; 32]) -> Proof {
    tree.prove(&shard_record_key(REVOCATION_SHARD_ID, commit_id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationSetError {
    DuplicateCommitId,
}

impl std::fmt::Display for RevocationSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateCommitId => write!(f, "duplicate commit_id in revocation set"),
        }
    }
}
impl std::error::Error for RevocationSetError {}

/// A verifier's retained monotonic pin: the newest epoch it has accepted.
/// Rollback below the pin — or a different digest at the pinned epoch
/// (equivocation) — refuses by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationPin {
    pub epoch: u64,
    pub epoch_digest: [u8; 32],
}

/// The anchored revocation verdict. Never plain VALID: not-revoked is
/// always as-of a named epoch and root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationVerdict {
    NotRevokedAsOf {
        epoch: u64,
        set_root: [u8; 32],
    },
    Revoked {
        epoch: u64,
        set_root: [u8; 32],
    },
    /// No anchored absence claim can be made; `reason` is a stable name.
    Unanchored {
        reason: &'static str,
    },
    /// The presented evidence is malformed or forged; `reason` is stable.
    Malformed {
        reason: &'static str,
    },
}

pub const REASON_NO_EPOCH: &str = "revocation_epoch_missing";
pub const REASON_NO_PROOF: &str = "revocation_absence_proof_missing";
pub const REASON_EPOCH_SIGNATURE: &str = "revocation_epoch_signature_invalid";
pub const REASON_ROLLBACK: &str = "revocation_epoch_rollback_below_pin";
pub const REASON_EQUIVOCATION: &str = "revocation_epoch_equivocation_at_pin";
pub const REASON_PROOF_KEY: &str = "revocation_proof_for_other_credential";
pub const REASON_PROOF_ROOT: &str = "revocation_proof_root_mismatch";
pub const REASON_PROOF_SHAPE: &str = "revocation_proof_malformed";
pub const REASON_COUNT: &str = "revocation_epoch_count_mismatch";

/// Judge `commit_id` against a signed epoch and a set proof.
///
/// - `trusted_public_key`: caller's pinned authority key (never the artifact's).
/// - `pin`: newest epoch the verifier has retained, if any. An epoch below
///   the pin is rollback; a different digest at the pinned epoch is
///   equivocation. Both refuse — they never downgrade to as-of.
/// - `proof`: membership/absence proof for this credential. Missing proof
///   is UNANCHORED, never not-revoked.
pub fn judge_revocation(
    trusted_public_key: &[u8],
    commit_id: &[u8; 32],
    epoch: Option<&RevocationEpoch>,
    epoch_signature: Option<&SbtPqSignature>,
    pin: Option<&RevocationPin>,
    proof: Option<&Proof>,
) -> RevocationVerdict {
    let (Some(epoch), Some(signature)) = (epoch, epoch_signature) else {
        return RevocationVerdict::Unanchored {
            reason: REASON_NO_EPOCH,
        };
    };
    if verify_revocation_epoch(trusted_public_key, epoch, signature).is_err() {
        return RevocationVerdict::Malformed {
            reason: REASON_EPOCH_SIGNATURE,
        };
    }
    if let Some(pin) = pin {
        let digest = revocation_epoch_digest(epoch, &signature.key_id);
        if epoch.epoch < pin.epoch {
            return RevocationVerdict::Unanchored {
                reason: REASON_ROLLBACK,
            };
        }
        if epoch.epoch == pin.epoch && digest != pin.epoch_digest {
            return RevocationVerdict::Malformed {
                reason: REASON_EQUIVOCATION,
            };
        }
    }
    let Some(proof) = proof else {
        return RevocationVerdict::Unanchored {
            reason: REASON_NO_PROOF,
        };
    };
    let expected_key = shard_record_key(REVOCATION_SHARD_ID, commit_id);
    match proof {
        Proof::Existence(p) => judge_existence(epoch, &expected_key, p),
        Proof::NonExistence(p) => judge_absence(epoch, &expected_key, p),
    }
}

fn judge_existence(
    epoch: &RevocationEpoch,
    expected_key: &[u8; 32],
    proof: &ExistenceProof,
) -> RevocationVerdict {
    if &proof.key != expected_key {
        return RevocationVerdict::Malformed {
            reason: REASON_PROOF_KEY,
        };
    }
    if proof.shard_id != REVOCATION_SHARD_ID
        || proof.parser_id != REVOCATION_LEAF_PARSER_ID
        || proof.canonical_parser_version != REVOCATION_LEAF_PARSER_VERSION
        || proof.model_hash != REVOCATION_LEAF_MODEL_HASH
    {
        return RevocationVerdict::Malformed {
            reason: REASON_PROOF_SHAPE,
        };
    }
    if !verify_existence_proof_against_shard_root(proof, REVOCATION_SHARD_ID, &epoch.set_root) {
        return RevocationVerdict::Malformed {
            reason: REASON_PROOF_ROOT,
        };
    }
    RevocationVerdict::Revoked {
        epoch: epoch.epoch,
        set_root: epoch.set_root,
    }
}

fn judge_absence(
    epoch: &RevocationEpoch,
    expected_key: &[u8; 32],
    proof: &NonExistenceProof,
) -> RevocationVerdict {
    if &proof.key != expected_key {
        return RevocationVerdict::Malformed {
            reason: REASON_PROOF_KEY,
        };
    }
    if !verify_nonexistence_proof_against_shard_root(proof, REVOCATION_SHARD_ID, &epoch.set_root) {
        return RevocationVerdict::Malformed {
            reason: REASON_PROOF_ROOT,
        };
    }
    RevocationVerdict::NotRevokedAsOf {
        epoch: epoch.epoch,
        set_root: epoch.set_root,
    }
}

/// Check an epoch transition against its predecessor and the record list:
/// epoch increments by one, prev digest chains, count matches records, and
/// the set root recomputes from the records (a checkpoint must not sign a
/// root the DB merely asserts — same rule as slice 3 M3).
pub fn check_epoch_transition(
    prev: Option<(&RevocationEpoch, &[u8; 32])>, // (epoch, its digest)
    next: &RevocationEpoch,
    records: &[([u8; 32], [u8; 32])],
) -> Result<(), &'static str> {
    match prev {
        None => {
            if next.epoch != 0 || next.prev_epoch_digest != GENESIS_PREV_DIGEST {
                return Err(REASON_ROLLBACK);
            }
        }
        Some((prev_epoch, prev_digest)) => {
            if next.epoch != prev_epoch.epoch + 1 {
                return Err(REASON_ROLLBACK);
            }
            if &next.prev_epoch_digest != prev_digest {
                return Err(REASON_EQUIVOCATION);
            }
        }
    }
    if next.revoked_count != records.len() as u64 {
        return Err(REASON_COUNT);
    }
    match revocation_set_root(records) {
        Ok(root) if root == next.set_root => Ok(()),
        _ => Err(REASON_PROOF_ROOT),
    }
}

/// The genesis epoch for an empty revoked set.
pub fn genesis_epoch(issued_at_unix: i64) -> RevocationEpoch {
    RevocationEpoch {
        epoch: 0,
        prev_epoch_digest: GENESIS_PREV_DIGEST,
        set_root: SparseMerkleTree::new().shard_subtree_root(REVOCATION_SHARD_ID),
        revoked_count: 0,
        issued_at_unix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbt_pq::{sbt_pq_key_id, SbtPqPublicKey};
    use crate::signature_envelope::SlhDsaSigningKey;

    fn authority() -> (SlhDsaSigningKey, SbtPqPublicKey) {
        let key = SlhDsaSigningKey::from_seeds(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        let public: SbtPqPublicKey = key.public_key_bytes().try_into().unwrap();
        (key, public)
    }

    fn epoch_with(records: &[([u8; 32], [u8; 32])], epoch: u64, prev: [u8; 32]) -> RevocationEpoch {
        RevocationEpoch {
            epoch,
            prev_epoch_digest: prev,
            set_root: revocation_set_root(records).unwrap(),
            revoked_count: records.len() as u64,
            issued_at_unix: 1_765_000_000,
        }
    }

    #[test]
    fn absence_is_as_of_named_epoch_and_membership_is_revoked() {
        let (key, public) = authority();
        let revoked_id = [7u8; 32];
        let live_id = [9u8; 32];
        let records = [(revoked_id, [5u8; 32])];
        let epoch = epoch_with(&records, 1, [4u8; 32]);
        let signed = sign_revocation_epoch(&key, &epoch, &[8u8; 32]).unwrap();
        let tree = build_revocation_set(&records).unwrap();

        // Positive control: genuine absence names epoch + root.
        assert_eq!(
            judge_revocation(
                &public,
                &live_id,
                Some(&epoch),
                Some(&signed),
                None,
                Some(&prove_revocation(&tree, &live_id))
            ),
            RevocationVerdict::NotRevokedAsOf {
                epoch: 1,
                set_root: epoch.set_root
            }
        );
        // Membership is revoked, same anchor named.
        assert_eq!(
            judge_revocation(
                &public,
                &revoked_id,
                Some(&epoch),
                Some(&signed),
                None,
                Some(&prove_revocation(&tree, &revoked_id))
            ),
            RevocationVerdict::Revoked {
                epoch: 1,
                set_root: epoch.set_root
            }
        );
    }

    #[test]
    fn rollback_below_pin_and_equivocation_refuse_by_name() {
        let (key, public) = authority();
        let live_id = [9u8; 32];
        let genesis = genesis_epoch(1_765_000_000);
        let signed = sign_revocation_epoch(&key, &genesis, &[8u8; 32]).unwrap();
        let key_id = sbt_pq_key_id(&public);
        let pin = RevocationPin {
            epoch: 2,
            epoch_digest: [6u8; 32],
        };
        let tree = build_revocation_set(&[]).unwrap();
        // Replayed genesis (pre-revocation snapshot) against a newer pin.
        assert_eq!(
            judge_revocation(
                &public,
                &live_id,
                Some(&genesis),
                Some(&signed),
                Some(&pin),
                Some(&prove_revocation(&tree, &live_id))
            ),
            RevocationVerdict::Unanchored {
                reason: REASON_ROLLBACK
            }
        );
        // Same epoch as pin, different digest: equivocation.
        let pin0 = RevocationPin {
            epoch: 0,
            epoch_digest: [6u8; 32],
        };
        assert_eq!(
            judge_revocation(
                &public,
                &live_id,
                Some(&genesis),
                Some(&signed),
                Some(&pin0),
                Some(&prove_revocation(&tree, &live_id))
            ),
            RevocationVerdict::Malformed {
                reason: REASON_EQUIVOCATION
            }
        );
        // Matching pin accepts (control).
        let pin_ok = RevocationPin {
            epoch: 0,
            epoch_digest: revocation_epoch_digest(&genesis, &key_id),
        };
        assert!(matches!(
            judge_revocation(
                &public,
                &live_id,
                Some(&genesis),
                Some(&signed),
                Some(&pin_ok),
                Some(&prove_revocation(&tree, &live_id))
            ),
            RevocationVerdict::NotRevokedAsOf { epoch: 0, .. }
        ));
    }

    #[test]
    fn missing_epoch_proof_or_forged_evidence_never_not_revoked() {
        let (key, public) = authority();
        let live_id = [9u8; 32];
        let records = [([7u8; 32], [5u8; 32])];
        let epoch = epoch_with(&records, 1, [4u8; 32]);
        let signed = sign_revocation_epoch(&key, &epoch, &[8u8; 32]).unwrap();
        let tree = build_revocation_set(&records).unwrap();
        let proof = prove_revocation(&tree, &live_id);

        assert_eq!(
            judge_revocation(&public, &live_id, None, None, None, Some(&proof)),
            RevocationVerdict::Unanchored {
                reason: REASON_NO_EPOCH
            }
        );
        assert_eq!(
            judge_revocation(&public, &live_id, Some(&epoch), Some(&signed), None, None),
            RevocationVerdict::Unanchored {
                reason: REASON_NO_PROOF
            }
        );
        // Proof for a different credential.
        assert_eq!(
            judge_revocation(
                &public,
                &[7u8; 32],
                Some(&epoch),
                Some(&signed),
                None,
                Some(&proof)
            ),
            RevocationVerdict::Malformed {
                reason: REASON_PROOF_KEY
            }
        );
        // Absence proof from the empty set against the epoch root (forged
        // absence: the clearing-columns attack in proof form).
        let empty = build_revocation_set(&[]).unwrap();
        assert_eq!(
            judge_revocation(
                &public,
                &[7u8; 32],
                Some(&epoch),
                Some(&signed),
                None,
                Some(&prove_revocation(&empty, &[7u8; 32]))
            ),
            RevocationVerdict::Malformed {
                reason: REASON_PROOF_ROOT
            }
        );
        // Tampered epoch (count) breaks the signature.
        let mut tampered = epoch;
        tampered.revoked_count = 0;
        assert_eq!(
            judge_revocation(
                &public,
                &live_id,
                Some(&tampered),
                Some(&signed),
                None,
                Some(&proof)
            ),
            RevocationVerdict::Malformed {
                reason: REASON_EPOCH_SIGNATURE
            }
        );
        // Untrusted key.
        let (_, other) = {
            let k = SlhDsaSigningKey::from_seeds(&[4u8; 32], &[5u8; 32], &[6u8; 32]);
            let p: SbtPqPublicKey = k.public_key_bytes().try_into().unwrap();
            (k, p)
        };
        assert_eq!(
            judge_revocation(
                &other,
                &live_id,
                Some(&epoch),
                Some(&signed),
                None,
                Some(&proof)
            ),
            RevocationVerdict::Malformed {
                reason: REASON_EPOCH_SIGNATURE
            }
        );
    }

    #[test]
    fn transition_recomputes_root_and_chains() {
        let genesis = genesis_epoch(1_765_000_000);
        check_epoch_transition(None, &genesis, &[]).unwrap();
        let records = [([7u8; 32], [5u8; 32])];
        let next = epoch_with(&records, 1, [4u8; 32]);
        check_epoch_transition(Some((&genesis, &[4u8; 32])), &next, &records).unwrap();
        // Root the DB merely asserts (empty root, one record) refuses.
        let mut lying = next;
        lying.set_root = genesis.set_root;
        assert_eq!(
            check_epoch_transition(Some((&genesis, &[4u8; 32])), &lying, &records),
            Err(REASON_PROOF_ROOT)
        );
        // Skipped epoch and broken chain refuse by name.
        let skipped = epoch_with(&records, 2, [4u8; 32]);
        assert_eq!(
            check_epoch_transition(Some((&genesis, &[4u8; 32])), &skipped, &records),
            Err(REASON_ROLLBACK)
        );
        assert_eq!(
            check_epoch_transition(Some((&genesis, &[3u8; 32])), &next, &records),
            Err(REASON_EQUIVOCATION)
        );
        // Duplicate records refuse.
        assert_eq!(
            build_revocation_set(&[([7u8; 32], [5u8; 32]), ([7u8; 32], [6u8; 32])]).err(),
            Some(RevocationSetError::DuplicateCommitId)
        );
    }
}
