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
/// count claims. Two distinct commit IDs that share the 24 bytes the tree
/// key keeps would overwrite one leaf, so they are refused too.
pub fn build_revocation_set(
    records: &[([u8; 32], [u8; 32])],
) -> Result<SparseMerkleTree, RevocationSetError> {
    let mut set = RevocationSet::default();
    for record in records {
        set.insert(record)?;
    }
    Ok(set.tree)
}

/// A revocation-set tree under construction, with the full commit IDs it
/// holds so a duplicate and a tree-key collision refuse by different names.
#[derive(Default)]
struct RevocationSet {
    tree: SparseMerkleTree,
    commit_ids: std::collections::BTreeSet<[u8; 32]>,
}

impl RevocationSet {
    fn insert(
        &mut self,
        (commit_id, revoke_digest): &([u8; 32], [u8; 32]),
    ) -> Result<(), RevocationSetError> {
        if self.commit_ids.contains(commit_id) {
            return Err(RevocationSetError::DuplicateCommitId);
        }
        let key = shard_record_key(REVOCATION_SHARD_ID, commit_id);
        if self.tree.get(&key).is_some() {
            return Err(RevocationSetError::KeyCollision);
        }
        self.commit_ids.insert(*commit_id);
        self.tree.update(
            key,
            *revoke_digest,
            REVOCATION_SHARD_ID,
            REVOCATION_LEAF_PARSER_ID,
            REVOCATION_LEAF_PARSER_VERSION,
            REVOCATION_LEAF_MODEL_HASH,
        );
        Ok(())
    }

    fn root(&self) -> [u8; 32] {
        self.tree.shard_subtree_root(REVOCATION_SHARD_ID)
    }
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
    /// Two distinct commit IDs map to the same revocation-set tree key.
    KeyCollision,
}

impl std::fmt::Display for RevocationSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateCommitId => write!(f, "duplicate commit_id in revocation set"),
            Self::KeyCollision => {
                write!(f, "distinct commit_ids share one revocation-set tree key")
            }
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
pub const REASON_NOT_APPEND_ONLY: &str = "revocation_epoch_not_append_only";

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
/// epoch increments by one, prev digest chains, the count grows by exactly
/// one (genesis is the empty set), the records minus the last one rebuild
/// the predecessor's root, and the full list rebuilds the successor's root
/// (a checkpoint must not sign a root the DB merely asserts — same rule as
/// slice 3 M3). `records` is in epoch order, newest last.
pub fn check_epoch_transition(
    prev: Option<(&RevocationEpoch, &[u8; 32])>, // (epoch, its digest)
    next: &RevocationEpoch,
    records: &[([u8; 32], [u8; 32])],
) -> Result<(), &'static str> {
    let expected = successor_position(prev)?;
    if next.epoch != expected.epoch {
        return Err(REASON_ROLLBACK);
    }
    if next.prev_epoch_digest != expected.prev_epoch_digest {
        return Err(if prev.is_none() {
            REASON_ROLLBACK
        } else {
            REASON_EQUIVOCATION
        });
    }
    if next.revoked_count != expected.revoked_count {
        return Err(REASON_COUNT);
    }
    if transition_root(prev.map(|(epoch, _)| epoch), records)? != next.set_root {
        return Err(REASON_PROOF_ROOT);
    }
    Ok(())
}

/// Build the successor of `prev` over `records` (in epoch order, newest
/// last) with one tree build, enforcing the same rules as
/// [`check_epoch_transition`]. Producers sign what this returns.
pub fn next_revocation_epoch(
    prev: Option<(&RevocationEpoch, &[u8; 32])>,
    records: &[([u8; 32], [u8; 32])],
    issued_at_unix: i64,
) -> Result<RevocationEpoch, &'static str> {
    let mut next = successor_position(prev)?;
    next.set_root = transition_root(prev.map(|(epoch, _)| epoch), records)?;
    next.issued_at_unix = issued_at_unix;
    Ok(next)
}

/// Epoch number, predecessor digest and count a successor must carry.
/// `set_root` and `issued_at_unix` are left for the caller.
fn successor_position(
    prev: Option<(&RevocationEpoch, &[u8; 32])>,
) -> Result<RevocationEpoch, &'static str> {
    let Some((prev_epoch, prev_digest)) = prev else {
        return Ok(RevocationEpoch {
            epoch: 0,
            prev_epoch_digest: GENESIS_PREV_DIGEST,
            set_root: [0u8; 32],
            revoked_count: 0,
            issued_at_unix: 0,
        });
    };
    Ok(RevocationEpoch {
        epoch: prev_epoch.epoch.checked_add(1).ok_or(REASON_ROLLBACK)?,
        prev_epoch_digest: *prev_digest,
        set_root: [0u8; 32],
        revoked_count: prev_epoch
            .revoked_count
            .checked_add(1)
            .ok_or(REASON_COUNT)?,
        issued_at_unix: 0,
    })
}

/// Rebuild the successor root from `records`, first checking that all but
/// the newest record rebuild `prev`'s root, so a successor can only append.
fn transition_root(
    prev: Option<&RevocationEpoch>,
    records: &[([u8; 32], [u8; 32])],
) -> Result<[u8; 32], &'static str> {
    let expected_len = prev.map_or(Some(0), |epoch| epoch.revoked_count.checked_add(1));
    if expected_len != Some(records.len() as u64) {
        return Err(REASON_COUNT);
    }
    let mut set = RevocationSet::default();
    let (prefix, newest) = match prev {
        None => (records, &[][..]),
        Some(_) => records.split_at(records.len() - 1),
    };
    for record in prefix {
        set.insert(record).map_err(|_| REASON_PROOF_ROOT)?;
    }
    if let Some(prev) = prev {
        if set.root() != prev.set_root {
            return Err(REASON_NOT_APPEND_ONLY);
        }
    }
    for record in newest {
        set.insert(record).map_err(|_| REASON_PROOF_ROOT)?;
    }
    Ok(set.root())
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

    #[test]
    fn existence_proof_with_foreign_provenance_is_malformed_by_shape() {
        let (key, public) = authority();
        let revoked_id = [7u8; 32];
        let records = [(revoked_id, [5u8; 32])];
        let epoch = epoch_with(&records, 1, [4u8; 32]);
        let signed = sign_revocation_epoch(&key, &epoch, &[8u8; 32]).unwrap();
        let tree = build_revocation_set(&records).unwrap();
        let Proof::Existence(genuine) = prove_revocation(&tree, &revoked_id) else {
            panic!("revoked credential must have an existence proof");
        };
        // Each provenance field is checked on its own: changing any single
        // one refuses by shape, never by root or as revoked.
        let edits: [fn(&mut ExistenceProof); 4] = [
            |p| p.shard_id = "other-shard".to_owned(),
            |p| p.parser_id = "other-parser".to_owned(),
            |p| p.canonical_parser_version = "v2".to_owned(),
            |p| p.model_hash = "other-model".to_owned(),
        ];
        for edit in edits {
            let mut forged = genuine.clone();
            edit(&mut forged);
            assert_eq!(
                judge_revocation(
                    &public,
                    &revoked_id,
                    Some(&epoch),
                    Some(&signed),
                    None,
                    Some(&Proof::Existence(forged))
                ),
                RevocationVerdict::Malformed {
                    reason: REASON_PROOF_SHAPE
                }
            );
        }
    }

    #[test]
    fn genesis_must_be_epoch_zero_over_the_empty_set() {
        let genesis = genesis_epoch(1_765_000_000);
        let mut chained = genesis;
        chained.prev_epoch_digest = [4u8; 32];
        assert_eq!(
            check_epoch_transition(None, &chained, &[]),
            Err(REASON_ROLLBACK)
        );
        let mut later = genesis;
        later.epoch = 1;
        assert_eq!(
            check_epoch_transition(None, &later, &[]),
            Err(REASON_ROLLBACK)
        );
        // A genesis epoch over one record, with a root that matches it.
        let records = [([7u8; 32], [5u8; 32])];
        let populated = epoch_with(&records, 0, GENESIS_PREV_DIGEST);
        assert_eq!(
            check_epoch_transition(None, &populated, &records),
            Err(REASON_COUNT)
        );
    }

    #[test]
    fn successor_appends_exactly_one_record_to_the_predecessor_set() {
        let a = ([7u8; 32], [5u8; 32]);
        let b = ([8u8; 32], [5u8; 32]);
        let c = ([9u8; 32], [5u8; 32]);
        let first = epoch_with(&[a], 1, [4u8; 32]);
        // Same one-record set signed again as epoch 2: no new revocation.
        let repeat = epoch_with(&[a], 2, [6u8; 32]);
        assert_eq!(
            check_epoch_transition(Some((&first, &[6u8; 32])), &repeat, &[a]),
            Err(REASON_COUNT)
        );
        // {a} followed by {b, c}: right count, but a was dropped.
        let replaced = epoch_with(&[b, c], 2, [6u8; 32]);
        assert_eq!(
            check_epoch_transition(Some((&first, &[6u8; 32])), &replaced, &[b, c]),
            Err(REASON_NOT_APPEND_ONLY)
        );
        // Control: {a} followed by {a, b}.
        let appended = epoch_with(&[a, b], 2, [6u8; 32]);
        check_epoch_transition(Some((&first, &[6u8; 32])), &appended, &[a, b]).unwrap();
        // The producer's single-build constructor yields the same statement.
        assert_eq!(
            next_revocation_epoch(Some((&first, &[6u8; 32])), &[a, b], appended.issued_at_unix),
            Ok(appended)
        );
        assert_eq!(
            next_revocation_epoch(Some((&first, &[6u8; 32])), &[b, c], 0),
            Err(REASON_NOT_APPEND_ONLY)
        );
        let genesis = genesis_epoch(1_765_000_000);
        assert_eq!(next_revocation_epoch(None, &[], 1_765_000_000), Ok(genesis));
    }

    #[test]
    fn predecessor_at_the_last_epoch_has_no_successor() {
        let records = [([7u8; 32], [5u8; 32])];
        let mut last = epoch_with(&records, u64::MAX, [4u8; 32]);
        last.revoked_count = 0;
        let mut wrapped = epoch_with(&records, 0, [6u8; 32]);
        wrapped.revoked_count = 1;
        assert_eq!(
            check_epoch_transition(Some((&last, &[6u8; 32])), &wrapped, &records),
            Err(REASON_ROLLBACK)
        );
        assert_eq!(
            next_revocation_epoch(Some((&last, &[6u8; 32])), &records, 0),
            Err(REASON_ROLLBACK)
        );
    }

    #[test]
    fn distinct_commit_ids_sharing_a_tree_key_are_refused() {
        let mut first = [7u8; 32];
        let mut second = [7u8; 32];
        first[31] = 1;
        second[31] = 2;
        assert_eq!(
            shard_record_key(REVOCATION_SHARD_ID, &first),
            shard_record_key(REVOCATION_SHARD_ID, &second)
        );
        assert_eq!(
            build_revocation_set(&[(first, [5u8; 32]), (second, [6u8; 32])]).err(),
            Some(RevocationSetError::KeyCollision)
        );
        let genesis = genesis_epoch(1_765_000_000);
        assert_eq!(
            next_revocation_epoch(Some((&genesis, &[4u8; 32])), &[(first, [5u8; 32])], 0)
                .map(|epoch| epoch.revoked_count),
            Ok(1)
        );
    }

    #[test]
    fn set_errors_name_their_cause() {
        assert_eq!(
            RevocationSetError::DuplicateCommitId.to_string(),
            "duplicate commit_id in revocation set"
        );
        assert_eq!(
            RevocationSetError::KeyCollision.to_string(),
            "distinct commit_ids share one revocation-set tree key"
        );
    }
}
