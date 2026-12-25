//! Record-level inclusion and exclusion proofs against a `manifest_root`.
//!
//! A [`RecordProofBundle`] is a self-describing, serializable artifact: it names
//! the dataset/version, the record, the `manifest_root` it is relative to, and
//! carries the underlying Olympus SMT proof. Verification re-derives the tree
//! key from the human-readable `(shard_id, record_id, version)` and checks it
//! equals the proof's key — so a valid proof for *some* leaf cannot be
//! mislabelled as a different record — then defers to the canonical
//! [`olympus_crypto::smt`] verifiers, anchored to the caller-supplied root.

use serde::{Deserialize, Serialize};

use olympus_crypto::smt::{verify_existence_proof, verify_nonexistence_proof, Proof};

use crate::commit::{record_tree_key, SealedManifest};
use crate::{decode_hash32, DatasetManifest, ManifestError, Result, MANIFEST_SCHEMA};

/// Schema tag for a record proof bundle.
pub const RECORD_PROOF_SCHEMA: &str = "olympus.record-proof/v1";

/// Whether a bundle proves a record is in, or absent from, the dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofKind {
    /// The record is committed in the dataset version.
    Inclusion,
    /// The record is not committed in the dataset version.
    Exclusion,
}

/// A self-contained, offline-verifiable record proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordProofBundle {
    /// Always [`RECORD_PROOF_SCHEMA`].
    pub schema: String,
    /// Dataset the proof is about.
    pub dataset_id: String,
    /// Dataset version the proof is about.
    pub version: u64,
    /// Lower-hex `manifest_root` this proof reconstructs (also present inside the
    /// SMT proof; carried here for convenience and cross-checked on verify).
    pub manifest_root: String,
    /// Shard the record belongs (or would belong) to.
    pub shard_id: String,
    /// The record identifier.
    pub record_id: String,
    /// The record version folded into the key.
    pub record_version: u64,
    /// Inclusion or exclusion.
    pub kind: ProofKind,
    /// For inclusion: the committed lower-hex content hash. Empty for exclusion.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_hash: String,
    /// The underlying Olympus SMT membership proof.
    pub smt_proof: Proof,
}

impl SealedManifest {
    /// Produce an inclusion proof for `(shard_id, record_id, version)`.
    ///
    /// Errors with [`ManifestError::RecordNotFound`] if the record is not in the
    /// sealed dataset (use [`prove_exclusion`](Self::prove_exclusion) instead).
    pub fn prove_inclusion(
        &self,
        shard_id: &str,
        record_id: &str,
        version: u64,
    ) -> Result<RecordProofBundle> {
        let key = record_tree_key(shard_id, record_id, version);
        match self.batch.prove(&key) {
            Proof::Existence(p) => {
                let content_hash = hex::encode(p.value_hash);
                Ok(RecordProofBundle {
                    schema: RECORD_PROOF_SCHEMA.to_string(),
                    dataset_id: self.manifest.dataset_id.clone(),
                    version: self.manifest.version,
                    manifest_root: self.manifest.manifest_root.clone(),
                    shard_id: shard_id.to_string(),
                    record_id: record_id.to_string(),
                    record_version: version,
                    kind: ProofKind::Inclusion,
                    content_hash,
                    smt_proof: Proof::Existence(p),
                })
            }
            Proof::NonExistence(_) => Err(ManifestError::RecordNotFound {
                shard_id: shard_id.to_string(),
                record_id: record_id.to_string(),
            }),
        }
    }

    /// Produce an exclusion (non-membership) proof for `(shard_id, record_id,
    /// version)`.
    ///
    /// Errors with [`ManifestError::RecordPresent`] if the record *is* in the
    /// sealed dataset.
    pub fn prove_exclusion(
        &self,
        shard_id: &str,
        record_id: &str,
        version: u64,
    ) -> Result<RecordProofBundle> {
        let key = record_tree_key(shard_id, record_id, version);
        match self.batch.prove(&key) {
            Proof::NonExistence(p) => Ok(RecordProofBundle {
                schema: RECORD_PROOF_SCHEMA.to_string(),
                dataset_id: self.manifest.dataset_id.clone(),
                version: self.manifest.version,
                manifest_root: self.manifest.manifest_root.clone(),
                shard_id: shard_id.to_string(),
                record_id: record_id.to_string(),
                record_version: version,
                kind: ProofKind::Exclusion,
                content_hash: String::new(),
                smt_proof: Proof::NonExistence(p),
            }),
            Proof::Existence(_) => Err(ManifestError::RecordPresent {
                shard_id: shard_id.to_string(),
                record_id: record_id.to_string(),
            }),
        }
    }
}

/// Outcome of verifying a [`RecordProofBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The proof is valid and anchored to the expected root.
    Valid,
    /// The proof's claimed root does not match the expected (anchored) root.
    RootMismatch,
    /// The `(shard_id, record_id, version)` does not match the proof's key,
    /// or (inclusion) the bundle's `shard_id` is not the leaf's `shard_id`.
    KeyMismatch,
    /// For inclusion: the stated content hash disagrees with the committed leaf.
    ContentMismatch,
    /// The proof kind disagrees with the SMT proof variant.
    KindMismatch,
    /// The SMT membership proof itself did not verify.
    SmtInvalid,
    /// A human-readable label (bundle/manifest schema, dataset, version, or
    /// manifest metadata provenance) disagrees with the proof/manifest it
    /// claims to describe.
    LabelMismatch,
}

impl Verdict {
    /// `true` only for [`Verdict::Valid`].
    pub fn is_valid(self) -> bool {
        matches!(self, Verdict::Valid)
    }
}

/// Verify a record proof against an **authenticated** `expected_root` (e.g. a
/// `manifest_root` read from a ledger-anchored manifest blob). Returns a
/// [`Verdict`] describing the first failing check, or [`Verdict::Valid`].
///
/// The caller is responsible for establishing that `expected_root` is the real
/// committed root (by hashing the anchored manifest document); this function
/// proves the record relationship *given* that root.
pub fn verify(bundle: &RecordProofBundle, expected_root: &[u8; 32]) -> Result<Verdict> {
    if bundle.schema != RECORD_PROOF_SCHEMA {
        return Ok(Verdict::LabelMismatch);
    }
    let claimed_root = decode_hash32("manifest_root", &bundle.manifest_root)?;
    if &claimed_root != expected_root {
        return Ok(Verdict::RootMismatch);
    }

    // Bind the human-readable identity to the tree position.
    let expected_key = record_tree_key(&bundle.shard_id, &bundle.record_id, bundle.record_version);

    match (bundle.kind, &bundle.smt_proof) {
        (ProofKind::Inclusion, Proof::Existence(p)) => {
            // The key carries only a 64-bit projection of the shard, so two
            // shard ids can share a prefix (about 2^32 work). The leaf binds
            // the full shard id: require it to be the one this bundle names,
            // or a proof for a record in shard B verifies relabelled as shard
            // A (deep audit M6-P2-1).
            if p.shard_id != bundle.shard_id || p.key != expected_key {
                return Ok(Verdict::KeyMismatch);
            }
            // The stated content hash must equal the committed leaf value.
            let stated = decode_hash32("content_hash", &bundle.content_hash)?;
            if p.value_hash != stated {
                return Ok(Verdict::ContentMismatch);
            }
            if verify_existence_proof(p, expected_root) {
                Ok(Verdict::Valid)
            } else {
                Ok(Verdict::SmtInvalid)
            }
        }
        (ProofKind::Exclusion, Proof::NonExistence(p)) => {
            if p.key != expected_key {
                return Ok(Verdict::KeyMismatch);
            }
            if verify_nonexistence_proof(p, expected_root) {
                Ok(Verdict::Valid)
            } else {
                Ok(Verdict::SmtInvalid)
            }
        }
        _ => Ok(Verdict::KindMismatch),
    }
}

/// Verify a record proof against a manifest document, binding every label:
/// bundle and manifest schemas, dataset, version, and — for inclusion, where
/// the SMT proof carries the leaf-bound provenance triple — the manifest
/// metadata `parser_id` / `canonical_parser_version` / `model_hash` against
/// that triple — and, for inclusion, that the bundle's shard is one the
/// manifest lists. Any mismatch is [`Verdict::LabelMismatch`], never a warning
/// followed by `Valid`. (Exclusion proofs carry no provenance triple; their
/// labels are still bound to the manifest, and they may name a shard the
/// manifest does not list, since a record is truly absent from it.)
///
/// This is a structural check against a caller-supplied document: the
/// manifest is **not authenticated** here, so [`Verdict::Valid`] from this
/// function alone must not be rendered as an anchored `VALID` verdict. The
/// caller must pin `manifest.manifest_root` to a root obtained out of band
/// (or hash the anchored blob) before claiming validity (audit M9).
pub fn verify_against_manifest(
    bundle: &RecordProofBundle,
    manifest: &DatasetManifest,
) -> Result<Verdict> {
    if manifest.schema != MANIFEST_SCHEMA
        || bundle.schema != RECORD_PROOF_SCHEMA
        || bundle.dataset_id != manifest.dataset_id
        || bundle.version != manifest.version
    {
        return Ok(Verdict::LabelMismatch);
    }
    if let (ProofKind::Inclusion, Proof::Existence(p)) = (bundle.kind, &bundle.smt_proof) {
        // An included record's shard must be one the manifest lists. An
        // exclusion may name any shard: a record is truly absent from a shard
        // the dataset does not have.
        if !manifest
            .shards
            .iter()
            .any(|s| s.shard_id == bundle.shard_id)
        {
            return Ok(Verdict::LabelMismatch);
        }
        let m = &manifest.metadata;
        if p.parser_id != m.parser_id
            || p.canonical_parser_version != m.canonical_parser_version
            || p.model_hash != m.model_hash
        {
            return Ok(Verdict::LabelMismatch);
        }
    }
    verify(bundle, &manifest.root_bytes()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::seal;
    use crate::{DatasetMetadata, RecordEntry, RecordIndex, ShardRecords};

    fn sealed() -> SealedManifest {
        let index = RecordIndex {
            shards: vec![ShardRecords {
                shard_id: "alpha".to_string(),
                records: vec![
                    RecordEntry {
                        record_id: "a-1".to_string(),
                        content_hash: "11".repeat(32),
                        version: 1,
                        byte_size: None,
                    },
                    RecordEntry {
                        record_id: "a-2".to_string(),
                        content_hash: "22".repeat(32),
                        version: 1,
                        byte_size: None,
                    },
                ],
            }],
        };
        seal("ds", 1, 0, DatasetMetadata::default(), &index).unwrap()
    }

    #[test]
    fn inclusion_proof_roundtrips() {
        let s = sealed();
        let root = s.manifest_root();
        let bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        assert_eq!(bundle.kind, ProofKind::Inclusion);
        assert_eq!(bundle.content_hash, "11".repeat(32));
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::Valid);
        // Serializes and verifies after a round-trip.
        let json = serde_json::to_vec(&bundle).unwrap();
        let back: RecordProofBundle = serde_json::from_slice(&json).unwrap();
        assert_eq!(verify(&back, &root).unwrap(), Verdict::Valid);
    }

    #[test]
    fn exclusion_proof_roundtrips() {
        let s = sealed();
        let root = s.manifest_root();
        let bundle = s.prove_exclusion("alpha", "absent", 1).unwrap();
        assert_eq!(bundle.kind, ProofKind::Exclusion);
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::Valid);
    }

    #[test]
    fn cannot_prove_inclusion_of_absent_record() {
        let s = sealed();
        let err = s.prove_inclusion("alpha", "absent", 1).unwrap_err();
        assert!(matches!(err, ManifestError::RecordNotFound { .. }));
    }

    #[test]
    fn cannot_prove_exclusion_of_present_record() {
        let s = sealed();
        let err = s.prove_exclusion("alpha", "a-1", 1).unwrap_err();
        assert!(matches!(err, ManifestError::RecordPresent { .. }));
    }

    #[test]
    fn wrong_root_is_rejected() {
        let s = sealed();
        let bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        assert_eq!(verify(&bundle, &[0u8; 32]).unwrap(), Verdict::RootMismatch);
    }

    #[test]
    fn relabeled_record_id_is_rejected() {
        // A valid inclusion proof for a-1 cannot be passed off as a-2: the key
        // re-derivation from the (false) record_id won't match the proof key.
        let s = sealed();
        let root = s.manifest_root();
        let mut bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        bundle.record_id = "a-2".to_string();
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::KeyMismatch);
    }

    #[test]
    fn tampered_content_hash_is_rejected() {
        let s = sealed();
        let root = s.manifest_root();
        let mut bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        bundle.content_hash = "99".repeat(32);
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::ContentMismatch);
    }

    #[test]
    fn mismatched_kind_is_rejected() {
        let s = sealed();
        let root = s.manifest_root();
        let mut bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        bundle.kind = ProofKind::Exclusion;
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::KindMismatch);
    }
    #[test]
    fn relabelled_bundle_and_manifest_labels_fail_closed() {
        let s = sealed();
        let root = s.manifest_root();
        let bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        assert_eq!(
            verify_against_manifest(&bundle, &s.manifest).unwrap(),
            Verdict::Valid
        );

        // Bundle schema / dataset / version relabels (Slice 4 M5).
        for mutate in [
            |b: &mut RecordProofBundle| b.schema = "olympus.record-proof/v9".to_string(),
            |b: &mut RecordProofBundle| b.dataset_id = "other".to_string(),
            |b: &mut RecordProofBundle| b.version = 42,
        ] {
            let mut b = bundle.clone();
            mutate(&mut b);
            assert_eq!(
                verify_against_manifest(&b, &s.manifest).unwrap(),
                Verdict::LabelMismatch
            );
        }
        // Schema is also bound by the root-only verifier.
        let mut b = bundle.clone();
        b.schema = "bogus".to_string();
        assert_eq!(verify(&b, &root).unwrap(), Verdict::LabelMismatch);

        // Manifest metadata claiming a model the root was not built with.
        let mut manifest = s.manifest.clone();
        manifest.metadata.model_hash = "model-X-CLAIMED".to_string();
        assert_eq!(
            verify_against_manifest(&bundle, &manifest).unwrap(),
            Verdict::LabelMismatch
        );
        // Manifest schema relabel.
        let mut manifest = s.manifest.clone();
        manifest.schema = "bogus".to_string();
        assert_eq!(
            verify_against_manifest(&bundle, &manifest).unwrap(),
            Verdict::LabelMismatch
        );
    }

    /// Two shard ids whose 64-bit SMT prefixes are equal (found by the deep
    /// audit in 59 s on 4 cores). Their tree keys for the same record coincide.
    const COLLIDING_A: &str = "s-d3b6a4065e6fe7fd";
    const COLLIDING_B: &str = "s-3f84e6b3a20a5379";

    fn sealed_in(shard_id: &str) -> SealedManifest {
        let index = RecordIndex {
            shards: vec![ShardRecords {
                shard_id: shard_id.to_string(),
                records: vec![RecordEntry {
                    record_id: "r-1".to_string(),
                    content_hash: "33".repeat(32),
                    version: 1,
                    byte_size: None,
                }],
            }],
        };
        seal("ds", 1, 0, DatasetMetadata::default(), &index).unwrap()
    }

    #[test]
    fn colliding_pair_really_shares_a_prefix() {
        assert_eq!(
            olympus_crypto::smt::shard_prefix(COLLIDING_A),
            olympus_crypto::smt::shard_prefix(COLLIDING_B)
        );
        assert_eq!(
            record_tree_key(COLLIDING_A, "r-1", 1),
            record_tree_key(COLLIDING_B, "r-1", 1)
        );
    }

    #[test]
    fn inclusion_relabelled_to_a_colliding_shard_is_rejected() {
        // Deep audit M6-P2-1: the derived key matches because the prefixes
        // collide, so only the in-leaf shard id can tell the shards apart.
        let s = sealed_in(COLLIDING_B);
        let root = s.manifest_root();
        let bundle = s.prove_inclusion(COLLIDING_B, "r-1", 1).unwrap();
        assert_eq!(verify(&bundle, &root).unwrap(), Verdict::Valid);

        let mut relabelled = bundle.clone();
        relabelled.shard_id = COLLIDING_A.to_string();
        assert_eq!(verify(&relabelled, &root).unwrap(), Verdict::KeyMismatch);

        // The manifest does not list shard A, so the label check refuses first.
        assert_eq!(
            verify_against_manifest(&relabelled, &s.manifest).unwrap(),
            Verdict::LabelMismatch
        );
        // A manifest edited to list A (the root is unchanged) still fails on
        // the in-leaf shard id.
        let mut manifest = s.manifest.clone();
        manifest.shards[0].shard_id = COLLIDING_A.to_string();
        assert_eq!(
            verify_against_manifest(&relabelled, &manifest).unwrap(),
            Verdict::KeyMismatch
        );
    }

    #[test]
    fn inclusion_for_a_shard_the_manifest_does_not_list_is_rejected() {
        let s = sealed();
        let bundle = s.prove_inclusion("alpha", "a-1", 1).unwrap();
        let mut manifest = s.manifest.clone();
        manifest.shards[0].shard_id = "beta".to_string();
        assert_eq!(
            verify_against_manifest(&bundle, &manifest).unwrap(),
            Verdict::LabelMismatch
        );
    }

    #[test]
    fn exclusion_for_an_unlisted_shard_still_verifies() {
        // A record is truly absent from a shard the dataset does not have.
        let s = sealed();
        let bundle = s.prove_exclusion("gamma", "g-1", 1).unwrap();
        assert_eq!(
            verify_against_manifest(&bundle, &s.manifest).unwrap(),
            Verdict::Valid
        );
    }

    #[test]
    fn seal_refuses_shards_sharing_a_prefix() {
        let index = RecordIndex {
            shards: [COLLIDING_A, COLLIDING_B]
                .into_iter()
                .map(|shard_id| ShardRecords {
                    shard_id: shard_id.to_string(),
                    records: vec![RecordEntry {
                        record_id: "r-1".to_string(),
                        content_hash: "33".repeat(32),
                        version: 1,
                        byte_size: None,
                    }],
                })
                .collect(),
        };
        let err = seal("ds", 1, 0, DatasetMetadata::default(), &index).unwrap_err();
        match err {
            ManifestError::ShardPrefixCollision { first, second } => {
                assert_eq!(first, COLLIDING_A);
                assert_eq!(second, COLLIDING_B);
            }
            other => panic!("expected ShardPrefixCollision, got {other:?}"),
        }
    }
}
