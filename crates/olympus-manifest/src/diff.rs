//! Incremental version commits: `v2 = v1 − removed + added`, with a proof
//! linking the two versions.
//!
//! Daily dataset curation is unaffordable if every version is a fresh full
//! commit. A [`ManifestDiff`] records exactly which records were added and
//! removed relative to a parent version and commits to that change set with a
//! domain-separated [`diff_root`](ManifestDiff::diff_root). The child manifest
//! then carries:
//!
//! * a [`ParentRef`](crate::ParentRef) binding the parent's `manifest_root`, and
//! * a [`DiffSummary`](crate::DiffSummary) carrying the `diff_root`.
//!
//! Together these give a **structural** version link (cheap, O(1) to check). The
//! **record-level** guarantee — that the child truly is the parent minus the
//! removed set plus the added set — is established on demand: each removed
//! record has an inclusion proof in the parent and an exclusion proof in the
//! child; each added record, the reverse. The redaction circuit is the natural
//! ZK pairing for the "removed" half (a removal is a redaction).
//!
//! The `diff_root` domain `OLY:MANIFEST:DIFF:V2` is a manifest-layer commitment,
//! independent of (and disjoint from) the protocol SMT leaf/node domains. V2
//! binds the diff endpoints (dataset, versions, roots, record counts) into the
//! commitment; V1 bound only the change set, so a diff could be re-pointed at
//! other endpoints. A record whose content hash changes under the same
//! identity is a removal of the old hash plus an addition of the new one, so
//! an in-place edit is never invisible in the change set.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use olympus_crypto::length_prefixed;

use crate::commit::SealedManifest;
use crate::proof::{verify, ProofKind, RecordProofBundle, Verdict};
use crate::{decode_hash32, DatasetManifest, DiffSummary, ManifestError, RecordIndex, Result};

/// Domain-separation tag for the manifest change-set commitment (`diff_root`).
/// Manifest-layer; disjoint from the protocol SMT domains in `olympus-crypto`.
pub const DIFF_DOMAIN: &[u8] = b"OLY:MANIFEST:DIFF:V2";

/// One record added or removed between two dataset versions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    /// Owning shard.
    pub shard_id: String,
    /// Record identifier.
    pub record_id: String,
    /// Record version.
    pub version: u64,
    /// Lower-hex content hash (the parent's value for removals, the child's for
    /// additions). Bound into `diff_root`.
    pub content_hash: String,
}

/// The change set between a parent and child dataset version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestDiff {
    /// Dataset both endpoints belong to. Bound into `diff_root`; a diff
    /// artifact without it (pre-V2) fails verification closed.
    #[serde(default)]
    pub dataset_id: String,
    /// Parent version number.
    pub parent_version: u64,
    /// Parent `manifest_root` (lower-hex).
    pub parent_root: String,
    /// Child version number.
    pub child_version: u64,
    /// Child `manifest_root` (lower-hex).
    pub child_root: String,
    /// Parent total record count. Bound into `diff_root` and reconciled by
    /// [`verify_link`]: `child = parent - removed + added`.
    #[serde(default)]
    pub parent_record_count: u64,
    /// Child total record count.
    #[serde(default)]
    pub child_record_count: u64,
    /// Records present in the child but not the parent.
    pub added: Vec<RecordRef>,
    /// Records present in the parent but not the child.
    pub removed: Vec<RecordRef>,
}

/// Kind byte for a change-set entry, fixing its position in the commitment.
const KIND_REMOVE: u8 = 0;
const KIND_ADD: u8 = 1;

impl ManifestDiff {
    /// Reject change sets a genuine [`compute_diff`] cannot produce: duplicate
    /// entries, one identity added (or removed) with two hashes, or an
    /// identity both removed and added with the *same* hash (a no-op dressed
    /// as change). A modified record — same identity, different hash — is the
    /// one legitimate remove+add pair.
    pub fn validate(&self) -> Result<()> {
        use std::collections::HashMap;
        type Id<'a> = (&'a str, &'a str, u64);
        let mut seen: HashMap<(u8, Id), &str> = HashMap::new();
        let mut removed_hash: HashMap<Id, &str> = HashMap::new();
        let mut added_hash: HashMap<Id, &str> = HashMap::new();
        for (kind, refs) in [(KIND_REMOVE, &self.removed), (KIND_ADD, &self.added)] {
            for r in refs {
                let id = (r.shard_id.as_str(), r.record_id.as_str(), r.version);
                if seen.insert((kind, id), &r.content_hash).is_some() {
                    return Err(ManifestError::InvalidDiff(format!(
                        "duplicate {} entry for {}/{}/v{}",
                        if kind == KIND_ADD { "added" } else { "removed" },
                        r.shard_id,
                        r.record_id,
                        r.version
                    )));
                }
                let map = if kind == KIND_ADD {
                    &mut added_hash
                } else {
                    &mut removed_hash
                };
                if let Some(prev) = map.insert(id, &r.content_hash) {
                    if prev != r.content_hash {
                        return Err(ManifestError::InvalidDiff(format!(
                            "conflicting {} hashes for {}/{}/v{}",
                            if kind == KIND_ADD { "added" } else { "removed" },
                            r.shard_id,
                            r.record_id,
                            r.version
                        )));
                    }
                }
            }
        }
        for (id, old) in &removed_hash {
            if let Some(new) = added_hash.get(id) {
                if old == new {
                    return Err(ManifestError::InvalidDiff(format!(
                        "record {}/{}/v{} both removed and added with the same hash",
                        id.0, id.1, id.2
                    )));
                }
            }
        }
        Ok(())
    }

    /// Commitment over the endpoints and the ordered change set.
    ///
    /// ```text
    /// BLAKE3(
    ///     "OLY:MANIFEST:DIFF:V2" ||
    ///     lp(dataset_id) ||
    ///     u64_be(parent_version) || parent_root[32] || u64_be(parent_record_count) ||
    ///     u64_be(child_version)  || child_root[32]  || u64_be(child_record_count) ||
    ///     u32_be(count) ||
    ///     for each entry sorted by (kind, shard_id, record_id, version):
    ///         u8(kind) || lp(shard_id) || lp(record_id) || u64_be(version) || content_hash[32]
    /// )
    /// ```
    ///
    /// Binding the endpoints stops a diff artifact being re-pointed at other
    /// versions/roots/counts than the ones it was computed between. The kind
    /// byte and length prefixes make the preimage unambiguous; sorting makes
    /// it order-independent. Errors on a malformed hash or an invalid
    /// change set ([`validate`](Self::validate)).
    pub fn diff_root(&self) -> Result<[u8; 32]> {
        self.validate()?;
        let mut entries: BTreeSet<(u8, &RecordRef)> = BTreeSet::new();
        for r in &self.removed {
            entries.insert((KIND_REMOVE, r));
        }
        for r in &self.added {
            entries.insert((KIND_ADD, r));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(DIFF_DOMAIN);
        hasher.update(&length_prefixed(self.dataset_id.as_bytes()));
        hasher.update(&self.parent_version.to_be_bytes());
        hasher.update(&decode_hash32("parent_root", &self.parent_root)?);
        hasher.update(&self.parent_record_count.to_be_bytes());
        hasher.update(&self.child_version.to_be_bytes());
        hasher.update(&decode_hash32("child_root", &self.child_root)?);
        hasher.update(&self.child_record_count.to_be_bytes());
        hasher.update(&(entries.len() as u32).to_be_bytes());
        for (kind, r) in &entries {
            let ch = decode_hash32("content_hash", &r.content_hash)?;
            hasher.update(&[*kind]);
            hasher.update(&length_prefixed(r.shard_id.as_bytes()));
            hasher.update(&length_prefixed(r.record_id.as_bytes()));
            hasher.update(&r.version.to_be_bytes());
            hasher.update(&ch);
        }
        Ok(*hasher.finalize().as_bytes())
    }

    /// Build the [`DiffSummary`] this diff produces (for sealing into a child
    /// manifest). Counts are the validated change-set sizes.
    pub fn summary(&self) -> Result<DiffSummary> {
        Ok(DiffSummary {
            added: self.added.len() as u64,
            removed: self.removed.len() as u64,
            diff_root: hex::encode(self.diff_root()?),
        })
    }
}

/// Compute the change set between two record indexes by `(shard_id, record_id,
/// version)` identity. `content_hash` for a removal is taken from the parent;
/// for an addition, from the child. A record present in both under the same
/// identity but with a different `content_hash` is an in-place modification:
/// it appears as a removal of the old hash **and** an addition of the new
/// one, so `child = parent - removed + added` still reconciles and the edit
/// is visible in the change set.
#[allow(clippy::too_many_arguments)]
pub fn compute_diff(
    dataset_id: &str,
    parent_version: u64,
    parent_root: &str,
    parent_record_count: u64,
    parent: &RecordIndex,
    child_version: u64,
    child_root: &str,
    child_record_count: u64,
    child: &RecordIndex,
) -> ManifestDiff {
    use std::collections::HashMap;
    type Id = (String, String, u64);

    let flatten = |idx: &RecordIndex| -> HashMap<Id, String> {
        let mut m = HashMap::new();
        for s in &idx.shards {
            for r in &s.records {
                m.insert(
                    (s.shard_id.clone(), r.record_id.clone(), r.version),
                    r.content_hash.clone(),
                );
            }
        }
        m
    };
    let p = flatten(parent);
    let c = flatten(child);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    for (id, ch) in &c {
        match p.get(id) {
            // New record, or same identity with changed content (modification:
            // the addition half; the removal half is emitted below).
            None => added.push(RecordRef {
                shard_id: id.0.clone(),
                record_id: id.1.clone(),
                version: id.2,
                content_hash: ch.clone(),
            }),
            Some(old) if old != ch => added.push(RecordRef {
                shard_id: id.0.clone(),
                record_id: id.1.clone(),
                version: id.2,
                content_hash: ch.clone(),
            }),
            Some(_) => {}
        }
    }
    for (id, ch) in &p {
        match c.get(id) {
            None => removed.push(RecordRef {
                shard_id: id.0.clone(),
                record_id: id.1.clone(),
                version: id.2,
                content_hash: ch.clone(),
            }),
            Some(new) if new != ch => removed.push(RecordRef {
                shard_id: id.0.clone(),
                record_id: id.1.clone(),
                version: id.2,
                content_hash: ch.clone(),
            }),
            Some(_) => {}
        }
    }
    added.sort();
    removed.sort();

    ManifestDiff {
        dataset_id: dataset_id.to_string(),
        parent_version,
        parent_root: parent_root.to_string(),
        child_version,
        child_root: child_root.to_string(),
        parent_record_count,
        child_record_count,
        added,
        removed,
    }
}

/// Reject an index whose record count disagrees with its manifest, or that
/// carries one identity twice (flattening would silently keep the last).
fn check_index(manifest: &DatasetManifest, index: &RecordIndex, role: &str) -> Result<()> {
    use std::collections::HashSet;
    if index.record_count() as u64 != manifest.record_count {
        return Err(ManifestError::InvalidDiff(format!(
            "{role} index has {} records but manifest {} v{} declares {}",
            index.record_count(),
            manifest.dataset_id,
            manifest.version,
            manifest.record_count
        )));
    }
    let mut seen = HashSet::new();
    for shard in &index.shards {
        for r in &shard.records {
            if !seen.insert((&shard.shard_id, &r.record_id, r.version)) {
                return Err(ManifestError::InvalidDiff(format!(
                    "duplicate record {}/{} v{} in {role} index",
                    shard.shard_id, r.record_id, r.version
                )));
            }
        }
    }
    Ok(())
}

/// Seal `child` as an incremental version on top of `parent`, attaching the
/// [`ParentRef`](crate::ParentRef) and [`DiffSummary`].
///
/// Both manifests must belong to the same dataset and the child version must
/// be greater than the parent version; indexes must reconcile with their
/// manifests. Returns the [`ManifestDiff`] artifact (committed by reference
/// via `diff_root`, and used to drive per-record link verification).
pub fn seal_incremental(
    parent: &SealedManifest,
    child: &mut SealedManifest,
    parent_index: &RecordIndex,
    child_index: &RecordIndex,
) -> Result<ManifestDiff> {
    if parent.manifest.dataset_id != child.manifest.dataset_id {
        return Err(ManifestError::InvalidDiff(format!(
            "dataset mismatch: parent is {:?}, child is {:?}",
            parent.manifest.dataset_id, child.manifest.dataset_id
        )));
    }
    if child.manifest.version <= parent.manifest.version {
        return Err(ManifestError::InvalidDiff(format!(
            "child version {} is not greater than parent version {}",
            child.manifest.version, parent.manifest.version
        )));
    }
    check_index(&parent.manifest, parent_index, "parent")?;
    check_index(&child.manifest, child_index, "child")?;
    let diff = compute_diff(
        &parent.manifest.dataset_id,
        parent.manifest.version,
        &parent.manifest.manifest_root,
        parent.manifest.record_count,
        parent_index,
        child.manifest.version,
        &child.manifest.manifest_root,
        child.manifest.record_count,
        child_index,
    );
    child.manifest.parent = Some(crate::ParentRef {
        version: parent.manifest.version,
        manifest_root: parent.manifest.manifest_root.clone(),
    });
    child.manifest.diff = Some(diff.summary()?);
    Ok(diff)
}

/// Structural outcome of [`verify_link`]. No variant is an anchored verdict:
/// neither manifest is authenticated here and diff completeness (no unlisted
/// changes between the two roots) is not proven, so callers must not render
/// [`LinkVerdict::StructuralOk`] as `VALID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkVerdict {
    /// Parent ref, diff endpoints/counts, and diff summary are mutually
    /// consistent. Structural only: the manifests are unauthenticated and an
    /// unlisted change (even an empty diff over a changed root) is not
    /// excluded.
    StructuralOk,
    /// The child manifest carries no parent reference.
    NoParent,
    /// The child's parent ref does not match the supplied parent root/version.
    ParentMismatch,
    /// The child carries no diff summary.
    NoDiff,
    /// The diff summary's `diff_root` / counts disagree with the diff artifact.
    DiffMismatch,
    /// The diff artifact's endpoints (dataset, versions, roots, record
    /// counts) disagree with the parent/child manifests, the lineage is not
    /// monotonic, or the counts do not reconcile
    /// (`child != parent - removed + added`).
    EndpointMismatch,
}

impl LinkVerdict {
    /// `true` only for [`LinkVerdict::StructuralOk`]. This is **not** an
    /// anchored-valid predicate; see the enum docs.
    pub fn is_structural_ok(self) -> bool {
        matches!(self, LinkVerdict::StructuralOk)
    }
}

/// Verify the **structural** link between a child manifest document, its
/// declared parent manifest, and the diff artifact: the child binds the
/// parent's root/version, the diff's endpoints match both manifests exactly
/// (dataset, versions, roots, record counts), the lineage is monotonic, the
/// record counts reconcile, and the diff summary matches the diff artifact.
/// O(diff size); does not re-verify per-record membership (use
/// [`verify_removed`] / [`verify_added`] for that).
///
/// Takes the [`DatasetManifest`] documents directly, so a verifier can check
/// the link from committed artifacts alone without the (large) record index.
/// Neither manifest is authenticated and completeness is unproven: an empty
/// diff reconciles over a changed root, and an unlisted swap reconciles the
/// counts. Even if the caller anchors both manifests out of band, this check
/// alone never earns a `VALID` verdict (audit M4).
pub fn verify_link(
    parent: &DatasetManifest,
    child: &DatasetManifest,
    diff: &ManifestDiff,
) -> Result<LinkVerdict> {
    let Some(parent_ref) = &child.parent else {
        return Ok(LinkVerdict::NoParent);
    };
    if parent_ref.version != parent.version || parent_ref.manifest_root != parent.manifest_root {
        return Ok(LinkVerdict::ParentMismatch);
    }
    // A crafted duplicate/conflicting change set is rejected outright,
    // before any count derived from it is trusted.
    diff.validate()?;
    // Endpoints: the diff must describe exactly these two manifests, of one
    // dataset, in monotonic lineage. This is what stops a diff artifact (or
    // a relabelled child) being re-pointed at other versions/roots/counts.
    if diff.dataset_id != parent.dataset_id
        || diff.dataset_id != child.dataset_id
        || diff.parent_version != parent.version
        || diff.parent_root != parent.manifest_root
        || diff.parent_record_count != parent.record_count
        || diff.child_version != child.version
        || diff.child_root != child.manifest_root
        || diff.child_record_count != child.record_count
        || child.version <= parent.version
    {
        return Ok(LinkVerdict::EndpointMismatch);
    }
    // Count arithmetic: child = parent - removed + added. A modified record
    // is one removal plus one addition, so it nets to zero here.
    let reconciled =
        (parent.record_count as i128) - (diff.removed.len() as i128) + (diff.added.len() as i128);
    if reconciled != child.record_count as i128 {
        return Ok(LinkVerdict::EndpointMismatch);
    }
    let Some(summary) = &child.diff else {
        return Ok(LinkVerdict::NoDiff);
    };
    // summary() also validates the change set (duplicates/conflicts), so a
    // crafted duplicate-entry diff errors here rather than inflating counts.
    let expected = diff.summary()?;
    if summary != &expected {
        return Ok(LinkVerdict::DiffMismatch);
    }
    Ok(LinkVerdict::StructuralOk)
}

/// Whether two bundles name the same `(shard_id, record_id, record_version)`.
/// Both halves of a removal/addition must be about the *same* record, or a valid
/// inclusion proof for record A could be paired with a valid exclusion proof for
/// record B to fake a change.
fn same_record(a: &RecordProofBundle, b: &RecordProofBundle) -> bool {
    a.shard_id == b.shard_id && a.record_id == b.record_id && a.record_version == b.record_version
}

/// Verify one **removed** record at the record level: it was in the parent
/// (inclusion proof against `parent_root`) and is gone from the child (exclusion
/// proof against `child_root`). Both proofs must name the same record.
pub fn verify_removed(
    parent_inclusion: &RecordProofBundle,
    parent_root: &[u8; 32],
    child_exclusion: &RecordProofBundle,
    child_root: &[u8; 32],
) -> Result<bool> {
    if parent_inclusion.kind != ProofKind::Inclusion || child_exclusion.kind != ProofKind::Exclusion
    {
        return Ok(false);
    }
    if !same_record(parent_inclusion, child_exclusion) {
        return Ok(false);
    }
    Ok(verify(parent_inclusion, parent_root)? == Verdict::Valid
        && verify(child_exclusion, child_root)? == Verdict::Valid)
}

/// Verify one **added** record at the record level: it was absent from the
/// parent (exclusion proof) and is present in the child (inclusion proof). Both
/// proofs must name the same record.
pub fn verify_added(
    parent_exclusion: &RecordProofBundle,
    parent_root: &[u8; 32],
    child_inclusion: &RecordProofBundle,
    child_root: &[u8; 32],
) -> Result<bool> {
    if parent_exclusion.kind != ProofKind::Exclusion || child_inclusion.kind != ProofKind::Inclusion
    {
        return Ok(false);
    }
    if !same_record(parent_exclusion, child_inclusion) {
        return Ok(false);
    }
    Ok(verify(parent_exclusion, parent_root)? == Verdict::Valid
        && verify(child_inclusion, child_root)? == Verdict::Valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::seal;
    use crate::{DatasetMetadata, RecordEntry, ShardRecords};

    fn rec(id: &str, ch: u8) -> RecordEntry {
        RecordEntry {
            record_id: id.to_string(),
            content_hash: format!("{ch:02x}").repeat(32),
            version: 1,
            byte_size: None,
        }
    }

    fn index(records: Vec<RecordEntry>) -> RecordIndex {
        RecordIndex {
            shards: vec![ShardRecords {
                shard_id: "alpha".to_string(),
                records,
            }],
        }
    }

    #[test]
    fn diff_root_is_deterministic_and_order_independent() {
        let d1 = compute_diff(
            "ds",
            1,
            &"00".repeat(32),
            2,
            &index(vec![rec("keep", 1), rec("drop", 2)]),
            2,
            &"11".repeat(32),
            2,
            &index(vec![rec("keep", 1), rec("new", 3)]),
        );
        // Recompute with parent/child record order shuffled → same diff_root.
        let d2 = compute_diff(
            "ds",
            1,
            &"00".repeat(32),
            2,
            &index(vec![rec("drop", 2), rec("keep", 1)]),
            2,
            &"11".repeat(32),
            2,
            &index(vec![rec("new", 3), rec("keep", 1)]),
        );
        assert_eq!(d1.diff_root().unwrap(), d2.diff_root().unwrap());
        assert_eq!(d1.added.len(), 1);
        assert_eq!(d1.removed.len(), 1);
        assert_eq!(d1.added[0].record_id, "new");
        assert_eq!(d1.removed[0].record_id, "drop");
    }

    #[test]
    fn diff_domain_is_pinned() {
        assert_eq!(DIFF_DOMAIN, b"OLY:MANIFEST:DIFF:V2");
    }

    #[test]
    fn full_incremental_flow_links_and_verifies_per_record() {
        let parent_index = index(vec![rec("keep", 1), rec("drop", 2)]);
        let child_index = index(vec![rec("keep", 1), rec("new", 3)]);

        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let mut child = seal("ds", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        let diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).unwrap();

        // Structural link verifies.
        assert_eq!(
            verify_link(&parent.manifest, &child.manifest, &diff).unwrap(),
            LinkVerdict::StructuralOk
        );

        let parent_root = parent.manifest_root();
        let child_root = child.manifest_root();

        // Removed record: in parent, gone from child.
        let p_inc = parent.prove_inclusion("alpha", "drop", 1).unwrap();
        let c_exc = child.prove_exclusion("alpha", "drop", 1).unwrap();
        assert!(verify_removed(&p_inc, &parent_root, &c_exc, &child_root).unwrap());

        // Added record: absent from parent, present in child.
        let p_exc = parent.prove_exclusion("alpha", "new", 1).unwrap();
        let c_inc = child.prove_inclusion("alpha", "new", 1).unwrap();
        assert!(verify_added(&p_exc, &parent_root, &c_inc, &child_root).unwrap());
    }

    #[test]
    fn link_detects_parent_mismatch() {
        let parent_index = index(vec![rec("keep", 1)]);
        let child_index = index(vec![rec("keep", 1), rec("new", 3)]);
        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let mut child = seal("ds", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        let diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).unwrap();
        // Wrong parent root.
        let mut wrong_parent = parent.manifest.clone();
        wrong_parent.manifest_root = "ab".repeat(32);
        assert_eq!(
            verify_link(&wrong_parent, &child.manifest, &diff).unwrap(),
            LinkVerdict::ParentMismatch
        );
    }

    #[test]
    fn removed_proof_with_wrong_kind_fails() {
        let parent_index = index(vec![rec("drop", 2)]);
        let child_index = index(vec![]);
        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let child = seal("ds", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        let parent_root = parent.manifest_root();
        let child_root = child.manifest_root();
        // Pass two exclusions where verify_removed expects (inclusion, exclusion).
        let p_exc = parent.prove_exclusion("alpha", "ghost", 1).unwrap();
        let c_exc = child.prove_exclusion("alpha", "drop", 1).unwrap();
        assert!(!verify_removed(&p_exc, &parent_root, &c_exc, &child_root).unwrap());
    }

    #[test]
    fn removed_proof_for_mismatched_records_fails() {
        // Parent has both "drop" and "keep"; child drops "drop" but keeps "keep".
        // A valid inclusion proof for "keep" paired with a valid exclusion proof
        // for "drop" must NOT verify as a removal — they name different records.
        let parent_index = index(vec![rec("drop", 1), rec("keep", 2)]);
        let child_index = index(vec![rec("keep", 2)]);
        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let child = seal("ds", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        let parent_root = parent.manifest_root();
        let child_root = child.manifest_root();

        let keep_inc = parent.prove_inclusion("alpha", "keep", 1).unwrap();
        let drop_exc = child.prove_exclusion("alpha", "drop", 1).unwrap();
        // Both proofs are individually valid…
        assert_eq!(verify(&keep_inc, &parent_root).unwrap(), Verdict::Valid);
        assert_eq!(verify(&drop_exc, &child_root).unwrap(), Verdict::Valid);
        // …but they describe different records, so the removal must be rejected.
        assert!(!verify_removed(&keep_inc, &parent_root, &drop_exc, &child_root).unwrap());
    }
    fn sealed_pair() -> (SealedManifest, SealedManifest, RecordIndex, RecordIndex) {
        // v1 = {a, b}; v2 = {a edited in place, b} (Slice 4 H2 shape).
        let parent_index = index(vec![rec("a", 1), rec("b", 2)]);
        let child_index = index(vec![rec("a", 9), rec("b", 2)]);
        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let child = seal("ds", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        (parent, child, parent_index, child_index)
    }

    #[test]
    fn in_place_edit_is_remove_plus_add_not_invisible() {
        let (parent, mut child, parent_index, child_index) = sealed_pair();
        assert_ne!(parent.manifest.manifest_root, child.manifest.manifest_root);
        let diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).unwrap();
        assert_eq!(diff.removed.len(), 1, "old hash must be removed");
        assert_eq!(diff.added.len(), 1, "new hash must be added");
        assert_eq!(diff.removed[0].record_id, "a");
        assert_eq!(diff.added[0].record_id, "a");
        assert_ne!(diff.removed[0].content_hash, diff.added[0].content_hash);
        assert_eq!(
            verify_link(&parent.manifest, &child.manifest, &diff).unwrap(),
            LinkVerdict::StructuralOk
        );
    }

    #[test]
    fn seal_incremental_rejects_cross_dataset_and_non_monotonic() {
        let parent_index = index(vec![rec("a", 1)]);
        let child_index = index(vec![rec("z", 3)]);
        let parent = seal("ds", 1, 0, DatasetMetadata::default(), &parent_index).unwrap();
        let mut other = seal("other", 2, 0, DatasetMetadata::default(), &child_index).unwrap();
        let err = seal_incremental(&parent, &mut other, &parent_index, &child_index).unwrap_err();
        assert!(err.to_string().contains("dataset mismatch"), "{err}");

        let mut same_version = seal("ds", 1, 0, DatasetMetadata::default(), &child_index).unwrap();
        let err =
            seal_incremental(&parent, &mut same_version, &parent_index, &child_index).unwrap_err();
        assert!(err.to_string().contains("not greater"), "{err}");
    }

    #[test]
    fn verify_link_binds_diff_endpoints_and_child_labels() {
        let (parent, mut child, parent_index, child_index) = sealed_pair();
        let diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).unwrap();

        // Bogus diff endpoints (Slice 4 M6).
        let mut bogus = diff.clone();
        bogus.parent_version = 99;
        bogus.child_root = "cd".repeat(32);
        assert_eq!(
            verify_link(&parent.manifest, &child.manifest, &bogus).unwrap(),
            LinkVerdict::EndpointMismatch
        );

        // Child relabelled v42 / renamed / record_count 999.
        let mut relabelled = child.manifest.clone();
        relabelled.version = 42;
        relabelled.dataset_id = "renamed".to_string();
        relabelled.record_count = 999;
        assert_eq!(
            verify_link(&parent.manifest, &relabelled, &diff).unwrap(),
            LinkVerdict::EndpointMismatch
        );

        // Count arithmetic that does not reconcile.
        let mut bad_count = child.manifest.clone();
        bad_count.record_count += 1;
        let mut bad_diff = diff.clone();
        bad_diff.child_record_count += 1;
        assert_eq!(
            verify_link(&parent.manifest, &bad_count, &bad_diff).unwrap(),
            LinkVerdict::EndpointMismatch
        );
    }

    #[test]
    fn duplicate_diff_entries_are_rejected_not_counted() {
        let (parent, mut child, parent_index, child_index) = sealed_pair();
        let mut diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).unwrap();
        // Duplicate the added entry x5 and edit the summary count to match
        // (Slice 4 M6): validation must error, not print inflated counts.
        let entry = diff.added[0].clone();
        diff.added = vec![entry; 5];
        child.manifest.diff.as_mut().unwrap().added = 5;
        let err = verify_link(&parent.manifest, &child.manifest, &diff).unwrap_err();
        assert!(err.to_string().contains("duplicate added entry"), "{err}");
    }

    #[test]
    fn empty_diff_over_changed_root_is_structural_only_not_complete() {
        // Audit M4: v2 edits a record in place (root moves, count unchanged),
        // but the supplied diff lists no changes at all. Endpoints, counts and
        // summary all reconcile, so the structural check passes — which is
        // exactly why StructuralOk must never be rendered as VALID.
        let (parent, mut child, _parent_index, _child_index) = sealed_pair();
        assert_ne!(parent.manifest.manifest_root, child.manifest.manifest_root);
        assert_eq!(parent.manifest.record_count, child.manifest.record_count);
        let empty = ManifestDiff {
            dataset_id: "ds".to_string(),
            parent_version: parent.manifest.version,
            parent_root: parent.manifest.manifest_root.clone(),
            child_version: child.manifest.version,
            child_root: child.manifest.manifest_root.clone(),
            parent_record_count: parent.manifest.record_count,
            child_record_count: child.manifest.record_count,
            added: vec![],
            removed: vec![],
        };
        child.manifest.parent = Some(crate::ParentRef {
            version: parent.manifest.version,
            manifest_root: parent.manifest.manifest_root.clone(),
        });
        child.manifest.diff = Some(empty.summary().unwrap());
        assert_eq!(
            verify_link(&parent.manifest, &child.manifest, &empty).unwrap(),
            LinkVerdict::StructuralOk
        );
    }
}
