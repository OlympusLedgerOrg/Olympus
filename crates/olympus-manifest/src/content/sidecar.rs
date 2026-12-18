// SPDX-License-Identifier: Apache-2.0

//! Private dataset witness sidecars. Store these in an access-controlled directory.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::commit::{
    audit_meta_set, content_key, empty_fp_set_root, ItemPreimage, MetaEntry, MetaSet,
};
use super::dataset::BuiltVersion;
use super::error::ContentError;
use super::header::{DatasetHeader, HeaderError};
use super::tree::{item_root_from_partitions, ItemTree};
use super::version::{
    empty_similarity_root, extraction_table_bytes, ExtractionEntry, GlobalRootInput, ProfileEntry,
    TableDigests,
};
use olympus_crypto::signature_envelope::SignatureEnvelopeV3;

const SCHEMA: &str = "olympus-dataset-sidecar/v1";

/// A source file and its extraction profile index for an audit rebuild.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFile {
    /// Dataset-relative source path.
    pub path: String,
    /// Index into the extraction profile table.
    pub extraction_index: u16,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    key: [u8; 32],
    preimage: ItemPreimage,
    metadata: Vec<MetaEntry>,
}

/// Secret witness material. This type intentionally does not implement Debug.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    schema: String,
    root: GlobalRootInput,
    global_root: [u8; 32],
    profiles: Vec<ProfileEntry>,
    extraction: Vec<ExtractionEntry>,
    sources: Vec<SourceFile>,
    partition_roots: Vec<[u8; 32]>,
    rejected_count: u64,
    items: Vec<Item>,
}

/// A sidecar storage or integrity failure.
#[derive(Debug, thiserror::Error)]
pub enum SidecarError {
    /// Storage failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Sidecar parsing or serialization failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A committed item or proof-tree invariant failed.
    #[error(transparent)]
    Content(#[from] ContentError),
    /// The signed header could not be authenticated.
    #[error(transparent)]
    Header(#[from] HeaderError),
    /// The sidecar does not match its committed root or contains invalid records.
    #[error("sidecar integrity check failed")]
    Integrity,
}

impl Sidecar {
    /// Compare with a header that the caller has already authenticated.
    pub fn matches_header(&self, header: &DatasetHeader) -> Result<(), SidecarError> {
        self.restore()?;
        if header.root != self.root
            || header.global_root != self.global_root
            || header.profiles != self.profiles
            || extraction_table_bytes(&header.extraction)?
                != extraction_table_bytes(&self.extraction)?
            || !header.fingerprint_profiles.is_empty()
            || header.rejected_count != self.rejected_count
            || header.unfingerprinted_count != self.root.item_count
        {
            return Err(SidecarError::Integrity);
        }
        Ok(())
    }
    /// Capture a sealed exact-only version, including its original blinders.
    pub fn capture(
        version: &BuiltVersion,
        extraction: Vec<ExtractionEntry>,
        sources: Vec<SourceFile>,
    ) -> Result<Self, SidecarError> {
        let items = version
            .committed_items()
            .iter()
            .map(|(key, (preimage, metadata, _fp))| Item {
                key: *key,
                preimage: *preimage,
                metadata: metadata.entries().to_vec(),
            })
            .collect();
        let sidecar = Self {
            schema: SCHEMA.into(),
            root: version.root_input.clone(),
            global_root: version.global_root,
            profiles: version.profile_table.clone(),
            extraction,
            sources,
            partition_roots: version.tree().partition_roots().to_vec(),
            rejected_count: version.rejected_count,
            items,
        };
        sidecar.restore()?;
        Ok(sidecar)
    }

    /// Rebuild and verify all witnesses against the stored commitments.
    pub fn restore(&self) -> Result<BuiltVersion, SidecarError> {
        if self.schema != SCHEMA
            || self.root.similarity_root != empty_similarity_root()
            || TableDigests::compute(&self.extraction, &self.profiles, &[])? != self.root.tables
            || self.root.compute()? != self.global_root
            || item_root_from_partitions(self.root.p, &self.partition_roots)? != self.root.item_root
            || self.sources.iter().any(|source| {
                source.path.is_empty()
                    || usize::from(source.extraction_index) >= self.extraction.len()
            })
        {
            return Err(SidecarError::Integrity);
        }
        let mut items = BTreeMap::new();
        let mut blinders = HashSet::new();
        let mut occurrences = 0u64;
        for item in &self.items {
            let profile = self
                .profiles
                .get(usize::from(item.preimage.profile_index))
                .ok_or(SidecarError::Integrity)?;
            if item.preimage.occurrence_count == 0
                || item.preimage.fp_set_root != empty_fp_set_root()
                || content_key(&profile.id, profile.version, &item.preimage.content_digest)?
                    != item.key
                || item.metadata.iter().any(|entry| {
                    usize::from(entry.extraction_index) >= self.extraction.len()
                        || !blinders.insert(entry.blinding)
                })
            {
                return Err(SidecarError::Integrity);
            }
            audit_meta_set(&item.preimage, &item.metadata)?;
            occurrences = occurrences
                .checked_add(item.preimage.occurrence_count)
                .ok_or(SidecarError::Integrity)?;
            let metadata = MetaSet::new(item.metadata.clone())?;
            if items.insert(item.key, (item.preimage, metadata)).is_some() {
                return Err(SidecarError::Integrity);
            }
        }
        let leaves = items
            .iter()
            .map(|(key, (preimage, _))| (*key, preimage.commitment()))
            .collect();
        let tree = ItemTree::build(self.root.p, leaves)?;
        if tree.root() != self.root.item_root
            || tree.partition_roots() != self.partition_roots
            || tree.len() != self.root.item_count
            || occurrences != self.root.occurrence_total
        {
            return Err(SidecarError::Integrity);
        }
        Ok(BuiltVersion::from_exact_parts(
            tree,
            items,
            self.profiles.clone(),
            self.extraction.clone(),
            self.root.clone(),
            self.global_root,
            self.rejected_count,
        )?)
    }

    /// Store in an existing private directory without replacing another version.
    /// The file is flushed before persistence. The temporary file and target
    /// must share a filesystem. Directory durability is synchronized on Unix;
    /// if that sync fails after the file was persisted, the file this call
    /// created is removed before the error is returned, so a retry can succeed.
    /// A pre-existing file is never removed: `persist_noclobber` refuses to
    /// replace one, and only a successful persist establishes ownership.
    pub fn save_new(&self, path: &Path) -> Result<(), SidecarError> {
        self.restore()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer(&mut file, self)?;
        file.flush()?;
        file.as_file().sync_all()?;
        #[cfg(unix)]
        let directory = std::fs::File::open(parent)?;
        file.persist_noclobber(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        if let Err(sync_err) = directory.sync_all() {
            // Only remove the sidecar after successful exclusive persistence.
            if let Err(remove_err) = std::fs::remove_file(path) {
                if remove_err.kind() != std::io::ErrorKind::NotFound {
                    return Err(std::io::Error::new(
                        sync_err.kind(),
                        format!("{sync_err}; removing incomplete sidecar: {remove_err}"),
                    )
                    .into());
                }
            }
            return Err(sync_err.into());
        }
        Ok(())
    }

    /// Read a sidecar and verify its internal commitments before returning it.
    pub fn load(path: &Path) -> Result<Self, SidecarError> {
        let mut file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let sidecar: Self = serde_json::from_slice(&bytes)?;
        sidecar.restore()?;
        Ok(sidecar)
    }

    /// Load a sidecar and bind it to a header and an authenticated public key.
    pub fn load_authenticated(
        path: &Path,
        header: &DatasetHeader,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
        trusted_key: &[u8; 32],
    ) -> Result<Self, SidecarError> {
        header.verify(envelope, key_id, trusted_key)?;
        let sidecar = Self::load(path)?;
        sidecar.matches_header(header)?;
        Ok(sidecar)
    }

    /// Load a sidecar and bind it to an SLH-DSA-only header and the dataset
    /// key pinned for `pq_key_id`. The sidecar has no signature of its own, so
    /// it follows the header's suite.
    pub fn load_authenticated_slh_dsa(
        path: &Path,
        header: &DatasetHeader,
        envelope: &SignatureEnvelopeV3,
        pq_key_id: &str,
        trusted_pq_key: &[u8],
    ) -> Result<Self, SidecarError> {
        header.verify_slh_dsa(envelope, pq_key_id, trusted_pq_key)?;
        let sidecar = Self::load(path)?;
        sidecar.matches_header(header)?;
        Ok(sidecar)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::canon::CanonProfile;
    use crate::content::dataset::DatasetBuilder;
    use ed25519_dalek::SigningKey;
    use olympus_crypto::signature_envelope::SignatureSuite;

    fn fixture() -> Sidecar {
        fixture_with(vec![ExtractionEntry {
            id: "file/whole".into(),
            version: 1,
            implementation_id: "impl=1".into(),
            params: vec![],
        }])
    }

    fn fixture_with(extraction: Vec<ExtractionEntry>) -> Sidecar {
        let mut builder = DatasetBuilder::new(vec![CanonProfile::BytesRaw]).unwrap();
        builder
            .add(
                0,
                b"data",
                Some(MetaEntry {
                    blinding: [1; 32],
                    extraction_index: 0,
                    source_uri: "data".into(),
                    license: "".into(),
                    retrieved_at_unix_s: 1,
                    opt_out_status: 0,
                }),
            )
            .unwrap();
        let version = builder.finish("dataset", 1, 2, &extraction).unwrap();
        Sidecar::capture(
            &version,
            extraction,
            vec![SourceFile {
                path: "data".into(),
                extraction_index: 0,
            }],
        )
        .unwrap()
    }

    fn header_for(sidecar: &Sidecar) -> DatasetHeader {
        DatasetHeader {
            ledger_shard_id: "files".into(),
            parent_header_digest: None,
            created_at_unix_s: 1,
            parser_id: "fallback".into(),
            canonical_parser_version: "v1".into(),
            model_hash: "none".into(),
            extraction: sidecar.extraction.clone(),
            profiles: sidecar.profiles.clone(),
            fingerprint_profiles: vec![],
            root: sidecar.root.clone(),
            global_root: sidecar.global_root,
            rejected_count: sidecar.rejected_count,
            unfingerprinted_count: sidecar.root.item_count,
            suite: SignatureSuite::Ed25519,
            ed25519_key_id: "key".into(),
            pq_key_id: String::new(),
        }
    }

    #[test]
    fn header_match_ignores_param_order_but_binds_values() {
        let sidecar = fixture_with(vec![ExtractionEntry {
            id: "jsonl/field".into(),
            version: 1,
            implementation_id: "impl=1".into(),
            params: vec![
                ("uri_field".into(), "/uri".into()),
                ("field".into(), "/text".into()),
            ],
        }]);
        // Decoding returns the params in committed (sorted) order.
        let encoded = header_for(&sidecar).encode().unwrap();
        let mut header = DatasetHeader::decode(&encoded).unwrap();
        assert_ne!(header.extraction, sidecar.extraction);
        sidecar.matches_header(&header).unwrap();
        header.extraction[0].params[0].1 = "/body".into();
        assert!(matches!(
            sidecar.matches_header(&header),
            Err(SidecarError::Integrity)
        ));
    }

    #[test]
    fn sidecar_roundtrips_and_refuses_overwrite() {
        let sidecar = fixture();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("version.json");
        sidecar.save_new(&path).unwrap();
        let restored = Sidecar::load(&path).unwrap();
        assert_eq!(restored.restore().unwrap().global_root, sidecar.global_root);
        assert_eq!(restored.items[0].metadata[0].blinding, [1; 32]);
        assert!(matches!(sidecar.save_new(&path), Err(SidecarError::Io(_))));
        assert_eq!(
            Sidecar::load(&path).unwrap().items[0].metadata[0].blinding,
            [1; 32]
        );
    }

    #[test]
    fn authenticated_load_rejects_another_key_or_header() {
        let sidecar = fixture();
        let header = header_for(&sidecar);
        let key = SigningKey::from_bytes(&[7; 32]);
        let envelope = header.sign_ed25519(&key).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("version.json");
        sidecar.save_new(&path).unwrap();
        assert!(Sidecar::load_authenticated(
            &path,
            &header,
            &envelope,
            "key",
            &key.verifying_key().to_bytes()
        )
        .is_ok());
        assert!(matches!(
            Sidecar::load_authenticated(&path, &header, &envelope, "key", &[9; 32]),
            Err(SidecarError::Header(HeaderError::EnvelopeMismatch))
        ));
        let mut changed = header.clone();
        changed.rejected_count += 1;
        let other_envelope = changed.sign_ed25519(&key).unwrap();
        assert!(matches!(
            Sidecar::load_authenticated(
                &path,
                &changed,
                &other_envelope,
                "key",
                &key.verifying_key().to_bytes()
            ),
            Err(SidecarError::Integrity)
        ));
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn authenticated_load_follows_a_pq_only_header() {
        use olympus_crypto::signature_envelope::SlhDsaSigningKey;
        let sidecar = fixture();
        let mut header = header_for(&sidecar);
        header.suite = SignatureSuite::SlhDsaSha2_256s;
        header.ed25519_key_id = String::new();
        header.pq_key_id = "dataset-pq".into();
        let key = SlhDsaSigningKey::from_seeds(&[0x31; 32], &[0x30; 32], &[0x33; 32]);
        let envelope = header.sign_slh_dsa(&key, &[0x5a; 32]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("version.json");
        sidecar.save_new(&path).unwrap();
        let pin = key.public_key_bytes();
        assert!(
            Sidecar::load_authenticated_slh_dsa(&path, &header, &envelope, "dataset-pq", &pin)
                .is_ok()
        );
        assert!(matches!(
            Sidecar::load_authenticated_slh_dsa(&path, &header, &envelope, "other", &pin),
            Err(SidecarError::Header(HeaderError::EnvelopeMismatch))
        ));
        // Why: a correctly signed header that does not describe this sidecar
        // is refused by the content check, after the signature passes.
        let mut changed = header.clone();
        changed.rejected_count += 1;
        let other_envelope = changed.sign_slh_dsa(&key, &[0x5a; 32]).unwrap();
        assert!(matches!(
            Sidecar::load_authenticated_slh_dsa(
                &path,
                &changed,
                &other_envelope,
                "dataset-pq",
                &pin
            ),
            Err(SidecarError::Integrity)
        ));
    }

    #[test]
    fn rejects_tampered_blinders_and_roots() {
        let mut sidecar = fixture();
        sidecar.items[0].metadata[0].blinding[0] ^= 1;
        assert!(matches!(
            sidecar.restore(),
            Err(SidecarError::Content(ContentError::MetaRootMismatch))
        ));
        let mut sidecar = fixture();
        sidecar.partition_roots[0][0] ^= 1;
        assert!(matches!(sidecar.restore(), Err(SidecarError::Integrity)));
    }
}
