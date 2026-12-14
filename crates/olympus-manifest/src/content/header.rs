// SPDX-License-Identifier: Apache-2.0

//! Binary dataset headers and authenticated Ed25519 envelopes (RFC §6–7).

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{
    DomainSeparator, SignatureEnvelopeError, SignatureEnvelopeV3, SignatureSuite,
};

use super::domains::{h, lp_into, Domain};
use super::error::ContentError;
use super::extract::check_extraction_entry;
use super::fingerprint::FpProfile;
use super::version::{
    extraction_table_bytes, fp_profile_table_bytes, profile_table_bytes, ExtractionEntry,
    FpProfileEntry, GlobalRootInput, ProfileEntry, TableDigests,
};

const HEADER_FORMAT: &str = "olympus-dataset-header/v1";
const DOMAIN: &str = "OLY:DATASET:HEADER:V1";
// The `(id, version)` pairs whose conformance vectors are published in
// `verifiers/test_vectors/dataset_profile_vectors.json`. No other profile may
// appear in a header (RFC §0a rule 1), so add a pair only with its vectors.
const PUBLISHED_EXTRACTION_PROFILES: &[(&str, u32)] = &[("file/whole", 1), ("jsonl/field", 1)];
const PUBLISHED_CANON_PROFILES: &[(&str, u32)] = &[("bytes/raw", 1), ("text/utf8-nfc", 1)];
const PUBLISHED_FP_PROFILES: &[(&str, u32)] = &[("text/minhash-120", 1)];

fn require_published<'a>(
    published: &[(&str, u32)],
    listed: impl Iterator<Item = (&'a str, u32)>,
) -> Result<(), HeaderError> {
    for (id, version) in listed {
        if !published.contains(&(id, version)) {
            return Err(HeaderError::UnpublishedProfile(format!("{id}@{version}")));
        }
    }
    Ok(())
}

/// The fields of the signed header. The root input's table digests must match
/// the supplied table preimages, and `global_root` must match the root input.
#[derive(Debug, Clone)]
pub struct DatasetHeader {
    /// Ledger shard containing the signed header.
    pub ledger_shard_id: String,
    /// Previous header digest, absent on the first version.
    pub parent_header_digest: Option<[u8; 32]>,
    /// Creation time in Unix seconds.
    pub created_at_unix_s: u64,
    /// Ledger parser provenance.
    pub parser_id: String,
    /// Canonical parser version.
    pub canonical_parser_version: String,
    /// Model provenance.
    pub model_hash: String,
    /// Extraction profile table.
    pub extraction: Vec<ExtractionEntry>,
    /// Canonicalization profile table.
    pub profiles: Vec<ProfileEntry>,
    /// Fingerprint profile table.
    pub fingerprint_profiles: Vec<FpProfileEntry>,
    /// Inputs bound into the global root.
    pub root: GlobalRootInput,
    /// Committed global root.
    pub global_root: [u8; 32],
    /// Rejected occurrences.
    pub rejected_count: u64,
    /// Occurrences without a fingerprint.
    pub unfingerprinted_count: u64,
    /// Signature suite.
    pub suite: SignatureSuite,
    /// Authenticated key-directory identifier for the Ed25519 key.
    pub ed25519_key_id: String,
    /// Key-directory identifier for SLH-DSA-SHA2-256s, empty for Ed25519.
    pub pq_key_id: String,
}

/// Header or signature verification failure.
#[derive(Debug, thiserror::Error)]
pub enum HeaderError {
    /// Header input or table validation failed.
    #[error(transparent)]
    Content(#[from] ContentError),
    /// The tables or global root do not match their declared commitments.
    #[error("header commitments do not match the supplied fields")]
    CommitmentMismatch,
    /// Suite and key identifiers have an invalid combination.
    #[error("invalid signature suite or key identifiers")]
    InvalidSuite,
    /// A hybrid header was verified without a pinned post-quantum key.
    #[error("a hybrid header must be verified with a pinned post-quantum key")]
    PinnedKeyRequired,
    /// A listed profile has no published conformance vectors (RFC §0a).
    #[error("profile {0} has no published conformance vectors")]
    UnpublishedProfile(String),
    /// The envelope context, suite, digest, key identifier or public key differs.
    #[error("signature envelope does not match the authenticated header and key")]
    EnvelopeMismatch,
    /// The binary header is malformed, truncated, or non-canonical.
    #[error("invalid binary dataset header")]
    InvalidEncoding,
    /// Envelope cryptographic verification failed.
    #[error(transparent)]
    Signature(#[from] SignatureEnvelopeError),
}

impl DatasetHeader {
    /// Parse the binary header and reject alternate or malformed encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeaderError> {
        let mut r = HeaderReader { bytes, offset: 0 };
        if r.string()? != HEADER_FORMAT {
            return Err(HeaderError::InvalidEncoding);
        }
        let ledger_shard_id = r.string()?;
        let dataset_id = r.string()?;
        let version = r.u64()?;
        let parent = r.bytes()?;
        let parent_header_digest = match parent.len() {
            0 => None,
            32 => Some(
                parent
                    .try_into()
                    .map_err(|_| HeaderError::InvalidEncoding)?,
            ),
            _ => return Err(HeaderError::InvalidEncoding),
        };
        let created_at_unix_s = r.u64()?;
        let parser_id = r.string()?;
        let canonical_parser_version = r.string()?;
        let model_hash = r.string()?;
        let mut extraction = Vec::new();
        for _ in 0..r.u16()? {
            let id = r.string()?;
            let version = r.u32()?;
            let implementation_id = r.string()?;
            let mut params = Vec::new();
            for _ in 0..r.u16()? {
                params.push((r.string()?, r.string()?));
            }
            extraction.push(ExtractionEntry {
                id,
                version,
                implementation_id,
                params,
            });
        }
        let mut profiles = Vec::new();
        for _ in 0..r.u16()? {
            profiles.push(ProfileEntry {
                id: r.string()?,
                version: r.u32()?,
                implementation_id: r.string()?,
            });
        }
        let mut fingerprint_profiles = Vec::new();
        for _ in 0..r.u16()? {
            fingerprint_profiles.push(FpProfileEntry {
                id: r.string()?,
                version: r.u32()?,
                implementation_id: r.string()?,
                bands: r.u16()?,
                rows: r.u16()?,
                threshold: r.u32()?,
            });
        }
        let p = r.u8()?;
        let item_count = r.u64()?;
        let occurrence_total = r.u64()?;
        let rejected_count = r.u64()?;
        let unfingerprinted_count = r.u64()?;
        let global_root = r.fixed()?;
        let item_root = r.fixed()?;
        let similarity_root = r.fixed()?;
        let suite = match r.string()?.as_str() {
            "ed25519" => SignatureSuite::Ed25519,
            "hybrid-ed25519-slh-dsa-sha2-256s" => SignatureSuite::HybridEd25519SlhDsaSha2_256s,
            _ => return Err(HeaderError::InvalidEncoding),
        };
        let ed25519_key_id = r.string()?;
        let pq_key_id = r.string()?;
        if r.offset != bytes.len() {
            return Err(HeaderError::InvalidEncoding);
        }
        let tables = TableDigests::compute(&extraction, &profiles, &fingerprint_profiles)?;
        let root = GlobalRootInput {
            dataset_id,
            version,
            p,
            item_count,
            occurrence_total,
            tables,
            item_root,
            similarity_root,
        };
        let header = Self {
            ledger_shard_id,
            parent_header_digest,
            created_at_unix_s,
            parser_id,
            canonical_parser_version,
            model_hash,
            extraction,
            profiles,
            fingerprint_profiles,
            root,
            global_root,
            rejected_count,
            unfingerprinted_count,
            suite,
            ed25519_key_id,
            pq_key_id,
        };
        if header.encode()?.as_slice() != bytes {
            return Err(HeaderError::InvalidEncoding);
        }
        Ok(header)
    }
    /// Encode and validate the exact RFC binary payload.
    pub fn encode(&self) -> Result<Vec<u8>, HeaderError> {
        for (name, value) in [
            ("ledger_shard_id", self.ledger_shard_id.as_str()),
            ("dataset_id", self.root.dataset_id.as_str()),
            ("parser_id", self.parser_id.as_str()),
            (
                "canonical_parser_version",
                self.canonical_parser_version.as_str(),
            ),
            ("model_hash", self.model_hash.as_str()),
            ("ed25519_key_id", self.ed25519_key_id.as_str()),
        ] {
            if value.is_empty() {
                return Err(ContentError::EmptyField(name).into());
            }
            if u32::try_from(value.len()).is_err() {
                return Err(ContentError::FieldTooLong(name).into());
            }
        }
        if u32::try_from(self.pq_key_id.len()).is_err() {
            return Err(ContentError::FieldTooLong("pq_key_id").into());
        }
        match self.suite {
            SignatureSuite::Ed25519 if self.pq_key_id.is_empty() => (),
            SignatureSuite::HybridEd25519SlhDsaSha2_256s if !self.pq_key_id.is_empty() => (),
            _ => return Err(HeaderError::InvalidSuite),
        }
        require_published(
            PUBLISHED_EXTRACTION_PROFILES,
            self.extraction.iter().map(|p| (p.id.as_str(), p.version)),
        )?;
        require_published(
            PUBLISHED_CANON_PROFILES,
            self.profiles.iter().map(|p| (p.id.as_str(), p.version)),
        )?;
        require_published(
            PUBLISHED_FP_PROFILES,
            self.fingerprint_profiles
                .iter()
                .map(|p| (p.id.as_str(), p.version)),
        )?;
        // A published name with other parameters is not that profile.
        for row in &self.extraction {
            check_extraction_entry(row)?;
        }
        // Items name a canonicalization profile by index, so one profile must
        // not have two.
        for (i, row) in self.profiles.iter().enumerate() {
            if self.profiles[..i]
                .iter()
                .any(|other| (&other.id, other.version) == (&row.id, row.version))
            {
                return Err(ContentError::DuplicateProfile(row.id.clone()).into());
            }
        }
        for (i, row) in self.fingerprint_profiles.iter().enumerate() {
            FpProfile::from_entry(row)?;
            if self.fingerprint_profiles[..i]
                .iter()
                .any(|other| (&other.id, other.version) == (&row.id, row.version))
            {
                return Err(ContentError::DuplicateFpProfile(row.id.clone()).into());
            }
        }
        let tables =
            TableDigests::compute(&self.extraction, &self.profiles, &self.fingerprint_profiles)?;
        if tables != self.root.tables || self.root.compute()? != self.global_root {
            return Err(HeaderError::CommitmentMismatch);
        }
        let mut out = Vec::new();
        lp_into(&mut out, HEADER_FORMAT.as_bytes(), "format")?;
        lp_into(&mut out, self.ledger_shard_id.as_bytes(), "ledger_shard_id")?;
        lp_into(&mut out, self.root.dataset_id.as_bytes(), "dataset_id")?;
        out.extend_from_slice(&self.root.version.to_be_bytes());
        lp_into(
            &mut out,
            self.parent_header_digest
                .as_ref()
                .map_or(&[][..], |v| &v[..]),
            "parent_header_digest",
        )?;
        out.extend_from_slice(&self.created_at_unix_s.to_be_bytes());
        lp_into(&mut out, self.parser_id.as_bytes(), "parser_id")?;
        lp_into(
            &mut out,
            self.canonical_parser_version.as_bytes(),
            "canonical_parser_version",
        )?;
        lp_into(&mut out, self.model_hash.as_bytes(), "model_hash")?;
        out.extend_from_slice(&extraction_table_bytes(&self.extraction)?);
        out.extend_from_slice(&profile_table_bytes(&self.profiles)?);
        out.extend_from_slice(&fp_profile_table_bytes(&self.fingerprint_profiles)?);
        out.push(self.root.p);
        out.extend_from_slice(&self.root.item_count.to_be_bytes());
        out.extend_from_slice(&self.root.occurrence_total.to_be_bytes());
        out.extend_from_slice(&self.rejected_count.to_be_bytes());
        out.extend_from_slice(&self.unfingerprinted_count.to_be_bytes());
        out.extend_from_slice(&self.global_root);
        out.extend_from_slice(&self.root.item_root);
        out.extend_from_slice(&self.root.similarity_root);
        lp_into(
            &mut out,
            self.suite.wire_name().as_bytes(),
            "signature_suite",
        )?;
        lp_into(&mut out, self.ed25519_key_id.as_bytes(), "ed25519_key_id")?;
        lp_into(&mut out, self.pq_key_id.as_bytes(), "pq_key_id")?;
        Ok(out)
    }

    /// Hash the validated binary header.
    pub fn digest(&self) -> Result<[u8; 32], HeaderError> {
        Ok(h(Domain::Header, &[&self.encode()?]))
    }

    /// Sign an Ed25519 header with an existing caller-managed signing key.
    pub fn sign_ed25519(&self, key: &SigningKey) -> Result<SignatureEnvelopeV3, HeaderError> {
        if self.suite != SignatureSuite::Ed25519 {
            return Err(HeaderError::InvalidSuite);
        }
        Ok(SignatureEnvelopeV3::sign_ed25519(
            DomainSeparator::new(DOMAIN)?,
            self.digest()?,
            key,
        ))
    }

    fn check_envelope_binding(
        &self,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
    ) -> Result<(), HeaderError> {
        let digest = self.digest()?;
        if envelope.suite != self.suite
            || envelope.domain_separator.as_str() != DOMAIN
            || envelope.payload_digest != digest
            || self.ed25519_key_id != key_id
        {
            return Err(HeaderError::EnvelopeMismatch);
        }
        Ok(())
    }

    /// Verify an Ed25519-suite header against a key resolved by the caller
    /// from an authenticated key directory. `key_id` is the identifier used
    /// for that lookup. A hybrid header is refused here: its post-quantum key
    /// must be pinned, so use [`Self::verify_hybrid`].
    pub fn verify(
        &self,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
        trusted_key: &[u8; 32],
    ) -> Result<(), HeaderError> {
        self.check_envelope_binding(envelope, key_id)?;
        let verified = match self.suite {
            SignatureSuite::Ed25519 => envelope.verify_classical()?,
            SignatureSuite::HybridEd25519SlhDsaSha2_256s => {
                return Err(HeaderError::PinnedKeyRequired);
            }
            // Headers do not carry this suite yet; `encode` refuses it.
            SignatureSuite::SlhDsaSha2_256s => return Err(HeaderError::InvalidSuite),
        };
        if &verified.ed25519_public_key != trusted_key {
            return Err(HeaderError::EnvelopeMismatch);
        }
        Ok(())
    }

    /// Verify a hybrid header against both public keys resolved by the caller
    /// from an authenticated key directory (ADR-0046 key pins). `key_id` and
    /// `pq_key_id` are the identifiers used for those two lookups; each must
    /// equal the identifier the header signed.
    pub fn verify_hybrid(
        &self,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
        trusted_key: &[u8; 32],
        pq_key_id: &str,
        trusted_pq_key: &[u8],
    ) -> Result<(), HeaderError> {
        self.check_envelope_binding(envelope, key_id)?;
        if self.suite != SignatureSuite::HybridEd25519SlhDsaSha2_256s {
            return Err(HeaderError::InvalidSuite);
        }
        if self.pq_key_id != pq_key_id {
            return Err(HeaderError::EnvelopeMismatch);
        }
        envelope.verify_hybrid_with_keys(trusted_key, trusted_pq_key)?;
        Ok(())
    }
}

struct HeaderReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> HeaderReader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], HeaderError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(HeaderError::InvalidEncoding)?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(HeaderError::InvalidEncoding)?;
        self.offset = end;
        Ok(bytes)
    }
    fn u8(&mut self) -> Result<u8, HeaderError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, HeaderError> {
        Ok(u16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| HeaderError::InvalidEncoding)?,
        ))
    }
    fn u32(&mut self) -> Result<u32, HeaderError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| HeaderError::InvalidEncoding)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, HeaderError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| HeaderError::InvalidEncoding)?,
        ))
    }
    fn fixed(&mut self) -> Result<[u8; 32], HeaderError> {
        self.take(32)?
            .try_into()
            .map_err(|_| HeaderError::InvalidEncoding)
    }
    fn bytes(&mut self) -> Result<&'a [u8], HeaderError> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    fn string(&mut self) -> Result<String, HeaderError> {
        Ok(std::str::from_utf8(self.bytes()?)
            .map_err(|_| HeaderError::InvalidEncoding)?
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::super::version::empty_similarity_root;
    use super::*;

    fn header() -> DatasetHeader {
        let tables = TableDigests::compute(&[], &[], &[]).unwrap();
        let root = GlobalRootInput {
            dataset_id: "dataset".into(),
            version: 1,
            p: 0,
            item_count: 1,
            occurrence_total: 1,
            tables,
            item_root: [4; 32],
            similarity_root: empty_similarity_root(),
        };
        DatasetHeader {
            ledger_shard_id: "files".into(),
            parent_header_digest: None,
            created_at_unix_s: 1,
            parser_id: "fallback".into(),
            canonical_parser_version: "v1".into(),
            model_hash: "none".into(),
            extraction: vec![],
            profiles: vec![],
            fingerprint_profiles: vec![],
            global_root: root.compute().unwrap(),
            root,
            rejected_count: 0,
            unfingerprinted_count: 1,
            suite: SignatureSuite::Ed25519,
            ed25519_key_id: "key-1".into(),
            pq_key_id: String::new(),
        }
    }

    #[test]
    fn signed_header_binds_fields_and_authenticated_key() {
        let header = header();
        let key = SigningKey::from_bytes(&[7; 32]);
        let envelope = header.sign_ed25519(&key).unwrap();
        let public_key = key.verifying_key().to_bytes();
        header.verify(&envelope, "key-1", &public_key).unwrap();
        assert!(matches!(
            header.verify(&envelope, "wrong", &public_key),
            Err(HeaderError::EnvelopeMismatch)
        ));
        assert!(matches!(
            header.verify(&envelope, "key-1", &[9; 32]),
            Err(HeaderError::EnvelopeMismatch)
        ));
        let mut changed = header.clone();
        changed.rejected_count += 1;
        assert!(matches!(
            changed.verify(&envelope, "key-1", &public_key),
            Err(HeaderError::EnvelopeMismatch)
        ));
        changed = header.clone();
        changed.root.item_root[0] ^= 1;
        assert!(matches!(
            changed.verify(&envelope, "key-1", &public_key),
            Err(HeaderError::CommitmentMismatch)
        ));
        let mut tampered = envelope.clone();
        tampered.signatures[0].signature[0] ^= 1;
        assert!(matches!(
            header.verify(&tampered, "key-1", &public_key),
            Err(HeaderError::Signature(_))
        ));
    }

    #[test]
    fn binary_header_roundtrips_and_rejects_truncation_and_trailing_bytes() {
        let original = header();
        let encoded = original.encode().unwrap();
        let decoded = DatasetHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        for n in 0..encoded.len() {
            assert!(
                matches!(
                    DatasetHeader::decode(&encoded[..n]),
                    Err(HeaderError::InvalidEncoding)
                ),
                "wrong result for {n} bytes"
            );
        }
        let mut trailing = encoded;
        trailing.push(0);
        assert!(matches!(
            DatasetHeader::decode(&trailing),
            Err(HeaderError::InvalidEncoding)
        ));
    }

    /// `header()` with these tables and commitments consistent with them, so
    /// the tables' contents are the only possible fault.
    fn listing(
        extraction: Vec<ExtractionEntry>,
        profiles: Vec<ProfileEntry>,
        fingerprint_profiles: Vec<FpProfileEntry>,
    ) -> DatasetHeader {
        let mut h = header();
        h.root.tables =
            TableDigests::compute(&extraction, &profiles, &fingerprint_profiles).unwrap();
        h.global_root = h.root.compute().unwrap();
        h.extraction = extraction;
        h.profiles = profiles;
        h.fingerprint_profiles = fingerprint_profiles;
        h
    }

    /// The bytes of `header()` with one empty table (0 extraction, 1
    /// canonicalization, 2 fingerprint) replaced, bypassing the encoder.
    fn spliced(table: usize, replacement: Vec<u8>) -> Vec<u8> {
        let mut bytes = header().encode().unwrap();
        // The three `u16` counts sit before `p`, four counters, three roots
        // and the three suite strings.
        let tail = 1 + 4 * 8 + 3 * 32 + (4 + 7) + (4 + 5) + 4;
        let at = bytes.len() - tail - 2 * (3 - table);
        assert_eq!(bytes[at..at + 2], [0, 0]);
        bytes.splice(at..at + 2, replacement);
        bytes
    }

    /// A row with the parameters its profile requires.
    fn extraction_row(id: &str, version: u32) -> ExtractionEntry {
        let params = match id {
            "jsonl/field" => vec![("field".into(), "/text".into())],
            _ => vec![],
        };
        ExtractionEntry {
            id: id.into(),
            version,
            implementation_id: "impl=1".into(),
            params,
        }
    }

    fn profile_row(id: &str, version: u32) -> ProfileEntry {
        ProfileEntry {
            id: id.into(),
            version,
            implementation_id: "impl=1".into(),
        }
    }

    #[test]
    fn rejects_unpublished_profiles_in_every_table() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let fp = |id: &str, version| FpProfileEntry {
            id: id.into(),
            version,
            ..FpProfile::text_minhash_120().entry()
        };
        // An unknown id, and a published id at an unpublished version.
        for (id, version) in [("other/profile", 1), ("", 2)] {
            let named = |published: &str| {
                let id = if id.is_empty() { published } else { id };
                (id.to_owned(), version)
            };
            let (x, xv) = named("jsonl/field");
            let (c, cv) = named("text/utf8-nfc");
            let (f, fv) = named("text/minhash-120");
            let cases = [
                (
                    listing(vec![extraction_row(&x, xv)], vec![], vec![]),
                    extraction_table_bytes(&[extraction_row(&x, xv)]).unwrap(),
                    format!("{x}@{xv}"),
                ),
                (
                    listing(vec![], vec![profile_row(&c, cv)], vec![]),
                    profile_table_bytes(&[profile_row(&c, cv)]).unwrap(),
                    format!("{c}@{cv}"),
                ),
                (
                    listing(vec![], vec![], vec![fp(&f, fv)]),
                    fp_profile_table_bytes(&[fp(&f, fv)]).unwrap(),
                    format!("{f}@{fv}"),
                ),
            ];
            for (table, (listed, table_bytes, name)) in cases.into_iter().enumerate() {
                for err in [
                    listed.encode().unwrap_err(),
                    listed.sign_ed25519(&key).unwrap_err(),
                    DatasetHeader::decode(&spliced(table, table_bytes)).unwrap_err(),
                ] {
                    assert!(
                        matches!(&err, HeaderError::UnpublishedProfile(got) if *got == name),
                        "table {table}, {name}: {err:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn accepts_every_published_profile() {
        let rows = |list: &[(&str, u32)]| -> Vec<ProfileEntry> {
            list.iter().map(|&(id, v)| profile_row(id, v)).collect()
        };
        let listed = listing(
            PUBLISHED_EXTRACTION_PROFILES
                .iter()
                .map(|&(id, v)| extraction_row(id, v))
                .collect(),
            rows(PUBLISHED_CANON_PROFILES),
            vec![FpProfile::text_minhash_120().entry()],
        );
        let bytes = listed.encode().unwrap();
        assert_eq!(
            DatasetHeader::decode(&bytes).unwrap().encode().unwrap(),
            bytes
        );
    }

    #[test]
    fn rejects_other_parameters_and_repeats_of_a_published_fingerprint_profile() {
        let row = FpProfile::text_minhash_120().entry();
        let mut banding = row.clone();
        banding.bands = 19;
        assert!(matches!(
            listing(vec![], vec![], vec![banding]).encode(),
            Err(HeaderError::Content(ContentError::InvalidFpParams(_)))
        ));
        assert!(matches!(
            listing(vec![], vec![], vec![row.clone(), row]).encode(),
            Err(HeaderError::Content(ContentError::DuplicateFpProfile(_)))
        ));
    }

    #[test]
    fn rejects_other_extraction_parameters_in_encode_and_decode() {
        let mut row = extraction_row("jsonl/field", 1);
        row.params.clear();
        let invalid = |e: HeaderError| {
            matches!(
                e,
                HeaderError::Content(ContentError::InvalidExtractionParams(
                    "jsonl/field v1 requires field"
                ))
            )
        };
        let listed = listing(vec![row.clone()], vec![], vec![]);
        assert!(invalid(listed.encode().unwrap_err()));
        // Decoding recomputes the commitments from the spliced table, so the
        // parameter check is what stops it.
        let bytes = spliced(0, extraction_table_bytes(&[row]).unwrap());
        assert!(invalid(DatasetHeader::decode(&bytes).unwrap_err()));
    }

    #[test]
    fn rejects_a_repeated_canonicalization_profile() {
        let mut other = profile_row("bytes/raw", 1);
        other.implementation_id = "impl=2".into();
        let listed = listing(vec![], vec![profile_row("bytes/raw", 1), other], vec![]);
        assert!(matches!(
            listed.encode(),
            Err(HeaderError::Content(ContentError::DuplicateProfile(id))) if id == "bytes/raw"
        ));
    }

    #[test]
    fn every_published_profile_has_vectors() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../verifiers/test_vectors/dataset_profile_vectors.json"
        ))
        .unwrap();
        let sets = file["profiles"].as_array().unwrap();
        for (kind, published) in [
            ("extraction", PUBLISHED_EXTRACTION_PROFILES),
            ("canonicalization", PUBLISHED_CANON_PROFILES),
            ("fingerprint", PUBLISHED_FP_PROFILES),
        ] {
            let vectors: Vec<(&str, u32)> = sets
                .iter()
                .filter(|s| s["kind"] == kind && !s["positive"].as_array().unwrap().is_empty())
                .map(|s| {
                    let version = u32::try_from(s["version"].as_u64().unwrap()).unwrap();
                    (s["id"].as_str().unwrap(), version)
                })
                .collect();
            assert_eq!(vectors, published, "{kind}");
        }
    }

    #[test]
    fn rejects_suite_relabel_and_mismatched_tables() {
        let header = header();
        let key = SigningKey::from_bytes(&[7; 32]);
        let envelope = header.sign_ed25519(&key).unwrap();
        let mut changed = header.clone();
        changed.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
        changed.pq_key_id = "pq".into();
        assert!(matches!(
            changed.verify(&envelope, "key-1", &key.verifying_key().to_bytes()),
            Err(HeaderError::EnvelopeMismatch)
        ));
        changed = header;
        changed.profiles.push(profile_row("bytes/raw", 1));
        assert!(matches!(
            changed.encode(),
            Err(HeaderError::CommitmentMismatch)
        ));
    }

    #[test]
    fn hybrid_header_is_refused_without_a_pinned_pq_key() {
        use olympus_crypto::signature_envelope::{
            DomainSeparator, SignatureEnvelopeV3, SIGNATURE_ENVELOPE_V3_SCHEMA,
        };
        let mut hybrid = header();
        hybrid.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
        hybrid.pq_key_id = "pq".into();
        let envelope = SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: hybrid.suite,
            domain_separator: DomainSeparator::new(DOMAIN).unwrap(),
            payload_digest: hybrid.digest().unwrap(),
            signatures: vec![],
        };
        // Why: the binding checks pass, so the refusal is the missing pin and
        // not an envelope mismatch. A hybrid header carries no key of its own.
        assert!(matches!(
            hybrid.verify(&envelope, "key-1", &[7; 32]),
            Err(HeaderError::PinnedKeyRequired)
        ));
        // A classical header is not accepted through the hybrid entry point.
        let classical = header();
        let classical_envelope = classical
            .sign_ed25519(&SigningKey::from_bytes(&[7; 32]))
            .unwrap();
        assert!(matches!(
            classical.verify_hybrid(&classical_envelope, "key-1", &[7; 32], "", &[0; 64]),
            Err(HeaderError::InvalidSuite)
        ));
        // Why: binding and suite both pass, so the only difference between
        // these two calls is the pq key id. A different id is rejected as a
        // mismatch; the signed id is not mere metadata.
        assert!(matches!(
            hybrid.verify_hybrid(&envelope, "key-1", &[7; 32], "other", &[0; 64]),
            Err(HeaderError::EnvelopeMismatch)
        ));
        assert!(!matches!(
            hybrid.verify_hybrid(&envelope, "key-1", &[7; 32], "pq", &[0; 64]),
            Err(HeaderError::EnvelopeMismatch)
        ));
    }
}
