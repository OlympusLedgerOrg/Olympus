// SPDX-License-Identifier: Apache-2.0

//! Binary dataset headers and their authenticated envelopes (RFC §6–7).
//! ADR-0048 step 5 moves new headers to the SLH-DSA-only suite; Ed25519 and
//! hybrid headers stay readable.

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{
    DomainSeparator, SignatureEnvelopeError, SignatureEnvelopeV3, SignatureSuite,
};
#[cfg(feature = "slh-dsa")]
use olympus_crypto::signature_envelope::{SlhDsaSigningError, SlhDsaSigningKey};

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
    /// Authenticated key-directory identifier for the Ed25519 key, empty for
    /// the SLH-DSA-only suite.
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
    /// A hybrid or SLH-DSA-only header was verified without a pinned
    /// post-quantum key.
    #[error("this header must be verified with a pinned post-quantum key")]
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
    /// SLH-DSA signing failed.
    #[cfg(feature = "slh-dsa")]
    #[error(transparent)]
    Signing(#[from] SlhDsaSigningError),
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
            "slh-dsa-sha2-256s" => SignatureSuite::SlhDsaSha2_256s,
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
        ] {
            if value.is_empty() {
                return Err(ContentError::EmptyField(name).into());
            }
            if u32::try_from(value.len()).is_err() {
                return Err(ContentError::FieldTooLong(name).into());
            }
        }
        for (name, value) in [
            ("ed25519_key_id", self.ed25519_key_id.as_str()),
            ("pq_key_id", self.pq_key_id.as_str()),
        ] {
            if u32::try_from(value.len()).is_err() {
                return Err(ContentError::FieldTooLong(name).into());
            }
        }
        // Each suite names exactly the keys it signs with: an Ed25519 key id
        // unless the header is SLH-DSA-only, a post-quantum key id unless it
        // is Ed25519-only.
        let (ed25519, pq) = (!self.ed25519_key_id.is_empty(), !self.pq_key_id.is_empty());
        if self.suite != SignatureSuite::SlhDsaSha2_256s && !ed25519 {
            return Err(ContentError::EmptyField("ed25519_key_id").into());
        }
        match (self.suite, ed25519, pq) {
            (SignatureSuite::Ed25519, true, false)
            | (SignatureSuite::HybridEd25519SlhDsaSha2_256s, true, true)
            | (SignatureSuite::SlhDsaSha2_256s, false, true) => (),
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

    /// Sign an SLH-DSA-only header with the dedicated dataset key. Pass fresh
    /// OS randomness as `randomizer` for every signature (hedged FIPS 205).
    #[cfg(feature = "slh-dsa")]
    pub fn sign_slh_dsa(
        &self,
        key: &SlhDsaSigningKey,
        randomizer: &[u8; 32],
    ) -> Result<SignatureEnvelopeV3, HeaderError> {
        if self.suite != SignatureSuite::SlhDsaSha2_256s {
            return Err(HeaderError::InvalidSuite);
        }
        Ok(SignatureEnvelopeV3::sign_slh_dsa_sha2_256s(
            DomainSeparator::new(DOMAIN)?,
            self.digest()?,
            key,
            randomizer,
        )?)
    }

    /// Check that the envelope signs this header, and that `key_id` (the
    /// identifier the caller looked the key up by) is the one it names.
    fn check_envelope_binding(
        &self,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
        signed_key_id: &str,
    ) -> Result<(), HeaderError> {
        let digest = self.digest()?;
        if envelope.suite != self.suite
            || envelope.domain_separator.as_str() != DOMAIN
            || envelope.payload_digest != digest
            || signed_key_id != key_id
        {
            return Err(HeaderError::EnvelopeMismatch);
        }
        Ok(())
    }

    /// Verify an Ed25519-suite header against a key resolved by the caller
    /// from an authenticated key directory. `key_id` is the identifier used
    /// for that lookup. Hybrid and SLH-DSA-only headers are refused here: their
    /// post-quantum key must be pinned, so use [`Self::verify_hybrid`] or
    /// [`Self::verify_slh_dsa`].
    pub fn verify(
        &self,
        envelope: &SignatureEnvelopeV3,
        key_id: &str,
        trusted_key: &[u8; 32],
    ) -> Result<(), HeaderError> {
        self.check_envelope_binding(envelope, key_id, &self.ed25519_key_id)?;
        let verified = match self.suite {
            SignatureSuite::Ed25519 => envelope.verify_classical()?,
            SignatureSuite::HybridEd25519SlhDsaSha2_256s | SignatureSuite::SlhDsaSha2_256s => {
                return Err(HeaderError::PinnedKeyRequired);
            }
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
        self.check_envelope_binding(envelope, key_id, &self.ed25519_key_id)?;
        if self.suite != SignatureSuite::HybridEd25519SlhDsaSha2_256s {
            return Err(HeaderError::InvalidSuite);
        }
        if self.pq_key_id != pq_key_id {
            return Err(HeaderError::EnvelopeMismatch);
        }
        envelope.verify_hybrid_with_keys(trusted_key, trusted_pq_key)?;
        Ok(())
    }

    /// Verify an SLH-DSA-only header against the dataset key the caller pinned
    /// for `pq_key_id` (ADR-0046). The envelope's carried key must equal the
    /// pin. Without the `slh-dsa` feature this fails closed.
    pub fn verify_slh_dsa(
        &self,
        envelope: &SignatureEnvelopeV3,
        pq_key_id: &str,
        trusted_pq_key: &[u8],
    ) -> Result<(), HeaderError> {
        self.check_envelope_binding(envelope, pq_key_id, &self.pq_key_id)?;
        if self.suite != SignatureSuite::SlhDsaSha2_256s {
            return Err(HeaderError::InvalidSuite);
        }
        // Other workspace members may enable the dependency's SLH-DSA
        // feature through Cargo feature unification. This API still requires
        // the manifest crate's own opt-in.
        if !cfg!(feature = "slh-dsa") {
            return Err(SignatureEnvelopeError::UnsupportedAlgorithm(
                olympus_crypto::signature_envelope::SignatureAlgorithm::SlhDsaSha2_256s,
            )
            .into());
        }
        envelope.verify_slh_dsa_with_key(trusted_pq_key)?;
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

    fn pq_header() -> DatasetHeader {
        let mut header = header();
        header.suite = SignatureSuite::SlhDsaSha2_256s;
        header.ed25519_key_id = String::new();
        header.pq_key_id = "dataset-pq-1".into();
        header
    }

    #[test]
    fn each_suite_names_exactly_the_keys_it_signs_with() {
        let pq = pq_header();
        let decoded = DatasetHeader::decode(&pq.encode().unwrap()).unwrap();
        assert_eq!(decoded.suite, SignatureSuite::SlhDsaSha2_256s);
        assert_eq!(decoded.ed25519_key_id, "");
        assert_eq!(decoded.pq_key_id, "dataset-pq-1");
        assert_eq!(decoded.digest().unwrap(), pq.digest().unwrap());
        // Why: each case changes one key id away from a header that encodes,
        // so the refusal is that id and not another field.
        let mut with_ed25519 = pq.clone();
        with_ed25519.ed25519_key_id = "key-1".into();
        assert!(matches!(
            with_ed25519.encode(),
            Err(HeaderError::InvalidSuite)
        ));
        let mut without_pq = pq;
        without_pq.pq_key_id = String::new();
        assert!(matches!(
            without_pq.encode(),
            Err(HeaderError::InvalidSuite)
        ));
        let mut classical = header();
        classical.ed25519_key_id = String::new();
        assert!(matches!(
            classical.encode(),
            Err(HeaderError::Content(ContentError::EmptyField(
                "ed25519_key_id"
            )))
        ));
        let mut hybrid = header();
        hybrid.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
        hybrid.pq_key_id = "pq".into();
        hybrid.encode().unwrap();
        hybrid.ed25519_key_id = String::new();
        assert!(matches!(
            hybrid.encode(),
            Err(HeaderError::Content(ContentError::EmptyField(
                "ed25519_key_id"
            )))
        ));
    }

    #[test]
    fn a_pq_only_header_is_refused_by_the_classical_entry_points() {
        let pq = pq_header();
        assert!(matches!(
            pq.sign_ed25519(&SigningKey::from_bytes(&[7; 32])),
            Err(HeaderError::InvalidSuite)
        ));
        let envelope = SignatureEnvelopeV3 {
            schema: olympus_crypto::signature_envelope::SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: pq.suite,
            domain_separator: DomainSeparator::new(DOMAIN).unwrap(),
            payload_digest: pq.digest().unwrap(),
            signatures: vec![],
        };
        // Why: the binding checks pass (the signed Ed25519 id is empty), so
        // the refusal is the missing pin.
        assert!(matches!(
            pq.verify(&envelope, "", &[7; 32]),
            Err(HeaderError::PinnedKeyRequired)
        ));
        assert!(matches!(
            pq.verify_hybrid(&envelope, "", &[7; 32], "dataset-pq-1", &[0; 64]),
            Err(HeaderError::InvalidSuite)
        ));
        // A classical header is not accepted through the PQ-only entry point.
        let classical = header();
        let classical_envelope = classical
            .sign_ed25519(&SigningKey::from_bytes(&[7; 32]))
            .unwrap();
        assert!(matches!(
            classical.verify_slh_dsa(&classical_envelope, "", &[0; 64]),
            Err(HeaderError::InvalidSuite)
        ));
    }

    #[cfg(not(feature = "slh-dsa"))]
    #[test]
    fn a_pq_only_header_fails_closed_without_the_slh_dsa_feature() {
        use olympus_crypto::signature_envelope::{
            SignatureAlgorithm, SignatureComponent, SIGNATURE_ENVELOPE_V3_SCHEMA,
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        };
        let pq = pq_header();
        let envelope = SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: pq.suite,
            domain_separator: DomainSeparator::new(DOMAIN).unwrap(),
            payload_digest: pq.digest().unwrap(),
            signatures: vec![SignatureComponent {
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                public_key: vec![0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
                signature: vec![0; SLH_DSA_SHA2_256S_SIGNATURE_LEN],
            }],
        };
        assert!(matches!(
            pq.verify_slh_dsa(
                &envelope,
                "dataset-pq-1",
                &[0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]
            ),
            Err(HeaderError::Signature(
                SignatureEnvelopeError::UnsupportedAlgorithm(SignatureAlgorithm::SlhDsaSha2_256s)
            ))
        ));
    }

    #[cfg(feature = "slh-dsa")]
    mod slh_dsa {
        use super::*;
        use olympus_crypto::signature_envelope::{SignatureAlgorithm, SlhDsaSigningKey};

        fn dataset_key(seed: u8) -> SlhDsaSigningKey {
            SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed ^ 1; 32], &[seed ^ 2; 32])
        }

        #[test]
        fn pq_only_header_verifies_under_its_pinned_dataset_key() {
            let header = pq_header();
            let key = dataset_key(0x31);
            let pin = key.public_key_bytes();
            let envelope = header.sign_slh_dsa(&key, &[0x5a; 32]).unwrap();
            assert_eq!(envelope.suite, SignatureSuite::SlhDsaSha2_256s);
            header
                .verify_slh_dsa(&envelope, "dataset-pq-1", &pin)
                .unwrap();
            assert!(matches!(
                header.verify_slh_dsa(&envelope, "other", &pin),
                Err(HeaderError::EnvelopeMismatch)
            ));
            assert!(matches!(
                header.verify_slh_dsa(
                    &envelope,
                    "dataset-pq-1",
                    &dataset_key(0x41).public_key_bytes()
                ),
                Err(HeaderError::Signature(
                    SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
                ))
            ));
            let mut changed = header.clone();
            changed.rejected_count += 1;
            assert!(matches!(
                changed.verify_slh_dsa(&envelope, "dataset-pq-1", &pin),
                Err(HeaderError::EnvelopeMismatch)
            ));
            let mut tampered = envelope.clone();
            tampered.signatures[0].signature[0] ^= 1;
            assert!(matches!(
                header.verify_slh_dsa(&tampered, "dataset-pq-1", &pin),
                Err(HeaderError::Signature(
                    SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
                ))
            ));
        }

        #[test]
        fn only_a_pq_only_header_is_signed_with_the_dataset_key() {
            assert!(matches!(
                header().sign_slh_dsa(&dataset_key(0x31), &[0x5a; 32]),
                Err(HeaderError::InvalidSuite)
            ));
            // Why: the same header and key sign twice with different
            // randomness, so equal output would mean the randomizer is unused.
            let header = pq_header();
            let key = dataset_key(0x31);
            let first = header.sign_slh_dsa(&key, &[0x5a; 32]).unwrap();
            let second = header.sign_slh_dsa(&key, &[0xa5; 32]).unwrap();
            assert_ne!(
                first.signatures[0].signature,
                second.signatures[0].signature
            );
        }

        #[test]
        fn a_pq_only_envelope_cannot_be_relabelled_as_another_suite() {
            let header = pq_header();
            let key = dataset_key(0x31);
            let envelope = header.sign_slh_dsa(&key, &[0x5a; 32]).unwrap();
            let mut hybrid = header.clone();
            hybrid.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
            hybrid.ed25519_key_id = "key-1".into();
            assert!(matches!(
                hybrid.verify_hybrid(
                    &envelope,
                    "key-1",
                    &[7; 32],
                    "dataset-pq-1",
                    &key.public_key_bytes()
                ),
                Err(HeaderError::EnvelopeMismatch)
            ));
        }
    }
}
