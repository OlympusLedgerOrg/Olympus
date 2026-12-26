// SPDX-License-Identifier: Apache-2.0

//! Verification of OpenTimestamps Bitcoin attestations against operator-pinned
//! Bitcoin mainnet block headers.
//!
//! An OTS terminal contains only a block height and the message that should be
//! that block's Merkle root. A calendar-supplied height/tag is not evidence by
//! itself. The operator therefore exports headers from a trusted, fully
//! validated Bitcoin Core node and pins them in a local manifest. We verify the
//! exact header hash, proof of work, mainnet target bound, and raw Merkle-root
//! field before an upgraded receipt is allowed to become verified evidence.

use std::collections::BTreeMap;
use std::path::Path;

use num_bigint::BigUint;
use serde::{de, Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use super::ots_tree::BitcoinAttestation;

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_HEADERS: usize = 50_000;
const MAINNET_POW_LIMIT_HEX: &[u8] =
    b"00000000ffff0000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum TrustedHeaderError {
    #[error("read trusted Bitcoin header manifest: {0}")]
    Read(String),
    #[error("trusted Bitcoin header manifest exceeds {MAX_MANIFEST_BYTES} bytes")]
    TooLarge,
    #[error("parse trusted Bitcoin header manifest: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported trusted Bitcoin header manifest: {0}")]
    InvalidManifest(String),
    #[error("trusted Bitcoin header {height}: {detail}")]
    InvalidHeader { height: u64, detail: String },
    #[error("trusted Bitcoin header manifest has no entry for height {0}")]
    MissingHeight(u64),
    #[error("OTS Merkle root does not match trusted Bitcoin header at height {height}")]
    MerkleRootMismatch { height: u64 },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderManifest {
    schema_version: u8,
    network: String,
    #[serde(deserialize_with = "deserialize_bounded_headers")]
    headers: Vec<HeaderEntryWire>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderEntryWire {
    height: u64,
    header_hex: String,
    block_hash_hex: String,
}

#[derive(Debug, Clone)]
struct TrustedHeader {
    raw_merkle_root: [u8; 32],
    block_hash_hex: String,
    block_time: u32,
}

#[derive(Debug, Clone)]
pub struct TrustedBitcoinHeaders {
    headers: BTreeMap<u64, TrustedHeader>,
    manifest_digest: [u8; 32],
    provider_observation: Option<ProviderObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedHeaderVerification {
    pub height: u64,
    pub merkle_root_hex: String,
    pub block_hash_hex: String,
    pub block_time: u32,
    pub manifest_digest_hex: String,
    pub provider_observation: Option<ProviderObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderObservation {
    pub digest_hex: String,
    pub observed_at_utc: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceWire {
    schema: String,
    source: String,
    independent_full_node_validation: bool,
    observed_at_utc: String,
    minimum_confirmations: u64,
    chainstack_tip_before: u64,
    blockstream_tip_before: u64,
    chainstack_tip_after: u64,
    blockstream_tip_after: u64,
    confirmations: Vec<ConfirmationWire>,
    manifest_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationWire {
    height: u64,
    chainstack_confirmations_observed: u64,
    blockstream_confirmations_observed: u64,
}

fn provenance_error(message: &str) -> TrustedHeaderError {
    TrustedHeaderError::InvalidManifest(format!("provider observation: {message}"))
}

fn sidecar_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".provenance.json");
    name.into()
}

fn load_provenance(
    path: &Path,
    required: bool,
    bytes: &[u8],
    heights: &BTreeMap<u64, TrustedHeader>,
    now: time::OffsetDateTime,
) -> Result<Option<ProviderObservation>, TrustedHeaderError> {
    let sidecar = sidecar_path(path);
    if !required {
        return match std::fs::symlink_metadata(&sidecar) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(provenance_error(
                "sidecar present or unreadable; select provider-pair mode explicitly",
            )),
        };
    }
    let raw = super::safe_file::read_bounded_regular_file(&sidecar, 64 * 1024)
        .map_err(|_| provenance_error("missing, invalid or unreadable required sidecar"))?;
    let p: ProvenanceWire =
        serde_json::from_slice(&raw).map_err(|_| provenance_error("invalid sidecar JSON"))?;
    if p.schema != "olympus-hosted-bitcoin-header-observation/v1"
        || p.source != "chainstack-and-blockstream"
        || p.independent_full_node_validation
        || p.minimum_confirmations != 6
        || p.manifest_sha256 != hex::encode(Sha256::digest(bytes))
    {
        return Err(provenance_error(
            "unsupported source or manifest digest mismatch",
        ));
    }
    let when = time::OffsetDateTime::parse(
        &p.observed_at_utc,
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| provenance_error("invalid observation time"))?;
    if when.offset() != time::UtcOffset::UTC
        || when > now + time::Duration::minutes(5)
        || when < now - time::Duration::hours(24)
    {
        return Err(provenance_error(
            "observation stale or in the future; refresh both providers",
        ));
    }
    let cs_tip = p.chainstack_tip_before.min(p.chainstack_tip_after);
    let bs_tip = p.blockstream_tip_before.min(p.blockstream_tip_after);
    if [
        p.chainstack_tip_before,
        p.chainstack_tip_after,
        p.blockstream_tip_before,
        p.blockstream_tip_after,
    ]
    .iter()
    .any(|tip| *tip > u64::from(u32::MAX))
        || heights.len() > 100
        || p.confirmations.len() != heights.len()
    {
        return Err(provenance_error("invalid observation bounds"));
    }
    for (height, count) in heights.keys().zip(&p.confirmations) {
        let cs_depth = cs_tip.checked_sub(*height).and_then(|n| n.checked_add(1));
        let bs_depth = bs_tip.checked_sub(*height).and_then(|n| n.checked_add(1));
        if count.height != *height
            || count.chainstack_confirmations_observed < 6
            || count.blockstream_confirmations_observed < 6
            || cs_depth.is_none_or(|n| n < count.chainstack_confirmations_observed)
            || bs_depth != Some(count.blockstream_confirmations_observed)
        {
            return Err(provenance_error("confirmation range or depth mismatch"));
        }
    }
    Ok(Some(ProviderObservation {
        digest_hex: hex::encode(Sha256::digest(&raw)),
        observed_at_utc: p.observed_at_utc,
    }))
}

impl TrustedBitcoinHeaders {
    pub fn load(path: &Path) -> Result<Self, TrustedHeaderError> {
        Self::load_for_source(path, false)
    }

    pub fn load_for_source(path: &Path, provider_pair: bool) -> Result<Self, TrustedHeaderError> {
        Self::load_at(path, provider_pair, time::OffsetDateTime::now_utc())
    }

    fn load_at(
        path: &Path,
        provider_pair: bool,
        now: time::OffsetDateTime,
    ) -> Result<Self, TrustedHeaderError> {
        let bytes = super::safe_file::read_bounded_regular_file(path, MAX_MANIFEST_BYTES).map_err(
            |error| match error {
                super::safe_file::SafeOperatorFileError::TooLarge { .. } => {
                    TrustedHeaderError::TooLarge
                }
                other => TrustedHeaderError::Read(other.to_string()),
            },
        )?;
        let manifest: HeaderManifest = serde_json::from_slice(&bytes)?;
        if manifest.schema_version != 1 {
            return Err(TrustedHeaderError::InvalidManifest(format!(
                "schema_version {} is not supported (expected 1)",
                manifest.schema_version
            )));
        }
        if manifest.network != "bitcoin-mainnet" {
            return Err(TrustedHeaderError::InvalidManifest(format!(
                "network {:?} is not bitcoin-mainnet",
                manifest.network
            )));
        }
        if manifest.headers.is_empty() {
            return Err(TrustedHeaderError::InvalidManifest(
                "headers must not be empty".to_owned(),
            ));
        }

        let mut headers = BTreeMap::new();
        let mut previous_height: Option<u64> = None;
        let mut previous_hash: Option<String> = None;
        for entry in manifest.headers {
            if previous_height.is_some_and(|previous| entry.height <= previous) {
                return Err(TrustedHeaderError::InvalidManifest(
                    "headers must be strictly increasing by height".to_owned(),
                ));
            }
            let header = validate_header(&entry)?;
            if provider_pair {
                if let (Some(height), Some(hash)) = (previous_height, previous_hash.as_ref()) {
                    let mut parent =
                        hex::decode(&entry.header_hex[8..72]).expect("validated header hex");
                    parent.reverse();
                    if height.checked_add(1) != Some(entry.height) || hex::encode(parent) != *hash {
                        return Err(provenance_error(
                            "provider header range is not a single linked chain",
                        ));
                    }
                }
            }
            previous_height = Some(entry.height);
            previous_hash = Some(entry.block_hash_hex.clone());
            if headers.insert(entry.height, header).is_some() {
                return Err(TrustedHeaderError::InvalidManifest(format!(
                    "duplicate height {}",
                    entry.height
                )));
            }
        }

        let provider_observation = load_provenance(path, provider_pair, &bytes, &headers, now)?;
        Ok(Self {
            headers,
            manifest_digest: *blake3::hash(&bytes).as_bytes(),
            provider_observation,
        })
    }

    pub fn verify_attestation(
        &self,
        height: u64,
        ots_merkle_root: &[u8; 32],
    ) -> Result<TrustedHeaderVerification, TrustedHeaderError> {
        let header = self
            .headers
            .get(&height)
            .ok_or(TrustedHeaderError::MissingHeight(height))?;
        if header.raw_merkle_root != *ots_merkle_root {
            return Err(TrustedHeaderError::MerkleRootMismatch { height });
        }
        Ok(TrustedHeaderVerification {
            height,
            merkle_root_hex: hex::encode(header.raw_merkle_root),
            block_hash_hex: header.block_hash_hex.clone(),
            block_time: header.block_time,
            manifest_digest_hex: hex::encode(self.manifest_digest),
            provider_observation: self.provider_observation.clone(),
        })
    }

    /// Verify a receipt by any one of its attestations: each derives from the
    /// same digest, so one match proves the time. Without a match, a height
    /// that is pinned and differs is reported ahead of one that is not pinned.
    pub(super) fn verify_any(
        &self,
        attestations: &[BitcoinAttestation],
    ) -> Result<TrustedHeaderVerification, TrustedHeaderError> {
        let mut failure = None;
        for claim in attestations {
            match self.verify_attestation(claim.block_height, &claim.merkle_root) {
                Ok(verification) => return Ok(verification),
                Err(e) => {
                    if failure.is_none()
                        || matches!(e, TrustedHeaderError::MerkleRootMismatch { .. })
                    {
                        failure = Some(e);
                    }
                }
            }
        }
        Err(failure.unwrap_or_else(|| {
            TrustedHeaderError::InvalidManifest("no Bitcoin attestation to verify".to_owned())
        }))
    }
}

fn deserialize_bounded_headers<'de, D>(deserializer: D) -> Result<Vec<HeaderEntryWire>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedHeadersVisitor;

    impl<'de> de::Visitor<'de> for BoundedHeadersVisitor {
        type Value = Vec<HeaderEntryWire>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "at most {MAX_MANIFEST_HEADERS} trusted Bitcoin headers"
            )
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let initial_capacity = sequence.size_hint().unwrap_or(0).min(MAX_MANIFEST_HEADERS);
            let mut headers = Vec::with_capacity(initial_capacity);
            while let Some(header) = sequence.next_element()? {
                if headers.len() == MAX_MANIFEST_HEADERS {
                    return Err(de::Error::custom(format!(
                        "trusted Bitcoin header manifest exceeds the {MAX_MANIFEST_HEADERS}-header limit"
                    )));
                }
                headers.push(header);
            }
            Ok(headers)
        }
    }

    deserializer.deserialize_seq(BoundedHeadersVisitor)
}

fn validate_header(entry: &HeaderEntryWire) -> Result<TrustedHeader, TrustedHeaderError> {
    if entry.header_hex.len() != 160
        || !entry
            .header_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid_header(
            entry.height,
            "header_hex must be exactly 160 lowercase hexadecimal characters",
        ));
    }
    if entry.block_hash_hex.len() != 64
        || !entry
            .block_hash_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid_header(
            entry.height,
            "block_hash_hex must be exactly 64 lowercase hexadecimal characters",
        ));
    }

    let header_bytes = hex::decode(&entry.header_hex)
        .map_err(|e| invalid_header(entry.height, format!("decode header_hex: {e}")))?;
    let header: [u8; 80] = header_bytes.try_into().map_err(|_| {
        invalid_header(entry.height, "decoded block header is not exactly 80 bytes")
    })?;

    let first = Sha256::digest(header);
    let second = Sha256::digest(first);
    let mut displayed_hash = second.to_vec();
    displayed_hash.reverse();
    let computed_hash_hex = hex::encode(displayed_hash);
    if computed_hash_hex != entry.block_hash_hex {
        return Err(invalid_header(
            entry.height,
            format!("computed block hash {computed_hash_hex} does not match pinned block_hash_hex"),
        ));
    }

    let bits = u32::from_le_bytes(header[72..76].try_into().expect("fixed header slice"));
    let target = target_from_compact(bits)
        .map_err(|detail| invalid_header(entry.height, format!("invalid nBits: {detail}")))?;
    let hash_value = BigUint::from_bytes_le(&second);
    if hash_value > target {
        return Err(invalid_header(
            entry.height,
            "block header does not satisfy its proof-of-work target",
        ));
    }

    let raw_merkle_root = header[36..68]
        .try_into()
        .expect("fixed Bitcoin Merkle-root slice");
    let block_time = u32::from_le_bytes(header[68..72].try_into().expect("fixed header slice"));
    Ok(TrustedHeader {
        raw_merkle_root,
        block_hash_hex: entry.block_hash_hex.clone(),
        block_time,
    })
}

fn target_from_compact(bits: u32) -> Result<BigUint, String> {
    if bits & 0x0080_0000 != 0 {
        return Err("negative compact target".to_owned());
    }
    let exponent = bits >> 24;
    let mantissa = bits & 0x007f_ffff;
    if mantissa == 0 {
        return Err("zero compact target".to_owned());
    }
    let target = if exponent <= 3 {
        BigUint::from(mantissa >> (8 * (3 - exponent)))
    } else {
        BigUint::from(mantissa) << (8 * (exponent - 3))
    };
    let pow_limit =
        BigUint::parse_bytes(MAINNET_POW_LIMIT_HEX, 16).expect("static mainnet pow limit");
    if target > pow_limit {
        return Err("target exceeds the Bitcoin mainnet proof-of-work limit".to_owned());
    }
    Ok(target)
}

fn invalid_header(height: u64, detail: impl Into<String>) -> TrustedHeaderError {
    TrustedHeaderError::InvalidHeader {
        height,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const GENESIS_HEADER: &str = concat!(
        "01000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
        "29ab5f49",
        "ffff001d",
        "1dac2b7c"
    );
    const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const GENESIS_MERKLE_ROOT: &str =
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a";

    fn manifest(header_hex: &str, block_hash_hex: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("temp manifest");
        write!(
            file,
            "{{\"schema_version\":1,\"network\":\"bitcoin-mainnet\",\"headers\":[\
             {{\"height\":0,\"header_hex\":\"{header_hex}\",\
             \"block_hash_hex\":\"{block_hash_hex}\"}}]}}"
        )
        .expect("write manifest");
        file.flush().expect("flush manifest");
        file
    }

    fn observation(path: &Path) -> serde_json::Value {
        let manifest_bytes = std::fs::read(path).unwrap();
        serde_json::json!({
            "schema": "olympus-hosted-bitcoin-header-observation/v1",
            "source": "chainstack-and-blockstream",
            "independent_full_node_validation": false,
            "observed_at_utc": "2026-12-26T04:00:00Z",
            "minimum_confirmations": 6,
            "chainstack_tip_before": 5,
            "blockstream_tip_before": 5,
            "chainstack_tip_after": 6,
            "blockstream_tip_after": 6,
            "confirmations": [{
                "height": 0, "chainstack_confirmations_observed": 6,
                "blockstream_confirmations_observed": 6
            }],
            "manifest_sha256": hex::encode(Sha256::digest(&manifest_bytes)),
        })
    }

    fn write_observation(path: &Path, observation: &serde_json::Value) {
        std::fs::write(sidecar_path(path), serde_json::to_vec(observation).unwrap()).unwrap();
    }

    #[test]
    fn provider_pair_requires_explicit_selection_and_bound_current_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("headers.json");
        let file = manifest(GENESIS_HEADER, GENESIS_HASH);
        std::fs::copy(file.path(), &path).unwrap();
        let now = time::macros::datetime!(2026-12-26 04:30 UTC);
        let root: [u8; 32] = hex::decode(GENESIS_MERKLE_ROOT)
            .unwrap()
            .try_into()
            .unwrap();

        let legacy = TrustedBitcoinHeaders::load_at(&path, false, now).unwrap();
        assert!(legacy
            .verify_attestation(0, &root)
            .unwrap()
            .provider_observation
            .is_none());
        assert!(TrustedBitcoinHeaders::load_at(&path, true, now).is_err());
        let good = observation(&path);
        write_observation(&path, &good);
        assert!(TrustedBitcoinHeaders::load_at(&path, false, now).is_err());
        let pair = TrustedBitcoinHeaders::load_at(&path, true, now).unwrap();
        let verified = pair.verify_attestation(0, &root).unwrap();
        let provenance = verified.provider_observation.unwrap();
        assert_eq!(verified.block_hash_hex, GENESIS_HASH);
        assert_eq!(
            provenance.digest_hex,
            hex::encode(Sha256::digest(std::fs::read(sidecar_path(&path)).unwrap()))
        );
        assert_eq!(provenance.observed_at_utc, "2026-12-26T04:00:00Z");
        assert!(pair.verify_attestation(0, &[0; 32]).is_err());
        assert!(
            TrustedBitcoinHeaders::load_at(&path, true, now + time::Duration::hours(25)).is_err()
        );
        assert!(
            TrustedBitcoinHeaders::load_at(&path, true, now - time::Duration::hours(1)).is_err()
        );
        for (field, value) in [
            ("source", serde_json::json!("chainstack")),
            ("independent_full_node_validation", serde_json::json!(true)),
            ("manifest_sha256", serde_json::json!("00".repeat(32))),
            ("minimum_confirmations", serde_json::json!(5)),
            ("confirmations", serde_json::json!([])),
            (
                "confirmations",
                serde_json::json!([{"height": 0, "chainstack_confirmations_observed": 5, "blockstream_confirmations_observed": 6}]),
            ),
            (
                "confirmations",
                serde_json::json!([{"height": 1, "chainstack_confirmations_observed": 6, "blockstream_confirmations_observed": 6}]),
            ),
            ("chainstack_tip_after", serde_json::json!(4)),
            ("blockstream_tip_before", serde_json::json!(4)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            write_observation(&path, &bad);
            assert!(
                TrustedBitcoinHeaders::load_at(&path, true, now).is_err(),
                "{field}"
            );
        }
        std::fs::write(sidecar_path(&path), b"not-json").unwrap();
        assert!(TrustedBitcoinHeaders::load_at(&path, true, now).is_err());
        write_observation(&path, &good);
        let mut altered = std::fs::read(&path).unwrap();
        altered.push(b' ');
        std::fs::write(&path, altered).unwrap();
        assert!(TrustedBitcoinHeaders::load_at(&path, true, now).is_err());
    }

    #[test]
    fn verifies_ots_root_against_pinned_mainnet_header_and_work() {
        let file = manifest(GENESIS_HEADER, GENESIS_HASH);
        let trusted = TrustedBitcoinHeaders::load(file.path()).expect("load genesis header");
        let root: [u8; 32] = hex::decode(GENESIS_MERKLE_ROOT)
            .unwrap()
            .try_into()
            .unwrap();
        let verified = trusted
            .verify_attestation(0, &root)
            .expect("verify genesis Merkle root");
        assert_eq!(verified.block_hash_hex, GENESIS_HASH);
        assert_eq!(verified.block_time, 1_231_006_505);
        assert_eq!(verified.manifest_digest_hex.len(), 64);
    }

    #[test]
    fn rejects_wrong_merkle_root_or_untrusted_height() {
        let file = manifest(GENESIS_HEADER, GENESIS_HASH);
        let trusted = TrustedBitcoinHeaders::load(file.path()).expect("load genesis header");
        assert!(matches!(
            trusted.verify_attestation(0, &[7u8; 32]),
            Err(TrustedHeaderError::MerkleRootMismatch { height: 0 })
        ));
        assert!(matches!(
            trusted.verify_attestation(1, &[0u8; 32]),
            Err(TrustedHeaderError::MissingHeight(1))
        ));
    }

    #[test]
    fn verifies_the_attestation_that_matches_a_pinned_header() {
        let file = manifest(GENESIS_HEADER, GENESIS_HASH);
        let trusted = TrustedBitcoinHeaders::load(file.path()).expect("load genesis header");
        let claim = |block_height, merkle_root| BitcoinAttestation {
            block_height,
            merkle_root,
        };
        let genesis = claim(
            0,
            hex::decode(GENESIS_MERKLE_ROOT)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let (unpinned, wrong) = (claim(5, [5; 32]), claim(0, [7; 32]));

        // Neither an unpinned height nor a wrong root hides the match.
        let verified = trusted
            .verify_any(&[unpinned.clone(), wrong.clone(), genesis])
            .expect("the third attestation matches");
        assert_eq!(verified.height, 0);
        assert_eq!(verified.merkle_root_hex, GENESIS_MERKLE_ROOT);

        assert!(matches!(
            trusted.verify_any(std::slice::from_ref(&unpinned)),
            Err(TrustedHeaderError::MissingHeight(5))
        ));
        for claims in [[unpinned.clone(), wrong.clone()], [wrong, unpinned]] {
            assert!(matches!(
                trusted.verify_any(&claims),
                Err(TrustedHeaderError::MerkleRootMismatch { height: 0 })
            ));
        }
        assert!(trusted.verify_any(&[]).is_err());
    }

    #[test]
    fn rejects_header_hash_tampering_and_non_mainnet_target() {
        let mut tampered = GENESIS_HEADER.to_owned();
        tampered.replace_range(152..160, "00000000");
        let file = manifest(&tampered, GENESIS_HASH);
        assert!(matches!(
            TrustedBitcoinHeaders::load(file.path()),
            Err(TrustedHeaderError::InvalidHeader { .. })
        ));

        let mut inflated_target = GENESIS_HEADER.to_owned();
        inflated_target.replace_range(144..152, "ffff7f20");
        let file = manifest(&inflated_target, GENESIS_HASH);
        assert!(matches!(
            TrustedBitcoinHeaders::load(file.path()),
            Err(TrustedHeaderError::InvalidHeader { .. })
        ));
        assert!(target_from_compact(0x207f_ffff).is_err());
    }

    #[test]
    fn rejects_manifest_larger_than_the_preparse_budget() {
        let file = tempfile::NamedTempFile::new().expect("temp manifest");
        file.as_file()
            .set_len(MAX_MANIFEST_BYTES as u64 + 1)
            .expect("size manifest");
        assert!(matches!(
            TrustedBitcoinHeaders::load(file.path()),
            Err(TrustedHeaderError::TooLarge)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_linked_manifest_without_reading_its_target() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp directory");
        let target = directory.path().join("target.json");
        let link = directory.path().join("linked.json");
        std::fs::write(
            &target,
            format!(
                "{{\"schema_version\":1,\"network\":\"bitcoin-mainnet\",\"headers\":[\
                 {{\"height\":0,\"header_hex\":\"{GENESIS_HEADER}\",\
                 \"block_hash_hex\":\"{GENESIS_HASH}\"}}]}}"
            ),
        )
        .expect("write target");
        symlink(&target, &link).expect("symlink");
        assert!(matches!(
            TrustedBitcoinHeaders::load(&link),
            Err(TrustedHeaderError::Read(_))
        ));
    }
}
