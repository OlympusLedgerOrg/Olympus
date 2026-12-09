// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Independent verifier for ADR-0040 canonicalization receipts.
//!
//! This module deliberately does not import the desktop canonicalization host
//! code or `olympus_crypto::canonical_proof`. It independently decodes the
//! fixed-width journal.
//!
//! The composite statement (ADR-0045 step 5) is "this private JSON
//! canonicalizes to a record committed in a root Olympus signed". Checked in
//! the ADR's order by [`verify_receipt_inclusion`]:
//!
//! 1. the succinct receipt verifies under the pinned guest image;
//! 2. the caller's source commitment equals the journal's;
//! 3. the shard root's `SmtRootAttestation` verifies under the relying
//!    party's pinned authority key, and the BLAKE3 SMT inclusion proof folds
//!    to that root;
//! 4. the proved leaf's `value_hash` equals the journal's `canonical_digest`.
//!
//! No Groth16 proof participates.

use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use risc0_zkvm::{compute_image_id, Digest, InnerReceipt, Receipt, VerifierContext};
use thiserror::Error;

use crate::eddsa::Signature;
use crate::pedersen::{Curve, Point};
use crate::smt_root::{verify_smt_root_attestation, SmtRootAttestation};
use crate::{verify_smt_inclusion_against_shard_root, SmtInclusionProof};

const CLAIM_MAGIC: [u8; 8] = *b"OLYCAN02";
const CLAIM_ENCODED_LEN: usize = 128;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const MAX_CANONICAL_BYTES: u64 = 1024 * 1024;
const SECTION_COUNT: usize = 1;

/// Maximum decoded JSON serialization of a receipt accepted by this verifier.
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum canonical base64 length for [`MAX_RECEIPT_BYTES`].
pub const MAX_RECEIPT_BASE64_BYTES: usize = MAX_RECEIPT_BYTES.div_ceil(3) * 4;

const GUEST_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proofs/zkvm/canonicalization/olympus_canonicalization_guest.elf"
));
const GUEST_IMAGE_ID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proofs/zkvm/canonicalization/olympus_canonicalization_guest.id"
));

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalizationClaim {
    source_len: u64,
    canonical_len: u64,
    source_commitment: [u8; 32],
    canonical_digest: [u8; 32],
    content_hash: [u8; 32],
}

/// Journal fields authenticated by the receipt.
#[derive(Clone, Debug)]
pub struct VerifiedCanonicalization {
    /// Image ID derived from the exact guest ELF embedded in this verifier.
    pub image_id: Digest,
    /// Source commitment authenticated by the receipt journal.
    pub source_commitment: [u8; 32],
    /// BLAKE3 of the raw source bytes. Informational: the ledger commits the
    /// canonical form of a JSON upload, so step 4 binds `canonical_digest`.
    pub content_hash: [u8; 32],
    /// BLAKE3 of the canonical bytes: the `value_hash` a matching ledger
    /// record carries.
    pub canonical_digest: [u8; 32],
}

/// A shard root with the attestation that signs it, as
/// `GET /monitor/proof/blake3/{content_hash}` serves it.
#[derive(Clone, Debug)]
pub struct AttestedShardRoot {
    pub shard_id: String,
    pub ledger_root: [u8; 32],
    pub tree_size: i64,
    pub blake3_smt_root: [u8; 32],
    pub signature: Signature,
}

#[derive(Debug, Error)]
pub enum CanonicalizationError {
    #[error("canonicalization guest artifact is a placeholder")]
    PlaceholderArtifact,
    #[error("canonicalization guest image is invalid: {0}")]
    InvalidGuestImage(String),
    #[error("pinned canonicalization guest image ID is invalid: {0}")]
    InvalidPinnedImageId(&'static str),
    #[error("canonicalization guest image ID mismatch: pinned {pinned}, computed {computed}")]
    ImageIdMismatch { pinned: String, computed: String },
    #[error("canonicalization receipt exceeds the {MAX_RECEIPT_BYTES}-byte decoded limit")]
    ReceiptTooLarge,
    #[error("canonicalization receipt is not canonical base64: {0}")]
    Base64(String),
    #[error("canonicalization receipt JSON is invalid: {0}")]
    ReceiptJson(String),
    #[error("canonicalization receipt must use the succinct proof format")]
    UnsupportedReceiptKind,
    #[error("canonicalization receipt proof rejected: {0}")]
    ReceiptRejected(String),
    #[error("canonicalization journal is malformed: {0}")]
    MalformedJournal(&'static str),
    #[error("source commitment must be exactly 64 lowercase hexadecimal characters")]
    MalformedSourceCommitment,
    #[error("source commitment does not match the authenticated receipt journal")]
    SourceCommitmentMismatch,
    #[error("SMT root attestation does not verify under the pinned authority key: {0}")]
    AttestationRejected(String),
    #[error("SMT inclusion proof does not fold to the attested shard root")]
    MembershipRejected,
    #[error("the proved leaf's value_hash is not the receipt's canonical_digest")]
    ValueHashMismatch,
    #[error("SMT evidence is malformed: {0}")]
    MalformedEvidence(String),
}

impl CanonicalizationError {
    /// Whether this error is a clean cryptographic rejection (CLI exit 1).
    /// Structural/configuration failures remain malformed-input errors (exit 2).
    pub fn is_rejection(&self) -> bool {
        matches!(
            self,
            Self::ReceiptRejected(_)
                | Self::SourceCommitmentMismatch
                | Self::AttestationRejected(_)
                | Self::MembershipRejected
                | Self::ValueHashMismatch
        )
    }
}

/// Steps 1 and 2: verify the RISC Zero receipt under the pinned image and
/// require the caller's source commitment.
pub fn verify_receipt(
    encoded_receipt: &str,
    expected_source_commitment: &str,
) -> Result<VerifiedCanonicalization, CanonicalizationError> {
    let receipt_bytes = decode_canonical_base64(encoded_receipt)?;
    let receipt: Receipt = serde_json::from_slice(&receipt_bytes)
        .map_err(|error| CanonicalizationError::ReceiptJson(error.to_string()))?;
    if !matches!(&receipt.inner, InnerReceipt::Succinct(_)) {
        return Err(CanonicalizationError::UnsupportedReceiptKind);
    }
    let image_id = canonicalization_image_id()?;
    receipt
        .verify_with_context(&strict_verifier_context(), image_id)
        .map_err(|error| CanonicalizationError::ReceiptRejected(error.to_string()))?;

    // The journal is security-relevant only after the receipt has authenticated
    // it against the pinned image ID.
    let claim = decode_claim(&receipt.journal.bytes)?;
    let expected_source = decode_source_commitment(expected_source_commitment)?;
    if expected_source != claim.source_commitment {
        return Err(CanonicalizationError::SourceCommitmentMismatch);
    }
    Ok(VerifiedCanonicalization {
        image_id,
        source_commitment: claim.source_commitment,
        content_hash: claim.content_hash,
        canonical_digest: claim.canonical_digest,
    })
}

/// Steps 3 and 4 for an already-authenticated `canonical_digest`: the root's
/// attestation verifies under `authority`, the proof folds to that root, and
/// the proved leaf commits `canonical_digest`.
///
/// `authority` is the relying party's pinned `CheckpointAuthority` key. An
/// `SmtRootAttestation` signs no timestamp, so key-rotation windows cannot be
/// checked offline; pin the key that was in force.
pub fn verify_inclusion_under_attested_root(
    canonical_digest: &[u8; 32],
    proof: &SmtInclusionProof,
    root: &AttestedShardRoot,
    curve: &Curve,
    authority: &Point,
) -> Result<(), CanonicalizationError> {
    let attestation = SmtRootAttestation {
        shard_id: root.shard_id.as_bytes().to_vec(),
        ledger_root: root.ledger_root,
        tree_size: root.tree_size,
        blake3_smt_root: root.blake3_smt_root,
    };
    if root.tree_size <= 0 {
        return Err(CanonicalizationError::AttestationRejected(
            "tree_size must be positive".to_owned(),
        ));
    }
    verify_smt_root_attestation(curve, authority, &root.signature, &attestation)
        .map_err(|error| CanonicalizationError::AttestationRejected(format!("{error:?}")))?;
    if !verify_smt_inclusion_against_shard_root(proof, &root.shard_id, &root.blake3_smt_root) {
        return Err(CanonicalizationError::MembershipRejected);
    }
    if &proof.value_hash != canonical_digest {
        return Err(CanonicalizationError::ValueHashMismatch);
    }
    Ok(())
}

/// The whole composite: [`verify_receipt`], then
/// [`verify_inclusion_under_attested_root`] against the journal's
/// `canonical_digest`.
pub fn verify_receipt_inclusion(
    encoded_receipt: &str,
    expected_source_commitment: &str,
    proof: &SmtInclusionProof,
    root: &AttestedShardRoot,
    curve: &Curve,
    authority: &Point,
) -> Result<VerifiedCanonicalization, CanonicalizationError> {
    let verified = verify_receipt(encoded_receipt, expected_source_commitment)?;
    verify_inclusion_under_attested_root(
        &verified.canonical_digest,
        proof,
        root,
        curve,
        authority,
    )?;
    Ok(verified)
}

/// Parse the membership evidence `GET /monitor/proof/blake3/{content_hash}`
/// returns: the full 256-sibling existence proof plus the shard root and the
/// `SmtRootAttestation` signature over it. `serverReportsValid` is ignored;
/// the caller recomputes everything it claims.
pub fn parse_monitor_evidence(
    json: &str,
) -> Result<(SmtInclusionProof, AttestedShardRoot), CanonicalizationError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Evidence {
        shard_id: String,
        proof: ExistenceProofJson,
        blake3_smt_root: String,
        ledger_root: String,
        tree_size: i64,
        signature_r8x: String,
        signature_r8y: String,
        signature_s: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExistenceProofJson {
        key: [u8; 32],
        value_hash: [u8; 32],
        shard_id: String,
        parser_id: String,
        canonical_parser_version: String,
        model_hash: String,
        siblings: Vec<[u8; 32]>,
        root_hash: [u8; 32],
    }

    let malformed = |what: String| CanonicalizationError::MalformedEvidence(what);
    let evidence: Evidence = serde_json::from_str(json).map_err(|e| malformed(e.to_string()))?;
    let hex32 = |label: &str, value: &str| -> Result<[u8; 32], CanonicalizationError> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(value, &mut out)
            .map_err(|_| malformed(format!("{label} must be 64 hexadecimal characters")))?;
        Ok(out)
    };
    let decimal = |label: &str, value: &str| {
        crate::pedersen::parse_dec(value)
            .ok_or_else(|| malformed(format!("{label} must be a decimal integer")))
    };
    let proof = SmtInclusionProof {
        key: evidence.proof.key,
        value_hash: evidence.proof.value_hash,
        shard_id: evidence.proof.shard_id,
        parser_id: evidence.proof.parser_id,
        canonical_parser_version: evidence.proof.canonical_parser_version,
        model_hash: evidence.proof.model_hash,
        siblings: evidence.proof.siblings,
        root_hash: evidence.proof.root_hash,
    };
    let root = AttestedShardRoot {
        shard_id: evidence.shard_id,
        ledger_root: hex32("ledgerRoot", &evidence.ledger_root)?,
        tree_size: evidence.tree_size,
        blake3_smt_root: hex32("blake3SmtRoot", &evidence.blake3_smt_root)?,
        signature: Signature {
            r8: Point {
                x: decimal("signatureR8x", &evidence.signature_r8x)?,
                y: decimal("signatureR8y", &evidence.signature_r8y)?,
            },
            s: decimal("signatureS", &evidence.signature_s)?,
        },
    };
    Ok((proof, root))
}

/// Compute the image ID from the exact committed guest artifact.
pub fn canonicalization_image_id() -> Result<Digest, CanonicalizationError> {
    static IMAGE_ID: OnceLock<Result<Digest, String>> = OnceLock::new();

    if GUEST_ELF.starts_with(b"PLACEHOLDER") || GUEST_IMAGE_ID.starts_with("PLACEHOLDER") {
        return Err(CanonicalizationError::PlaceholderArtifact);
    }
    let pinned = decode_image_id_text(GUEST_IMAGE_ID)?;
    let computed = IMAGE_ID
        .get_or_init(|| compute_image_id(GUEST_ELF).map_err(|error| error.to_string()))
        .clone()
        .map_err(CanonicalizationError::InvalidGuestImage)?;
    if computed != pinned {
        return Err(CanonicalizationError::ImageIdMismatch {
            pinned: pinned.to_string(),
            computed: computed.to_string(),
        });
    }
    Ok(computed)
}

fn decode_image_id_text(value: &str) -> Result<Digest, CanonicalizationError> {
    // Permit one conventional final LF, but no other whitespace or alternate
    // hexadecimal representation. The build script emits this exact shape.
    let value = value.strip_suffix('\n').unwrap_or(value);
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CanonicalizationError::InvalidPinnedImageId(
            "expected exactly 64 lowercase hexadecimal characters and an optional final LF",
        ));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| {
        CanonicalizationError::InvalidPinnedImageId("image ID hexadecimal decoding failed")
    })?;
    Ok(Digest::from(bytes))
}

fn strict_verifier_context() -> VerifierContext {
    // Do not call `VerifierContext::default()`: upstream consults
    // RISC0_DEV_MODE while constructing it and panics when that variable is set
    // together with `disable-dev-mode`. Build the equivalent verifier-only
    // context explicitly; `empty()` starts with dev mode false.
    VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_segment_verifier_parameters(Default::default())
        .with_succinct_verifier_parameters(Default::default())
}

fn decode_canonical_base64(encoded: &str) -> Result<Vec<u8>, CanonicalizationError> {
    if encoded.len() > MAX_RECEIPT_BASE64_BYTES {
        return Err(CanonicalizationError::ReceiptTooLarge);
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|error| CanonicalizationError::Base64(error.to_string()))?;
    if decoded.len() > MAX_RECEIPT_BYTES {
        return Err(CanonicalizationError::ReceiptTooLarge);
    }
    if BASE64.encode(&decoded) != encoded {
        return Err(CanonicalizationError::Base64(
            "non-canonical encoding".to_owned(),
        ));
    }
    Ok(decoded)
}

fn decode_claim(bytes: &[u8]) -> Result<CanonicalizationClaim, CanonicalizationError> {
    if bytes.len() != CLAIM_ENCODED_LEN {
        return Err(CanonicalizationError::MalformedJournal(
            "wrong encoded length",
        ));
    }
    if bytes[..8] != CLAIM_MAGIC {
        return Err(CanonicalizationError::MalformedJournal(
            "wrong magic/version",
        ));
    }

    let source_len = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let canonical_len = u64::from_be_bytes(bytes[16..24].try_into().expect("fixed slice"));
    if source_len == 0 || source_len > MAX_SOURCE_BYTES {
        return Err(CanonicalizationError::MalformedJournal(
            "source length must be in 1..=1 MiB",
        ));
    }
    if canonical_len == 0 || canonical_len > MAX_CANONICAL_BYTES {
        return Err(CanonicalizationError::MalformedJournal(
            "canonical length must be in 1..=1 MiB",
        ));
    }
    if bytes[88] as usize != SECTION_COUNT {
        return Err(CanonicalizationError::MalformedJournal(
            "section count must equal one",
        ));
    }
    if bytes[89..96].iter().any(|byte| *byte != 0) {
        return Err(CanonicalizationError::MalformedJournal(
            "reserved bytes must be zero",
        ));
    }

    Ok(CanonicalizationClaim {
        source_len,
        canonical_len,
        source_commitment: bytes[24..56].try_into().expect("fixed slice"),
        content_hash: bytes[96..128].try_into().expect("fixed slice"),
        canonical_digest: bytes[56..88].try_into().expect("fixed slice"),
    })
}

fn decode_source_commitment(value: &str) -> Result<[u8; 32], CanonicalizationError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CanonicalizationError::MalformedSourceCommitment);
    }
    let mut decoded = [0u8; 32];
    hex::decode_to_slice(value, &mut decoded)
        .map_err(|_| CanonicalizationError::MalformedSourceCommitment)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAIM_HEX: &str = concat!(
        "4f4c5943414e3032",
        "000000000000002d",
        "000000000000001f",
        "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354",
        "6711dafbab9471037d55b746ffc7c810af1d5d9f384972498431044f166ddfed",
        "01000000000000000724fedf608434f53e81dec2e449171dbe2cd93fffc2d0dde82ae4c89f065d85"
    );

    #[test]
    fn pinned_journal_maps_to_javascript_commitment_vector() {
        let bytes = hex::decode(CLAIM_HEX).unwrap();
        let claim = decode_claim(&bytes).unwrap();

        assert_eq!(claim.source_len, 45);
        assert_eq!(claim.canonical_len, 31);
        assert_eq!(
            hex::encode(claim.source_commitment),
            "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354"
        );
        assert_eq!(
            hex::encode(claim.canonical_digest),
            "6711dafbab9471037d55b746ffc7c810af1d5d9f384972498431044f166ddfed"
        );
        assert_eq!(
            hex::encode(claim.content_hash),
            "0724fedf608434f53e81dec2e449171dbe2cd93fffc2d0dde82ae4c89f065d85"
        );
    }

    #[test]
    fn journal_decoder_rejects_noncanonical_structure() {
        let mut bytes = hex::decode(CLAIM_HEX).unwrap();
        bytes[88] = 2;
        assert!(matches!(
            decode_claim(&bytes),
            Err(CanonicalizationError::MalformedJournal(_))
        ));

        let mut bytes = hex::decode(CLAIM_HEX).unwrap();
        bytes[95] = 1;
        assert!(matches!(
            decode_claim(&bytes),
            Err(CanonicalizationError::MalformedJournal(_))
        ));

        let mut bytes = hex::decode(CLAIM_HEX).unwrap();
        bytes[8..16].copy_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            decode_claim(&bytes),
            Err(CanonicalizationError::MalformedJournal(_))
        ));
    }

    #[test]
    fn journal_size_limits_accept_boundary_and_reject_next_byte() {
        const PROTOCOL_MAX_BYTES: u64 = 1_048_576;
        assert_eq!(MAX_SOURCE_BYTES, PROTOCOL_MAX_BYTES);
        assert_eq!(MAX_CANONICAL_BYTES, PROTOCOL_MAX_BYTES);

        let mut at_limit = hex::decode(CLAIM_HEX).unwrap();
        at_limit[8..16].copy_from_slice(&PROTOCOL_MAX_BYTES.to_be_bytes());
        at_limit[16..24].copy_from_slice(&PROTOCOL_MAX_BYTES.to_be_bytes());
        assert!(decode_claim(&at_limit).is_ok());

        let mut source_oversized = at_limit.clone();
        source_oversized[8..16].copy_from_slice(&(PROTOCOL_MAX_BYTES + 1).to_be_bytes());
        assert!(matches!(
            decode_claim(&source_oversized),
            Err(CanonicalizationError::MalformedJournal(_))
        ));

        let mut canonical_oversized = at_limit;
        canonical_oversized[16..24].copy_from_slice(&(PROTOCOL_MAX_BYTES + 1).to_be_bytes());
        assert!(matches!(
            decode_claim(&canonical_oversized),
            Err(CanonicalizationError::MalformedJournal(_))
        ));
    }

    #[test]
    fn source_commitment_requires_lowercase_fixed_hex() {
        let expected = "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354";
        assert_eq!(decode_source_commitment(expected).unwrap().len(), 32);
        assert!(matches!(
            decode_source_commitment(&expected.to_uppercase()),
            Err(CanonicalizationError::MalformedSourceCommitment)
        ));
        assert!(matches!(
            decode_source_commitment(&expected[..62]),
            Err(CanonicalizationError::MalformedSourceCommitment)
        ));
    }

    #[test]
    fn receipt_encoding_is_strict() {
        assert_eq!(decode_canonical_base64("Zg==").unwrap(), b"f");
        assert!(matches!(
            decode_canonical_base64("Zg"),
            Err(CanonicalizationError::Base64(_))
        ));

        assert!(matches!(
            verify_receipt("Zg", &"0".repeat(64)),
            Err(CanonicalizationError::Base64(_))
        ));
    }

    #[test]
    fn committed_succinct_receipt_fixture_verifies_offline() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../proofs/zkvm/canonicalization/receipt-fixture.json"
        )))
        .unwrap();
        assert_eq!(
            fixture["format"].as_str(),
            Some("olympus-canonicalization-receipt-fixture")
        );
        assert_eq!(fixture["version"].as_u64(), Some(1));
        let expected_image_id = canonicalization_image_id().unwrap().to_string();
        assert_eq!(
            fixture["image_id"].as_str(),
            Some(expected_image_id.as_str())
        );

        let source = hex::decode(fixture["source_hex"].as_str().unwrap()).unwrap();
        let mut source_hasher = blake3::Hasher::new();
        source_hasher.update(b"OLY:CANONICAL-SOURCE:V1|");
        source_hasher.update(&(source.len() as u64).to_be_bytes());
        source_hasher.update(&source);
        let expected_source = source_hasher.finalize().to_hex().to_string();

        let journal = hex::decode(fixture["journal_hex"].as_str().unwrap()).unwrap();
        let claim = decode_claim(&journal).unwrap();
        assert_eq!(hex::encode(claim.source_commitment), expected_source);
        assert_eq!(claim.content_hash, *blake3::hash(&source).as_bytes());
        assert_eq!(claim.canonical_digest, fixture_canonical_digest(&fixture));

        let verified =
            verify_receipt(fixture["receipt"].as_str().unwrap(), &expected_source).unwrap();
        assert_eq!(verified.source_commitment, claim.source_commitment);
        assert_eq!(verified.content_hash, claim.content_hash);
        assert_eq!(verified.canonical_digest, claim.canonical_digest);

        // A different source commitment is a clean rejection, not a parse error.
        let mut wrong = expected_source.into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        let error = verify_receipt(
            fixture["receipt"].as_str().unwrap(),
            std::str::from_utf8(&wrong).unwrap(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CanonicalizationError::SourceCommitmentMismatch
        ));
        assert!(error.is_rejection());
    }

    fn fixture_canonical_digest(fixture: &serde_json::Value) -> [u8; 32] {
        let journal = hex::decode(fixture["journal_hex"].as_str().unwrap()).unwrap();
        journal[56..88].try_into().unwrap()
    }

    fn dec(value: &str) -> num_bigint::BigUint {
        value.parse().expect("pinned decimal")
    }

    /// The Rust-generated `shard_scoped_proof` vector (value_hash `[0xAA; 32]`
    /// in shard `shard-a`) plus an `SmtRootAttestation` over its shard-a root,
    /// signed by the real producer (`src-tauri` `sign_smt_root`, private key
    /// `[7u8; 32]`, ledger_root `[0x33; 32]`, tree_size 9) and pinned here as
    /// data.
    fn attested_vector() -> (SmtInclusionProof, AttestedShardRoot, Point) {
        let (proof, shard, shard_a_root, _) = crate::tests::shard_scoped_vector();
        let root = AttestedShardRoot {
            shard_id: shard,
            ledger_root: [0x33; 32],
            tree_size: 9,
            blake3_smt_root: shard_a_root,
            signature: Signature {
                r8: Point {
                    x: dec("1361013531116043991721393151800205384694648818044762750654905446436262105001"),
                    y: dec("20630386032306239747004194204428044746336042407050745297477669625078246195038"),
                },
                s: dec("600554930220339675247915619951286825664296582765141897370225967325932929917"),
            },
        };
        let authority = Point {
            x: dec("14422859473778768188622151430526693594403470008420308922992775064941455773685"),
            y: dec("7592518773672929099542717438998516546396504563265155469693554058278098107299"),
        };
        (proof, root, authority)
    }

    #[test]
    fn inclusion_under_attested_root_accepts_the_committed_digest() {
        let curve = Curve::baby_jubjub();
        let (proof, root, authority) = attested_vector();
        assert_eq!(proof.value_hash, [0xAA; 32]);
        verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &root, &curve, &authority)
            .unwrap();
    }

    #[test]
    fn inclusion_refuses_a_digest_the_leaf_does_not_commit() {
        let curve = Curve::baby_jubjub();
        let (proof, root, authority) = attested_vector();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../proofs/zkvm/canonicalization/receipt-fixture.json"
        )))
        .unwrap();
        let digest = fixture_canonical_digest(&fixture);
        let error =
            verify_inclusion_under_attested_root(&digest, &proof, &root, &curve, &authority)
                .unwrap_err();
        assert!(matches!(error, CanonicalizationError::ValueHashMismatch));
        assert!(error.is_rejection());
    }

    #[test]
    fn inclusion_refuses_an_unsigned_or_misattributed_root() {
        let curve = Curve::baby_jubjub();
        let (proof, root, authority) = attested_vector();

        // Signature from another key: the pinned authority did not sign it.
        let other = Point {
            x: curve.g.x.clone(),
            y: curve.g.y.clone(),
        };
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &root, &curve, &other),
            Err(CanonicalizationError::AttestationRejected(_))
        ));

        // Any signed field altered: tree_size, ledger_root, the root itself.
        let mut altered = root.clone();
        altered.tree_size = 10;
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &altered, &curve, &authority),
            Err(CanonicalizationError::AttestationRejected(_))
        ));
        let mut altered = root.clone();
        altered.ledger_root[0] ^= 1;
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &altered, &curve, &authority),
            Err(CanonicalizationError::AttestationRejected(_))
        ));
        let mut altered = root.clone();
        altered.blake3_smt_root[0] ^= 1;
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &altered, &curve, &authority),
            Err(CanonicalizationError::AttestationRejected(_))
        ));

        // Signature scalar tampered.
        let mut altered = root.clone();
        altered.signature.s += 1u32;
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &altered, &curve, &authority),
            Err(CanonicalizationError::AttestationRejected(_))
        ));

        // An empty tree never carries a membership proof.
        let mut altered = root;
        altered.tree_size = 0;
        assert!(matches!(
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &altered, &curve, &authority),
            Err(CanonicalizationError::AttestationRejected(_))
        ));
    }

    #[test]
    fn inclusion_refuses_a_proof_that_does_not_fold_to_the_signed_root() {
        let curve = Curve::baby_jubjub();
        let (mut proof, root, authority) = attested_vector();
        proof.siblings[0][0] ^= 1;
        let error =
            verify_inclusion_under_attested_root(&[0xAA; 32], &proof, &root, &curve, &authority)
                .unwrap_err();
        assert!(matches!(error, CanonicalizationError::MembershipRejected));
        assert!(error.is_rejection());
    }

    #[test]
    fn monitor_evidence_round_trips_into_the_composite() {
        let curve = Curve::baby_jubjub();
        let (proof, root, authority) = attested_vector();
        let evidence = serde_json::json!({
            "contentHash": "00".repeat(32),
            "shardId": root.shard_id,
            "proof": {
                "key": proof.key,
                "value_hash": proof.value_hash,
                "shard_id": proof.shard_id,
                "parser_id": proof.parser_id,
                "canonical_parser_version": proof.canonical_parser_version,
                "model_hash": proof.model_hash,
                "siblings": proof.siblings,
                "root_hash": proof.root_hash,
            },
            "checkpointId": "00000000-0000-0000-0000-000000000000",
            "blake3SmtRoot": hex::encode(root.blake3_smt_root),
            "ledgerRoot": hex::encode(root.ledger_root),
            "treeSize": root.tree_size,
            "signatureR8x": root.signature.r8.x.to_string(),
            "signatureR8y": root.signature.r8.y.to_string(),
            "signatureS": root.signature.s.to_string(),
            "serverReportsValid": false,
        });
        let (parsed_proof, parsed_root) = parse_monitor_evidence(&evidence.to_string()).unwrap();
        assert_eq!(parsed_root.signature, root.signature);
        assert_eq!(parsed_proof.siblings, proof.siblings);
        verify_inclusion_under_attested_root(
            &[0xAA; 32],
            &parsed_proof,
            &parsed_root,
            &curve,
            &authority,
        )
        .unwrap();

        let mut bad = evidence.clone();
        bad["signatureS"] = serde_json::json!("0x01");
        let error = parse_monitor_evidence(&bad.to_string()).unwrap_err();
        assert!(matches!(error, CanonicalizationError::MalformedEvidence(_)));
        assert!(!error.is_rejection());
        let mut bad = evidence;
        let short = vec![vec![0u8; 31]];
        bad["proof"]["siblings"] = serde_json::json!(short);
        assert!(matches!(
            parse_monitor_evidence(&bad.to_string()),
            Err(CanonicalizationError::MalformedEvidence(_))
        ));
    }

    /// RISC Zero binds the succinct verifier parameter set into receipt
    /// verification: a receipt names the parameters digest it was produced
    /// under, and the verifier accepts exactly one. Pin the digest this
    /// verifier's context carries, so a future `risc0-zkvm` bump fails here
    /// instead of silently changing which receipts are accepted.
    ///
    /// The digest is a tagged hash over the allowed control root, the inner
    /// control root, and the proof-system/circuit info strings, so it pins the
    /// 4.1.0 recursion circuit transitively.
    #[test]
    fn pinned_succinct_verifier_parameters_match_risc_zero_3_1_0() {
        use risc0_zkvm::sha::Digestible;

        // crate-default `SuccinctReceiptVerifierParameters` digests at the two
        // pins: 3.1.0 (recursion circuit 4.1.0) and 3.0.5 (4.0.5).
        const RISC_ZERO_3_1_0: &str =
            "f57f355f816d73b9c94cf5c63baa6c70a45fff10cfe3f298a9c2508dc4a06ae8";
        const RISC_ZERO_3_0_X: &str =
            "ece5e9b8ae2cd6ea6b1827b464ff0348f9a7f4decd269c0087fdfd75098da013";

        let context = strict_verifier_context();
        assert!(context.groth16_verifier_parameters.is_none());
        let parameters = context
            .succinct_verifier_parameters
            .as_ref()
            .expect("strict verifier context must pin succinct verifier parameters");
        let digest = parameters.digest().to_string();

        assert_eq!(digest, RISC_ZERO_3_1_0);
        // 3.0.x receipts are rejected by design; the pinned context must not
        // drift back onto the parameter set they were proven under.
        assert_ne!(digest, RISC_ZERO_3_0_X);
    }

    #[test]
    fn placeholder_guest_fails_closed() {
        if GUEST_ELF.starts_with(b"PLACEHOLDER") || GUEST_IMAGE_ID.starts_with("PLACEHOLDER") {
            assert!(matches!(
                canonicalization_image_id(),
                Err(CanonicalizationError::PlaceholderArtifact)
            ));
        }
    }

    #[test]
    fn pinned_image_id_encoding_is_canonical() {
        let zeros = "0".repeat(64);
        assert_eq!(decode_image_id_text(&zeros).unwrap(), Digest::ZERO);
        assert_eq!(
            decode_image_id_text(&format!("{zeros}\n")).unwrap(),
            Digest::ZERO
        );
        assert!(matches!(
            decode_image_id_text(&"A".repeat(64)),
            Err(CanonicalizationError::InvalidPinnedImageId(_))
        ));
        assert!(matches!(
            decode_image_id_text(&format!("{zeros}\r\n")),
            Err(CanonicalizationError::InvalidPinnedImageId(_))
        ));
    }
}
