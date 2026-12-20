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
//! 3. the format-3 checkpoint that names the shard root carries an SLH-DSA
//!    signature that verifies under the relying party's pinned checkpoint key
//!    (ADR-0048 step 4: the signature covers the root through its
//!    `OLY:SMT:ROOT:V2` digest), and the BLAKE3 SMT inclusion proof folds to
//!    that root;
//! 4. the proved leaf's `value_hash` equals the journal's `canonical_digest`.
//!
//! No Groth16 proof participates.

use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use risc0_zkvm::{compute_image_id, Digest, InnerReceipt, Receipt, VerifierContext};
use thiserror::Error;

use crate::checkpoint_v6::{self, CheckpointV6};
use crate::snapshot_tree::Hash32;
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

/// A shard root with the format-3 checkpoint whose one SLH-DSA signature
/// covers it, as `GET /monitor/proof/blake3/{content_hash}` serves it. The
/// signed root is `checkpoint.blake3_smt_root`, for `checkpoint.shard_id`.
#[derive(Clone, Debug)]
pub struct SignedShardRoot {
    pub checkpoint: CheckpointV6,
    /// The signer's key ID as the checkpoint names it.
    pub key_id: Hash32,
    /// The 29,792-byte SLH-DSA-SHA2-256s signature.
    pub signature: Vec<u8>,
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
    #[error("checkpoint does not verify under the pinned checkpoint key: {0}")]
    AttestationRejected(String),
    #[error("SMT inclusion proof does not fold to the signed shard root")]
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

/// Steps 3 and 4 for an already-authenticated `canonical_digest`: the
/// checkpoint's SLH-DSA signature verifies under `trusted_public_key`, the
/// proof folds to the signed shard root, and the proved leaf commits
/// `canonical_digest`.
///
/// `trusted_public_key` is the 64-byte checkpoint key the relying party pinned
/// out of band; the evidence names its signer only by key ID. The pin is
/// static and present-time: offline verification has no key validity windows.
pub fn verify_inclusion_under_signed_root(
    canonical_digest: &[u8; 32],
    proof: &SmtInclusionProof,
    root: &SignedShardRoot,
    trusted_public_key: &[u8],
) -> Result<(), CanonicalizationError> {
    if root.checkpoint.size == 0 {
        return Err(CanonicalizationError::AttestationRejected(
            "checkpoint covers no records (size 0)".to_owned(),
        ));
    }
    checkpoint_v6::verify_signature(
        &root.checkpoint,
        trusted_public_key,
        &root.key_id,
        &root.signature,
    )
    .map_err(|error| CanonicalizationError::AttestationRejected(error.code()))?;
    if !verify_smt_inclusion_against_shard_root(
        proof,
        &root.checkpoint.shard_id,
        &root.checkpoint.blake3_smt_root,
    ) {
        return Err(CanonicalizationError::MembershipRejected);
    }
    if &proof.value_hash != canonical_digest {
        return Err(CanonicalizationError::ValueHashMismatch);
    }
    Ok(())
}

/// The whole composite: [`verify_receipt`], then
/// [`verify_inclusion_under_signed_root`] against the journal's
/// `canonical_digest`.
pub fn verify_receipt_inclusion(
    encoded_receipt: &str,
    expected_source_commitment: &str,
    proof: &SmtInclusionProof,
    root: &SignedShardRoot,
    trusted_public_key: &[u8],
) -> Result<VerifiedCanonicalization, CanonicalizationError> {
    let verified = verify_receipt(encoded_receipt, expected_source_commitment)?;
    verify_inclusion_under_signed_root(
        &verified.canonical_digest,
        proof,
        root,
        trusted_public_key,
    )?;
    Ok(verified)
}

/// Parse the membership evidence `GET /monitor/proof/blake3/{content_hash}`
/// returns: the full 256-sibling existence proof, the shard root, and the
/// format-3 checkpoint whose signature covers it. The top-level `shardId` and
/// `blake3SmtRoot` must equal the checkpoint's. `serverReportsValid` is
/// ignored; the caller recomputes everything it claims.
///
/// Unknown top-level fields are MALFORMED (differential N25f): the served
/// body's descriptive fields are an explicit typed allowlist
/// (`contentHash`, `proofKind`, `checkpointTreeSize`, `anchoring`,
/// `checkpointId`, `serverReportsValid`), each cross-checked against the
/// signed checkpoint where it restates one, and anything else refuses
/// rather than being silently dropped for another reader to interpret.
pub fn parse_monitor_evidence(
    json: &str,
) -> Result<(SmtInclusionProof, SignedShardRoot), CanonicalizationError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Evidence {
        shard_id: String,
        proof: ExistenceProofJson,
        blake3_smt_root: String,
        checkpoint: CheckpointJson,
        // Allowlisted served-body fields: typed, optional so older
        // evidence without them still parses, never trusted.
        #[serde(default)]
        content_hash: Option<String>,
        #[serde(default)]
        proof_kind: Option<String>,
        #[serde(default)]
        checkpoint_tree_size: Option<String>,
        #[serde(default)]
        anchoring: Option<String>,
        #[serde(default)]
        checkpoint_id: Option<String>,
        #[serde(default)]
        server_reports_valid: Option<bool>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct CheckpointJson {
        checkpoint_id: String,
        format_version: String,
        shard_id: String,
        snapshot_root: String,
        size: String,
        signed_at_unix: String,
        prior_root: String,
        blake3_smt_root: String,
        pq_suite: String,
        key_id_hex: String,
        signature_hex: String,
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
    let lower_hex =
        |label: &str, value: &str, bytes: usize| -> Result<Vec<u8>, CanonicalizationError> {
            if value.len() != 2 * bytes
                || !value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(malformed(format!(
                    "{label} must be {} lowercase hexadecimal characters",
                    2 * bytes
                )));
            }
            hex::decode(value).map_err(|_| malformed(format!("{label} is not hexadecimal")))
        };
    let hex32 = |label: &str, value: &str| -> Result<Hash32, CanonicalizationError> {
        Ok(lower_hex(label, value, 32)?
            .try_into()
            .expect("32 bytes after the length check"))
    };
    let u64_decimal = |label: &str, value: &str| -> Result<u64, CanonicalizationError> {
        let canonical = value == "0"
            || (!value.is_empty()
                && !value.starts_with('0')
                && value.bytes().all(|b| b.is_ascii_digit()));
        value
            .parse::<u64>()
            .ok()
            .filter(|_| canonical)
            .ok_or_else(|| malformed(format!("{label} must be a canonical decimal u64 string")))
    };

    let c = evidence.checkpoint;
    if c.format_version != "3" {
        return Err(malformed(format!(
            "checkpoint.formatVersion is {:?}; only format 3 (BLAKE3 snapshot tree, SLH-DSA) is \
             supported, earlier formats predate ADR-0048 step 4",
            c.format_version
        )));
    }
    if c.pq_suite != checkpoint_v6::PQ_SUITE {
        return Err(malformed(format!(
            "checkpoint.pqSuite must be {:?}",
            checkpoint_v6::PQ_SUITE
        )));
    }
    let checkpoint = CheckpointV6 {
        shard_id: c.shard_id,
        snapshot_root: hex32("checkpoint.snapshotRoot", &c.snapshot_root)?,
        size: u64_decimal("checkpoint.size", &c.size)?,
        signed_at_unix: u64_decimal("checkpoint.signedAtUnix", &c.signed_at_unix)?,
        prior_root: hex32("checkpoint.priorRoot", &c.prior_root)?,
        blake3_smt_root: hex32("checkpoint.blake3SmtRoot", &c.blake3_smt_root)?,
    };
    if evidence.shard_id != checkpoint.shard_id {
        return Err(malformed(
            "shardId differs from checkpoint.shardId".to_owned(),
        ));
    }
    if hex32("blake3SmtRoot", &evidence.blake3_smt_root)? != checkpoint.blake3_smt_root {
        return Err(malformed(
            "blake3SmtRoot differs from checkpoint.blake3SmtRoot".to_owned(),
        ));
    }
    // Allowlisted descriptive fields must not contradict the signed
    // checkpoint they restate; a label another reader trusts must not be
    // smuggled past this parser disagreeing with the signed fields.
    if let Some(content_hash) = &evidence.content_hash {
        hex32("contentHash", content_hash)?;
    }
    if let Some(proof_kind) = &evidence.proof_kind {
        if proof_kind != "existence" {
            return Err(malformed(format!(
                "proofKind is {proof_kind:?}; this parser reads membership (existence) evidence only"
            )));
        }
    }
    if let Some(tree_size) = &evidence.checkpoint_tree_size {
        if u64_decimal("checkpointTreeSize", tree_size)? != checkpoint.size {
            return Err(malformed(
                "checkpointTreeSize differs from checkpoint.size".to_owned(),
            ));
        }
    }
    if let Some(anchoring) = &evidence.anchoring {
        if anchoring != "unanchored" {
            return Err(malformed(format!(
                "anchoring is {anchoring:?}; monitor evidence is served unanchored, anchoring is the caller's pin"
            )));
        }
    }
    if let Some(checkpoint_id) = &evidence.checkpoint_id {
        if *checkpoint_id != c.checkpoint_id {
            return Err(malformed(
                "checkpointId differs from checkpoint.checkpointId".to_owned(),
            ));
        }
    }
    let _ = evidence.server_reports_valid;
    let root = SignedShardRoot {
        key_id: hex32("checkpoint.keyIdHex", &c.key_id_hex)?,
        signature: lower_hex(
            "checkpoint.signatureHex",
            &c.signature_hex,
            crate::slh_dsa::SIGNATURE_LEN,
        )?,
        checkpoint,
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

    const EVIDENCE_FIXTURE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test_vectors/canonicalization_checkpoint_v6_evidence.json"
    ));

    /// The Rust-generated `shard_scoped_proof` vector (value_hash `[0xAA; 32]`
    /// in shard `shard-a`) under a format-3 checkpoint over its shard-a root,
    /// signed by `olympus_crypto::checkpoint_v6` (deterministic SLH-DSA seeds)
    /// and pinned as data in `verifiers/test_vectors`.
    fn signed_vector() -> (
        serde_json::Value,
        SmtInclusionProof,
        SignedShardRoot,
        Vec<u8>,
    ) {
        let fixture: serde_json::Value = serde_json::from_str(EVIDENCE_FIXTURE).unwrap();
        let evidence = fixture["evidence"].clone();
        let (proof, root) = parse_monitor_evidence(&evidence.to_string()).unwrap();
        let public_key = hex::decode(fixture["public_key_hex"].as_str().unwrap()).unwrap();
        (evidence, proof, root, public_key)
    }

    fn attestation_code(result: Result<(), CanonicalizationError>) -> String {
        match result {
            Err(CanonicalizationError::AttestationRejected(code)) => code,
            other => panic!("expected AttestationRejected, got {other:?}"),
        }
    }

    #[test]
    fn fixture_is_the_shard_scoped_vector_under_its_shard_root() {
        let (_, proof, root, _) = signed_vector();
        let (vector_proof, shard, shard_a_root, _) = crate::tests::shard_scoped_vector();
        assert_eq!(proof.siblings, vector_proof.siblings);
        assert_eq!(proof.value_hash, [0xAA; 32]);
        assert_eq!(root.checkpoint.shard_id, shard);
        assert_eq!(root.checkpoint.blake3_smt_root, shard_a_root);
    }

    #[test]
    fn inclusion_under_signed_root_accepts_the_committed_digest() {
        let (_, proof, root, public_key) = signed_vector();
        verify_inclusion_under_signed_root(&[0xAA; 32], &proof, &root, &public_key).unwrap();
    }

    #[test]
    fn inclusion_refuses_a_digest_the_leaf_does_not_commit() {
        let (_, proof, root, public_key) = signed_vector();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../proofs/zkvm/canonicalization/receipt-fixture.json"
        )))
        .unwrap();
        let digest = fixture_canonical_digest(&fixture);
        let error =
            verify_inclusion_under_signed_root(&digest, &proof, &root, &public_key).unwrap_err();
        assert!(matches!(error, CanonicalizationError::ValueHashMismatch));
        assert!(error.is_rejection());
    }

    #[test]
    fn inclusion_refuses_an_unsigned_or_misattributed_root() {
        let (_, proof, root, public_key) = signed_vector();
        let check = |root: &SignedShardRoot, key: &[u8]| {
            attestation_code(verify_inclusion_under_signed_root(
                &[0xAA; 32],
                &proof,
                root,
                key,
            ))
        };

        // Another pinned key: its key ID is not the signer's.
        let mut other = public_key.clone();
        other[0] ^= 1;
        assert_eq!(check(&root, &other), "signature:key_id_mismatch");
        assert_eq!(
            check(&root, &public_key[..63]),
            "signature:malformed_public_key"
        );

        // Any signed field altered: each is covered by the one signature.
        let mut altered = root.clone();
        altered.checkpoint.size = 10;
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");
        let mut altered = root.clone();
        altered.checkpoint.snapshot_root[0] ^= 1;
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");
        let mut altered = root.clone();
        altered.checkpoint.prior_root[0] ^= 1;
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");
        let mut altered = root.clone();
        altered.checkpoint.blake3_smt_root[0] ^= 1;
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");
        let mut altered = root.clone();
        altered.checkpoint.shard_id = "shard-b".to_owned();
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");

        // Signature bytes tampered or truncated.
        let mut altered = root.clone();
        altered.signature[100] ^= 1;
        assert_eq!(check(&altered, &public_key), "signature:invalid_signature");
        let mut altered = root.clone();
        altered.signature.pop();
        assert_eq!(
            check(&altered, &public_key),
            "signature:malformed_signature"
        );

        // An empty tree never carries a membership proof.
        let mut altered = root;
        altered.checkpoint.size = 0;
        assert!(check(&altered, &public_key).contains("size 0"));
    }

    #[test]
    fn inclusion_refuses_a_proof_that_does_not_fold_to_the_signed_root() {
        let (_, mut proof, root, public_key) = signed_vector();
        proof.siblings[0][0] ^= 1;
        let error = verify_inclusion_under_signed_root(&[0xAA; 32], &proof, &root, &public_key)
            .unwrap_err();
        assert!(matches!(error, CanonicalizationError::MembershipRejected));
        assert!(error.is_rejection());
    }

    #[test]
    fn monitor_evidence_parser_is_strict() {
        let (evidence, ..) = signed_vector();
        let malformed = |expected: &str, mutate: &dyn Fn(&mut serde_json::Value)| {
            let mut bad = evidence.clone();
            mutate(&mut bad);
            let error = parse_monitor_evidence(&bad.to_string()).unwrap_err();
            assert!(
                matches!(error, CanonicalizationError::MalformedEvidence(_)),
                "{error:?}"
            );
            assert!(!error.is_rejection());
            let message = error.to_string();
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        };

        malformed("predate ADR-0048 step 4", &|e| {
            e["checkpoint"]["formatVersion"] = "2".into()
        });
        // Pre-BLAKE3 evidence shape (BJJ attestation fields) is refused.
        malformed("unknown field `signatureS`", &|e| {
            e["checkpoint"]["signatureS"] = "1".into()
        });
        malformed("checkpoint.pqSuite must be", &|e| {
            e["checkpoint"]["pqSuite"] = "slh-dsa-sha2-128s".into()
        });
        malformed(
            "checkpoint.size must be a canonical decimal u64 string",
            &|e| e["checkpoint"]["size"] = "09".into(),
        );
        malformed("invalid type: integer `9`, expected a string", &|e| {
            e["checkpoint"]["size"] = serde_json::json!(9)
        });
        malformed(
            "checkpoint.keyIdHex must be 64 lowercase hexadecimal characters",
            &|e| {
                let upper = e["checkpoint"]["keyIdHex"].as_str().unwrap().to_uppercase();
                e["checkpoint"]["keyIdHex"] = upper.into();
            },
        );
        malformed(
            "checkpoint.signatureHex must be 59584 lowercase hexadecimal characters",
            &|e| {
                let sig = e["checkpoint"]["signatureHex"].as_str().unwrap();
                e["checkpoint"]["signatureHex"] = sig[2..].to_owned().into();
            },
        );
        malformed("shardId differs from checkpoint.shardId", &|e| {
            e["shardId"] = "shard-b".into()
        });
        malformed(
            "blake3SmtRoot differs from checkpoint.blake3SmtRoot",
            &|e| e["blake3SmtRoot"] = "00".repeat(32).into(),
        );
        malformed("invalid length 31, expected an array of length 32", &|e| {
            e["proof"]["siblings"] = serde_json::json!([vec![0u8; 31]])
        });
        // N25f: an extra top-level field is MALFORMED, not ignored.
        malformed("unknown field `extraField`", &|e| {
            e["extraField"] = serde_json::json!(1)
        });
        // Allowlisted served-body labels must not contradict the signed
        // checkpoint or this parser's membership claim.
        malformed("proofKind is \"non_existence\"", &|e| {
            e["proofKind"] = "non_existence".into()
        });
        malformed("anchoring is \"anchored\"", &|e| {
            e["anchoring"] = "anchored".into()
        });
        malformed("checkpointTreeSize differs from checkpoint.size", &|e| {
            e["checkpointTreeSize"] = "999".into()
        });
        malformed("checkpointId differs from checkpoint.checkpointId", &|e| {
            e["checkpointId"] = "00000000-0000-4000-8000-000000000010".into()
        });
        malformed(
            "contentHash must be 64 lowercase hexadecimal characters",
            &|e| e["contentHash"] = "zz".into(),
        );
        malformed("invalid type: string \"yes\", expected a boolean", &|e| {
            e["serverReportsValid"] = "yes".into()
        });

        // Positive control: the current producer's full served body
        // (allowlisted labels agreeing with the checkpoint) parses.
        let mut served = evidence.clone();
        served["proofKind"] = "existence".into();
        served["checkpointTreeSize"] = served["checkpoint"]["size"].clone();
        served["anchoring"] = "unanchored".into();
        parse_monitor_evidence(&served.to_string()).unwrap();
    }

    /// RISC Zero binds the succinct verifier parameter set into receipt
    /// verification: a receipt names the parameters digest it was produced
    /// under, and the verifier accepts exactly one. Pin the digest this
    /// verifier's context carries, so a future `risc0-zkvm` bump fails here
    /// instead of silently changing which receipts are accepted.
    ///
    /// The digest is a tagged hash over the allowed control root, the inner
    /// control root, and the proof-system/circuit info strings, so it pins the
    /// 4.2.0 recursion circuit transitively.
    #[test]
    fn pinned_succinct_verifier_parameters_match_risc_zero_3_2_0() {
        use risc0_zkvm::sha::Digestible;

        // Published 3.2.0 upstream parameter digest, and retired vulnerable pins.
        const RISC_ZERO_3_2_0: &str =
            "d6f799c1857ba2e9471f6eaae59ddea2e2763c2cc9489429ae4ef10b073dd5c2";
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

        assert_eq!(digest, RISC_ZERO_3_2_0);
        assert_ne!(digest, RISC_ZERO_3_1_0);
        // Earlier receipts are rejected by design; the pinned context must not
        // drift back onto the parameter set they were proven under.
        assert_ne!(digest, RISC_ZERO_3_0_X);
    }

    // GHSA-2hwm-f3w3-mqh4: the genuine receipt from the old circuit
    // must fail even when checked against its original image identifier.
    #[test]
    fn retired_risc_zero_3_1_receipt_is_rejected() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../proofs/zkvm/canonicalization/retired-receipt-3.1.0.json"
        )))
        .unwrap();
        let bytes = BASE64.decode(fixture["receipt"].as_str().unwrap()).unwrap();
        let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
        let image: [u8; 32] = hex::decode(fixture["image_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(matches!(&receipt.inner, InnerReceipt::Succinct(_)));
        let error = receipt
            .verify_with_context(&strict_verifier_context(), Digest::from(image))
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("f57f355f816d73b9c94cf5c63baa6c70a45fff10cfe3f298a9c2508dc4a06ae8"));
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
