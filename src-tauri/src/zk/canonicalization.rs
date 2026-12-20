// SPDX-License-Identifier: Apache-2.0

//! Canonicalization zkVM receipts (ADR-0040).
//!
//! Receipt verification happens first; only a journal authenticated by the
//! pinned guest image is decoded. `/zk/verify` then binds the journal's
//! `canonical_digest` to a BLAKE3 SMT leaf under a signed shard root
//! (ADR-0045 step 5). No Groth16 proof participates.

use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
#[cfg(feature = "zkvm-prover")]
use olympus_crypto::canonical_proof::MAX_CANONICALIZATION_USER_CYCLES;
use olympus_crypto::canonical_proof::{
    CanonicalClaimError, CanonicalizationClaim, MAX_CANONICAL_RECEIPT_BYTES,
};
use risc0_zkvm::{compute_image_id, sha::Digest, InnerReceipt, Receipt, VerifierContext};
use thiserror::Error;

const MAX_RECEIPT_BASE64_BYTES: usize = MAX_CANONICAL_RECEIPT_BYTES.div_ceil(3) * 4;
const GUEST_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proofs/zkvm/canonicalization/olympus_canonicalization_guest.elf"
));
const GUEST_IMAGE_ID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proofs/zkvm/canonicalization/olympus_canonicalization_guest.id"
));

/// Construct the complete default verifier parameter set without consulting
/// `RISC0_DEV_MODE`. RISC Zero's `VerifierContext::default()` intentionally
/// panics when that variable conflicts with `disable-dev-mode`; an ambient
/// process setting must produce a normal fail-closed API result, not unwind a
/// request worker.
fn strict_verifier_context() -> VerifierContext {
    VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_segment_verifier_parameters(Default::default())
        .with_succinct_verifier_parameters(Default::default())
}

#[derive(Debug, Error)]
pub enum CanonicalizationReceiptError {
    #[error("canonicalization guest artifact is a placeholder; build the pinned RISC Zero guest")]
    PlaceholderArtifact,
    #[error("canonicalization guest image is invalid: {0}")]
    InvalidGuestImage(String),
    #[error("canonicalization guest image ID does not match its pinned release ID")]
    GuestImageIdMismatch,
    #[error("canonicalization receipt exceeds the {MAX_CANONICAL_RECEIPT_BYTES}-byte limit")]
    ReceiptTooLarge,
    #[error("canonicalization receipt is not canonical base64: {0}")]
    Base64(String),
    #[error("canonicalization receipt JSON is invalid: {0}")]
    ReceiptJson(String),
    #[error("canonicalization receipt must use the succinct proof format")]
    UnsupportedReceiptKind,
    #[error("canonicalization receipt verification failed: {0}")]
    Verification(String),
    #[error("canonicalization journal is invalid: {0}")]
    Journal(#[from] CanonicalClaimError),
    #[cfg(feature = "zkvm-prover")]
    #[error("canonicalization proving failed: {0}")]
    Proving(String),
}

/// A journal authenticated by a receipt for the pinned guest image.
#[derive(Clone, Debug)]
pub struct VerifiedCanonicalization {
    pub claim: CanonicalizationClaim,
}

/// Compute the image ID from the exact committed guest ELF.
pub fn canonicalization_image_id() -> Result<Digest, CanonicalizationReceiptError> {
    static IMAGE_ID: OnceLock<Result<Digest, String>> = OnceLock::new();
    let expected = GUEST_IMAGE_ID.strip_suffix('\n').unwrap_or(GUEST_IMAGE_ID);
    if GUEST_ELF.starts_with(b"PLACEHOLDER") || GUEST_IMAGE_ID.starts_with("PLACEHOLDER") {
        return Err(CanonicalizationReceiptError::PlaceholderArtifact);
    }
    let computed = IMAGE_ID
        .get_or_init(|| compute_image_id(GUEST_ELF).map_err(|error| error.to_string()))
        .clone()
        .map_err(CanonicalizationReceiptError::InvalidGuestImage)?;
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || computed.to_string() != expected
    {
        return Err(CanonicalizationReceiptError::GuestImageIdMismatch);
    }
    Ok(computed)
}

/// Verify an untrusted base64(JSON(Receipt)) and decode its authenticated journal.
pub fn verify_receipt_base64(
    encoded: &str,
) -> Result<VerifiedCanonicalization, CanonicalizationReceiptError> {
    if encoded.len() > MAX_RECEIPT_BASE64_BYTES {
        return Err(CanonicalizationReceiptError::ReceiptTooLarge);
    }
    let receipt_bytes = BASE64
        .decode(encoded)
        .map_err(|error| CanonicalizationReceiptError::Base64(error.to_string()))?;
    if receipt_bytes.len() > MAX_CANONICAL_RECEIPT_BYTES {
        return Err(CanonicalizationReceiptError::ReceiptTooLarge);
    }
    if BASE64.encode(&receipt_bytes) != encoded {
        return Err(CanonicalizationReceiptError::Base64(
            "non-canonical encoding".to_owned(),
        ));
    }
    let receipt: Receipt = serde_json::from_slice(&receipt_bytes)
        .map_err(|error| CanonicalizationReceiptError::ReceiptJson(error.to_string()))?;
    if !matches!(&receipt.inner, InnerReceipt::Succinct(_)) {
        return Err(CanonicalizationReceiptError::UnsupportedReceiptKind);
    }
    receipt
        .verify_with_context(&strict_verifier_context(), canonicalization_image_id()?)
        .map_err(|error| CanonicalizationReceiptError::Verification(error.to_string()))?;
    Ok(VerifiedCanonicalization {
        claim: CanonicalizationClaim::decode(&receipt.journal.bytes)?,
    })
}

#[cfg(feature = "zkvm-prover")]
pub fn prove_source_base64(
    source: &[u8],
) -> Result<(String, VerifiedCanonicalization), CanonicalizationReceiptError> {
    use risc0_zkvm::{ExecutorEnv, LocalProver, Prover as _, ProverOpts};

    let mut env_builder = ExecutorEnv::builder();
    env_builder
        .write(&source.to_vec())
        .map_err(|error| CanonicalizationReceiptError::Proving(error.to_string()))?
        .session_limit(Some(MAX_CANONICALIZATION_USER_CYCLES));
    let env = env_builder
        .build()
        .map_err(|error| CanonicalizationReceiptError::Proving(error.to_string()))?;
    // Never use `default_prover`: it may select Bonsai from ambient
    // configuration and silently transmit the private source document.
    // Check the exact truthy values used by RISC Zero before constructing
    // `ProverOpts`: with `disable-dev-mode`, its constructor panics when this
    // variable is enabled, and Olympus's global panic hook performs database
    // cleanup even when the unwind is caught below.
    if std::env::var("RISC0_DEV_MODE")
        .ok()
        .is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return Err(CanonicalizationReceiptError::Proving(
            "RISC0_DEV_MODE must be unset when disable-dev-mode is enabled".to_owned(),
        ));
    }
    let opts = std::panic::catch_unwind(ProverOpts::succinct).map_err(|_| {
        CanonicalizationReceiptError::Proving(
            "RISC0_DEV_MODE must be unset when disable-dev-mode is enabled".to_owned(),
        )
    })?;
    let receipt = LocalProver::new("olympus-canonicalization-local")
        .prove_with_ctx(env, &strict_verifier_context(), GUEST_ELF, &opts)
        .map_err(|error| CanonicalizationReceiptError::Proving(error.to_string()))?
        .receipt;
    if !matches!(&receipt.inner, InnerReceipt::Succinct(_)) {
        return Err(CanonicalizationReceiptError::UnsupportedReceiptKind);
    }
    receipt
        .verify_with_context(&strict_verifier_context(), canonicalization_image_id()?)
        .map_err(|error| CanonicalizationReceiptError::Verification(error.to_string()))?;
    let verified = VerifiedCanonicalization {
        claim: CanonicalizationClaim::decode(&receipt.journal.bytes)?,
    };
    let receipt_json = serde_json::to_vec(&receipt)
        .map_err(|error| CanonicalizationReceiptError::ReceiptJson(error.to_string()))?;
    if receipt_json.len() > MAX_CANONICAL_RECEIPT_BYTES {
        return Err(CanonicalizationReceiptError::ReceiptTooLarge);
    }
    Ok((BASE64.encode(receipt_json), verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use olympus_crypto::canonical_proof::canonicalization_claim;

    #[test]
    fn pinned_claim_matches_cross_language_vector() {
        let source = br#"{ "z":1.2300e+3, "name":"e\u0301", "a":true }"#;
        let claim = canonicalization_claim(source).unwrap();

        assert_eq!(source.len(), 45);
        assert_eq!(claim.canonical_len, 31);
        assert_eq!(
            hex::encode(claim.source_commitment),
            "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354"
        );
        assert_eq!(
            hex::encode(claim.canonical_digest),
            "6711dafbab9471037d55b746ffc7c810af1d5d9f384972498431044f166ddfed"
        );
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
            "/../proofs/zkvm/canonicalization/retired-receipt-3.1.0.json"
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
        if GUEST_ELF.starts_with(b"PLACEHOLDER") {
            assert!(matches!(
                canonicalization_image_id(),
                Err(CanonicalizationReceiptError::PlaceholderArtifact)
            ));
        }
    }

    #[test]
    fn malformed_base64_is_rejected_before_receipt_parsing() {
        assert!(matches!(
            verify_receipt_base64("%%%"),
            Err(CanonicalizationReceiptError::Base64(_))
        ));
    }

    #[test]
    fn committed_succinct_receipt_fixture_verifies() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../proofs/zkvm/canonicalization/receipt-fixture.json"
        )))
        .unwrap();
        assert_eq!(
            fixture["format"].as_str(),
            Some("olympus-canonicalization-receipt-fixture")
        );
        assert_eq!(fixture["version"].as_u64(), Some(1));

        let source = hex::decode(fixture["source_hex"].as_str().unwrap()).unwrap();
        let claim = canonicalization_claim(&source).unwrap();
        let expected_journal = hex::encode(claim.encode());
        assert_eq!(
            fixture["journal_hex"].as_str(),
            Some(expected_journal.as_str())
        );
        let expected_image_id = canonicalization_image_id().unwrap().to_string();
        assert_eq!(
            fixture["image_id"].as_str(),
            Some(expected_image_id.as_str())
        );

        let verified = verify_receipt_base64(fixture["receipt"].as_str().unwrap()).unwrap();
        assert_eq!(verified.claim, claim);
    }

    #[test]
    fn verifier_context_is_explicitly_non_development() {
        assert!(!strict_verifier_context().dev_mode());
        assert!(strict_verifier_context()
            .groth16_verifier_parameters
            .is_none());
    }
}
