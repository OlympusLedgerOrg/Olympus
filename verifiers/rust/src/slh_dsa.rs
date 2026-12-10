// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! SLH-DSA-SHA2-256s (FIPS 205) signature verification.
//!
//! Olympus post-quantum signatures are pure (not pre-hash) SLH-DSA-SHA2-256s
//! signatures with a fixed FIPS 205 context string per format: credentials and
//! checkpoints use their statement's digest domain (for example
//! `OLY:SBT:PQ:ISSUE:V1`, `OLY:CHECKPOINT:PQ:V1`), and the signature envelope
//! uses `OLY:SIGNATURE-ENVELOPE:V3`. Callers pass the context. This module is the one place this crate checks such a
//! signature. Nothing here calls it yet: the statement-specific verifiers for
//! ADR-0048 steps 3 and 4 will re-derive their message and context and call
//! [`verify_sha2_256s`].

use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
use thiserror::Error;

/// SLH-DSA-SHA2-256s public key length in bytes.
pub const PUBLIC_KEY_LEN: usize = 64;
/// SLH-DSA-SHA2-256s signature length in bytes.
pub const SIGNATURE_LEN: usize = 29_792;
/// FIPS 205 caps the context string at 255 bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Why an SLH-DSA-SHA2-256s signature was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlhDsaError {
    #[error("public key is {0} bytes, expected {PUBLIC_KEY_LEN}")]
    PublicKeyLength(usize),
    #[error("public key is not a valid SLH-DSA-SHA2-256s key")]
    PublicKey,
    #[error("signature is {0} bytes, expected {SIGNATURE_LEN}")]
    SignatureLength(usize),
    #[error("signature is not a well-formed SLH-DSA-SHA2-256s signature")]
    SignatureEncoding,
    #[error("context is {0} bytes, FIPS 205 allows at most {MAX_CONTEXT_LEN}")]
    ContextLength(usize),
    #[error("SLH-DSA-SHA2-256s signature does not verify")]
    Verification,
}

/// Verify a pure SLH-DSA-SHA2-256s signature over `message` with the FIPS 205
/// `context` string.
pub fn verify_sha2_256s(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(SlhDsaError::PublicKeyLength(public_key.len()));
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(SlhDsaError::SignatureLength(signature.len()));
    }
    if context.len() > MAX_CONTEXT_LEN {
        return Err(SlhDsaError::ContextLength(context.len()));
    }
    let key =
        VerifyingKey::<Sha2_256s>::try_from(public_key).map_err(|_| SlhDsaError::PublicKey)?;
    let signature =
        Signature::<Sha2_256s>::try_from(signature).map_err(|_| SlhDsaError::SignatureEncoding)?;
    key.try_verify_with_context(message, context, &signature)
        .map_err(|_| SlhDsaError::Verification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    struct Case {
        public_key: Vec<u8>,
        message: Vec<u8>,
        context: Vec<u8>,
        signature: Vec<u8>,
    }

    /// NIST ACVP SLH-DSA-SHA2-256s sigVer case (tgId 23, tcId 309), shared with
    /// `olympus-crypto`, the JavaScript verifier and the Python client.
    fn nist() -> Case {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../test_vectors/slh_dsa_sha2_256s_vectors.json"
        ))
        .unwrap();
        let field = |name: &str| hex::decode(vectors["nist"][name].as_str().unwrap()).unwrap();
        Case {
            public_key: field("public_key"),
            message: field("message"),
            context: field("context"),
            signature: field("signature"),
        }
    }

    fn verify(case: &Case) -> Result<(), SlhDsaError> {
        verify_sha2_256s(
            &case.public_key,
            &case.message,
            &case.context,
            &case.signature,
        )
    }

    #[test]
    fn nist_acvp_case_verifies() {
        assert_eq!(verify(&nist()), Ok(()));
    }

    #[test]
    fn signature_binds_message_context_and_key() {
        let mut message = nist();
        message.message[0] ^= 1;
        assert_eq!(verify(&message), Err(SlhDsaError::Verification));

        let mut context = nist();
        context.context[0] ^= 1;
        assert_eq!(verify(&context), Err(SlhDsaError::Verification));

        let mut key = nist();
        key.public_key[0] ^= 1;
        assert_eq!(verify(&key), Err(SlhDsaError::Verification));

        let mut signature = nist();
        let last = signature.signature.len() - 1;
        signature.signature[last] ^= 1;
        assert_eq!(verify(&signature), Err(SlhDsaError::Verification));
    }

    #[test]
    fn malformed_inputs_name_their_defect() {
        let mut short_key = nist();
        short_key.public_key.pop();
        assert_eq!(
            verify(&short_key),
            Err(SlhDsaError::PublicKeyLength(PUBLIC_KEY_LEN - 1))
        );

        let mut long_signature = nist();
        long_signature.signature.push(0);
        assert_eq!(
            verify(&long_signature),
            Err(SlhDsaError::SignatureLength(SIGNATURE_LEN + 1))
        );

        let mut long_context = nist();
        long_context.context = vec![0; MAX_CONTEXT_LEN + 1];
        assert_eq!(
            verify(&long_context),
            Err(SlhDsaError::ContextLength(MAX_CONTEXT_LEN + 1))
        );
    }
}
