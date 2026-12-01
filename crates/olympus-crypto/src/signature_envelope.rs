//! Experimental crypto-agility signature envelopes (ADR-0035).
//!
//! The envelope is a sidecar around an already-computed 32-byte digest. It does
//! not change ledger roots, SMT leaves, checkpoint anchor hashes, redaction
//! table hashes, or any existing Ed25519/BJJ signature semantics.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::length_prefixed;

/// Wire schema tag for [`SignatureEnvelopeV3`].
///
/// v3 is a deliberate breaking change from v2: the suite identifier and the
/// ordered algorithm list are now inside the signed message. In v2 they were
/// not, so a hybrid envelope could be relabelled as classical and its PQ leg
/// stripped while the Ed25519 signature still verified (audit A-P2-1).
pub const SIGNATURE_ENVELOPE_V3_SCHEMA: &str = "olympus-signature-envelope/v3";

/// Domain prefix for the bytes signed by every envelope component.
pub const SIGNATURE_ENVELOPE_V3_PREFIX: &[u8] = b"OLY:SIGNATURE-ENVELOPE:V3";

/// FIPS 204 context string for the ML-DSA-65 leg of a hybrid envelope.
///
/// The ML-DSA leg signs the same 32-byte [`signature_envelope_message`] as the
/// Ed25519 leg, under this context, with `ML-DSA.Sign` (FIPS 204 Algorithm 2,
/// deterministic variant) and `ML-DSA.Verify` (Algorithm 3). The context keeps
/// an envelope signature from being accepted as a plain ML-DSA signature over
/// the same bytes in some other protocol. Changing it is a wire-format change.
pub const ML_DSA_65_CONTEXT: &[u8] = SIGNATURE_ENVELOPE_V3_PREFIX;

/// Encoded ML-DSA-65 public key length (FIPS 204 Table 2).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Encoded ML-DSA-65 signature length (FIPS 204 Table 2).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Algorithm identifiers used in envelope components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    Ed25519,
    MlDsa65,
}

impl SignatureAlgorithm {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Suite identifiers. A suite defines which component algorithms may appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureSuite {
    Ed25519,
    HybridEd25519MlDsa65,
}

impl SignatureSuite {
    /// Stable suite identifier bound into the signed message.
    ///
    /// Changing a spelling here is a wire-format change, exactly like changing
    /// an algorithm's [`SignatureAlgorithm::wire_name`].
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::HybridEd25519MlDsa65 => "hybrid-ed25519-ml-dsa-65",
        }
    }

    pub fn descriptor(self) -> SuiteDescriptor {
        match self {
            Self::Ed25519 => SuiteDescriptor {
                suite: self,
                algorithms: vec![SignatureAlgorithm::Ed25519],
                experimental: false,
            },
            Self::HybridEd25519MlDsa65 => SuiteDescriptor {
                suite: self,
                algorithms: vec![SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65],
                experimental: true,
            },
        }
    }
}

/// Verification policy chosen by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVerificationMode {
    /// Verify the classical Ed25519 leg. For a hybrid envelope this is an
    /// explicit downgrade by the *caller*; it is safe against relabelling
    /// because the suite is inside the signed message (v3), but it still does
    /// not verify the PQ leg.
    ClassicalRequired,
    /// Verify Ed25519 and every advertised hybrid leg. Without the `ml-dsa`
    /// feature this fails closed with
    /// [`SignatureEnvelopeError::UnsupportedAlgorithm`]. With it, the ML-DSA-65
    /// leg is verified against the public key *carried in the envelope*; use
    /// `SignatureEnvelopeV3::verify_hybrid_with_keys` to also pin both keys to
    /// trusted values, since an unpinned PQ key adds no authenticity.
    HybridRequired,
}

/// Human/auditor-readable suite metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteDescriptor {
    pub suite: SignatureSuite,
    pub algorithms: Vec<SignatureAlgorithm>,
    pub experimental: bool,
}

/// Non-empty protocol context for the payload digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSeparator(String);

impl DomainSeparator {
    pub fn new(value: impl Into<String>) -> Result<Self, SignatureEnvelopeError> {
        let value = value.into();
        if value.is_empty() {
            return Err(SignatureEnvelopeError::EmptyDomainSeparator);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One algorithm leg inside an envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureComponent {
    pub algorithm: SignatureAlgorithm,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Versioned signature sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelopeV3 {
    pub schema: String,
    pub suite: SignatureSuite,
    pub domain_separator: DomainSeparator,
    pub payload_digest: [u8; 32],
    pub signatures: Vec<SignatureComponent>,
}

/// Minimal result returned after successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    pub suite: SignatureSuite,
    pub domain_separator: DomainSeparator,
    pub payload_digest: [u8; 32],
    pub verified_algorithms: Vec<SignatureAlgorithm>,
    pub ed25519_public_key: [u8; 32],
}

/// An ML-DSA-65 signing key, held as its 32-byte FIPS 204 seed `xi`.
///
/// The seed is the whole secret: persist it like an Ed25519 seed, since a
/// regenerated key cannot re-sign history. The `ml-dsa` crate's types stay
/// private so this API does not move with that crate's versions.
#[cfg(feature = "ml-dsa")]
pub struct MlDsa65SigningKey(ml_dsa::SigningKey<ml_dsa::MlDsa65>);

#[cfg(feature = "ml-dsa")]
impl MlDsa65SigningKey {
    /// `ML-DSA.KeyGen_internal(xi)` (FIPS 204 Algorithm 6).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(&(*seed).into()))
    }

    /// The encoded public key ([`ML_DSA_65_PUBLIC_KEY_LEN`] bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }
}

#[cfg(feature = "ml-dsa")]
impl std::fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsa65SigningKey(..)")
    }
}

/// ML-DSA-65 signing failed. FIPS 204's rejection-sampling loop has a
/// negligible failure probability, so this is not expected in practice.
#[cfg(feature = "ml-dsa")]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("ML-DSA-65 signing failed")]
pub struct MlDsaSigningError;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SignatureEnvelopeError {
    #[error("signature envelope domain separator must be non-empty")]
    EmptyDomainSeparator,
    #[error("unsupported signature envelope schema: {0}")]
    UnsupportedSchema(String),
    #[error("duplicate signature component for {0:?}")]
    DuplicateSignature(SignatureAlgorithm),
    #[error("missing signature component for {0:?}")]
    MissingSignature(SignatureAlgorithm),
    #[error("unexpected signature component {algorithm:?} for suite {suite:?}")]
    UnexpectedSignature {
        suite: SignatureSuite,
        algorithm: SignatureAlgorithm,
    },
    #[error("signature algorithm is not implemented in this build: {0:?}")]
    UnsupportedAlgorithm(SignatureAlgorithm),
    #[error("malformed public key for {algorithm:?}: expected {expected} bytes, got {actual}")]
    MalformedPublicKey {
        algorithm: SignatureAlgorithm,
        expected: usize,
        actual: usize,
    },
    #[error("malformed signature for {algorithm:?}: expected {expected} bytes, got {actual}")]
    MalformedSignature {
        algorithm: SignatureAlgorithm,
        expected: usize,
        actual: usize,
    },
    #[error("signature verification failed for {0:?}")]
    VerificationFailed(SignatureAlgorithm),
}

impl SignatureEnvelopeV3 {
    /// Build an Ed25519 envelope by signing the ADR-0035 envelope message.
    pub fn sign_ed25519(
        domain_separator: DomainSeparator,
        payload_digest: [u8; 32],
        signing_key: &SigningKey,
    ) -> Self {
        let descriptor = SignatureSuite::Ed25519.descriptor();
        let message = signature_envelope_message(
            &domain_separator,
            &payload_digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let signature = signing_key.sign(&message);
        Self {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::Ed25519,
            domain_separator,
            payload_digest,
            signatures: vec![SignatureComponent {
                algorithm: SignatureAlgorithm::Ed25519,
                public_key: signing_key.verifying_key().to_bytes().to_vec(),
                signature: signature.to_bytes().to_vec(),
            }],
        }
    }

    /// Build a `hybrid-ed25519-ml-dsa-65` envelope: both legs sign the same
    /// v3 envelope message, so neither can be stripped or relabelled alone.
    #[cfg(feature = "ml-dsa")]
    pub fn sign_hybrid_ed25519_ml_dsa_65(
        domain_separator: DomainSeparator,
        payload_digest: [u8; 32],
        ed25519_key: &SigningKey,
        ml_dsa_key: &MlDsa65SigningKey,
    ) -> Result<Self, MlDsaSigningError> {
        let descriptor = SignatureSuite::HybridEd25519MlDsa65.descriptor();
        let message = signature_envelope_message(
            &domain_separator,
            &payload_digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let pq_signature = ml_dsa_key
            .0
            .expanded_key()
            .sign_deterministic(&message, ML_DSA_65_CONTEXT)
            .map_err(|_| MlDsaSigningError)?;
        Ok(Self {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::HybridEd25519MlDsa65,
            domain_separator,
            payload_digest,
            signatures: vec![
                SignatureComponent {
                    algorithm: SignatureAlgorithm::Ed25519,
                    public_key: ed25519_key.verifying_key().to_bytes().to_vec(),
                    signature: ed25519_key.sign(&message).to_bytes().to_vec(),
                },
                SignatureComponent {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: ml_dsa_key.public_key_bytes(),
                    signature: pq_signature.encode().to_vec(),
                },
            ],
        })
    }

    /// Verify both legs of a hybrid envelope **and** pin both public keys to
    /// values the caller resolved from an authenticated key directory.
    ///
    /// This is the call a relying party wants. [`Self::verify`] with
    /// [`SignatureVerificationMode::HybridRequired`] checks the ML-DSA leg
    /// against whatever key the envelope carries, which anyone can replace with
    /// their own; only the pin makes the post-quantum leg mean anything. A key
    /// that does not match is reported as that leg's `VerificationFailed`.
    #[cfg(feature = "ml-dsa")]
    pub fn verify_hybrid_with_keys(
        &self,
        trusted_ed25519_public_key: &[u8; 32],
        trusted_ml_dsa_65_public_key: &[u8],
    ) -> Result<VerifiedEnvelope, SignatureEnvelopeError> {
        let verified = self.verify(SignatureVerificationMode::HybridRequired)?;
        if &verified.ed25519_public_key != trusted_ed25519_public_key {
            return Err(SignatureEnvelopeError::VerificationFailed(
                SignatureAlgorithm::Ed25519,
            ));
        }
        let pq = self.component(SignatureAlgorithm::MlDsa65).ok_or(
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::MlDsa65),
        )?;
        if pq.public_key.as_slice() != trusted_ml_dsa_65_public_key {
            return Err(SignatureEnvelopeError::VerificationFailed(
                SignatureAlgorithm::MlDsa65,
            ));
        }
        Ok(verified)
    }

    /// Verify according to the caller's policy.
    pub fn verify(
        &self,
        mode: SignatureVerificationMode,
    ) -> Result<VerifiedEnvelope, SignatureEnvelopeError> {
        self.validate_shape()?;
        let ed25519 = self.component(SignatureAlgorithm::Ed25519).ok_or(
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::Ed25519),
        )?;

        // v3: the suite and its canonical algorithm list are part of the signed
        // message, so changing either after signing invalidates the Ed25519 leg.
        let descriptor = self.suite.descriptor();
        let message = signature_envelope_message(
            &self.domain_separator,
            &self.payload_digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let ed25519_public_key = verify_ed25519_component(ed25519, &message)?;

        let mut verified_algorithms = vec![SignatureAlgorithm::Ed25519];
        if mode == SignatureVerificationMode::HybridRequired {
            let pq = self.component(SignatureAlgorithm::MlDsa65).ok_or(
                SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::MlDsa65),
            )?;
            #[cfg(feature = "ml-dsa")]
            {
                verify_ml_dsa_65_component(pq, &message)?;
                verified_algorithms.push(SignatureAlgorithm::MlDsa65);
            }
            #[cfg(not(feature = "ml-dsa"))]
            {
                let _ = pq;
                return Err(SignatureEnvelopeError::UnsupportedAlgorithm(
                    SignatureAlgorithm::MlDsa65,
                ));
            }
        }

        verified_algorithms.sort();
        Ok(VerifiedEnvelope {
            suite: self.suite,
            domain_separator: self.domain_separator.clone(),
            payload_digest: self.payload_digest,
            verified_algorithms,
            ed25519_public_key,
        })
    }

    fn validate_shape(&self) -> Result<(), SignatureEnvelopeError> {
        if self.schema != SIGNATURE_ENVELOPE_V3_SCHEMA {
            return Err(SignatureEnvelopeError::UnsupportedSchema(
                self.schema.clone(),
            ));
        }
        if self.domain_separator.as_str().is_empty() {
            return Err(SignatureEnvelopeError::EmptyDomainSeparator);
        }

        let descriptor = self.suite.descriptor();
        let allowed: BTreeSet<_> = descriptor.algorithms.iter().copied().collect();
        let mut seen = BTreeSet::new();
        for component in &self.signatures {
            if !allowed.contains(&component.algorithm) {
                return Err(SignatureEnvelopeError::UnexpectedSignature {
                    suite: self.suite,
                    algorithm: component.algorithm,
                });
            }
            if !seen.insert(component.algorithm) {
                return Err(SignatureEnvelopeError::DuplicateSignature(
                    component.algorithm,
                ));
            }
        }

        for algorithm in descriptor.algorithms {
            if !seen.contains(&algorithm) {
                return Err(SignatureEnvelopeError::MissingSignature(algorithm));
            }
        }
        Ok(())
    }

    fn component(&self, algorithm: SignatureAlgorithm) -> Option<&SignatureComponent> {
        self.signatures.iter().find(|c| c.algorithm == algorithm)
    }
}

/// Compute the exact bytes signed by every envelope component.
///
/// ```text
/// BLAKE3(
///   OLY:SIGNATURE-ENVELOPE:V3 ||
///   lp(domain_separator_utf8) ||
///   lp(payload_digest_32) ||
///   lp(suite_wire_name) ||
///   u32_be(algorithm_count) ||
///   for each algorithm in the suite's canonical order: lp(algorithm_wire_name)
/// )
/// ```
///
/// The algorithm list is the suite descriptor's order, not the order of the
/// serialized `signatures` array: components are a set, and a sender must not
/// be able to reorder JSON to change the digest.
pub fn signature_envelope_message(
    domain_separator: &DomainSeparator,
    payload_digest: &[u8; 32],
    suite: SignatureSuite,
    algorithms: &[SignatureAlgorithm],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SIGNATURE_ENVELOPE_V3_PREFIX);
    hasher.update(&length_prefixed(domain_separator.as_str().as_bytes()));
    hasher.update(&length_prefixed(payload_digest));
    hasher.update(&length_prefixed(suite.wire_name().as_bytes()));
    hasher.update(&(algorithms.len() as u32).to_be_bytes());
    for algorithm in algorithms {
        hasher.update(&length_prefixed(algorithm.wire_name().as_bytes()));
    }
    *hasher.finalize().as_bytes()
}

fn verify_ed25519_component(
    component: &SignatureComponent,
    message: &[u8; 32],
) -> Result<[u8; 32], SignatureEnvelopeError> {
    if component.public_key.len() != 32 {
        return Err(SignatureEnvelopeError::MalformedPublicKey {
            algorithm: SignatureAlgorithm::Ed25519,
            expected: 32,
            actual: component.public_key.len(),
        });
    }
    if component.signature.len() != 64 {
        return Err(SignatureEnvelopeError::MalformedSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            expected: 64,
            actual: component.signature.len(),
        });
    }

    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&component.public_key);
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        SignatureEnvelopeError::MalformedPublicKey {
            algorithm: SignatureAlgorithm::Ed25519,
            expected: 32,
            actual: component.public_key.len(),
        }
    })?;
    let signature = Signature::from_slice(&component.signature).map_err(|_| {
        SignatureEnvelopeError::MalformedSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            expected: 64,
            actual: component.signature.len(),
        }
    })?;

    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519))?;
    Ok(public_key)
}

/// `ML-DSA.Verify(pk, message, ML_DSA_65_CONTEXT, sigma)` for one component.
/// Length errors are reported as malformed; an encoding that FIPS 204
/// `sigDecode` rejects (bad hint packing, `z` out of range) is a failed
/// verification, exactly as a wrong signature is.
#[cfg(feature = "ml-dsa")]
fn verify_ml_dsa_65_component(
    component: &SignatureComponent,
    message: &[u8; 32],
) -> Result<(), SignatureEnvelopeError> {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, VerifyingKey};

    let failed = SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65);
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(component.public_key.as_slice())
        .map_err(|_| SignatureEnvelopeError::MalformedPublicKey {
            algorithm: SignatureAlgorithm::MlDsa65,
            expected: ML_DSA_65_PUBLIC_KEY_LEN,
            actual: component.public_key.len(),
        })?;
    if component.signature.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err(SignatureEnvelopeError::MalformedSignature {
            algorithm: SignatureAlgorithm::MlDsa65,
            expected: ML_DSA_65_SIGNATURE_LEN,
            actual: component.signature.len(),
        });
    }
    let signature = MlDsaSignature::<MlDsa65>::try_from(component.signature.as_slice())
        .map_err(|_| failed.clone())?;
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_key);
    if verifying_key.verify_with_context(message, ML_DSA_65_CONTEXT, &signature) {
        Ok(())
    } else {
        Err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> DomainSeparator {
        DomainSeparator::new("OLY:TEST:SIGNATURE-ENVELOPE").unwrap()
    }

    /// Build an honestly-signed hybrid-shaped envelope for policy tests. No
    /// ML-DSA implementation exists, so the PQ component is opaque filler; the
    /// Ed25519 leg is real and signs the hybrid message (suite + both
    /// algorithms), which is what makes the shape tests meaningful.
    fn signed_hybrid_fixture(sk: &SigningKey, digest: [u8; 32]) -> SignatureEnvelopeV3 {
        let descriptor = SignatureSuite::HybridEd25519MlDsa65.descriptor();
        let message = signature_envelope_message(
            &domain(),
            &digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::HybridEd25519MlDsa65,
            domain_separator: domain(),
            payload_digest: digest,
            signatures: vec![
                SignatureComponent {
                    algorithm: SignatureAlgorithm::Ed25519,
                    public_key: sk.verifying_key().to_bytes().to_vec(),
                    signature: sk.sign(&message).to_bytes().to_vec(),
                },
                SignatureComponent {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: vec![0x22; 1952],
                    signature: vec![0x33; 3309],
                },
            ],
        }
    }

    #[test]
    fn ed25519_envelope_roundtrips() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let digest = [0x11; 32];
        let envelope = SignatureEnvelopeV3::sign_ed25519(domain(), digest, &sk);

        let verified = envelope
            .verify(SignatureVerificationMode::ClassicalRequired)
            .unwrap();
        assert_eq!(verified.suite, SignatureSuite::Ed25519);
        assert_eq!(verified.payload_digest, digest);
        assert_eq!(
            verified.verified_algorithms,
            vec![SignatureAlgorithm::Ed25519]
        );
        assert_eq!(verified.ed25519_public_key, sk.verifying_key().to_bytes());
    }

    #[test]
    fn domain_separator_participates_in_signature_message() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let digest = [0x11; 32];
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), digest, &sk);
        envelope.domain_separator = DomainSeparator::new("OLY:TEST:OTHER").unwrap();

        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }

    #[test]
    fn relabelling_a_hybrid_envelope_as_classical_breaks_the_signature() {
        // Audit A-P2-1 regression. v2 signed only (domain, payload), so this
        // relabel + leg-strip verified. v3 binds the suite and algorithm list,
        // so the same edit must fail the Ed25519 leg even though the Ed25519
        // component itself is untouched.
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = signed_hybrid_fixture(&sk, [0x11; 32]);
        assert!(envelope
            .verify(SignatureVerificationMode::ClassicalRequired)
            .is_ok());

        envelope.suite = SignatureSuite::Ed25519;
        envelope
            .signatures
            .retain(|c| c.algorithm == SignatureAlgorithm::Ed25519);

        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }

    #[test]
    fn adding_a_leg_after_signing_breaks_the_signature() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.suite = SignatureSuite::HybridEd25519MlDsa65;
        envelope.signatures.push(SignatureComponent {
            algorithm: SignatureAlgorithm::MlDsa65,
            public_key: vec![0x22; 1952],
            signature: vec![0x33; 3309],
        });

        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }

    #[cfg(not(feature = "ml-dsa"))]
    #[test]
    fn hybrid_suite_cannot_be_hybrid_verified_until_ml_dsa_exists() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let envelope = signed_hybrid_fixture(&sk, [0x11; 32]);

        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::HybridRequired)
                .unwrap_err(),
            SignatureEnvelopeError::UnsupportedAlgorithm(SignatureAlgorithm::MlDsa65)
        );
    }

    #[test]
    fn duplicate_components_are_rejected() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures.push(envelope.signatures[0].clone());

        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::DuplicateSignature(SignatureAlgorithm::Ed25519)
        );
    }

    #[test]
    fn signing_message_is_pinned() {
        let descriptor = SignatureSuite::Ed25519.descriptor();
        let message = signature_envelope_message(
            &domain(),
            &[0x11; 32],
            descriptor.suite,
            &descriptor.algorithms,
        );
        // Pinned so an accidental encoding change (field order, prefix,
        // algorithm list) cannot ship without a deliberate wire-format bump.
        assert_eq!(
            hex::encode(message),
            "c5d5fe6c528cb90e16d2ff7b0f062bdb4305fee78846d5f22414c28942e6f989"
        );
    }

    #[test]
    fn signature_message_binds_suite_and_algorithm_list() {
        let digest = [0x11; 32];
        let classical = signature_envelope_message(
            &domain(),
            &digest,
            SignatureSuite::Ed25519,
            &SignatureSuite::Ed25519.descriptor().algorithms,
        );
        let hybrid = signature_envelope_message(
            &domain(),
            &digest,
            SignatureSuite::HybridEd25519MlDsa65,
            &SignatureSuite::HybridEd25519MlDsa65.descriptor().algorithms,
        );
        assert_ne!(classical, hybrid, "suite must be inside the digest");

        // Same suite, different advertised leg set: also a different digest.
        let doctored = signature_envelope_message(
            &domain(),
            &digest,
            SignatureSuite::HybridEd25519MlDsa65,
            &[SignatureAlgorithm::Ed25519],
        );
        assert_ne!(hybrid, doctored, "algorithm list must be inside the digest");
    }

    #[test]
    fn algorithm_wire_names_and_suite_descriptors_are_pinned() {
        assert_eq!(SignatureAlgorithm::Ed25519.wire_name(), "ed25519");
        assert_eq!(SignatureAlgorithm::MlDsa65.wire_name(), "ml-dsa-65");
        assert_eq!(SignatureSuite::Ed25519.wire_name(), "ed25519");
        assert_eq!(
            SignatureSuite::HybridEd25519MlDsa65.wire_name(),
            "hybrid-ed25519-ml-dsa-65"
        );

        let classical = SignatureSuite::Ed25519.descriptor();
        assert_eq!(classical.suite, SignatureSuite::Ed25519);
        assert_eq!(classical.algorithms, vec![SignatureAlgorithm::Ed25519]);
        assert!(!classical.experimental);

        let hybrid = SignatureSuite::HybridEd25519MlDsa65.descriptor();
        assert_eq!(hybrid.suite, SignatureSuite::HybridEd25519MlDsa65);
        assert_eq!(
            hybrid.algorithms,
            vec![SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65]
        );
        assert!(hybrid.experimental);
    }

    #[test]
    fn domain_separator_rejects_empty_and_exposes_original_value() {
        assert_eq!(
            DomainSeparator::new("").unwrap_err(),
            SignatureEnvelopeError::EmptyDomainSeparator
        );

        let separator = DomainSeparator::new("OLY:TEST:DOMAIN-AS-STR").unwrap();
        assert_eq!(separator.as_str(), "OLY:TEST:DOMAIN-AS-STR");
        assert_ne!(separator.as_str(), "");
        assert_ne!(separator.as_str(), "xyzzy");
    }

    #[test]
    fn signed_envelope_shape_and_component_errors_are_observable() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);

        envelope.schema = "olympus-signature-envelope/v2".to_owned();
        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::UnsupportedSchema("olympus-signature-envelope/v2".to_owned())
        );

        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures.clear();
        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::Ed25519)
        );

        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures[0].algorithm = SignatureAlgorithm::MlDsa65;
        assert_eq!(
            envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .unwrap_err(),
            SignatureEnvelopeError::UnexpectedSignature {
                suite: SignatureSuite::Ed25519,
                algorithm: SignatureAlgorithm::MlDsa65,
            }
        );
    }

    #[test]
    fn ed25519_component_validation_checks_lengths_and_returns_real_key() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let digest = [0x11; 32];
        let envelope = SignatureEnvelopeV3::sign_ed25519(domain(), digest, &sk);
        let descriptor = envelope.suite.descriptor();
        let message = signature_envelope_message(
            &envelope.domain_separator,
            &digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let component = &envelope.signatures[0];

        assert_eq!(
            verify_ed25519_component(component, &message).unwrap(),
            sk.verifying_key().to_bytes()
        );

        let mut malformed = component.clone();
        malformed.public_key.pop();
        assert_eq!(
            verify_ed25519_component(&malformed, &message).unwrap_err(),
            SignatureEnvelopeError::MalformedPublicKey {
                algorithm: SignatureAlgorithm::Ed25519,
                expected: 32,
                actual: 31,
            }
        );

        let mut malformed = component.clone();
        malformed.signature.pop();
        assert_eq!(
            verify_ed25519_component(&malformed, &message).unwrap_err(),
            SignatureEnvelopeError::MalformedSignature {
                algorithm: SignatureAlgorithm::Ed25519,
                expected: 64,
                actual: 63,
            }
        );

        let mut tampered = component.clone();
        tampered.signature[0] ^= 0x80;
        assert_eq!(
            verify_ed25519_component(&tampered, &message).unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }
    #[cfg(feature = "ml-dsa")]
    mod ml_dsa_65 {
        use super::*;

        const ED_SEED: [u8; 32] = [0x42; 32];
        const PQ_SEED: [u8; 32] = [0x24; 32];

        fn keys() -> (SigningKey, MlDsa65SigningKey) {
            (
                SigningKey::from_bytes(&ED_SEED),
                MlDsa65SigningKey::from_seed(&PQ_SEED),
            )
        }

        fn hybrid(digest: [u8; 32]) -> SignatureEnvelopeV3 {
            let (ed, pq) = keys();
            SignatureEnvelopeV3::sign_hybrid_ed25519_ml_dsa_65(domain(), digest, &ed, &pq).unwrap()
        }

        fn pq_component(envelope: &mut SignatureEnvelopeV3) -> &mut SignatureComponent {
            envelope
                .signatures
                .iter_mut()
                .find(|c| c.algorithm == SignatureAlgorithm::MlDsa65)
                .unwrap()
        }

        fn hybrid_message(digest: [u8; 32]) -> [u8; 32] {
            let d = SignatureSuite::HybridEd25519MlDsa65.descriptor();
            signature_envelope_message(&domain(), &digest, d.suite, &d.algorithms)
        }

        #[test]
        fn hybrid_envelope_verifies_both_legs_and_pins_both_keys() {
            let (ed, pq) = keys();
            let envelope = hybrid([0x11; 32]);

            let verified = envelope
                .verify(SignatureVerificationMode::HybridRequired)
                .unwrap();
            assert_eq!(
                verified.verified_algorithms,
                vec![SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65]
            );
            envelope
                .verify_hybrid_with_keys(&ed.verifying_key().to_bytes(), &pq.public_key_bytes())
                .unwrap();
            assert_eq!(pq.public_key_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);
            assert_eq!(
                pq_component(&mut envelope.clone()).signature.len(),
                ML_DSA_65_SIGNATURE_LEN
            );
        }

        #[test]
        fn flipping_one_pq_signature_byte_fails_only_the_pq_leg() {
            let mut envelope = hybrid([0x11; 32]);
            pq_component(&mut envelope).signature[100] ^= 0x01;

            // Why: the ML-DSA leg no longer verifies over the envelope message.
            assert_eq!(
                envelope
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65)
            );
            // The Ed25519 leg is untouched, so an explicit classical downgrade
            // still passes: exactly the caller-chosen downgrade the mode names.
            assert!(envelope
                .verify(SignatureVerificationMode::ClassicalRequired)
                .is_ok());
        }

        #[test]
        fn a_substituted_pq_key_passes_unpinned_verify_but_not_the_pin() {
            // An attacker who cannot forge Ed25519 can still re-sign the PQ
            // leg with their own ML-DSA key over the same public message.
            let (ed, pq) = keys();
            let mut envelope = hybrid([0x11; 32]);
            let attacker = MlDsa65SigningKey::from_seed(&[0x99; 32]);
            let forged = attacker
                .0
                .expanded_key()
                .sign_deterministic(&hybrid_message([0x11; 32]), ML_DSA_65_CONTEXT)
                .unwrap();
            let leg = pq_component(&mut envelope);
            leg.public_key = attacker.public_key_bytes();
            leg.signature = forged.encode().to_vec();

            assert!(envelope
                .verify(SignatureVerificationMode::HybridRequired)
                .is_ok());
            // Why: the carried PQ key is not the trusted one.
            assert_eq!(
                envelope
                    .verify_hybrid_with_keys(&ed.verifying_key().to_bytes(), &pq.public_key_bytes())
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65)
            );
        }

        #[test]
        fn an_untrusted_ed25519_key_fails_the_pin() {
            let (_, pq) = keys();
            let envelope = hybrid([0x11; 32]);
            let other = SigningKey::from_bytes(&[0x43; 32]);
            assert_eq!(
                envelope
                    .verify_hybrid_with_keys(
                        &other.verifying_key().to_bytes(),
                        &pq.public_key_bytes()
                    )
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
            );
        }

        #[test]
        fn pq_leg_is_bound_to_the_envelope_message() {
            // A valid ML-DSA signature by the right key, but over a different
            // payload's envelope message, must not verify here.
            let (_, pq) = keys();
            let mut envelope = hybrid([0x11; 32]);
            let elsewhere =
                pq.0.expanded_key()
                    .sign_deterministic(&hybrid_message([0x12; 32]), ML_DSA_65_CONTEXT)
                    .unwrap();
            pq_component(&mut envelope).signature = elsewhere.encode().to_vec();
            assert_eq!(
                envelope
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65)
            );
        }

        #[test]
        fn pq_leg_is_bound_to_the_fips_204_context() {
            // Same key, same message, empty context (the generic `Signer`
            // behaviour): must not verify under the envelope context.
            let (_, pq) = keys();
            let mut envelope = hybrid([0x11; 32]);
            let no_context =
                pq.0.expanded_key()
                    .sign_deterministic(&hybrid_message([0x11; 32]), &[])
                    .unwrap();
            pq_component(&mut envelope).signature = no_context.encode().to_vec();
            assert_eq!(
                envelope
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65)
            );
        }

        #[test]
        fn stripping_the_pq_leg_is_reported_missing() {
            let mut envelope = hybrid([0x11; 32]);
            envelope
                .signatures
                .retain(|c| c.algorithm == SignatureAlgorithm::Ed25519);
            assert_eq!(
                envelope
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::MlDsa65)
            );
        }

        #[test]
        fn wrong_lengths_are_malformed_not_failed() {
            let mut short_key = hybrid([0x11; 32]);
            pq_component(&mut short_key).public_key.pop();
            assert_eq!(
                short_key
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::MalformedPublicKey {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    expected: ML_DSA_65_PUBLIC_KEY_LEN,
                    actual: ML_DSA_65_PUBLIC_KEY_LEN - 1,
                }
            );

            let mut long_sig = hybrid([0x11; 32]);
            pq_component(&mut long_sig).signature.push(0);
            assert_eq!(
                long_sig
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::MalformedSignature {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    expected: ML_DSA_65_SIGNATURE_LEN,
                    actual: ML_DSA_65_SIGNATURE_LEN + 1,
                }
            );
        }

        #[test]
        fn filler_pq_leg_is_rejected_once_ml_dsa_exists() {
            // The pre-ML-DSA policy fixture carries opaque filler; with the
            // feature on, HybridRequired must reject it rather than skip it.
            let sk = SigningKey::from_bytes(&ED_SEED);
            let envelope = signed_hybrid_fixture(&sk, [0x11; 32]);
            assert_eq!(
                envelope
                    .verify(SignatureVerificationMode::HybridRequired)
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::MlDsa65)
            );
        }

        #[test]
        fn signing_key_debug_never_prints_the_seed() {
            let key = MlDsa65SigningKey::from_seed(&PQ_SEED);
            assert_eq!(format!("{key:?}"), "MlDsa65SigningKey(..)");
        }

        #[test]
        fn deterministic_hybrid_output_is_pinned() {
            // Pinned so an ml-dsa upgrade, a context change or a message
            // change cannot alter the produced bytes without a deliberate
            // wire-format decision. Digests of the encodings keep this short.
            let envelope = hybrid([0x11; 32]);
            let pq = envelope
                .signatures
                .iter()
                .find(|c| c.algorithm == SignatureAlgorithm::MlDsa65)
                .unwrap();
            assert_eq!(
                blake3::hash(&pq.public_key).to_hex().as_str(),
                "2da14150e14d26b23b3c7878474fda440fee2c21ab8bb1ca1383d58bfb2e2727"
            );
            assert_eq!(
                blake3::hash(&pq.signature).to_hex().as_str(),
                "380b57ebd1529e23983c373afef15fdf275d6feb4ddb48a8bd025ff7b48ffb67"
            );
        }
    }
}
