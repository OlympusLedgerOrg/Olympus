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

/// FIPS 205 context string for the SLH-DSA-SHA2-256s leg of a hybrid envelope.
///
/// The SLH-DSA leg signs the same 32-byte [`signature_envelope_message`] as the
/// Ed25519 leg, under this context, with `slh_sign` (FIPS 205 Algorithm 22,
/// deterministic variant) and `slh_verify` (Algorithm 24). The context keeps an
/// envelope signature from being accepted as a plain SLH-DSA signature over the
/// same bytes in some other protocol. Changing it is a wire-format change.
pub const SLH_DSA_SHA2_256S_CONTEXT: &[u8] = SIGNATURE_ENVELOPE_V3_PREFIX;

/// Encoded SLH-DSA-SHA2-256s public key length (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN: usize = 64;

/// Encoded SLH-DSA-SHA2-256s signature length (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_256S_SIGNATURE_LEN: usize = 29_792;

/// Serialized SLH-DSA-SHA2-256s signing key length: `SK.seed || SK.prf ||
/// PK.seed || PK.root`, 32 bytes each (FIPS 205 Section 9.1).
pub const SLH_DSA_SHA2_256S_SIGNING_KEY_LEN: usize = 128;

/// Algorithm identifiers used in envelope components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    Ed25519,
    #[serde(rename = "slh-dsa-sha2-256s")]
    SlhDsaSha2_256s,
}

impl SignatureAlgorithm {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
        }
    }
}

/// Suite identifiers. A suite defines which component algorithms may appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureSuite {
    Ed25519,
    #[serde(rename = "hybrid-ed25519-slh-dsa-sha2-256s")]
    HybridEd25519SlhDsaSha2_256s,
    /// SLH-DSA only (ADR-0048 step 5): no classical leg. Verify it with
    /// [`SignatureEnvelopeV3::verify_slh_dsa_with_key`].
    #[serde(rename = "slh-dsa-sha2-256s")]
    SlhDsaSha2_256s,
}

impl SignatureSuite {
    /// Stable suite identifier bound into the signed message.
    ///
    /// Changing a spelling here is a wire-format change, exactly like changing
    /// an algorithm's [`SignatureAlgorithm::wire_name`].
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::HybridEd25519SlhDsaSha2_256s => "hybrid-ed25519-slh-dsa-sha2-256s",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
        }
    }

    pub fn descriptor(self) -> SuiteDescriptor {
        match self {
            Self::Ed25519 => SuiteDescriptor {
                suite: self,
                algorithms: vec![SignatureAlgorithm::Ed25519],
                experimental: false,
            },
            Self::HybridEd25519SlhDsaSha2_256s => SuiteDescriptor {
                suite: self,
                algorithms: vec![
                    SignatureAlgorithm::Ed25519,
                    SignatureAlgorithm::SlhDsaSha2_256s,
                ],
                experimental: true,
            },
            Self::SlhDsaSha2_256s => SuiteDescriptor {
                suite: self,
                algorithms: vec![SignatureAlgorithm::SlhDsaSha2_256s],
                experimental: false,
            },
        }
    }
}

/// What [`SignatureEnvelopeV3::verify_slh_dsa_with_key`] returns: an
/// SLH-DSA-only envelope has no Ed25519 key to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSlhDsaEnvelope {
    pub suite: SignatureSuite,
    pub domain_separator: DomainSeparator,
    pub payload_digest: [u8; 32],
}

/// Human/auditor-readable suite metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct SignatureComponent {
    pub algorithm: SignatureAlgorithm,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Versioned signature sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// An SLH-DSA-SHA2-256s signing key, held as its 128-byte FIPS 205 encoding.
///
/// The encoding is the whole secret: persist it like an Ed25519 seed, since a
/// regenerated key cannot re-sign history. The `slh-dsa` crate's types stay
/// private so this API does not move with that crate's versions. Key
/// generation is deliberately not offered here: it needs an RNG, and where
/// that comes from is decided with the key-management change (ADR-0046).
#[cfg(feature = "slh-dsa")]
pub struct SlhDsaSigningKey(slh_dsa::SigningKey<slh_dsa::Sha2_256s>);

#[cfg(feature = "slh-dsa")]
impl SlhDsaSigningKey {
    /// Decode a [`SLH_DSA_SHA2_256S_SIGNING_KEY_LEN`]-byte signing key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlhDsaKeyError> {
        if bytes.len() != SLH_DSA_SHA2_256S_SIGNING_KEY_LEN {
            return Err(SlhDsaKeyError);
        }
        let key = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(bytes)
            .map_err(|_| SlhDsaKeyError)?;
        // The crate checks the length but never recomputes `PK.root` from the
        // seeds, so a key whose root bytes were damaged would decode, sign
        // with a hypertree built from the seeds, and then fail against its
        // own public key. One deterministic sign-and-verify at import turns
        // that into an error here instead of at every later verification.
        let verifying_key: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256s> = key.as_ref();
        let probe = [0u8; 32];
        let signature = key
            .try_sign_with_context(&probe, SLH_DSA_SHA2_256S_CONTEXT, None)
            .map_err(|_| SlhDsaKeyError)?;
        verifying_key
            .try_verify_with_context(&probe, SLH_DSA_SHA2_256S_CONTEXT, &signature)
            .map_err(|_| SlhDsaKeyError)?;
        Ok(Self(key))
    }

    /// Derive a key from its three FIPS 205 seeds (`slh_keygen_internal`).
    ///
    /// Deterministic: the same seeds always give the same key, so a caller
    /// that derives them from persisted secret material gets a persisted key.
    /// The caller owns where the seeds come from and must keep them secret.
    pub fn from_seeds(sk_seed: &[u8; 32], sk_prf: &[u8; 32], pk_seed: &[u8; 32]) -> Self {
        Self(
            slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
                sk_seed, sk_prf, pk_seed,
            ),
        )
    }

    pub(crate) fn sign_hedged(
        &self,
        message: &[u8; 32],
        context: &[u8],
        randomizer: &[u8; 32],
    ) -> Result<Vec<u8>, SlhDsaSigningError> {
        self.0
            .try_sign_with_context(message, context, Some(randomizer))
            .map(|signature| signature.to_vec())
            .map_err(|_| SlhDsaSigningError)
    }

    /// The encoded public key ([`SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN`] bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.0.as_ref().to_vec()
    }
}

#[cfg(feature = "slh-dsa")]
impl std::fmt::Debug for SlhDsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsaSigningKey(..)")
    }
}

/// The bytes are not a valid SLH-DSA-SHA2-256s signing key.
#[cfg(feature = "slh-dsa")]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid SLH-DSA-SHA2-256s signing key")]
pub struct SlhDsaKeyError;

/// SLH-DSA-SHA2-256s signing failed. The only documented failure is a context
/// string over 255 bytes, which the fixed envelope context never is, so this
/// is not expected in practice.
#[cfg(feature = "slh-dsa")]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("SLH-DSA-SHA2-256s signing failed")]
pub struct SlhDsaSigningError;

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

    /// Build a `hybrid-ed25519-slh-dsa-sha2-256s` envelope: both legs sign the
    /// same v3 envelope message, so neither can be stripped or relabelled
    /// alone. Signing is the deterministic FIPS 205 variant (`opt_rand` is
    /// `None`), so the same inputs always give the same bytes.
    #[cfg(feature = "slh-dsa")]
    pub fn sign_hybrid_ed25519_slh_dsa_sha2_256s(
        domain_separator: DomainSeparator,
        payload_digest: [u8; 32],
        ed25519_key: &SigningKey,
        slh_dsa_key: &SlhDsaSigningKey,
    ) -> Result<Self, SlhDsaSigningError> {
        let descriptor = SignatureSuite::HybridEd25519SlhDsaSha2_256s.descriptor();
        let message = signature_envelope_message(
            &domain_separator,
            &payload_digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let pq_signature = slh_dsa_key
            .0
            .try_sign_with_context(&message, SLH_DSA_SHA2_256S_CONTEXT, None)
            .map_err(|_| SlhDsaSigningError)?;
        Ok(Self {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::HybridEd25519SlhDsaSha2_256s,
            domain_separator,
            payload_digest,
            signatures: vec![
                SignatureComponent {
                    algorithm: SignatureAlgorithm::Ed25519,
                    public_key: ed25519_key.verifying_key().to_bytes().to_vec(),
                    signature: ed25519_key.sign(&message).to_bytes().to_vec(),
                },
                SignatureComponent {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    public_key: slh_dsa_key.public_key_bytes(),
                    signature: pq_signature.to_vec(),
                },
            ],
        })
    }

    /// Build an SLH-DSA-only (`slh-dsa-sha2-256s`) envelope. The single leg
    /// signs the v3 envelope message under [`SLH_DSA_SHA2_256S_CONTEXT`] with
    /// the hedged FIPS 205 variant: pass fresh OS randomness as `randomizer`
    /// for every signature (ADR-0048 step 5).
    #[cfg(feature = "slh-dsa")]
    pub fn sign_slh_dsa_sha2_256s(
        domain_separator: DomainSeparator,
        payload_digest: [u8; 32],
        slh_dsa_key: &SlhDsaSigningKey,
        randomizer: &[u8; 32],
    ) -> Result<Self, SlhDsaSigningError> {
        let descriptor = SignatureSuite::SlhDsaSha2_256s.descriptor();
        let message = signature_envelope_message(
            &domain_separator,
            &payload_digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        let signature = slh_dsa_key.sign_hedged(&message, SLH_DSA_SHA2_256S_CONTEXT, randomizer)?;
        Ok(Self {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::SlhDsaSha2_256s,
            domain_separator,
            payload_digest,
            signatures: vec![SignatureComponent {
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                public_key: slh_dsa_key.public_key_bytes(),
                signature,
            }],
        })
    }

    /// Verify an SLH-DSA-only envelope against a public key the caller
    /// resolved from an authenticated key directory. The carried key is
    /// compared with the trusted one before its signature is checked, as for
    /// the hybrid post-quantum leg. Any other suite is rejected with
    /// `UnexpectedSignature`, so a hybrid or classical envelope is never
    /// accepted here. Without the `slh-dsa` feature this fails closed with
    /// `UnsupportedAlgorithm`.
    pub fn verify_slh_dsa_with_key(
        &self,
        trusted_slh_dsa_public_key: &[u8],
    ) -> Result<VerifiedSlhDsaEnvelope, SignatureEnvelopeError> {
        self.validate_shape()?;
        if self.suite != SignatureSuite::SlhDsaSha2_256s {
            let algorithm = self
                .signatures
                .first()
                .map_or(SignatureAlgorithm::Ed25519, |c| c.algorithm);
            return Err(SignatureEnvelopeError::UnexpectedSignature {
                suite: self.suite,
                algorithm,
            });
        }
        let pq = self.component(SignatureAlgorithm::SlhDsaSha2_256s).ok_or(
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::SlhDsaSha2_256s),
        )?;
        #[cfg(feature = "slh-dsa")]
        {
            if pq.public_key.as_slice() != trusted_slh_dsa_public_key {
                return Err(SignatureEnvelopeError::VerificationFailed(
                    SignatureAlgorithm::SlhDsaSha2_256s,
                ));
            }
            let descriptor = self.suite.descriptor();
            let message = signature_envelope_message(
                &self.domain_separator,
                &self.payload_digest,
                descriptor.suite,
                &descriptor.algorithms,
            );
            verify_slh_dsa_component(pq, &message)?;
            Ok(VerifiedSlhDsaEnvelope {
                suite: self.suite,
                domain_separator: self.domain_separator.clone(),
                payload_digest: self.payload_digest,
            })
        }
        #[cfg(not(feature = "slh-dsa"))]
        {
            let _ = (pq, trusted_slh_dsa_public_key);
            Err(SignatureEnvelopeError::UnsupportedAlgorithm(
                SignatureAlgorithm::SlhDsaSha2_256s,
            ))
        }
    }

    /// Verify both legs of a hybrid envelope against public keys the caller
    /// resolved from an authenticated key directory (ADR-0046 key pins).
    ///
    /// This is the only hybrid verification entry point. The envelope carries
    /// its own public keys, which anyone can replace with their own, so a
    /// post-quantum leg checked against the carried key adds no authenticity.
    /// A carried key that is not the trusted one is reported as that leg's
    /// `VerificationFailed`. The order differs by leg: the Ed25519 signature
    /// is first checked against the carried key (it must be internally valid),
    /// and only then is that key compared with the trusted one. For the
    /// SLH-DSA leg the key is compared first, so a non-pinned key is rejected
    /// before its signature is checked. Without the
    /// `slh-dsa` feature this fails closed with `UnsupportedAlgorithm`.
    pub fn verify_hybrid_with_keys(
        &self,
        trusted_ed25519_public_key: &[u8; 32],
        trusted_slh_dsa_public_key: &[u8],
    ) -> Result<VerifiedEnvelope, SignatureEnvelopeError> {
        #[cfg_attr(not(feature = "slh-dsa"), allow(unused_mut))]
        let mut verified = self.verify_classical()?;
        if &verified.ed25519_public_key != trusted_ed25519_public_key {
            return Err(SignatureEnvelopeError::VerificationFailed(
                SignatureAlgorithm::Ed25519,
            ));
        }
        let pq = self.component(SignatureAlgorithm::SlhDsaSha2_256s).ok_or(
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::SlhDsaSha2_256s),
        )?;
        #[cfg(feature = "slh-dsa")]
        {
            if pq.public_key.as_slice() != trusted_slh_dsa_public_key {
                return Err(SignatureEnvelopeError::VerificationFailed(
                    SignatureAlgorithm::SlhDsaSha2_256s,
                ));
            }
            let descriptor = self.suite.descriptor();
            let message = signature_envelope_message(
                &self.domain_separator,
                &self.payload_digest,
                descriptor.suite,
                &descriptor.algorithms,
            );
            verify_slh_dsa_component(pq, &message)?;
            verified
                .verified_algorithms
                .push(SignatureAlgorithm::SlhDsaSha2_256s);
            verified.verified_algorithms.sort();
            Ok(verified)
        }
        #[cfg(not(feature = "slh-dsa"))]
        {
            let _ = (pq, trusted_slh_dsa_public_key, verified);
            Err(SignatureEnvelopeError::UnsupportedAlgorithm(
                SignatureAlgorithm::SlhDsaSha2_256s,
            ))
        }
    }

    /// Verify the classical Ed25519 leg only. For a hybrid envelope this is an
    /// explicit downgrade by the *caller*; it is safe against relabelling
    /// because the suite is inside the signed message (v3), but it does not
    /// verify the post-quantum leg. Use [`Self::verify_hybrid_with_keys`] for
    /// that.
    pub fn verify_classical(&self) -> Result<VerifiedEnvelope, SignatureEnvelopeError> {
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

        Ok(VerifiedEnvelope {
            suite: self.suite,
            domain_separator: self.domain_separator.clone(),
            payload_digest: self.payload_digest,
            verified_algorithms: vec![SignatureAlgorithm::Ed25519],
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

/// `slh_verify(pk, message, SLH_DSA_SHA2_256S_CONTEXT, sigma)` for one
/// component. Length errors are reported as malformed; a signature of the
/// right length that does not verify is a failed verification.
#[cfg(feature = "slh-dsa")]
fn verify_slh_dsa_component(
    component: &SignatureComponent,
    message: &[u8; 32],
) -> Result<(), SignatureEnvelopeError> {
    use slh_dsa::{Sha2_256s, Signature as SlhSignature, VerifyingKey};

    let failed = SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s);
    if component.public_key.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN {
        return Err(SignatureEnvelopeError::MalformedPublicKey {
            algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
            expected: SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            actual: component.public_key.len(),
        });
    }
    if component.signature.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN {
        return Err(SignatureEnvelopeError::MalformedSignature {
            algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
            expected: SLH_DSA_SHA2_256S_SIGNATURE_LEN,
            actual: component.signature.len(),
        });
    }
    let verifying_key = VerifyingKey::<Sha2_256s>::try_from(component.public_key.as_slice())
        .map_err(|_| SignatureEnvelopeError::MalformedPublicKey {
            algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
            expected: SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            actual: component.public_key.len(),
        })?;
    let signature = SlhSignature::<Sha2_256s>::try_from(component.signature.as_slice())
        .map_err(|_| failed.clone())?;
    verifying_key
        .try_verify_with_context(message, SLH_DSA_SHA2_256S_CONTEXT, &signature)
        .map_err(|_| failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> DomainSeparator {
        DomainSeparator::new("OLY:TEST:SIGNATURE-ENVELOPE").unwrap()
    }

    /// Build an honestly-signed hybrid-shaped envelope for policy tests. The PQ
    /// component is opaque filler so these tests run without the `slh-dsa`
    /// feature; the Ed25519 leg is real and signs the hybrid message (suite +
    /// both algorithms), which is what makes the shape tests meaningful.
    fn signed_hybrid_fixture(sk: &SigningKey, digest: [u8; 32]) -> SignatureEnvelopeV3 {
        let descriptor = SignatureSuite::HybridEd25519SlhDsaSha2_256s.descriptor();
        let message = signature_envelope_message(
            &domain(),
            &digest,
            descriptor.suite,
            &descriptor.algorithms,
        );
        SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::HybridEd25519SlhDsaSha2_256s,
            domain_separator: domain(),
            payload_digest: digest,
            signatures: vec![
                SignatureComponent {
                    algorithm: SignatureAlgorithm::Ed25519,
                    public_key: sk.verifying_key().to_bytes().to_vec(),
                    signature: sk.sign(&message).to_bytes().to_vec(),
                },
                SignatureComponent {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    public_key: vec![0x22; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
                    signature: vec![0x33; SLH_DSA_SHA2_256S_SIGNATURE_LEN],
                },
            ],
        }
    }

    #[test]
    fn unknown_fields_are_rejected_on_envelope_surfaces() {
        // Audit L6: envelope, component and suite descriptor are
        // deny_unknown_fields; the unmutated JSON is the positive control.
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(
            serde_json::from_value::<SignatureEnvelopeV3>(json.clone()).unwrap(),
            envelope
        );
        for mutate in [
            |j: &mut serde_json::Value| j["extra"] = serde_json::json!(1),
            |j: &mut serde_json::Value| j["signatures"][0]["extra"] = serde_json::json!(1),
        ] {
            let mut bad = json.clone();
            mutate(&mut bad);
            let err = serde_json::from_value::<SignatureEnvelopeV3>(bad).unwrap_err();
            assert!(err.to_string().contains("unknown field `extra`"), "{err}");
        }
        let mut descriptor = serde_json::to_value(SignatureSuite::Ed25519.descriptor()).unwrap();
        assert!(serde_json::from_value::<SuiteDescriptor>(descriptor.clone()).is_ok());
        descriptor["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SuiteDescriptor>(descriptor)
            .unwrap_err()
            .to_string()
            .contains("unknown field `extra`"));
    }

    #[test]
    fn ed25519_envelope_roundtrips() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let digest = [0x11; 32];
        let envelope = SignatureEnvelopeV3::sign_ed25519(domain(), digest, &sk);

        let verified = envelope.verify_classical().unwrap();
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
            envelope.verify_classical().unwrap_err(),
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
        assert!(envelope.verify_classical().is_ok());

        envelope.suite = SignatureSuite::Ed25519;
        envelope
            .signatures
            .retain(|c| c.algorithm == SignatureAlgorithm::Ed25519);

        assert_eq!(
            envelope.verify_classical().unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }

    #[test]
    fn adding_a_leg_after_signing_breaks_the_signature() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
        envelope.signatures.push(SignatureComponent {
            algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
            public_key: vec![0x22; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
            signature: vec![0x33; SLH_DSA_SHA2_256S_SIGNATURE_LEN],
        });

        assert_eq!(
            envelope.verify_classical().unwrap_err(),
            SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
        );
    }

    #[cfg(not(feature = "slh-dsa"))]
    #[test]
    fn hybrid_suite_cannot_be_hybrid_verified_without_the_slh_dsa_feature() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let envelope = signed_hybrid_fixture(&sk, [0x11; 32]);

        // Why: no SLH-DSA verifier is compiled in, so the build fails closed
        // instead of skipping the post-quantum leg.
        assert_eq!(
            envelope
                .verify_hybrid_with_keys(&sk.verifying_key().to_bytes(), &[0x22; 64])
                .unwrap_err(),
            SignatureEnvelopeError::UnsupportedAlgorithm(SignatureAlgorithm::SlhDsaSha2_256s)
        );
    }

    #[test]
    fn duplicate_components_are_rejected() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures.push(envelope.signatures[0].clone());

        assert_eq!(
            envelope.verify_classical().unwrap_err(),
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
            SignatureSuite::HybridEd25519SlhDsaSha2_256s,
            &SignatureSuite::HybridEd25519SlhDsaSha2_256s
                .descriptor()
                .algorithms,
        );
        assert_ne!(classical, hybrid, "suite must be inside the digest");

        // Same suite, different advertised leg set: also a different digest.
        let doctored = signature_envelope_message(
            &domain(),
            &digest,
            SignatureSuite::HybridEd25519SlhDsaSha2_256s,
            &[SignatureAlgorithm::Ed25519],
        );
        assert_ne!(hybrid, doctored, "algorithm list must be inside the digest");
    }

    #[test]
    fn algorithm_wire_names_and_suite_descriptors_are_pinned() {
        assert_eq!(SignatureAlgorithm::Ed25519.wire_name(), "ed25519");
        assert_eq!(
            SignatureAlgorithm::SlhDsaSha2_256s.wire_name(),
            "slh-dsa-sha2-256s"
        );
        assert_eq!(SignatureSuite::Ed25519.wire_name(), "ed25519");
        assert_eq!(
            SignatureSuite::HybridEd25519SlhDsaSha2_256s.wire_name(),
            "hybrid-ed25519-slh-dsa-sha2-256s"
        );

        let classical = SignatureSuite::Ed25519.descriptor();
        assert_eq!(classical.suite, SignatureSuite::Ed25519);
        assert_eq!(classical.algorithms, vec![SignatureAlgorithm::Ed25519]);
        assert!(!classical.experimental);

        let hybrid = SignatureSuite::HybridEd25519SlhDsaSha2_256s.descriptor();
        assert_eq!(hybrid.suite, SignatureSuite::HybridEd25519SlhDsaSha2_256s);
        assert_eq!(
            hybrid.algorithms,
            vec![
                SignatureAlgorithm::Ed25519,
                SignatureAlgorithm::SlhDsaSha2_256s
            ]
        );
        assert!(hybrid.experimental);

        assert_eq!(
            SignatureSuite::SlhDsaSha2_256s.wire_name(),
            "slh-dsa-sha2-256s"
        );
        let pq_only = SignatureSuite::SlhDsaSha2_256s.descriptor();
        assert_eq!(pq_only.suite, SignatureSuite::SlhDsaSha2_256s);
        assert_eq!(
            pq_only.algorithms,
            vec![SignatureAlgorithm::SlhDsaSha2_256s]
        );
        assert!(!pq_only.experimental);
        assert_eq!(
            serde_json::to_value(SignatureSuite::SlhDsaSha2_256s).unwrap(),
            serde_json::json!("slh-dsa-sha2-256s")
        );
    }

    /// An SLH-DSA-only envelope has no Ed25519 leg, so the classical entry
    /// point reports it missing rather than accepting the envelope.
    #[test]
    fn a_pq_only_envelope_is_never_classically_verified() {
        let envelope = SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::SlhDsaSha2_256s,
            domain_separator: domain(),
            payload_digest: [0x11; 32],
            signatures: vec![SignatureComponent {
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                public_key: vec![0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
                signature: vec![0; SLH_DSA_SHA2_256S_SIGNATURE_LEN],
            }],
        };
        assert_eq!(
            envelope.verify_classical(),
            Err(SignatureEnvelopeError::MissingSignature(
                SignatureAlgorithm::Ed25519
            ))
        );
        assert_eq!(
            envelope.verify_hybrid_with_keys(&[0; 32], &[0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
            Err(SignatureEnvelopeError::MissingSignature(
                SignatureAlgorithm::Ed25519
            ))
        );
        let mut with_ed = envelope.clone();
        with_ed.signatures.push(SignatureComponent {
            algorithm: SignatureAlgorithm::Ed25519,
            public_key: vec![0; 32],
            signature: vec![0; 64],
        });
        assert_eq!(
            with_ed.verify_slh_dsa_with_key(&[0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
            Err(SignatureEnvelopeError::UnexpectedSignature {
                suite: SignatureSuite::SlhDsaSha2_256s,
                algorithm: SignatureAlgorithm::Ed25519,
            })
        );
    }

    #[cfg(not(feature = "slh-dsa"))]
    #[test]
    fn pq_only_suite_fails_closed_without_the_slh_dsa_feature() {
        let envelope = SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: SignatureSuite::SlhDsaSha2_256s,
            domain_separator: domain(),
            payload_digest: [0x11; 32],
            signatures: vec![SignatureComponent {
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                public_key: vec![0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
                signature: vec![0; SLH_DSA_SHA2_256S_SIGNATURE_LEN],
            }],
        };
        assert_eq!(
            envelope.verify_slh_dsa_with_key(&[0; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
            Err(SignatureEnvelopeError::UnsupportedAlgorithm(
                SignatureAlgorithm::SlhDsaSha2_256s
            ))
        );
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
            envelope.verify_classical().unwrap_err(),
            SignatureEnvelopeError::UnsupportedSchema("olympus-signature-envelope/v2".to_owned())
        );

        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures.clear();
        assert_eq!(
            envelope.verify_classical().unwrap_err(),
            SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::Ed25519)
        );

        let mut envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
        envelope.signatures[0].algorithm = SignatureAlgorithm::SlhDsaSha2_256s;
        assert_eq!(
            envelope.verify_classical().unwrap_err(),
            SignatureEnvelopeError::UnexpectedSignature {
                suite: SignatureSuite::Ed25519,
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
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
    #[cfg(feature = "slh-dsa")]
    mod slh_dsa_sha2_256s {
        use super::*;

        const ED_SEED: [u8; 32] = [0x42; 32];

        /// Build a signing key from fixed seeds through the crate's KAT entry
        /// point, then round-trip it through the public encoding that
        /// `SlhDsaSigningKey::from_bytes` accepts.
        fn pq_key(seed: u8) -> SlhDsaSigningKey {
            let raw = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
                &[seed; 32],
                &[seed.wrapping_add(1); 32],
                &[seed.wrapping_add(2); 32],
            );
            SlhDsaSigningKey::from_bytes(raw.to_bytes().as_slice()).unwrap()
        }

        /// `from_seeds` is the same FIPS 205 key generation as the encoded
        /// round trip: the public key and a hedged signature both match.
        #[test]
        fn from_seeds_matches_the_encoded_key() {
            let encoded = pq_key(0x24);
            let seeded = SlhDsaSigningKey::from_seeds(&[0x24; 32], &[0x25; 32], &[0x26; 32]);
            assert_eq!(seeded.public_key_bytes(), encoded.public_key_bytes());
            let message = [9; 32];
            assert_eq!(
                seeded.sign_hedged(&message, b"ctx", &[1; 32]).unwrap(),
                encoded.sign_hedged(&message, b"ctx", &[1; 32]).unwrap()
            );
            let other = SlhDsaSigningKey::from_seeds(&[0x24; 32], &[0x25; 32], &[0x27; 32]);
            assert_ne!(other.public_key_bytes(), encoded.public_key_bytes());
        }

        fn keys() -> (SigningKey, SlhDsaSigningKey) {
            (SigningKey::from_bytes(&ED_SEED), pq_key(0x24))
        }

        fn hybrid(digest: [u8; 32]) -> SignatureEnvelopeV3 {
            let (ed, pq) = keys();
            SignatureEnvelopeV3::sign_hybrid_ed25519_slh_dsa_sha2_256s(domain(), digest, &ed, &pq)
                .unwrap()
        }

        fn pq_component(envelope: &mut SignatureEnvelopeV3) -> &mut SignatureComponent {
            envelope
                .signatures
                .iter_mut()
                .find(|c| c.algorithm == SignatureAlgorithm::SlhDsaSha2_256s)
                .unwrap()
        }

        fn hybrid_message(digest: [u8; 32]) -> [u8; 32] {
            let d = SignatureSuite::HybridEd25519SlhDsaSha2_256s.descriptor();
            signature_envelope_message(&domain(), &digest, d.suite, &d.algorithms)
        }

        fn trusted() -> ([u8; 32], Vec<u8>) {
            let (ed, pq) = keys();
            (ed.verifying_key().to_bytes(), pq.public_key_bytes())
        }

        #[test]
        fn hybrid_envelope_verifies_both_legs_against_pinned_keys() {
            let envelope = hybrid([0x11; 32]);
            let (ed, pq) = trusted();

            let verified = envelope.verify_hybrid_with_keys(&ed, &pq).unwrap();
            assert_eq!(
                verified.verified_algorithms,
                vec![
                    SignatureAlgorithm::Ed25519,
                    SignatureAlgorithm::SlhDsaSha2_256s
                ]
            );
            assert_eq!(pq.len(), SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN);
            assert_eq!(
                pq_component(&mut envelope.clone()).signature.len(),
                SLH_DSA_SHA2_256S_SIGNATURE_LEN
            );
        }

        #[test]
        fn flipping_one_pq_signature_byte_fails_only_the_pq_leg() {
            let mut envelope = hybrid([0x11; 32]);
            let (ed, pq) = trusted();
            pq_component(&mut envelope).signature[100] ^= 0x01;

            // Why: the SLH-DSA leg no longer verifies over the envelope message.
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &pq).unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
            );
            // The Ed25519 leg is untouched, so an explicit classical downgrade
            // still passes: exactly the caller-chosen downgrade it names.
            assert!(envelope.verify_classical().is_ok());
        }

        #[test]
        fn a_substituted_pq_key_is_rejected_by_the_pin() {
            // An attacker who cannot forge Ed25519 can still re-sign the PQ leg
            // with their own SLH-DSA key over the same public message. The
            // forgery is internally valid; only the pin rejects it.
            let mut envelope = hybrid([0x11; 32]);
            let (ed, pq) = trusted();
            let attacker = pq_key(0x99);
            let forged = attacker
                .0
                .try_sign_with_context(&hybrid_message([0x11; 32]), SLH_DSA_SHA2_256S_CONTEXT, None)
                .unwrap();
            let leg = pq_component(&mut envelope);
            leg.public_key = attacker.public_key_bytes();
            leg.signature = forged.to_vec();

            // Why: the carried PQ key is not the trusted one.
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &pq).unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
            );
            // Pinned to the attacker's key, the same envelope does verify,
            // which shows the rejection above came from the pin and not from
            // a malformed forgery.
            assert!(envelope
                .verify_hybrid_with_keys(&ed, &attacker.public_key_bytes())
                .is_ok());
        }

        #[test]
        fn an_untrusted_ed25519_key_fails_the_pin() {
            let envelope = hybrid([0x11; 32]);
            let (_, pq) = trusted();
            let other = SigningKey::from_bytes(&[0x43; 32]);
            assert_eq!(
                envelope
                    .verify_hybrid_with_keys(&other.verifying_key().to_bytes(), &pq)
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::Ed25519)
            );
        }

        #[test]
        fn pq_leg_is_bound_to_the_envelope_message() {
            // A valid SLH-DSA signature by the right key, but over a different
            // payload's envelope message, must not verify here.
            let (_, pq) = keys();
            let mut envelope = hybrid([0x11; 32]);
            let (ed, pq_pub) = trusted();
            let elsewhere = pq
                .0
                .try_sign_with_context(&hybrid_message([0x12; 32]), SLH_DSA_SHA2_256S_CONTEXT, None)
                .unwrap();
            pq_component(&mut envelope).signature = elsewhere.to_vec();
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &pq_pub).unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
            );
        }

        #[test]
        fn pq_leg_is_bound_to_the_fips_205_context() {
            // Same key, same message, empty context: must not verify under the
            // envelope context.
            let (_, pq) = keys();
            let mut envelope = hybrid([0x11; 32]);
            let (ed, pq_pub) = trusted();
            let no_context =
                pq.0.try_sign_with_context(&hybrid_message([0x11; 32]), &[], None)
                    .unwrap();
            pq_component(&mut envelope).signature = no_context.to_vec();
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &pq_pub).unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
            );
        }

        #[test]
        fn stripping_the_pq_leg_is_reported_by_shape_validation() {
            let mut envelope = hybrid([0x11; 32]);
            let (ed, pq) = trusted();
            envelope
                .signatures
                .retain(|c| c.algorithm == SignatureAlgorithm::Ed25519);
            // Why: the hybrid suite requires both components, so the strip is
            // caught before any key or signature is looked at.
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &pq).unwrap_err(),
                SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::SlhDsaSha2_256s)
            );
        }

        #[test]
        fn a_classical_suite_envelope_is_not_accepted_as_hybrid() {
            let sk = SigningKey::from_bytes(&ED_SEED);
            let envelope = SignatureEnvelopeV3::sign_ed25519(domain(), [0x11; 32], &sk);
            let (_, pq) = keys();
            assert_eq!(
                envelope
                    .verify_hybrid_with_keys(&sk.verifying_key().to_bytes(), &pq.public_key_bytes())
                    .unwrap_err(),
                SignatureEnvelopeError::MissingSignature(SignatureAlgorithm::SlhDsaSha2_256s)
            );
        }

        #[test]
        fn wrong_lengths_are_malformed_not_failed() {
            let (ed, pq) = trusted();

            let mut long_sig = hybrid([0x11; 32]);
            pq_component(&mut long_sig).signature.push(0);
            assert_eq!(
                long_sig.verify_hybrid_with_keys(&ed, &pq).unwrap_err(),
                SignatureEnvelopeError::MalformedSignature {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    expected: SLH_DSA_SHA2_256S_SIGNATURE_LEN,
                    actual: SLH_DSA_SHA2_256S_SIGNATURE_LEN + 1,
                }
            );

            let mut short_sig = hybrid([0x11; 32]);
            pq_component(&mut short_sig).signature.pop();
            assert_eq!(
                short_sig.verify_hybrid_with_keys(&ed, &pq).unwrap_err(),
                SignatureEnvelopeError::MalformedSignature {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    expected: SLH_DSA_SHA2_256S_SIGNATURE_LEN,
                    actual: SLH_DSA_SHA2_256S_SIGNATURE_LEN - 1,
                }
            );
        }

        #[test]
        fn a_short_carried_key_that_matches_the_pin_is_malformed() {
            // The pin passes (carried key equals the trusted bytes), so the
            // length check on the key itself is what rejects it.
            let mut envelope = hybrid([0x11; 32]);
            let (ed, _) = trusted();
            let mut short = pq_key(0x24).public_key_bytes();
            short.pop();
            pq_component(&mut envelope).public_key = short.clone();
            assert_eq!(
                envelope.verify_hybrid_with_keys(&ed, &short).unwrap_err(),
                SignatureEnvelopeError::MalformedPublicKey {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    expected: SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                    actual: SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN - 1,
                }
            );
        }

        #[test]
        fn filler_pq_leg_is_rejected_not_skipped() {
            // The shape-only policy fixture carries opaque filler. Pinned to
            // that filler key, it must still fail verification rather than be
            // skipped.
            let sk = SigningKey::from_bytes(&ED_SEED);
            let envelope = signed_hybrid_fixture(&sk, [0x11; 32]);
            assert_eq!(
                envelope
                    .verify_hybrid_with_keys(
                        &sk.verifying_key().to_bytes(),
                        &[0x22; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]
                    )
                    .unwrap_err(),
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s)
            );
        }

        #[test]
        fn signing_key_decoding_rejects_wrong_lengths() {
            // Each wrong length is rejected for the length itself: a
            // correctly sized key would decode, as `pq_key` shows.
            for bad in [&[0u8; 127][..], &[0u8; 129][..], &[][..]] {
                assert_eq!(
                    SlhDsaSigningKey::from_bytes(bad).unwrap_err(),
                    SlhDsaKeyError,
                    "length {} must be rejected as a malformed key",
                    bad.len()
                );
            }
        }

        #[test]
        fn signing_key_import_rejects_an_inconsistent_public_root() {
            let raw = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
                &[0x24; 32],
                &[0x25; 32],
                &[0x26; 32],
            )
            .to_bytes();
            // Positive control: the unmodified encoding imports.
            assert!(SlhDsaSigningKey::from_bytes(raw.as_slice()).is_ok());
            // Why: the last 32 bytes are PK.root. Flipping one leaves the
            // length valid, so only the import-time self-test can reject it.
            let mut damaged = raw.as_slice().to_vec();
            *damaged.last_mut().unwrap() ^= 1;
            assert_eq!(
                SlhDsaSigningKey::from_bytes(&damaged).unwrap_err(),
                SlhDsaKeyError,
                "a key whose PK.root disagrees with its seeds must not import"
            );
        }

        #[test]
        fn signing_key_debug_never_prints_the_key() {
            let key = pq_key(0x24);
            assert_eq!(format!("{key:?}"), "SlhDsaSigningKey(..)");
        }

        #[test]
        fn deterministic_hybrid_output_is_pinned() {
            // Regression pin, NOT an independent known-answer test: these are
            // this implementation's own outputs for fixed seeds. They stop an
            // slh-dsa upgrade, a context change or a message change from
            // altering the produced bytes without a deliberate wire-format
            // decision. The NIST known-answer tests for key generation and
            // signing are in `tests/slh_dsa_acvp_kats.rs` (ADR-0046, "Vector
            // pins").
            let envelope = hybrid([0x11; 32]);
            let pq = envelope
                .signatures
                .iter()
                .find(|c| c.algorithm == SignatureAlgorithm::SlhDsaSha2_256s)
                .unwrap();
            assert_eq!(
                blake3::hash(&pq.public_key).to_hex().as_str(),
                "4b731a8ee4598c4b0f15e95eb36617af68f1853b4229315b6fad18cf28a8e518"
            );
            assert_eq!(
                blake3::hash(&pq.signature).to_hex().as_str(),
                "0d4609189e3a34c103d7a5043eb4632cb2b07ca6b8e22d7df05ea4ce75daeaf7"
            );
        }

        fn pq_only(digest: [u8; 32], randomizer: [u8; 32]) -> SignatureEnvelopeV3 {
            SignatureEnvelopeV3::sign_slh_dsa_sha2_256s(
                domain(),
                digest,
                &pq_key(0x24),
                &randomizer,
            )
            .unwrap()
        }

        #[test]
        fn pq_only_envelope_verifies_against_the_pinned_key() {
            let envelope = pq_only([0x11; 32], [0x5a; 32]);
            assert_eq!(envelope.suite, SignatureSuite::SlhDsaSha2_256s);
            assert_eq!(envelope.signatures.len(), 1);
            let (_, pq) = trusted();
            assert_eq!(
                envelope.verify_slh_dsa_with_key(&pq).unwrap(),
                VerifiedSlhDsaEnvelope {
                    suite: SignatureSuite::SlhDsaSha2_256s,
                    domain_separator: domain(),
                    payload_digest: [0x11; 32],
                }
            );
            // The signed bytes are the v3 message for this suite, under the
            // envelope context.
            let d = SignatureSuite::SlhDsaSha2_256s.descriptor();
            let message =
                signature_envelope_message(&domain(), &[0x11; 32], d.suite, &d.algorithms);
            verify_slh_dsa_component(&envelope.signatures[0], &message).unwrap();
            assert_ne!(message, hybrid_message([0x11; 32]));
        }

        #[test]
        fn pq_only_signing_is_hedged() {
            let a = pq_only([0x11; 32], [0x5a; 32]);
            let b = pq_only([0x11; 32], [0x5b; 32]);
            assert_ne!(a.signatures[0].signature, b.signatures[0].signature);
            assert_eq!(a, pq_only([0x11; 32], [0x5a; 32]));
            let (_, pq) = trusted();
            b.verify_slh_dsa_with_key(&pq).unwrap();
        }

        #[test]
        fn pq_only_envelope_rejects_each_tampered_field() {
            let (_, pq) = trusted();
            let failed =
                SignatureEnvelopeError::VerificationFailed(SignatureAlgorithm::SlhDsaSha2_256s);
            let envelope = pq_only([0x11; 32], [0x5a; 32]);

            let other_key = pq_key(0x30).public_key_bytes();
            assert_eq!(
                envelope.verify_slh_dsa_with_key(&other_key),
                Err(failed.clone()),
                "a key that is not the pin"
            );
            let mut swapped = envelope.clone();
            swapped.signatures[0].public_key = other_key.clone();
            assert_eq!(
                swapped.verify_slh_dsa_with_key(&pq),
                Err(failed.clone()),
                "a carried key that is not the pin"
            );
            let mut digest = envelope.clone();
            digest.payload_digest[0] ^= 1;
            assert_eq!(digest.verify_slh_dsa_with_key(&pq), Err(failed.clone()));
            let mut dom = envelope.clone();
            dom.domain_separator = DomainSeparator::new("OLY:OTHER").unwrap();
            assert_eq!(dom.verify_slh_dsa_with_key(&pq), Err(failed.clone()));
            let mut sig = envelope.clone();
            sig.signatures[0].signature[100] ^= 1;
            assert_eq!(sig.verify_slh_dsa_with_key(&pq), Err(failed));
            let mut short = envelope.clone();
            short.signatures[0].signature.pop();
            assert_eq!(
                short.verify_slh_dsa_with_key(&pq),
                Err(SignatureEnvelopeError::MalformedSignature {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    expected: SLH_DSA_SHA2_256S_SIGNATURE_LEN,
                    actual: SLH_DSA_SHA2_256S_SIGNATURE_LEN - 1,
                })
            );
            let mut stripped = envelope.clone();
            stripped.signatures.clear();
            assert_eq!(
                stripped.verify_slh_dsa_with_key(&pq),
                Err(SignatureEnvelopeError::MissingSignature(
                    SignatureAlgorithm::SlhDsaSha2_256s
                ))
            );
        }

        /// Relabelling either way breaks the signature: the suite and its
        /// algorithm list are inside the signed message.
        #[test]
        fn suites_cannot_be_relabelled_into_or_out_of_pq_only() {
            let (ed, pq) = trusted();
            let mut relabelled = pq_only([0x11; 32], [0x5a; 32]);
            relabelled.suite = SignatureSuite::HybridEd25519SlhDsaSha2_256s;
            assert_eq!(
                relabelled.verify_hybrid_with_keys(&ed, &pq),
                Err(SignatureEnvelopeError::MissingSignature(
                    SignatureAlgorithm::Ed25519
                ))
            );

            let mut hybrid_as_pq = hybrid([0x11; 32]);
            assert_eq!(
                hybrid_as_pq.verify_slh_dsa_with_key(&pq),
                Err(SignatureEnvelopeError::UnexpectedSignature {
                    suite: SignatureSuite::HybridEd25519SlhDsaSha2_256s,
                    algorithm: SignatureAlgorithm::Ed25519,
                })
            );
            hybrid_as_pq.suite = SignatureSuite::SlhDsaSha2_256s;
            hybrid_as_pq
                .signatures
                .retain(|c| c.algorithm == SignatureAlgorithm::SlhDsaSha2_256s);
            assert_eq!(
                hybrid_as_pq.verify_slh_dsa_with_key(&pq),
                Err(SignatureEnvelopeError::VerificationFailed(
                    SignatureAlgorithm::SlhDsaSha2_256s
                ))
            );
        }
    }
}
