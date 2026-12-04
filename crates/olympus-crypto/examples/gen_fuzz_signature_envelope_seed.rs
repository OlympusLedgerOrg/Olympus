// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Writes the seed input for `fuzz/fuzz_targets/fuzz_signature_envelope.rs`.
//!
//! `verify_hybrid_with_keys` checks the Ed25519 leg first, and a fuzzer cannot
//! forge an Ed25519 signature, so from an empty corpus no input reaches the
//! SLH-DSA verifier. This seed is a fully valid hybrid envelope (fixed seeds,
//! deterministic signing), so mutations start from a state where the Ed25519
//! leg passes and the SLH-DSA leg is checked.
//!
//! ```text
//! cargo run -p olympus-crypto --example gen_fuzz_signature_envelope_seed \
//!     --features slh-dsa > fuzz/corpus/fuzz_signature_envelope/hybrid-valid.json
//! ```

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{DomainSeparator, SignatureEnvelopeV3, SlhDsaSigningKey};

fn main() {
    let raw = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[0x24; 32],
        &[0x25; 32],
        &[0x26; 32],
    );
    let pq = SlhDsaSigningKey::from_bytes(raw.to_bytes().as_slice()).expect("fixed seeds decode");
    let ed = SigningKey::from_bytes(&[0x42; 32]);
    let envelope = SignatureEnvelopeV3::sign_hybrid_ed25519_slh_dsa_sha2_256s(
        DomainSeparator::new("OLY:FUZZ:SEED:V1").expect("non-empty domain"),
        [0x11; 32],
        &ed,
        &pq,
    )
    .expect("deterministic signing succeeds");
    print!(
        "{}",
        serde_json::to_string(&envelope).expect("envelope serializes")
    );
}
