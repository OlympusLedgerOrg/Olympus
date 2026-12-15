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
//! cargo run -p olympus-crypto --example gen_fuzz_signature_envelope_seed \
//!     --features slh-dsa -- --pq-only > fuzz/corpus/fuzz_signature_envelope/pq-only-valid.json
//! ```
//!
//! `--pq-only` writes a valid `slh-dsa-sha2-256s` envelope instead, signed
//! with the fixed randomizer `0x5a` repeated, so `verify_slh_dsa_with_key`
//! starts from an input that verifies. `--pq-only-vector` writes the same
//! envelope as the `pq_only` entry of
//! `verifiers/test_vectors/slh_dsa_sha2_256s_vectors.json`, in hex, with the
//! signed message and context.

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{
    signature_envelope_message, DomainSeparator, SignatureEnvelopeV3, SlhDsaSigningKey,
    SLH_DSA_SHA2_256S_CONTEXT,
};

fn main() {
    let mode = std::env::args().nth(1);
    let raw = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[0x24; 32],
        &[0x25; 32],
        &[0x26; 32],
    );
    let pq = SlhDsaSigningKey::from_bytes(raw.to_bytes().as_slice()).expect("fixed seeds decode");
    let domain = DomainSeparator::new("OLY:FUZZ:SEED:V1").expect("non-empty domain");
    match mode.as_deref() {
        Some("--pq-only") => {
            let envelope = pq_only(domain, &pq);
            print!(
                "{}",
                serde_json::to_string(&envelope).expect("envelope serializes")
            );
            return;
        }
        Some("--pq-only-vector") => {
            print!("{}", pq_only_vector(&pq_only(domain, &pq)));
            return;
        }
        Some(other) => panic!("unknown argument {other}"),
        None => (),
    }
    let ed = SigningKey::from_bytes(&[0x42; 32]);
    let envelope =
        SignatureEnvelopeV3::sign_hybrid_ed25519_slh_dsa_sha2_256s(domain, [0x11; 32], &ed, &pq)
            .expect("deterministic signing succeeds");
    print!(
        "{}",
        serde_json::to_string(&envelope).expect("envelope serializes")
    );
}

fn pq_only(domain: DomainSeparator, pq: &SlhDsaSigningKey) -> SignatureEnvelopeV3 {
    SignatureEnvelopeV3::sign_slh_dsa_sha2_256s(domain, [0x11; 32], pq, &[0x5a; 32])
        .expect("hedged signing succeeds")
}

fn pq_only_vector(envelope: &SignatureEnvelopeV3) -> String {
    let descriptor = envelope.suite.descriptor();
    let message = signature_envelope_message(
        &envelope.domain_separator,
        &envelope.payload_digest,
        descriptor.suite,
        &descriptor.algorithms,
    );
    let leg = &envelope.signatures[0];
    let vector = serde_json::json!({
        "source": "fuzz/corpus/fuzz_signature_envelope/pq-only-valid.json",
        "context": hex::encode(SLH_DSA_SHA2_256S_CONTEXT),
        "message": hex::encode(message),
        "envelope": {
            "schema": envelope.schema,
            "suite": envelope.suite.wire_name(),
            "domain_separator": envelope.domain_separator.as_str(),
            "payload_digest": hex::encode(envelope.payload_digest),
            "signatures": [{
                "algorithm": leg.algorithm.wire_name(),
                "public_key": hex::encode(&leg.public_key),
                "signature": hex::encode(&leg.signature),
            }],
        },
    });
    serde_json::to_string_pretty(&vector).expect("vector serializes")
}
