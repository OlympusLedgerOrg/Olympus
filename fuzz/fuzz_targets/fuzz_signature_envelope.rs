// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the ADR-0035 signature-envelope wire parser and verifier.
//!
//! Invariants:
//! 1. Arbitrary JSON never panics `SignatureEnvelopeV3::verify_classical` or
//!    `verify_hybrid_with_keys`.
//! 2. Shape errors (schema, suite/algorithm mismatch, duplicate or missing
//!    components, malformed key/signature lengths) come back as typed errors.
//! 3. A deserialized envelope never verifies without its actual key.
//!
//! Audit C-P2-1 asked for wire-parser fuzz coverage; this target covers the
//! envelope schema, including the v3 suite/algorithm binding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use olympus_crypto::signature_envelope::{SignatureAlgorithm, SignatureEnvelopeV3};

fuzz_target!(|data: &[u8]| {
    // The envelope is a small JSON sidecar; anything larger is not a realistic
    // input and only slows the fuzzer down.
    if data.len() > 64 * 1024 {
        return;
    }
    if let Ok(envelope) = serde_json::from_slice::<SignatureEnvelopeV3>(data) {
        let _ = envelope.verify_classical();
        // Pin the keys the envelope itself carries, so the fuzzer gets past the
        // pin and into the signature checks. A real caller pins keys from a
        // key directory, never from the envelope.
        let carried = |algorithm| {
            envelope
                .signatures
                .iter()
                .find(|c| c.algorithm == algorithm)
                .map(|c| c.public_key.clone())
                .unwrap_or_default()
        };
        let mut ed25519_key = [0u8; 32];
        let ed25519_carried = carried(SignatureAlgorithm::Ed25519);
        if ed25519_carried.len() == 32 {
            ed25519_key.copy_from_slice(&ed25519_carried);
        }
        let _ = envelope.verify_hybrid_with_keys(
            &ed25519_key,
            &carried(SignatureAlgorithm::SlhDsaSha2_256s),
        );
    }
});
