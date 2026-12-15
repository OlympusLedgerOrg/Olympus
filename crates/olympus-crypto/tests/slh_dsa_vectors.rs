// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "slh-dsa")]

use olympus_crypto::signature_envelope::{
    signature_envelope_message, SignatureAlgorithm, SignatureEnvelopeError, SignatureEnvelopeV3,
    SignatureSuite, SLH_DSA_SHA2_256S_CONTEXT,
};
use serde_json::Value;
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/slh_dsa_sha2_256s_vectors.json"
    ))
    .unwrap()
}

fn decode(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn nist_pure_signature_with_context_verifies() {
    let vectors = vectors();
    let case = &vectors["nist"];
    let key = VerifyingKey::<Sha2_256s>::try_from(decode(&case["public_key"]).as_slice()).unwrap();
    let signature =
        Signature::<Sha2_256s>::try_from(decode(&case["signature"]).as_slice()).unwrap();
    let message = decode(&case["message"]);
    let mut context = decode(&case["context"]);
    key.try_verify_with_context(&message, &context, &signature)
        .expect("NIST ACVP case 309 verifies");
    context[0] ^= 1;
    assert!(
        key.try_verify_with_context(&message, &context, &signature)
            .is_err(),
        "the NIST signature must bind the FIPS 205 context"
    );
}

#[test]
fn hybrid_envelope_matches_the_shared_digest_and_verifies_both_legs() {
    let vectors = vectors();
    let case = &vectors["hybrid"];
    let mut wire = case["envelope"].clone();
    wire["payload_digest"] = serde_json::json!(decode(&wire["payload_digest"]));
    for component in wire["signatures"].as_array_mut().unwrap() {
        component["public_key"] = serde_json::json!(decode(&component["public_key"]));
        component["signature"] = serde_json::json!(decode(&component["signature"]));
    }
    let envelope: SignatureEnvelopeV3 = serde_json::from_value(wire).unwrap();
    let suite = envelope.suite.descriptor();
    assert_eq!(decode(&case["context"]), SLH_DSA_SHA2_256S_CONTEXT);
    assert_eq!(
        signature_envelope_message(
            &envelope.domain_separator,
            &envelope.payload_digest,
            suite.suite,
            &suite.algorithms,
        )
        .as_slice(),
        decode(&case["message"])
    );

    let ed25519 = &envelope.signatures[0].public_key;
    let slh_dsa = &envelope.signatures[1].public_key;
    let verified = envelope
        .verify_hybrid_with_keys(ed25519.as_slice().try_into().unwrap(), slh_dsa)
        .unwrap();
    assert_eq!(
        verified.verified_algorithms,
        [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::SlhDsaSha2_256s
        ]
    );
}

#[test]
fn pq_only_envelope_matches_the_shared_digest_and_verifies_under_its_pin() {
    let vectors = vectors();
    let case = &vectors["pq_only"];
    let mut wire = case["envelope"].clone();
    wire["payload_digest"] = serde_json::json!(decode(&wire["payload_digest"]));
    for component in wire["signatures"].as_array_mut().unwrap() {
        component["public_key"] = serde_json::json!(decode(&component["public_key"]));
        component["signature"] = serde_json::json!(decode(&component["signature"]));
    }
    let envelope: SignatureEnvelopeV3 = serde_json::from_value(wire).unwrap();
    assert_eq!(envelope.suite, SignatureSuite::SlhDsaSha2_256s);
    let suite = envelope.suite.descriptor();
    assert_eq!(decode(&case["context"]), SLH_DSA_SHA2_256S_CONTEXT);
    assert_eq!(
        signature_envelope_message(
            &envelope.domain_separator,
            &envelope.payload_digest,
            suite.suite,
            &suite.algorithms,
        )
        .as_slice(),
        decode(&case["message"])
    );

    let pinned = envelope.signatures[0].public_key.clone();
    envelope.verify_slh_dsa_with_key(&pinned).unwrap();
    let mut other = pinned.clone();
    other[0] ^= 1;
    assert_eq!(
        envelope.verify_slh_dsa_with_key(&other),
        Err(SignatureEnvelopeError::VerificationFailed(
            SignatureAlgorithm::SlhDsaSha2_256s
        ))
    );
    assert_eq!(
        envelope.verify_classical(),
        Err(SignatureEnvelopeError::MissingSignature(
            SignatureAlgorithm::Ed25519
        ))
    );
}
