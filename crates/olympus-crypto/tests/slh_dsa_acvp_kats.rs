// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! NIST ACVP known-answer tests for SLH-DSA-SHA2-256s key generation and
//! signing (V8 audit, open question 4).
//!
//! `slh_dsa_vectors.rs` checks one NIST *verification* case; the signatures
//! Olympus produces were only ever compared with this crate's own earlier
//! output. These cases come from NIST's ACVP server at a pinned commit (see
//! the `source` fields in the vector file), so a match here means the crate's
//! key generation and signing agree byte for byte with FIPS 205 as NIST
//! tests it, not just with themselves.

#![cfg(feature = "slh-dsa")]

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use serde_json::Value;
use slh_dsa::{Sha2_256s, SigningKey, VerifyingKey};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/slh_dsa_sha2_256s_acvp_kats.json"
    ))
    .unwrap()
}

fn decode(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

fn seed(case: &Value, field: &str) -> [u8; 32] {
    decode(case, field).try_into().unwrap()
}

fn cases<'a>(vectors: &'a Value, kind: &str) -> &'a [Value] {
    vectors[kind]["cases"].as_array().unwrap()
}

/// Sign one ACVP case the way its group says: through the FIPS 205
/// external (context-carrying) interface or the internal one, with
/// `PK.seed` as the randomizer when deterministic and the case's
/// `additionalRandomness` otherwise.
fn sign_case(case: &Value, message: &[u8], context: &[u8], randomizer: Option<&[u8]>) -> Vec<u8> {
    let key = SigningKey::<Sha2_256s>::try_from(decode(case, "sk").as_slice()).unwrap();
    match case["interface"].as_str().unwrap() {
        "external" => key
            .try_sign_with_context(message, context, randomizer)
            .unwrap()
            .to_vec(),
        "internal" => key.slh_sign_internal(&[message], randomizer).to_vec(),
        other => panic!("unexpected ACVP signature interface {other}"),
    }
}

fn randomizer(case: &Value) -> Option<Vec<u8>> {
    if case["deterministic"].as_bool().unwrap() {
        None
    } else {
        Some(decode(case, "additional_randomness"))
    }
}

fn context(case: &Value) -> Vec<u8> {
    if case.get("context").is_some() {
        decode(case, "context")
    } else {
        Vec::new()
    }
}

#[test]
fn nist_keygen_cases_match_through_the_olympus_key_api() {
    let vectors = vectors();
    let cases = cases(&vectors, "keygen");
    assert_eq!(cases.len(), 10, "all of NIST tgId 9 (SHA2-256s keyGen)");
    for case in cases {
        let tc = &case["tc_id"];
        let key = SlhDsaSigningKey::from_seeds(
            &seed(case, "sk_seed"),
            &seed(case, "sk_prf"),
            &seed(case, "pk_seed"),
        );
        assert_eq!(
            key.public_key_bytes(),
            decode(case, "pk"),
            "tcId {tc}: public key"
        );

        let crate_key = SigningKey::<Sha2_256s>::slh_keygen_internal(
            &seed(case, "sk_seed"),
            &seed(case, "sk_prf"),
            &seed(case, "pk_seed"),
        );
        assert_eq!(
            crate_key.to_vec(),
            decode(case, "sk"),
            "tcId {tc}: signing key"
        );

        // The NIST encoding also has to pass Olympus's import check, which
        // signs and verifies a probe before accepting a stored key.
        let imported = SlhDsaSigningKey::from_bytes(&decode(case, "sk"))
            .unwrap_or_else(|_| panic!("tcId {tc}: NIST signing key refused at import"));
        assert_eq!(
            imported.public_key_bytes(),
            decode(case, "pk"),
            "tcId {tc}: imported key"
        );
    }
}

#[test]
fn nist_keygen_public_key_depends_on_every_seed() {
    let vectors = vectors();
    let case = &cases(&vectors, "keygen")[0];
    let expected = decode(case, "pk");
    for field in ["sk_seed", "pk_seed"] {
        let mut seeds = [
            seed(case, "sk_seed"),
            seed(case, "sk_prf"),
            seed(case, "pk_seed"),
        ];
        let index = if field == "sk_seed" { 0 } else { 2 };
        seeds[index][0] ^= 1;
        let key = SlhDsaSigningKey::from_seeds(&seeds[0], &seeds[1], &seeds[2]);
        assert_ne!(
            key.public_key_bytes(),
            expected,
            "flipping one bit of {field} must change the public key, or the match proves nothing"
        );
    }
}

#[test]
fn nist_siggen_cases_match_byte_for_byte() {
    let vectors = vectors();
    let cases = cases(&vectors, "siggen");
    let mut seen = std::collections::BTreeSet::new();
    for case in cases {
        let tc = &case["tc_id"];
        seen.insert((
            case["interface"].as_str().unwrap().to_owned(),
            case["deterministic"].as_bool().unwrap(),
        ));
        let message = decode(case, "message");
        let context = context(case);
        let randomizer = randomizer(case);
        let signature = sign_case(case, &message, &context, randomizer.as_deref());
        assert_eq!(signature, decode(case, "signature"), "tcId {tc}: signature");

        // The produced signature must also verify under the NIST public key.
        let public = VerifyingKey::<Sha2_256s>::try_from(decode(case, "pk").as_slice()).unwrap();
        let parsed = slh_dsa::Signature::<Sha2_256s>::try_from(signature.as_slice()).unwrap();
        if case["interface"] == "external" {
            public
                .try_verify_with_context(&message, &context, &parsed)
                .unwrap_or_else(|_| panic!("tcId {tc}: signature does not verify"));
        }
    }
    let expected: std::collections::BTreeSet<_> = [
        ("external".to_owned(), true),
        ("external".to_owned(), false),
        ("internal".to_owned(), true),
        ("internal".to_owned(), false),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        seen, expected,
        "cover deterministic and hedged signing on both interfaces"
    );
}

#[test]
fn nist_siggen_signature_binds_message_context_and_randomness() {
    let vectors = vectors();
    let case = cases(&vectors, "siggen")
        .iter()
        .find(|case| case["interface"] == "external" && case["deterministic"] == false)
        .expect("a hedged external case");
    let expected = decode(case, "signature");
    let message = decode(case, "message");
    let context = context(case);
    let randomizer = randomizer(case).unwrap();
    assert!(
        !context.is_empty(),
        "the chosen case must carry a context to mutate"
    );

    let mut other_message = message.clone();
    other_message[0] ^= 1;
    assert_ne!(
        sign_case(case, &other_message, &context, Some(&randomizer)),
        expected,
        "a different message must give a different signature"
    );

    let mut other_context = context.clone();
    other_context[0] ^= 1;
    assert_ne!(
        sign_case(case, &message, &other_context, Some(&randomizer)),
        expected,
        "a different FIPS 205 context must give a different signature"
    );

    let mut other_randomizer = randomizer.clone();
    other_randomizer[0] ^= 1;
    assert_ne!(
        sign_case(case, &message, &context, Some(&other_randomizer)),
        expected,
        "hedged signing must use the additional randomness it is given"
    );
}
