// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::io::Write;

#[test]
fn detect_placeholder_artifacts_flags_only_stubs() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("verification_keys")).unwrap();

    // A placeholder .wasm stub (PLACEHOLDER magic) for one circuit …
    let stub = base.join("document_existence.wasm");
    std::fs::File::create(&stub)
        .unwrap()
        .write_all(b"PLACEHOLDER\n")
        .unwrap();
    // … and a placeholder vkey JSON ({"placeholder…).
    let vkey_stub = base
        .join("verification_keys")
        .join("document_existence_vkey.json");
    std::fs::File::create(&vkey_stub)
        .unwrap()
        .write_all(b"{\"placeholder\":true}")
        .unwrap();
    // A real (non-placeholder) artifact for another circuit must NOT flag.
    let real = base.join("unified_canonicalization_inclusion_root_sign.r1cs");
    std::fs::File::create(&real)
        .unwrap()
        .write_all(b"\0asm real circuit bytes")
        .unwrap();

    let offenders = detect_placeholder_artifacts(base);
    assert!(
        offenders.contains(&stub),
        "placeholder .wasm must be flagged"
    );
    assert!(
        offenders.contains(&vkey_stub),
        "placeholder vkey JSON must be flagged"
    );
    assert!(
        !offenders.contains(&real),
        "a real artifact must not be flagged"
    );
}

#[test]
fn first_populated_proofs_dir_selects_first_with_verification_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let missing = base.join("missing").join("keys");
    let populated = base.join("real").join("keys");
    std::fs::create_dir_all(populated.join("verification_keys")).unwrap();

    // Happy path: candidate 1 has no `verification_keys/`, so the populated
    // candidate 2 is chosen — exercises both the order and the subdir gate.
    let got = first_populated_proofs_dir([missing.clone(), populated.clone()]);
    assert_eq!(got.as_deref(), Some(populated.as_path()));

    // Error path: no candidate has a `verification_keys/` subdir → None.
    let none = first_populated_proofs_dir([missing.clone(), base.join("nope")]);
    assert_eq!(none, None);
}

/// Build a minimal `CeremonyManifest` for the apply_extra_prod_gates
/// unit tests. The coordinator-sig + artifact-blake3 checks live in
/// different code paths and are exercised by `manifest::tests`; here
/// we only care about the new A-2/A-3/A-4 gates, so the manifest's
/// signature and artifact hashes don't need to be valid.
fn skeleton_manifest(
    ceremony_id: &str,
    n_contributions: usize,
    coord_pubkey: crate::zk::manifest::BjjPubkeyJson,
) -> crate::zk::manifest::CeremonyManifest {
    use crate::zk::manifest::{
        ArtifactMap, ArtifactRef, BjjSignatureJson, CeremonyManifest, Contribution, CoordinatorRef,
        PtauRef,
    };
    let zero_blake3 = "0".repeat(64);
    let zero_blake2b = "0".repeat(128);
    let dummy_artifact = ArtifactRef {
        name: "x".into(),
        size: 0,
        blake3: zero_blake3.clone(),
    };
    let contributions = (0..n_contributions)
        .map(|i| Contribution {
            index: i as u32,
            contributor_id: format!("c{i}"),
            contribution_hash: zero_blake3.clone(),
            running_chain_hash: zero_blake3.clone(),
            timestamp_unix: 0,
            bjj_pubkey: coord_pubkey.clone(),
            signature: None,
        })
        .collect();
    CeremonyManifest {
        version: 1,
        ceremony_id: ceremony_id.into(),
        circuit: "document_existence".into(),
        created_unix: 0,
        ptau: PtauRef {
            file: "p.ptau".into(),
            power: 20,
            blake2b: zero_blake2b,
        },
        artifacts: ArtifactMap {
            vkey: dummy_artifact.clone(),
            ark_zkey: dummy_artifact.clone(),
            r1cs: dummy_artifact.clone(),
            wasm: dummy_artifact,
        },
        contributions,
        coordinator: CoordinatorRef {
            id: "coord".into(),
            bjj_pubkey: coord_pubkey,
            signature: BjjSignatureJson {
                r8x: "0".into(),
                r8y: "0".into(),
                s: "0".into(),
            },
        },
    }
}

fn nonzero_pubkey() -> crate::zk::witness::baby_jubjub::BabyJubJubPubKey {
    // Any deterministic non-identity pubkey works.
    crate::zk::witness::baby_jubjub::BabyJubJubPubKey::from_private(&[7u8; 32]).expect("pubkey")
}

/// A second distinct deterministic pubkey, used as the bootstrap
/// key in tests that want A-3 (self-attestation) NOT to fire so the
/// gate under test isolates A-2 / A-4 cleanly.
fn second_nonzero_pubkey() -> crate::zk::witness::baby_jubjub::BabyJubJubPubKey {
    crate::zk::witness::baby_jubjub::BabyJubJubPubKey::from_private(&[11u8; 32]).expect("pubkey")
}

fn pubkey_json_of(
    pk: &crate::zk::witness::baby_jubjub::BabyJubJubPubKey,
) -> crate::zk::manifest::BjjPubkeyJson {
    crate::zk::manifest::BjjPubkeyJson {
        x: fr_decimal(&pk.x),
        y: fr_decimal(&pk.y),
    }
}

fn fr_decimal(value: &ark_bn254::Fr) -> String {
    use ark_ff::{BigInteger, PrimeField};
    num_bigint::BigUint::from_bytes_be(&value.into_bigint().to_bytes_be()).to_string()
}

/// Replace the skeleton rows with a valid contribution chain signed by
/// the supplied keys, and return the independent allowlist for those
/// identities. This exercises the production threshold rather than a
/// superficial row count.
fn authenticate_contributions(
    manifest: &mut crate::zk::manifest::CeremonyManifest,
    keys: &[[u8; 32]],
) -> Vec<crate::api::trusted_issuers::TrustedIssuer> {
    use crate::api::trusted_issuers::TrustedIssuer;
    use crate::zk::manifest::{BjjSignatureJson, Contribution};
    use crate::zk::witness::baby_jubjub::{self, BabyJubJubPubKey};
    use ark_ff::PrimeField;

    manifest.contributions.clear();
    let mut previous = [0u8; 32];
    let mut trusted = Vec::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        let contribution_hash = blake3::hash(format!("startup-contribution-{index}").as_bytes());
        let mut chain = blake3::Hasher::new();
        chain.update(b"OLY:CEREMONY:CHAIN:V1");
        chain.update(&previous);
        chain.update(contribution_hash.as_bytes());
        previous = *chain.finalize().as_bytes();

        let pubkey = BabyJubJubPubKey::from_private(key).expect("contributor pubkey");
        manifest.contributions.push(Contribution {
            index: index as u32,
            contributor_id: format!("trusted-contributor-{index}"),
            contribution_hash: contribution_hash.to_hex().to_string(),
            running_chain_hash: hex::encode(previous),
            timestamp_unix: 1_748_000_000 + index as i64,
            bjj_pubkey: pubkey_json_of(&pubkey),
            signature: None,
        });
        let digest = manifest
            .contribution_signing_digest(index)
            .expect("contribution digest");
        let signature = baby_jubjub::sign(key, ark_bn254::Fr::from_le_bytes_mod_order(&digest))
            .expect("contributor signature");
        manifest.contributions[index].signature = Some(BjjSignatureJson {
            r8x: fr_decimal(&signature.r8x),
            r8y: fr_decimal(&signature.r8y),
            s: fr_decimal(&signature.s),
        });
        trusted.push(TrustedIssuer {
            pubkey,
            x_dec: fr_decimal(&pubkey.x),
            y_dec: fr_decimal(&pubkey.y),
            valid_from: None,
            valid_until: None,
            roles: Vec::new(),
        });
    }
    trusted
}

#[test]
fn extra_prod_gates_dev_allows_single_contributor() {
    // Red-team A-2: in dev mode, single-contributor is allowed
    // (with a warning). Production refuses (separate test).
    let pk = nonzero_pubkey();
    let m = skeleton_manifest("real-ceremony", 1, pubkey_json_of(&pk));
    apply_extra_prod_gates(
        "document_existence",
        &m,
        false,
        None,
        Err("not configured in dev"),
    )
    .expect("dev mode must allow single-contributor");
}

#[test]
fn extra_prod_gates_prod_refuses_single_contributor() {
    // Red-team A-2: prod refuses < MIN_PROD_CONTRIBUTORS.
    // Pass a distinct bootstrap key so A-3's mandatory-key gate
    // (CodeRabbit follow-up) doesn't fire and the assertion below
    // isolates the A-2 gate cleanly.
    let manifest_pk = nonzero_pubkey();
    let boot_pk = second_nonzero_pubkey();
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&manifest_pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32]]);
    let err = apply_extra_prod_gates("document_existence", &m, true, Some(&boot_pk), Ok(&trusted))
        .expect_err("prod mode must refuse a one-identity threshold");
    assert!(err.contains("H-04/A-2"), "error must cite finding: {err}");
}

#[test]
fn extra_prod_gates_prod_requires_trusted_contributor_policy() {
    let manifest_pk = nonzero_pubkey();
    let boot_pk = second_nonzero_pubkey();
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&manifest_pk));
    authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    let err = apply_extra_prod_gates(
        "document_existence",
        &m,
        true,
        Some(&boot_pk),
        Err("policy missing"),
    )
    .expect_err("production must not fall back to counting signed or unsigned rows");
    assert!(err.contains("H-04/A-2"), "error must cite finding: {err}");
    assert!(
        err.contains("policy missing"),
        "error must surface cause: {err}"
    );
}

#[test]
fn extra_prod_gates_prod_accepts_three_contributors() {
    // Boundary: exactly MIN_PROD_CONTRIBUTORS contributors clears A-2.
    // Pass a distinct bootstrap pubkey so A-3's mandatory-key gate
    // (CodeRabbit follow-up) and the self-attestation check both
    // clear — the boundary we want to exercise is A-2 only.
    let manifest_pk = nonzero_pubkey();
    let boot_pk = second_nonzero_pubkey();
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&manifest_pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    apply_extra_prod_gates("document_existence", &m, true, Some(&boot_pk), Ok(&trusted))
        .expect("three authenticated identities clear H-04/A-2");
}

#[test]
fn extra_prod_gates_prod_refuses_self_attesting_coordinator() {
    // Red-team A-3: coordinator pubkey equals bootstrap pubkey.
    let pk = nonzero_pubkey();
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    let err = apply_extra_prod_gates("document_existence", &m, true, Some(&pk), Ok(&trusted))
        .expect_err("self-attesting coordinator must reject in prod");
    assert!(err.contains("A-3"), "error must cite finding: {err}");
}

#[test]
fn extra_prod_gates_prod_accepts_distinct_coordinator() {
    let manifest_pk = nonzero_pubkey();
    let bootstrap_pk = crate::zk::witness::baby_jubjub::BabyJubJubPubKey::from_private(&[11u8; 32])
        .expect("pubkey");
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&manifest_pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    apply_extra_prod_gates(
        "document_existence",
        &m,
        true,
        Some(&bootstrap_pk),
        Ok(&trusted),
    )
    .expect("distinct coordinator clears A-3");
}

#[test]
fn extra_prod_gates_prod_requires_bootstrap_pubkey_for_a3() {
    // Fail-closed (review follow-up): prod must NOT silently skip A-3 when
    // no bootstrap pubkey is available to compare the coordinator against.
    let pk = nonzero_pubkey();
    let mut m = skeleton_manifest("real-ceremony", 0, pubkey_json_of(&pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    let err = apply_extra_prod_gates("document_existence", &m, true, None, Ok(&trusted))
        .expect_err("prod must refuse when the bootstrap pubkey is absent");
    assert!(err.contains("A-3"), "error must cite finding: {err}");
}

#[test]
fn extra_prod_gates_dev_allows_missing_bootstrap_pubkey() {
    // Dev mode keeps working without a bootstrap pubkey (warn + continue).
    let pk = nonzero_pubkey();
    let m = skeleton_manifest("real-ceremony", MIN_PROD_CONTRIBUTORS, pubkey_json_of(&pk));
    apply_extra_prod_gates(
        "document_existence",
        &m,
        false,
        None,
        Err("not configured in dev"),
    )
    .expect("dev mode must allow a missing bootstrap pubkey");
}

#[test]
fn extra_prod_gates_prod_refuses_dev_ceremony_id() {
    // Red-team A-4: ceremony_id starts with "olympus-dev-".
    // Distinct bootstrap key isolates A-4 from the new A-3
    // mandatory-key gate.
    let manifest_pk = nonzero_pubkey();
    let boot_pk = second_nonzero_pubkey();
    let mut m = skeleton_manifest("olympus-dev-1748000000", 0, pubkey_json_of(&manifest_pk));
    let trusted = authenticate_contributions(&mut m, &[[0x21; 32], [0x22; 32], [0x23; 32]]);
    let err = apply_extra_prod_gates("document_existence", &m, true, Some(&boot_pk), Ok(&trusted))
        .expect_err("dev-prefix ceremony_id must reject in prod");
    assert!(err.contains("A-4"), "error must cite finding: {err}");
}

/// T4 (docs/archive/preview-release-channel.md §9): the ceremony manifests
/// this binary **actually embeds** are a single-contributor `olympus-dev-*`
/// ceremony, and production mode refuses them.
///
/// This is the property that makes publishing preview installers safe: the
/// exact bytes an evaluator downloads cannot be pressed into service as a
/// production node, because reaching production mode means reaching A-4.
/// The sibling tests above prove A-4 works on a synthetic manifest; this one
/// proves the shipped manifests are the kind A-4 catches, which is the half
/// a hand-built fixture can never establish.
///
/// Deliberately calls `apply_extra_prod_gates` rather than
/// `verify_ceremony_manifests`: the latter reads
/// `OLYMPUS_CEREMONY_TRUSTED_CONTRIBUTORS_JSON` from the live process
/// environment and re-reads `.ark.zkey` from disk, neither of which is
/// deterministic under a parallel test runner.
///
/// **Expected to fail the day the real multi-party ceremony lands** — see
/// §10 of the plan. That failure is the retirement signal, not a
/// regression: delete this test along with the preview channel.
#[test]
fn embedded_ceremony_manifests_are_dev_and_refused_in_production() {
    use crate::zk::manifest::CeremonyManifest;
    use crate::zk::verify as zk_verify;

    // Distinct from any coordinator key in the manifests, so A-3
    // (self-attestation) cannot fire and mask the A-4 result.
    let bootstrap = second_nonzero_pubkey();
    // An empty allowlist is the honest production posture for a dev
    // ceremony: no contributor key is independently authorized.
    let trusted: Vec<crate::api::trusted_issuers::TrustedIssuer> = Vec::new();

    let embedded: &[(&str, &str)] = &[
        ("document_existence", zk_verify::EXISTENCE_MANIFEST_JSON),
        (
            "unified_canonicalization_inclusion_root_sign",
            zk_verify::UNIFIED_MANIFEST_JSON,
        ),
    ];

    for (circuit, manifest_json) in embedded {
        if CeremonyManifest::is_placeholder(manifest_json) {
            // A checkout that has not run setup_circuits.sh embeds stubs.
            // The placeholder gate in `run_preflight_checks` covers that
            // case; there is no ceremony here to assert anything about.
            continue;
        }
        let manifest = CeremonyManifest::parse(manifest_json)
            .unwrap_or_else(|e| panic!("embedded {circuit} manifest must parse: {e}"));

        assert!(
            manifest.ceremony_id.starts_with("olympus-dev-"),
            "embedded {circuit} manifest carries ceremony_id={:?}. If the real \
             multi-party ceremony has landed, retire the preview channel \
             (docs/archive/preview-release-channel.md §10) instead of relaxing \
             this assertion.",
            manifest.ceremony_id
        );

        let error = apply_extra_prod_gates(
            circuit,
            &manifest,
            /* is_prod */ true,
            Some(&bootstrap),
            Ok(&trusted),
        )
        .expect_err("a dev ceremony must be refused under OLYMPUS_ENV=production");
        assert!(
            error.contains("A-4"),
            "{circuit} must be refused specifically for the dev ceremony marker, \
             not merely for some unrelated reason: {error}"
        );
    }
}

fn runtime_errors_from(entries: &[(&str, &str)]) -> Vec<String> {
    let env: std::collections::HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    production_runtime_config_errors_with(|name| env.get(name).cloned())
}

fn runtime_warnings_from(entries: &[(&str, &str)]) -> Vec<String> {
    let env: std::collections::HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    production_runtime_config_warnings_with(|name| env.get(name).cloned())
}

#[test]
fn prod_warning_on_anchor_key_fallback_when_anchoring_configured() {
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ANCHOR_REKOR_URL", "https://rekor.sigstore.dev"),
    ]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("OLYMPUS_ANCHOR_SIGN_KEY")
                && w.contains("OLYMPUS_INGEST_SIGNING_KEY")),
        "expected shared-signer fallback warning: {warnings:?}"
    );
}

#[test]
fn no_anchor_warning_when_dedicated_key_set_or_anchoring_unconfigured() {
    // Dedicated key set → no warning.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ANCHOR_REKOR_URL", "https://rekor.sigstore.dev"),
        ("OLYMPUS_ANCHOR_SIGN_KEY", &valid_hex_32(0x40)),
    ]);
    assert!(
        warnings.is_empty(),
        "dedicated anchor key must silence the warning: {warnings:?}"
    );
    // No anchoring backend configured → no warning either.
    let warnings = runtime_warnings_from(&[("OLYMPUS_ENV", "production")]);
    assert!(
        warnings.is_empty(),
        "unconfigured anchoring must not warn: {warnings:?}"
    );
    // Dev mode skips the check entirely.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "development"),
        ("OLYMPUS_ANCHOR_REKOR_URL", "https://rekor.sigstore.dev"),
    ]);
    assert!(warnings.is_empty(), "dev mode must not warn: {warnings:?}");
}

fn valid_hex_32(seed: u8) -> String {
    (0..32)
        .map(|offset| format!("{:02x}", seed.wrapping_add(offset)))
        .collect::<Vec<_>>()
        .join("")
}

#[test]
fn prod_runtime_config_dev_mode_skips_checks() {
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "development"),
        ("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION", "1"),
    ]);
    assert!(
        errors.is_empty(),
        "dev mode should not enforce prod gates: {errors:?}"
    );
}

#[test]
fn prod_runtime_config_missing_env_fails_closed() {
    let errors = runtime_errors_from(&[]);
    let joined = errors.join("\n");
    assert!(
        joined.contains("OLYMPUS_ADMIN_KEY") && joined.contains("OLYMPUS_BJJ_AUTHORITY_KEY"),
        "unset OLYMPUS_ENV should enforce production secret gates:\n{joined}"
    );
}

#[test]
fn prod_runtime_config_requires_explicit_secrets_and_blocks_public_write() {
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION", "1"),
    ]);
    let joined = errors.join("\n");
    for expected in [
        "OLYMPUS_ADMIN_KEY",
        "OLYMPUS_BJJ_AUTHORITY_KEY",
        "OLYMPUS_INGEST_SIGNING_KEY",
        "OLYMPUS_REDACTION_BLIND_SECRET",
        "OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION",
    ] {
        assert!(
            joined.contains(expected),
            "missing {expected} in errors:\n{joined}"
        );
    }
}

#[test]
fn prod_runtime_config_requires_migration_url_for_external_database() {
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        (
            "DATABASE_URL",
            "postgresql://olympus_runtime:real-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
    ]);
    assert!(
        errors.iter().any(|error| {
            error
                == "OLYMPUS_DATABASE_MIGRATION_URL is required when DATABASE_URL is set in production"
        }),
        "missing external migration-role error: {errors:?}"
    );
}

#[test]
fn prod_runtime_config_rejects_orphaned_migration_url() {
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        (
            "OLYMPUS_DATABASE_MIGRATION_URL",
            "postgresql://olympus_migrator:real-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
    ]);
    assert!(
        errors.iter().any(|error| {
            error
                == "OLYMPUS_DATABASE_MIGRATION_URL must be unset unless DATABASE_URL is configured in production"
        }),
        "orphaned external migration-role error missing: {errors:?}"
    );
}

#[test]
fn prod_runtime_config_rejects_pgoptions_for_external_database() {
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        (
            "DATABASE_URL",
            "postgresql://olympus_runtime:real-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
        (
            "OLYMPUS_DATABASE_MIGRATION_URL",
            "postgresql://olympus_migrator:real-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
        ("PGOPTIONS", "-c search_path=attacker_schema"),
    ]);
    assert!(
        errors.iter().any(|error| {
            error == "PGOPTIONS must be unset when DATABASE_URL is configured in production"
        }),
        "ambient PostgreSQL session options were not rejected: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .all(|error| !error.contains("attacker_schema")),
        "PGOPTIONS value leaked into startup errors: {errors:?}"
    );
}

#[test]
fn prod_runtime_config_accepts_strong_explicit_values() {
    let bjj = valid_hex_32(1);
    let ingest = valid_hex_32(65);
    let redaction = valid_hex_32(129);
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", " production "),
        (
            "OLYMPUS_ADMIN_KEY",
            "prod-admin-key-0123456789abcdef-strong",
        ),
        ("OLYMPUS_BJJ_AUTHORITY_KEY", &bjj),
        ("OLYMPUS_INGEST_SIGNING_KEY", &ingest),
        ("OLYMPUS_REDACTION_BLIND_SECRET", &redaction),
        ("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION", "0"),
        ("OLYMPUS_DEV_SIGNING_KEY", "false"),
        (
            "DATABASE_URL",
            "postgresql://olympus_runtime:real-runtime-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
        (
            "OLYMPUS_DATABASE_MIGRATION_URL",
            "postgresql://olympus_migrator:real-migration-passphrase@db:5432/olympus?sslmode=verify-full",
        ),
    ]);
    assert!(
        errors.is_empty(),
        "valid production config rejected: {errors:?}"
    );
}

#[test]
fn prod_runtime_config_rejects_dev_and_placeholder_values() {
    let good_hex = valid_hex_32(33);
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ADMIN_KEY", "change_me_use_a_real_admin_key"),
        ("OLYMPUS_BJJ_AUTHORITY_KEY", &good_hex),
        (
            "OLYMPUS_INGEST_SIGNING_KEY",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("OLYMPUS_REDACTION_BLIND_SECRET", "not-a-hex-secret"),
        ("OLYMPUS_DEV_SIGNING_KEY", "true"),
        ("OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP", "1"),
        ("OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL", "true"),
        (
            "DATABASE_URL",
            "postgresql://olympus:example_password_do_not_use@localhost/olympus",
        ),
        (
            "OLYMPUS_DATABASE_MIGRATION_URL",
            "postgresql://olympus:replace_me@localhost/olympus",
        ),
    ]);
    let joined = errors.join("\n");
    for expected in [
        "OLYMPUS_ADMIN_KEY",
        "OLYMPUS_INGEST_SIGNING_KEY",
        "OLYMPUS_REDACTION_BLIND_SECRET",
        "OLYMPUS_DEV_SIGNING_KEY",
        "OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP",
        "OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL",
        "DATABASE_URL",
        "OLYMPUS_DATABASE_MIGRATION_URL",
    ] {
        assert!(
            joined.contains(expected),
            "missing {expected} in errors:\n{joined}"
        );
    }
}
