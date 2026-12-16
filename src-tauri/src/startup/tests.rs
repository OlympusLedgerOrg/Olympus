// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::io::Write;

fn runtime_errors_from(entries: &[(&str, &str)]) -> Vec<String> {
    runtime_errors_on(crate::env::ReleaseChannel::Stable, entries)
}

fn runtime_errors_on(channel: crate::env::ReleaseChannel, entries: &[(&str, &str)]) -> Vec<String> {
    let env: std::collections::HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    production_runtime_config_errors_on(channel, |name| env.get(name).cloned())
}

fn runtime_warnings_from(entries: &[(&str, &str)]) -> Vec<String> {
    let env: std::collections::HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    production_runtime_config_warnings_on(crate::env::ReleaseChannel::Stable, |name| {
        env.get(name).cloned()
    })
}

#[test]
fn warning_on_retired_anchor_key_and_disabled_rekor() {
    // Retired anchor env key: ignored-with-warning, never a fallback.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ANCHOR_SIGN_KEY", &valid_hex_32(0x40)),
    ]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("OLYMPUS_ANCHOR_SIGN_KEY") && w.contains("IGNORED")),
        "expected retired-anchor-key warning: {warnings:?}"
    );
    // Rekor URL set: submission disabled, no ingest/anchor fallback.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ANCHOR_REKOR_URL", "https://rekor.sigstore.dev"),
    ]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("Rekor submission is DISABLED") && w.contains("never fallback")),
        "expected Rekor-disabled warning: {warnings:?}"
    );
    // Retired-config warnings fire in development too.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "development"),
        ("OLYMPUS_ANCHOR_SIGN_KEY", &valid_hex_32(0x40)),
    ]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

#[test]
fn no_anchor_warning_when_retired_config_absent() {
    let warnings = runtime_warnings_from(&[("OLYMPUS_ENV", "production")]);
    assert!(
        warnings.is_empty(),
        "clean config must not warn: {warnings:?}"
    );
    // Anchoring backends that remain (RFC 3161 / OTS) do not warn: they
    // need no Ed25519 signer and there is no fallback to couple.
    let warnings = runtime_warnings_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ANCHOR_RFC3161_URL", "https://tsa.example.com"),
        (
            "OLYMPUS_ANCHOR_OTS_CALENDARS",
            "https://alice.btc.calendar.opentimestamps.org",
        ),
    ]);
    assert!(warnings.is_empty(), "{warnings:?}");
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
        joined.contains("OLYMPUS_ADMIN_KEY") && joined.contains("OLYMPUS_INGEST_SIGNING_KEY"),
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
    let ingest = valid_hex_32(65);
    let redaction = valid_hex_32(129);
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", " production "),
        (
            "OLYMPUS_ADMIN_KEY",
            "prod-admin-key-0123456789abcdef-strong",
        ),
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
    let errors = runtime_errors_from(&[
        ("OLYMPUS_ENV", "production"),
        ("OLYMPUS_ADMIN_KEY", "change_me_use_a_real_admin_key"),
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

#[test]
fn preview_unset_env_starts_without_production_secrets() {
    // Preview double-click: absent/empty/unrecognised OLYMPUS_ENV on the
    // preview channel waives secret *presence* so the installer starts.
    for entries in [
        vec![],
        vec![("OLYMPUS_ENV", "")],
        vec![("OLYMPUS_ENV", "staging")],
    ] {
        let errors = runtime_errors_on(crate::env::ReleaseChannel::Preview, &entries);
        assert!(
            errors.is_empty(),
            "preview {entries:?} must start without production secrets: {errors:?}"
        );
    }
    // The same absent env on stable remains production and refuses.
    assert!(!runtime_errors_from(&[]).is_empty());
    // Explicit production on preview keeps the full secret gate.
    let errors = runtime_errors_on(
        crate::env::ReleaseChannel::Preview,
        &[("OLYMPUS_ENV", "production")],
    );
    assert!(
        errors.iter().any(|e| e.contains("OLYMPUS_ADMIN_KEY")),
        "explicit production on preview must require secrets: {errors:?}"
    );
}

#[test]
fn preview_still_rejects_dev_only_and_placeholder_config() {
    // Waiving secret presence must not waive the rest of preflight: dev-only
    // flags, public-write registration, dev signing key and placeholder
    // material are refused in preview exactly as in production, and a
    // present-but-weak secret is validated even though absence is allowed.
    let errors = runtime_errors_on(
        crate::env::ReleaseChannel::Preview,
        &[
            ("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION", "1"),
            ("OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP", "1"),
            ("OLYMPUS_DEV_SIGNING_KEY", "true"),
            ("OLYMPUS_ADMIN_KEY", "short"),
            (
                "DATABASE_URL",
                "postgresql://olympus:example_password@localhost/olympus",
            ),
        ],
    );
    let joined = errors.join("\n");
    for expected in [
        "OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION",
        "OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP",
        "OLYMPUS_DEV_SIGNING_KEY",
        "OLYMPUS_ADMIN_KEY",
        "DATABASE_URL",
    ] {
        assert!(
            joined.contains(expected),
            "preview preflight must reject {expected}:\n{joined}"
        );
    }
}
