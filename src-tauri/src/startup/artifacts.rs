// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Startup-time production configuration gates. (The Groth16 ceremony-manifest
//! checks and the proofs-directory resolution went with the Groth16 stack,
//! ADR-0045 steps 6–7.)
//!
//! This half is pure: it reads environment variables and returns reasons, with
//! no Tauri managed state, so every gate is unit-testable.
//! Split from the former `startup.rs` (pure move, no behaviour change).

const PROD_REQUIRED_SECRETS: &[(&str, &str)] = &[
    (
        "OLYMPUS_ADMIN_KEY",
        "operator secret for admin-gated routes",
    ),
    (
        "OLYMPUS_BJJ_AUTHORITY_KEY",
        "persistent Baby Jubjub authority private key",
    ),
    (
        "OLYMPUS_INGEST_SIGNING_KEY",
        "persistent Ed25519 ingest/redaction bundle signing key",
    ),
    (
        "OLYMPUS_REDACTION_BLIND_SECRET",
        "independent redaction blinding secret",
    ),
];

const PLACEHOLDER_CHECK_VARS: &[&str] = &[
    "DATABASE_URL",
    crate::db::MIGRATION_DATABASE_URL_ENV,
    "PSYCOPG_URL",
    "POSTGRES_PASSWORD",
    "OLYMPUS_SEQUENCER_TOKEN",
];

const DEV_ONLY_FLAGS: &[&str] = &[
    "OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP",
    crate::db::DEV_ALLOW_SINGLE_DATABASE_URL_ENV,
    "OLYMPUS_RETURN_RECOVERY_TOKEN",
];

pub(crate) fn production_runtime_config_errors() -> Vec<String> {
    production_runtime_config_errors_on(crate::env::release_channel(), |name| {
        std::env::var(name).ok()
    })
}

/// Non-fatal production configuration hazards, logged at startup. Unlike the
/// errors above these do not refuse startup — they surface silent fallbacks an
/// operator would otherwise only discover in per-request logs.
pub(crate) fn production_runtime_config_warnings() -> Vec<String> {
    production_runtime_config_warnings_on(crate::env::release_channel(), |name| {
        std::env::var(name).ok()
    })
}

pub(crate) fn production_runtime_config_warnings_on<F>(
    channel: crate::env::ReleaseChannel,
    mut get: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Option<String>,
{
    // Canonical classifier (env.rs): warnings apply whenever production
    // gates are enforced — production and preview — and never in explicit
    // development/test.
    let mode = crate::env::environment_mode_from_value(channel, get("OLYMPUS_ENV").as_deref());
    if !mode.enforces_production_gates() {
        return Vec::new();
    }

    let mut warnings = Vec::new();

    // Anchoring signs with OLYMPUS_ANCHOR_SIGN_KEY but silently falls back to
    // OLYMPUS_INGEST_SIGNING_KEY when it is unset (`anchoring/own_checkpoint.rs`,
    // `anchoring/rekor.rs`). A shared signer couples the anchoring identity to
    // the ingest key: rotating one rotates the other, and a compromise of
    // either exposes both roles. Only relevant when an anchoring backend is
    // actually configured.
    let anchoring_configured = [
        "OLYMPUS_ANCHOR_RFC3161_URL",
        "OLYMPUS_ANCHOR_REKOR_URL",
        "OLYMPUS_ANCHOR_OTS_CALENDARS",
    ]
    .iter()
    .any(|name| {
        get(name)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false)
    });
    let anchor_key_set = get("OLYMPUS_ANCHOR_SIGN_KEY")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    if anchoring_configured && !anchor_key_set {
        warnings.push(
            "OLYMPUS_ANCHOR_SIGN_KEY is unset while anchoring is configured — anchoring \
             falls back to OLYMPUS_INGEST_SIGNING_KEY, coupling the anchoring identity to \
             the ingest signing key (rotating one rotates both). Set a dedicated \
             OLYMPUS_ANCHOR_SIGN_KEY to decouple them (docs/key-rotation.md)."
                .to_owned(),
        );
    }

    warnings
}

pub(crate) fn production_runtime_config_errors_on<F>(
    channel: crate::env::ReleaseChannel,
    mut get: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Option<String>,
{
    // Canonical classifier (env.rs), shared with every runtime gate. The
    // historical channel-blind copy here treated preview-unset as
    // production at preflight while runtime treated it as development:
    // preview double-click exited at this gate, and supplying the secrets
    // still ran with development fallbacks armed.
    //
    // Preview waives exactly one thing — the *presence* requirement for the
    // four production secrets, so a downloaded installer starts. Present
    // secrets are still validated, and every other check below (dev-only
    // flags, public-write registration, placeholder material, external-DB
    // pairing) applies in preview exactly as in production.
    let mode = crate::env::environment_mode_from_value(channel, get("OLYMPUS_ENV").as_deref());
    if !mode.enforces_production_gates() {
        return Vec::new();
    }
    let require_secrets = mode == crate::env::EnvironmentMode::Production;

    let mut errors = Vec::new();
    for (name, purpose) in PROD_REQUIRED_SECRETS {
        match get(name) {
            Some(value) => {
                if let Some(reason) = production_secret_issue(name, &value) {
                    errors.push(format!("{name} {reason} ({purpose})"));
                }
            }
            None if require_secrets => {
                errors.push(format!("{name} is required in production ({purpose})"))
            }
            None => {}
        }
    }

    let database_url = get("DATABASE_URL");
    let migration_database_url = get(crate::db::MIGRATION_DATABASE_URL_ENV);
    let database_url_configured = database_url
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    let migration_database_url_configured = migration_database_url
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    if database_url_configured && !migration_database_url_configured {
        errors.push(format!(
            "{} is required when DATABASE_URL is set in production",
            crate::db::MIGRATION_DATABASE_URL_ENV
        ));
    }
    if migration_database_url_configured && !database_url_configured {
        errors.push(format!(
            "{} must be unset unless DATABASE_URL is configured in production",
            crate::db::MIGRATION_DATABASE_URL_ENV
        ));
    }
    if database_url_configured && get(crate::db::PGOPTIONS_ENV).is_some() {
        errors.push(format!(
            "{} must be unset when DATABASE_URL is configured in production",
            crate::db::PGOPTIONS_ENV
        ));
    }

    if truthy(get("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION").as_deref()) {
        errors.push(
            "OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION=1 is forbidden in production".to_owned(),
        );
    }
    for name in DEV_ONLY_FLAGS {
        if truthy(get(name).as_deref()) {
            errors.push(format!("{name}=1 is dev-only and forbidden in production"));
        }
    }
    if get("OLYMPUS_DEV_SIGNING_KEY")
        .map(|v| {
            let trimmed = v.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
        })
        .unwrap_or(false)
    {
        errors.push(
            "OLYMPUS_DEV_SIGNING_KEY is dev-only; use OLYMPUS_INGEST_SIGNING_KEY in production"
                .to_owned(),
        );
    }

    for name in PLACEHOLDER_CHECK_VARS {
        if let Some(value) = get(name) {
            if placeholder_like(&value) {
                errors.push(format!("{name} contains placeholder-like secret material"));
            }
        }
    }

    errors
}

fn production_secret_issue(name: &str, value: &str) -> Option<&'static str> {
    let trimmed = value.trim();
    if placeholder_like(trimmed) {
        return Some("is missing or placeholder-like");
    }
    match name {
        "OLYMPUS_BJJ_AUTHORITY_KEY"
        | "OLYMPUS_INGEST_SIGNING_KEY"
        | "OLYMPUS_REDACTION_BLIND_SECRET" => {
            if !is_hex_32(trimmed) {
                Some("must be a 32-byte hex value")
            } else {
                None
            }
        }
        "OLYMPUS_ADMIN_KEY" => {
            if trimmed.len() < 32 {
                Some("must be at least 32 characters")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn placeholder_like(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let marker_hit = [
        "change_me",
        "changeme",
        "your_",
        "replace_me",
        "placeholder",
        "example",
        "dummy",
        "do_not_use",
        "not_a_secret",
        "local_only",
        "dev-only",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    if marker_hit {
        return true;
    }
    let mut chars = trimmed.chars();
    if let Some(first) = chars.next() {
        if chars.all(|ch| ch == first) {
            return true;
        }
    }
    false
}

fn truthy(value: Option<&str>) -> bool {
    value
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

fn is_hex_32(value: &str) -> bool {
    value.len() == 64 && value.as_bytes().iter().all(u8::is_ascii_hexdigit)
}

/// ADR-0041 startup trust-chain reconciliation. An error while
/// accepted trust state exists is fatal under `OLYMPUS_ENV=production`
/// (`exit(2)` before the server starts serving) and a `tracing::error!` +
/// legacy-trust-path fallback in dev. The no-accepted-genesis case — every
/// deployment until the genesis CLI lands — logs at `info` inside
/// [`crate::trust::reconcile::startup_trust_resolver`] and changes nothing.
pub(crate) async fn reconcile_trust_chain_or_exit(
    pool: &sqlx::PgPool,
    is_prod: bool,
) -> Option<std::sync::Arc<crate::trust::SnapshotTrustResolver>> {
    match crate::trust::reconcile::startup_trust_resolver(pool, is_prod).await {
        Ok(resolver) => resolver,
        Err(reason) => {
            if is_prod {
                eprintln!(
                    "[olympus-desktop] FATAL: OLYMPUS_ENV=production refuses to start: \
                     accepted ADR-0041 trust state exists but no fresh Active trust \
                     snapshot could be established — {reason}"
                );
                std::process::exit(2);
            }
            tracing::error!(
                "trust: reconciliation failed ({reason}); continuing on the legacy \
                 env-list trust path (dev mode only)"
            );
            None
        }
    }
}
