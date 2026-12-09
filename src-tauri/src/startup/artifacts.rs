// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Startup-time proofs-directory resolution and the production configuration
//! gates. (The Groth16 ceremony-manifest checks were removed with the Groth16
//! stack, ADR-0045 step 6.)
//!
//! This half is pure: it reads environment variables and the proofs directory and
//! returns reasons, with no Tauri managed state, so every gate is unit-testable.
//! Split from the former `startup.rs` (pure move, no behaviour change).

use tauri::Manager;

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
    production_runtime_config_errors_with(|name| std::env::var(name).ok())
}

/// Non-fatal production configuration hazards, logged at startup. Unlike the
/// errors above these do not refuse startup — they surface silent fallbacks an
/// operator would otherwise only discover in per-request logs.
pub(crate) fn production_runtime_config_warnings() -> Vec<String> {
    production_runtime_config_warnings_with(|name| std::env::var(name).ok())
}

pub(crate) fn production_runtime_config_warnings_with<F>(mut get: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let is_prod = !matches!(
        get("OLYMPUS_ENV").as_deref().map(str::trim),
        Some(v) if matches_ignore_ascii_case(v, &["development", "dev", "test"])
    );
    if !is_prod {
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

pub(crate) fn production_runtime_config_errors_with<F>(mut get: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let is_prod = !matches!(
        get("OLYMPUS_ENV").as_deref().map(str::trim),
        Some(v) if matches_ignore_ascii_case(v, &["development", "dev", "test"])
    );
    if !is_prod {
        return Vec::new();
    }

    let mut errors = Vec::new();
    for (name, purpose) in PROD_REQUIRED_SECRETS {
        match get(name) {
            Some(value) => {
                if let Some(reason) = production_secret_issue(name, &value) {
                    errors.push(format!("{name} {reason} ({purpose})"));
                }
            }
            None => errors.push(format!("{name} is required in production ({purpose})")),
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

fn matches_ignore_ascii_case(value: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| value.eq_ignore_ascii_case(choice))
}

fn is_hex_32(value: &str) -> bool {
    value.len() == 64 && value.as_bytes().iter().all(u8::is_ascii_hexdigit)
}

/// Resolve where ZK circuit artifacts (.wasm/.r1cs/.ark.zkey/vkey JSON) live.
///
/// Order of precedence:
/// 1. `OLYMPUS_PROOFS_DIR` env var — operator override.
/// 2. Tauri resource dir + `proofs/keys` — production bundle path.
/// 3. Directory containing the running binary + `proofs/keys` — packaged
///    distributions that copy artifacts next to the executable.
/// 4. `proofs/keys` relative to the current working directory — resolves to
///    `<repo>/proofs/keys` when cwd is the repo root, but `cargo tauri dev`
///    actually launches the binary with cwd = `src-tauri/` (so it resolves to
///    `src-tauri/proofs/keys`), which is why candidate 5 points at
///    `<repo>/proofs/keys` in debug builds.
/// 5. **debug builds only** — `proofs/keys` relative to `CARGO_MANIFEST_DIR`'s
///    parent (i.e. `<repo>/proofs/keys`). `cargo tauri dev` launches the binary
///    with cwd = `src-tauri/`, so candidate 4 resolves to `src-tauri/proofs/keys`
///    and misses the real artifacts; this lets a checkout that has run
///    `setup_circuits.sh` resolve with no `OLYMPUS_PROOFS_DIR`. Gated to
///    `debug_assertions` so release / `cargo tauri build` binaries keep
///    candidates 1–4 exactly and never embed a build-machine path.
///
/// A candidate is accepted only if its `verification_keys/` subdirectory exists;
/// otherwise it's a misconfigured shell with no real artifacts. Returns `None`
/// if no candidate qualifies — `/zk/*` routes then 503 with a clear message
/// pointing at `OLYMPUS_PROOFS_DIR`.
pub(crate) fn resolve_proofs_dir(app: &tauri::AppHandle) -> Option<std::path::PathBuf> {
    // Candidate 5 (see doc comment): dev-only fallback derived from the
    // compile-time `src-tauri/` manifest dir so `cargo tauri dev` finds
    // artifacts without `OLYMPUS_PROOFS_DIR`. Compiled out of release builds.
    #[cfg(debug_assertions)]
    let dev_manifest_fallback: Option<std::path::PathBuf> =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(|d| d.join("proofs").join("keys"));
    #[cfg(not(debug_assertions))]
    let dev_manifest_fallback: Option<std::path::PathBuf> = None;

    let candidates: Vec<std::path::PathBuf> = std::iter::empty()
        .chain(std::env::var_os("OLYMPUS_PROOFS_DIR").map(std::path::PathBuf::from))
        .chain(
            app.path()
                .resource_dir()
                .ok()
                .map(|d| d.join("proofs").join("keys")),
        )
        .chain(
            app.path()
                .resolve("", tauri::path::BaseDirectory::Executable)
                .ok()
                .map(|d| d.join("proofs").join("keys")),
        )
        .chain(std::iter::once(std::path::PathBuf::from("proofs/keys")))
        .chain(dev_manifest_fallback)
        .collect();

    first_populated_proofs_dir(candidates)
}

/// Pick the first candidate that looks like a populated artifacts directory —
/// i.e. its `verification_keys/` subdirectory exists. Split out from
/// [`resolve_proofs_dir`] so the selection rule is unit-testable without a
/// `tauri::AppHandle`.
pub(crate) fn first_populated_proofs_dir(
    candidates: impl IntoIterator<Item = std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    candidates
        .into_iter()
        .find(|c| c.join("verification_keys").is_dir())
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
