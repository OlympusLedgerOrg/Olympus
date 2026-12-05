// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Startup-time ZK-artifact resolution, ceremony-manifest verification and the
//! production configuration gates.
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

/// First 12 bytes of every committed placeholder artifact (`PLACEHOLDER\n` or
/// `{"placeholder` for JSON). Used to refuse to start a "production" build
/// against pre-setup artifact shells.
const PLACEHOLDER_PREFIX: &[u8] = b"PLACEHOLDER";
const JSON_PLACEHOLDER_PREFIX: &[u8] = b"{\"placeholder";

/// Scan a resolved proofs dir for placeholder (un-built) artifacts and return
/// the list of offending paths. Inspects only the first 16 bytes of each file.
pub(crate) fn detect_placeholder_artifacts(
    proofs_dir: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    use std::io::Read;
    let circuits: &[&str] = &[
        "document_existence",
        "unified_canonicalization_inclusion_root_sign",
    ];
    let mut offenders = Vec::new();
    let mut head = [0u8; 16];
    let mut check = |p: std::path::PathBuf, prefix: &[u8]| {
        if let Ok(mut f) = std::fs::File::open(&p) {
            let n = f.read(&mut head).unwrap_or(0);
            if n >= prefix.len() && head[..prefix.len()] == *prefix {
                offenders.push(p);
            }
        }
    };
    for c in circuits {
        check(proofs_dir.join(format!("{c}.wasm")), PLACEHOLDER_PREFIX);
        check(proofs_dir.join(format!("{c}.r1cs")), PLACEHOLDER_PREFIX);
        check(proofs_dir.join(format!("{c}.ark.zkey")), PLACEHOLDER_PREFIX);
        check(
            proofs_dir
                .join("verification_keys")
                .join(format!("{c}_vkey.json")),
            JSON_PLACEHOLDER_PREFIX,
        );
    }
    offenders
}

/// One result from the ceremony-manifest startup pass (audit
/// CEREMONY_INTEGRITY.md #3). Either the embedded manifest verified
/// against `trusted_issuers` and matched the on-disk `.ark.zkey`, or it
/// failed for a specific reason that's surfaced to the operator.
pub(crate) struct ManifestCheck {
    pub(crate) circuit: &'static str,
    pub(crate) result: Result<String, String>, // Ok(coordinator_id_for_logging) | Err(reason)
}

/// Audit CEREMONY_INTEGRITY.md #3 + #4: verify each circuit's embedded
/// ceremony manifest. For each circuit:
///   - skip if the embedded manifest is still a placeholder (fresh
///     checkout pre-setup; the placeholder gate above already handles
///     this case);
///   - parse, recompute the contribution chain, verify the coordinator
///     BJJ-EdDSA signature against `trusted_issuers` (only entries granting
///     `TrustRole::CeremonyCoordinator` count — ADR-0041 role separation);
///   - re-read the `.ark.zkey` from `proofs_dir` and assert
///     `blake3(file_bytes)` matches the manifest.
///
/// Red-team A-2 / A-3 / A-4: defences against accepting a self-attesting
/// or single-contributor ceremony manifest at runtime. These do NOT fix
/// the underlying single-contributor reality of the v0.9 committed
/// manifests (that needs a real multi-contributor Phase 2 ceremony,
/// tracked separately), but they prevent the runtime from blindly
/// trusting one going forward.
///
/// In **production** mode (`OLYMPUS_ENV=production`), any of these fires
/// as a hard failure (returned as `Err(...)` in the per-circuit
/// `ManifestCheck` so the caller increments `real_failures` and exits
/// 2). In **dev** mode, each fires as a `tracing::warn!` and the check
/// continues — so dev workflows that use the single-contributor
/// `setup_circuits.sh` path don't break.
pub(crate) const MIN_PROD_CONTRIBUTORS: usize = 3;

pub(crate) fn apply_extra_prod_gates(
    circuit: &str,
    manifest: &crate::zk::manifest::CeremonyManifest,
    is_prod: bool,
    bootstrap_pubkey: Option<&crate::zk::witness::baby_jubjub::BabyJubJubPubKey>,
    trusted_contributors: Result<&[crate::api::trusted_issuers::TrustedIssuer], &str>,
) -> Result<(), String> {
    let mut hard_reasons: Vec<String> = Vec::new();

    // A-3 pre-flight (CodeRabbit follow-up): in production, A-3 is a
    // *hard* gate. The function below only fires the A-3 check inside
    // `if let Some(boot) = bootstrap_pubkey`, which means a prod caller
    // that simply omits the bootstrap key would silently skip the
    // self-attestation check. Refuse production startup when the key
    // is missing rather than letting that downgrade happen.
    if is_prod && bootstrap_pubkey.is_none() {
        hard_reasons.push(
            "runtime bootstrap BJJ pubkey is unavailable; audit A-3 self-attestation \
             check cannot be enforced — production builds require a bootstrap key so \
             coordinator-pubkey == bootstrap-pubkey can be detected"
                .to_owned(),
        );
    }

    // H-04 / A-2: a row count is not a contributor threshold. In production,
    // every contribution must carry a valid signature from an independently
    // configured key, and repeated rows from one key count only once.
    if is_prod {
        match trusted_contributors {
            Ok(trusted) => {
                if let Err(error) =
                    manifest.verify_authenticated_contributors(trusted, MIN_PROD_CONTRIBUTORS)
                {
                    hard_reasons.push(format!(
                        "audit H-04/A-2 authenticated contributor threshold failed: {error}"
                    ));
                }
            }
            Err(error) => hard_reasons.push(format!(
                "audit H-04/A-2 authenticated contributor policy is unavailable: {error}"
            )),
        }
    } else if manifest.contributions.len() < MIN_PROD_CONTRIBUTORS {
        let msg = format!(
            "manifest has only {} contributor(s); audit A-2 requires >= {} for production \
             (single-contributor manifests are dev-only — run `phase2_ceremony.sh` with multiple parties)",
            manifest.contributions.len(),
            MIN_PROD_CONTRIBUTORS
        );
        tracing::warn!(
            "ceremony-integrity: {} {} (dev mode — allowed, but production builds will refuse)",
            circuit,
            msg
        );
    }

    // A-3: refuse manifests whose coordinator pubkey equals the runtime
    // bootstrap pubkey (self-attestation). Compares as decimal Fr
    // strings — the same shape the manifest itself stores.
    //
    // Fail-closed: enforcing A-3 REQUIRES a bootstrap pubkey to compare
    // against, so a missing one in production is itself a hard failure rather
    // than a silent skip of the gate. (The sole production caller in main.rs
    // always supplies it; this keeps the gate robust if a future caller
    // doesn't.)
    match bootstrap_pubkey {
        Some(boot) => {
            use ark_ff::{BigInteger, PrimeField};
            let boot_x =
                num_bigint::BigUint::from_bytes_be(&boot.x.into_bigint().to_bytes_be()).to_string();
            let boot_y =
                num_bigint::BigUint::from_bytes_be(&boot.y.into_bigint().to_bytes_be()).to_string();
            if manifest.coordinator.bjj_pubkey.x == boot_x
                && manifest.coordinator.bjj_pubkey.y == boot_y
            {
                let msg = "manifest coordinator pubkey == runtime bootstrap pubkey \
                    (audit A-3: trust circularity — the same key that ran the ceremony \
                    signs the attestation that itself ran it correctly; an independent \
                    offline/HSM-held coordinator key should be configured via \
                    OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON for production)"
                    .to_owned();
                if is_prod {
                    hard_reasons.push(msg);
                } else {
                    tracing::warn!(
                        "ceremony-integrity: {} {} (dev mode — allowed)",
                        circuit,
                        msg
                    );
                }
            }
        }
        None => {
            let msg = "no bootstrap pubkey available to enforce the audit A-3 \
                self-attestation gate — cannot confirm the ceremony coordinator is \
                independent of the runtime bootstrap key"
                .to_owned();
            if is_prod {
                hard_reasons.push(msg);
            } else {
                tracing::warn!(
                    "ceremony-integrity: {} {} (dev mode — allowed)",
                    circuit,
                    msg
                );
            }
        }
    }

    // A-4: refuse manifests whose ceremony_id is the dev-marker.
    if manifest.ceremony_id.starts_with("olympus-dev-") {
        let msg = format!(
            "manifest ceremony_id={:?} is dev-marker prefix `olympus-dev-` \
             (audit A-4: dev-mode setup_circuits.sh artifacts are not production-safe)",
            manifest.ceremony_id
        );
        if is_prod {
            hard_reasons.push(msg);
        } else {
            tracing::warn!(
                "ceremony-integrity: {} {} (dev mode — allowed)",
                circuit,
                msg
            );
        }
    }

    if hard_reasons.is_empty() {
        Ok(())
    } else {
        Err(hard_reasons.join("; "))
    }
}

pub(crate) fn verify_ceremony_manifests(
    proofs_dir: &std::path::Path,
    trusted_issuers: &[crate::api::trusted_issuers::TrustedIssuer],
    is_prod: bool,
    bootstrap_pubkey: Option<&crate::zk::witness::baby_jubjub::BabyJubJubPubKey>,
) -> Vec<ManifestCheck> {
    use crate::zk::manifest::{
        parse_trusted_contributors_json, ArtifactKind, CeremonyManifest, TRUSTED_CONTRIBUTORS_ENV,
    };
    use crate::zk::verify as zk_verify;

    let circuits: &[(&'static str, &'static str)] = &[
        ("document_existence", zk_verify::EXISTENCE_MANIFEST_JSON),
        (
            "unified_canonicalization_inclusion_root_sign",
            zk_verify::UNIFIED_MANIFEST_JSON,
        ),
    ];

    // Load this independently managed allowlist once. A missing or malformed
    // production policy remains an error value so every per-circuit result
    // explains why the authenticated threshold could not be enforced.
    let contributor_policy = if is_prod {
        std::env::var(TRUSTED_CONTRIBUTORS_ENV)
            .map_err(|_| format!("{TRUSTED_CONTRIBUTORS_ENV} is required in production"))
            .and_then(|json| {
                parse_trusted_contributors_json(&json)
                    .map_err(|error| format!("invalid {TRUSTED_CONTRIBUTORS_ENV}: {error}"))
            })
    } else {
        Ok(Vec::new())
    };

    let mut out = Vec::with_capacity(circuits.len());
    for (circuit, manifest_json) in circuits {
        if CeremonyManifest::is_placeholder(manifest_json) {
            out.push(ManifestCheck {
                circuit,
                result: Err("manifest is still a placeholder (run setup_circuits.sh)".into()),
            });
            continue;
        }
        let result = (|| -> Result<String, String> {
            let manifest =
                CeremonyManifest::parse(manifest_json).map_err(|e| format!("parse: {e}"))?;
            manifest
                .require_circuit(circuit)
                .map_err(|e| format!("circuit binding: {e}"))?;
            // Red-team A-2/A-3/A-4: extra production-only gates before the
            // existing coordinator-sig + ark-zkey-blake3 checks. Dev mode
            // tracing::warn!s inside and returns Ok.
            let trusted_contributors = contributor_policy
                .as_ref()
                .map(|trusted| trusted.as_slice())
                .map_err(|error| error.as_str());
            apply_extra_prod_gates(
                circuit,
                &manifest,
                is_prod,
                bootstrap_pubkey,
                trusted_contributors,
            )
            .map_err(|e| format!("prod-mode policy: {e}"))?;
            let issuer = manifest
                .verify_coordinator_signature(trusted_issuers)
                .map_err(|e| format!("coordinator sig: {e}"))?;
            // Re-hash the on-disk .ark.zkey to confirm runtime + manifest agree.
            let ark_path = proofs_dir.join(format!("{circuit}.ark.zkey"));
            let bytes = std::fs::read(&ark_path)
                .map_err(|e| format!("reading {}: {e}", ark_path.display()))?;
            manifest
                .check_artifact(ArtifactKind::ArkZkey, &bytes)
                .map_err(|e| format!("ark_zkey blake3: {e}"))?;
            Ok(issuer.x_dec.clone())
        })();
        out.push(ManifestCheck { circuit, result });
    }
    out
}

/// ADR-0041 startup trust-chain reconciliation with
/// `verify_ceremony_manifests`' exact fatality split: an error while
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
