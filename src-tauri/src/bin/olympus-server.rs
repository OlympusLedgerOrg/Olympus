// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Headless Olympus server — the embedded Axum HTTP server + pg_embed
//! Postgres, booted **without** the Tauri desktop window.
//!
//! ## Why this exists
//!
//! Two consumers, one server:
//!   * The **audit / E2E harness** (`docker/Dockerfile.audit` +
//!     `docker/compose.audit.yml`) needs to stand up the full API surface in a
//!     Linux container so every endpoint can be exercised over HTTP. It cannot
//!     open a GTK/webkit window.
//!   * The **buddy / multi-host deployment model** runs one machine as an interim
//!     API server reached over an SSH tunnel — again, no GUI.
//!
//! This is **not** a new architecture or a second proving backend: it reuses the
//! exact same [`olympus_tauri_lib::server::start`] + [`bootstrap::run`] path the
//! desktop app uses. The only input that the desktop derives from Tauri — the
//! app-data directory — is taken from env here (`OLYMPUS_DATA_DIR`).
//!
//! ## Kept in sync with `main.rs`
//!
//! The bootstrap sequence below mirrors the `tauri::Builder::setup` closure in
//! `src/main.rs` (DB → `bootstrap::run` → `AppState` assembly with the
//! `resolve_*` helpers → anchor crons → federation bootstrap → `server::start`).
//! If that closure changes, update this binary too.
//!
//! ## Deliberate divergences from `main.rs`
//!
//!   * **No Tauri managed state / window / file-drop** — those are GUI-only.
//!   * **No production preflight.** The desktop's `startup::run_preflight_checks`
//!     (required production secrets, placeholder-credential and dev-only-flag
//!     refusal, the checkpoint-quorum threshold check, and the pinned
//!     canonicalization guest image check) lives in the bin-only `startup`
//!     module and is not exported by the lib. Because those gates are missing,
//!     `main()` refuses to start whenever the shared classifier requires production
//!     gates (before
//!     any database connection is opened) rather than silently running without
//!     them. Run this binary in explicit dev/test mode (`OLYMPUS_ENV=dev` or
//!     `test`); stable builds with unset or malformed mode are refused.
//!     Production deployments should keep using the desktop binary (or the
//!     preflight must be lifted into the lib first).

use std::path::PathBuf;

use olympus_tauri_lib::{anchoring, api, bootstrap, db, quorum, server, state};

#[tokio::main]
async fn main() {
    // Mirror main.rs: tracing → stderr, honour RUST_LOG, default to
    // info + our crate at debug so handler/background-task warnings surface.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,olympus_desktop=debug")
            }),
        )
        .with_writer(std::io::stderr)
        .try_init();

    // The headless binary does not run the desktop production preflight.
    // Use the same classifier as the signed-admin gate, including release
    // channel defaults, rather than accepting stable-unset or malformed env.
    if olympus_tauri_lib::requires_production_preflight() {
        eprintln!(
            "[olympus-server] FATAL: production mode is refused by this headless \
             binary because desktop production preflight checks are absent. \
             Use olympus-desktop for production deployments."
        );
        std::process::exit(2);
    }

    // Phase 3 PR-1 (D5): malformed anchor pins fail closed here too,
    // before the database is touched.
    if let Some(reason) = anchoring::anchor_store::anchor_pins_config_error() {
        eprintln!("[olympus-server] FATAL: {reason}");
        std::process::exit(2);
    }

    // Checkpoint-quorum PR-4: a malformed quorum threshold is fatal here
    // too, not a silent degrade to off (1). Configuring M >= 2 is
    // evidence mode; 1 is off.
    if let Some(reason) = quorum::checkpoint::checkpoint_quorum_config_error() {
        eprintln!("[olympus-server] FATAL: {reason}");
        std::process::exit(2);
    }

    // ── App-data dir (embedded PG cluster + federation Tor state live here) ──
    // Desktop uses Tauri's `app_data_dir()`; headless takes it from env so the
    // container can mount a persistent volume. Default to a cwd-relative dir so
    // a bare `./olympus-server` still works for local smoke tests.
    let data_dir: PathBuf = std::env::var_os("OLYMPUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_default()
                .join("olympus-data")
        });
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!(
            "[olympus-server] FATAL: cannot create data dir {}: {e}",
            data_dir.display()
        );
        std::process::exit(2);
    }
    eprintln!("[olympus-server] data dir: {}", data_dir.display());

    // ── Database: external (DATABASE_URL) or embedded pg_embed ───────────────
    let (pool, db_error, mut embedded) = if let Ok(url) = std::env::var("DATABASE_URL") {
        let p = db::connect_external(&url).await;
        let err = p.is_none().then(|| {
            "Could not connect to external database; check DATABASE_URL and that it is running."
                .to_string()
        });
        (p, err, None)
    } else {
        match db::init_embedded(&data_dir).await {
            Ok(e) => {
                let pool = e.pool.clone();
                (Some(pool), None, Some(e))
            }
            Err(e) => {
                let msg = format!("Embedded PostgreSQL failed to start: {e}");
                eprintln!("[olympus-server] FATAL: {msg}");
                std::process::exit(2);
            }
        }
    };
    if let Some(ref e) = db_error {
        // No DB means almost every route 503s — treat as fatal for a server.
        eprintln!("[olympus-server] FATAL: {e}");
        std::process::exit(2);
    }

    // ADR-0041 startup trust-chain reconciliation — mirrors main.rs's
    // `reconcile_trust_chain_or_exit` (that helper lives in the bin-only
    // `startup` module, so the match is inlined here over the same lib
    // function). No accepted genesis (every deployment until the genesis CLI
    // lands) logs at info and leaves the env-pinned trust list
    // (`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`) untouched. With accepted state present, a reconciliation failure is
    // fatal under the production classifier (`state::is_production`, which
    // this binary's literal `OLYMPUS_ENV=production` refusal above does not
    // fully cover — e.g. `staging` classifies as production) and a
    // tracing::error! + env-pin fallback in dev, for credentials only. It runs before bootstrap,
    // which verifies and signs revocation epochs and the system SBT under the
    // credential trust source; it reads only the database and the
    // environment, nothing bootstrap creates.
    let trust_resolver = if let Some(ref pool) = pool {
        let is_prod = state::enforces_production_gates();
        match olympus_tauri_lib::trust::reconcile::startup_trust_resolver(pool, is_prod).await {
            Ok(resolver) => resolver,
            Err(reason) => {
                if is_prod {
                    eprintln!(
                        "[olympus-server] FATAL: accepted ADR-0041 trust state exists but \
                         no fresh Active trust snapshot could be established — {reason}"
                    );
                    std::process::exit(2);
                }
                tracing::error!(
                    "trust: reconciliation failed ({reason}); continuing on the env-pinned \
                     credential trust list, with no checkpoint key trusted (dev mode only)"
                );
                None
            }
        }
    } else {
        None
    };

    // ── Bootstrap: system user, API key, development seed, SBT ───────────────
    let bootstrap_result = match pool.as_ref() {
        Some(p) => bootstrap::run(p).await,
        None => None,
    };

    let mut app_state = state::AppState::new_with_error(pool, db_error);
    if let Some(br) = bootstrap_result {
        app_state.dev_seed = br
            .dev_seed
            .map(|seed| std::sync::Arc::new(zeroize::Zeroizing::new(seed)));
        app_state.credential_pq_key = br.credential_pq_key.clone();
        app_state.redaction_pq_key =
            bootstrap::resolve_redaction_pq_key(state::secret_bytes(&app_state.dev_seed)).await;
        app_state.ingest_signing_key =
            state::resolve_ingest_signing_key(state::secret_bytes(&app_state.dev_seed));
        // Historical redaction/ingest issuer keys (docs/guides/key-rotation.md):
        // mirrors main.rs — record the current Ed25519 verifying key so
        // GET /redaction/issuer-key can serve prior keys too. Non-fatal.
        if let (Some(pool), Some(signing_key)) = (
            app_state.pool.as_ref(),
            state::secret_bytes(&app_state.ingest_signing_key),
        ) {
            let pubkey_hex = hex::encode(
                ed25519_dalek::SigningKey::from_bytes(signing_key)
                    .verifying_key()
                    .to_bytes(),
            );
            if let Err(e) = bootstrap::ensure_ingest_signing_key(pool, &pubkey_hex).await {
                tracing::warn!("bootstrap: ingest signing key registry: {e}");
            }
        }
        app_state.redaction_blind_secret =
            state::resolve_redaction_blind_secret(state::secret_bytes(&app_state.dev_seed));
        // Blind-secret rotation registry (migration 0059, docs/guides/key-rotation.md):
        // mirrors main.rs. Uses the same fail-closed classifier
        // `resolve_redaction_blind_secret` itself gates on
        // (`state::is_production`, a public wrapper around the crate-private
        // `env::is_production` this bin can't reach directly) rather than a
        // literal `production`/`prod` match. The literal exit(2) guard above
        // only refuses that exact value — an operator running this binary
        // with e.g. `OLYMPUS_ENV=staging` and an explicit
        // `OLYMPUS_REDACTION_BLIND_SECRET` would have the secret resolved
        // under production rules (no seed-derived fallback) but, under a
        // literal-only check here, skip the rotation-safety net entirely.
        // Keeping the two checks in sync closes that gap.
        if state::enforces_production_gates() {
            if let (Some(pool), Some(secret)) = (
                app_state.pool.as_ref(),
                state::secret_bytes(&app_state.redaction_blind_secret),
            ) {
                let fingerprint = state::fingerprint_redaction_blind_secret(secret);
                match bootstrap::ensure_redaction_blind_secret_fingerprint(pool, &fingerprint).await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        app_state.redaction_blind_secret = None;
                    }
                    Err(e) => {
                        // Fail closed here too — a registry error must not
                        // authorize use of the secret (see
                        // `ensure_redaction_blind_secret_fingerprint`'s doc
                        // comment and the mirrored `startup/` call site).
                        tracing::warn!("bootstrap: redaction blind secret registry: {e}");
                        app_state.redaction_blind_secret = None;
                    }
                }
            }
        }

        // One-shot bootstrap secrets: the desktop forwards these to the UI via
        // an IPC command. Headless has no UI, so log a one-line pointer (never
        // the secret itself). The system API key cannot be re-derived
        // (ADR-0048 step 6); a headless operator mints keys through the
        // `x-admin-key`-gated admin routes instead.
        if !br.freshly_generated.is_empty() {
            eprintln!(
                "[olympus-server] bootstrap minted a fresh system API key on this DB. \
                 It is not printed and cannot be re-derived; mint an API key with \
                 POST /admin/users/{{user_id}}/keys and the x-admin-key header."
            );
        }
    } else {
        eprintln!("[olympus-server] WARNING: bootstrap did not run (no DB pool); auth will 503.");
    }

    app_state.trust_resolver = trust_resolver;

    // Phase 3 PR-1: apply anchor pins + frontier backfill before crons.
    if let Some(ref pool) = app_state.pool {
        if let Err(reason) = anchoring::anchor_store::startup_anchor_store(pool).await {
            eprintln!("[olympus-server] FATAL: checkpoint anchor store: {reason}");
            std::process::exit(2);
        }
    }

    // ── Trust-list activation scheduler (mirror main.rs) ─────────────────────
    // ADR-0041 step 12: activate due successors while the process runs, once
    // startup reconciliation produced an Active snapshot.
    let _trust_scheduler = match (&app_state.pool, &app_state.trust_resolver) {
        (Some(pool), Some(_)) => Some(olympus_tauri_lib::trust::scheduler::spawn(
            pool.clone(),
            state::enforces_production_gates(),
        )),
        _ => None,
    };

    // ── Anchor crons (mirror main.rs) ────────────────────────────────────────
    // The anchor cron is the canonical own_checkpoint producer (red-team
    // CR-5/CR-7); outbound submission to OLYMPUS_ANCHOR_* is gated per-tick on
    // any_enabled(), so a build with no anchor URLs makes no network calls.
    let _anchor_cron = app_state.pool.as_ref().map(|pool| {
        anchoring::cron::spawn(
            pool.clone(),
            app_state.anchoring.clone(),
            app_state.anchor_http.clone(),
            app_state.ingest_provenance.clone(),
        )
    });
    let _ots_upgrade_cron = app_state.pool.as_ref().map(|pool| {
        anchoring::upgrade_cron::spawn(
            pool.clone(),
            app_state.anchor_http.clone(),
            !app_state.anchoring.ots_calendars.is_empty(),
            app_state.anchoring.ots_bitcoin_headers_path.clone(),
            app_state.anchoring.ots_bitcoin_provider_pair,
        )
    });

    // ADR-0036: keep the signed-request replay cache bounded. Mirrors main.rs —
    // the reaper deletes expired rows via ix_signed_request_nonces_expires_at
    // and leaves live nonce reservations intact.
    let _signed_request_nonce_reaper = app_state.pool.as_ref().map(|pool| {
        api::middleware::signed_request::spawn_signed_request_nonce_reaper(pool.clone())
    });

    // ── Federation (feature-gated, runtime-gated on OLYMPUS_FEDERATION_ENABLED) ─
    // Mirror main.rs: populate the config the Tor-exposed handlers read, capture
    // the handles the Tor + gossip tasks need, then bootstrap Tor off the
    // critical path AFTER the server reports its port.
    #[cfg(feature = "federation")]
    let federation_bootstrap = {
        use olympus_tauri_lib::federation;
        let fed_cfg = federation::FederationConfig::default();
        if fed_cfg.enabled {
            let state_dir = data_dir.join("tor");
            app_state.federation_config = Some(fed_cfg.clone());
            app_state.federation_state_dir = Some(state_dir.clone());
            let tor_handle_cell = app_state.tor_handle.clone();
            match app_state.pool.clone() {
                Some(pool) => {
                    let tor_state = app_state.clone();
                    Some((pool, fed_cfg, state_dir, tor_handle_cell, tor_state))
                }
                None => {
                    tracing::warn!(
                        "federation: OLYMPUS_FEDERATION_ENABLED set but the database is \
                         unavailable; hidden service + gossip not started"
                    );
                    None
                }
            }
        } else {
            tracing::info!(
                "federation: compiled in but OLYMPUS_FEDERATION_ENABLED not set; not started"
            );
            None
        }
    };

    // ── Start the Axum server ────────────────────────────────────────────────
    let addr = match server::start(app_state).await {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("[olympus-server] FATAL: Axum server failed to bind: {e}");
            if let Some(e) = embedded.as_mut() {
                if let Err(stop_err) = e.pg.stop_db().await {
                    eprintln!(
                        "[olympus-server] WARNING: embedded postgres did not stop cleanly: {stop_err}"
                    );
                }
            }
            std::process::exit(2);
        }
    };
    // Single machine-greppable readiness line for the container/health probe.
    eprintln!("[olympus-server] listening on http://{addr}");
    println!("OLYMPUS_SERVER_LISTENING http://{addr}");

    // ── Tor hidden service + gossip, off the critical path ───────────────────
    #[cfg(feature = "federation")]
    if let Some((pool, fed_cfg, state_dir, tor_handle_cell, tor_state)) = federation_bootstrap {
        use olympus_tauri_lib::federation;
        tokio::spawn(async move {
            let tor_local_port = match server::start_tor_listener(tor_state).await {
                Ok(addr) => addr.port(),
                Err(e) => {
                    tracing::error!("federation: failed to bind Tor-facing listener: {e}");
                    return;
                }
            };
            tracing::info!("federation: bootstrapping Tor hidden service (may take 30-60s)");
            match federation::tor::start_hidden_service(state_dir, tor_local_port).await {
                Ok(handle) => {
                    tracing::info!(
                        "federation: hidden service live at {}; starting gossip",
                        handle.onion_address
                    );
                    let handle = std::sync::Arc::new(handle);
                    let _ = tor_handle_cell.set(handle.clone());
                    let _gossip = federation::gossip::spawn(pool, fed_cfg, handle);
                }
                Err(e) => {
                    tracing::error!("federation: Tor bootstrap failed; gossip not started: {e}")
                }
            }
        });
    }

    // ── Run until a shutdown signal, then stop embedded PG cleanly ───────────
    wait_for_shutdown().await;
    eprintln!("[olympus-server] shutdown signal received; stopping…");
    if let Some(e) = embedded.as_mut() {
        match e.pg.stop_db().await {
            Ok(()) => eprintln!("[olympus-server] embedded postgres stopped cleanly"),
            Err(stop_err) => eprintln!(
                "[olympus-server] WARNING: embedded postgres did not stop cleanly: {stop_err}"
            ),
        }
    }
}

/// Await SIGTERM (containers) or Ctrl-C (interactive). On non-unix, Ctrl-C only.
async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
