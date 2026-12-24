//! First-boot bootstrap: ensures a system user, API key, development seed and
//! SBT credential exist so the app is functional out of the box.

use sqlx::PgPool;
use uuid::Uuid;

use crate::api::middleware::auth::blake3_key_hash;

pub(crate) const SYSTEM_USER_ID: &str = "00000000-0000-0000-0000-000000000001";
const SYSTEM_EMAIL: &str = "system@olympus.local";

pub struct BootstrapResult {
    /// The 32-byte development seed (`node_dev_seed`, migration 0082) that
    /// the development-only keys derive from. `Some` only in development and
    /// test; production and preview have none and derive nothing.
    pub dev_seed: Option<[u8; 32]>,
    /// SLH-DSA credential signing key (ADR-0048 step 3), resolved after the
    /// development seed because the development key derives from it.
    pub credential_pq_key:
        Option<std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
    /// Secrets that this bootstrap *freshly created* and that the operator
    /// has no other way to recover (the raw API key is only the hash in DB).
    /// Set only when the secret was generated *this run*; `None` otherwise so
    /// the frontend modal doesn't pop up on every restart.
    ///
    /// Consumed once via the `take_initial_secrets` Tauri command — see
    /// `main.rs`.
    pub freshly_generated: FreshlyGenerated,
}

/// Bundle of secrets to surface to the operator on first launch.
#[derive(Default)]
pub struct FreshlyGenerated {
    /// Raw `oly_…` non-admin system API key — created if the `system-bootstrap` row
    /// didn't yet exist in `api_keys`.
    pub system_api_key: Option<String>,
}

impl FreshlyGenerated {
    pub fn is_empty(&self) -> bool {
        self.system_api_key.is_none()
    }
}

/// Never `None` today; the `Option` is kept for callers that already treat a
/// failed bootstrap as "no secrets to surface".
pub async fn run(pool: &PgPool) -> Option<BootstrapResult> {
    if let Err(e) = ensure_system_user(pool).await {
        tracing::warn!("bootstrap: system user: {e}");
    }

    // The Baby Jubjub authority key is gone (migration 0082). Say so rather
    // than silently ignore an operator who still provisions it.
    for retired in ["OLYMPUS_BJJ_AUTHORITY_KEY", "OLYMPUS_AUTHORITY_ROTATION"] {
        if std::env::var_os(retired).is_some() {
            tracing::warn!(
                "bootstrap: {retired} is retired (Baby Jubjub removal, ADR-0048) and \
                 ignored; unset it"
            );
        }
    }

    // Development and test only: production and preview derive no key from
    // a seed, so they never create, read or need one.
    let dev_seed = if crate::env::allows_development_fallbacks() {
        match ensure_dev_seed(pool).await {
            Ok(seed) => Some(seed),
            Err(e) => {
                tracing::warn!("bootstrap: development seed: {e}");
                None
            }
        }
    } else {
        None
    };

    let system_api_key = match ensure_system_api_key(pool).await {
        Ok(maybe_key) => maybe_key,
        Err(e) => {
            tracing::warn!("bootstrap: system API key: {e}");
            None
        }
    };

    if let Err(error) =
        crate::api::credentials::revocation_epoch::recover_pin_if_configured(pool).await
    {
        tracing::warn!(%error, "bootstrap: revocation pin recovery refused");
    }

    let credential_pq_key = resolve_credential_pq_key(dev_seed.as_ref()).await;
    match credential_pq_key.as_deref() {
        Some(pq_key) => {
            if let Err(e) = ensure_system_sbt(pool, pq_key).await {
                tracing::warn!("bootstrap: SBT mint: {e}");
            }
            // ADR-0052: genesis epoch + import of pre-epoch revocations.
            // Failure leaves enforcement fail-closed (UNANCHORED), never
            // silently not-revoked.
            if let Some(key) = credential_pq_key.as_ref() {
                if let Err(e) =
                    crate::api::credentials::revocation_epoch::ensure_revocation_epochs(pool, key)
                        .await
                {
                    tracing::warn!("bootstrap: revocation epochs: {e}");
                }
            }
        }
        None => tracing::warn!(
            "bootstrap: no SLH-DSA credential key ({}), so no authority SBT is minted \
             and credential issuance answers 503",
            crate::api::credentials::pq::KEY_FILE_ENV
        ),
    }

    Some(BootstrapResult {
        dev_seed,
        credential_pq_key,
        freshly_generated: FreshlyGenerated { system_api_key },
    })
}

async fn ensure_system_user(pool: &PgPool) -> Result<(), sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
        .bind(SYSTEM_USER_ID)
        .fetch_one(pool)
        .await?;

    if !exists {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, created_at)
             VALUES ($1, $2, '', 'system', NOW())",
        )
        .bind(SYSTEM_USER_ID)
        .bind(SYSTEM_EMAIL)
        .execute(pool)
        .await?;
        tracing::info!("bootstrap: created system user {SYSTEM_USER_ID}");
    }
    Ok(())
}

/// Ensure the system account has an active epoch-2 API key (ADR-0048 step 6).
///
/// The key is derived from a fresh 32-byte root secret that is wiped once the
/// key exists; only its hash is stored, so it cannot be re-derived later. A
/// node whose only system key is an epoch-1 key (derived from the Baby Jubjub
/// authority, revoked by migration `0078`) gets a new one here, surfaced once
/// through `FreshlyGenerated.system_api_key`. A lost system key is replaced
/// by revoking it and restarting, or through the `OLYMPUS_ADMIN_KEY` path.
async fn ensure_system_api_key(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM api_keys
         WHERE user_id = $1 AND name = 'system-bootstrap'
           AND key_epoch = $2 AND revoked_at IS NULL)",
    )
    .bind(SYSTEM_USER_ID)
    .bind(crate::api::middleware::auth::API_KEY_EPOCH)
    .fetch_one(pool)
    .await?;
    if active {
        return Ok(None);
    }

    let raw_key = crate::api::middleware::auth::generate_api_key()
        .map_err(|e| sqlx::Error::Protocol(format!("API key randomness: {e}")))?;
    let key_id = Uuid::new_v4().to_string();
    let scopes = serde_json::json!(["read", "write"]).to_string();

    sqlx::query(
        "INSERT INTO api_keys
             (id, user_id, key_hash, name, scopes, created_at, key_epoch, sbt_holder)
         VALUES ($1, $2, $3, 'system-bootstrap', $4, NOW(), $5, TRUE)",
    )
    .bind(&key_id)
    .bind(SYSTEM_USER_ID)
    .bind(blake3_key_hash(&raw_key))
    .bind(&scopes)
    .bind(crate::api::middleware::auth::API_KEY_EPOCH)
    .execute(pool)
    .await?;
    tracing::info!("bootstrap: system API key created (epoch 2)");
    // Red-team C-1: the raw key never goes to stderr or a log. The
    // InitialSecretsModal (fed via `FreshlyGenerated.system_api_key` in
    // `run()`) is the sole sanctioned channel.
    Ok(Some(raw_key))
}

/// Load the development seed from `node_dev_seed` (migration 0082), or
/// generate and store one on first boot. Called only in development and test.
///
/// The seed is 32 random bytes, not a key: the development-only credential,
/// redaction and ingest keys and the development blinding secret are derived
/// from it under their own BLAKE3 domains, so a fresh checkout works without
/// setup and keeps the same keys across restarts. The table is insert-only;
/// a concurrent first boot that loses the insert race reads the winner's seed.
async fn ensure_dev_seed(pool: &PgPool) -> Result<[u8; 32], String> {
    let mut fresh = zeroize::Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), fresh.as_mut());
    let inserted = sqlx::query(
        "INSERT INTO node_dev_seed (seed) VALUES ($1) ON CONFLICT (singleton) DO NOTHING",
    )
    .bind(fresh.as_slice())
    .execute(pool)
    .await
    .map_err(|e| format!("store development seed: {e}"))?
    .rows_affected();
    let stored: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(
        sqlx::query_scalar("SELECT seed FROM node_dev_seed WHERE singleton")
            .fetch_one(pool)
            .await
            .map_err(|e| format!("read development seed: {e}"))?,
    );
    let seed: [u8; 32] = stored
        .as_slice()
        .try_into()
        .map_err(|_| format!("development seed is {} bytes, not 32", stored.len()))?;
    if inserted == 1 {
        tracing::info!("bootstrap: generated the development seed");
    }
    Ok(seed)
}

/// Register `pubkey_hex` (the current Ed25519 redaction-bundle signing key's
/// verifying key, lowercase hex) as the active `ingest_signing` row in the
/// key registry (migration 0057), superseding whatever was active before if
/// it differs.
///
/// This needs no operator confirmation flag: the
/// ingest key was never protected against accidental swap (`docs/guides/key-rotation.md`
/// already documents "set the new `OLYMPUS_INGEST_SIGNING_KEY` and restart,
/// no overlap window"), so recording every observed pubkey here is a strict
/// improvement over the prior state (no record at all) with no new footgun —
/// a supersession only ever *adds* a resolvable history entry for
/// `GET /redaction/issuer-key`, it never revokes trust in already-issued
/// bundles (those remain valid regardless of what this registry says; see
/// `api/redaction/bundle_v4.rs`, whose `verify` takes the issuer verifying
/// key from the caller, never from this table).
///
/// Called once per successful key resolution at startup
/// (`state::resolve_ingest_signing_key`'s result), from both the desktop
/// (`main.rs`) and headless (`bin/olympus-server.rs`) entry points. A
/// registration failure is logged and non-fatal — `GET /redaction/issuer-key`
/// falls back to reporting only the live key (its pre-registry behavior) if
/// the history table can't be read or written.
///
/// Holds `pg_advisory_xact_lock` (the codebase's established serialization
/// pattern, e.g. `federation/verify.rs`) across the whole read-then-branch,
/// not just the write: a plain SELECT-then-INSERT would let two concurrent
/// callers — this fn has exactly one serial caller today, but a bare
/// SELECT-then-INSERT is a latent hazard for any future second caller (a
/// hot-reload path, an admin endpoint) — both observe "no active row" and
/// both attempt the first-row INSERT, and only one can win against the
/// migration-0057 partial unique index — the loser would surface as a raw
/// constraint-violation error instead of the intended
/// idempotent/supersede behavior.
pub async fn ensure_ingest_signing_key(pool: &PgPool, pubkey_hex: &str) -> Result<(), String> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("ensure_ingest_signing_key: begin: {e}"))?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ensure_ingest_signing_key'))")
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("ensure_ingest_signing_key: advisory lock: {e}"))?;

    let active: Option<(String, String)> = sqlx::query_as(
        "SELECT key_id, public_key FROM account_signing_keys
          WHERE purpose = 'ingest_signing' AND revoked_at IS NULL",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("ensure_ingest_signing_key: read active row: {e}"))?;

    match active {
        Some((_, existing)) if existing == pubkey_hex => Ok(()),
        None => {
            let key_id = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO account_signing_keys
                     (key_id, user_id, public_key, label, purpose, created_at)
                 VALUES ($1, $2, $3, 'ingest-signing', 'ingest_signing', NOW())",
            )
            .bind(&key_id)
            .bind(SYSTEM_USER_ID)
            .bind(pubkey_hex)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("ensure_ingest_signing_key: insert first row: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("ensure_ingest_signing_key: commit: {e}"))?;
            tracing::info!("bootstrap: ingest signing key registered (registry row created)");
            Ok(())
        }
        Some((old_key_id, _)) => {
            let new_key_id = Uuid::new_v4().to_string();
            sqlx::query(
                "UPDATE account_signing_keys
                    SET revoked_at = NOW(), valid_until = NOW(), replaced_by_key_id = $1
                  WHERE key_id = $2",
            )
            .bind(&new_key_id)
            .bind(&old_key_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("ensure_ingest_signing_key: supersede active row: {e}"))?;
            sqlx::query(
                "INSERT INTO account_signing_keys
                     (key_id, user_id, public_key, label, purpose, created_at, valid_from)
                 VALUES ($1, $2, $3, 'ingest-signing', 'ingest_signing', NOW(), NOW())",
            )
            .bind(&new_key_id)
            .bind(SYSTEM_USER_ID)
            .bind(pubkey_hex)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("ensure_ingest_signing_key: insert successor: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("ensure_ingest_signing_key: commit: {e}"))?;
            tracing::info!(
                old_key_id = %old_key_id,
                new_key_id = %new_key_id,
                "bootstrap: ingest signing key changed — prior key windowed \
                 (valid_until = now) in the registry; GET /redaction/issuer-key \
                 now serves it as history"
            );
            Ok(())
        }
    }
}

/// `OLYMPUS_BLIND_SECRET_ROTATION=confirm` is the one-shot operator opt-in
/// for a redaction-blind-secret change (docs/guides/key-rotation.md), mirroring
/// [`authority_rotation_confirmed`]. Anything else — unset, empty, other
/// values — refuses to adopt a fingerprint that differs from the registry's
/// active row.
fn blind_secret_rotation_confirmed() -> bool {
    std::env::var("OLYMPUS_BLIND_SECRET_ROTATION")
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("confirm"))
}

/// Reconcile the resolved redaction-blind-secret's fingerprint
/// (`state::fingerprint_redaction_blind_secret`) against the registry
/// (migration 0059), superseding the active row if the fingerprint changed
/// **and** the operator opted in with `OLYMPUS_BLIND_SECRET_ROTATION=confirm`.
///
/// Unlike [`ensure_ingest_signing_key`], a fingerprint change here IS gated —
/// refused unless the operator confirms it, unlike the ingest key. The blind
/// secret is not a signing key whose worst accidental-swap consequence is a
/// confusing verification failure the operator immediately notices; it is the
/// input to every historical object's redaction blinding
/// (`state::resolve_redaction_blind_secret`'s doc comment). A silent change
/// makes those blindings permanently unreproducible with **no error at the
/// moment it happens** — the corruption only surfaces later, if ever, when
/// someone tries to verify an old redaction bundle. Refusing by default turns
/// that into a loud, immediate, queryable signal instead.
///
/// Returns:
///  * `Ok(true)` — the fingerprint is now the active registry row (first-ever
///    secret, an unchanged restart, or a confirmed rotation that was just
///    recorded).
///  * `Ok(false)` — the fingerprint differs from the active row and
///    `OLYMPUS_BLIND_SECRET_ROTATION=confirm` was not set. The registry is
///    left untouched; the caller must NOT use the mismatched secret (see
///    call sites in `startup/` / `bin/olympus-server.rs`, which discard it
///    so redaction endpoints fail closed with 503 rather than silently
///    producing unreproducible blindings).
///  * `Err(_)` — a database error; the caller logs and treats this the same
///    as the ingest-signing-key registry's failure mode (non-fatal, but see
///    the call sites for why "non-fatal" does not mean "use the secret
///    anyway" here).
///
/// Holds `pg_advisory_xact_lock` across the whole read-then-branch, same
/// reasoning as [`ensure_ingest_signing_key`]: a bare SELECT-then-INSERT
/// would let two concurrent callers both observe "no active row" and race the
/// migration-0059 partial unique index.
pub async fn ensure_redaction_blind_secret_fingerprint(
    pool: &PgPool,
    fingerprint_hex: &str,
) -> Result<bool, String> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: begin: {e}"))?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('ensure_redaction_blind_secret_fingerprint'))",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: advisory lock: {e}"))?;

    let active: Option<(String, String)> = sqlx::query_as(
        "SELECT key_id, public_key FROM account_signing_keys
          WHERE purpose = 'redaction_blind_secret' AND revoked_at IS NULL",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: read active row: {e}"))?;

    match active {
        Some((_, existing)) if existing == fingerprint_hex => {
            tx.commit()
                .await
                .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: commit: {e}"))?;
            Ok(true)
        }
        None => {
            let key_id = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO account_signing_keys
                     (key_id, user_id, public_key, label, purpose, created_at)
                 VALUES ($1, $2, $3, 'redaction-blind-secret', 'redaction_blind_secret', NOW())",
            )
            .bind(&key_id)
            .bind(SYSTEM_USER_ID)
            .bind(fingerprint_hex)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                format!("ensure_redaction_blind_secret_fingerprint: insert first row: {e}")
            })?;
            tx.commit()
                .await
                .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: commit: {e}"))?;
            tracing::info!(
                "bootstrap: redaction blind secret fingerprint registered \
                 (registry row created)"
            );
            Ok(true)
        }
        Some((old_key_id, _)) if !blind_secret_rotation_confirmed() => {
            // Refuse silently — no write, no adoption. The caller discards
            // the mismatched secret.
            tx.rollback().await.ok();
            tracing::error!(
                old_key_id = %old_key_id,
                "bootstrap: OLYMPUS_REDACTION_BLIND_SECRET's fingerprint does not match \
                 the active redaction_blind_secret registry row. Refusing to adopt it — \
                 object-redaction ingest/issue will 503 until this is resolved. If this \
                 is a deliberate rotation, follow docs/guides/key-rotation.md and restart with \
                 OLYMPUS_BLIND_SECRET_ROTATION=confirm (rotating invalidates \
                 reproducibility of blindings for anything redacted under the prior \
                 secret); otherwise the env var is wrong or unset from a previous value."
            );
            Ok(false)
        }
        Some((old_key_id, _)) => {
            let new_key_id = Uuid::new_v4().to_string();
            sqlx::query(
                "UPDATE account_signing_keys
                    SET revoked_at = NOW(), valid_until = NOW(), replaced_by_key_id = $1
                  WHERE key_id = $2",
            )
            .bind(&new_key_id)
            .bind(&old_key_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                format!("ensure_redaction_blind_secret_fingerprint: supersede active row: {e}")
            })?;
            sqlx::query(
                "INSERT INTO account_signing_keys
                     (key_id, user_id, public_key, label, purpose, created_at, valid_from)
                 VALUES ($1, $2, $3, 'redaction-blind-secret', 'redaction_blind_secret', NOW(), NOW())",
            )
            .bind(&new_key_id)
            .bind(SYSTEM_USER_ID)
            .bind(fingerprint_hex)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                format!("ensure_redaction_blind_secret_fingerprint: insert successor: {e}")
            })?;
            tx.commit()
                .await
                .map_err(|e| format!("ensure_redaction_blind_secret_fingerprint: commit: {e}"))?;
            tracing::warn!(
                old_key_id = %old_key_id,
                new_key_id = %new_key_id,
                "bootstrap: REDACTION BLIND SECRET ROTATED (confirmed) — predecessor \
                 windowed (valid_until = now) in the registry; unset \
                 OLYMPUS_BLIND_SECRET_ROTATION after this restart. Blindings for objects \
                 redacted under the prior secret can no longer be reproduced; see \
                 docs/guides/key-rotation.md."
            );
            Ok(true)
        }
    }
}

/// Resolve the SLH-DSA credential key off the runtime (key derivation and the
/// import probe are slow) and publish its public half for local verification.
async fn resolve_credential_pq_key(
    dev_seed: Option<&[u8; 32]>,
) -> Option<std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>> {
    let dev_seed = dev_seed.map(|k| zeroize::Zeroizing::new(*k));
    let resolved = tokio::task::spawn_blocking(move || {
        crate::api::credentials::pq::resolve_signing_key(dev_seed.as_deref())
    })
    .await;
    match resolved {
        Ok(Ok(Some(key))) => {
            crate::api::credentials::pq::register_local_key(&key);
            Some(std::sync::Arc::new(key))
        }
        Ok(Ok(None)) => None,
        Ok(Err(e)) => {
            tracing::error!("bootstrap: credential SLH-DSA key: {e}");
            None
        }
        Err(e) => {
            tracing::error!("bootstrap: credential SLH-DSA key task: {e}");
            None
        }
    }
}

/// Resolve the SLH-DSA redaction issuer key (ADR-0048 step 5) off the
/// runtime. `None`, with the reason logged, when production has no key file
/// or the file is refused.
pub async fn resolve_redaction_pq_key(
    dev_seed: Option<&[u8; 32]>,
) -> Option<std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>> {
    let dev_seed = dev_seed.map(|k| zeroize::Zeroizing::new(*k));
    let resolved = tokio::task::spawn_blocking(move || {
        crate::api::redaction::pq::resolve_signing_key(dev_seed.as_deref())
    })
    .await;
    match resolved {
        Ok(Ok(Some(key))) => Some(std::sync::Arc::new(key)),
        Ok(Ok(None)) => {
            tracing::warn!(
                "bootstrap: no SLH-DSA redaction key ({}); GET /redaction/issuer-key \
                 publishes no post-quantum key",
                crate::api::redaction::pq::KEY_FILE_ENV
            );
            None
        }
        Ok(Err(e)) => {
            tracing::error!("bootstrap: redaction SLH-DSA key: {e}");
            None
        }
        Err(e) => {
            tracing::error!("bootstrap: redaction SLH-DSA key task: {e}");
            None
        }
    }
}

/// Mint the system authority SBT on first launch (idempotent).
///
/// Audit H-8: previously inserted with NULL signature columns — a
/// DB-tier compromise could insert a forged `authority_sbt` row and
/// instantly gain admin scope via `resolve_sbt_scopes` (audit H-7).
/// Now signed with this node's SLH-DSA credential key (ADR-0048 step 3)
/// over the same commit_id the runtime verifier
/// (`api::credentials::compute_commit_id`) recomputes; the signature's key
/// ID names the issuer, which `resolve_sbt_scopes` resolves against the
/// trusted credential keys (this node's own key by default). The holder is
/// the system account, `user:<SYSTEM_USER_ID>` (ADR-0048 step 6). The
/// reserved system role cannot use that binding for API administration.
async fn ensure_system_sbt(
    pool: &PgPool,
    pq_key: &olympus_crypto::signature_envelope::SlhDsaSigningKey,
) -> Result<(), sqlx::Error> {
    let holder_key = crate::api::middleware::auth::sbt_holder_key(SYSTEM_USER_ID);
    // ADR-0048 step 3: a row without an SLH-DSA signature (minted before
    // migration 0066) no longer verifies, so it does not count; a fresh one
    // is minted. Step 6: neither does one issued to the retired `bjj:x:y`
    // holder, which no key resolves any more. Audit M8: neither does a
    // retired V1 (policy-unbound) signature — existence is proven by
    // verifying the stored signature under this node's key over the
    // reconstructed policy and recomputed commit_id, not by a non-NULL
    // column, so the hard cutover re-mints instead of stranding the node
    // with an authority SBT that grants nothing.
    #[derive(sqlx::FromRow)]
    struct ExistingSbt {
        credential_type: String,
        issued_at: time::PrimitiveDateTime,
        commit_id: String,
        details: serde_json::Value,
        quorum_threshold: Option<i32>,
        // Raw JSON, decoded per row below: one retained candidate whose
        // envelope the strict wire type rejects (the column CHECK allows
        // extra members) must not fail the whole lookup and block both
        // the valid candidates and the mint branch.
        issued_pq_signature: Option<serde_json::Value>,
        quorum_pq_roster: Option<serde_json::Value>,
        quorum_pq_approvals: Option<serde_json::Value>,
    }
    let existing: Vec<ExistingSbt> = sqlx::query_as(
        "SELECT credential_type, issued_at, commit_id, details,
                quorum_threshold, issued_pq_signature,
                quorum_pq_roster, quorum_pq_approvals
           FROM key_credentials
          WHERE issuer = 'olympus:system' AND credential_type = 'authority_sbt'
            AND holder_key = $1
            AND sbt_nontransferable = true AND revoked_at IS NULL
            AND revoked_pq_signature IS NULL
            AND issued_pq_signature IS NOT NULL",
    )
    .bind(&holder_key)
    .fetch_all(pool)
    .await?;
    let own_public_key = pq_key.public_key_bytes();
    let now_unix = crate::time_compat::unix_now();
    let exists = existing.iter().any(|row| {
        let Ok(policy) = crate::api::credentials::pq::policy_from_columns(
            row.quorum_threshold,
            row.quorum_pq_roster.as_ref(),
            row.quorum_pq_approvals.as_ref(),
        ) else {
            return false;
        };
        // The system SBT is minted non-quorum; a quorum-policy row here
        // is not the bootstrap credential.
        if policy.quorum_required() {
            return false;
        }
        let issued_at_unix = row.issued_at.assume_utc().unix_timestamp();
        let Ok(recomputed) = crate::api::credentials::compute_commit_id(
            &holder_key,
            &row.credential_type,
            issued_at_unix,
            &row.details,
        ) else {
            return false;
        };
        if hex::encode(recomputed) != row.commit_id {
            return false;
        }
        let Some(signed) = row
            .issued_pq_signature
            .clone()
            .and_then(|raw| {
                serde_json::from_value::<crate::api::credentials::pq::CredentialPqWire>(raw).ok()
            })
            .and_then(|wire| wire.decode().ok())
        else {
            return false;
        };
        // Signed by this node's key, and accepted by the same check scope
        // grants apply now: after an ADR-0041 genesis an SBT signed outside
        // the key's trust-list window grants nothing, so it is not reused.
        olympus_crypto::sbt_pq::verify_sbt_issue(&own_public_key, &recomputed, &policy, &signed)
            .is_ok()
            && crate::api::credentials::pq::verify_fresh_issue(
                &row.commit_id,
                issued_at_unix,
                now_unix,
                &policy,
                row.issued_pq_signature
                    .clone()
                    .and_then(|raw| serde_json::from_value(raw).ok())
                    .as_ref(),
            )
    });

    if exists {
        tracing::info!("bootstrap: authority SBT already exists");
        return Ok(());
    }

    // Mint only under a key the trust source lets issue now: an SBT signed
    // by a key the Active snapshot does not list would grant no scopes.
    let mint_key: olympus_crypto::sbt_pq::SbtPqPublicKey = own_public_key
        .as_slice()
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("SLH-DSA credential public key length".to_owned()))?;
    if let Err(reason) = crate::api::credentials::pq::may_issue_with(&mint_key, now_unix) {
        tracing::warn!(
            "bootstrap: not minting the authority SBT ({reason}); the system account holds \
             no authority scopes until the trust source grants this node's credential key \
             credential_authority"
        );
        return Ok(());
    }

    let cred_id = Uuid::new_v4().to_string();

    // Match the credentials.rs runtime contract exactly. We mint with
    // `details = {}` — an empty canonical object — because the authority
    // SBT carries no claims beyond "holder is the system account, type is
    // authority_sbt, issued at this moment." `details = {}` JCS-encodes
    // to `"{}"` deterministically, so the runtime verifier will
    // recompute the same commit_id.
    let details = serde_json::json!({});
    let issued_at = crate::time_compat::now_utc();
    let issued_at_unix = issued_at.unix_timestamp();
    let commit_id_bytes = crate::api::credentials::compute_commit_id(
        &holder_key,
        "authority_sbt",
        issued_at_unix,
        &details,
    )
    .map_err(|e| sqlx::Error::Protocol(format!("authority SBT details canonicalize: {e}")))?;
    let commit_id_hex = hex::encode(commit_id_bytes);

    let pq_signature = {
        use rand::RngCore;
        let mut randomizer = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(randomizer.as_mut())
            .map_err(|e| sqlx::Error::Protocol(format!("SLH-DSA randomness: {e}")))?;
        let signed = olympus_crypto::sbt_pq::sign_sbt_issue(
            pq_key,
            &commit_id_bytes,
            &olympus_crypto::sbt_pq::SbtQuorumPolicy::NotRequired,
            &randomizer,
        )
        .map_err(|e| sqlx::Error::Protocol(format!("SLH-DSA sign failed: {e}")))?;
        crate::api::credentials::pq::CredentialPqWire {
            key_id_hex: hex::encode(signed.key_id),
            signature_hex: hex::encode(signed.signature),
        }
    };

    sqlx::query(
        "INSERT INTO key_credentials (
             id, holder_key, credential_type, issued_at, issuer,
             sbt_nontransferable, commit_id, details,
             issued_pq_signature
         ) VALUES (
             $1, $2, 'authority_sbt', $3, 'olympus:system',
             true, $4, $5,
             $6
         )",
    )
    .bind(&cred_id)
    .bind(&holder_key)
    .bind(crate::time_compat::naive_utc(issued_at))
    .bind(&commit_id_hex)
    .bind(&details)
    .bind(sqlx::types::Json(&pq_signature))
    .execute(pool)
    .await?;

    tracing::info!(
        "bootstrap: minted SLH-DSA-signed authority SBT {cred_id} (commit_id={commit_id_hex})"
    );
    Ok(())
}
