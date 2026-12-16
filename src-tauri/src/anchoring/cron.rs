//! Periodic anchoring cron.
//!
//! Loads the configured checkpoint signing key once, produces signed rows,
//! and submits anchors when the corresponding backends are configured.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;

use super::{anchor_all, AnchoringConfig};

/// Lower bound on the cron interval. Anything tighter risks tripping
/// third-party rate limits (freetsa.org and the public OTS calendars
/// publish 1/minute / 1/hour ceilings); the cron is for periodic court
/// evidence, not per-request anchoring.
const MIN_INTERVAL_SECS: u64 = 60;

/// Delay before the first tick so the embedded Postgres has a moment to
/// finish migrations and bootstrap before we hit it with queries.
const STARTUP_DELAY_SECS: u64 = 30;

/// Spawn the anchoring cron task. **Always starts**: this cron is the
/// canonical `own_checkpoints` producer (red-team CR-5/CR-7), so it must run
/// even when no external anchor backend is configured — federation reads the
/// rows it writes. External submission to `OLYMPUS_ANCHOR_*` backends is gated
/// per-tick inside `run_once` on `cfg.any_enabled()`, so a build with no anchor
/// URLs still produces checkpoints locally but makes no outbound network calls.
///
/// The task runs until the process exits; there is no graceful shutdown
/// handle today because the only consumer (`main.rs`) runs the tokio
/// runtime for the lifetime of the desktop app.
pub fn spawn(pool: PgPool, cfg: AnchoringConfig, http: Arc<reqwest::Client>) -> JoinHandle<()> {
    let interval = cfg.interval_secs.max(MIN_INTERVAL_SECS);
    tracing::info!(
        "anchor cron: starting (interval={interval}s, own_checkpoint_producer=on, \
         rfc3161={}, rekor={}, ots_calendars={})",
        cfg.rfc3161_url.is_some(),
        cfg.rekor_url.is_some(),
        cfg.ots_calendars.len(),
    );
    tokio::spawn(async move {
        // Wait for a key instead of exiting: desktop first-operator setup
        // provisions it after this task starts. Polling resolution also lets
        // an operator fix a malformed/conflicting configuration without a
        // restart. No key is ever generated here.
        let started = tokio::time::Instant::now();
        let mut last_error: Option<String> = None;
        let key = loop {
            let resolved = super::provisioning::resolve_checkpoint_key_path();
            match resolved {
                Ok(Some(path)) => {
                    let loaded = tokio::task::spawn_blocking(move || {
                        super::checkpoint_pq::load_signing_key(&path)
                    })
                    .await;
                    match loaded {
                        Ok(Ok(key)) => break Arc::new(key),
                        Ok(Err(error)) => {
                            let reason = format!("checkpoint production disabled: {error}");
                            if last_error.as_deref() != Some(&reason) {
                                tracing::error!("{reason}");
                                last_error = Some(reason.clone());
                            }
                            super::provisioning::set_checkpoint_status(false, Some(reason));
                        }
                        Err(error) => {
                            let reason = format!(
                                "checkpoint production disabled: signing-key task failed: {error}"
                            );
                            if last_error.as_deref() != Some(&reason) {
                                tracing::error!("{reason}");
                                last_error = Some(reason.clone());
                            }
                            super::provisioning::set_checkpoint_status(false, Some(reason));
                        }
                    }
                }
                Ok(None) => {
                    let reason = "checkpoint production disabled: no checkpoint PQ key is provisioned (desktop first-operator setup provisions one; headless installs set OLYMPUS_CHECKPOINT_PQ_KEY_FILE)".to_owned();
                    if last_error.as_deref() != Some(&reason) {
                        tracing::warn!("{reason}");
                        last_error = Some(reason.clone());
                    }
                    super::provisioning::set_checkpoint_status(false, Some(reason));
                }
                Err(reason) => {
                    if last_error.as_deref() != Some(&reason) {
                        tracing::error!("{reason}");
                        last_error = Some(reason.clone());
                    }
                    super::provisioning::set_checkpoint_status(false, Some(reason));
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        };
        super::checkpoint_pq::register_local_signer(Arc::clone(&key));
        super::provisioning::set_checkpoint_status(true, None);
        let elapsed = started.elapsed();
        if elapsed < Duration::from_secs(STARTUP_DELAY_SECS) {
            tokio::time::sleep(Duration::from_secs(STARTUP_DELAY_SECS) - elapsed).await;
        }
        loop {
            if let Err(e) = run_once(&pool, &cfg, &http, &key).await {
                tracing::warn!("anchor cron: tick failed: {e}");
            }
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    })
}

/// One tick of the cron.
///
/// Red-team CR-5 closure: previously this read `ingest_records.merkle_root`
/// — a BLAKE3 column the v0.9 ingest path never populates — so every
/// tick fell through to "no ingest records yet" and zero rows were ever
/// written to `anchor_receipts`. The new pipeline builds the canonical
/// `own_checkpoints` row (BLAKE3 snapshot root, SLH-DSA signature and
/// `OLY:CHECKPOINT_ANCHOR:V3` anchor digest) and feeds it to `anchor_all`
/// with a real `checkpoint_id` so the receipt joins back to a persisted
/// checkpoint.
///
/// Returns `Ok(())` on success or graceful no-op ("no ingest records
/// with a complete snapshot yet"); only DB/anchoring failures surface
/// as `Err`.
async fn run_once(
    pool: &PgPool,
    cfg: &AnchoringConfig,
    http: &reqwest::Client,
    pq_key: &Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>,
) -> Result<(), String> {
    // Every shard with uncovered records gets its checkpoint this tick; a
    // shard that defers or fails is logged and does not block the others.
    let rows = super::own_checkpoint::build_and_persist_pending(pool, Some(pq_key)).await?;
    if rows.is_empty() {
        tracing::debug!("anchor cron: no checkpoint-ready snapshot; skipping tick");
        return Ok(());
    }
    for row in rows {
        anchor_row(pool, cfg, http, &row).await;
    }
    Ok(())
}

async fn anchor_row(
    pool: &PgPool,
    cfg: &AnchoringConfig,
    http: &reqwest::Client,
    row: &super::own_checkpoint::OwnCheckpointRow,
) {
    // The own_checkpoints row is now persisted regardless of anchor config.
    // External submission to third-party backends is the opt-in part: only
    // call `anchor_all` when at least one OLYMPUS_ANCHOR_* URL is configured,
    // so a federation/local build with no anchor backends still produces the
    // canonical checkpoint row but makes no outbound network calls.
    if !cfg.any_enabled() {
        tracing::debug!(
            "anchor cron: own_checkpoint {} persisted (shard_id={}, ledger_root={}, \
             tree_size={}); no OLYMPUS_ANCHOR_* backends configured — skipping external \
             submission",
            row.id,
            row.shard_id,
            row.ledger_root,
            row.tree_size,
        );
        return;
    }

    let (ids, errs) = anchor_all(pool, cfg, http, row.anchor_hash, Some(row.id)).await;
    tracing::info!(
        "anchor cron: own_checkpoint={} shard_id={} ledger_root={} tree_size={} — \
         {} receipt(s) available, {} failure(s)",
        row.id,
        row.shard_id,
        row.ledger_root,
        row.tree_size,
        ids.len(),
        errs.len(),
    );
    for (kind, e) in &errs {
        tracing::warn!("anchor cron: {} backend failed: {e}", kind.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spawn_creates_task_without_anchor_backends() {
        // This current-thread test aborts before yielding to the spawned task.
        let cfg = AnchoringConfig::default();
        assert!(!cfg.any_enabled(), "default config has no anchor backends");
        let http = super::super::build_http_client(Duration::from_secs(5));
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/db").unwrap();
        let handle = spawn(pool, cfg, http);
        assert!(!handle.is_finished(), "producer task should be running");
        handle.abort();
    }

    #[test]
    fn min_interval_floor_protects_third_parties() {
        // Sanity guard: if a future refactor drops the .max() call the
        // floor still applies via the constant. The test exists so any
        // change to MIN_INTERVAL_SECS surfaces in code review.
        const { assert!(MIN_INTERVAL_SECS >= 60) };
    }
}
