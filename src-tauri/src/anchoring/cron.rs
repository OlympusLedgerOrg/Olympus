//! Periodic anchoring cron.
//!
//! Loads the configured checkpoint signing key once, produces signed rows,
//! and submits anchors when the corresponding backends are configured.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;

use super::own_checkpoint::OwnCheckpointRow;
use super::{anchor_all, AnchoringConfig, MIN_INTERVAL_SECS};
use crate::ingest_provenance::IngestProvenance;

/// Retry delay after a tick that produced or reused no checkpoint row
/// (nothing ingested yet, every shard deferred, or the tick failed).
/// Such a tick only submits idle-shard checkpoints that still lack a
/// receipt ([`anchor_idle_tips`]); each is claimed once and a failure backs
/// off in its claim, so retrying at this bound does not resubmit them every
/// minute — but sleeping the full interval
/// would strand a record ingested just after an empty first tick (the
/// QA4 first-user failure: provisioning, empty tick, then an hour's wait
/// for the first checkpoint). Once a tick produces or reuses a row, the
/// full configured interval applies again.
const EMPTY_TICK_RETRY_SECS: u64 = 60;

/// Delay before the next tick. A tick that produced or reused at least
/// one checkpoint row waits the full (floored) interval; an
/// empty/deferred/failed tick retries after
/// `min(interval, EMPTY_TICK_RETRY_SECS)`.
fn next_delay_secs(interval_secs: u64, produced_row: bool) -> u64 {
    let interval = interval_secs.max(MIN_INTERVAL_SECS);
    if produced_row {
        interval
    } else {
        interval.min(EMPTY_TICK_RETRY_SECS)
    }
}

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
/// Each tick first retries parser-SMT commits that a transient failure left
/// unfinished (V8 audit, shard checkpoint stall): the producer defers a shard
/// until its parser SMT covers every snapshot record, so an unretried commit
/// would stop that shard's checkpoints. `provenance` is the triple a leaf
/// written by that retry carries.
///
/// The task runs until the process exits; there is no graceful shutdown
/// handle today because the only consumer (`main.rs`) runs the tokio
/// runtime for the lifetime of the desktop app.
pub fn spawn(
    pool: PgPool,
    cfg: AnchoringConfig,
    http: Arc<reqwest::Client>,
    provenance: IngestProvenance,
) -> JoinHandle<()> {
    let interval = cfg.interval_secs.max(MIN_INTERVAL_SECS);
    tracing::info!(
        "anchor cron: starting (interval={interval}s, empty_tick_retry={}s, \
         own_checkpoint_producer=on, rfc3161={}, rekor={}, ots_calendars={})",
        next_delay_secs(interval, false),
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
        let mut backfill_after: Option<String> = None;
        loop {
            backfill_after = backfill_smt_commits(&pool, &provenance, backfill_after).await;
            // A failed tick produced no row, so it takes the short retry
            // like an empty/deferred one rather than burning the interval.
            let produced_row = match run_once(&pool, &cfg, &http, &key).await {
                Ok(produced_row) => produced_row,
                Err(e) => {
                    tracing::warn!("anchor cron: tick failed: {e}");
                    false
                }
            };
            tokio::time::sleep(Duration::from_secs(next_delay_secs(interval, produced_row))).await;
        }
    })
}

/// Retry one batch of unfinished parser-SMT commits and return the cursor for
/// the next tick. A failure is logged and never stops the tick: the producer
/// still checkpoints every shard that is not waiting on a commit.
///
/// Rows left pending or conflicting are logged at error level with their
/// shards, because the producer defers those shards' checkpoints until the
/// rows commit. A pending row is retried next tick; a conflict (the leaf holds
/// a different `content_hash`) or an unusable row needs an operator.
async fn backfill_smt_commits(
    pool: &PgPool,
    provenance: &IngestProvenance,
    after: Option<String>,
) -> Option<String> {
    let report =
        match crate::api::ingest::backfill_pending_smt_commits(pool, provenance, after.as_deref())
            .await
        {
            Ok(report) => report,
            Err(e) => {
                tracing::warn!("anchor cron: parser-SMT backfill failed: {e}");
                return None;
            }
        };
    if report.committed > 0 {
        tracing::info!(
            "anchor cron: parser-SMT backfill committed {} of {} unfinished row(s)",
            report.committed,
            report.scanned,
        );
    }
    if !report.stalled_shards.is_empty() {
        tracing::error!(
            "anchor cron: checkpoints stay deferred for shard(s) [{}]: {} parser-SMT \
             commit(s) still pending, {} conflicting, {} unusable",
            report.stalled_shards.join(", "),
            report.pending,
            report.conflicts,
            report.unusable,
        );
    }
    report.next_after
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
/// checkpoint. Idle shards' newest checkpoints are then offered too, see
/// [`anchor_idle_tips`].
///
/// Returns `Ok(true)` when the tick produced or reused at least one
/// checkpoint row, `Ok(false)` on a graceful no-op ("no ingest records
/// with a complete snapshot yet", or every shard deferred/failed); only
/// failures to list the shards surface as `Err`. The boolean drives
/// [`next_delay_secs`]: no row means the short retry, a row means the
/// full interval before the next external submission batch.
async fn run_once(
    pool: &PgPool,
    cfg: &AnchoringConfig,
    http: &reqwest::Client,
    pq_key: &Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>,
) -> Result<bool, String> {
    // Every shard with uncovered records gets its checkpoint this tick; a
    // shard that defers or fails is logged and does not block the others.
    let rows = super::own_checkpoint::build_and_persist_pending(pool, Some(pq_key)).await?;
    if rows.is_empty() {
        tracing::debug!("anchor cron: no checkpoint-ready snapshot this tick");
    }
    for row in &rows {
        anchor_row(pool, cfg, http, row).await;
    }
    if let Err(e) = anchor_idle_tips(pool, cfg, http, &rows).await {
        tracing::warn!("anchor cron: idle-shard anchoring failed: {e}");
    }
    Ok(!rows.is_empty())
}

/// Offer the newest verified checkpoint of every shard not in `offered` to
/// the configured backends.
///
/// The producer returns only shards with new records plus the most recently
/// ingested one, so without this an idle shard's checkpoint never got a
/// receipt if anchoring was enabled, or its submission failed, after the
/// shard stopped growing. The claim in `anchor_all` makes it idempotent: a
/// checkpoint with a receipt is not submitted again, and a failed submission
/// waits out its backoff. A no-op when no backend is configured.
pub async fn anchor_idle_tips(
    pool: &PgPool,
    cfg: &AnchoringConfig,
    http: &reqwest::Client,
    offered: &[OwnCheckpointRow],
) -> Result<(), String> {
    if !cfg.any_enabled() {
        return Ok(());
    }
    for shard in super::own_checkpoint::checkpointed_shards(pool).await? {
        if offered.iter().any(|row| row.shard_id == shard) {
            continue;
        }
        match super::own_checkpoint::latest_verified_for_shard(
            pool,
            super::CHECKPOINT_SCOPE_SHARD,
            &shard,
        )
        .await
        {
            Ok(Some(row)) => anchor_row(pool, cfg, http, &row).await,
            Ok(None) => {}
            Err(e) => tracing::warn!(shard_id = %shard, "idle shard not anchored: {e}"),
        }
    }
    Ok(())
}

async fn anchor_row(
    pool: &PgPool,
    cfg: &AnchoringConfig,
    http: &reqwest::Client,
    row: &OwnCheckpointRow,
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
        let handle = spawn(pool, cfg, http, IngestProvenance::from_env());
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

    #[test]
    fn empty_tick_retries_soon_and_produced_row_waits_full_interval() {
        // QA4: an empty first tick must not strand the first record for
        // the whole interval, in either the hourly or the dev cadence.
        assert_eq!(next_delay_secs(3600, false), 60);
        assert_eq!(next_delay_secs(300, false), 60);
        assert_eq!(next_delay_secs(90, false), 60);
        assert_eq!(next_delay_secs(60, false), 60);

        // A produced/reused row restores the full configured interval,
        // preserving the external anchor submission rate.
        assert_eq!(next_delay_secs(3600, true), 3600);
        assert_eq!(next_delay_secs(300, true), 300);
        assert_eq!(next_delay_secs(90, true), 90);

        // The 60s floor applies however the interval was configured.
        assert_eq!(next_delay_secs(30, false), 60);
        assert_eq!(next_delay_secs(30, true), 60);
        assert_eq!(next_delay_secs(0, true), 60);
    }
}
