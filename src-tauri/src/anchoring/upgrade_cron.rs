//! Periodic OTS receipt-upgrade cron.
//!
//! Audit M-A3: `crate::anchoring::ots::try_upgrade` exists but was
//! never invoked. v0.9 only ever shipped *pending* OTS receipts, and
//! `docs/reference/court-evidence.md` told courts to run `ots verify <receipt>`
//! against them — which fails on pending receipts because no Bitcoin
//! commitment exists yet. This cron walks pending receipts shortly after
//! startup and then every `interval_secs`, and asks each receipt's
//! originating calendar to upgrade it (typically within ~6h of
//! submission, once the calendar has folded the commitment into a
//! Bitcoin block).
//!
//! Tunable via `OLYMPUS_ANCHOR_OTS_UPGRADE_INTERVAL_SECS`
//! (default 1800 = 30 min, floored at 300s). The interval only bounds how
//! soon a due receipt is noticed: each receipt carries its own next attempt
//! time, so a shorter interval sends no extra calendar requests. Each tick
//! drains every due receipt, in batches, up to [`MAX_BATCHES_PER_TICK`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;

use super::{ots, store};

/// Default cron tick: 30 min. Calendar traffic is paced per receipt by its
/// stored backoff (5 min doubling to 6 h), not by this interval, so the tick
/// only has to come round often enough that a due receipt waits little.
/// It used to be 6 h, which with one 50-row batch per tick capped each stage
/// at 200 receipts a day, below what three calendars and a few shards
/// produce (audit A5-P2-3).
pub const DEFAULT_UPGRADE_INTERVAL_SECS: u64 = 1800;

/// Floor on the cron interval. OTS calendars publish rate limits in the
/// ~1/hour range per submitter; 300s = 5min is below typical limits but
/// well above the lower bound where the cron would consume meaningful
/// calendar bandwidth on a single-node install.
const MIN_UPGRADE_INTERVAL_SECS: u64 = 300;

/// Delay before the first tick, long enough for startup to settle.
///
/// It must not be the full interval: that wait restarts with the process, so
/// an app closed within one interval of every launch would never upgrade a
/// receipt. Restarting often cannot hammer a calendar, because a receipt that
/// was already tried carries its next attempt time in the database.
const STARTUP_DELAY_SECS: u64 = 60;

/// Receipts claimed per batch. A batch is leased and then worked one receipt
/// at a time, so the bound keeps a batch well inside its 10-minute lease and
/// a backlog never fans out into concurrent HTTP calls.
const BATCH_LIMIT: i64 = 50;

/// Batches one stage may work in one tick, so a tick drains up to 1,000
/// due receipts and still ends. A batch shorter than [`BATCH_LIMIT`] means
/// nothing more is due, and the stage stops early.
const MAX_BATCHES_PER_TICK: usize = 20;

/// Run `batch` until it claims fewer than [`BATCH_LIMIT`] rows or
/// [`MAX_BATCHES_PER_TICK`] batches have run, and return the rows claimed.
/// Every claimed row leaves the ready set (a new phase, or a next attempt
/// time at least `RETRY_BASE_SECS` away), so later batches see new rows.
async fn drain<F, Fut>(mut batch: F) -> Result<usize, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<usize, String>>,
{
    let mut claimed = 0;
    for _ in 0..MAX_BATCHES_PER_TICK {
        let this_batch = batch().await?;
        claimed += this_batch;
        if this_batch < BATCH_LIMIT as usize {
            break;
        }
    }
    Ok(claimed)
}

const RETRY_BASE_SECS: i64 = 5 * 60;
const RETRY_MAX_SECS: i64 = 6 * 60 * 60;

fn retry_delay_secs(prior_attempts: i32) -> i64 {
    let exponent = u32::try_from(prior_attempts.max(0))
        .unwrap_or(u32::MAX)
        .min(16);
    RETRY_BASE_SECS
        .saturating_mul(1_i64 << exponent)
        .min(RETRY_MAX_SECS)
}

async fn schedule_retry(
    pool: &PgPool,
    row: &store::PendingOts,
    reason: &str,
) -> Result<(), String> {
    store::schedule_ots_retry(
        pool,
        row.id,
        row.lease_token,
        retry_delay_secs(row.upgrade_attempts),
        reason,
    )
    .await
    .map_err(|e| format!("schedule retry for {}: {e}", row.id))
}

/// Spawn the OTS evidence cron.
///
/// Two independent stages, mirroring the OpenTimestamps reference client's
/// separation of `ots upgrade` from `ots verify`:
///
///   1. **upgrade** — ask the calendars for the Bitcoin path and embed it in
///      the receipt. This is what makes a proof *self-contained*: once the
///      attestation is stored the evidence no longer depends on that calendar
///      still existing. It needs no trusted-header manifest.
///   2. **verify** — check an already-embedded attestation against an
///      operator-pinned, proof-of-work-validated mainnet header.
///
/// Both previously lived in one tick gated on the manifest, so a missing or
/// lagging manifest meant the cron never started at all and a successfully
/// fetched calendar attestation was discarded and re-fetched forever, leaving
/// the evidence permanently calendar-dependent. Each stage now runs on its own.
pub fn spawn(
    pool: PgPool,
    http: Arc<reqwest::Client>,
    ots_calendars_configured: bool,
    trusted_headers_path: Option<PathBuf>,
    provider_pair: bool,
) -> Option<JoinHandle<()>> {
    if !ots_calendars_configured && trusted_headers_path.is_none() {
        tracing::info!(
            "ots evidence cron: neither OTS calendars nor a trusted Bitcoin header manifest \
             configured; cron not spawned"
        );
        return None;
    }
    if !ots_calendars_configured {
        tracing::info!(
            "ots evidence cron: no OTS calendars configured; running the verification stage only"
        );
    }
    if trusted_headers_path.is_none() {
        tracing::warn!(
            "ots evidence cron: no trusted Bitcoin header manifest configured; receipts will be \
             upgraded to self-contained proofs but not marked verified"
        );
    }
    let interval_secs = std::env::var("OLYMPUS_ANCHOR_OTS_UPGRADE_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_UPGRADE_INTERVAL_SECS)
        .max(MIN_UPGRADE_INTERVAL_SECS);
    tracing::info!(
        "ots upgrade cron: starting (interval={interval_secs}s, batch_limit={BATCH_LIMIT}, \
         max_batches_per_tick={MAX_BATCHES_PER_TICK})"
    );
    Some(tokio::spawn(run_on_schedule(
        Duration::from_secs(STARTUP_DELAY_SECS),
        Duration::from_secs(interval_secs),
        move || {
            let (pool, http, trusted_headers_path) =
                (pool.clone(), http.clone(), trusted_headers_path.clone());
            async move {
                if ots_calendars_configured {
                    if let Err(e) = drain(|| upgrade_pending_receipts(&pool, &http)).await {
                        tracing::warn!("ots evidence cron: upgrade stage failed: {}", e);
                    }
                }
                if let Some(path) = trusted_headers_path.as_deref() {
                    if let Err(e) = verify_all_upgraded_receipts(&pool, path, provider_pair).await {
                        tracing::warn!("ots evidence cron: verification stage failed: {}", e);
                    }
                }
            }
        },
    )))
}

/// Run `tick` once after `startup_delay`, then again `interval` after each
/// tick finishes.
async fn run_on_schedule<F, Fut>(startup_delay: Duration, interval: Duration, mut tick: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    tokio::time::sleep(startup_delay).await;
    loop {
        tick().await;
        tokio::time::sleep(interval).await;
    }
}

/// One batch: claim due pending receipts, try to upgrade each, persist
/// successes, and return how many were claimed. Failures are logged but
/// don't abort the batch — a single flaky calendar shouldn't lock the
/// upgrade pipeline.
async fn upgrade_pending_receipts(pool: &PgPool, http: &reqwest::Client) -> Result<usize, String> {
    let pending = store::claim_pending_ots(pool, BATCH_LIMIT)
        .await
        .map_err(|e| format!("list pending: {}", e))?;
    if pending.is_empty() {
        tracing::debug!("ots upgrade cron: no pending receipts");
        return Ok(0);
    }
    let total = pending.len();
    let mut upgraded = 0usize;
    let mut still_pending = 0usize;
    let mut errored = 0usize;
    for row in pending {
        // Re-canonicalise the stored anchored_hash to the [u8; 32] shape
        // the walker expects. Rows committed before migration 0040 still
        // have a 32-byte hash here (the column was always BYTEA NOT NULL
        // with a 32-byte invariant for OTS rows); reject anything else
        // loudly rather than silently misroute.
        let original: [u8; 32] = match row.anchored_hash.as_slice().try_into() {
            Ok(h) => h,
            Err(_) => {
                let reason = format!(
                    "anchored_hash has {} bytes; expected 32",
                    row.anchored_hash.len()
                );
                tracing::warn!(
                    "ots upgrade cron: row {} has anchored_hash of {} bytes (expected 32) — \
                     refusing to upgrade",
                    row.id,
                    row.anchored_hash.len()
                );
                if let Err(e) = schedule_retry(pool, &row, &reason).await {
                    tracing::warn!("ots upgrade cron: {e}");
                }
                errored += 1;
                continue;
            }
        };
        match ots::try_upgrade(http, &row.target, &row.receipt_blob, &original).await {
            Ok(Some(upgrade)) => {
                // Persist the embedded Bitcoin path immediately, WITHOUT
                // requiring a trusted-header manifest. This is the whole point
                // of the OpenTimestamps upgrade step: the receipt becomes
                // self-contained, so the evidence survives the calendar going
                // away. Verifying that attestation against a pinned mainnet
                // header is stage 2's job, and no `verified_at` is written here.
                match store::append_upgraded_receipt(
                    pool,
                    row.id,
                    row.lease_token,
                    &upgrade.receipt_blob,
                    upgrade.bitcoin_block_height,
                    &upgrade.bitcoin_merkle_root,
                )
                .await
                {
                    Ok(()) => upgraded += 1,
                    Err(e) => {
                        tracing::warn!(
                            "ots upgrade cron: persist upgraded blob for {} failed: {}",
                            row.id,
                            e
                        );
                        if let Err(retry_error) = schedule_retry(pool, &row, &e.to_string()).await {
                            tracing::warn!("ots upgrade cron: {retry_error}");
                        }
                        errored += 1;
                    }
                }
            }
            Ok(None) => {
                match schedule_retry(pool, &row, "calendar receipt remains pending").await {
                    Ok(()) => still_pending += 1,
                    Err(e) => {
                        tracing::warn!("ots upgrade cron: {e}");
                        errored += 1;
                    }
                }
            }
            Err(e) => {
                tracing::debug!(
                    "ots upgrade cron: calendar {} did not upgrade {}: {}",
                    row.target,
                    row.id,
                    e
                );
                if let Err(retry_error) = schedule_retry(pool, &row, &e.to_string()).await {
                    tracing::warn!("ots upgrade cron: {retry_error}");
                }
                errored += 1;
            }
        }
    }
    tracing::info!(
        "ots evidence cron: upgrade batch complete — {total} checked, {upgraded} upgraded, \
         {still_pending} still pending, {errored} errored"
    );
    Ok(total)
}

/// Stage 2: re-parse each upgraded receipt's embedded Bitcoin attestations and,
/// when one matches an operator-pinned header, append verified evidence.
///
/// The stored blob is re-parsed rather than trusting the metadata summary
/// written at upgrade time, so what gets attested is exactly the receipt a
/// court would be handed.
async fn verify_all_upgraded_receipts(
    pool: &PgPool,
    trusted_headers_path: &Path,
    provider_pair: bool,
) -> Result<usize, String> {
    // Reload each tick so an operator can atomically replace the manifest with
    // newly confirmed headers without restarting Olympus. Invalid updates fail
    // closed before any row is leased or persisted as verified.
    let owned = trusted_headers_path.to_path_buf();
    let trusted_headers = tokio::task::spawn_blocking(move || {
        super::ots_bitcoin::TrustedBitcoinHeaders::load_for_source(&owned, provider_pair)
    })
    .await
    .map_err(|e| format!("load trusted Bitcoin headers: task join failed: {e}"))?
    .map_err(|e| format!("load trusted Bitcoin headers: {e}"))?;
    drain(|| verify_upgraded_receipts(pool, &trusted_headers)).await
}

/// One verification batch under an already-loaded manifest; returns how many
/// receipts were claimed.
async fn verify_upgraded_receipts(
    pool: &PgPool,
    trusted_headers: &super::ots_bitcoin::TrustedBitcoinHeaders,
) -> Result<usize, String> {
    let claimed = store::claim_upgraded_unverified(pool, BATCH_LIMIT)
        .await
        .map_err(|e| format!("list upgraded receipts: {e}"))?;
    if claimed.is_empty() {
        tracing::debug!("ots evidence cron: no upgraded receipts awaiting verification");
        return Ok(0);
    }
    let total = claimed.len();
    let mut verified = 0usize;
    let mut awaiting = 0usize;
    let mut errored = 0usize;
    for row in claimed {
        let original: [u8; 32] = match row.anchored_hash.as_slice().try_into() {
            Ok(h) => h,
            Err(_) => {
                let reason = format!(
                    "anchored_hash has {} bytes; expected 32",
                    row.anchored_hash.len()
                );
                tracing::warn!("ots evidence cron: {reason} for {}", row.id);
                if let Err(e) = schedule_retry(pool, &row, &reason).await {
                    tracing::warn!("ots evidence cron: {e}");
                }
                errored += 1;
                continue;
            }
        };
        let claims = match super::ots_tree::bitcoin_attestations(&row.receipt_blob, &original) {
            Ok(claims) => claims,
            Err(e) => {
                let reason = format!("re-parse embedded Bitcoin attestation: {e}");
                tracing::warn!("ots evidence cron: {reason} for {}", row.id);
                if let Err(retry_error) = schedule_retry(pool, &row, &reason).await {
                    tracing::warn!("ots evidence cron: {retry_error}");
                }
                errored += 1;
                continue;
            }
        };
        let header_verification = match trusted_headers.verify_any(&claims) {
            Ok(verification) => verification,
            Err(e) => {
                // Usually not a fault: the pinned manifest simply may not
                // reach this height yet. The upgraded proof is already
                // durable and calendar-independent, so the row just waits
                // for a newer manifest instead of being discarded.
                let reason = format!("trusted Bitcoin header verification: {e}");
                tracing::debug!("ots evidence cron: {reason} for {}", row.id);
                if let Err(retry_error) = schedule_retry(pool, &row, &reason).await {
                    tracing::warn!("ots evidence cron: {retry_error}");
                }
                awaiting += 1;
                continue;
            }
        };
        match store::append_verified_evidence(pool, row.id, row.lease_token, &header_verification)
            .await
        {
            Ok(()) => verified += 1,
            Err(e) => {
                tracing::warn!(
                    "ots evidence cron: persist verified evidence for {} failed: {}",
                    row.id,
                    e
                );
                if let Err(retry_error) = schedule_retry(pool, &row, &e.to_string()).await {
                    tracing::warn!("ots evidence cron: {retry_error}");
                }
                errored += 1;
            }
        }
    }
    tracing::info!(
        "ots evidence cron: verification batch complete — {total} checked, {verified} verified, \
         {awaiting} awaiting a newer header manifest, {errored} errored"
    );
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spawn_returns_none_when_neither_stage_is_configured() {
        // No outbound calls; bail before touching the pool.
        let http = super::super::build_http_client(Duration::from_secs(5));
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/db").unwrap();
        let handle = spawn(pool, http, false, None, false);
        assert!(handle.is_none());
    }

    /// The upgrade stage must run without a trusted-header manifest.
    ///
    /// Embedding the calendar's Bitcoin path is what makes a receipt
    /// self-contained (the OpenTimestamps `upgrade` step), and that is valuable
    /// on its own — it is what stops the evidence depending on the calendar
    /// surviving. Gating it on the manifest previously meant the cron never
    /// started, so a fetched attestation was discarded and re-fetched forever.
    #[tokio::test]
    async fn spawn_runs_upgrade_stage_without_trusted_headers() {
        let http = super::super::build_http_client(Duration::from_secs(5));
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/db").unwrap();
        let handle =
            spawn(pool, http, true, None, false).expect("upgrade stage must still be scheduled");
        handle.abort();
    }

    /// Symmetrically, the verification stage must run without calendars: an
    /// already-upgraded receipt needs no calendar to be checked against a
    /// pinned header.
    #[tokio::test]
    async fn spawn_runs_verification_stage_without_calendars() {
        let http = super::super::build_http_client(Duration::from_secs(5));
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/db").unwrap();
        let handle = spawn(
            pool,
            http,
            false,
            Some(PathBuf::from("headers-manifest.json")),
            false,
        )
        .expect("verification stage must still be scheduled");
        handle.abort();
    }

    /// The first tick must follow the startup delay, not the interval. It used
    /// to wait a whole interval, so a node restarted more often than every six
    /// hours never upgraded or verified anything.
    #[tokio::test]
    async fn first_tick_does_not_wait_for_the_interval() {
        let (sent, mut ticks) = tokio::sync::mpsc::unbounded_channel();
        let cron = tokio::spawn(run_on_schedule(
            Duration::from_millis(1),
            Duration::from_secs(DEFAULT_UPGRADE_INTERVAL_SECS),
            move || {
                sent.send(()).expect("test is listening");
                std::future::ready(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(10), ticks.recv())
            .await
            .expect("first tick waited for the interval")
            .expect("cron stopped");
        // The interval still separates the first tick from the second.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), ticks.recv())
                .await
                .is_err()
        );
        cron.abort();
    }

    #[test]
    fn default_interval_constants_are_self_consistent() {
        // The floor must be at most the default — otherwise a fresh
        // install would silently get a tighter cadence than the
        // operator-readable default.
        const { assert!(MIN_UPGRADE_INTERVAL_SECS <= DEFAULT_UPGRADE_INTERVAL_SECS) };
        // OTS-side rate limits sit in the ~1/hour range; the floor
        // shouldn't be tighter than 60s.
        const { assert!(MIN_UPGRADE_INTERVAL_SECS >= 60) };
        const { assert!(STARTUP_DELAY_SECS < MIN_UPGRADE_INTERVAL_SECS) };
    }

    /// A tick works every due batch, not one: a stage with a backlog keeps
    /// claiming full batches until a short one says nothing more is due
    /// (audit A5-P2-3: one 50-row batch per tick could never catch up).
    #[tokio::test]
    async fn drain_keeps_claiming_until_a_short_batch() {
        let full = BATCH_LIMIT as usize;
        let mut backlog = vec![full, full, full, 7];
        backlog.reverse();
        let mut calls = 0;
        let claimed = drain(|| {
            calls += 1;
            std::future::ready(Ok(backlog.pop().expect("drained past the short batch")))
        })
        .await
        .unwrap();
        assert_eq!((claimed, calls), (3 * full + 7, 4));

        // An empty first batch stops at once.
        let mut calls = 0;
        let claimed = drain(|| {
            calls += 1;
            std::future::ready(Ok(0))
        })
        .await
        .unwrap();
        assert_eq!((claimed, calls), (0, 1));
    }

    /// A tick still ends when every batch is full.
    #[tokio::test]
    async fn drain_stops_at_the_batch_cap() {
        let mut calls = 0;
        let claimed = drain(|| {
            calls += 1;
            std::future::ready(Ok(BATCH_LIMIT as usize))
        })
        .await
        .unwrap();
        assert_eq!(calls, MAX_BATCHES_PER_TICK);
        assert_eq!(claimed, MAX_BATCHES_PER_TICK * BATCH_LIMIT as usize);
    }

    /// A failed claim ends the stage for this tick, as before.
    #[tokio::test]
    async fn drain_stops_at_a_failed_batch() {
        let mut calls = 0;
        let error = drain(|| {
            calls += 1;
            std::future::ready(if calls == 1 {
                Ok(BATCH_LIMIT as usize)
            } else {
                Err("list pending: connection refused".to_owned())
            })
        })
        .await
        .unwrap_err();
        assert_eq!(
            (error.as_str(), calls),
            ("list pending: connection refused", 2)
        );
    }

    /// The default tick drains a day's receipts many times over: 20 batches
    /// of 50 every 30 minutes, against the one batch every 6 hours before.
    #[test]
    fn default_cadence_outpaces_a_busy_node() {
        let ticks_per_day = 86_400 / DEFAULT_UPGRADE_INTERVAL_SECS as usize;
        let capacity = ticks_per_day * MAX_BATCHES_PER_TICK * BATCH_LIMIT as usize;
        // Hourly anchoring of three shards to three calendars.
        let submitted_per_day = 24 * 3 * 3;
        assert!(capacity >= 100 * submitted_per_day, "{capacity}");
    }

    #[test]
    fn retry_backoff_is_exponential_and_bounded() {
        assert_eq!(retry_delay_secs(0), 5 * 60);
        assert_eq!(retry_delay_secs(1), 10 * 60);
        assert_eq!(retry_delay_secs(2), 20 * 60);
        assert_eq!(retry_delay_secs(100), RETRY_MAX_SECS);
        assert_eq!(retry_delay_secs(i32::MAX), RETRY_MAX_SECS);
    }
}
