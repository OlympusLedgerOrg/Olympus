// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Blocking lane for snapshot-tree and SMT-subtree folds (V8 audit, ledger
//! cost).
//!
//! Rebuilding a shard's snapshot tree, or re-folding its parser-SMT subtree,
//! is linear in the shard's leaf count. Done inline it holds a Tokio worker
//! for the whole fold, so one large shard (an ingest, a checkpoint tick or a
//! `/monitor/proof` request) stalls unrelated requests on that worker. These
//! helpers run the fold on the blocking pool instead.
//!
//! [`fold_shared`] additionally caps how many folds callers that anyone can
//! trigger run at once, so a burst of requests queues on cheap async waits
//! rather than filling the blocking pool. Ingest and the checkpoint cron are
//! already serialized per shard and use [`fold`].
//!
//! This moves the cost off the runtime; it does not reduce it. Appending from
//! a persisted frontier instead of rebuilding is the remaining part of the
//! finding.

use tokio::sync::Semaphore;

/// Folds that unauthenticated or read-only callers may run at once.
const MAX_SHARED_FOLDS: usize = 2;

static SHARED_FOLD_PERMITS: Semaphore = Semaphore::const_new(MAX_SHARED_FOLDS);

/// Run `work` on the blocking pool. A panic inside it becomes an error.
pub(crate) async fn fold<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("ledger fold task failed: {e}"))
}

/// [`fold`], holding one of [`MAX_SHARED_FOLDS`] permits while it runs.
pub(crate) async fn fold_shared<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let _permit = SHARED_FOLD_PERMITS
        .acquire()
        .await
        .map_err(|e| format!("ledger fold lane closed: {e}"))?;
    fold(work).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn fold_returns_the_value() {
        assert_eq!(fold(|| 2 + 2).await.unwrap(), 4);
    }

    #[tokio::test]
    async fn a_panicking_fold_is_an_error_not_a_crash() {
        let err = fold(|| -> u8 { panic!("boom") }).await.unwrap_err();
        assert!(err.contains("ledger fold task failed"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shared_folds_never_exceed_the_cap() {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (running, peak) = (Arc::clone(&running), Arc::clone(&peak));
                tokio::spawn(fold_shared(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    running.fetch_sub(1, Ordering::SeqCst);
                }))
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!((1..=MAX_SHARED_FOLDS).contains(&peak), "peak {peak}");
    }
}
