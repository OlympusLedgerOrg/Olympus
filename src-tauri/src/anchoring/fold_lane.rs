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
//! [`acquire_shared_fold`] additionally caps the number of read-side jobs from
//! shard loading through the end of the blocking fold. The permit follows the
//! actual worker even when the request is cancelled. Ingest and the checkpoint
//! cron are already serialized per shard and use [`fold`].
//!
//! This moves the cost off the runtime; it does not reduce it. Appending from
//! a persisted frontier instead of rebuilding is the remaining part of the
//! finding.

use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};

/// Folds that unauthenticated or read-only callers may run at once.
const MAX_SHARED_FOLDS: usize = 2;

static SHARED_FOLD_PERMITS: Semaphore = Semaphore::const_new(MAX_SHARED_FOLDS);
const SHARED_FOLD_QUEUE_TIMEOUT: Duration = Duration::from_secs(10);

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

/// An admission slot must be acquired before staging the shard's rows. Once
/// the fold is spawned, it belongs to the blocking closure rather than the
/// awaiting future: dropping a JoinHandle does not stop spawn_blocking.
pub(crate) struct SharedFoldPermit(SemaphorePermit<'static>);

impl SharedFoldPermit {
    pub(crate) async fn fold<T, F>(self, work: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        fold(move || {
            let _permit = self.0;
            work()
        })
        .await
    }
}

async fn acquire_from(
    permits: &'static Semaphore,
    queue_timeout: Duration,
) -> Result<SharedFoldPermit, &'static str> {
    tokio::time::timeout(queue_timeout, permits.acquire())
        .await
        .map_err(|_| "Record evidence generation is busy; retry shortly.")?
        .map(SharedFoldPermit)
        .map_err(|_| "Record evidence generation is unavailable.")
}

/// Wait for an admission slot before loading records; return a retryable
/// refusal rather than allowing a request to queue indefinitely.
pub(crate) async fn acquire_shared_fold() -> Result<SharedFoldPermit, &'static str> {
    acquire_from(&SHARED_FOLD_PERMITS, SHARED_FOLD_QUEUE_TIMEOUT).await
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
                tokio::spawn(async move {
                    acquire_shared_fold()
                        .await
                        .unwrap()
                        .fold(move || {
                            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(now, Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(30));
                            running.fetch_sub(1, Ordering::SeqCst);
                        })
                        .await
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!((1..=MAX_SHARED_FOLDS).contains(&peak), "peak {peak}");
    }

    #[tokio::test]
    async fn cancelled_waiters_do_not_release_active_worker_permits() {
        // Isolated semaphore; the other parallel tests cannot affect this.
        static PERMITS: Semaphore = Semaphore::const_new(MAX_SHARED_FOLDS);
        let mut tasks = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..MAX_SHARED_FOLDS {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let permit = acquire_from(&PERMITS, Duration::from_secs(1))
                .await
                .unwrap();
            tasks.push(tokio::spawn(permit.fold(move || {
                let _ = started_tx.send(());
                // A bounded wait ensures a failed test cannot hang shutdown.
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            })));
            releases.push(release_tx);
            tokio::time::timeout(Duration::from_secs(1), started_rx)
                .await
                .unwrap()
                .unwrap();
        }
        for task in tasks {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }

        // The third request cannot load any shard rows while both cancelled
        // requests' actual blocking folds are still running.
        let refused = acquire_from(&PERMITS, Duration::from_millis(20)).await;
        for release in releases {
            release.send(()).unwrap();
        }
        assert!(matches!(
            refused,
            Err("Record evidence generation is busy; retry shortly.")
        ));
        // Both slots become available again when the jobs actually finish.
        let first = acquire_from(&PERMITS, Duration::from_secs(1))
            .await
            .unwrap();
        let second = acquire_from(&PERMITS, Duration::from_secs(1))
            .await
            .unwrap();
        drop((first, second));
    }

    #[tokio::test]
    async fn panicking_shared_fold_releases_the_slot() {
        static PERMITS: Semaphore = Semaphore::const_new(1);
        let permit = acquire_from(&PERMITS, Duration::from_secs(1))
            .await
            .unwrap();
        let error = permit.fold(|| -> u8 { panic!("boom") }).await.unwrap_err();
        assert!(error.contains("ledger fold task failed"), "{error}");
        assert!(acquire_from(&PERMITS, Duration::from_secs(1)).await.is_ok());
    }

    #[tokio::test]
    async fn dropping_unstarted_admission_releases_the_slot() {
        static PERMITS: Semaphore = Semaphore::const_new(1);
        let permit = acquire_from(&PERMITS, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(acquire_from(&PERMITS, Duration::from_millis(20))
            .await
            .is_err());
        drop(permit);
        assert!(acquire_from(&PERMITS, Duration::from_secs(1)).await.is_ok());
    }
}
