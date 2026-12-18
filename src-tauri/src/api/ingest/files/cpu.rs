// SPDX-License-Identifier: Apache-2.0

//! Run ingest's document parsing off the async runtime (V8 audit P2).
//!
//! Building a record's chunk tree and segment manifest is CPU work on bytes the
//! uploader chose. It used to run inline inside the ingest transaction while
//! the shard's advisory lock was held, so a slow parse pinned a Tokio worker,
//! a pool connection and every other ingest to that shard. The route now builds
//! the commitment before it opens the transaction, through [`run_ingest_parse`]:
//! on the blocking pool, at most [`MAX_CONCURRENT_INGEST_PARSES`] at a time,
//! with a queue timeout and a deadline.

use std::time::Duration;

use axum::http::StatusCode;

use crate::api::ingest::*;

/// Ingest parses allowed to run at once. Each is bounded by the segmenters'
/// own budgets; the cap keeps a burst of uploads from taking every blocking
/// thread and every core.
const MAX_CONCURRENT_INGEST_PARSES: usize = 2;

/// How long an upload waits for a parse slot before it is told to retry.
const INGEST_PARSE_QUEUE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an upload waits for its parse once it has a slot. A parse that
/// runs past this keeps its slot until it finishes (blocking work cannot be
/// cancelled), so the cap above still bounds the CPU in use; the request is
/// answered with 503 instead of waiting on it.
const INGEST_PARSE_DEADLINE: Duration = Duration::from_secs(120);

static INGEST_PARSE_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_INGEST_PARSES);

/// Run `work` on the blocking pool under an ingest parse slot.
///
/// Answers `503` when no slot frees up within [`INGEST_PARSE_QUEUE_TIMEOUT`] or
/// the parse runs past [`INGEST_PARSE_DEADLINE`], and `500` if the blocking
/// task itself fails (a parser panic, in builds that unwind).
pub(super) async fn run_ingest_parse<T, F>(work: F) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    run_bounded(
        &INGEST_PARSE_PERMITS,
        INGEST_PARSE_QUEUE_TIMEOUT,
        INGEST_PARSE_DEADLINE,
        work,
    )
    .await
}

async fn run_bounded<T, F>(
    permits: &'static tokio::sync::Semaphore,
    queue_timeout: Duration,
    deadline: Duration,
    work: F,
) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(queue_timeout, permits.acquire())
        .await
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the document parser is busy; retry shortly",
            )
        })?
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the document parser is unavailable",
            )
        })?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match tokio::time::timeout(deadline, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "ingest parse task failed");
            Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the document parser failed",
            ))
        }
        Err(_) => {
            tracing::warn!(
                deadline_secs = deadline.as_secs(),
                "ingest parse ran past its deadline; answering 503"
            );
            Err(err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the document took too long to parse",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_work_result() {
        assert_eq!(run_ingest_parse(|| Ok(7_u32)).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn passes_the_work_error_through() {
        let e = run_ingest_parse::<(), _>(|| Err(err(StatusCode::CONFLICT, "nope")))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn a_panicking_parse_is_a_500_not_a_crash() {
        let e = run_ingest_parse::<(), _>(|| panic!("parser bug"))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn a_full_queue_is_a_503() {
        static ONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let held = ONE.acquire().await.unwrap();
        let e = run_bounded::<(), _>(
            &ONE,
            Duration::from_millis(20),
            Duration::from_secs(5),
            || Ok(()),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
    }

    #[tokio::test]
    async fn a_parse_past_its_deadline_is_a_503_and_keeps_its_slot() {
        static ONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let e = run_bounded::<(), _>(
            &ONE,
            Duration::from_secs(5),
            Duration::from_millis(20),
            move || {
                let _ = wait.recv();
                Ok(())
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            ONE.available_permits(),
            0,
            "the running parse keeps its slot"
        );
        release.send(()).unwrap();
    }
}
