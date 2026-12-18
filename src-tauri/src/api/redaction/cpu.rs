// SPDX-License-Identifier: Apache-2.0

//! Run the redaction routes' PDF parsing off the async runtime (V8 audit P1).
//!
//! `/redaction/describe`, `/redaction/page-objects` and `/redaction/stage` parse
//! an uploaded PDF and walk its content streams. That is CPU work on bytes an
//! outsider chose, and run inline it pinned a Tokio worker for as long as the
//! walk took; `TimeoutLayer` cannot cancel synchronous code, so a slow document
//! held the worker until it finished. The walk now has a work budget
//! (`zk::pdf_placement`), and this module is the second layer: the parse runs on
//! the blocking pool, at most [`MAX_CONCURRENT_PARSES`] at a time, so even a
//! document that spends its whole budget leaves the runtime free to serve
//! everything else.

use std::time::Duration;

use axum::http::StatusCode;

use super::types::{err, ApiError};

/// Redaction parses allowed to run at once. Each is bounded by the placement
/// work budget; the cap keeps a burst of them from taking every blocking thread.
const MAX_CONCURRENT_PARSES: usize = 2;

/// How long a request waits for a parse slot before it is told to retry.
const PARSE_QUEUE_TIMEOUT: Duration = Duration::from_secs(10);

static PARSE_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_PARSES);

/// Run `work` on the blocking pool under a parse slot, returning its result.
///
/// Answers `503` when no slot frees up within [`PARSE_QUEUE_TIMEOUT`], and `500`
/// if the blocking task itself fails (a parser panic, in builds that unwind).
pub(crate) async fn run_parse<T, F>(work: F) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(PARSE_QUEUE_TIMEOUT, PARSE_PERMITS.acquire())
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
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "redaction parse task failed");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the document parser failed",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_work_result() {
        assert_eq!(run_parse(|| Ok(7_u32)).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn passes_the_work_error_through() {
        let e = run_parse::<(), _>(|| Err(err(StatusCode::UNPROCESSABLE_ENTITY, "bad pdf")))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn a_panicking_parse_is_a_500_not_a_crash() {
        let e = run_parse::<(), _>(|| panic!("parser bug"))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::INTERNAL_SERVER_ERROR);
    }
}
