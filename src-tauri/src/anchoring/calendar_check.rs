// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /anchors/calendars/reachability`: can this node reach its configured
//! OpenTimestamps calendars right now?
//!
//! Read-only. Each probe is a plain `GET` of the calendar's own address: it
//! submits no hash, stores nothing and changes no receipt. The answer says
//! whether a calendar replied, never whether a timestamp is confirmed.
//!
//! Admin-gated, because every call can make this node contact third parties.
//! Only the calendars in `OLYMPUS_ANCHOR_OTS_CALENDARS` are contacted, never an
//! address from the request, and never a redirect target
//! (see `build_http_client`). Results are reused for half a minute and
//! calls take turns, so repeated requests cannot turn into a stream of traffic.

use std::time::{Duration, Instant};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use serde_json::json;
use tokio::sync::Mutex;

use crate::api::middleware::auth::require_admin_auth;
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

/// Per calendar, covering DNS, TLS and the response headers. Calendars are
/// probed together, so this also bounds the whole check.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
/// The public calendars publish rate limits; one look per half minute is ample.
const REUSE_FOR: Duration = Duration::from_secs(30);

/// Why a calendar gave no HTTP answer. A fixed set, so no transport error text
/// (which can carry the request URL) reaches the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoAnswer {
    Timeout,
    /// DNS, routing, a refused connection or a failed TLS handshake.
    Connect,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarReachability {
    /// The calendar's address, without credentials, query or fragment.
    pub target: String,
    /// HTTP status of its answer. `null` when nothing answered. A redirect is
    /// reported as its 3xx status, not followed.
    pub http_status: Option<u16>,
    /// Set exactly when `http_status` is `null`.
    pub no_answer: Option<NoAnswer>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReachabilityReport {
    /// When the probes ran. Older than the request when a result was reused.
    pub checked_at: String,
    /// One entry per configured calendar, in order; empty when none is.
    pub calendars: Vec<CalendarReachability>,
}

async fn probe(http: &reqwest::Client, calendar: &str, timeout: Duration) -> CalendarReachability {
    let started = Instant::now();
    let result = http
        .get(format!("{}/", calendar.trim_end_matches('/')))
        .timeout(timeout)
        .send()
        .await;
    let (http_status, no_answer) = match result {
        // The status is the whole answer; the body is dropped unread.
        Ok(response) => (Some(response.status().as_u16()), None),
        Err(e) if e.is_timeout() => (None, Some(NoAnswer::Timeout)),
        Err(e) if e.is_connect() => (None, Some(NoAnswer::Connect)),
        Err(_) => (None, Some(NoAnswer::Other)),
    };
    CalendarReachability {
        target: super::redact_url(calendar),
        http_status,
        no_answer,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

struct Checked {
    calendars: Vec<String>,
    at: Instant,
    report: ReachabilityReport,
}

/// Runs at most one check at a time and remembers the last one.
struct Checker {
    last: Mutex<Option<Checked>>,
}

impl Checker {
    const fn new() -> Self {
        Self {
            last: Mutex::const_new(None),
        }
    }

    async fn check(
        &self,
        http: &reqwest::Client,
        calendars: &[String],
        timeout: Duration,
        reuse_for: Duration,
    ) -> ReachabilityReport {
        // Held across the probes: a second caller waits, then reuses the result.
        let mut last = self.last.lock().await;
        if let Some(checked) = last.as_ref() {
            if checked.calendars == calendars && checked.at.elapsed() < reuse_for {
                return checked.report.clone();
            }
        }
        let checked_at = crate::time_compat::utc_rfc3339(crate::time_compat::now_utc());
        let probes = calendars.iter().map(|c| probe(http, c, timeout));
        let report = ReachabilityReport {
            checked_at,
            calendars: futures_util::future::join_all(probes).await,
        };
        *last = Some(Checked {
            calendars: calendars.to_vec(),
            at: Instant::now(),
            report: report.clone(),
        });
        report
    }
}

static CHECKER: Checker = Checker::new();

async fn get_reachability(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ReachabilityReport>, ApiError> {
    let pool = state.pool.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "detail": "Database unavailable." })),
        )
    })?;
    require_admin_auth(&headers, pool).await?;
    let report = CHECKER
        .check(
            &state.anchor_http,
            &state.anchoring.ots_calendars,
            PROBE_TIMEOUT,
            REUSE_FOR,
        )
        .await;
    Ok(Json(report))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/anchors/calendars/reachability", get(get_reachability))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const LONG: Duration = Duration::from_secs(5);

    async fn calendar(response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    /// An address nothing listens on: bound once to reserve it, then released.
    fn closed_address() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    #[tokio::test]
    async fn reports_each_calendar_in_order_and_an_error_status_as_an_answer() {
        let up = calendar(ResponseTemplate::new(200)).await;
        let failing = calendar(ResponseTemplate::new(503)).await;
        let targets = [up.uri(), closed_address(), failing.uri()];
        let http = crate::anchoring::build_http_client(LONG);

        let report = Checker::new().check(&http, &targets, LONG, LONG).await;

        let seen: Vec<_> = report
            .calendars
            .iter()
            .map(|c| (c.http_status, c.no_answer))
            .collect();
        assert_eq!(
            seen,
            [
                (Some(200), None),
                (None, Some(NoAnswer::Connect)),
                (Some(503), None),
            ]
        );
    }

    #[tokio::test]
    async fn a_slow_calendar_is_a_timeout_not_a_connection_failure() {
        let slow = calendar(ResponseTemplate::new(200).set_delay(LONG)).await;
        let http = crate::anchoring::build_http_client(LONG);
        let seen = probe(&http, &slow.uri(), Duration::from_millis(100)).await;
        assert_eq!(seen.http_status, None);
        assert_eq!(seen.no_answer, Some(NoAnswer::Timeout));
    }

    /// The probe must submit nothing: no hash, no body, no calendar API path.
    #[tokio::test]
    async fn sends_one_bodyless_get_of_the_calendar_address() {
        let up = calendar(ResponseTemplate::new(200)).await;
        let http = crate::anchoring::build_http_client(LONG);
        probe(&http, &format!("{}/", up.uri()), LONG).await;

        let requests = up.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method.as_str(), "GET");
        assert_eq!(requests[0].url.path(), "/");
        assert!(requests[0].body.is_empty());
    }

    #[tokio::test]
    async fn reports_a_redirect_without_following_it() {
        let elsewhere = calendar(ResponseTemplate::new(200)).await;
        let moved =
            calendar(ResponseTemplate::new(302).insert_header("location", elsewhere.uri())).await;
        let http = crate::anchoring::build_http_client(LONG);
        let seen = probe(&http, &moved.uri(), LONG).await;
        assert_eq!(seen.http_status, Some(302));
        assert!(elsewhere.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_and_repeated_checks_reuse_one_result() {
        let up = calendar(ResponseTemplate::new(200)).await;
        let targets = [up.uri()];
        let http = crate::anchoring::build_http_client(LONG);
        let checker = Checker::new();

        let (first, second) = tokio::join!(
            checker.check(&http, &targets, LONG, LONG),
            checker.check(&http, &targets, LONG, LONG),
        );
        assert_eq!(first, second);
        assert_eq!(up.received_requests().await.unwrap().len(), 1);

        // Past the reuse window it looks again.
        checker.check(&http, &targets, LONG, Duration::ZERO).await;
        assert_eq!(up.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn no_configured_calendar_is_an_empty_list() {
        let http = crate::anchoring::build_http_client(LONG);
        let report = Checker::new().check(&http, &[], LONG, LONG).await;
        assert!(report.calendars.is_empty());
    }

    #[test]
    fn the_response_names_a_target_without_its_secrets() {
        let entry = CalendarReachability {
            target: crate::anchoring::redact_url("https://cal.example/x?token=abc"),
            http_status: None,
            no_answer: Some(NoAnswer::Connect),
            elapsed_ms: 3,
        };
        assert_eq!(
            serde_json::to_value(entry).unwrap(),
            json!({
                "target": "https://cal.example/x",
                "http_status": null,
                "no_answer": "connect",
                "elapsed_ms": 3,
            })
        );
    }

    #[tokio::test]
    async fn returns_503_without_db() {
        let result = get_reachability(State(AppState::new(None)), HeaderMap::new()).await;
        assert_eq!(result.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    }
}
