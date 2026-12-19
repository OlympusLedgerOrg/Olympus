#[cfg(feature = "federation")]
use axum::Extension;
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderName, Method, Request, StatusCode},
    middleware::{from_fn, from_fn_with_state, Next},
    response::Response,
    routing::get,
    Router,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::timeout::TimeoutLayer;

use crate::api::{
    admin, admin_users, checkpoint_bundle, credentials, ingest, keys, ledger, monitor, redaction,
    shards, smt_stats, user_auth, zk,
};
use crate::routes::public_stats;
use crate::state::AppState;
#[cfg(feature = "federation")]
use crate::state::RateLimitOrigin;

mod handlers;

/// Global per-request wall-clock budget for everything that isn't ZK proving.
/// Sized to comfortably cover any legitimate handler (DB queries, multipart
/// upload up to 128 MB on a slow loopback) while still cutting off
/// slow-loris-style stalls. Audit finding F-1.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Longer budget for `/zk/prove`, which runs the RISC Zero canonicalization
/// prover (ADR-0045 step 5; the Groth16 prove it replaced took ~55 s on modest
/// hardware). The handler's own matching timeout returns 504 at the same
/// budget. Audit finding F-1.
const ZK_PROVE_TIMEOUT: Duration = Duration::from_secs(300);
const DEV_API_PORT: u16 = 3737;

/// Body-size cap for the unauthenticated auth surface (login / register /
/// recovery / reissue). These bodies are small JSON objects; 64 KiB is ample
/// headroom for an email, password, name, and scope list while keeping the
/// global 128 MB ingest budget away from endpoints reachable before
/// authentication. (Audit: route-specific body budgets.)
const AUTH_BODY_LIMIT: usize = 64 * 1024;

#[cfg(feature = "federation")]
const TOR_MAX_HEADER_COUNT: usize = 64;
#[cfg(feature = "federation")]
const TOR_MAX_HEADER_BYTES: usize = 32 * 1024;
#[cfg(feature = "federation")]
const TOR_MAX_URI_BYTES: usize = 8 * 1024;

pub async fn start(state: AppState) -> Result<SocketAddr, std::io::Error> {
    // Allow overriding the port via env var. In explicit development mode,
    // prefer a stable port so Vite can proxy /health and API routes even if
    // Tauri IPC discovery is unavailable; fall back to ephemeral if the dev
    // port is already in use. Production remains ephemeral unless configured.
    let explicit_port = std::env::var("OLYMPUS_API_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok());
    let port = explicit_port.unwrap_or_else(|| {
        if crate::env::is_development() {
            DEV_API_PORT
        } else {
            0
        }
    });
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(e) if explicit_port.is_none() && port == DEV_API_PORT => {
            tracing::warn!(
                "development API port {DEV_API_PORT} unavailable ({e}); falling back to an ephemeral port"
            );
            let fallback_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let fallback_addr = fallback_listener.local_addr()?;
            tracing::warn!(
                "ephemeral port fallback: bound to {}. \
                 NOTE: plain-browser Vite dev (pnpm dev in a browser tab) requires \
                 VITE_API_BASE=http://127.0.0.1:{} to sync the proxy target. \
                 The normal 'cargo tauri dev' webview flow uses Tauri IPC and is unaffected.",
                fallback_addr,
                fallback_addr.port()
            );
            fallback_listener
        }
        Err(e) => return Err(e),
    };
    let addr = listener.local_addr()?;

    // Defense in depth: confirm we actually bound to loopback. The per-IP
    // rate limiter's correctness assumes 127.0.0.1-only (audit M-6 / F-10);
    // if a future refactor accidentally surfaces this on 0.0.0.0 the limiter
    // collapses to one bucket for all remote callers. Fail closed.
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!(
                "refusing to start: Axum server bound to non-loopback address {} \
                 — per-IP rate limiting assumes loopback-only (audit F-10)",
                addr
            ),
        ));
    }

    let _redaction_staging_reaper =
        redaction::staging::spawn_redaction_staging_reaper(state.redaction_staging.clone());
    let router = build_router(state);
    tokio::spawn(async move {
        // Don't `.expect()` here: a panic in a detached task is confined to the
        // task and never reaches the caller (which already returned Ok(addr)),
        // leaving a silently-dead listener. Log loudly instead so the failure is
        // at least visible in the desktop's tracing output.
        if let Err(e) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!("axum server exited unexpectedly: {e}");
        }
    });
    Ok(addr)
}

/// Bind a second loopback listener serving only the verify/read subset of the
/// API plus the federation peer protocol, and return its address. The Tor
/// hidden service proxies inbound onion streams to *this* port instead of the
/// full router's port, so `/admin/*`, `/auth/*`, `/key/*`, `/zk/prove`, and
/// every write endpoint stay off the Tor surface entirely. The full router
/// remains bound to its own loopback port for the local desktop UI.
#[cfg(feature = "federation")]
pub async fn start_tor_listener(state: AppState) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("refusing to start: Tor-facing listener bound to non-loopback address {addr}"),
        ));
    }
    let router = build_tor_router(state);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!("tor-facing axum server exited unexpectedly: {e}");
        }
    });
    Ok(addr)
}

/// CORS-allowed origins. Tauri webview origins are fixed. Local Vite dev
/// origins are allowed only under explicit development mode. Any other browser
/// origin must be explicitly listed in `CORS_ORIGINS` (comma-separated, exact
/// origins; `*` is ignored).
fn configured_cors_origins() -> Vec<Vec<u8>> {
    let raw = match std::env::var("CORS_ORIGINS") {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => return Vec::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            tracing::warn!("CORS_ORIGINS is not valid Unicode; ignoring extra browser origins");
            return Vec::new();
        }
    };

    raw.split(',')
        .filter_map(|origin| {
            let origin = origin.trim();
            if origin.is_empty() {
                return None;
            }
            if origin == "*" {
                tracing::warn!("ignoring wildcard CORS_ORIGINS entry");
                return None;
            }
            Some(origin.as_bytes().to_vec())
        })
        .collect()
}

fn is_tauri_origin(origin: &[u8]) -> bool {
    origin == b"tauri://localhost"
        || origin == b"http://tauri.localhost"
        || origin == b"https://tauri.localhost"
}

fn is_vite_dev_origin(origin: &[u8]) -> bool {
    origin == b"http://127.0.0.1:5173" || origin == b"http://localhost:5173"
}

/// The browser origins this server answers: the one list behind both the CORS
/// headers and [`refuse_cross_site`], so the two cannot disagree.
#[derive(Clone)]
struct AllowedOrigins {
    vite_dev: bool,
    configured: Arc<[Vec<u8>]>,
}

impl AllowedOrigins {
    fn from_env() -> Self {
        Self {
            vite_dev: crate::env::is_development(),
            configured: configured_cors_origins().into(),
        }
    }

    fn contains(&self, origin: &[u8]) -> bool {
        is_tauri_origin(origin)
            || (self.vite_dev && is_vite_dev_origin(origin))
            || self.configured.iter().any(|allowed| allowed == origin)
    }
}

/// Whether a browser says another site made this request, and that site is not
/// an allowed origin.
///
/// `Sec-Fetch-Site` is set by the browser and page script cannot change it.
/// `same-site` is refused too: on loopback it means another local port. The
/// desktop webview is itself cross-site (`tauri.localhost` to `127.0.0.1`), so
/// an allowed `Origin` passes. Non-browser clients do not send the header and
/// are unaffected; this is not authentication.
fn is_foreign_browser_request(headers: &HeaderMap, allowed: &AllowedOrigins) -> bool {
    let from_elsewhere = headers
        .get_all("sec-fetch-site")
        .iter()
        .any(|site| !matches!(site.as_bytes(), b"same-origin" | b"none"));
    from_elsewhere
        && !headers
            .get(header::ORIGIN)
            .is_some_and(|origin| allowed.contains(origin.as_bytes()))
}

/// Refuse requests that other websites make through the operator's browser.
///
/// CORS stops a page reading a response, but the request still runs, and a
/// plain `GET` carries no `Origin` to check. Refusing here also keeps such
/// requests away from the handlers and the loopback rate-limit budget.
async fn refuse_cross_site(
    State(allowed): State<AllowedOrigins>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if is_foreign_browser_request(req.headers(), &allowed) {
        // Debug, not warn: the page making the requests controls how many.
        tracing::debug!("refused a cross-site browser request");
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(axum::body::Body::empty())
            .expect("static response");
    }
    next.run(req).await
}

/// Defense-in-depth against DNS rebinding: even with CORS in place, reject any
/// request whose `Host` header is not loopback. CORS keeps browsers honest
/// about their own Origin, but a remote attacker controlling a DNS name that
/// resolves to 127.0.0.1 in the target's resolver can still aim cross-context
/// requests at the embedded server. The Host header carries the name the
/// caller resolved, so refusing anything outside `127.0.0.1` / `[::1]` /
/// `localhost` closes that vector regardless of Origin handling. Audit M-API-1.
async fn validate_loopback_host(req: Request<axum::body::Body>, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Strip optional `:port` suffix; compare against the loopback hostnames
    // we actually bind. IPv6 literals arrive as `[::1]:port`.
    let host_only = if let Some(stripped) = host.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    let ok = matches!(host_only, "127.0.0.1" | "::1" | "localhost");
    if !ok {
        tracing::warn!("rejected non-loopback Host header: {host:?}");
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(axum::body::Body::empty())
            .expect("static response");
    }
    next.run(req).await
}

/// Application-level header budget for the anonymous onion listener. Hyper's
/// parser has its own protocol bounds; this tighter aggregate cap prevents a
/// parsed request from carrying attacker-sized header state through Axum and
/// into authentication/database middleware.
#[cfg(feature = "federation")]
async fn validate_tor_headers(
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if req.headers().len() > TOR_MAX_HEADER_COUNT || req.uri().to_string().len() > TOR_MAX_URI_BYTES
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let total = req
        .headers()
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        });
    if total.is_none_or(|bytes| bytes > TOR_MAX_HEADER_BYTES) {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    Ok(next.run(req).await)
}

fn cors_layer(allowed: AllowedOrigins) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            allowed.contains(origin.as_bytes())
        }))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("x-api-key"),
        ])
        .max_age(Duration::from_secs(3600))
}

fn build_router(state: AppState) -> Router {
    let allowed_origins = AllowedOrigins::from_env();
    let signed_admin_gate_state = state.clone();
    let preauth_rate_limit_state = state.clone();

    // Build /zk/prove on its own sub-router with the longer timeout BEFORE
    // merging into the global stack. Axum layers apply outside-in, so if we
    // put the long timeout on a route and the short timeout on the parent
    // router, the short timeout wraps everything and wins. Splitting routers
    // lets each subset have its own effective request timeout.
    // (Audit F-1.)
    let prove_router = zk::router().layer(TimeoutLayer::with_status_code(
        axum::http::StatusCode::GATEWAY_TIMEOUT,
        ZK_PROVE_TIMEOUT,
    ));

    let fast_router = Router::new()
        .route("/health", get(handlers::health)) // generic status only; raw db error is never echoed (handler is shared with the Tor router)
        // Both paths for compat: /public/stats (dev/health) and the versioned
        // /v1/public/stats (matches the Python API mount and what api.ts calls).
        .route("/public/stats", get(public_stats::get_public_stats))
        .route("/v1/public/stats", get(public_stats::get_public_stats))
        // Auth routes carry only small JSON bodies (email/password/scopes).
        // Cap them well below the global 128 MB ingest budget so the
        // unauthenticated login/register/recovery surface cannot be used as a
        // heap-exhaustion vector. Applied to the auth sub-router so the limit
        // sits closer to the handler and overrides the outer default for these
        // routes only. (Audit: route-specific body budgets.)
        .merge(user_auth::router().layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT)))
        .merge(keys::router())
        .merge(ingest::router())
        .merge(ledger::router())
        .merge(monitor::router())
        .merge(redaction::router())
        .merge(admin::router())
        .merge(admin_users::router())
        .merge(checkpoint_bundle::router())
        .merge(shards::router())
        .merge(smt_stats::router())
        .merge(credentials::router())
        .merge(crate::anchoring::api::router())
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ));
    #[cfg(feature = "federation")]
    let fast_router = fast_router
        .merge(
            crate::federation::api::tor_router().layer(TimeoutLayer::with_status_code(
                axum::http::StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            )),
        )
        .merge(
            crate::federation::api::admin_router().layer(TimeoutLayer::with_status_code(
                axum::http::StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            )),
        );

    Router::new()
        .merge(fast_router)
        .merge(prove_router)
        .fallback(handlers::not_implemented)
        .with_state(state)
        .layer(DefaultBodyLimit::max(128 * 1024 * 1024)) // 128 MB
        .layer(cors_layer(allowed_origins.clone()))
        .layer(from_fn_with_state(
            signed_admin_gate_state,
            crate::api::middleware::signed_request::require_signed_admin_mutation_if_configured,
        ))
        .layer(from_fn_with_state(
            preauth_rate_limit_state,
            crate::api::middleware::auth::rate_limit_auth_attempts,
        ))
        .layer(from_fn_with_state(allowed_origins, refuse_cross_site))
        .layer(from_fn(validate_loopback_host))
}

/// Router served on the Tor-facing loopback listener. Carries only the
/// read/verify subset of each API module plus the federation peer protocol
/// (`tor_router`: identity / checkpoint / cosign). Deliberately omits the
/// federation `admin_router`, `/zk/prove`, and all admin/auth/key/write
/// routes so reaching the onion service can never reach a mutating or
/// authority-bound endpoint. Keeps the same loopback-host + body-limit + CORS
/// layers as the full router; inbound onion streams arrive from 127.0.0.1 with
/// a loopback `Host` header, so `validate_loopback_host` still passes.
/// `refuse_cross_site` is left out: this surface is public, and following a
/// link to it from another site is legitimate.
#[cfg(feature = "federation")]
fn build_tor_router(state: AppState) -> Router {
    let preauth_rate_limit_state = state.clone();
    let public = Router::new()
        .route("/health", get(handlers::health))
        .route("/public/stats", get(public_stats::get_public_stats))
        .route("/v1/public/stats", get(public_stats::get_public_stats))
        .merge(zk::public_router())
        .merge(ledger::public_router())
        .merge(monitor::public_router())
        .merge(credentials::public_router())
        .merge(ingest::public_router())
        .merge(crate::federation::api::tor_router())
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ));

    Router::new()
        .merge(public)
        .fallback(handlers::not_implemented)
        .with_state(state)
        .layer(DefaultBodyLimit::max(128 * 1024 * 1024)) // 128 MB
        .layer(cors_layer(AllowedOrigins::from_env()))
        .layer(from_fn(validate_tor_headers))
        .layer(from_fn_with_state(
            preauth_rate_limit_state,
            crate::api::middleware::auth::rate_limit_auth_attempts,
        ))
        .layer(Extension(RateLimitOrigin::Tor))
        .layer(from_fn(validate_loopback_host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    fn test_state() -> AppState {
        AppState::new(None)
    }

    #[tokio::test]
    async fn server_binds_and_returns_addr() {
        let addr = start(test_state()).await.expect("server should start");
        assert_eq!(addr.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
        assert!(addr.port() > 0);
    }

    #[tokio::test]
    async fn health_endpoint_returns_200() {
        let addr = start(test_state()).await.expect("server should start");
        let url = format!("http://{}/health", addr);
        let mut last_err = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            match reqwest::get(&url).await {
                Ok(resp) => {
                    assert_eq!(resp.status(), 200);
                    let body: serde_json::Value = resp.json().await.expect("json body");
                    assert_eq!(body["release"]["stage"], "pre-v1");
                    assert_eq!(body["release"]["production_trust_ready"], false);
                    assert_eq!(body["release"]["data_durability"], "development-disposable");
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        panic!("health endpoint never responded: {:?}", last_err);
    }

    #[tokio::test]
    async fn health_does_not_leak_db_error_detail() {
        // The handler is shared with the Tor hidden-service router, so a
        // failed-DB /health response must NOT echo the raw error string
        // (recon material for anonymous onion clients). It returns a generic
        // `db: "failed"` status; the detail stays on the local `get_db_error`
        // IPC path.
        let secret = "embedded-postgres-secret-path-/tmp/xyzzy-should-not-leak";
        let state = AppState::new_with_error(None, Some(secret.to_string()));
        let addr = start(state).await.expect("server should start");
        let url = format!("http://{}/health", addr);
        let mut last_err = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            match reqwest::get(&url).await {
                Ok(resp) => {
                    assert_eq!(resp.status(), 503);
                    let body = resp.text().await.expect("body");
                    assert!(
                        body.contains("\"db\":\"failed\""),
                        "must report db failed: {body}"
                    );
                    // Parse JSON and assert "error" key is absent.
                    let json: serde_json::Value =
                        serde_json::from_str(&body).expect("response must be valid JSON");
                    assert!(
                        !json.as_object().unwrap().contains_key("error"),
                        "response must not contain an 'error' key: {body}"
                    );
                    // Defense-in-depth: also check the raw secret substring is not present.
                    assert!(
                        !body.contains(secret),
                        "must not leak raw db error detail: {body}"
                    );
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        panic!("health endpoint never responded: {:?}", last_err);
    }

    #[tokio::test]
    async fn public_stats_returns_503_without_db() {
        let addr = start(test_state()).await.expect("server should start");
        let url = format!("http://{}/public/stats", addr);
        let mut last_err = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            match reqwest::get(&url).await {
                Ok(resp) => {
                    assert_eq!(resp.status(), 503);
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        panic!("stats endpoint never responded: {:?}", last_err);
    }

    #[tokio::test]
    async fn rejects_spoofed_host_header() {
        // Audit M-API-1: requests with a non-loopback Host must be rejected
        // with 403, even though the TCP connection itself is on loopback.
        let addr = start(test_state()).await.expect("server should start");
        let url = format!("http://{}/health", addr);
        let client = reqwest::Client::new();
        // Retry briefly while the server warms up.
        let mut last = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            match client
                .get(&url)
                .header("Host", "evil.example.com")
                .send()
                .await
            {
                Ok(resp) => {
                    assert_eq!(resp.status(), 403, "spoofed Host must be rejected");
                    return;
                }
                Err(e) => last = Some(e),
            }
        }
        panic!("server never responded: {:?}", last);
    }

    #[tokio::test]
    async fn accepts_loopback_host_header() {
        let addr = start(test_state()).await.expect("server should start");
        let url = format!("http://{}/health", addr);
        let client = reqwest::Client::new();
        let mut last = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            // Default reqwest sends `127.0.0.1:PORT` as Host — must pass.
            match client.get(&url).send().await {
                Ok(resp) => {
                    assert_eq!(resp.status(), 200);
                    return;
                }
                Err(e) => last = Some(e),
            }
        }
        panic!("server never responded: {:?}", last);
    }

    #[test]
    fn only_allowed_origins_may_call_from_another_site() {
        let allowed = |vite_dev| AllowedOrigins {
            vite_dev,
            configured: vec![b"https://ops.example".to_vec()].into(),
        };
        let refused = |vite_dev, pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(*name, value.parse().expect("header value"));
            }
            is_foreign_browser_request(&headers, &allowed(vite_dev))
        };
        const SITE: &str = "sec-fetch-site";

        // Non-browser clients, the same-origin dev proxy, and a typed address.
        assert!(!refused(false, &[]));
        assert!(!refused(false, &[(SITE, "same-origin")]));
        assert!(!refused(false, &[(SITE, "none")]));

        // Another site, another local port, and a value this code does not know.
        for site in ["cross-site", "same-site", "future-value"] {
            assert!(refused(true, &[(SITE, site)]), "{site} without Origin");
            for origin in [
                "https://evil.example",
                "null",
                "http://localhost:9999",
                "http://127.0.0.1:5173.evil.example",
            ] {
                assert!(
                    refused(true, &[(SITE, site), ("origin", origin)]),
                    "{site} from {origin}"
                );
            }
            for origin in [
                "tauri://localhost",
                "http://tauri.localhost",
                "https://tauri.localhost",
                "https://ops.example",
            ] {
                assert!(
                    !refused(false, &[(SITE, site), ("origin", origin)]),
                    "{site} from {origin}"
                );
            }
        }

        // The Vite origin is trusted in development only.
        let vite = [(SITE, "cross-site"), ("origin", "http://127.0.0.1:5173")];
        assert!(!refused(true, &vite));
        assert!(refused(false, &vite));

        // One safe value cannot hide a foreign one.
        assert!(refused(false, &[(SITE, "none"), (SITE, "cross-site")]));
    }

    #[tokio::test]
    async fn router_refuses_cross_site_requests_but_serves_the_desktop_webview() {
        // `start` binds before it returns, so the first connection queues.
        let addr = start(test_state()).await.expect("server should start");
        let client = reqwest::Client::new();
        let status = |method: Method, path: &'static str, origin: Option<&'static str>| {
            let mut request = client
                .request(method, format!("http://{addr}{path}"))
                .header("Sec-Fetch-Site", "cross-site");
            if let Some(origin) = origin {
                request = request.header("Origin", origin);
            }
            async move { request.send().await.expect("response").status() }
        };

        for path in ["/health", "/v1/public/stats", "/no-such-route"] {
            assert_eq!(status(Method::GET, path, None).await, 403, "{path}");
        }
        let evil = Some("https://evil.example");
        assert_eq!(status(Method::POST, "/auth/login", evil).await, 403);
        assert_eq!(status(Method::OPTIONS, "/admin/shards", evil).await, 403);

        let webview = Some("http://tauri.localhost");
        assert_eq!(status(Method::GET, "/health", webview).await, 200);
        assert_eq!(status(Method::GET, "/no-such-route", webview).await, 501);
    }

    #[tokio::test]
    async fn v1_public_stats_returns_503_without_db() {
        let addr = start(test_state()).await.expect("server should start");
        let url = format!("http://{}/v1/public/stats", addr);
        let mut last_err = None;
        for attempt in 0..10u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10 * (1 << attempt))).await;
            match reqwest::get(&url).await {
                Ok(resp) => {
                    assert_eq!(resp.status(), 503);
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        panic!("v1 stats endpoint never responded: {:?}", last_err);
    }

    #[cfg(feature = "federation")]
    #[tokio::test]
    async fn tor_verification_routes_do_not_require_local_api_key() {
        let addr = start_tor_listener(test_state())
            .await
            .expect("Tor-facing listener should start");
        let client = reqwest::Client::new();

        let zk = client
            .post(format!("http://{addr}/zk/verify"))
            .json(&serde_json::json!({
                "circuit": "not-a-circuit",
                "proofJson": "{}",
                "publicSignals": []
            }))
            .send()
            .await
            .expect("Tor ZK verifier response");
        assert_eq!(zk.status(), StatusCode::BAD_REQUEST);

        let credential = client
            .post(format!("http://{addr}/credentials/missing/verify"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("Tor credential verifier response");
        assert_eq!(credential.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[cfg(feature = "federation")]
    #[tokio::test]
    async fn tor_listener_rejects_oversized_header_sets() {
        let addr = start_tor_listener(test_state())
            .await
            .expect("Tor-facing listener should start");
        let client = reqwest::Client::new();
        let mut request = client.get(format!("http://{addr}/health"));
        for index in 0..TOR_MAX_HEADER_COUNT {
            let name = HeaderName::from_bytes(format!("x-audit-{index}").as_bytes())
                .expect("valid test header name");
            request = request.header(name, "x");
        }
        let response = request.send().await.expect("Tor header-limit response");
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
    }
}
