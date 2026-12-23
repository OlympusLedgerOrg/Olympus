//! Unit tests for the user-auth module (moved verbatim from the former
//! single-file `mod.rs` `#[cfg(test)] mod tests`).

use std::collections::HashSet;

use axum::http::StatusCode;

use super::helpers::{
    normalize_email, public_registration_scopes, validate_scopes, DEFAULT_EXPIRY_DAYS, VALID_SCOPES,
};
use super::types::{default_expiry, parse_expires};

#[test]
fn default_expiry_is_short_window_not_year_2099() {
    let exp_str = default_expiry();
    let parsed = parse_expires(&exp_str).expect("default_expiry must be well-formed");
    let now = crate::time_compat::now_naive_utc();
    let days = (parsed - now).whole_days();
    assert!(
        (DEFAULT_EXPIRY_DAYS - 1..=DEFAULT_EXPIRY_DAYS + 1).contains(&days),
        "default_expiry should land within ±1 day of DEFAULT_EXPIRY_DAYS \
         ({DEFAULT_EXPIRY_DAYS}); got {days} days from now"
    );
    // Belt-and-braces: the legacy sentinel year is never the default.
    assert!(
        !exp_str.starts_with("2099"),
        "default_expiry must not regress to the legacy year-2099 sentinel"
    );
}
#[test]
fn validate_scopes_rejects_unknown() {
    let allowed: HashSet<&str> = ["read", "verify"].iter().copied().collect();
    let res = validate_scopes(&["read".to_owned(), "bogus".to_owned()], &allowed, "test");
    assert!(res.is_err());
    let (status, _) = res.unwrap_err();
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn validate_scopes_rejects_out_of_context() {
    let allowed: HashSet<&str> = ["read", "verify"].iter().copied().collect();
    let res = validate_scopes(&["admin".to_owned()], &allowed, "test");
    assert!(res.is_err());
    let (status, _) = res.unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[test]
fn prove_is_a_known_scope_on_auth_routes() {
    // Regression: the /auth/* scope list had drifted to omit `prove`, so the
    // scope was a 400 "unknown" everywhere in user-auth while both admin
    // routes accepted it. After unification on VALID_API_SCOPES it must be
    // *known* (403 out-of-context when the route's allowed-set excludes it,
    // never 400 unknown) and grantable when the allowed-set contains it.
    assert!(
        VALID_SCOPES.contains(&"prove"),
        "user-auth VALID_SCOPES must alias the crate-wide list including `prove`"
    );
    let allowed: HashSet<&str> = ["read", "verify"].iter().copied().collect();
    let res = validate_scopes(&["prove".to_owned()], &allowed, "test");
    let (status, _) = res.unwrap_err();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "`prove` outside the allowed-set must be out-of-context (403), not unknown (400)"
    );
    let allowed: HashSet<&str> = VALID_SCOPES.iter().copied().collect();
    let granted = validate_scopes(&["prove".to_owned()], &allowed, "test").unwrap();
    assert_eq!(granted, vec!["prove"]);
}

#[test]
fn validate_scopes_deduplicates() {
    let allowed: HashSet<&str> = VALID_SCOPES.iter().copied().collect();
    let scopes = vec!["read".to_owned(), "read".to_owned(), "verify".to_owned()];
    let result = validate_scopes(&scopes, &allowed, "test").unwrap();
    assert_eq!(result, vec!["read", "verify"]);
}

#[test]
fn public_registration_never_grants_admin_even_with_dev_write_enabled() {
    for allow_dev_write in [false, true] {
        let err = public_registration_scopes(&["admin".to_owned()], allow_dev_write).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let scopes = vec!["read".to_owned(), "verify".to_owned()];
        assert_eq!(
            public_registration_scopes(&scopes, allow_dev_write).unwrap(),
            scopes
        );
    }
    let write = vec!["ingest".to_owned(), "commit".to_owned(), "write".to_owned()];
    assert_eq!(
        public_registration_scopes(&write, false).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(public_registration_scopes(&write, true).unwrap(), write);
}

#[test]
fn normalize_email_trims_and_lowercases() {
    // Storage and every lookup go through this; casing/whitespace variants
    // must collapse to one canonical form so they map to a single account
    // (paired with the case-insensitive UNIQUE index in migration 0046).
    assert_eq!(normalize_email("  Alice@Example.COM "), "alice@example.com");
    assert_eq!(normalize_email("alice@example.com"), "alice@example.com");
    assert_eq!(
        normalize_email("Alice@Example.COM"),
        normalize_email("alice@example.com")
    );
}

#[test]
fn first_operator_scopes_are_exactly_the_grantable_set() {
    // The desktop first operator must be able to write and administer, and
    // must not carry a scope string the rest of the system does not know.
    let mut granted: Vec<&str> = super::handlers::FIRST_OPERATOR_SCOPES.to_vec();
    let mut valid: Vec<&str> = VALID_SCOPES.to_vec();
    granted.sort();
    valid.sort();
    assert_eq!(granted, valid);
}

/// `DELETE /auth/me` checks a password without a key, so it must stop guesses
/// as early as login does, from the same budget.
#[tokio::test]
async fn account_deletion_spends_the_login_budget() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    // No database: the limiter runs first, and an admitted request gets 503.
    let mut state = crate::state::AppState::new(None);
    let limit = 3;
    state.reg_rate_limiter = std::sync::Arc::new(governor::RateLimiter::keyed(
        governor::Quota::per_minute(std::num::NonZeroU32::new(limit).expect("nonzero")),
    ));
    let app = super::router().with_state(state);
    let send = |method: &'static str, path: &'static str| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"email":"a@example.com","password":"guess"}"#,
            ))
            .expect("request");
        let app = app.clone();
        async move { app.oneshot(request).await.expect("response").status() }
    };
    for _ in 0..limit {
        assert_eq!(
            send("DELETE", "/auth/me").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert_eq!(
        send("DELETE", "/auth/me").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send("POST", "/auth/login").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A local process can pick any source address in 127.0.0.0/8, so a bucket per
/// address would hand it a fresh allowance of password guesses each time.
#[tokio::test]
async fn changing_loopback_address_does_not_refill_the_login_budget() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use std::net::SocketAddr;
    use tower::ServiceExt as _;

    // No database: the limiter runs first, and an admitted request gets 503.
    let mut state = crate::state::AppState::new(None);
    state.reg_rate_limiter = std::sync::Arc::new(governor::RateLimiter::keyed(
        governor::Quota::per_minute(std::num::NonZeroU32::new(3).expect("nonzero")),
    ));
    let app = super::router().with_state(state);
    let mut statuses = Vec::new();
    for source in [
        "127.0.0.1:1001",
        "127.0.0.2:1002",
        "127.9.8.7:1003",
        "127.0.0.3:1004",
        "[::1]:1005",
        "[::ffff:127.0.0.4]:1006",
    ] {
        let source: SocketAddr = source.parse().expect("source address");
        let request = Request::builder()
            .method("POST")
            .uri("/auth/login")
            .header("content-type", "application/json")
            .extension(ConnectInfo(source))
            .body(Body::from(
                r#"{"email":"a@example.com","password":"guess"}"#,
            ))
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        statuses.push(response.status());
    }
    let admitted = StatusCode::SERVICE_UNAVAILABLE;
    let limited = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(
        statuses,
        [admitted, admitted, admitted, limited, limited, limited]
    );
}
