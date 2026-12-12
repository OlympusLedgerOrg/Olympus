//! Olympus-native Soulbound Tokens (SBTs).
//!
//! Every credential row is signed with the issuer's SLH-DSA-SHA2-256s key
//! (ADR-0048 step 3, [`pq`]) at issue time and (when revoked) again at
//! revocation time. Anyone holding the issuer's public key can re-verify the
//! credential offline — no contact with the Olympus node required, no
//! blockchain. The issuer is named by the key ID inside the signature.
//!
//! Wire shape
//! ----------
//! A credential is uniquely identified by `commit_id`:
//!
//! ```text
//! commit_id = BLAKE3(
//!     "OLY:SBT:V1"
//!     | len(holder_key) || holder_key
//!     | len(credential_type) || credential_type
//!     | issued_at_unix (BE i64)
//!     | len(details_canonical_json) || details_canonical_json
//! )
//! ```
//!
//! `details` is canonicalised by the `olympus-crypto` `canonical` module —
//! JCS/RFC 8785 structure plus two Olympus divergences: NFC normalization of
//! keys and string values, and exact-decimal numbers instead of ECMAScript
//! doubles. A stock JCS library therefore does **not** reproduce these bytes;
//! `crates/olympus-crypto/src/canonical.rs` is authoritative. Key ordering
//! still never changes the digest. The signature is over an
//! `OLY:SBT:PQ:ISSUE:V1` digest binding the suite, key ID and commit_id
//! (`olympus_crypto::sbt_pq`).
//!
//! Routes
//! ------
//! * `POST /credentials` — issue (scope: admin).
//! * `GET /credentials/{id}` — read with signatures attached.
//! * `GET /credentials?holder=..&type=..` — list, optionally filtered.
//! * `POST /credentials/{id}/revoke` — revoke (admin scope).
//! * `POST /credentials/{id}/verify` — server-side re-verify (debugging
//!   convenience; the real check is offline against the issuer's key).
//!
//! Module layout (pure code-motion split, no behavioral change):
//! * [`issue`] — `POST /credentials` (plaintext / Pedersen-commit / quorum)
//! * [`read`] — `GET /credentials` + `GET /credentials/{id}`
//! * [`revoke`] — `POST /credentials/{id}/revoke`
//! * [`verify`] — `POST /credentials/{id}/verify`
//! * [`quorum`] — quorum-issuance support (V3 roster, peer approvals)
//! * [`pq`] — SLH-DSA signing, trusted keys and quorum V3 verification
//! * [`crypto`] — commit-id construction (domain separation)
//! * [`types`] — `CredentialRow` / `CredentialView`

use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde_json::json;

use crate::api::middleware::auth::AuthenticatedKey;
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(json!({ "detail": detail })))
}

/// Log a DB error internally and return a generic message to the client —
/// avoids leaking driver/schema internals (audit TOB-OLY-07).
fn db_err(e: impl std::fmt::Display) -> ApiError {
    tracing::error!("credentials DB error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

fn db_or_503(state: &AppState) -> Result<&sqlx::PgPool, ApiError> {
    state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"))
}

/// Authorize an authority-level credential operation (issue / revoke).
///
/// Audit M-3: credential issuance is the most security-sensitive authority
/// action in the system — an `authority_sbt` minted here itself confers
/// scopes via the SBT scope resolver (`auth::resolve_sbt_scopes`). Gating it
/// on the `admin` *scope* alone let a `role = 'user'` key that had merely
/// been granted the admin scope (directly, or transitively via an
/// `authority_sbt`) mint further authority credentials — a self-bootstrap
/// path. We now additionally require an authority *role* on the owning user,
/// matching the role-AND-scope bar that `require_admin_auth` enforces on the
/// rest of the `/admin/*` surface.
///
/// Accepted roles are `admin` and `system`: `system` is the bootstrap
/// identity surfaced to the desktop operator (it legitimately drives
/// credential issuance — see `bootstrap::ensure_system_api_key`), and
/// `admin` is any operator-promoted user. A plain `role = 'user'` key is
/// refused even if it carries the admin scope. `auth.scopes` already unions
/// the SBT-derived scopes (the `AuthenticatedKey` extractor resolves them),
/// so the scope check here is complete without a second SBT lookup.
async fn require_admin(pool: &sqlx::PgPool, auth: &AuthenticatedKey) -> Result<(), ApiError> {
    if !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope: 'admin'",
        ));
    }
    // `users.id` is VARCHAR(36) (migration 0010); bind the Uuid and cast the
    // column to text, mirroring the established pattern in `user_auth`.
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = $1::text")
        .bind(auth.user_id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?;
    match role.as_deref() {
        Some("admin") | Some("system") => Ok(()),
        _ => Err(err(
            StatusCode::FORBIDDEN,
            "credential operation requires an authority role (admin or system)",
        )),
    }
}

mod crypto;
mod issue;
pub(crate) mod pq;
mod quorum;
mod read;
mod revoke;
mod types;
mod verify;

// Re-export the digest helpers consumed elsewhere in the crate so existing
// `crate::api::credentials::{compute_commit_id, ...}` paths keep resolving
// after the split (bootstrap, federation co-sign, auth, ZK manifest,
// trusted-issuers).
pub(crate) use crypto::parse_fr_decimal;
pub use crypto::{compute_commit_id, compute_commit_id_for_commitment};
pub(crate) use types::details_expired;

use issue::issue_credential;
use read::{get_credential, list_credentials};
use revoke::revoke_credential;
#[cfg(feature = "federation")]
use verify::verify_credential_public;
use verify::{verify_credential, CREDENTIAL_VERIFY_BODY_LIMIT};

// ── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/credentials", post(issue_credential).get(list_credentials))
        .route("/credentials/{id}", get(get_credential))
        .route("/credentials/{id}/revoke", post(revoke_credential))
        .route(
            "/credentials/{id}/verify",
            post(verify_credential).layer(DefaultBodyLimit::max(CREDENTIAL_VERIFY_BODY_LIMIT)),
        )
}

/// Public transparency subset of credential routes mounted on the federation
/// Tor onion service. Only `POST /credentials/{id}/verify` is exposed — it
/// returns validity booleans, never row contents.
///
/// The credential GETs (`list_credentials`, `get_credential`) are
/// deliberately NOT on the onion service: as of audit M-1 they are
/// admin-scoped (raw rows expose holder keys, issuer pubkeys, signatures and
/// details), so they belong on the local listener only — not the public
/// federation surface. Issuance and revocation are likewise excluded
/// (authority-bound mutations). Mounting only `verify` keeps the Tor surface
/// to genuinely-public transparency.
#[cfg(feature = "federation")]
pub fn public_router() -> Router<AppState> {
    Router::new().route(
        "/credentials/{id}/verify",
        post(verify_credential_public).layer(DefaultBodyLimit::max(CREDENTIAL_VERIFY_BODY_LIMIT)),
    )
}

/// Audit Slice 10 M1: the Tor credential-verify route must refuse an
/// oversized body at the extractor (413, before parse/DB/SLH-DSA work),
/// while legitimate bodies — empty, or a maximal opening — reach the
/// handler. The poolless test state answers 503, which only a routed,
/// admitted request gets.
#[cfg(all(test, feature = "federation"))]
mod federation_router_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn status_of(body: Body) -> StatusCode {
        public_router()
            .with_state(AppState::new(None))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/credentials/cred-1/verify")
                    .header("content-type", "application/json")
                    .body(body)
                    .expect("request builds"),
            )
            .await
            .expect("router is infallible")
            .status()
    }

    #[tokio::test]
    async fn credential_verify_route_caps_body_before_handler() {
        assert_eq!(
            status_of(Body::empty()).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "bodyless verify is legitimate and must reach the handler"
        );

        let opening = serde_json::json!({
            "opening": { "m": "9".repeat(77), "r": "9".repeat(77) }
        })
        .to_string();
        assert_eq!(
            status_of(Body::from(opening)).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "maximal legitimate opening must reach the handler"
        );

        let oversized = serde_json::json!({
            "opening": { "m": "9".repeat(CREDENTIAL_VERIFY_BODY_LIMIT), "r": "1" }
        })
        .to_string();
        assert_eq!(
            status_of(Body::from(oversized)).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "oversized credential-verify body must be refused before the handler"
        );
    }
}
