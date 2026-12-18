//! ADR-0036 signed request envelope extractor.
//!
//! The [`VerifiedSignedRequest`] extractor is available for typed handlers, and
//! the router also wires a middleware gate for high-risk admin mutations.
//! Production requires an ADR-0036 envelope in addition to the existing admin
//! API-key header; development may opt in explicitly.
//!
//! The signed message binds method and path, not the query string
//! (audit L6). Rather than silently leaving an unsigned channel a handler
//! could read, signed routes refuse a non-empty query outright: binding
//! the query into the signed message would be a protocol change for
//! existing signers, while no signed-admin handler consumes a query, so
//! refusal is fail-closed and breaks no in-repo producer.

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{FromRef, FromRequest, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::Next,
    response::Response,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use olympus_crypto::{
    request_envelope::{signed_request_message, REQUEST_V1_DOMAIN_SEPARATOR},
    signature_envelope::{
        SignatureAlgorithm, SignatureEnvelopeError, SignatureEnvelopeV3, VerifiedEnvelope,
    },
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;

use crate::api::admin_routes::SIGNED_ADMIN_MUTATION_ROUTES;
use crate::state::AppState;

const DEFAULT_FRESHNESS_SECS: i64 = 300;
const MAX_FRESHNESS_SECS: i64 = 3600;
const NONCE_REAPER_STARTUP_DELAY_SECS: u64 = 30;
const NONCE_REAPER_INTERVAL_SECS: u64 = 60;
const SIGNED_ADMIN_MUTATION_BODY_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequestV1 {
    pub operator_id: String,
    pub key_id: String,
    pub method: String,
    pub path: String,
    pub body_hash: [u8; 32],
    pub timestamp_utc: i64,
    pub nonce: String,
    pub scope: String,
}

impl SignedRequestV1 {
    pub fn message(&self) -> [u8; 32] {
        signed_request_message(
            self.operator_id.as_bytes(),
            self.key_id.as_bytes(),
            self.method.as_bytes(),
            self.path.as_bytes(),
            &self.body_hash,
            self.timestamp_utc,
            self.nonce.as_bytes(),
            self.scope.as_bytes(),
        )
    }
}

pub struct VerifiedSignedRequest<T> {
    pub payload: T,
    pub request: SignedRequestV1,
    pub verified: VerifiedEnvelope,
}

impl<T> VerifiedSignedRequest<T> {
    pub fn require_scope(&self, scope: &str) -> Result<(), SignedRequestRejection> {
        if self.request.scope == scope {
            Ok(())
        } else {
            Err(SignedRequestRejection::forbidden(
                "Signed scope is insufficient.",
            ))
        }
    }
}

#[derive(Debug)]
pub struct SignedRequestRejection {
    status: StatusCode,
    detail: &'static str,
}

impl SignedRequestRejection {
    fn bad_request(detail: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            detail,
        }
    }

    fn unauthorized(detail: &'static str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            detail,
        }
    }

    fn forbidden(detail: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            detail,
        }
    }

    fn conflict(detail: &'static str) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            detail,
        }
    }

    fn unavailable(detail: &'static str) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            detail,
        }
    }

    fn internal(detail: &'static str) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            detail,
        }
    }
}

impl axum::response::IntoResponse for SignedRequestRejection {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(json!({
                "detail": self.detail,
                "code": "SIGNED_REQUEST_REJECTED",
            })),
        )
            .into_response()
    }
}

impl<S, T> FromRequest<S> for VerifiedSignedRequest<T>
where
    S: Send + Sync,
    AppState: FromRef<S>,
    T: DeserializeOwned,
{
    type Rejection = SignedRequestRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        reject_unsigned_query(req.uri())?;
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let app_state = AppState::from_ref(state);
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|_| SignedRequestRejection::bad_request("Invalid request body."))?;

        let verified_envelope =
            verify_wire_envelope(&app_state, &body, &method, &path, true).await?;

        let payload = serde_json::from_slice::<T>(&verified_envelope.payload_canonical)
            .map_err(|_| SignedRequestRejection::bad_request("Invalid payload schema."))?;

        Ok(Self {
            payload,
            request: verified_envelope.request,
            verified: verified_envelope.verified,
        })
    }
}

#[derive(Debug)]
struct ParsedEnvelope {
    request: SignedRequestV1,
    signature: SignatureEnvelopeV3,
    payload_canonical: Vec<u8>,
}

struct VerifiedParsedEnvelope {
    request: SignedRequestV1,
    verified: VerifiedEnvelope,
    payload_canonical: Vec<u8>,
}

/// ADR-0036 gate for high-risk admin mutations. Mandatory in production;
/// development environments can opt in with the documented setting.
///
/// When enabled, callers send the usual raw handler payload inside
/// `payload_canonical_b64`; after verification the middleware replaces the body
/// with that canonical payload and lets the existing handler/auth logic run.
pub async fn require_signed_admin_mutation_if_configured(
    State(app_state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, SignedRequestRejection> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let Some(required_scope) = signed_admin_mutation_scope(&method, &path) else {
        return Ok(next.run(req).await);
    };
    if !signed_admin_mutation_enforcement_enabled() {
        return Ok(next.run(req).await);
    }
    reject_unsigned_query(req.uri())?;

    let (mut parts, body) = req.into_parts();
    let body = to_bytes(body, SIGNED_ADMIN_MUTATION_BODY_LIMIT)
        .await
        .map_err(|_| SignedRequestRejection::bad_request("Invalid signed request body."))?;
    // Verify the cryptographic envelope and identity first, but reserve the
    // nonce only after the presented API-key factor has matched. Otherwise an
    // attacker lacking that factor could burn a captured valid nonce.
    let verified = verify_wire_envelope(&app_state, &body, &method, &path, false).await?;
    if verified.request.scope != required_scope {
        return Err(SignedRequestRejection::forbidden(
            "Signed request scope is not authorized for this route.",
        ));
    }

    let pool = app_state.pool.as_ref().ok_or_else(|| {
        SignedRequestRejection::unavailable("Database unavailable for admin credential binding.")
    })?;
    authorize_presented_admin_credential(pool, &parts.headers, &verified.request).await?;
    let request_digest = verified.request.message();
    reserve_nonce(pool, &verified.request, &request_digest).await?;

    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let req = Request::from_parts(parts, Body::from(verified.payload_canonical));
    Ok(next.run(req).await)
}

async fn verify_wire_envelope(
    app_state: &AppState,
    body: &[u8],
    method: &Method,
    path: &str,
    reserve_replay: bool,
) -> Result<VerifiedParsedEnvelope, SignedRequestRejection> {
    let parsed = parse_wire_envelope(body, method, path)?;
    let request_message = parsed.request.message();
    if parsed.signature.payload_digest != request_message {
        return Err(SignedRequestRejection::unauthorized(
            "Signature payload digest does not match signed request.",
        ));
    }
    if parsed.signature.domain_separator.as_str() != REQUEST_V1_DOMAIN_SEPARATOR {
        return Err(SignedRequestRejection::unauthorized(
            "Signature envelope domain is not OLY:REQUEST:V1.",
        ));
    }

    let verified = parsed
        .signature
        .verify_classical()
        .map_err(map_signature_error)?;

    let pool = app_state.pool.as_ref().ok_or_else(|| {
        SignedRequestRejection::unavailable("Database unavailable for signed request verification.")
    })?;
    authorize_signed_request_identity(pool, &parsed.request, &verified.ed25519_public_key).await?;
    if reserve_replay {
        reserve_nonce(pool, &parsed.request, &request_message).await?;
    }

    // A hybrid suite needs a pinned post-quantum key (ADR-0046), and this
    // middleware has no post-quantum key directory to pin one from. Refuse it,
    // after the classical leg has authenticated the request, rather than check
    // the carried key, which would add no authenticity.
    if parsed
        .signature
        .suite
        .descriptor()
        .algorithms
        .contains(&SignatureAlgorithm::SlhDsaSha2_256s)
    {
        if reserve_replay {
            let _ = rollback_nonce(pool, &parsed.request).await;
        }
        return Err(SignedRequestRejection::unauthorized(
            "Hybrid post-quantum request signatures are not accepted: \
             no pinned post-quantum key directory is configured.",
        ));
    }

    Ok(VerifiedParsedEnvelope {
        request: parsed.request,
        verified,
        payload_canonical: parsed.payload_canonical,
    })
}

fn signed_admin_mutation_enforcement_enabled() -> bool {
    parse_signed_admin_mutation_enforcement(
        std::env::var("OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS")
            .ok()
            .as_deref(),
        // Preview enforces signed-admin exactly as production; only
        // explicit development/test may run without it.
        crate::env::enforces_production_gates(),
    )
}

fn parse_signed_admin_mutation_enforcement(value: Option<&str>, production: bool) -> bool {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        // A production operator cannot silently disable the factor-binding
        // gate with an environment typo or an explicit false value.
        _ => production,
    }
}

/// Bind the API credential presented to the existing admin handler to the
/// exact operator/key pair authenticated by the signed envelope. Without this
/// check two otherwise-valid factors from different API keys could be mixed.
async fn authorize_presented_admin_credential(
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    request: &SignedRequestV1,
) -> Result<(), SignedRequestRejection> {
    let raw_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| {
            SignedRequestRejection::unauthorized(
                "Signed admin requests require the matching API key header.",
            )
        })?;
    let key_hash = crate::api::middleware::auth::blake3_key_hash(raw_key);
    let is_exact_key = sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS (
               SELECT 1 FROM api_keys
                WHERE id = $1
                  AND operator_id = $2
                  AND key_hash = $3
                  AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > NOW())
            )"#,
    )
    .bind(&request.key_id)
    .bind(&request.operator_id)
    .bind(&key_hash)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        tracing::error!("signed admin API-key binding query failed: {e}");
        SignedRequestRejection::internal("Signed admin credential check unavailable.")
    })?;
    if !is_exact_key {
        return Err(SignedRequestRejection::unauthorized(
            "Presented API key does not match the signed request key.",
        ));
    }
    Ok(())
}

fn signed_admin_mutation_scope(method: &Method, path: &str) -> Option<&'static str> {
    SIGNED_ADMIN_MUTATION_ROUTES
        .iter()
        .find(|route| {
            method.as_str() == route.method && route_pattern_matches(route.path_pattern, path)
        })
        .map(|route| route.scope)
}

fn route_pattern_matches(pattern: &str, path: &str) -> bool {
    let mut pattern_segments = pattern.split('/').filter(|segment| !segment.is_empty());
    let mut path_segments = path.split('/').filter(|segment| !segment.is_empty());

    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(pattern_segment), Some(path_segment)) => {
                let is_param = pattern_segment.starts_with('{') && pattern_segment.ends_with('}');
                if is_param {
                    if path_segment.is_empty() {
                        return false;
                    }
                    continue;
                }
                if pattern_segment != path_segment {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// The query string is not part of the signed message, so a signed route
/// refuses one instead of letting a handler read unsigned input. An empty
/// query (`?` with nothing after it) carries no input and is allowed.
fn reject_unsigned_query(uri: &axum::http::Uri) -> Result<(), SignedRequestRejection> {
    match uri.query() {
        None | Some("") => Ok(()),
        Some(_) => Err(SignedRequestRejection::bad_request(
            "Signed requests must not carry a query string: it is not covered by the signature.",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEnvelope {
    request: WireSignedRequestV1,
    signature: SignatureEnvelopeV3,
    payload_canonical_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSignedRequestV1 {
    operator_id: String,
    key_id: String,
    method: String,
    path: String,
    body_hash_hex: String,
    timestamp_utc: i64,
    nonce: String,
    scope: String,
}

fn parse_wire_envelope(
    body: &[u8],
    actual_method: &Method,
    actual_path: &str,
) -> Result<ParsedEnvelope, SignedRequestRejection> {
    let wire: WireEnvelope = serde_json::from_slice(body)
        .map_err(|_| SignedRequestRejection::bad_request("Malformed signed request envelope."))?;

    let payload_canonical = B64
        .decode(wire.payload_canonical_b64.as_bytes())
        .map_err(|_| SignedRequestRejection::bad_request("Payload is not valid base64."))?;
    let recanonicalized = olympus_crypto::canonical::canonicalize_bytes(&payload_canonical)
        .map_err(|_| SignedRequestRejection::bad_request("Payload is not canonical JSON."))?;
    if recanonicalized != payload_canonical {
        return Err(SignedRequestRejection::bad_request(
            "Payload must be JCS canonical JSON.",
        ));
    }

    let body_hash = parse_hex32(&wire.request.body_hash_hex)?;
    let expected_body_hash = *blake3::hash(&payload_canonical).as_bytes();
    if body_hash != expected_body_hash {
        return Err(SignedRequestRejection::unauthorized(
            "Signed body hash does not match payload.",
        ));
    }

    if wire.request.method != actual_method.as_str() || wire.request.path != actual_path {
        return Err(SignedRequestRejection::unauthorized(
            "Signed method/path does not match request.",
        ));
    }
    for field in [
        wire.request.operator_id.as_str(),
        wire.request.key_id.as_str(),
        wire.request.method.as_str(),
        wire.request.path.as_str(),
        wire.request.nonce.as_str(),
        wire.request.scope.as_str(),
    ] {
        if field.is_empty() {
            return Err(SignedRequestRejection::bad_request(
                "Signed request fields must be non-empty.",
            ));
        }
    }

    let request = SignedRequestV1 {
        operator_id: wire.request.operator_id,
        key_id: wire.request.key_id,
        method: wire.request.method,
        path: wire.request.path,
        body_hash,
        timestamp_utc: wire.request.timestamp_utc,
        nonce: wire.request.nonce,
        scope: wire.request.scope,
    };
    enforce_freshness(request.timestamp_utc)?;

    Ok(ParsedEnvelope {
        request,
        signature: wire.signature,
        payload_canonical,
    })
}

fn parse_hex32(s: &str) -> Result<[u8; 32], SignedRequestRejection> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(SignedRequestRejection::bad_request(
            "body_hash_hex must be 32-byte lowercase hex.",
        ));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out)
        .map_err(|_| SignedRequestRejection::bad_request("body_hash_hex is malformed."))?;
    Ok(out)
}

fn enforce_freshness(timestamp_utc: i64) -> Result<(), SignedRequestRejection> {
    let now = crate::time_compat::unix_now();
    let window = signed_request_freshness_secs();
    if timestamp_utc < now.saturating_sub(window) || timestamp_utc > now.saturating_add(window) {
        return Err(SignedRequestRejection::unauthorized(
            "Signed request timestamp is outside the freshness window.",
        ));
    }
    Ok(())
}

fn signed_request_freshness_secs() -> i64 {
    std::env::var("OLYMPUS_SIGNED_REQUEST_FRESHNESS_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(MAX_FRESHNESS_SECS))
        .unwrap_or(DEFAULT_FRESHNESS_SECS)
}

async fn authorize_signed_request_identity(
    pool: &sqlx::PgPool,
    request: &SignedRequestV1,
    ed25519_public_key: &[u8; 32],
) -> Result<(), SignedRequestRejection> {
    let public_key_hex = hex::encode(ed25519_public_key);
    let is_bound = sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS (
               SELECT 1
                 FROM operators o
                 JOIN api_keys k ON k.id = $2
                WHERE o.id = $1
                  AND k.operator_id = o.id
                  AND lower(o.ed25519_public_key) = lower($3)
                  AND lower(k.ed25519_public_key) = lower($3)
                  AND o.activated_at IS NOT NULL
                  AND o.revoked_at IS NULL
                  AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > NOW())
            )"#,
    )
    .bind(&request.operator_id)
    .bind(&request.key_id)
    .bind(&public_key_hex)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        tracing::error!("signed request identity binding query failed: {e}");
        SignedRequestRejection::internal("Signed request identity check unavailable.")
    })?;

    if !is_bound {
        return Err(SignedRequestRejection::unauthorized(
            "Signed request key is not bound to an active operator identity.",
        ));
    }

    Ok(())
}

async fn reserve_nonce(
    pool: &sqlx::PgPool,
    request: &SignedRequestV1,
    request_digest: &[u8; 32],
) -> Result<(), SignedRequestRejection> {
    // Retain the nonce until the signed timestamp's *latest* acceptable time,
    // not merely `now + window`. A request dated at the positive edge remains
    // fresh for almost two windows from first receipt.
    let expires_at = nonce_expires_at(request.timestamp_utc)?;
    let result = sqlx::query(
        "INSERT INTO signed_request_nonces
            (key_id, nonce, operator_id, scope, request_digest, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (key_id, nonce) DO NOTHING",
    )
    .bind(&request.key_id)
    .bind(&request.nonce)
    .bind(&request.operator_id)
    .bind(&request.scope)
    .bind(request_digest.as_slice())
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!("signed request replay-cache insert failed: {e}");
        SignedRequestRejection::internal("Replay cache unavailable.")
    })?;

    if result.rows_affected() == 0 {
        return Err(SignedRequestRejection::conflict(
            "Signed request nonce has already been used.",
        ));
    }
    Ok(())
}

fn nonce_expires_at(timestamp_utc: i64) -> Result<time::PrimitiveDateTime, SignedRequestRejection> {
    let expires = timestamp_utc.saturating_add(signed_request_freshness_secs());
    crate::time_compat::from_unix(expires)
        .map(crate::time_compat::naive_utc)
        .ok_or_else(|| SignedRequestRejection::bad_request("Signed request timestamp is invalid."))
}

async fn rollback_nonce(pool: &sqlx::PgPool, request: &SignedRequestV1) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM signed_request_nonces WHERE key_id = $1 AND nonce = $2")
        .bind(&request.key_id)
        .bind(&request.nonce)
        .execute(pool)
        .await?;
    Ok(())
}

/// Spawn the signed-request replay-cache reaper.
///
/// The task runs for the lifetime of the desktop process and keeps the
/// `signed_request_nonces` primary-key replay gate bounded by removing rows
/// whose freshness window has elapsed.
pub fn spawn_signed_request_nonce_reaper(pool: sqlx::PgPool) -> tokio::task::JoinHandle<()> {
    tracing::info!(
        "signed request nonce reaper: starting (startup_delay={}s, interval={}s)",
        NONCE_REAPER_STARTUP_DELAY_SECS,
        NONCE_REAPER_INTERVAL_SECS
    );
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            NONCE_REAPER_STARTUP_DELAY_SECS,
        ))
        .await;
        loop {
            match reap_expired_signed_request_nonces(&pool).await {
                Ok(deleted) if deleted > 0 => {
                    tracing::debug!("signed request nonce reaper: deleted {deleted} expired rows");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("signed request nonce reaper: cleanup failed: {e}"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(NONCE_REAPER_INTERVAL_SECS)).await;
        }
    })
}

async fn reap_expired_signed_request_nonces(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "DELETE FROM signed_request_nonces
         WHERE expires_at < (NOW() AT TIME ZONE 'UTC')",
    )
    .execute(pool)
    .await
    .map(|result| result.rows_affected())
}

fn map_signature_error(_e: SignatureEnvelopeError) -> SignedRequestRejection {
    SignedRequestRejection::unauthorized("Signature verification failed.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use olympus_crypto::request_envelope::REQUEST_V1_PREFIX;
    use olympus_crypto::signature_envelope::{
        signature_envelope_message, DomainSeparator, SignatureComponent, SignatureEnvelopeV3,
        SignatureSuite, SIGNATURE_ENVELOPE_V3_SCHEMA,
    };
    use serde_json::json;

    fn signed_envelope_body(method: &str, path: &str, payload: &[u8]) -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let body_hash = *blake3::hash(payload).as_bytes();
        let request = SignedRequestV1 {
            operator_id: "operator-a".to_string(),
            key_id: "key-1".to_string(),
            method: method.to_string(),
            path: path.to_string(),
            body_hash,
            timestamp_utc: crate::time_compat::unix_now(),
            nonce: "nonce-123".to_string(),
            scope: "ingest".to_string(),
        };
        let signature = SignatureEnvelopeV3::sign_ed25519(
            DomainSeparator::new(REQUEST_V1_DOMAIN_SEPARATOR).unwrap(),
            request.message(),
            &sk,
        );
        serde_json::to_vec(&json!({
            "request": {
                "operator_id": request.operator_id,
                "key_id": request.key_id,
                "method": request.method,
                "path": request.path,
                "body_hash_hex": hex::encode(request.body_hash),
                "timestamp_utc": request.timestamp_utc,
                "nonce": request.nonce,
                "scope": request.scope,
            },
            "signature": signature,
            "payload_canonical_b64": B64.encode(payload),
        }))
        .unwrap()
    }

    #[test]
    fn parse_wire_envelope_accepts_valid_classical_request() {
        let payload = br#"{"a":1,"b":true}"#;
        let body = signed_envelope_body("POST", "/ingest/files", payload);
        let parsed = parse_wire_envelope(&body, &Method::POST, "/ingest/files").unwrap();
        assert_eq!(parsed.payload_canonical, payload);
        assert_eq!(parsed.request.scope, "ingest");
        assert_eq!(
            parsed.signature.domain_separator.as_str(),
            REQUEST_V1_DOMAIN_SEPARATOR
        );
    }

    #[test]
    fn parse_wire_envelope_rejects_unknown_fields() {
        // Unknown fields at the envelope or request level refuse as
        // malformed (400), not silently dropped for another reader.
        let payload = br#"{"a":1}"#;
        for mutate in [
            |body: &mut serde_json::Value| body["extra"] = json!(1),
            |body: &mut serde_json::Value| body["request"]["extra"] = json!(1),
        ] {
            let mut body: serde_json::Value =
                serde_json::from_slice(&signed_envelope_body("POST", "/ingest/files", payload))
                    .unwrap();
            mutate(&mut body);
            let err = parse_wire_envelope(
                &serde_json::to_vec(&body).unwrap(),
                &Method::POST,
                "/ingest/files",
            )
            .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert_eq!(err.detail, "Malformed signed request envelope.");
        }
        // Positive control is parse_wire_envelope_accepts_valid_classical_request.
    }

    #[test]
    fn unsigned_query_string_is_refused_on_signed_routes() {
        // The signature binds method+path only; a query would be unsigned
        // handler input, so it refuses. No query and an empty query pass.
        for ok in ["/admin/shards", "/admin/shards?"] {
            reject_unsigned_query(&ok.parse().unwrap()).unwrap();
        }
        let err = reject_unsigned_query(&"/admin/shards?force=true".parse().unwrap()).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.detail.contains("query string"), "{}", err.detail);
    }

    #[test]
    fn parse_wire_envelope_rejects_path_swap() {
        let payload = br#"{"a":1}"#;
        let body = signed_envelope_body("POST", "/ingest/files", payload);
        let err = parse_wire_envelope(&body, &Method::POST, "/admin/shards").unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn parse_wire_envelope_rejects_noncanonical_payload() {
        let payload = br#"{ "b": true, "a": 1 }"#;
        let body = signed_envelope_body("POST", "/ingest/files", payload);
        let err = parse_wire_envelope(&body, &Method::POST, "/ingest/files").unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn parse_wire_envelope_rejects_noncanonical_uppercase_body_hash() {
        let payload = br#"{"a":1}"#;
        let mut body: serde_json::Value =
            serde_json::from_slice(&signed_envelope_body("POST", "/ingest/files", payload))
                .unwrap();
        let upper = body["request"]["body_hash_hex"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        body["request"]["body_hash_hex"] = json!(upper);
        let body = serde_json::to_vec(&body).unwrap();
        let err = parse_wire_envelope(&body, &Method::POST, "/ingest/files").unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    /// v3 signs the declared suite and its canonical algorithm list, so an
    /// envelope that claims the hybrid suite must be built — and its Ed25519
    /// leg signed — as one. This is the property that stops a downgrade: you
    /// cannot sign an Ed25519 envelope and then relabel it hybrid.
    #[test]
    fn hybrid_shape_is_classically_verifiable_before_hybrid_required_fails() {
        let payload = br#"{"a":1}"#;
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let domain = DomainSeparator::new(REQUEST_V1_DOMAIN_SEPARATOR).unwrap();
        let request = SignedRequestV1 {
            operator_id: "operator-a".to_string(),
            key_id: "key-1".to_string(),
            method: "POST".to_string(),
            path: "/ingest/files".to_string(),
            body_hash: *blake3::hash(payload).as_bytes(),
            timestamp_utc: crate::time_compat::unix_now(),
            nonce: "nonce-123".to_string(),
            scope: "ingest".to_string(),
        };
        let descriptor = SignatureSuite::HybridEd25519SlhDsaSha2_256s.descriptor();
        let message = signature_envelope_message(
            &domain,
            &request.message(),
            descriptor.suite,
            &descriptor.algorithms,
        );
        let envelope = SignatureEnvelopeV3 {
            schema: SIGNATURE_ENVELOPE_V3_SCHEMA.to_owned(),
            suite: descriptor.suite,
            domain_separator: domain,
            payload_digest: request.message(),
            signatures: vec![
                SignatureComponent {
                    algorithm: SignatureAlgorithm::Ed25519,
                    public_key: sk.verifying_key().to_bytes().to_vec(),
                    signature: sk.sign(&message).to_bytes().to_vec(),
                },
                // Placeholder SLH-DSA leg: opaque filler, which the pinned-key
                // assertion below must still refuse.
                SignatureComponent {
                    algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                    public_key: vec![0x22; 64],
                    signature: vec![0x33; 29_792],
                },
            ],
        };
        let body = serde_json::to_vec(&json!({
            "request": {
                "operator_id": request.operator_id,
                "key_id": request.key_id,
                "method": request.method,
                "path": request.path,
                "body_hash_hex": hex::encode(request.body_hash),
                "timestamp_utc": request.timestamp_utc,
                "nonce": request.nonce,
                "scope": request.scope,
            },
            "signature": envelope,
            "payload_canonical_b64": B64.encode(payload),
        }))
        .unwrap();
        let parsed = parse_wire_envelope(&body, &Method::POST, "/ingest/files").unwrap();
        assert_eq!(
            parsed.signature.suite,
            SignatureSuite::HybridEd25519SlhDsaSha2_256s
        );
        assert!(parsed.signature.verify_classical().is_ok());
        let hybrid_result = parsed
            .signature
            .verify_hybrid_with_keys(&sk.verifying_key().to_bytes(), &[0x22; 64]);
        assert!(matches!(
            hybrid_result,
            Err(SignatureEnvelopeError::VerificationFailed(
                SignatureAlgorithm::SlhDsaSha2_256s
            ))
        ));
    }

    /// The negative direction: relabelling a signed Ed25519 envelope as hybrid
    /// must break the classical leg, not silently pass.
    #[test]
    fn suite_relabel_after_signing_fails_classical_verification() {
        let payload = br#"{"a":1}"#;
        let mut body: serde_json::Value =
            serde_json::from_slice(&signed_envelope_body("POST", "/ingest/files", payload))
                .unwrap();
        let signature = body.get_mut("signature").unwrap();
        signature["suite"] = json!("hybrid-ed25519-slh-dsa-sha2-256s");
        signature["signatures"]
            .as_array_mut()
            .unwrap()
            .push(json!(SignatureComponent {
                algorithm: SignatureAlgorithm::SlhDsaSha2_256s,
                public_key: vec![0x22; 64],
                signature: vec![0x33; 29_792],
            }));
        let body = serde_json::to_vec(&body).unwrap();
        let parsed = parse_wire_envelope(&body, &Method::POST, "/ingest/files").unwrap();
        assert!(matches!(
            parsed.signature.verify_classical(),
            Err(SignatureEnvelopeError::VerificationFailed(
                SignatureAlgorithm::Ed25519
            ))
        ));
    }
    #[test]
    fn request_prefix_is_pinned_to_adr_0036() {
        assert_eq!(REQUEST_V1_PREFIX, b"OLY:REQUEST:V1");
    }

    #[test]
    fn signed_admin_mutation_enforcement_is_mandatory_in_production() {
        for enabled in [
            Some("1"),
            Some("true"),
            Some(" TRUE "),
            Some("yes"),
            Some("on"),
        ] {
            assert!(parse_signed_admin_mutation_enforcement(enabled, false));
        }
        for disabled in [None, Some(""), Some("0"), Some("false"), Some("off")] {
            assert!(!parse_signed_admin_mutation_enforcement(disabled, false));
            assert!(parse_signed_admin_mutation_enforcement(disabled, true));
        }
    }

    #[test]
    fn future_dated_nonce_lives_through_entire_acceptance_window() {
        let now = crate::time_compat::unix_now();
        let future_edge = now.saturating_add(signed_request_freshness_secs());
        let expiry = nonce_expires_at(future_edge)
            .unwrap()
            .assume_utc()
            .unix_timestamp();
        assert_eq!(
            expiry,
            future_edge.saturating_add(signed_request_freshness_secs())
        );
    }

    #[test]
    fn signed_admin_mutation_scope_covers_shared_admin_mutation_routes() {
        let mut seen = std::collections::HashSet::new();
        for route in SIGNED_ADMIN_MUTATION_ROUTES {
            assert!(
                seen.insert((route.method, route.path_pattern)),
                "duplicate signed-admin route policy for {} {}",
                route.method,
                route.path_pattern
            );
            let method = Method::from_bytes(route.method.as_bytes()).unwrap();
            let path = sample_route_path(route.path_pattern);
            assert_eq!(
                signed_admin_mutation_scope(&method, &path),
                Some(route.scope),
                "missing signed-admin scope for {} {}",
                route.method,
                route.path_pattern
            );
        }
    }

    #[test]
    fn signed_admin_mutation_gate_targets_only_high_risk_mutations() {
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/admin/shards"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::PATCH, "/admin/keys/key-1/scopes"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::DELETE, "/auth/admin/users/user-1"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/key/admin/reload-keys"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/federation/identity/rotate"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::PUT, "/federation/peers/peer-1/trust"),
            Some("admin")
        );

        assert_eq!(
            signed_admin_mutation_scope(&Method::GET, "/admin/shards"),
            None
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/ingest/files"),
            None
        );
        // V8 audit P2: issuing and revoking a credential has the node sign, so
        // both need the operator's signed request, not just an admin key.
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/credentials"),
            Some("admin")
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/credentials/cred-1/revoke"),
            Some("admin")
        );
        // Reads and the public verify route stay outside the gate.
        assert_eq!(
            signed_admin_mutation_scope(&Method::GET, "/credentials"),
            None
        );
        assert_eq!(
            signed_admin_mutation_scope(&Method::POST, "/credentials/cred-1/verify"),
            None
        );
    }

    fn sample_route_path(pattern: &str) -> String {
        let mut param_index = 0usize;
        pattern
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') && segment.ends_with('}') {
                    param_index += 1;
                    format!("sample-{param_index}")
                } else {
                    segment.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}
