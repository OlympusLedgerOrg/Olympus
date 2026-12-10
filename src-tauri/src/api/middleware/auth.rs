//! Axum extractors for API-key authentication and per-IP rate limiting.
//!
//! # Auth flow
//!
//! 1. Extract raw key from `X-API-Key` header or `Authorization: Bearer <token>`.
//! 2. Compute `BLAKE3(raw_key.as_bytes())` — identical to Python's `_hash_key`.
//! 3. `SELECT … FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL
//!    AND (expires_at IS NULL OR expires_at > NOW())`.
//! 4. Deserialise the JSON `scopes` column into `Vec<String>`.
//!
//! # Rate limiting
//!
//! `RateLimit` and `RegistrationRateLimit` call the keyed governor instances
//! stored in `AppState`. Keys include both listener origin and the connection
//! peer IP: the
//! local desktop and anonymous Tor traffic therefore cannot exhaust one
//! another's loopback buckets. Forwarding metadata is never trusted.
//!
//! WSL2 note: governor uses `std::time::Instant` (DefaultClock).  If the WSL2
//! clock drifts from the Windows host, tokens may appear exhausted until you
//! run `sudo hwclock -s`.  See state.rs for the full comment.

use std::net::IpAddr;

use axum::{
    body::Body,
    extract::{ConnectInfo, FromRef, State},
    http::{request::Parts, Request, StatusCode},
    middleware::Next,
    response::Response,
    Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::state::{AppState, RateLimitKey, RateLimitOrigin};

// ── Row types ────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct ApiKeyRow {
    id: String,
    user_id: String,
    scopes: String,
    name: String,
    bjj_pubkey_x: Option<String>,
    bjj_pubkey_y: Option<String>,
    user_role: String,
}

// ── SBT-driven scope resolver ────────────────────────────────────────────────
//
// An identity's effective scopes are the union of:
//   * the legacy `api_keys.scopes` column (kept for system-bootstrap and any
//     row predating PR #945's BJJ binding), and
//   * scopes derived from active (non-revoked) SBTs the holder owns,
//     joined via `holder_key = "bjj:{x}:{y}"`.
//
// The mapping is intentionally hardcoded here rather than table-driven —
// scope grants are part of the federation's security policy, not data the
// node operator should mutate from a SQL prompt. If the mapping ever needs
// to be configurable, promote it to `state` and load from a signed manifest.

/// The complete set of grantable API scopes. Single source of truth: every
/// scope-validating route (`/key/*`, `/admin/users/*`, `/auth/*`) aliases this
/// constant, so a scope added here becomes uniformly known everywhere — the
/// per-route *policy* sets (self-service vs privileged, mintable subsets)
/// still decide who may actually be granted it. Before unification the
/// `/auth/*` list had drifted to omit `prove`, making that scope ungrantable
/// through every user-auth route while the two admin routes accepted it.
pub(crate) const VALID_API_SCOPES: &[&str] = &[
    "read", "write", "ingest", "commit", "verify", "prove", "admin",
];

/// Map a credential's `credential_type` to the scopes it grants.
/// Unknown types grant nothing — fail closed.
fn scopes_for_credential_type(credential_type: &str) -> &'static [&'static str] {
    match credential_type {
        "authority_sbt" => &[
            "admin", "prove", "ingest", "commit", "write", "read", "verify",
        ],
        "press_credential" => &["read", "verify", "ingest", "commit"],
        "foia_requester" => &["read", "verify", "ingest"],
        "court_observer" => &["read", "verify"],
        "verifier_only" => &["read", "verify"],
        _ => &[],
    }
}

/// Query active SBTs for the given BJJ pubkey, verify each row's
/// signature against the trusted-issuer set, and return the union of
/// scopes that PASSED verification.
///
/// Audit H-7: the previous implementation handed scopes out based on
/// row existence alone. A DB-tier compromise could insert a forged
/// `authority_sbt` row and instantly gain admin without a valid
/// signature. Now every row must:
///   (a) carry a populated `issuer_pubkey_{x,y}` and
///       `issued_sig_{r8x,r8y,s}` (rows missing these are skipped — they
///       can't be verified, so they grant no scopes),
///   (b) have an issuer pubkey whose `(x, y)` matches an entry in the
///       trusted-issuer set that grants `TrustRole::CredentialAuthority`
///       (by default: the bootstrap-minted `olympus:system` pubkey carried
///       in `AppState`, which holds all roles), AND
///   (c) recompute commit_id via `compute_commit_id(holder_key,
///       credential_type, issued_at_unix, details)` and verify the
///       BJJ-EdDSA signature with `baby_jubjub::verify_signature`
///       (which itself enforces R8 + pubkey subgroup membership), AND
///   (d) verify the SLH-DSA-SHA2-256s issuer signature (ADR-0048 step 3)
///       under the issuer's pinned post-quantum key.
///
/// Returns an empty vec on transient DB error or when the AppState has
/// no `bjj_authority_pubkey` (federation/SBT unprovisioned).
pub(crate) async fn resolve_sbt_scopes(
    pool: &sqlx::PgPool,
    bjj_pubkey_x: &str,
    bjj_pubkey_y: &str,
    trusted_issuers: &[crate::api::trusted_issuers::TrustedIssuer],
) -> Vec<String> {
    use crate::zk::witness::baby_jubjub::{self, BabyJubJubPubKey};

    if trusted_issuers.is_empty() {
        // No trusted authority pubkey configured — nothing to verify
        // against. Fail closed: grant no SBT-derived scopes.
        return Vec::new();
    }

    let holder_key = format!("bjj:{}:{}", bjj_pubkey_x, bjj_pubkey_y);

    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        credential_type: String,
        commit_id: String,
        details: Option<serde_json::Value>,
        issued_at: chrono::NaiveDateTime,
        issuer_pubkey_x: Option<String>,
        issuer_pubkey_y: Option<String>,
        issued_sig_r8x: Option<String>,
        issued_sig_r8y: Option<String>,
        issued_sig_s: Option<String>,
        quorum_threshold: Option<i32>,
        quorum_signers: Option<serde_json::Value>,
        issued_pq_signature:
            Option<sqlx::types::Json<crate::api::credentials::pq::CredentialPqWire>>,
        quorum_pq_roster: Option<serde_json::Value>,
        quorum_pq_approvals: Option<serde_json::Value>,
    }

    let rows: Result<Vec<Row>, _> = sqlx::query_as(
        r#"SELECT id, credential_type, commit_id, details, issued_at,
                  issuer_pubkey_x, issuer_pubkey_y,
                  issued_sig_r8x, issued_sig_r8y, issued_sig_s,
                  quorum_threshold, quorum_signers, issued_pq_signature,
                  quorum_pq_roster, quorum_pq_approvals
             FROM key_credentials
            WHERE holder_key = $1
              AND revoked_at IS NULL
              AND sbt_nontransferable = TRUE"#,
    )
    .bind(&holder_key)
    .fetch_all(pool)
    .await;

    let rows = match rows {
        Ok(rs) => rs,
        Err(e) => {
            tracing::warn!("resolve_sbt_scopes DB query failed: {e}");
            return Vec::new();
        }
    };

    let mut out: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for r in rows {
        // (a) Required signature material present?
        let (Some(ix), Some(iy), Some(r8x), Some(r8y), Some(s)) = (
            r.issuer_pubkey_x.as_deref(),
            r.issuer_pubkey_y.as_deref(),
            r.issued_sig_r8x.as_deref(),
            r.issued_sig_r8y.as_deref(),
            r.issued_sig_s.as_deref(),
        ) else {
            tracing::debug!(
                "resolve_sbt_scopes: skipping unsigned credential ({})",
                r.credential_type
            );
            continue;
        };

        // (b) Issuer present in the trusted set with the CredentialAuthority
        // role (ADR-0041 role separation — e.g. a ceremony-coordinator-only
        // entry grants no credential trust) AND authorised at this
        // credential's `issued_at`? Audit M-3: walk the configured trusted
        // set rather than just the bootstrap key, so rotation windows and
        // historical issuers can be honoured.
        let issued_at_unix = r.issued_at.and_utc().timestamp();
        let Some(issuer) = crate::api::trusted_issuers::issuers_for_role(
            trusted_issuers,
            olympus_crypto::trust_list::TrustRole::CredentialAuthority,
        )
        .find(|t| t.x_dec == ix && t.y_dec == iy && t.covers(issued_at_unix)) else {
            tracing::debug!(
                "resolve_sbt_scopes: skipping credential signed by non-trusted (or out-of-window) issuer ({})",
                r.credential_type
            );
            continue;
        };

        // (c) Recompute commit_id, parse signature, verify.
        let details = r.details.unwrap_or_else(|| serde_json::json!({}));

        // (c′) Signed expiry: `details.expires_at` (unix seconds) lives inside
        // the JCS-canonicalized details, so it is covered by the commit_id
        // recomputed below — a database write cannot extend it without
        // breaking the signature. Expired (or malformed — fail closed) grants
        // nothing. Credentials without the key never expire (every pre-expiry
        // credential has that shape).
        if crate::api::credentials::details_expired(&details, chrono::Utc::now().timestamp())
            == Some(true)
        {
            tracing::debug!(
                "resolve_sbt_scopes: skipping expired credential ({})",
                r.credential_type
            );
            continue;
        }
        let recomputed = match crate::api::credentials::compute_commit_id(
            &holder_key,
            &r.credential_type,
            issued_at_unix,
            &details,
        ) {
            Ok(digest) => digest,
            Err(e) => {
                tracing::warn!(
                    "resolve_sbt_scopes: non-canonical details on {} — failing closed: {e}",
                    r.credential_type
                );
                continue;
            }
        };
        if hex::encode(recomputed) != r.commit_id {
            tracing::debug!(
                "resolve_sbt_scopes: commit_id mismatch on {} — row tampered or schema drift",
                r.credential_type
            );
            continue;
        }

        let Some(sig) = parse_sig_fields(r8x, r8y, s) else {
            tracing::debug!(
                "resolve_sbt_scopes: malformed signature on {}",
                r.credential_type
            );
            continue;
        };

        let pubkey = BabyJubJubPubKey {
            x: issuer.pubkey.x,
            y: issuer.pubkey.y,
        };
        let msg = digest_to_fr_local(&recomputed);
        if !baby_jubjub::verify_signature(&pubkey, &sig, msg) {
            tracing::warn!(
                "resolve_sbt_scopes: signature verification FAILED on {} — possible tamper",
                r.credential_type
            );
            continue;
        }
        // ADR-0048 step 3: the SLH-DSA leg must verify too. A row minted
        // before migration 0066 has none and grants nothing.
        if !crate::api::credentials::pq::verify(
            ix,
            iy,
            &r.commit_id,
            crate::api::credentials::pq::Statement::Issue,
            r.issued_pq_signature.as_deref(),
        ) {
            tracing::warn!(
                "resolve_sbt_scopes: SLH-DSA signature missing or invalid on {}",
                r.credential_type
            );
            continue;
        }

        // A credential declared as quorum-backed grants no scopes unless the
        // actual M-of-N signatures satisfy the pinned policy and the trusted
        // issuer explicitly anchors that exact policy. Row existence and a
        // single issuer signature are insufficient.
        if let Some(threshold) = r.quorum_threshold {
            if threshold < 2 {
                tracing::warn!(
                    "resolve_sbt_scopes: rejecting quorum credential {} with threshold < 2",
                    r.credential_type
                );
                continue;
            }
            let signers = r
                .quorum_signers
                .as_ref()
                .map(crate::quorum::signers_from_json)
                .unwrap_or_default();
            let sigs = match crate::quorum::load_quorum_signatures(pool, &r.id).await {
                Ok(sigs) => sigs,
                Err(e) => {
                    tracing::warn!(
                        "resolve_sbt_scopes: quorum signature load failed for {}: {e}",
                        r.credential_type
                    );
                    continue;
                }
            };
            let quorum =
                crate::quorum::verify_quorum(&recomputed, &signers, threshold as usize, &sigs);
            if !quorum.satisfied
                || quorum.total_signers < 2
                || !crate::quorum::issuer_anchors_quorum(
                    &recomputed,
                    threshold as usize,
                    &signers,
                    &sigs,
                    Some(ix),
                    Some(iy),
                )
                || !crate::api::credentials::pq::verify_quorum_v3(
                    ix,
                    iy,
                    &r.commit_id,
                    threshold,
                    r.quorum_pq_roster.as_ref(),
                    r.quorum_pq_approvals.as_ref(),
                )
                .accepts(signers.len())
            {
                tracing::warn!(
                    "resolve_sbt_scopes: quorum not satisfied/issuer-anchored for {}",
                    r.credential_type
                );
                continue;
            }
        }

        for s in scopes_for_credential_type(&r.credential_type) {
            out.insert((*s).to_owned());
        }
    }
    out.into_iter().collect()
}

/// 32-byte digest → `Fr` via little-endian mod-order reduction.
/// Matches `credentials.rs::digest_to_fr` exactly — the BJJ signature
/// was produced over a value computed this way, so verification has
/// to use the same reduction.
fn digest_to_fr_local(digest: &[u8; 32]) -> ark_bn254::Fr {
    use ark_ff::PrimeField;
    ark_bn254::Fr::from_le_bytes_mod_order(digest)
}

/// Parse the three decimal signature components into a
/// `BabyJubJubSignature`. Returns `None` if any one fails — caller
/// treats that as "skip this row, can't verify".
///
/// Audit L-7: the per-component parser is canonical (rejects empty, leading
/// zero, non-digit, or values ≥ BN254 modulus). Mirrors
/// `credentials.rs::parse_fr_decimal` so a tampered row with
/// `r8x = original + p` (which would silently reduce to the same scalar
/// under `from_be_bytes_mod_order`) is rejected at the auth layer too.
fn parse_sig_fields(
    r8x: &str,
    r8y: &str,
    s: &str,
) -> Option<crate::zk::witness::baby_jubjub::BabyJubJubSignature> {
    Some(crate::zk::witness::baby_jubjub::BabyJubJubSignature {
        r8x: crate::api::credentials::parse_fr_decimal(r8x)?,
        r8y: crate::api::credentials::parse_fr_decimal(r8y)?,
        s: crate::api::credentials::parse_fr_decimal(s)?,
    })
}

// ── Public key-hash helper ────────────────────────────────────────────────────

/// Compute the BLAKE3 hex digest of a raw API key string.
///
/// Normalizes first so the stored hash is invariant to surrounding whitespace
/// and to the optional `oly_` prefix. This MUST mirror the client-side
/// `normalizeApiKey` in `app/public-ui/src/lib/storage.ts` exactly. Without
/// the prefix strip here, the bootstrap-printed API key never authenticated:
/// bootstrap stored `blake3("oly_<hex>")` (the raw value `derive_api_key_from_bjj`
/// returned), but the client strips `oly_` before sending so the server only
/// ever saw `blake3("<hex>")` — guaranteed mismatch. Register-flow keys, which
/// `generate_raw_key()` emits without the prefix, happened to work because both
/// sides saw the same `<hex>` either way.
///
/// Matches `_hash_key` / `hash_bytes(raw.encode()).hex()` in `api/auth.py` and
/// `api/routers/user_auth.py`. No domain prefix — API key material is hashed
/// plain; OLY: prefixes are only for Merkle leaf/node hashing.
pub fn blake3_key_hash(raw: &str) -> String {
    let trimmed = raw.trim();
    let normalized = trimmed
        .strip_prefix("oly_")
        .or_else(|| trimmed.strip_prefix("OLY_"))
        .unwrap_or(trimmed);
    blake3::hash(normalized.as_bytes()).to_hex().to_string()
}

/// Deterministically derive the user-visible API key from a 32-byte
/// Baby Jubjub private key.  This is the core of the v0.9 "one master
/// key" unification: the BJJ private key is the *only* secret a holder
/// has to keep safe — the API key is a one-way derivation of it, so
/// losing the API key while keeping the BJJ private key means trivial
/// recovery (re-derive client-side); losing the BJJ key while keeping
/// the API key is recoverable for *this* key's authority but not for
/// any new signature it might want to issue.
///
/// Domain-prefixed BLAKE3 keeps the derivation distinct from any other
/// hash anyone might already be computing over the BJJ private key
/// material — neither the iden3 scalar derivation nor the EdDSA-Poseidon
/// signer uses this prefix, so an attacker who somehow recovers the
/// API-key digest cannot mount a length-extension or related-key
/// attack against the BJJ scalar.
///
/// The format `oly_<hex>` matches the bootstrap shape so existing
/// `X-API-Key:` clients see no change.
pub fn derive_api_key_from_bjj(bjj_priv: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:APIKEY:V1");
    hasher.update(bjj_priv);
    format!("oly_{}", hex::encode(hasher.finalize().as_bytes()))
}

// ── Shared dual-path admin gate ─────────────────────────────────────────────

/// Single source of truth for the admin gate shared by `api::admin` and
/// `api::admin_users`. Accepts EITHER the env-gated operator key
/// (`OLYMPUS_ADMIN_KEY` via the `x-admin-key` header, constant-time
/// compared) OR a regular API key whose owning user has a current
/// administrative role (`admin` or the bootstrap `system` role) AND carries
/// the `admin` scope.
///
/// Audit L-API-3: the role/scope test is AND, not OR — a key issued to a
/// user who is later demoted loses admin-route access at the next request,
/// before the key itself is revoked.
///
/// If the `x-admin-key` header is present it is authoritative: a wrong
/// value is rejected with `401` outright rather than silently falling
/// through to the API-key path (the header signals operator intent).
pub async fn require_admin_auth(
    headers: &axum::http::HeaderMap,
    pool: &sqlx::PgPool,
    trusted_issuers: &[crate::api::trusted_issuers::TrustedIssuer],
) -> Result<(), (StatusCode, Json<Value>)> {
    use subtle::ConstantTimeEq;

    fn deny(status: StatusCode) -> (StatusCode, Json<Value>) {
        (status, Json(json!({ "detail": "Admin access required." })))
    }

    // Path 1 — env-gated operator key.
    let admin_key = std::env::var("OLYMPUS_ADMIN_KEY").unwrap_or_default();
    if !admin_key.is_empty() {
        if let Some(hv) = headers.get("x-admin-key") {
            // Header present = authoritative (audit auth-02): an unparseable
            // value (non-visible-ASCII bytes, `to_str()` errors) must NOT
            // silently fall through to the API-key path — treat it as a wrong
            // key (the empty fallback never matches a configured admin key).
            let provided = hv.to_str().unwrap_or("");
            // Compare BLAKE3 digests rather than the raw bytes. `ct_eq` on
            // `&[u8]` short-circuits when the slice lengths differ, which would
            // leak the admin key's length through a timing side channel.
            // Hashing first reduces both operands to fixed 32-byte digests, so
            // the comparison is constant-time over its whole domain regardless
            // of the provided value's length.
            let provided_digest = blake3::hash(provided.as_bytes());
            let expected_digest = blake3::hash(admin_key.as_bytes());
            return if bool::from(
                provided_digest
                    .as_bytes()
                    .as_slice()
                    .ct_eq(expected_digest.as_bytes().as_slice()),
            ) {
                Ok(())
            } else {
                Err(deny(StatusCode::UNAUTHORIZED))
            };
        }
    }

    // Path 2 — admin-role + admin-scope API key.
    let raw = headers
        .get("x-api-key")
        .or_else(|| headers.get("authorization"))
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
                .unwrap_or(s)
                .trim()
                .to_owned()
        });

    let Some(raw) = raw else {
        return Err(deny(StatusCode::UNAUTHORIZED));
    };

    let key_hash = blake3_key_hash(&raw);
    let now = chrono::Utc::now().naive_utc();

    #[derive(sqlx::FromRow)]
    struct AdminCheck {
        scopes: String,
        user_role: Option<String>,
        bjj_pubkey_x: Option<String>,
        bjj_pubkey_y: Option<String>,
    }

    let row = sqlx::query_as::<_, AdminCheck>(
        r#"SELECT k.scopes, u.role AS user_role,
                  k.bjj_pubkey_x, k.bjj_pubkey_y
           FROM api_keys k
           JOIN users u ON u.id = k.user_id
           WHERE k.key_hash = $1
             AND k.revoked_at IS NULL
             AND (k.expires_at IS NULL OR k.expires_at > $2)"#,
    )
    .bind(&key_hash)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!("admin auth DB error: {e}");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "Internal server error." })),
        )
    })?
    .ok_or_else(|| deny(StatusCode::UNAUTHORIZED))?;

    let legacy_scopes: Vec<String> = serde_json::from_str(&row.scopes).unwrap_or_default();
    // Audit (CodeRabbit r3310761751): mirror the AuthenticatedKey
    // extractor and union api_keys.scopes with SBT-derived scopes
    // before the role+scope check. Without this, an `admin` scope
    // granted via an active `authority_sbt` row is denied on /admin*
    // routes because it never lands in the legacy column. Fail-closed
    // semantics: missing trusted authority or no BJJ binding → SBT
    // branch returns empty and we fall back to the legacy column.
    let effective_scopes: Vec<String> =
        match (row.bjj_pubkey_x.as_deref(), row.bjj_pubkey_y.as_deref()) {
            (Some(x), Some(y)) => {
                let sbt_scopes = resolve_sbt_scopes(pool, x, y, trusted_issuers).await;
                let mut merged: std::collections::BTreeSet<String> =
                    legacy_scopes.into_iter().collect();
                merged.extend(sbt_scopes);
                merged.into_iter().collect()
            }
            _ => legacy_scopes,
        };
    if has_admin_role_and_scope(row.user_role.as_deref(), &effective_scopes) {
        Ok(())
    } else {
        Err(deny(StatusCode::FORBIDDEN))
    }
}

fn has_admin_role_and_scope(user_role: Option<&str>, scopes: &[String]) -> bool {
    matches!(user_role, Some("admin" | "system")) && scopes.iter().any(|scope| scope == "admin")
}

// ── AuthenticatedKey extractor ────────────────────────────────────────────────

/// Resolved API key, injected by Axum into route handlers that declare it as a
/// parameter.  Requiring this type on a handler enforces that the request
/// carries a valid, non-expired, non-revoked API key.
#[derive(Debug, Clone)]
pub struct AuthenticatedKey {
    /// Primary key of the `api_keys` row (`api_keys.id`) — stored as VARCHAR in DB.
    pub db_id: Uuid,
    /// The owning user (`api_keys.user_id`) — stored as VARCHAR in DB.
    pub user_id: Uuid,
    /// Durable scopes stored directly on the API key row.
    ///
    /// These are the only scopes a self-service key-minting flow may copy into
    /// a detached child key. Effective SBT-derived scopes stay non-transferable
    /// and revocation-bound to the BJJ identity that earned them.
    pub legacy_scopes: Vec<String>,
    /// Effective scopes (legacy scopes plus any active SBT-derived scopes).
    pub scopes: Vec<String>,
    /// Human-readable key name.
    pub name: String,
    /// Current role of the owning user, loaded in the same query as the key.
    /// This is deliberately not copied from key material: demotion takes
    /// effect on the very next request even when the key itself is long-lived.
    pub user_role: String,
}

impl AuthenticatedKey {
    /// Return true when the current authorization principal carries `scope`.
    ///
    /// The `admin` capability is role-bound: storing that string on a
    /// long-lived key is not sufficient once the owning account has been
    /// demoted. Keeping this rule here closes every admin-as-fallback call
    /// site, including proving, shard ownership, federation, and read APIs.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
            && (scope != "admin" || matches!(self.user_role.as_str(), "admin" | "system"))
    }

    /// Authority operations require both an admin-capable key and the owner's
    /// current authority role. A stale scoped key cannot survive demotion.
    pub fn has_admin_authority(&self) -> bool {
        self.has_scope("admin") && matches!(self.user_role.as_str(), "admin" | "system")
    }

    /// Return the legacy-only scope set that may be copied to detached keys.
    ///
    /// Detached self-service keys may never inherit `admin`, even from a live
    /// administrator. Administrative delegation must traverse an admin-gated
    /// route that can bind the new key to an operator identity.
    pub fn mintable_scope_set(&self) -> std::collections::HashSet<&str> {
        self.legacy_scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| *scope != "admin")
            .collect()
    }
}

impl<S> axum::extract::FromRequestParts<S> for AuthenticatedKey
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);

        // Charge the request before parsing or looking up attacker-controlled
        // key material. A marker prevents a later `RateLimit` extractor or
        // the router's pre-auth middleware from double-counting it (M-10).
        check_general_rate_limit(parts, &state)?;

        let raw = extract_raw_key(parts).ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "API key required.", "code": "AUTH_MISSING"})),
            )
        })?;

        let pool = state.pool.as_ref().ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Database unavailable.", "code": "DB_UNAVAILABLE"})),
            )
        })?;

        let key_hash = blake3_key_hash(&raw);

        let row = sqlx::query_as::<_, ApiKeyRow>(
            r#"SELECT k.id, k.user_id, k.scopes, k.name,
                      k.bjj_pubkey_x, k.bjj_pubkey_y, u.role AS user_role
               FROM api_keys k
               JOIN users u ON u.id = k.user_id
               WHERE k.key_hash = $1
                 AND k.revoked_at IS NULL
                 AND (k.expires_at IS NULL OR k.expires_at > NOW())"#,
        )
        .bind(&key_hash)
        .fetch_optional(pool)
        .await
        .map_err(|e| {
            // Log the detail, but never leak the raw sqlx error (schema / SQL
            // state, sometimes connection detail) to this pre-auth caller —
            // mirror the generic body require_admin_auth returns.
            tracing::error!("auth DB query failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": "Internal server error.", "code": "DB_ERROR"})),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "Invalid or expired API key.", "code": "AUTH_INVALID"})),
            )
        })?;

        let legacy_scopes: Vec<String> = serde_json::from_str(&row.scopes).unwrap_or_default();

        // Union legacy scopes (api_keys.scopes column) with scopes derived
        // from any active SBTs the holder owns. The legacy column is the
        // fallback for system-bootstrap and any pre-#945 row that has no
        // BJJ binding yet.
        let scopes: Vec<String> = match (row.bjj_pubkey_x.as_deref(), row.bjj_pubkey_y.as_deref()) {
            (Some(x), Some(y)) => {
                let sbt_scopes = resolve_sbt_scopes(pool, x, y, &state.bjj_trusted_issuers).await;
                let mut merged: std::collections::BTreeSet<String> =
                    legacy_scopes.iter().cloned().collect();
                merged.extend(sbt_scopes);
                merged.into_iter().collect()
            }
            _ => legacy_scopes.clone(),
        };

        let db_id = row.id.parse::<Uuid>().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": "Corrupt api_keys.id", "code": "DB_ERROR"})),
            )
        })?;
        let user_id = row.user_id.parse::<Uuid>().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": "Corrupt api_keys.user_id", "code": "DB_ERROR"})),
            )
        })?;

        Ok(AuthenticatedKey {
            db_id,
            user_id,
            legacy_scopes,
            scopes,
            name: row.name,
            user_role: row.user_role,
        })
    }
}

// ── RateLimit extractor (60 req/min per IP) ──────────────────────────────────

/// General-purpose rate-limit guard.  Attach to any route that should be
/// capped at 60 requests per minute per client IP.
pub struct RateLimit;

impl<S> axum::extract::FromRequestParts<S> for RateLimit
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);
        check_general_rate_limit(parts, &state)?;

        Ok(RateLimit)
    }
}

// ── RegistrationRateLimit extractor (2 req/min per IP) ───────────────────────

/// Stricter rate-limit guard for registration, login, and recovery endpoints.
/// Matches Python's `registration_rate_limit` (1/min, 10/day) — simplified to
/// 2/min for Phase 2B; day-bucket can be added in a follow-up.
pub struct RegistrationRateLimit;

impl<S> axum::extract::FromRequestParts<S> for RegistrationRateLimit
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);
        let key = rate_limit_key(parts);

        state.reg_rate_limiter.check_key(&key).map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "Rate limit exceeded.", "code": "RATE_LIMITED"})),
            )
        })?;

        Ok(RegistrationRateLimit)
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

fn extract_raw_key(parts: &Parts) -> Option<String> {
    if let Some(val) = parts.headers.get("x-api-key") {
        return val.to_str().ok().map(str::to_owned);
    }
    let auth = parts.headers.get("authorization")?.to_str().ok()?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?
        .trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_owned())
    }
}

#[derive(Debug, Clone, Copy)]
struct GeneralRateLimitChecked;

fn check_general_rate_limit(
    parts: &mut Parts,
    state: &AppState,
) -> Result<(), (StatusCode, Json<Value>)> {
    if parts.extensions.get::<GeneralRateLimitChecked>().is_some() {
        return Ok(());
    }
    let key = rate_limit_key(parts);
    state.rate_limiter.check_key(&key).map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"detail": "Rate limit exceeded.", "code": "RATE_LIMITED"})),
        )
    })?;
    parts.extensions.insert(GeneralRateLimitChecked);
    Ok(())
}

/// Pre-auth router guard. On the local listener it charges any request that
/// presents authentication material, including legacy handlers that perform
/// their own DB lookup. On the Tor listener it charges every anonymous request.
///
/// Bucketing note (audit L-4): every onion request reaches Axum from loopback
/// (the Tor listener proxies to `127.0.0.1`), so all Tor callers share a single
/// `{origin: Tor, ip: 127.0.0.1}` bucket. This is deliberate and correct for its
/// primary purpose — bounding *total* anonymous pre-auth CPU (the canonicalize +
/// Poseidon + BJJ-verify done before a checkpoint is authorized) and, because the
/// `origin` dimension separates it from `{origin: Local, ...}`, it cannot starve
/// the local listener. What it does NOT provide is per-peer fairness among Tor
/// callers: a noisy peer can consume the shared Tor budget. That fairness cannot
/// be enforced here, because a peer's identity lives inside the *signed checkpoint
/// body* and is not known until `federation::verify::verify_and_store` runs, well
/// after this pre-auth guard. The correct way to get per-peer accountability is to
/// restrict who can connect at all — Tor v3 onion **client authorization** limited
/// to registered `peer_nodes` — rather than to key this bucket on an identity we
/// do not yet have. Tracked as a design item, not a keying bug.
pub(crate) async fn rate_limit_auth_attempts(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let is_tor = req.extensions().get::<RateLimitOrigin>() == Some(&RateLimitOrigin::Tor);
    let has_auth_material = req.headers().contains_key("x-api-key")
        || req.headers().contains_key("authorization")
        || req.headers().contains_key("x-admin-key");
    if !is_tor && !has_auth_material {
        return Ok(next.run(req).await);
    }

    let (mut parts, body) = req.into_parts();
    check_general_rate_limit(&mut parts, &state)?;
    Ok(next.run(Request::from_parts(parts, body)).await)
}

/// Return the connection peer IP used as the rate-limit bucket key.
///
/// Forwarding headers are caller-controlled and are never consulted. Tests and
/// other in-process callers without connection metadata fall back to loopback,
/// matching the server's loopback-only binding.
pub(crate) fn client_ip(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]))
}

fn rate_limit_key(parts: &Parts) -> RateLimitKey {
    RateLimitKey {
        origin: parts
            .extensions
            .get::<RateLimitOrigin>()
            .copied()
            .unwrap_or(RateLimitOrigin::Local),
        ip: client_ip(parts),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_key_hash_is_hex_64_chars() {
        let h = blake3_key_hash("some-raw-key");
        assert_eq!(h.len(), 64, "BLAKE3 hex digest must be 64 characters");
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn blake3_key_hash_deterministic() {
        let raw = "test-api-key-abc123";
        assert_eq!(blake3_key_hash(raw), blake3_key_hash(raw));
    }

    #[test]
    fn blake3_key_hash_differs_for_different_keys() {
        assert_ne!(blake3_key_hash("key-a"), blake3_key_hash("key-b"));
    }

    /// `oly_<hex>` and `<hex>` MUST hash identically — the client strips the
    /// prefix before sending, so any divergence here means the
    /// bootstrap-printed key (always emitted as `oly_<hex>`) never
    /// authenticates. Mirrors `normalizeApiKey` in
    /// app/public-ui/src/lib/storage.ts.
    #[test]
    fn blake3_key_hash_strips_oly_prefix() {
        let hex = "a".repeat(64);
        let prefixed = format!("oly_{hex}");
        assert_eq!(blake3_key_hash(&prefixed), blake3_key_hash(&hex));
        // case-insensitive
        let upper = format!("OLY_{hex}");
        assert_eq!(blake3_key_hash(&upper), blake3_key_hash(&hex));
        // and surrounding whitespace
        let padded = format!("  oly_{hex}  ");
        assert_eq!(blake3_key_hash(&padded), blake3_key_hash(&hex));
    }

    #[test]
    fn client_ip_falls_back_to_loopback() {
        use axum::http::Request;
        let req = Request::builder().body(()).unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(client_ip(&parts), IpAddr::from([127, 0, 0, 1]));
    }

    #[test]
    fn scopes_for_credential_type_known_grants() {
        // Authority SBT is the most powerful — must grant admin + all hot-path
        // scopes the routes currently check for.
        let auth = scopes_for_credential_type("authority_sbt");
        for required in ["admin", "prove", "ingest", "commit", "read", "verify"] {
            assert!(
                auth.contains(&required),
                "authority_sbt missing required scope: {required}"
            );
        }
        // Press credential should be the journalist baseline: read + verify +
        // ingest + commit, but never admin or prove.
        let press = scopes_for_credential_type("press_credential");
        assert!(press.contains(&"read"));
        assert!(press.contains(&"verify"));
        assert!(press.contains(&"ingest"));
        assert!(press.contains(&"commit"));
        assert!(!press.contains(&"admin"));
        assert!(!press.contains(&"prove"));
        // Court observer is read-only.
        let court = scopes_for_credential_type("court_observer");
        assert_eq!(court, &["read", "verify"]);
    }

    #[test]
    fn scopes_for_credential_type_unknown_fails_closed() {
        // Unrecognised types grant nothing — never default-open a freshly
        // minted credential type to any scope.
        assert!(scopes_for_credential_type("totally_made_up").is_empty());
        assert!(scopes_for_credential_type("").is_empty());
    }

    #[test]
    fn mintable_scope_set_excludes_sbt_derived_effective_scopes() {
        let key = AuthenticatedKey {
            db_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            legacy_scopes: vec!["read".to_string()],
            scopes: vec![
                "read".to_string(),
                "ingest".to_string(),
                "commit".to_string(),
            ],
            name: "sbt-backed".to_string(),
            user_role: "user".to_string(),
        };

        assert!(key.has_scope("ingest"));
        let mintable = key.mintable_scope_set();
        assert!(mintable.contains("read"));
        assert!(!mintable.contains("ingest"));
        assert!(!mintable.contains("commit"));
    }

    #[test]
    fn demoted_user_cannot_retain_admin_authority_via_scoped_key() {
        let mut key = AuthenticatedKey {
            db_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            legacy_scopes: vec!["admin".to_string()],
            scopes: vec!["admin".to_string()],
            name: "former-admin".to_string(),
            user_role: "user".to_string(),
        };
        assert!(!key.has_scope("admin"));
        assert!(!key.has_admin_authority());
        assert!(!key.mintable_scope_set().contains("admin"));

        key.user_role = "admin".to_string();
        assert!(key.has_scope("admin"));
        assert!(key.has_admin_authority());
        assert!(
            !key.mintable_scope_set().contains("admin"),
            "admin delegation must use an administrative route"
        );

        key.user_role = "system".to_string();
        assert!(key.has_scope("admin"));
        assert!(key.has_admin_authority());
    }

    #[test]
    fn admin_gate_accepts_current_admin_and_system_roles_with_admin_scope() {
        let scopes = vec!["read".to_string(), "admin".to_string()];

        assert!(has_admin_role_and_scope(Some("admin"), &scopes));
        assert!(has_admin_role_and_scope(Some("system"), &scopes));
    }

    #[test]
    fn admin_gate_rejects_demoted_or_missing_scope_keys() {
        let admin_scope = vec!["admin".to_string()];
        let non_admin_scopes = vec!["read".to_string(), "verify".to_string()];

        assert!(!has_admin_role_and_scope(Some("user"), &admin_scope));
        assert!(!has_admin_role_and_scope(None, &admin_scope));
        assert!(!has_admin_role_and_scope(Some("admin"), &non_admin_scopes));
        assert!(!has_admin_role_and_scope(Some("system"), &non_admin_scopes));
    }

    #[test]
    fn client_ip_ignores_x_forwarded_for() {
        // Audit M-6 regression guard: a spoofed `X-Forwarded-For` from a local
        // client must NOT create a fresh rate-limit bucket. The keyed limiter
        // collapses to a single bucket for all loopback callers.
        use axum::http::Request;
        let req = Request::builder()
            .header("x-forwarded-for", "10.0.0.1, 192.168.1.1")
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(client_ip(&parts), IpAddr::from([127, 0, 0, 1]));
    }

    #[test]
    fn connection_identity_ignores_forwarding_headers_and_origin_separates_buckets() {
        use axum::http::Request;
        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.8")
            .extension(ConnectInfo(std::net::SocketAddr::from((
                [192, 0, 2, 1],
                1234,
            ))))
            .body(())
            .unwrap();
        let (local_parts, _) = req.into_parts();
        assert_eq!(client_ip(&local_parts), IpAddr::from([192, 0, 2, 1]));

        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.8")
            .extension(ConnectInfo(std::net::SocketAddr::from((
                [192, 0, 2, 1],
                5678,
            ))))
            .extension(RateLimitOrigin::Tor)
            .body(())
            .unwrap();
        let (tor_parts, _) = req.into_parts();
        assert_eq!(client_ip(&tor_parts), IpAddr::from([192, 0, 2, 1]));
        assert_ne!(rate_limit_key(&local_parts), rate_limit_key(&tor_parts));
    }
}
