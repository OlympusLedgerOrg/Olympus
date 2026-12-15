use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use sqlx::PgPool;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

/// Which loopback listener accepted a request. The local desktop and the Tor
/// hidden-service proxy are separate trust domains even though both connect
/// from 127.0.0.1, so they must never consume the same rate-limit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitOrigin {
    Local,
    Tor,
}

/// Stable governor key for a request. `origin` prevents anonymous onion
/// traffic from exhausting the local desktop's loopback allowance (M-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RateLimitKey {
    pub origin: RateLimitOrigin,
    pub ip: IpAddr,
}

/// Per-record bucket for the persistence-challenge route (ADR-0031 §4).
/// Dedup is scoped per shard, so the shard is part of the key: the same hash in
/// another shard is a different record and gets its own allowance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChallengeHashKey {
    pub origin: RateLimitOrigin,
    pub shard_id: String,
    pub content_hash: String,
}

/// Per-origin bucket capping the route's share of the shared Tor budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeOriginKey {
    pub origin: RateLimitOrigin,
}

/// Cached result with the instant it was stored.
pub struct Cached<T> {
    pub value: T,
    pub stored_at: std::time::Instant,
}

/// A 32-byte secret shared across `AppState` clones without copying the raw
/// bytes on every clone (Axum's `State<S>` extractor clones `AppState` once
/// per request) and zeroized once the last reference is dropped. Construct
/// with `Arc::new(Zeroizing::new(bytes))`; read with `.as_deref()` or, for an
/// owned `[u8; 32]` at an actual point of use, `**secret`.
pub type SharedSecret32 = Arc<Zeroizing<[u8; 32]>>;

/// Shared application state threaded through the Axum router.
#[derive(Clone)]
pub struct AppState {
    /// Postgres connection pool. None when DATABASE_URL is absent or unreachable.
    pub pool: Option<PgPool>,
    /// Human-readable reason the database failed to start, if any.
    /// Surfaced via /health and the `get_db_status` Tauri command so the UI
    /// can show a blocking error instead of silently returning 503s.
    pub db_error: Option<String>,
    /// Unix timestamp (seconds) when the server process started — used for uptime.
    pub started_unix: i64,
    /// 10-second TTL cache for /public/stats.
    pub stats_cache: Arc<Mutex<Option<Cached<crate::routes::public_stats::PublicStats>>>>,
    /// General per-IP rate limiter: 60 req/min.
    ///
    /// Uses `governor::DefaultClock` which is backed by `std::time::Instant`.
    /// On WSL2, clock drift versus the Windows host can cause transient 429s.
    /// Fix: `sudo hwclock -s` to re-sync the realtime clock.
    pub rate_limiter: Arc<DefaultKeyedRateLimiter<RateLimitKey>>,
    /// Stricter per-IP rate limiter for registration/login: 30 req/min by
    /// default (overridable via env; see `quota_per_min` in
    /// [`AppState::new_with_error`]).
    pub reg_rate_limiter: Arc<DefaultKeyedRateLimiter<RateLimitKey>>,
    /// Persistence-challenge per-`(origin, shard, hash)` governor (ADR-0031
    /// §4): 6/min by default. The shared 60/min bucket is charged before this
    /// runs, so it bounds the route rather than isolating it.
    #[cfg(feature = "federation")]
    pub challenge_hash_limiter: Arc<DefaultKeyedRateLimiter<ChallengeHashKey>>,
    /// Persistence-challenge per-origin ceiling (ADR-0031 §4): 20/min by
    /// default, leaving the bulk of the shared Tor bucket for checkpoint
    /// gossip and cosigning.
    #[cfg(feature = "federation")]
    pub challenge_origin_limiter: Arc<DefaultKeyedRateLimiter<ChallengeOriginKey>>,
    /// Server-side Baby JubJub authority key for ZK unified circuit signing.
    /// Loaded from `OLYMPUS_BJJ_AUTHORITY_KEY` (32-byte hex) at startup.
    /// `None` when the env var is absent — unified proves will return 503.
    pub bjj_authority_key: Option<SharedSecret32>,
    /// Cached BJJ public key derived from `bjj_authority_key`.
    ///
    /// This is the *primary* trusted issuer (used to sign newly-issued
    /// SBTs and to verify the most recent ones). The full SBT-acceptance
    /// set is [`Self::bjj_trusted_issuers`], which always begins with this
    /// pubkey and may include additional, older issuer pubkeys loaded from
    /// `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` (audit M-3).
    pub bjj_authority_pubkey: Option<BabyJubJubPubKey>,
    /// SLH-DSA-SHA2-256s credential signing key (ADR-0048 step 3), resolved by
    /// `api::credentials::pq::resolve_signing_key`. `None` makes credential
    /// issuance and revocation answer 503.
    pub credential_pq_key: Option<Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
    /// SLH-DSA-SHA2-256s redaction issuer key (ADR-0048 step 5), resolved by
    /// `api::redaction::pq::resolve_signing_key`. It will sign V5 bundles;
    /// for now `GET /redaction/issuer-key` only publishes its public half.
    pub redaction_pq_key: Option<Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
    /// Full set of issuer pubkeys whose SBTs are accepted by the scope
    /// resolver, in priority order (primary first). Loaded once at startup
    /// from `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` (a JSON array of
    /// `{"x":"...","y":"...","valid_from":<unix?>,"valid_until":<unix?>}`
    /// entries) and unioned with the bootstrap-minted primary pubkey.
    /// Audit M-3: without this, a lost or rotated BJJ authority key would
    /// invalidate every existing SBT in one shot.
    pub bjj_trusted_issuers: Vec<crate::api::trusted_issuers::TrustedIssuer>,
    /// ADR-0041 role-separated trust resolver over the current Active
    /// trust-list snapshot. `Some` only when startup reconciliation found an
    /// accepted snapshot chain and promoted it to a fresh Active snapshot.
    /// **No verification site consults this yet** — consumers still resolve
    /// issuers through [`Self::bjj_trusted_issuers`]; switchover onto the
    /// resolver is a later PR (and no accepted chain can exist before the
    /// genesis CLI lands). Populated here so the reconciled state is carried
    /// once, not re-derived per future consumer.
    pub trust_resolver: Option<std::sync::Arc<crate::trust::SnapshotTrustResolver>>,
    /// Ed25519 signing key for redaction-bundle signatures (`POST
    /// /redaction/issue`). Resolved once at startup by
    /// [`resolve_ingest_signing_key`]: explicit `OLYMPUS_INGEST_SIGNING_KEY`
    /// (or `OLYMPUS_DEV_SIGNING_KEY`) hex32 takes precedence; otherwise, in
    /// dev, a stable key is derived from the persisted BJJ authority so a
    /// fresh checkout can sign redaction bundles without extra env setup.
    /// `None` only in production with no explicit key — signing callers then
    /// fail closed with 503, preserving the "persist your signing key"
    /// invariant (production keys must be operator-provided and independent).
    pub ingest_signing_key: Option<SharedSecret32>,
    /// Server-side blinding secret for object-level redaction (ADR-0026).
    /// The per-object Pedersen blinding is derived inside the one-shot
    /// redaction-leaf helper from `(secret, content_hash, obj_id)`, so this
    /// secret must be **stable across restarts** or already-
    /// committed object roots become un-reproducible. Resolved by
    /// [`resolve_redaction_blind_secret`]: an explicit,
    /// operator-provided `OLYMPUS_REDACTION_BLIND_SECRET` (32-byte hex) is
    /// required in production. Dev derives a stable fallback from the persisted
    /// BJJ authority key for zero-setup local work. `None` makes
    /// object-redaction ingest/issue fail closed with 503. Keeping the production
    /// secret independent limits a BJJ-key compromise: it must not retroactively
    /// reveal the blindings of historical redactions.
    pub redaction_blind_secret: Option<SharedSecret32>,
    /// Ephemeral ADR-0037 object-redaction staging table. This is UI-session
    /// state only: selections are validated against the live manifest again at
    /// commit time and are never persisted to Postgres.
    pub redaction_staging: Arc<crate::api::redaction::staging::RedactionStagingTable>,
    /// Ingest parser provenance (ADR-0003 / ADR-0004), resolved once at
    /// startup from `OLYMPUS_INGEST_PARSER_ID` /
    /// `INGEST_PARSER_CANONICAL_VERSION` / `OLYMPUS_INGEST_MODEL_HASH`. Every
    /// leaf committed into the parser-bound SMT is stamped with this triple so
    /// the ledger records which parser + model produced each value.
    pub ingest_provenance: crate::ingest_provenance::IngestProvenance,
    /// Maximum Merge Delay policy (ADR-0021), resolved once at startup from
    /// `OLYMPUS_MMD_SECONDS`. Consumed by `api::monitor::mmd` to judge
    /// whether a record's first covering checkpoint arrived within policy.
    pub mmd_policy: crate::mmd::MmdPolicy,
    /// External anchoring config (RFC 3161 / Rekor / OTS). Resolved once
    /// at startup from `OLYMPUS_ANCHOR_*` env vars. All-`None` config is
    /// the default and disables outbound anchoring submissions.
    pub anchoring: crate::anchoring::AnchoringConfig,
    /// Shared reqwest client used by the anchoring backends — bypasses
    /// reqwest's per-call connection pool warm-up for hot paths like
    /// the gossip loop that anchor each checkpoint.
    pub anchor_http: Arc<reqwest::Client>,
    /// P2P federation config (Tor hidden service, gossip interval).
    #[cfg(feature = "federation")]
    pub federation_config: Option<crate::federation::FederationConfig>,
    /// Filesystem location of the arti hidden-service state. Required
    /// by `POST /federation/identity/rotate` (audit M-F2) to wipe the
    /// persisted HS key material. `None` when federation has never
    /// been bootstrapped — the rotate route 503s in that case.
    #[cfg(feature = "federation")]
    pub federation_state_dir: Option<std::path::PathBuf>,
    /// Outbound Tor client handle, populated once the hidden service has
    /// bootstrapped (see `main.rs`). Issue-time quorum co-signature
    /// collection (`federation::cosign::collect_cosignatures`) reaches
    /// peers' `.onion` co-sign endpoints through this. A plain HTTP client
    /// can't resolve `.onion`, so quorum issuance returns 503 until this is
    /// set. Shared `OnceCell` because the bootstrap completes asynchronously
    /// *after* `AppState` is already moved into the server.
    #[cfg(feature = "federation")]
    pub tor_handle: Arc<tokio::sync::OnceCell<Arc<crate::federation::tor::TorHandle>>>,
}

impl AppState {
    pub fn new(pool: Option<PgPool>) -> Self {
        Self::new_with_error(pool, None)
    }

    pub fn new_with_error(pool: Option<PgPool>, db_error: Option<String>) -> Self {
        let started_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        // Per-minute quotas. Defaults (60 general / 30 registration) match
        // the long-standing values; both are overridable via env so operators
        // behind a trusted proxy can tune them — and so the integration-test
        // harness, where dozens of tests share one loopback bucket, can raise
        // them out of the way (`OLYMPUS_RATE_LIMIT_PER_MIN` /
        // `OLYMPUS_REG_RATE_LIMIT_PER_MIN`). A non-numeric or zero value falls
        // back to the default.
        fn quota_per_min(var: &str, default: u32) -> Quota {
            let n = std::env::var(var)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .and_then(NonZeroU32::new)
                .unwrap_or_else(|| NonZeroU32::new(default).expect("default is nonzero"));
            Quota::per_minute(n)
        }
        let rate_limiter = Arc::new(RateLimiter::keyed(quota_per_min(
            "OLYMPUS_RATE_LIMIT_PER_MIN",
            60,
        )));
        let reg_rate_limiter = Arc::new(RateLimiter::keyed(quota_per_min(
            "OLYMPUS_REG_RATE_LIMIT_PER_MIN",
            30,
        )));

        #[cfg(feature = "federation")]
        let challenge_hash_limiter = Arc::new(RateLimiter::keyed(quota_per_min(
            "OLYMPUS_CHALLENGE_PER_MIN_PER_HASH",
            6,
        )));
        #[cfg(feature = "federation")]
        let challenge_origin_limiter = Arc::new(RateLimiter::keyed(quota_per_min(
            "OLYMPUS_CHALLENGE_PER_MIN_PER_ORIGIN",
            20,
        )));

        Self {
            pool,
            db_error,
            started_unix,
            stats_cache: Arc::new(Mutex::new(None)),
            rate_limiter,
            reg_rate_limiter,
            #[cfg(feature = "federation")]
            challenge_hash_limiter,
            #[cfg(feature = "federation")]
            challenge_origin_limiter,
            bjj_authority_key: None,
            bjj_authority_pubkey: None,
            credential_pq_key: None,
            redaction_pq_key: None,
            bjj_trusted_issuers: Vec::new(),
            trust_resolver: None,
            ingest_signing_key: None,
            redaction_blind_secret: None,
            redaction_staging: Arc::new(
                crate::api::redaction::staging::RedactionStagingTable::new(),
            ),
            ingest_provenance: crate::ingest_provenance::IngestProvenance::from_env(),
            mmd_policy: crate::mmd::MmdPolicy::from_env(),
            anchoring: crate::anchoring::AnchoringConfig::from_env(),
            anchor_http: crate::anchoring::build_http_client(std::time::Duration::from_secs(30)),
            #[cfg(feature = "federation")]
            federation_config: None,
            #[cfg(feature = "federation")]
            federation_state_dir: None,
            #[cfg(feature = "federation")]
            tor_handle: Arc::new(tokio::sync::OnceCell::new()),
        }
    }
}

/// Borrow the raw bytes behind a [`SharedSecret32`] field, for call sites
/// that need `&[u8; 32]` (hex encoding, hashing, signing) without taking an
/// owned copy of the secret.
pub fn secret_bytes(secret: &Option<SharedSecret32>) -> Option<&[u8; 32]> {
    secret.as_deref().map(std::ops::Deref::deref)
}

/// Public wrapper around the crate-private canonical `OLYMPUS_ENV`
/// classifier, so callers outside the lib crate — the `olympus-server`
/// headless binary is a separate crate and cannot reach `crate::env`
/// directly — use the same mode semantics as every in-lib call site instead
/// of a narrower ad hoc literal match. True only in full production mode;
/// preview is not production here.
pub fn is_production() -> bool {
    crate::env::is_production()
}

/// True when production security gates are enforced: production and
/// preview. Only explicit development/test relaxes them.
pub fn enforces_production_gates() -> bool {
    crate::env::enforces_production_gates()
}

/// Resolve the Ed25519 ingest/redaction signing key once at startup.
///
/// Precedence:
///  1. `OLYMPUS_INGEST_SIGNING_KEY` (32-byte hex) — the persistent,
///     operator-provided key. Required in production.
///  2. `OLYMPUS_DEV_SIGNING_KEY` when it holds 32-byte hex (explicit dev key).
///  3. **Dev only** — a stable key derived from the persisted BJJ authority
///     via domain-separated BLAKE3, so a fresh checkout can sign redaction
///     bundles without any extra setup. It persists exactly as long as the
///     BJJ authority does (which is persisted across restarts), satisfying the
///     "signing keys must be persisted" invariant for local development.
///
/// Returns `None` in production when no explicit key is configured — callers
/// (e.g. `POST /redaction/issue`) then fail closed with 503 rather than
/// silently minting signatures under an ephemeral key. The dev derivation is
/// deliberately skipped in production so the redaction signing key stays an
/// independent, operator-controlled secret there (not coupled to the BJJ key).
pub fn resolve_ingest_signing_key(bjj_authority_key: Option<&[u8; 32]>) -> Option<SharedSecret32> {
    fn parse_hex32(s: &str) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s.trim(), &mut out).ok().map(|()| out)
    }
    if let Ok(h) = std::env::var("OLYMPUS_INGEST_SIGNING_KEY") {
        if let Some(key) = parse_hex32(&h) {
            return Some(Arc::new(Zeroizing::new(key)));
        }
    }
    // The dev signing key and the BJJ-derived fallback are explicit
    // development/test only — preview and production refuse both rather
    // than sign under a development substitute.
    if !crate::env::allows_development_fallbacks() {
        return None;
    }
    if let Ok(h) = std::env::var("OLYMPUS_DEV_SIGNING_KEY") {
        if let Some(key) = parse_hex32(&h) {
            return Some(Arc::new(Zeroizing::new(key)));
        }
    }
    bjj_authority_key
        .map(derive_dev_ingest_key)
        .map(|key| Arc::new(Zeroizing::new(key)))
}

/// Domain-separated derivation of the dev-only Ed25519 ingest signing key from
/// the persisted BJJ authority. Pure (no env / IO) so it is unit-testable
/// without mutating the shared process environment.
fn derive_dev_ingest_key(bjj_authority_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:INGEST:ED25519:DEV:V1");
    hasher.update(bjj_authority_key);
    *hasher.finalize().as_bytes()
}

/// Resolve the object-level redaction blinding secret (ADR-0026) once at startup.
///
/// Precedence:
///  1. `OLYMPUS_REDACTION_BLIND_SECRET` (32-byte hex) — explicit operator secret.
///  2. **Dev only** — a stable secret derived from the persisted BJJ authority
///     key via domain-separated BLAKE3.
///
/// Production requires the explicit secret and returns `None` if it is absent
/// or invalid. This prevents a compromise of the BJJ authority key from also
/// recovering the blinding secret and retroactively de-hiding historical
/// redactions. The development fallback remains stable across restarts so
/// re-ingesting a local file reproduces the same per-object blindings and root.
pub fn resolve_redaction_blind_secret(
    bjj_authority_key: Option<&[u8; 32]>,
) -> Option<SharedSecret32> {
    if let Ok(h) = std::env::var("OLYMPUS_REDACTION_BLIND_SECRET") {
        let mut out = [0u8; 32];
        if hex::decode_to_slice(h.trim(), &mut out).is_ok() {
            return Some(Arc::new(Zeroizing::new(out)));
        }
    }
    if !crate::env::allows_development_fallbacks() {
        return None;
    }
    bjj_authority_key
        .map(derive_redaction_blind_secret)
        .map(|key| Arc::new(Zeroizing::new(key)))
}

/// Domain-separated BLAKE3 derivation of the redaction blinding secret from the
/// BJJ authority key. Stable as long as the (persisted) authority key is.
fn derive_redaction_blind_secret(bjj_authority_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:REDACTION:BLIND-SECRET:V1");
    hasher.update(bjj_authority_key);
    *hasher.finalize().as_bytes()
}

/// A 64-char lowercase-hex, domain-separated BLAKE3 fingerprint of a resolved
/// [`resolve_redaction_blind_secret`] value — **not** a way to recover the
/// secret. Used to detect "did the operator's configured secret change since
/// last boot" (`bootstrap::ensure_redaction_blind_secret_fingerprint`,
/// migration 0059) without ever persisting the secret itself, encrypted or
/// otherwise: the blind secret must remain non-recoverable from anything the
/// registry stores, unlike the ingest signing key (whose registry stores the
/// full public verifying key, because it is not a secret).
///
/// Domain-separated from every other BLAKE3 use in this codebase (leaf
/// hashing, node hashing, the secret's own derivation from the BJJ key above)
/// so this fingerprint cannot collide with or be confused for any of them.
pub fn fingerprint_redaction_blind_secret(secret: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:REDACTION:BLIND-SECRET:FINGERPRINT:V1");
    hasher.update(secret);
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod secret_resolution_tests {
    use super::{
        derive_dev_ingest_key, derive_redaction_blind_secret, fingerprint_redaction_blind_secret,
        resolve_redaction_blind_secret,
    };

    #[test]
    fn blind_secret_fingerprint_is_stable_deterministic_and_secret_sensitive() {
        let a = fingerprint_redaction_blind_secret(&[7u8; 32]);
        let a_again = fingerprint_redaction_blind_secret(&[7u8; 32]);
        let b = fingerprint_redaction_blind_secret(&[8u8; 32]);

        assert_eq!(a, a_again, "same secret must fingerprint identically");
        assert_ne!(a, b, "different secrets must fingerprint differently");
        assert_eq!(a.len(), 64, "fingerprint must be 64 lowercase-hex chars");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "fingerprint must be lowercase hex: {a}"
        );
    }

    #[test]
    fn blind_secret_fingerprint_never_contains_the_raw_secret() {
        // The fingerprint is a BLAKE3 digest, so the raw secret bytes cannot
        // appear verbatim in its hex encoding — this asserts the property
        // directly rather than trusting the hash function's opacity.
        let secret = [0xABu8; 32];
        let raw_hex = hex::encode(secret);
        let fingerprint = fingerprint_redaction_blind_secret(&secret);
        assert_ne!(
            fingerprint, raw_hex,
            "fingerprint must not equal the raw secret's own hex encoding"
        );
        assert!(
            !fingerprint.contains(&raw_hex),
            "fingerprint must not embed the raw secret's hex substring"
        );
    }

    #[test]
    fn blind_secret_fingerprint_is_domain_separated_from_its_own_derivation() {
        // Same input bytes, two different domain-separated BLAKE3 uses in this
        // module — they must not collide, or a dev-derived secret's own
        // derivation digest could be mistaken for its fingerprint (or vice
        // versa) by anything that only checks 64-hex shape.
        let seed = [3u8; 32];
        let derived_secret = derive_redaction_blind_secret(&seed);
        let fingerprint_of_seed = fingerprint_redaction_blind_secret(&seed);
        assert_ne!(hex::encode(derived_secret), fingerprint_of_seed);
    }

    struct BlindSecretEnvGuard {
        _guard: tokio::sync::MutexGuard<'static, ()>,
        old: Option<String>,
    }

    impl Drop for BlindSecretEnvGuard {
        fn drop(&mut self) {
            match self.old.take() {
                Some(value) => std::env::set_var("OLYMPUS_REDACTION_BLIND_SECRET", value),
                None => std::env::remove_var("OLYMPUS_REDACTION_BLIND_SECRET"),
            }
        }
    }

    static REDACTION_BLIND_SECRET_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    async fn with_blind_secret(value: Option<&str>) -> BlindSecretEnvGuard {
        let lock = REDACTION_BLIND_SECRET_TEST_LOCK.lock().await;
        let old = std::env::var("OLYMPUS_REDACTION_BLIND_SECRET").ok();
        match value {
            Some(value) => std::env::set_var("OLYMPUS_REDACTION_BLIND_SECRET", value),
            None => std::env::remove_var("OLYMPUS_REDACTION_BLIND_SECRET"),
        }
        BlindSecretEnvGuard { _guard: lock, old }
    }

    #[test]
    fn dev_derivation_is_stable_nonzero_and_binds_to_bjj() {
        let a = derive_dev_ingest_key(&[7u8; 32]);
        // Deterministic — same BJJ key always yields the same signing key, so
        // historical redaction signatures stay verifiable across restarts.
        assert_eq!(a, derive_dev_ingest_key(&[7u8; 32]));
        assert_ne!(a, [0u8; 32]);
        // Distinct BJJ authority → distinct derived key (no cross-instance reuse).
        assert_ne!(a, derive_dev_ingest_key(&[8u8; 32]));
    }

    #[test]
    fn redaction_blind_secret_derivation_is_stable_nonzero_and_binds_to_bjj() {
        let a = derive_redaction_blind_secret(&[7u8; 32]);
        // Stable across restarts (so re-ingest reproduces the same object root)...
        assert_eq!(a, derive_redaction_blind_secret(&[7u8; 32]));
        assert_ne!(a, [0u8; 32]);
        // ...distinct per BJJ authority...
        assert_ne!(a, derive_redaction_blind_secret(&[8u8; 32]));
        // ...and domain-separated from the ingest signing key derivation.
        assert_ne!(a, derive_dev_ingest_key(&[7u8; 32]));
    }

    #[tokio::test]
    async fn production_requires_explicit_redaction_blind_secret() {
        let _env = crate::env::with_olympus_env(Some("production")).await;
        let _secret = with_blind_secret(None).await;
        assert!(resolve_redaction_blind_secret(Some(&[7u8; 32])).is_none());
    }

    #[tokio::test]
    async fn production_rejects_an_invalid_redaction_blind_secret() {
        let _env = crate::env::with_olympus_env(Some("production")).await;
        let _secret = with_blind_secret(Some("not-32-byte-hex")).await;
        assert!(resolve_redaction_blind_secret(Some(&[7u8; 32])).is_none());
    }

    #[tokio::test]
    async fn production_uses_explicit_redaction_blind_secret_independent_of_bjj() {
        let _env = crate::env::with_olympus_env(Some("production")).await;
        let expected = [0xabu8; 32];
        let _secret = with_blind_secret(Some(&hex::encode(expected))).await;
        let resolved = resolve_redaction_blind_secret(Some(&[7u8; 32]))
            .expect("production accepts an explicit blind secret");
        assert_eq!(**resolved, expected);
        assert_ne!(**resolved, derive_redaction_blind_secret(&[7u8; 32]));
    }

    #[tokio::test]
    async fn unrecognised_env_refuses_bjj_derived_redaction_blind_secret() {
        // Only explicit development/test may derive; an unrecognised value
        // (production on stable, preview on the preview channel) must not.
        let _env = crate::env::with_olympus_env(Some("staging")).await;
        let _secret = with_blind_secret(None).await;
        assert!(resolve_redaction_blind_secret(Some(&[7u8; 32])).is_none());
    }

    #[tokio::test]
    async fn development_falls_back_to_bjj_derived_redaction_blind_secret() {
        let _env = crate::env::with_olympus_env(Some("development")).await;
        let _secret = with_blind_secret(None).await;
        let bjj = [7u8; 32];
        let resolved = resolve_redaction_blind_secret(Some(&bjj))
            .expect("development derives a redaction blind secret");
        assert_eq!(**resolved, derive_redaction_blind_secret(&bjj));
    }
}
