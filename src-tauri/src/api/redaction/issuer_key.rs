//! `GET /redaction/issuer-key` — publish this instance's Ed25519 **verifying
//! key** (ADR-0030).
//!
//! Redaction bundles are signed with `state.ingest_signing_key`
//! (`OLYMPUS_INGEST_SIGNING_KEY`): the V4 bundles the producer mints now, and
//! the V3 bundles it minted before ADR-0048 step 7. The matching public key is
//! what a recipient / auditor supplies to check the signature: to
//! `bundle_v4::verify` for a V4 bundle, or to the in-app
//! `verifyRedactionBundleV3` for a legacy V3 bundle. The public key is, by
//! definition, public — so this
//! endpoint is **unauthenticated**, mirroring `/public/stats`, and lets the
//! Redaction-audit UI pre-fill the trust anchor instead of requiring manual hex
//! entry.
//!
//! Trust note: this key is self-reported by the producing instance, so it is a
//! *convenience* anchor for auditing an instance's own output. An independent
//! auditor verifying a bundle from an untrusted source must still obtain the
//! issuer key out-of-band; the UI keeps the field editable for exactly that.
//!
//! Historical keys (docs/key-rotation.md): every ingest signing pubkey this
//! instance successfully *registers* is recorded in `account_signing_keys`
//! (`purpose = 'ingest_signing'`, migration 0057) by
//! `bootstrap::ensure_ingest_signing_key`. `history` below surfaces that
//! registry so a verifier who only has this live endpoint — not an
//! out-of-band archive of retired keys — can still resolve which key signed
//! an older bundle, closing the gap `docs/key-rotation.md` previously
//! documented as unresolved ("Redaction bundles: `GET /redaction/issuer-key`
//! serves only the current key"). Registration is logged-and-non-fatal on
//! failure, so `history` is not a guaranteed-complete record — even the
//! live key returned above can be absent from it; see the doc comment on
//! `IssuerKeyResponse::history` for the exact caller-facing contract.
//!
//! ADR-0048 step 5: the response also carries the SLH-DSA-SHA2-256s
//! redaction issuer key that will sign V5 bundles (`slhDsa`, `null` when none
//! is loaded) and every redaction key this node pins in
//! `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS`, current and retired
//! (`slhDsaTrustedKeys`). The same trust note applies: these are
//! self-reported convenience anchors.

use axum::{extract::State, http::StatusCode, Json};
use ed25519_dalek::SigningKey;
use serde::Serialize;

use crate::state::{self, AppState};

use super::types::{err, ApiError};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerKeyHistoryEntry {
    /// Ed25519 verifying key (32 bytes, lowercase hex) that was active
    /// during this window.
    pub ed25519_pubkey_hex: String,
    /// RFC 3339 timestamp this key became active, or `null` if unbounded
    /// (the first-ever registered key, or any key registered before its
    /// exact activation time was known).
    pub valid_from: Option<String>,
    /// RFC 3339 timestamp this key was superseded, or `null` if it is the
    /// currently active key.
    pub valid_until: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerKeyResponse {
    /// The Ed25519 verifying key (32 bytes, lowercase hex) that signs V3
    /// redaction bundles produced by this instance. Unchanged field —
    /// existing consumers (the Redaction-audit UI's auto-fill) need no
    /// changes.
    pub ed25519_pubkey_hex: String,
    /// Every distinct ingest signing pubkey this instance has successfully
    /// *registered*, oldest first. The entry for the currently active key
    /// (`validUntil: null`) normally has the same value as
    /// `ed25519_pubkey_hex` above, since both come from the same startup
    /// resolution — but `bootstrap::ensure_ingest_signing_key`'s startup
    /// call is logged-and-non-fatal on failure (e.g. a transient DB error
    /// during that one call), so a caller MUST NOT assume
    /// `ed25519_pubkey_hex` is always present in `history`: treat a missing
    /// or absent-entirely-empty `history` as "unknown / registration may
    /// have failed", never as "no prior keys existed" or "this cannot be
    /// the active key".
    pub history: Vec<IssuerKeyHistoryEntry>,
    /// This node's SLH-DSA redaction issuer key, or `null` when none is
    /// loaded (production without `OLYMPUS_REDACTION_PQ_KEY_FILE`).
    pub slh_dsa: Option<IssuerPqKey>,
    /// Every redaction issuer key this node pins, current and retired,
    /// sorted by key ID. Includes [`Self::slh_dsa`] when it is present.
    pub slh_dsa_trusted_keys: Vec<IssuerPqKey>,
}

/// One SLH-DSA-SHA2-256s redaction issuer key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerPqKey {
    /// Always `slh-dsa-sha2-256s`.
    pub suite: &'static str,
    /// `BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public_key)`, lowercase hex.
    pub key_id_hex: String,
    /// The 64-byte FIPS 205 public key, lowercase hex.
    pub public_key_hex: String,
}

impl IssuerPqKey {
    fn new(key_id: &[u8; 32], public_key: &[u8]) -> Self {
        Self {
            suite: olympus_crypto::redaction_v5::REDACTION_PQ_SUITE,
            key_id_hex: hex::encode(key_id),
            public_key_hex: hex::encode(public_key),
        }
    }
}

/// Return the Ed25519 public key matching the bundle signing key, plus its
/// registry history if a DB pool is available.
///
/// `503` if no ingest signing key is configured (same condition under which
/// `/redaction/redact` cannot sign a bundle).
pub async fn get_issuer_key(
    State(state): State<AppState>,
) -> Result<Json<IssuerKeyResponse>, ApiError> {
    let signing_key = state::secret_bytes(&state.ingest_signing_key).ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Redaction signing key unavailable: set OLYMPUS_INGEST_SIGNING_KEY \
             (or OLYMPUS_DEV_SIGNING_KEY=true in dev).",
        )
    })?;
    let vk = SigningKey::from_bytes(signing_key).verifying_key();
    let ed25519_pubkey_hex = hex::encode(vk.to_bytes());

    let history = match state.pool.as_ref() {
        Some(pool) => fetch_history(pool).await.unwrap_or_else(|e| {
            tracing::warn!("get_issuer_key: reading ingest-signing-key history: {e}");
            Vec::new()
        }),
        None => Vec::new(),
    };

    let local = state
        .redaction_pq_key
        .as_deref()
        .and_then(super::pq::public_key_of);
    let slh_dsa_trusted_keys = super::pq::trusted_keys(local.as_ref().map(|(pk, _)| pk))
        .map_err(|e| {
            tracing::error!("get_issuer_key: {e}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OLYMPUS_REDACTION_PQ_TRUSTED_KEYS is invalid; see the server log.",
            )
        })?
        .iter()
        .map(|(key_id, public_key)| IssuerPqKey::new(key_id, public_key))
        .collect();
    let slh_dsa = local.map(|(public_key, key_id)| IssuerPqKey::new(&key_id, &public_key));

    Ok(Json(IssuerKeyResponse {
        ed25519_pubkey_hex,
        history,
        slh_dsa,
        slh_dsa_trusted_keys,
    }))
}

async fn fetch_history(pool: &sqlx::PgPool) -> Result<Vec<IssuerKeyHistoryEntry>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        public_key: String,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_until: Option<chrono::DateTime<chrono::Utc>>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT public_key, valid_from, valid_until FROM account_signing_keys \
         WHERE purpose = 'ingest_signing' \
         ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| IssuerKeyHistoryEntry {
            ed25519_pubkey_hex: r.public_key,
            valid_from: r.valid_from.map(|t| t.to_rfc3339()),
            valid_until: r.valid_until.map(|t| t.to_rfc3339()),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_503_without_signing_key() {
        let state = AppState::new(None);
        let res = get_issuer_key(State(state)).await;
        let (status, _) = res.expect_err("must 503 without a signing key");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn returns_pubkey_matching_signing_key() {
        let seed = [7u8; 32];
        let mut state = AppState::new(None);
        state.ingest_signing_key = Some(std::sync::Arc::new(zeroize::Zeroizing::new(seed)));
        let Json(body) = get_issuer_key(State(state))
            .await
            .expect("must return the public key");
        // The handler's hex must equal the verifying key derived from the seed.
        let expected = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        assert_eq!(body.ed25519_pubkey_hex, expected);
        assert_eq!(body.ed25519_pubkey_hex.len(), 64);
    }

    #[tokio::test]
    async fn serves_the_slh_dsa_key_and_its_pin() {
        use olympus_crypto::redaction_v5::redaction_pq_key_id;
        use olympus_crypto::signature_envelope::SlhDsaSigningKey;

        let mut state = AppState::new(None);
        state.ingest_signing_key = Some(std::sync::Arc::new(zeroize::Zeroizing::new([5u8; 32])));
        let Json(body) = get_issuer_key(State(state.clone()))
            .await
            .expect("an Ed25519 key alone still answers");
        assert_eq!(body.slh_dsa, None);

        let key = SlhDsaSigningKey::from_seeds(&[4; 32], &[5; 32], &[6; 32]);
        let public_key: [u8; 64] = key.public_key_bytes().try_into().unwrap();
        state.redaction_pq_key = Some(std::sync::Arc::new(key));
        let Json(body) = get_issuer_key(State(state))
            .await
            .expect("must return both keys");
        let expected = IssuerPqKey {
            suite: "slh-dsa-sha2-256s",
            key_id_hex: hex::encode(redaction_pq_key_id(&public_key)),
            public_key_hex: hex::encode(public_key),
        };
        assert_eq!(body.slh_dsa.as_ref(), Some(&expected));
        assert!(body.slh_dsa_trusted_keys.contains(&expected));
    }

    #[tokio::test]
    async fn history_is_empty_without_a_pool() {
        // AppState::new(None) has no DB pool — the handler must degrade to
        // live-key-only rather than error, per the doc comment on `history`.
        let seed = [3u8; 32];
        let mut state = AppState::new(None);
        state.ingest_signing_key = Some(std::sync::Arc::new(zeroize::Zeroizing::new(seed)));
        let Json(body) = get_issuer_key(State(state))
            .await
            .expect("must return the public key even with no pool");
        assert!(
            body.history.is_empty(),
            "no pool means no history, not an error"
        );
    }
}
