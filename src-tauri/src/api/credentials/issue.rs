//! `POST /credentials` — issue a credential (plaintext, BLAKE3-committed,
//! and/or M-of-N quorum). Pure code-motion from `credentials/mod.rs`.

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;

use super::crypto::{
    compute_commit_id, compute_commit_id_for_commitment_v2, sbt_attribute_digest_v2,
    sbt_commitment_v2, SBT_COMMITMENT_V2,
};
use super::pq::QuorumV3Status;
use super::quorum::build_quorum;
use super::types::{CredentialRow, CredentialView};
use super::{db_err, db_or_503, err, require_admin, ApiError};

fn invalid_details_err(e: olympus_crypto::canonical::CanonError) -> ApiError {
    err(
        StatusCode::UNPROCESSABLE_ENTITY,
        &format!("details must be RFC 8785 JCS-canonicalizable JSON: {e}"),
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct IssueRequest {
    holder_key: String,
    credential_type: String,
    #[serde(default)]
    details: serde_json::Value,
    /// Optional override; defaults to "olympus:federation".
    #[serde(default)]
    issuer: Option<String>,
    /// If true, the server computes a version 2 (BLAKE3, ADR-0048)
    /// commitment over `details`, stores the commitment instead of the
    /// cleartext, and returns the opening `(m, r)` to the caller exactly
    /// once. Holders must persist `(m, r)` to verify the credential later —
    /// server discards them.
    #[serde(default)]
    commit: bool,
    /// If true, issue as an M-of-N federation quorum credential: the issuing
    /// node collects OLY:SBT:QUORUM:V3 approvals from its trusted peers (over
    /// Tor) until `quorum_threshold` roster members have approved. Fails
    /// closed (409) if the quorum can't be reached.
    #[serde(default)]
    quorum: bool,
    /// Quorum threshold `M`. Defaults to `OLYMPUS_FEDERATION_QUORUM_THRESHOLD`
    /// when omitted. Must be `>= 2` and `<=` the roster size.
    #[serde(default)]
    quorum_threshold: Option<u32>,
    /// Optional expiry, unix seconds, strictly in the future. Embedded into
    /// the signed `details` object under `expires_at` so it is covered by
    /// `commit_id` — enforcement then rejects the credential in both the
    /// scope resolver and `POST /credentials/{id}/verify` once passed.
    /// Rejected together with `commit: true`: the server cannot read
    /// committed cleartext, so a committed expiry would be unenforceable.
    #[serde(default)]
    expires_at: Option<i64>,
}

/// Returned exactly once on `POST /credentials` when `commit: true`. The
/// server stores only the commitment; this opening is the caller's only
/// way to verify the credential later.  Also accepted (via
/// `VerifyRequest`) on `POST /credentials/{id}/verify` to prove knowledge
/// of the cleartext attributes.
///
/// For a version 2 commitment (the only kind issued) `m` and `r` are 64-char
/// lowercase hex. Version 1 rows, issued before ADR-0048 step 7, open with
/// decimal BN254 scalars.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct OpeningPayload {
    pub(super) m: String,
    pub(super) r: String,
}

/// Wrapping envelope for `POST /credentials` so the opening can ride
/// alongside the credential view without polluting the read-side shape.
#[derive(Debug, Serialize)]
pub(super) struct IssueResponse {
    #[serde(flatten)]
    credential: CredentialView,
    /// Present iff the issue request had `commit: true`. Never returned by
    /// `GET /credentials/{id}` — opener-only knowledge.
    #[serde(skip_serializing_if = "Option::is_none")]
    opening: Option<OpeningPayload>,
    /// Present iff the issue request had `quorum: true` — the live quorum
    /// status (valid / threshold / total) computed at issue time.
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum_status: Option<QuorumV3Status>,
}

pub(super) async fn issue_credential(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(body): Json<IssueRequest>,
) -> Result<(StatusCode, Json<IssueResponse>), ApiError> {
    let pool = db_or_503(&state)?;
    require_admin(pool, &auth).await?;

    if body.holder_key.trim().is_empty() {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "holder_key required"));
    }
    if body.credential_type.trim().is_empty() {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "credential_type required",
        ));
    }
    let mut details = if body.details.is_null() {
        serde_json::json!({})
    } else {
        body.details
    };

    let pq_key = state.credential_pq_key.clone().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "SLH-DSA credential key not loaded — set OLYMPUS_CREDENTIAL_PQ_KEY_FILE",
        )
    })?;

    let issued_at_unix = crate::time_compat::unix_now();

    // Sign only under a key the trust source lets issue now. After an
    // ADR-0041 genesis that is the Active snapshot, and this node's own key
    // counts only if it is listed: without this check the row would be
    // stored and acknowledged, then refused by verification and scope
    // grants.
    let own_public_key: olympus_crypto::sbt_pq::SbtPqPublicKey = pq_key
        .public_key_bytes()
        .try_into()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "SLH-DSA key"))?;
    // Capture which snapshot this check is decided under, before deciding:
    // a successor published from here on is caught by the commit-time
    // revalidation below (#2512), never silently acknowledged.
    let trust_at_check = super::pq::served_snapshot_token();
    super::pq::may_issue_with(&own_public_key, issued_at_unix)
        .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &e))?;

    // Signed expiry (details.expires_at). The param is injected into
    // `details` BEFORE canonicalization so the expiry is bound into
    // commit_id; a bare column would be alterable post-issuance without
    // breaking the signature. All expiry shapes are then validated off the
    // final `details`, so a hand-set details.expires_at follows the same
    // rules as the param.
    if let Some(exp) = body.expires_at {
        let serde_json::Value::Object(ref mut map) = details else {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "details must be a JSON object to carry expires_at",
            ));
        };
        match map.get(super::types::DETAILS_EXPIRES_AT_KEY) {
            Some(existing) if existing.as_i64() != Some(exp) => {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "expires_at conflicts with an existing details.expires_at value",
                ));
            }
            _ => {
                map.insert(
                    super::types::DETAILS_EXPIRES_AT_KEY.to_owned(),
                    serde_json::json!(exp),
                );
            }
        }
    }
    if details.get(super::types::DETAILS_EXPIRES_AT_KEY).is_some() {
        if body.commit {
            // Committed rows store `{}` and bind a commitment; the
            // server could never read the expiry back to enforce it, and the
            // opening-based verify path checks only (m, r). Fail closed at
            // issuance instead of minting an unenforceable expiry.
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "expires_at is not supported with commit: true — a committed \
                 expiry would be unenforceable",
            ));
        }
        match super::types::details_expiry(&details) {
            super::types::DetailsExpiry::At(at) if at > issued_at_unix => {}
            super::types::DetailsExpiry::At(_) => {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "expires_at must be strictly in the future (unix seconds)",
                ));
            }
            _ => {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "details.expires_at must be an integer unix timestamp",
                ));
            }
        }
    }

    // Commit path (ADR-0048 step 7, version 2): m = BLAKE3 digest of the
    // canonical details, r = 32 random bytes, C = BLAKE3(lp(m) || lp(r)).
    // Store (C, version 2) and replace `details` with `{}` so the cleartext
    // never hits the DB. commit_id binds the commitment, not the details.
    let (commit_id_bytes, stored_details, commitment_hex, opening) = if body.commit {
        let m = zeroize::Zeroizing::new(
            sbt_attribute_digest_v2(&details).map_err(invalid_details_err)?,
        );
        let mut r = zeroize::Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *r);
        let c = sbt_commitment_v2(&m, &r);
        let cid = compute_commit_id_for_commitment_v2(
            &body.holder_key,
            &body.credential_type,
            issued_at_unix,
            &c,
        );
        // This response is the explicit declassification boundary: the holder
        // requested the opening, so it leaves the server exactly once.
        let opening = OpeningPayload {
            m: hex::encode(*m),
            r: hex::encode(*r),
        };
        (
            cid,
            serde_json::json!({}),
            Some(hex::encode(c)),
            Some(opening),
        )
    } else {
        let cid = compute_commit_id(
            &body.holder_key,
            &body.credential_type,
            issued_at_unix,
            &details,
        )
        .map_err(invalid_details_err)?;
        (cid, details.clone(), None, None)
    };
    let commit_id_hex = hex::encode(commit_id_bytes);
    let id = Uuid::new_v4().to_string();
    let issuer = body
        .issuer
        .unwrap_or_else(|| "olympus:federation".to_owned());
    let issued_at_naive = crate::time_compat::from_unix(issued_at_unix)
        .map(crate::time_compat::naive_utc)
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "bad timestamp"))?;

    let cv_param: Option<i16> = commitment_hex.as_ref().map(|_| SBT_COMMITMENT_V2);

    // Federation quorum (opt-in). Assemble the V3 roster, collect the local +
    // peer approvals and verify the threshold is met. Co-signers recompute
    // commit_id from the commitment (committed rows) or the cleartext
    // details (plaintext rows).
    let commitment_ref = commitment_hex.as_deref();
    let details_ref = if commitment_ref.is_some() {
        None
    } else {
        Some(&details)
    };
    let quorum_built = if body.quorum {
        Some(
            build_quorum(
                &state,
                &pq_key,
                &commit_id_bytes,
                body.quorum_threshold,
                &body.holder_key,
                &body.credential_type,
                issued_at_unix,
                details_ref,
                commitment_ref,
            )
            .await?,
        )
    } else {
        None
    };
    let (q_threshold, q_pq_roster, q_pq_approvals) = match &quorum_built {
        Some(q) => (
            Some(q.threshold),
            Some(q.pq_roster_json.clone()),
            Some(q.pq_approvals_json.clone()),
        ),
        None => (None, None, None),
    };

    // ADR-0048 step 3 + audit M8: the issuer's one SLH-DSA signature
    // (OLY:SBT:PQ:ISSUE:V2) binds commit_id AND the quorum policy exactly
    // as it will be stored — required with this threshold/roster, or
    // explicitly not required. Deriving the policy from the stored
    // columns (not from the request) is what makes a later database
    // write nulling those columns break this signature instead of
    // downgrading the credential to single-signer.
    let policy =
        super::pq::policy_from_columns(q_threshold, q_pq_roster.as_ref(), q_pq_approvals.as_ref())
            .map_err(|reason| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("quorum policy: {reason}"),
                )
            })?;
    let pq_sig = super::pq::sign_issue(std::sync::Arc::clone(&pq_key), commit_id_bytes, policy)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("SLH-DSA sign: {e}"),
            )
        })?;

    // Red-team: the UNIQUE constraint on `commit_id` (migration 0040)
    // turns two concurrent issuances of the same `(holder, type,
    // issued_at_second, details)` tuple — which compute identical
    // `commit_id` values — into a constraint hit on the second caller
    // instead of a duplicate-row pair. Use `ON CONFLICT (commit_id) DO
    // NOTHING RETURNING id` so the race is idempotent: if a concurrent
    // request already inserted, fall through to the existing row and
    // return its `id` instead of producing an opaque 500.
    let mut tx = pool.begin().await.map_err(db_err)?;
    let inserted_id: Option<(String,)> = sqlx::query_as(
        "INSERT INTO key_credentials
             (id, holder_key, credential_type, issued_at, issuer,
              sbt_nontransferable, commit_id, details,
              commitment_hex, commitment_version,
              quorum_threshold, issued_pq_signature,
              quorum_pq_roster, quorum_pq_approvals)
         VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7,
                 $8, $9,
                 $10, $11,
                 $12, $13)
         ON CONFLICT (commit_id) DO NOTHING
         RETURNING id",
    )
    .bind(&id)
    .bind(&body.holder_key)
    .bind(&body.credential_type)
    .bind(issued_at_naive)
    .bind(&issuer)
    .bind(&commit_id_hex)
    .bind(&stored_details)
    .bind(&commitment_hex)
    .bind(cv_param)
    .bind(q_threshold)
    .bind(sqlx::types::Json(&pq_sig))
    .bind(&q_pq_roster)
    .bind(&q_pq_approvals)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    // If `inserted_id` is None, a concurrent issuance already wrote a
    // row with this `commit_id`. Resolve the existing row's `id` so
    // downstream code (the response shape) operates
    // on the canonical row regardless of which caller won the race.
    let won_insert = inserted_id.is_some();
    let id = match inserted_id {
        Some((existing_id,)) => existing_id,
        None => {
            let existing: (String,) =
                sqlx::query_as("SELECT id FROM key_credentials WHERE commit_id = $1 LIMIT 1")
                    .bind(&commit_id_hex)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_err)?;
            tracing::info!(
                "credentials: idempotent issue — concurrent caller already inserted commit_id={commit_id_hex}; returning existing row id={}",
                existing.0
            );
            existing.0
        }
    };

    // The quorum status describes THIS request's roster and approvals, which
    // are on the row only if this caller won the insert. On the idempotent
    // lost-race path the canonical row carries the winner's quorum, so report
    // nothing rather than misdescribe it.
    let quorum_status = if won_insert {
        quorum_built.map(|q| q.status)
    } else {
        None
    };

    // #2512: if a successor trust list was published after the issuance
    // check above and it no longer grants this node's key, refuse instead
    // of acknowledging a credential scope checks would reject. The pin
    // holds the served snapshot still from this re-check through the
    // commit, so no successor can land in between; publishing waits.
    // Scope: this closes the window for snapshots this process serves. A
    // successor another writer activated in the same database but this
    // process has not published yet is picked up by the scheduler's next
    // pass, as before.
    let _snapshot_pin = crate::trust::runtime::pin_served_snapshot().await;
    if let Err(reason) = super::pq::revalidate_issue(
        trust_at_check,
        &own_public_key,
        crate::time_compat::unix_now(),
    ) {
        // Dropping `tx` rolls the insert back: no row is stored.
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, &reason));
    }
    tx.commit().await.map_err(db_err)?;
    drop(_snapshot_pin);

    let row: CredentialRow = sqlx::query_as("SELECT * FROM key_credentials WHERE id = $1")
        .bind(&id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    Ok((
        StatusCode::CREATED,
        Json(IssueResponse {
            credential: row.into(),
            // The opening `(m, r)` was derived from THIS request's `details`, so
            // on the lost-race path it does not match the stored commitment the
            // winning caller wrote. Returning it would hand the caller a useless
            // (and confusing) opening and leak this request's one-time blinding;
            // gate it on `won_insert`, exactly like `quorum_status` above.
            opening: if won_insert { opening } else { None },
            quorum_status,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn issue_request_commit_defaults_to_false() {
        // Backward compat: requests omitting `commit` must keep the
        // plaintext path. A test pinned on the deserialised default
        // prevents anyone from quietly flipping the default.
        let body: IssueRequest = serde_json::from_value(json!({
            "holder_key": "alice",
            "credential_type": "press",
            "details": {"x": 1}
        }))
        .expect("deserialize");
        assert!(!body.commit);
    }
}
