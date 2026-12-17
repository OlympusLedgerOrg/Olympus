//! `POST /credentials/{id}/revoke` — authority-signed revocation: one
//! SLH-DSA-SHA2-256s signature over `OLY:SBT:PQ:REVOKE:V2`, binding the
//! credential's quorum policy as issuance did (audit M8) (`super::pq`,
//! ADR-0048 step 3).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;

use super::types::{CredentialRow, CredentialView};
use super::{db_err, db_or_503, err, require_admin, ApiError};

pub(super) async fn revoke_credential(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Path(id): Path<String>,
) -> Result<Json<CredentialView>, ApiError> {
    let pool = db_or_503(&state)?;
    require_admin(pool, &auth).await?;

    let row: CredentialRow = sqlx::query_as("SELECT * FROM key_credentials WHERE id = $1")
        .bind(&id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "credential not found"))?;
    if row.revoked_at.is_some() {
        return Err(err(StatusCode::CONFLICT, "credential is already revoked"));
    }

    let pq_key = state.credential_pq_key.clone().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "SLH-DSA credential key not loaded",
        )
    })?;
    let commit_id = crate::anchoring::checkpoint_pq::decode_hex::<32>(&row.commit_id, "commit_id")
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    // The revocation binds the same policy issuance bound, reconstructed
    // from the stored columns. A row whose policy columns are partial or
    // malformed already fails verification; refuse to sign a revocation
    // over a policy nobody issued rather than launder the tamper.
    let policy = super::pq::policy_from_columns(
        row.quorum_threshold,
        row.quorum_pq_roster.as_ref(),
        row.quorum_pq_approvals.as_ref(),
    )
    .map_err(|reason| {
        err(
            StatusCode::CONFLICT,
            &format!("credential quorum policy is not reconstructable: {reason}"),
        )
    })?;

    // A well-formed policy is not yet the issued policy: a database write
    // can substitute one structurally valid policy for another. Authenticate
    // it against the stored V2 issuer signature before attesting to it, so
    // a revocation never binds a policy nobody issued (and the guarded
    // UPDATE below never locks in a proof that cannot verify).
    //
    // The refusal applies only while the issuer key is still trusted at
    // `issued_at`. Once an operator removes a compromised issuer's pin, the
    // credential already grants nothing here, and refusing would leave the
    // node unable to record revocation evidence for relying parties that
    // still resolve that issuer themselves.
    let issued_at_unix = row.issued_at.assume_utc().unix_timestamp();
    let issued_wire = row.issued_pq_signature.as_deref();
    let issued_policy_verifies = super::pq::verify(
        &row.commit_id,
        super::pq::Statement::Issue {
            issued_at_unix,
            policy: policy.clone(),
        },
        issued_wire,
    );
    if !issued_policy_verifies && super::pq::key_trusted_to_issue(issued_wire, issued_at_unix) {
        return Err(err(
            StatusCode::CONFLICT,
            "credential issuer signature does not verify over its stored quorum policy; \
             it already fails verification and cannot be revoked",
        ));
    }

    let revoked_at_unix = crate::time_compat::unix_now();
    let pq_sig = super::pq::sign_revoke(pq_key, commit_id, revoked_at_unix, policy)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("SLH-DSA sign (revoke): {e}"),
            )
        })?;
    let revoked_at_naive = crate::time_compat::from_unix(revoked_at_unix)
        .map(crate::time_compat::naive_utc)
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "bad timestamp"))?;

    // `AND revoked_at IS NULL` closes the TOCTOU between the SELECT above and
    // this UPDATE: two concurrent revokes could both pass the `is_some()` check,
    // then both write different `revoked_at`/signatures, leaving the row signed
    // for a timestamp some observers already rejected. The guarded UPDATE makes
    // the first writer win; the loser's `rows_affected() == 0` becomes a 409.
    let result = sqlx::query(
        "UPDATE key_credentials
            SET revoked_at = $1,
                revoked_pq_signature = $2
          WHERE id = $3 AND revoked_at IS NULL",
    )
    .bind(revoked_at_naive)
    .bind(sqlx::types::Json(&pq_sig))
    .bind(&id)
    .execute(pool)
    .await
    .map_err(db_err)?;

    if result.rows_affected() == 0 {
        return Err(err(StatusCode::CONFLICT, "credential is already revoked"));
    }

    let updated: CredentialRow = sqlx::query_as("SELECT * FROM key_credentials WHERE id = $1")
        .bind(&id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    Ok(Json(updated.into()))
}
