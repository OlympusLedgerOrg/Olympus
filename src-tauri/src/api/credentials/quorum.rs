//! Quorum-issuance support: OLY:SBT:QUORUM:V3 roster assembly and local +
//! peer approval collection (ADR-0048 step 3). The explicit approval set is
//! the only quorum attestation; the Groth16 `federation_quorum` proof was
//! removed (ADR-0045) and the Baby Jubjub V2 co-signatures by migration 0069.

use std::sync::Arc;

use axum::http::StatusCode;
use olympus_crypto::sbt_pq::SBT_QUORUM_V3_MAX_ROSTER;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;

use super::pq::{self, QuorumV3Status};
use super::{err, ApiError};
use crate::quorum;
use crate::state::AppState;

/// Everything a quorum issuance produces, threaded back into the INSERT.
pub(super) struct QuorumBuilt {
    pub(super) threshold: i32,
    pub(super) status: QuorumV3Status,
    /// The pinned roster (hex SLH-DSA keys) and the approvals over it.
    pub(super) pq_roster_json: serde_json::Value,
    pub(super) pq_approvals_json: serde_json::Value,
}

/// Validate the requested quorum parameters against the roster size (audit
/// M-2). Returns `Err(message)` — surfaced as a 422 — for any quorum that a
/// single key could satisfy on its own, or that asks for more approvals than
/// there are roster members, or the roster exceeds the cap. `Ok(())` means
/// a genuine multi-party M-of-N (`2 <= M <= N <= 10`, `N >= 2`).
fn validate_quorum_params(threshold: usize, n: usize) -> Result<(), String> {
    if n < 2 {
        return Err(format!(
            "quorum credentials require a multi-member roster (N >= 2), but only {n} SLH-DSA \
             key(s) hold the federation_authority role. Pin at least one peer's credential key \
             in {} (after an ADR-0041 genesis: grant it the role in the trust list), or issue a \
             non-quorum credential.",
            pq::TRUSTED_KEYS_ENV
        ));
    }
    if threshold < 2 {
        return Err(format!(
            "quorum_threshold must be >= 2 for a genuine multi-party quorum; {threshold} would let \
             a single signer (including the issuing node alone) satisfy it. Set {} or pass an \
             explicit quorum_threshold >= 2.",
            quorum::QUORUM_THRESHOLD_ENV,
        ));
    }
    if n > SBT_QUORUM_V3_MAX_ROSTER {
        return Err(format!(
            "quorum roster has {n} members, over the maximum of {SBT_QUORUM_V3_MAX_ROSTER}; \
             narrow the federation_authority pins in {} (after an ADR-0041 genesis: the trust \
             list's federation_authority entries)",
            pq::TRUSTED_KEYS_ENV
        ));
    }
    if threshold > n {
        return Err(format!(
            "quorum_threshold {threshold} exceeds the roster size {n}; pin more peers or lower \
             the threshold"
        ));
    }
    Ok(())
}

/// Assemble the roster and gather the local + peer approvals. Returns a 409
/// if the quorum can't be reached, or a 422 if the requested threshold does
/// not fit the roster.
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_quorum(
    // Only the federation build reads `state` (peer approval collection).
    #[cfg_attr(not(feature = "federation"), allow(unused_variables))] state: &AppState,
    pq_key: &Arc<SlhDsaSigningKey>,
    commit_id_bytes: &[u8; 32],
    threshold_req: Option<u32>,
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    details_for_cosign: Option<&serde_json::Value>,
    commitment_for_cosign: Option<&str>,
) -> Result<QuorumBuilt, ApiError> {
    // The roster is every key trusted for FederationAuthority now. The
    // issuing node's own key must be on it: its approval is what anchors
    // the roster to a trusted issuer.
    let roster = pq::federation_roster(issued_at_unix)
        .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &e))?;
    let own_key_id = pq::local_key_id();
    if !roster
        .iter()
        .any(|key| Some(olympus_crypto::sbt_pq::sbt_pq_key_id(key)) == own_key_id)
    {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "this node's SLH-DSA credential key does not hold the federation_authority role",
        ));
    }

    let threshold = threshold_req.unwrap_or_else(quorum::configured_threshold);
    // Audit M-2 — fail closed on a degenerate "quorum". A quorum credential
    // exists to prove multi-party agreement, so a single key MUST NOT be able
    // to satisfy its own M-of-N.
    if let Err(msg) = validate_quorum_params(threshold as usize, roster.len()) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &msg));
    }

    let local_approval = pq::sign_quorum_v3(
        Arc::clone(pq_key),
        *commit_id_bytes,
        threshold,
        roster.clone(),
    )
    .await
    .map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("SLH-DSA quorum sign: {e}"),
        )
    })?;
    #[allow(unused_mut)]
    let mut approvals = vec![local_approval];

    // Collect approvals from peers over Tor (federation builds only). The
    // local approval rides along as the request's authentication.
    #[cfg(feature = "federation")]
    {
        let remaining = (threshold as usize).saturating_sub(approvals.len());
        if remaining > 0 {
            match crate::federation::cosign::collect_cosignatures(
                state,
                commit_id_bytes,
                holder_key,
                credential_type,
                issued_at_unix,
                details_for_cosign,
                commitment_for_cosign,
                threshold,
                &roster,
                &approvals[0],
                remaining,
            )
            .await
            {
                Ok(remote) => approvals.extend(remote),
                Err(e) => tracing::warn!("quorum: peer approval collection failed: {e}"),
            }
        }
    }
    #[cfg(not(feature = "federation"))]
    let _ = (
        holder_key,
        credential_type,
        details_for_cosign,
        commitment_for_cosign,
    );

    let pq_roster_json = pq::roster_to_json(&roster);
    let pq_approvals_json = serde_json::to_value(&approvals).map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("serialize approvals: {e}"),
        )
    })?;
    // Verify exactly what will be stored, by the fresh-acceptance check
    // (Slice 3 H2), so issuance cannot mint a quorum that would never
    // grant anything: the issuer anchor's window must cover now.
    let status = pq::verify_quorum_v3_fresh(
        &hex::encode(commit_id_bytes),
        issued_at_unix,
        crate::time_compat::unix_now(),
        threshold as i32,
        Some(&pq_roster_json),
        Some(&pq_approvals_json),
    );
    if !status.accepts() {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "federation quorum not reached: {} of {} required SLH-DSA approvals from a \
                 {}-member roster ({})",
                status.valid_approvals,
                threshold,
                status.roster_size,
                status.rejection.unwrap_or_default()
            ),
        ));
    }

    Ok(QuorumBuilt {
        threshold: threshold as i32,
        status,
        pq_roster_json,
        pq_approvals_json,
    })
}

#[cfg(test)]
mod tests {
    use super::validate_quorum_params;

    #[test]
    fn rejects_single_signer_set() {
        // N == 1 (vanilla build / no peers): self-satisfiable, must be rejected.
        assert!(validate_quorum_params(1, 1).is_err());
        assert!(validate_quorum_params(2, 1).is_err());
    }

    #[test]
    fn rejects_threshold_below_two() {
        // M == 1 even with N >= 2: any single signer satisfies it.
        assert!(validate_quorum_params(1, 3).is_err());
    }

    #[test]
    fn rejects_threshold_above_n() {
        assert!(validate_quorum_params(4, 3).is_err());
    }

    #[test]
    fn rejects_roster_over_the_cap() {
        let err = validate_quorum_params(2, 11).unwrap_err();
        assert!(err.contains("over the maximum of 10"), "{err}");
        assert!(validate_quorum_params(10, 10).is_ok());
    }

    #[test]
    fn accepts_genuine_multiparty_quorum() {
        assert!(validate_quorum_params(2, 2).is_ok());
        assert!(validate_quorum_params(2, 3).is_ok());
        assert!(validate_quorum_params(3, 3).is_ok());
    }
}
