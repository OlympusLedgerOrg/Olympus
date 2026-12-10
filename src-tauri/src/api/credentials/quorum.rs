//! Quorum-issuance support: signer-set assembly and local + peer co-signature
//! collection. The explicit signature set is the only quorum attestation; the
//! feature-gated Groth16 `federation_quorum` proof was removed (ADR-0045).
//! Digest construction lives in `crate::quorum` and is untouched.

use axum::http::StatusCode;

use crate::quorum::{self, CollectedSignature, QuorumSigner, QuorumStatus};
use crate::state::AppState;
use crate::zk::witness::baby_jubjub::{self, BabyJubJubPubKey};

use super::crypto::fr_to_decimal;
#[cfg(feature = "federation")]
use super::db_err;
use super::{err, ApiError};

/// Everything a quorum issuance produces, threaded back into the INSERT and
/// the post-insert signature persistence.
pub(super) struct QuorumBuilt {
    pub(super) threshold: i32,
    pub(super) signers_json: serde_json::Value,
    pub(super) collected: Vec<CollectedSignature>,
    pub(super) status: QuorumStatus,
    /// ADR-0048 OLY:SBT:QUORUM:V3: one SLH-DSA key per pinned signer, and
    /// the approvals collected over that roster and the threshold.
    pub(super) pq_roster_json: serde_json::Value,
    pub(super) pq_approvals_json: serde_json::Value,
}

/// Validate the requested quorum parameters against the pinned signer-set size
/// (audit M-2). Returns `Err(message)` — surfaced as a 422 — for any quorum that
/// a single key could satisfy on its own, or that asks for more signatures than
/// there are signers. `Ok(())` means a genuine multi-party M-of-N (`2 <= M <= N`,
/// `N >= 2`).
fn validate_quorum_params(threshold: usize, n: usize) -> Result<(), String> {
    if n < 2 {
        return Err(format!(
            "quorum credentials require a multi-signer set (N >= 2), but only {n} signer(s) are \
             pinned (the local authority key{}). Register at least one trusted peer, or issue a \
             non-quorum credential.",
            if cfg!(feature = "federation") {
                " + trusted peers"
            } else {
                " — this is a non-federation build with no peers"
            }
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
    if threshold > n {
        return Err(format!(
            "quorum_threshold {threshold} exceeds the pinned signer-set size {n} \
             (authority + trusted peers); register more peers or lower the threshold"
        ));
    }
    Ok(())
}

/// Assemble the pinned signer set and gather the local + peer co-signatures.
/// Returns a 409 if the quorum can't be reached, or a 422 if the requested
/// threshold exceeds the signer set.
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_quorum(
    // Only the federation build reads `state` (peer co-signature collection).
    #[cfg_attr(not(feature = "federation"), allow(unused_variables))] state: &AppState,
    pool: &sqlx::PgPool,
    bjj_key: &[u8; 32],
    bjj_pubkey: &BabyJubJubPubKey,
    pq_key: &std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>,
    commit_id_bytes: &[u8; 32],
    threshold_req: Option<u32>,
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    details_for_cosign: Option<&serde_json::Value>,
    commitment_for_cosign: Option<(&str, &str)>,
) -> Result<QuorumBuilt, ApiError> {
    let authority_signer = QuorumSigner {
        x: fr_to_decimal(&bjj_pubkey.x),
        y: fr_to_decimal(&bjj_pubkey.y),
    };

    // Pinned signer set N = authority + trusted peers (federation builds), or
    // just the authority (vanilla build — only threshold 1 is reachable).
    #[cfg(feature = "federation")]
    let pinned = quorum::trusted_signer_set(pool, bjj_pubkey)
        .await
        .map_err(db_err)?;
    #[cfg(not(feature = "federation"))]
    let pinned = vec![authority_signer.clone()];

    let threshold = threshold_req
        .unwrap_or_else(quorum::configured_threshold)
        .max(1);
    // Audit M-2 — fail closed on a degenerate "quorum". A quorum credential
    // exists to prove multi-party agreement, so a single key MUST NOT be able
    // to satisfy its own M-of-N (olympus-dev-standards: "a single node MUST NOT
    // satisfy its own quorum cert"). Two degenerate cases produced exactly that
    // and used to issue silently:
    //   * N == 1 (no trusted peers / vanilla non-federation build) — only the
    //     issuing node is pinned, so any "quorum" is self-satisfied.
    //   * threshold < 2 — even with N >= 2, M = 1 means any one signer (incl.
    //     the issuer alone) satisfies it.
    // Reject both with a 422 rather than minting a credential whose `quorum: true`
    // naming overstates its trust. (`> pinned.len()` is still rejected below.)
    if let Err(msg) = validate_quorum_params(threshold as usize, pinned.len()) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &msg));
    }

    // ADR-0048 step 3: every pinned signer also contributes its SLH-DSA key
    // to the V3 roster. A signer without one (an unpinned peer) cannot make
    // a V3 approval that anyone could check, so refuse rather than issue a
    // quorum that could never verify.
    let roster = pinned
        .iter()
        .map(|signer| super::pq::roster_key_for_signer(&signer.x, &signer.y))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
    let local_pq_approval = super::pq::sign_quorum_v3(
        std::sync::Arc::clone(pq_key),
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
    let mut pq_approvals = vec![local_pq_approval];

    // The issuing node's own quorum signature is always one of the signers.
    // The message binds threshold + the pinned set so neither can be altered
    // after issuance without invalidating it (audit R3-01).
    let msg = quorum::quorum_cosign_message(commit_id_bytes, threshold as usize, &pinned);
    let local_sig = baby_jubjub::sign(bjj_key, msg).map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("BJJ quorum sign: {e}"),
        )
    })?;
    // `mut` is used only in the federation build (peer co-signatures are
    // appended); the vanilla build leaves it as the lone authority signature.
    #[allow(unused_mut)]
    let mut collected = vec![CollectedSignature {
        signer: authority_signer,
        r8x: fr_to_decimal(&local_sig.r8x),
        r8y: fr_to_decimal(&local_sig.r8y),
        s: fr_to_decimal(&local_sig.s),
    }];

    // Collect co-signatures from peers over Tor (federation builds only).
    #[cfg(feature = "federation")]
    {
        let remaining = (threshold as usize).saturating_sub(collected.len());
        if remaining > 0 {
            match crate::federation::cosign::collect_cosignatures(
                state,
                commit_id_bytes,
                holder_key,
                credential_type,
                issued_at_unix,
                details_for_cosign,
                commitment_for_cosign,
                threshold as usize,
                &pinned,
                &roster,
                remaining,
            )
            .await
            {
                Ok(remote) => {
                    for (signature, approval) in remote {
                        collected.push(signature);
                        pq_approvals.push(approval);
                    }
                }
                Err(e) => tracing::warn!("quorum: peer co-sign collection failed: {e}"),
            }
        }
    }
    // Silence unused-variable warnings in the non-federation build (peer
    // collection is the only consumer of these).
    #[cfg(not(feature = "federation"))]
    let _ = (
        pool,
        holder_key,
        credential_type,
        issued_at_unix,
        details_for_cosign,
        commitment_for_cosign,
    );

    let status = quorum::verify_quorum(commit_id_bytes, &pinned, threshold as usize, &collected);
    if !status.satisfied {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "federation quorum not reached: collected {} of {} required signatures \
                 from {} pinned signers",
                status.valid_signatures, status.threshold, status.total_signers
            ),
        ));
    }

    let pq_outcome = super::pq::count_quorum_v3(commit_id_bytes, threshold, &roster, &pq_approvals);
    if !pq_outcome.is_some_and(|outcome| outcome.satisfied()) {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "federation quorum not reached: {} of {} required SLH-DSA approvals",
                pq_outcome.map_or(0, |outcome| outcome.valid_approvals),
                threshold
            ),
        ));
    }

    Ok(QuorumBuilt {
        threshold: threshold as i32,
        signers_json: quorum::signers_to_json(&pinned),
        collected,
        status,
        pq_roster_json: super::pq::roster_to_json(&roster),
        pq_approvals_json: serde_json::to_value(&pq_approvals).map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("serialize approvals: {e}"),
            )
        })?,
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
    fn accepts_genuine_multiparty_quorum() {
        assert!(validate_quorum_params(2, 2).is_ok());
        assert!(validate_quorum_params(2, 3).is_ok());
        assert!(validate_quorum_params(3, 3).is_ok());
    }
}
