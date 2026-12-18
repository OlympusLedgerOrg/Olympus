//! `POST /credentials/{id}/verify` — server-side re-verification (signature,
//! commitment opening, quorum). Pure code-motion from `credentials/mod.rs`.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use super::crypto::{
    compute_commit_id, compute_commit_id_for_commitment_v2, parse_hex32_lower,
    verify_sbt_commitment_v2, SBT_COMMITMENT_V2,
};
use super::issue::OpeningPayload;
use super::pq::{QuorumV3Status, Statement};
use super::types::CredentialRow;
use super::{db_err, db_or_503, err, ApiError};
use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;

/// Route body cap for `POST /credentials/{id}/verify` (audit Slice 10 M1).
///
/// The only legitimate body is an optional commitment opening: two
/// 64-char hex values, which serializes to under 250 bytes; the common case
/// sends no body at all.
/// 4 KiB leaves >16x headroom while refusing the 128 MiB global
/// allowance this anonymous Tor route previously inherited.
pub(super) const CREDENTIAL_VERIFY_BODY_LIMIT: usize = 4 * 1024;

/// Concurrent credential verifications (local and Tor share the inner
/// handler, so they share the budget). Each admitted request can run
/// up to ~12 SLH-DSA verifications (issuer, revocation, quorum
/// approvals) synchronously; the rate limit bounds requests per
/// minute, not how many run at once.
const MAX_CONCURRENT_CREDENTIAL_VERIFICATIONS: usize = 4;
static CREDENTIAL_VERIFY_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_CREDENTIAL_VERIFICATIONS);
const CREDENTIAL_VERIFY_QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Stable reason for a row carrying a version 1 commitment: the Pedersen
/// commitment on Baby Jubjub that ADR-0048 step 8 retires. The row stays in
/// the table as history, but the node no longer recomputes its `commit_id`
/// or opens its commitment, so it never verifies.
pub(super) const COMMITMENT_V1_RETIRED: &str = "sbt_commitment_v1_retired";

/// `key_credentials.commitment_version` of the retired Pedersen commitment.
const COMMITMENT_V1: i16 = 1;

async fn acquire_verify_permit(
    permits: &tokio::sync::Semaphore,
    queue_timeout: std::time::Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    tokio::time::timeout(queue_timeout, permits.acquire())
        .await
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential verification queue is full; retry shortly.",
            )
        })?
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential verification is unavailable.",
            )
        })
}

/// Parse the optional verify body. Empty means "no opening" (the common
/// case); anything else must be the JSON opening object. This replaces
/// `Option<Json<VerifyRequest>>`, whose extractor swallows every
/// rejection — including the route body limit's 413 — as `None`, which
/// would have let an oversized body proceed as a bodyless verify.
fn parse_verify_body(body: &Bytes) -> Result<VerifyRequest, ApiError> {
    if body.is_empty() {
        return Ok(VerifyRequest::default());
    }
    serde_json::from_slice(body).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "body must be empty or a JSON object with an optional 'opening'",
        )
    })
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct VerifyRequest {
    /// Required when the row was issued with `commit: true` — the
    /// `(m, r)` opening the original holder received. Without it, server
    /// can verify the issuer signature on `commit_id` but cannot prove the
    /// caller knows the cleartext attributes.
    #[serde(default)]
    opening: Option<OpeningPayload>,
}

#[derive(Debug, Serialize)]
pub(super) struct VerifyResponse {
    /// **The authoritative verdict.** `true` iff the credential is genuinely
    /// valid *right now* against a trusted root: `commit_id` recomputes, the
    /// SLH-DSA issuer signature verifies under a key trusted for
    /// `CredentialAuthority` at `issued_at`, the credential is not revoked,
    /// its signed expiry (if any) has not passed, its commitment (if any) is
    /// not the retired version 1, any supplied commitment opening matches, and — for a quorum credential — the M-of-N
    /// OLY:SBT:QUORUM:V3 threshold is met and anchored (audit H-1/H-2).
    ///
    /// The individual booleans below are diagnostics. Relying parties MUST key
    /// off `valid`, not off `issued_signature_valid`/`quorum.satisfied` alone:
    /// they do not account for revocation or expiry.
    ///
    /// `valid` is a *historical, claimed-time* verdict (Slice 3 H2): the
    /// issuer window is judged at signer-claimed `issued_at`, so it is
    /// never plain VALID — see `verdict`/`time_anchor`. Whether the
    /// credential would be accepted *fresh* right now (scope grants) is
    /// `fresh_acceptance`, which additionally requires the issuer window
    /// to cover now.
    valid: bool,
    /// `"VALID_CLAIMED_TIME"` when `valid`, else `"INVALID"`. Never plain
    /// `"VALID"`: signing time is signer-claimed (UNANCHORED-TIME).
    verdict: &'static str,
    /// The verdict's time anchor: always `"claimed-time"` until
    /// trusted-time evidence exists.
    time_anchor: &'static str,
    /// Whether the issuer key's validity window covers now. `false` with
    /// `valid: true` is the retained-closed-window-pin posture:
    /// historical verification only, nothing live is granted.
    issuer_window_covers_now: bool,
    /// Whether fresh acceptance (scope grants) would pass right now:
    /// `valid`, not future-dated, and the issuer window covers now.
    fresh_acceptance: bool,
    /// `true` iff the issuer signature's key ID names a key this node trusts
    /// for `CredentialAuthority` whose validity window covers `issued_at`
    /// (audit H-1). The key always comes from configuration, never the row.
    issuer_trusted: bool,
    commit_id_matches: bool,
    /// `true` iff the SLH-DSA-SHA2-256s issuer signature (ADR-0048 step 3,
    /// `OLY:SBT:PQ:ISSUE:V2`) verifies over `commit_id` and the quorum
    /// policy reconstructed from the stored columns (audit M8) under that
    /// trusted key. Nulling a quorum credential's threshold/roster
    /// reconstructs the non-quorum policy and this goes false.
    issued_signature_valid: bool,
    /// Present iff the stored quorum columns do not reconstruct a policy
    /// (partial, malformed roster, or out of bounds — audit M8). Such a
    /// row is always `INVALID`; it is never read as non-quorum.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_rejection: Option<&'static str>,
    /// The revocation signature (`OLY:SBT:PQ:REVOKE:V2`, policy-bound).
    /// Present iff either revocation column is set; `Some(false)` when
    /// exactly one is set or the signature does not verify.
    revoked_signature_valid: Option<bool>,
    /// `true` when a revocation column is set or the anchored verdict is
    /// `REVOKED`. An `UNANCHORED`/`MALFORMED` verdict is not "revoked":
    /// it is reported in `revocation_verdict` and fails `valid` closed.
    is_revoked: bool,
    /// ADR-0052 anchored revocation verdict: `NOT_REVOKED_AS_OF` /
    /// `REVOKED` naming `revocation_epoch` + `revocation_set_root`, or
    /// `UNANCHORED` / `MALFORMED` with `revocation_reason`. `valid`
    /// requires `NOT_REVOKED_AS_OF`; clearing the row columns cannot
    /// produce it.
    revocation_verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_set_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_reason: Option<&'static str>,
    /// `Some(true)` iff the signed `details.expires_at` (unix seconds) has
    /// passed — or is malformed, which fails closed. `Some(false)` when the
    /// expiry is present and still in the future. `None` when the credential
    /// carries no expiry (including every Pedersen-committed row: committed
    /// details are `{}`; an enforceable committed expiry is rejected at
    /// issuance). The expiry lives inside the JCS-canonicalized details, so
    /// it is covered by `commit_id` and cannot be extended post-issuance.
    #[serde(skip_serializing_if = "Option::is_none")]
    expired: Option<bool>,
    /// Present iff the row has a commitment.  `Some(true)` means the
    /// caller's `opening` produced the stored commitment.  `Some(false)`
    /// means it did not, or that the commitment is a retired version 1
    /// (see `retired`).  `None` means the row is plaintext and no opening
    /// check was performed.
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment_opens: Option<bool>,
    /// Present iff the row uses a format this node no longer verifies:
    /// `"sbt_commitment_v1_retired"` for a Pedersen (version 1) commitment
    /// (ADR-0048 step 8). Such a row is always `INVALID`.
    #[serde(skip_serializing_if = "Option::is_none")]
    retired: Option<&'static str>,
    /// Present iff the row is a quorum credential: the OLY:SBT:QUORUM:V3
    /// (ADR-0048) SLH-DSA approvals over the pinned roster. `valid` requires
    /// it satisfied and anchored by the issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum: Option<QuorumV3Status>,
}

pub(super) async fn verify_credential(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<VerifyResponse>, ApiError> {
    if !auth.has_scope("verify") && !auth.has_scope("read") && !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks 'verify', 'read', or 'admin'",
        ));
    }
    verify_credential_inner(state, id, body).await
}

/// Public/Tor verifier. The response contains only validity diagnostics and
/// never returns the credential's plaintext `details`, holder material, or
/// stored signatures; the administrative read routes remain authenticated.
#[cfg(feature = "federation")]
pub(super) async fn verify_credential_public(
    State(state): State<AppState>,
    _rl: RateLimit,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<VerifyResponse>, ApiError> {
    verify_credential_inner(state, id, body).await
}

async fn verify_credential_inner(
    state: AppState,
    id: String,
    body: Bytes,
) -> Result<Json<VerifyResponse>, ApiError> {
    let req = parse_verify_body(&body)?;
    // Bound concurrent DB + SLH-DSA work before either starts. The permit
    // is held for the whole handler, so a request timeout dropping this
    // future is the only early release.
    let _permit =
        acquire_verify_permit(&CREDENTIAL_VERIFY_PERMITS, CREDENTIAL_VERIFY_QUEUE_TIMEOUT).await?;
    let pool = db_or_503(&state)?;

    let row: CredentialRow = sqlx::query_as("SELECT * FROM key_credentials WHERE id = $1")
        .bind(&id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "credential not found"))?;

    // 1. Recompute commit_id. Committed rows bind the commitment; plaintext
    //    rows bind the `details` JSON. Dispatch on commitment_version so the
    //    domains never get conflated (the tags OLY:SBT:V1,
    //    OLY:SBT:COMMIT:V1 and OLY:SBT:COMMIT-BIND:V2 make them structurally
    //    disjoint, but the recompute call has to match). Version 1 (Pedersen)
    //    rows are retired (ADR-0048 step 8): kept as history, never verified.
    let retired = (row.commitment_version == Some(COMMITMENT_V1)).then_some(COMMITMENT_V1_RETIRED);
    let issued_unix = row.issued_at.assume_utc().unix_timestamp();
    let stored_c_v2 = if row.commitment_version == Some(SBT_COMMITMENT_V2) {
        row.commitment_hex.as_deref().and_then(parse_hex32_lower)
    } else {
        None
    };
    let recomputed_result = match row.commitment_version {
        Some(SBT_COMMITMENT_V2) => match stored_c_v2.as_ref() {
            Some(c) => Ok(compute_commit_id_for_commitment_v2(
                &row.holder_key,
                &row.credential_type,
                issued_unix,
                c,
            )),
            // The CHECK constraint makes this unreachable; a tampered row
            // fails closed via the canonical flag below.
            None => Err(olympus_crypto::canonical::CanonError::Parse(
                "malformed version 2 commitment".to_owned(),
            )),
        },
        // Nothing to recompute: the row fails below on `retired`.
        Some(COMMITMENT_V1) => Ok([0u8; 32]),
        _ => compute_commit_id(
            &row.holder_key,
            &row.credential_type,
            issued_unix,
            &row.details,
        ),
    };
    let (recomputed, commit_id_canonical) = match recomputed_result {
        Ok(digest) => (digest, true),
        Err(e) => {
            tracing::warn!(
                credential_id = %row.id,
                "stored credential details are not RFC 8785 JCS-canonicalizable; failing verification closed: {e}"
            );
            ([0u8; 32], false)
        }
    };
    let commit_id_matches =
        retired.is_none() && commit_id_canonical && hex::encode(recomputed) == row.commit_id;

    // 1b. If the row is committed, check the caller's opening against the
    //     stored commitment. Version 2: C = BLAKE3(lp(m) || lp(r)), m and r
    //     as 64-char hex; any parse failure or mismatch is Some(false). A
    //     retired version 1 row is Some(false) whatever the opening.
    //     Plaintext rows return None (no commitment to verify).
    let commitment_opens = match row.commitment_version {
        Some(SBT_COMMITMENT_V2) => {
            let opening_pair = req
                .opening
                .as_ref()
                .and_then(|o| Some((parse_hex32_lower(&o.m)?, parse_hex32_lower(&o.r)?)));
            Some(match (stored_c_v2.as_ref(), opening_pair) {
                (Some(c), Some((m, r))) => verify_sbt_commitment_v2(c, &m, &r),
                _ => false,
            })
        }
        Some(_) => Some(false),
        None => None,
    };

    // 2. The quorum policy the row claims (audit M8), reconstructed from
    //    the stored columns and checked against the policy the V2 issuer
    //    signature binds. Partial columns are refused by name, never
    //    read as non-quorum.
    let policy = super::pq::policy_from_columns(
        row.quorum_threshold,
        row.quorum_pq_roster.as_ref(),
        row.quorum_pq_approvals.as_ref(),
    );
    let policy_rejection = policy.as_ref().err().copied();

    // 2b. The SLH-DSA issuer signature over commit_id and that policy,
    //     under a key resolved from configuration by the signature's key
    //     ID (ADR-0048 step 3). `issuer_trusted` reports the trust
    //     anchoring on its own (audit H-1).
    let issued = row.issued_pq_signature.as_deref();
    let issuer_trusted = super::pq::key_trusted_to_issue(issued, issued_unix);
    let issued_signature_valid = commit_id_matches
        && policy.as_ref().is_ok_and(|policy| {
            super::pq::verify(
                &row.commit_id,
                Statement::Issue {
                    issued_at_unix: issued_unix,
                    policy: policy.clone(),
                },
                issued,
            )
        });

    // 3. Revocation state comes from either column: a row with a
    //    revocation signature but no timestamp (or the reverse) is
    //    revoked and fails closed, never silently live. Clearing both
    //    columns is a rollback to the genuine pre-revocation state,
    //    which no row-local signature can distinguish — that needs an
    //    external monotonic anchor (see the M8 residual note).
    // ADR-0052: anchored state judges alongside the columns. The verify
    // path only reads: genesis, legacy import and signing run at startup
    // and on revoke, never here, so a read cannot stall on the epoch lock.
    // A missing epoch is UNANCHORED and `valid` fails closed.
    let commit_bytes =
        crate::anchoring::checkpoint_pq::decode_hex::<32>(&row.commit_id, "commit_id")
            .unwrap_or([0u8; 32]);
    let revocation = super::revocation_epoch::judge_credential(pool, &commit_bytes).await;
    let (revocation_verdict, revocation_epoch, revocation_set_root, revocation_reason) =
        match &revocation {
            olympus_crypto::revocation_epoch::RevocationVerdict::NotRevokedAsOf {
                epoch,
                set_root,
            } => (
                "NOT_REVOKED_AS_OF",
                Some(*epoch),
                Some(hex::encode(set_root)),
                None,
            ),
            olympus_crypto::revocation_epoch::RevocationVerdict::Revoked { epoch, set_root } => {
                ("REVOKED", Some(*epoch), Some(hex::encode(set_root)), None)
            }
            olympus_crypto::revocation_epoch::RevocationVerdict::Unanchored { reason } => {
                ("UNANCHORED", None, None, Some(*reason))
            }
            olympus_crypto::revocation_epoch::RevocationVerdict::Malformed { reason } => {
                ("MALFORMED", None, None, Some(*reason))
            }
        };
    let anchored_not_revoked = matches!(
        revocation,
        olympus_crypto::revocation_epoch::RevocationVerdict::NotRevokedAsOf { .. }
    );
    // Revoked means revoked: by a row marker or by the signed log. An
    // UNANCHORED/MALFORMED verdict is "unknown", reported through
    // `revocation_verdict` and failing `valid`, not reported as revoked.
    let row_marked = row.revoked_at.is_some() || row.revoked_pq_signature.is_some();
    let is_revoked = row_marked
        || matches!(
            revocation,
            olympus_crypto::revocation_epoch::RevocationVerdict::Revoked { .. }
        );
    let revoked_signature_valid = row_marked.then(|| match (row.revoked_at, policy.as_ref()) {
        (Some(revoked_at), Ok(policy)) => super::pq::verify(
            &row.commit_id,
            Statement::Revoke {
                revoked_at_unix: revoked_at.assume_utc().unix_timestamp(),
                policy: policy.clone(),
            },
            row.revoked_pq_signature.as_deref(),
        ),
        _ => false,
    });

    // 4. Quorum: the stored OLY:SBT:QUORUM:V3 roster, threshold and
    //    approvals. The approvals bind (commit_id, threshold, roster), and one
    //    of them must verify under a key trusted to issue, so a database-tier
    //    attacker cannot graft their own roster onto a genuine credential
    //    (audit H-1). A non-canonical row fails closed.
    let quorum = row.quorum_threshold.map(|threshold| {
        if !commit_id_canonical {
            tracing::warn!(
                credential_id = %row.id,
                "quorum credential details are not canonicalizable; failing quorum verification closed"
            );
        }
        let commit_id = if commit_id_canonical {
            row.commit_id.as_str()
        } else {
            ""
        };
        super::pq::verify_quorum_v3(
            commit_id,
            issued_unix,
            threshold,
            row.quorum_pq_roster.as_ref(),
            row.quorum_pq_approvals.as_ref(),
        )
    });

    // 5b. Signed expiry: read `details.expires_at` from the same
    //     JCS-canonicalized details that commit_id binds (step 1), so a
    //     database-tier write cannot extend it without breaking the
    //     signature. Committed rows store `{}` → no expiry (`None`);
    //     malformed values fail closed as expired.
    let now_unix = crate::time_compat::unix_now();
    let expired = super::types::details_expired(&row.details, now_unix);
    let is_expired = expired == Some(true);

    // 6. The single authoritative bit (audit H-1/H-2). Couples revocation,
    //    expiry, trust-anchoring and quorum into one verdict so a relying
    //    party can't accept a revoked-, expired- or untrusted-issuer
    //    credential by reading a lower-level boolean in isolation.
    // Slice 3 H2: a future-dated issued_at is refused even historically —
    // claimed time may be unanchored, it may not be from tomorrow.
    let future_dated = issued_unix > now_unix.saturating_add(super::pq::MAX_FUTURE_SKEW_SECS);
    let valid = !future_dated
        && retired.is_none()
        && anchored_not_revoked
        && overall_valid(
            commit_id_matches,
            issued_signature_valid,
            issuer_trusted,
            is_revoked,
            is_expired,
            commitment_opens,
            quorum.as_ref(),
            policy_rejection.is_none(),
        );
    let issuer_window_covers_now = super::pq::key_window_covers_now(issued, now_unix);
    // Fresh acceptance mirrors scope resolution: issuer window covers
    // now, and a quorum anchor must too (not just at claimed issuance).
    let fresh_quorum_accepts = policy_rejection.is_none()
        && row.quorum_threshold.is_none_or(|threshold| {
            super::pq::verify_quorum_v3_fresh(
                &row.commit_id,
                issued_unix,
                now_unix,
                threshold,
                row.quorum_pq_roster.as_ref(),
                row.quorum_pq_approvals.as_ref(),
            )
            .accepts()
        });
    let fresh_acceptance = valid && issuer_window_covers_now && fresh_quorum_accepts;

    Ok(Json(VerifyResponse {
        valid,
        verdict: if valid {
            "VALID_CLAIMED_TIME"
        } else {
            "INVALID"
        },
        time_anchor: super::pq::TIME_ANCHOR_CLAIMED,
        issuer_window_covers_now,
        fresh_acceptance,
        issuer_trusted,
        commit_id_matches,
        issued_signature_valid,
        policy_rejection,
        revoked_signature_valid,
        is_revoked,
        revocation_verdict,
        revocation_epoch,
        revocation_set_root,
        revocation_reason,
        expired,
        commitment_opens,
        retired,
        quorum,
    }))
}

/// Fold the individual verification signals into the single authoritative
/// `valid` verdict (audit H-1/H-2/M-2). A credential is valid iff:
///   * its `commit_id` recomputes from the stored fields,
///   * the SLH-DSA issuer signature verifies,
///   * the issuer key is trusted (configured, holding the role, in window),
///   * it is not revoked,
///   * its signed expiry (`details.expires_at`), when present, has not passed
///     (a credential without the key never expires),
///   * any supplied commitment opening matched (an absent opening — `None` — does
///     not invalidate; only an explicit `Some(false)` does), and
///   * for a quorum credential, the V3 quorum is satisfied and anchored, and
///     its roster satisfies the M-2 bounds (`threshold >= 2` over `>= 2`
///     members — the genuine-multi-party constraint `build_quorum` enforces
///     at issuance, so a tampered self-satisfiable row can't pass here either), and
///   * the stored quorum columns reconstruct a policy at all (audit M8:
///     partial columns are never read as non-quorum).
#[allow(clippy::too_many_arguments)] // one bool per verdict signal; tests pin each position
fn overall_valid(
    commit_id_matches: bool,
    issued_signature_valid: bool,
    issuer_trusted: bool,
    is_revoked: bool,
    is_expired: bool,
    commitment_opens: Option<bool>,
    quorum: Option<&QuorumV3Status>,
    policy_reconstructable: bool,
) -> bool {
    commit_id_matches
        && issued_signature_valid
        && issuer_trusted
        && !is_revoked
        && !is_expired
        && commitment_opens != Some(false)
        && policy_reconstructable
        && quorum.is_none_or(|q| q.accepts() && q.threshold >= 2 && q.roster_size >= 2)
}

#[cfg(test)]
mod tests {
    use super::{overall_valid, QuorumV3Status};

    fn quorum(
        threshold: u32,
        roster_size: usize,
        rejection: Option<&'static str>,
    ) -> QuorumV3Status {
        QuorumV3Status {
            threshold,
            roster_size,
            valid_approvals: if rejection.is_none() {
                threshold as usize
            } else {
                1
            },
            satisfied: rejection.is_none(),
            issuer_anchored: rejection.is_none(),
            rejection,
        }
    }

    fn accepted() -> QuorumV3Status {
        quorum(2, 3, None)
    }

    /// Every signal good, with the quorum given.
    fn verdict(q: Option<&QuorumV3Status>) -> bool {
        overall_valid(true, true, true, false, false, None, q, true)
    }

    #[test]
    fn happy_path_is_valid() {
        assert!(verdict(None));
        // Supplied opening that matched.
        assert!(overall_valid(
            true,
            true,
            true,
            false,
            false,
            Some(true),
            None,
            true
        ));
        // Satisfied, in-bounds, issuer-anchored quorum.
        assert!(verdict(Some(&accepted())));
    }

    #[test]
    fn untrusted_issuer_is_invalid() {
        // H-1: signature verifies but the key holds no trust.
        assert!(!overall_valid(
            true, true, false, false, false, None, None, true
        ));
    }

    #[test]
    fn revoked_is_invalid_even_when_signatures_and_quorum_pass() {
        // H-2: a revoked credential must never report valid.
        assert!(!overall_valid(
            true, true, true, true, false, None, None, true
        ));
        assert!(!overall_valid(
            true,
            true,
            true,
            true,
            false,
            None,
            Some(&accepted()),
            true
        ));
    }

    #[test]
    fn a_rejected_quorum_is_invalid() {
        // Below threshold, or satisfied but not anchored by a trusted issuer
        // (a database-tier graft): either rejection fails the verdict.
        assert!(!verdict(Some(&quorum(2, 3, Some("below threshold")))));
        let mut unanchored = accepted();
        unanchored.issuer_anchored = false;
        unanchored.rejection = Some("not anchored");
        assert!(!verdict(Some(&unanchored)));
    }

    #[test]
    fn degenerate_quorum_bounds_are_invalid() {
        // M-2: a 1-of-1 or threshold-1 "quorum" is self-satisfiable and is
        // rejected here even if a status claimed it was accepted.
        assert!(!verdict(Some(&quorum(1, 1, None))));
        assert!(!verdict(Some(&quorum(1, 3, None))));
        assert!(!verdict(Some(&quorum(2, 1, None))));
    }

    #[test]
    fn failed_opening_is_invalid_but_absent_opening_is_ok() {
        assert!(!overall_valid(
            true,
            true,
            true,
            false,
            false,
            Some(false),
            None,
            true
        ));
        assert!(verdict(None));
    }

    #[test]
    fn expired_is_invalid_even_when_everything_else_passes() {
        assert!(!overall_valid(
            true, true, true, false, true, None, None, true
        ));
        assert!(!overall_valid(
            true,
            true,
            true,
            false,
            true,
            None,
            Some(&accepted()),
            true
        ));
    }

    #[test]
    fn commit_mismatch_or_bad_signature_is_invalid() {
        assert!(!overall_valid(
            false, true, true, false, false, None, None, true
        ));
        assert!(!overall_valid(
            true, false, true, false, false, None, None, true
        ));
        // M8: partial quorum columns never verify, even with every other
        // signal green and no quorum status to reject.
        assert!(!overall_valid(
            true, true, true, false, false, None, None, false
        ));
    }
}

#[cfg(test)]
mod body_cap_tests {
    use super::*;

    #[test]
    fn largest_legitimate_opening_fits_well_under_the_cap() {
        // Two maximal decimal field elements (77 digits each).
        let body = serde_json::json!({
            "opening": { "m": "9".repeat(77), "r": "9".repeat(77) }
        });
        let serialized = serde_json::to_vec(&body).expect("serializes");
        assert!(
            serialized.len() * 8 < CREDENTIAL_VERIFY_BODY_LIMIT,
            "legitimate opening is {} bytes, cap is {CREDENTIAL_VERIFY_BODY_LIMIT}",
            serialized.len()
        );
        let parsed = parse_verify_body(&Bytes::from(serialized)).expect("parses");
        assert!(parsed.opening.is_some());
    }

    #[test]
    fn empty_body_means_no_opening_and_malformed_body_is_refused() {
        let parsed = parse_verify_body(&Bytes::new()).expect("empty body is legitimate");
        assert!(parsed.opening.is_none());
        let refused = parse_verify_body(&Bytes::from_static(b"not json"))
            .expect_err("malformed body must not silently become a bodyless verify");
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn verify_permit_bounds_concurrency_and_times_out() {
        let permits = tokio::sync::Semaphore::new(2);
        let _first = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("first permit");
        let second = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("second permit");
        let refused = acquire_verify_permit(&permits, std::time::Duration::from_millis(10)).await;
        assert_eq!(
            refused
                .expect_err("third concurrent verify must queue out")
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(second);
        let _third = acquire_verify_permit(&permits, std::time::Duration::from_secs(1))
            .await
            .expect("permit frees when a verification finishes");
    }
}
