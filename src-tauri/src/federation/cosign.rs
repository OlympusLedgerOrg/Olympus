//! Federation quorum co-signing protocol (OLY:SBT:QUORUM:V3, ADR-0048 step 3).
//!
//! When a node issues a credential with `quorum: true`, it collects SLH-DSA
//! approvals from its peers over Tor so the credential can satisfy an M-of-N
//! quorum. This module has two sides:
//!
//!   * [`cosign_credential`] — the Tor-exposed `POST /federation/cosign`
//!     endpoint. A peer independently recomputes the credential's `commit_id`
//!     from the request fields (it never signs an opaque digest it didn't
//!     derive), authenticates the requester by the requester's own V3
//!     approval over the same roster, checks that this node trusts the
//!     requester's key to request co-signatures for this credential type,
//!     and that the presented roster and threshold pass this node's
//!     responder policy ([`super::cosign_policy`]: every member a
//!     federation-authority pin or this node, threshold at or above this
//!     node's configured minimum — no Sybil padding, no lowered `M`).
//!     Only then, under the shared signing semaphore and the requester's
//!     rate budget, does it return its own approval. A repeat of a request
//!     it already approved gets the same approval and costs no budget.
//!
//!   * [`collect_cosignatures`] — the issuing-node client. It sends its own
//!     approval as the authentication token, then asks each trusted peer to
//!     approve, verifying every returned approval against the roster before
//!     counting it.
//!
//! Signers are identified only by SLH-DSA key ID (`OLY:SBT:PQ:KEY:V1`); the
//! peer table supplies onion addresses, not identities. The endpoint requires
//! NO API key — it is peer-facing and authenticated cryptographically.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use axum::{extract::State, http::StatusCode, Json};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request};
use olympus_crypto::sbt_pq::{sbt_quorum_v3_message, SbtPqPublicKey};
use serde::{Deserialize, Serialize};

use super::cosign_policy::{
    approval_statement, check_cosign_roster_policy, refusal_response, sign_within_budget,
    threshold_floor, ApprovalCache,
};
use crate::api::credentials::pq::{self, CredentialPqWire};
use crate::api::credentials::{compute_commit_id, compute_commit_id_for_commitment_v2};
use crate::state::AppState;

/// Per-request budget for an outbound co-sign call. Tor adds round-trips, so
/// this matches the gossip loop's generous timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on a peer's co-sign response body: one SLH-DSA-SHA2-256s approval
/// (59,584 hex characters) and its key ID.
pub(crate) const MAX_COSIGN_BYTES: usize = 128 * 1024;
/// `Host` header for Tor-routed requests (the onion proxy targets loopback).
const LOOPBACK_HOST: &str = "127.0.0.1";

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

/// Co-sign request envelope. Carries everything a peer needs to (a) recompute
/// `commit_id` independently and (b) authenticate the requester.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignRequest {
    pub holder_key: String,
    pub credential_type: String,
    pub issued_at_unix: i64,
    /// Plaintext details (plaintext credential). Mutually exclusive with
    /// `commitment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    /// Version 2 (BLAKE3, ADR-0048) commitment as 64-char lowercase hex
    /// (committed credential). When present, `commit_id` is recomputed over
    /// the commitment, not the (absent) details. The retired Pedersen
    /// `commitment_x`/`commitment_y` fields are refused as unknown: this node
    /// no longer approves new version 1 commitments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    /// Hex `commit_id` the requester claims — bound by independent recompute.
    pub commit_id: String,
    /// The threshold `M` and the roster (lowercase hex SLH-DSA public keys)
    /// the approval binds, exactly as the requester will store them, so a
    /// later tamper to either invalidates every approval.
    pub quorum_threshold: u32,
    pub quorum_pq_roster: Vec<String>,
    /// The requester's own V3 approval over this roster and threshold: its
    /// authentication token, and one of the quorum's approvals.
    pub requester_approval: CredentialPqWire,
}

/// Co-sign response: this node's V3 approval over the request's roster.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignResponse {
    pub approval: CredentialPqWire,
}

/// Decode a V3 roster: every entry a 64-byte SLH-DSA key in lowercase hex.
fn decode_roster(roster: &[String]) -> Option<Vec<SbtPqPublicKey>> {
    roster
        .iter()
        .map(|key| crate::anchoring::checkpoint_pq::decode_hex::<64>(key, "roster key").ok())
        .collect()
}

/// Why a co-sign request's `commit_id` could not be recomputed.
#[derive(Debug, PartialEq, Eq)]
enum CommitIdError {
    /// The request carries both a commitment and cleartext details.
    CommitmentWithDetails,
    /// The commitment is not 64 lowercase hex characters.
    NonCanonicalCommitment,
    /// The details cannot be JCS-canonicalized (for example, nested too deep).
    NonJcsDetails,
}

/// Recompute the `commit_id` a co-sign request binds, dispatching on whether it
/// carries a version 2 commitment or plaintext details. Returns the 32-byte
/// digest, or why the request is internally inconsistent.
fn recompute_commit_id(req: &CosignRequest) -> Result<[u8; 32], CommitIdError> {
    match (req.commitment.as_deref(), req.details.as_ref()) {
        (Some(c_hex), None) => {
            let c = crate::api::credentials::parse_hex32_lower(c_hex)
                .ok_or(CommitIdError::NonCanonicalCommitment)?;
            Ok(compute_commit_id_for_commitment_v2(
                &req.holder_key,
                &req.credential_type,
                req.issued_at_unix,
                &c,
            ))
        }
        (None, details) => {
            let details = details.cloned().unwrap_or_else(|| serde_json::json!({}));
            compute_commit_id(
                &req.holder_key,
                &req.credential_type,
                req.issued_at_unix,
                &details,
            )
            .map_err(|_| CommitIdError::NonJcsDetails)
        }
        // A commitment and cleartext details together — malformed.
        (Some(_), Some(_)) => Err(CommitIdError::CommitmentWithDetails),
    }
}

/// `POST /federation/cosign` — independently verify a peer's credential and
/// return this node's OLY:SBT:QUORUM:V3 approval.
pub async fn cosign_credential(
    State(state): State<AppState>,
    Json(req): Json<CosignRequest>,
) -> Result<Json<CosignResponse>, ApiError> {
    let config = state
        .federation_config
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Federation not enabled"))?;
    if !config.enabled {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Federation not enabled",
        ));
    }
    let pq_key = state.credential_pq_key.clone().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "SLH-DSA credential key not loaded",
        )
    })?;

    // 1. Recompute commit_id from the request fields and require it to match
    //    the claimed value. The co-signer signs what IT derived, never an
    //    opaque blob handed to it.
    let commit_id = recompute_commit_id(&req).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "malformed request (commitment fields)",
        )
    })?;
    if hex::encode(commit_id) != req.commit_id {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "commit_id does not match the supplied credential fields",
        ));
    }
    // Roster cap before any key is decoded: the body cap alone admits
    // hundreds of roster entries.
    if req.quorum_pq_roster.len() > olympus_crypto::sbt_pq::SBT_QUORUM_V3_MAX_ROSTER {
        return Err(err(StatusCode::BAD_REQUEST, "roster too large"));
    }
    let roster = decode_roster(&req.quorum_pq_roster)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "malformed SLH-DSA quorum roster"))?;

    // 2. Authenticate the requester: its approval must verify over this
    //    commit_id, threshold and roster from a roster member, and this node
    //    must trust that key to request co-signatures for this credential
    //    type. Both gates fail closed.
    pq::approval_verifies(
        &commit_id,
        req.quorum_threshold,
        &roster,
        &req.requester_approval,
    )
    .map_err(|reason| err(StatusCode::FORBIDDEN, &format!("requester {reason}")))?;
    pq::may_request_cosign(
        &req.requester_approval,
        &req.credential_type,
        req.issued_at_unix,
        crate::time_compat::unix_now(),
    )
    .map_err(|reason| err(StatusCode::FORBIDDEN, &reason))?;

    // 3. Approve only a roster that includes this node's own key, so the
    //    approval can only ever be counted for this node.
    let own_key: SbtPqPublicKey = pq_key
        .public_key_bytes()
        .try_into()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "SLH-DSA key"))?;
    if !roster.contains(&own_key) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "this node's SLH-DSA key is not on the quorum roster",
        ));
    }

    // 4. Responder policy, same shape as the checkpoint door: sign only
    //    a roster of federation-authority keys at at least this node's
    //    configured threshold. The trusted set is the credential trust
    //    source at the credential's issuance time, never anything the
    //    requester supplied: the pins plus this node before an ADR-0041
    //    genesis; after it, the snapshot's federation_authority keys, and
    //    this node only if the snapshot lists it (checked here, before a new
    //    or cached approval is returned).
    let trusted: BTreeSet<SbtPqPublicKey> =
        pq::cosign_responder_roster(&own_key, req.issued_at_unix)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?
            .into_iter()
            .collect();
    if !trusted.contains(&own_key) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "this node's SLH-DSA credential key does not hold the federation_authority role \
             at the credential's issuance time",
        ));
    }
    check_cosign_roster_policy(
        &roster,
        &trusted,
        req.quorum_threshold,
        threshold_floor(crate::quorum::configured_threshold()),
        olympus_crypto::sbt_pq::SBT_QUORUM_V3_MAX_ROSTER,
        |member| hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(member)),
    )
    .map_err(|refusal| refusal_response(StatusCode::FORBIDDEN, "credential", &roster, refusal))?;

    // 5. Sign under the requester's rate budget and the shared signing
    //    semaphore: signing is the expensive direction. Every peer asked for
    //    this approval holds the same request and can send it again, so a
    //    repeat gets the approval already made and costs no budget.
    let statement = sbt_quorum_v3_message(&commit_id, req.quorum_threshold, &roster)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("SLH-DSA quorum: {e}")))?;
    let threshold = req.quorum_threshold;
    let signed_roster = roster.clone();
    let sign = async move {
        pq::sign_quorum_v3(pq_key, commit_id, threshold, signed_roster)
            .await
            .map_err(|e| format!("SLH-DSA quorum: {e}"))
    };
    let approval = approvals()
        .get_or_sign(
            approval_statement(&own_key, &statement),
            sign_within_budget("credential", req.requester_approval.key_id_hex, sign),
        )
        .await
        .map_err(|failure| failure.response("credential", &roster, StatusCode::BAD_REQUEST))?;
    Ok(Json(CosignResponse { approval }))
}

/// Approvals this node signed for peers' credentials.
fn approvals() -> &'static ApprovalCache<CredentialPqWire> {
    static APPROVALS: OnceLock<ApprovalCache<CredentialPqWire>> = OnceLock::new();
    APPROVALS.get_or_init(ApprovalCache::new)
}

/// Collect V3 approvals from trusted peers over Tor.
///
/// `requester_approval` is the issuing node's own approval: it authenticates
/// the request to peers and is counted by the caller, not returned here. This
/// function returns only *other* roster members' approvals, each verified
/// over the roster and counted once per key ID, stopping once
/// `threshold_remaining` have been gathered.
#[allow(clippy::too_many_arguments)]
pub async fn collect_cosignatures(
    state: &AppState,
    commit_id: &[u8; 32],
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    details: Option<&serde_json::Value>,
    commitment: Option<&str>,
    threshold: u32,
    roster: &[SbtPqPublicKey],
    requester_approval: &CredentialPqWire,
    threshold_remaining: usize,
) -> Result<Vec<CredentialPqWire>, String> {
    if threshold_remaining == 0 {
        return Ok(Vec::new());
    }
    let handle = state
        .tor_handle
        .get()
        .ok_or_else(|| "Tor transport not ready (hidden service still bootstrapping)".to_owned())?;
    let client = handle.checkpoint_http_client();
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| "DB unavailable".to_owned())?;

    let req = CosignRequest {
        holder_key: holder_key.to_owned(),
        credential_type: credential_type.to_owned(),
        issued_at_unix,
        details: details.cloned(),
        commitment: commitment.map(str::to_owned),
        commit_id: hex::encode(commit_id),
        quorum_threshold: threshold,
        quorum_pq_roster: roster.iter().map(hex::encode).collect(),
        requester_approval: requester_approval.clone(),
    };
    let body = serde_json::to_vec(&req).map_err(|e| format!("serialize: {e}"))?;

    let peers = super::peer::list_trusted_peers(pool)
        .await
        .map_err(|e| format!("list peers: {e}"))?;

    // Key IDs already counted: the requester's own, then each peer's.
    let mut counted: BTreeSet<String> = BTreeSet::from([requester_approval.key_id_hex.clone()]);
    let mut collected = Vec::new();
    for p in &peers {
        if collected.len() >= threshold_remaining {
            break;
        }
        match request_cosign(&client, &p.onion_address, &body).await {
            Ok(resp) => match pq::approval_verifies(commit_id, threshold, roster, &resp.approval) {
                Ok(()) if counted.insert(resp.approval.key_id_hex.clone()) => {
                    collected.push(resp.approval);
                }
                Ok(()) => tracing::debug!(
                    "federation: co-sign from {} repeats an approval already counted",
                    p.onion_address
                ),
                Err(reason) => tracing::debug!(
                    "federation: co-sign from {} rejected: {reason}",
                    p.onion_address
                ),
            },
            Err(e) => {
                tracing::debug!(
                    "federation: co-sign request to {} failed: {e}",
                    p.onion_address
                );
            }
        }
    }
    Ok(collected)
}

/// POST a co-sign request to one peer over Tor and parse its response.
async fn request_cosign(
    client: &super::tor::TorHttpClient,
    onion_address: &str,
    body: &[u8],
) -> Result<CosignResponse, String> {
    let uri = format!("http://{onion_address}/federation/cosign");
    let request = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(hyper::header::HOST, LOOPBACK_HOST)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_vec())))
        .map_err(|e| format!("build request: {e}"))?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.request(request))
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| format!("HTTP: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("peer returned {}", resp.status()));
    }
    let bytes = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_COSIGN_BYTES).collect(),
    )
    .await
    .map_err(|_| "timed out reading body".to_string())?
    .map_err(|e| format!("read body: {e}"))?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|e| format!("parse response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(details: Option<serde_json::Value>, commitment: Option<&str>) -> CosignRequest {
        CosignRequest {
            holder_key: "a".into(),
            credential_type: "t".into(),
            issued_at_unix: 17,
            details,
            commitment: commitment.map(Into::into),
            commit_id: String::new(),
            quorum_threshold: 2,
            quorum_pq_roster: vec![],
            requester_approval: CredentialPqWire {
                key_id_hex: String::new(),
                signature_hex: String::new(),
            },
        }
    }

    #[test]
    fn recompute_commit_id_plaintext_matches_credentials_helper() {
        let req = request(Some(serde_json::json!({"role": "journalist"})), None);
        let got = recompute_commit_id(&req).expect("recompute");
        let expected = compute_commit_id("a", "t", 17, &serde_json::json!({"role": "journalist"}))
            .expect("JCS");
        assert_eq!(got, expected);
    }

    #[test]
    fn recompute_commit_id_rejects_commitment_with_details() {
        let c = "ab".repeat(32);
        let req = request(Some(serde_json::json!({"x": 1})), Some(&c));
        assert_eq!(
            recompute_commit_id(&req),
            Err(CommitIdError::CommitmentWithDetails)
        );
    }

    #[test]
    fn recompute_commit_id_rejects_non_canonical_commitment_hex() {
        // Right length, wrong case; right length, non-hex character; short.
        for bad in [
            "AB".repeat(32),
            format!("{}g", "a".repeat(63)),
            "ab".repeat(31),
        ] {
            assert_eq!(
                recompute_commit_id(&request(None, Some(&bad))),
                Err(CommitIdError::NonCanonicalCommitment),
                "{bad}"
            );
        }
    }

    #[test]
    fn recompute_commit_id_rejects_non_jcs_details() {
        let mut too_deep = serde_json::json!(null);
        for _ in 0..65 {
            too_deep = serde_json::json!([too_deep]);
        }
        assert_eq!(
            recompute_commit_id(&request(Some(too_deep), None)),
            Err(CommitIdError::NonJcsDetails)
        );
    }

    #[test]
    fn recompute_commit_id_commitment_matches_helper() {
        let c = "ab".repeat(32);
        let req = request(None, Some(&c));
        let got = recompute_commit_id(&req).expect("recompute");
        let expected = compute_commit_id_for_commitment_v2("a", "t", 17, &[0xab; 32]);
        assert_eq!(got, expected);
        // The commitment is bound: changing one byte of it changes the id.
        let other = recompute_commit_id(&request(None, Some(&format!("ac{}", "ab".repeat(31)))))
            .expect("recompute");
        assert_ne!(got, other);
    }

    #[test]
    fn the_wire_refuses_the_retired_pedersen_fields() {
        // A version 1 (Pedersen) co-sign request is refused, not approved.
        let mut value = serde_json::to_value(request(None, None)).unwrap();
        value["commitment_x"] = serde_json::json!("1");
        value["commitment_y"] = serde_json::json!("2");
        let err = serde_json::from_value::<CosignRequest>(value).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn the_wire_refuses_the_retired_baby_jubjub_fields() {
        // A V2 requester's BJJ authentication is not silently ignored.
        let mut value = serde_json::to_value(request(None, None)).unwrap();
        value["requester_pubkey_x"] = serde_json::json!("1");
        let err = serde_json::from_value::<CosignRequest>(value).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }
}
