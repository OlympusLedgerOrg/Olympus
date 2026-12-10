//! Credential DB row and the read-side wire view it converts into.
//! Split out of the credentials module.

use serde::Serialize;

use super::pq::CredentialPqWire;
use crate::quorum::{self, QuorumSigner};

/// Reserved key inside a credential's `details` object carrying the signed
/// expiry as unix seconds. Because `details` is JCS-canonicalized into the
/// commit-ID preimage, the expiry is covered by the issuer's BJJ signature —
/// a database write cannot extend it without breaking `commit_id`.
pub(crate) const DETAILS_EXPIRES_AT_KEY: &str = "expires_at";

/// The signed expiry state read from a credential's `details`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetailsExpiry {
    /// No `expires_at` key — the credential never expires (the v0.10 default,
    /// and the shape of every credential issued before expiry support).
    Absent,
    /// Well-formed `expires_at` — expired iff `now >= at`.
    At(i64),
    /// `expires_at` present but not an i64 (string, float, bool, overflow…).
    /// Treated as expired by `details_expired` — fail closed.
    Malformed,
}

pub(crate) fn details_expiry(details: &serde_json::Value) -> DetailsExpiry {
    match details.get(DETAILS_EXPIRES_AT_KEY) {
        None => DetailsExpiry::Absent,
        Some(v) => match v.as_i64() {
            Some(at) => DetailsExpiry::At(at),
            None => DetailsExpiry::Malformed,
        },
    }
}

/// Expiry verdict against an injected clock (injected so tests never sleep):
/// `None` = the credential carries no expiry; `Some(true)` = expired (or
/// malformed — fail closed); `Some(false)` = present and still in the future.
pub(crate) fn details_expired(details: &serde_json::Value, now_unix: i64) -> Option<bool> {
    match details_expiry(details) {
        DetailsExpiry::Absent => None,
        DetailsExpiry::At(at) => Some(now_unix >= at),
        DetailsExpiry::Malformed => Some(true),
    }
}

#[derive(Debug, sqlx::FromRow)]
pub(super) struct CredentialRow {
    pub(super) id: String,
    pub(super) holder_key: String,
    pub(super) credential_type: String,
    pub(super) issued_at: chrono::NaiveDateTime,
    pub(super) revoked_at: Option<chrono::NaiveDateTime>,
    pub(super) issuer: String,
    pub(super) commit_id: String,
    pub(super) details: serde_json::Value,
    pub(super) issuer_pubkey_x: Option<String>,
    pub(super) issuer_pubkey_y: Option<String>,
    pub(super) issued_sig_r8x: Option<String>,
    pub(super) issued_sig_r8y: Option<String>,
    pub(super) issued_sig_s: Option<String>,
    pub(super) revoked_sig_r8x: Option<String>,
    pub(super) revoked_sig_r8y: Option<String>,
    pub(super) revoked_sig_s: Option<String>,
    // Pedersen commitment columns (PD-3). NULL on plaintext rows.
    pub(super) commitment_x: Option<String>,
    pub(super) commitment_y: Option<String>,
    pub(super) commitment_version: Option<i16>,
    // Federation quorum columns (migration 0032). NULL on single-sig rows.
    pub(super) quorum_threshold: Option<i32>,
    pub(super) quorum_signers: Option<serde_json::Value>,
    // ADR-0048 step 3 SLH-DSA legs (migration 0066). NULL on older rows.
    pub(super) issued_pq_signature: Option<sqlx::types::Json<CredentialPqWire>>,
    pub(super) revoked_pq_signature: Option<sqlx::types::Json<CredentialPqWire>>,
    // OLY:SBT:QUORUM:V3 roster and approvals (migration 0067).
    pub(super) quorum_pq_roster: Option<serde_json::Value>,
    pub(super) quorum_pq_approvals: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct SignaturePayload {
    r8x: String,
    r8y: String,
    s: String,
}

#[derive(Debug, Serialize)]
struct CommitmentPayload {
    x: String,
    y: String,
    version: i16,
}

/// Quorum summary attached to a credential view. Read-side metadata only —
/// the per-signer collected signatures live in `credential_quorum_signatures`
/// and the live satisfied/valid counts are surfaced by the verify endpoint.
#[derive(Debug, Serialize)]
struct QuorumView {
    /// Required number of valid signatures `M`.
    threshold: i32,
    /// Size of the pinned signer set `N`.
    total_signers: usize,
    /// The pinned signer set (BJJ pubkey coordinates).
    signers: Vec<QuorumSigner>,
    /// The pinned OLY:SBT:QUORUM:V3 roster: one SLH-DSA public key (hex) per
    /// signer. The approvals themselves are served by the verify endpoint's
    /// counts, like the BJJ co-signatures.
    pq_roster: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub(super) struct CredentialView {
    id: String,
    holder_key: String,
    credential_type: String,
    issued_at: String,
    revoked_at: Option<String>,
    issuer: String,
    commit_id: String,
    details: serde_json::Value,
    issuer_pubkey: Option<SignaturePayload>, // reused shape: (x, y) but `s` always empty
    issued_signature: Option<SignaturePayload>,
    revoked_signature: Option<SignaturePayload>,
    /// SLH-DSA-SHA2-256s issuer signature (ADR-0048 step 3), required beside
    /// `issued_signature`.
    issued_pq_signature: Option<CredentialPqWire>,
    /// SLH-DSA-SHA2-256s revocation signature, required beside
    /// `revoked_signature`.
    revoked_pq_signature: Option<CredentialPqWire>,
    /// Pedersen commitment over `details`. Present iff the row was issued
    /// with `commit: true`; `details` in that case is an empty object and
    /// the cleartext is held only by the original opener.
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment: Option<CommitmentPayload>,
    /// Federation quorum metadata. Present iff the row was issued with
    /// `quorum: true` (i.e. `quorum_threshold` is non-NULL).
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum: Option<QuorumView>,
}

impl From<CredentialRow> for CredentialView {
    fn from(r: CredentialRow) -> Self {
        let issuer_pubkey = match (r.issuer_pubkey_x.as_deref(), r.issuer_pubkey_y.as_deref()) {
            (Some(x), Some(y)) => Some(SignaturePayload {
                r8x: x.to_owned(),
                r8y: y.to_owned(),
                s: String::new(),
            }),
            _ => None,
        };
        let issued_signature = match (
            r.issued_sig_r8x.as_deref(),
            r.issued_sig_r8y.as_deref(),
            r.issued_sig_s.as_deref(),
        ) {
            (Some(x), Some(y), Some(s)) => Some(SignaturePayload {
                r8x: x.to_owned(),
                r8y: y.to_owned(),
                s: s.to_owned(),
            }),
            _ => None,
        };
        let revoked_signature = match (
            r.revoked_sig_r8x.as_deref(),
            r.revoked_sig_r8y.as_deref(),
            r.revoked_sig_s.as_deref(),
        ) {
            (Some(x), Some(y), Some(s)) => Some(SignaturePayload {
                r8x: x.to_owned(),
                r8y: y.to_owned(),
                s: s.to_owned(),
            }),
            _ => None,
        };
        let commitment = match (r.commitment_x, r.commitment_y, r.commitment_version) {
            (Some(x), Some(y), Some(version)) => Some(CommitmentPayload { x, y, version }),
            _ => None,
        };
        let quorum = r.quorum_threshold.map(|threshold| {
            let signers = r
                .quorum_signers
                .as_ref()
                .map(quorum::signers_from_json)
                .unwrap_or_default();
            QuorumView {
                threshold,
                total_signers: signers.len(),
                signers,
                pq_roster: r.quorum_pq_roster.clone(),
            }
        });
        CredentialView {
            id: r.id,
            holder_key: r.holder_key,
            credential_type: r.credential_type,
            issued_at: r.issued_at.and_utc().to_rfc3339(),
            revoked_at: r.revoked_at.map(|t| t.and_utc().to_rfc3339()),
            issuer: r.issuer,
            commit_id: r.commit_id,
            details: r.details,
            issuer_pubkey,
            issued_signature,
            revoked_signature,
            issued_pq_signature: r.issued_pq_signature.map(|j| j.0),
            revoked_pq_signature: r.revoked_pq_signature.map(|j| j.0),
            commitment,
            quorum,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A plaintext credential row with every optional column NULL.
    fn bare_row() -> CredentialRow {
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0)
            .expect("valid ts")
            .naive_utc();
        CredentialRow {
            id: "id-1".into(),
            holder_key: "alice".into(),
            credential_type: "press".into(),
            issued_at: ts,
            revoked_at: None,
            issuer: "olympus:federation".into(),
            commit_id: "deadbeef".into(),
            details: json!({"role": "journalist"}),
            issuer_pubkey_x: None,
            issuer_pubkey_y: None,
            issued_sig_r8x: None,
            issued_sig_r8y: None,
            issued_sig_s: None,
            revoked_sig_r8x: None,
            revoked_sig_r8y: None,
            revoked_sig_s: None,
            commitment_x: None,
            commitment_y: None,
            commitment_version: None,
            quorum_threshold: None,
            quorum_signers: None,
            issued_pq_signature: None,
            revoked_pq_signature: None,
            quorum_pq_roster: None,
            quorum_pq_approvals: None,
        }
    }

    #[test]
    fn view_omits_optional_blocks_when_columns_null() {
        let view: CredentialView = bare_row().into();
        // No pubkey/signature/commitment/quorum columns -> all None.
        assert!(view.issuer_pubkey.is_none());
        assert!(view.issued_signature.is_none());
        assert!(view.revoked_signature.is_none());
        assert!(view.commitment.is_none());
        assert!(view.quorum.is_none());
        // Scalar fields carry through; issued_at is rendered as RFC 3339.
        assert_eq!(view.holder_key, "alice");
        assert!(view.issued_at.contains("2023-11-14"));
    }

    #[test]
    fn view_assembles_issuer_pubkey_signature_and_commitment() {
        let mut row = bare_row();
        row.issuer_pubkey_x = Some("11".into());
        row.issuer_pubkey_y = Some("22".into());
        row.issued_sig_r8x = Some("33".into());
        row.issued_sig_r8y = Some("44".into());
        row.issued_sig_s = Some("55".into());
        row.commitment_x = Some("66".into());
        row.commitment_y = Some("77".into());
        row.commitment_version = Some(1);
        let view: CredentialView = row.into();

        let pubkey = view.issuer_pubkey.expect("pubkey assembled");
        assert_eq!((pubkey.r8x.as_str(), pubkey.r8y.as_str()), ("11", "22"));
        // issuer_pubkey reuses the signature shape; `s` is always empty.
        assert!(pubkey.s.is_empty());

        let sig = view.issued_signature.expect("signature assembled");
        assert_eq!(
            (sig.r8x.as_str(), sig.r8y.as_str(), sig.s.as_str()),
            ("33", "44", "55")
        );

        let c = view.commitment.expect("commitment assembled");
        assert_eq!((c.x.as_str(), c.y.as_str(), c.version), ("66", "77", 1));
    }

    #[test]
    fn details_expiry_absent_key_never_expires() {
        let d = serde_json::json!({"role": "journalist"});
        assert_eq!(details_expiry(&d), DetailsExpiry::Absent);
        assert_eq!(details_expired(&d, i64::MAX), None);
        // Non-object details (committed rows store `{}`, but be explicit).
        assert_eq!(details_expired(&serde_json::json!({}), 0), None);
        assert_eq!(details_expired(&serde_json::json!(null), 0), None);
    }

    #[test]
    fn details_expiry_integer_compares_against_now() {
        let d = serde_json::json!({"expires_at": 1_000});
        assert_eq!(details_expiry(&d), DetailsExpiry::At(1_000));
        assert_eq!(
            details_expired(&d, 999),
            Some(false),
            "future expiry is live"
        );
        assert_eq!(
            details_expired(&d, 1_000),
            Some(true),
            "boundary is expired"
        );
        assert_eq!(
            details_expired(&d, 1_001),
            Some(true),
            "past expiry is expired"
        );
        // Negative timestamps are well-formed i64s and simply always-expired
        // for any modern clock.
        assert_eq!(
            details_expired(&serde_json::json!({"expires_at": -5}), 0),
            Some(true)
        );
    }

    #[test]
    fn details_expiry_malformed_values_fail_closed() {
        for bad in [
            serde_json::json!({"expires_at": "2027-01-01"}),
            serde_json::json!({"expires_at": 1.5}),
            serde_json::json!({"expires_at": true}),
            serde_json::json!({"expires_at": null}),
            serde_json::json!({"expires_at": u64::MAX}),
            serde_json::json!({"expires_at": [1]}),
        ] {
            assert_eq!(
                details_expiry(&bad),
                DetailsExpiry::Malformed,
                "value {bad} must be malformed"
            );
            assert_eq!(
                details_expired(&bad, 0),
                Some(true),
                "malformed expiry must fail closed as expired: {bad}"
            );
        }
    }

    #[test]
    fn view_requires_all_three_signature_fields() {
        // A partial signature (missing `s`) must NOT assemble a payload — the
        // all-or-nothing tuple match guards against half-populated columns.
        let mut row = bare_row();
        row.issued_sig_r8x = Some("33".into());
        row.issued_sig_r8y = Some("44".into());
        // issued_sig_s left None
        let view: CredentialView = row.into();
        assert!(view.issued_signature.is_none());
    }
}
