//! Credential DB row and the read-side wire view it converts into.
//! Split out of the credentials module.

use serde::Serialize;

use super::pq::CredentialPqWire;

/// Reserved key inside a credential's `details` object carrying the signed
/// expiry as unix seconds. Because `details` is JCS-canonicalized into the
/// commit-ID preimage, the expiry is covered by the issuer's SLH-DSA signature —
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
    pub(super) issued_at: time::PrimitiveDateTime,
    pub(super) revoked_at: Option<time::PrimitiveDateTime>,
    pub(super) issuer: String,
    pub(super) commit_id: String,
    pub(super) details: serde_json::Value,
    // Commitment columns. NULL on plaintext rows. Version 1 (Pedersen, PD-3,
    // retired in ADR-0048 step 8: history only, never verifies)
    // uses x/y; version 2 (BLAKE3, ADR-0048 step 7, migration 0079) uses hex.
    pub(super) commitment_x: Option<String>,
    pub(super) commitment_y: Option<String>,
    pub(super) commitment_version: Option<i16>,
    pub(super) commitment_hex: Option<String>,
    // Federation quorum columns (migration 0032). NULL on single-sig rows.
    pub(super) quorum_threshold: Option<i32>,
    // ADR-0048 step 3 SLH-DSA signatures (migration 0066), the only
    // credential signatures since migration 0069 dropped Baby Jubjub.
    pub(super) issued_pq_signature: Option<sqlx::types::Json<CredentialPqWire>>,
    pub(super) revoked_pq_signature: Option<sqlx::types::Json<CredentialPqWire>>,
    // OLY:SBT:QUORUM:V3 roster and approvals (migration 0067).
    pub(super) quorum_pq_roster: Option<serde_json::Value>,
    pub(super) quorum_pq_approvals: Option<serde_json::Value>,
}

/// A row's commitment. Version 2 carries `hex` (the 32-byte BLAKE3
/// commitment); a retired version 1 row (history only) carries the Pedersen
/// point `x`/`y`.
#[derive(Debug, Serialize)]
struct CommitmentPayload {
    version: i16,
    #[serde(skip_serializing_if = "Option::is_none")]
    hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<String>,
}

/// Quorum summary attached to a credential view. Read-side metadata only:
/// the live satisfied/valid counts are surfaced by the verify endpoint.
#[derive(Debug, Serialize)]
struct QuorumView {
    /// Required number of valid approvals `M`.
    threshold: i32,
    /// Size of the pinned OLY:SBT:QUORUM:V3 roster `N`.
    total_signers: usize,
    /// The pinned roster: SLH-DSA public keys (lowercase hex).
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
    /// SLH-DSA-SHA2-256s issuer signature (ADR-0048 step 3). Its key ID is
    /// the issuer's identity.
    issued_pq_signature: Option<CredentialPqWire>,
    /// SLH-DSA-SHA2-256s revocation signature.
    revoked_pq_signature: Option<CredentialPqWire>,
    /// Commitment over `details`. Present iff the row was issued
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
        let commitment = match (
            r.commitment_version,
            r.commitment_hex,
            r.commitment_x,
            r.commitment_y,
        ) {
            (Some(version), Some(hex), None, None) => Some(CommitmentPayload {
                version,
                hex: Some(hex),
                x: None,
                y: None,
            }),
            (Some(version), None, Some(x), Some(y)) => Some(CommitmentPayload {
                version,
                hex: None,
                x: Some(x),
                y: Some(y),
            }),
            _ => None,
        };
        let quorum = r.quorum_threshold.map(|threshold| QuorumView {
            threshold,
            total_signers: r
                .quorum_pq_roster
                .as_ref()
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len),
            pq_roster: r.quorum_pq_roster.clone(),
        });
        CredentialView {
            id: r.id,
            holder_key: r.holder_key,
            credential_type: r.credential_type,
            issued_at: crate::time_compat::utc_to_rfc3339(r.issued_at.assume_utc()),
            revoked_at: r
                .revoked_at
                .map(|t| crate::time_compat::utc_to_rfc3339(t.assume_utc())),
            issuer: r.issuer,
            commit_id: r.commit_id,
            details: r.details,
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
        let ts = crate::time_compat::naive_utc(
            crate::time_compat::from_unix(1_700_000_000).expect("valid ts"),
        );
        CredentialRow {
            id: "id-1".into(),
            holder_key: "alice".into(),
            credential_type: "press".into(),
            issued_at: ts,
            revoked_at: None,
            issuer: "olympus:federation".into(),
            commit_id: "deadbeef".into(),
            details: json!({"role": "journalist"}),
            commitment_x: None,
            commitment_y: None,
            commitment_version: None,
            commitment_hex: None,
            quorum_threshold: None,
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
        assert!(view.issued_pq_signature.is_none());
        assert!(view.revoked_pq_signature.is_none());
        assert!(view.commitment.is_none());
        assert!(view.quorum.is_none());
        // Scalar fields carry through; issued_at is rendered as RFC 3339.
        assert_eq!(view.holder_key, "alice");
        assert!(view.issued_at.contains("2023-11-14"));
    }

    #[test]
    fn view_assembles_signature_commitment_and_quorum() {
        let mut row = bare_row();
        let wire = CredentialPqWire {
            key_id_hex: "ab".repeat(32),
            signature_hex: "cd".into(),
        };
        row.issued_pq_signature = Some(sqlx::types::Json(wire.clone()));
        row.commitment_hex = Some("ab".repeat(32));
        row.commitment_version = Some(2);
        row.quorum_threshold = Some(2);
        row.quorum_pq_roster = Some(json!(["00", "11", "22"]));
        let view: CredentialView = row.into();

        assert_eq!(view.issued_pq_signature, Some(wire));
        let c = view.commitment.expect("commitment assembled");
        assert_eq!(c.version, 2);
        assert_eq!(c.hex.as_deref(), Some("ab".repeat(32).as_str()));
        assert!(c.x.is_none() && c.y.is_none());
        let quorum = view.quorum.expect("quorum assembled");
        assert_eq!((quorum.threshold, quorum.total_signers), (2, 3));
    }

    #[test]
    fn view_renders_a_version_1_commitment_as_its_point() {
        let mut row = bare_row();
        row.commitment_x = Some("66".into());
        row.commitment_y = Some("77".into());
        row.commitment_version = Some(1);
        let c = CredentialView::from(row).commitment.expect("commitment");
        assert_eq!(
            (c.version, c.x.as_deref(), c.y.as_deref()),
            (1, Some("66"), Some("77"))
        );
        assert!(c.hex.is_none());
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
}
