//! Peer node management — add, remove, list, trust/block.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PeerNode {
    pub id: Uuid,
    pub name: Option<String>,
    pub onion_address: String,
    pub bjj_pubkey_x: String,
    pub bjj_pubkey_y: String,
    /// The peer's checkpoint SLH-DSA-SHA2-256s public key (128 lowercase hex
    /// characters), pinned at registration: its wire-v5 checkpoints must
    /// verify under it. `None` for a peer registered before wire v5.
    #[serde(default)]
    pub pq_public_key_hex: Option<String>,
    /// The key ID of `pq_public_key_hex`: the peer's checkpoint identity.
    #[serde(default)]
    pub pq_key_id_hex: Option<String>,
    pub trust_status: String,
    /// Credential types this node has explicitly authorised the peer to ask
    /// it to co-sign. Empty is fail-closed.
    #[serde(default)]
    pub cosign_credential_types: serde_json::Value,
    pub last_seen_at: Option<chrono::NaiveDateTime>,
    pub added_at: chrono::NaiveDateTime,
    /// Soft-removal timestamp. Signed checkpoints remain linked to this row;
    /// direct deletion is restricted by migration 0051 (M-15).
    #[serde(default)]
    pub removed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Audit L-F2: timestamp of the most recent pull failure. `None` if
    /// no failure has been recorded since startup (or since migration
    /// 0031 added the columns). Paired with `last_seen_at`: a peer with
    /// `last_pull_error_at > last_seen_at` is failing right now.
    #[serde(default)]
    pub last_pull_error_at: Option<chrono::NaiveDateTime>,
    /// Short human-readable failure reason from the last pull attempt.
    /// Truncated by [`record_pull_error`] to 512 chars to bound row size.
    #[serde(default)]
    pub last_pull_error_msg: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AddPeerRequest {
    pub name: Option<String>,
    pub onion_address: String,
    pub bjj_pubkey_x: String,
    pub bjj_pubkey_y: String,
    /// The peer's checkpoint SLH-DSA public key, as its
    /// `GET /federation/identity` reports it (obtain it out of band).
    pub pq_public_key_hex: String,
    #[serde(default)]
    pub cosign_credential_types: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTrustRequest {
    pub trust_status: String,
}

pub async fn list_peers(pool: &PgPool) -> Result<Vec<PeerNode>, sqlx::Error> {
    sqlx::query_as::<_, PeerNode>("SELECT * FROM peer_nodes ORDER BY added_at DESC")
        .fetch_all(pool)
        .await
}

pub async fn list_trusted_peers(pool: &PgPool) -> Result<Vec<PeerNode>, sqlx::Error> {
    sqlx::query_as::<_, PeerNode>(
        "SELECT * FROM peer_nodes
          WHERE trust_status = 'trusted' AND removed_at IS NULL
          ORDER BY added_at",
    )
    .fetch_all(pool)
    .await
}

/// Validation errors that can be surfaced as a 4xx by the HTTP handler
/// rather than collapsed into a generic 500 from `sqlx::Error`.
#[derive(Debug, thiserror::Error)]
pub enum AddPeerError {
    #[error("invalid onion address: {0}")]
    InvalidOnionAddress(String),
    #[error("invalid BJJ pubkey: {0}")]
    InvalidPubkey(String),
    #[error("invalid checkpoint SLH-DSA key: {0}")]
    InvalidPqKey(String),
    #[error("invalid co-sign policy: {0}")]
    InvalidCosignPolicy(String),
    #[error("BJJ signing identity is already registered")]
    DuplicateIdentity,
    #[error("checkpoint SLH-DSA key is already registered")]
    DuplicatePqIdentity,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

fn validate_v3_onion_address(onion_address: &str) -> Result<(), AddPeerError> {
    let host = onion_address.trim();
    if host != onion_address || host.is_empty() {
        return Err(AddPeerError::InvalidOnionAddress(
            "address must be a bare v3 .onion hostname without whitespace".to_owned(),
        ));
    }

    let Some(label) = host.strip_suffix(".onion") else {
        return Err(AddPeerError::InvalidOnionAddress(
            "address must end with .onion".to_owned(),
        ));
    };

    if label.len() != 56 {
        return Err(AddPeerError::InvalidOnionAddress(
            "v3 .onion host must have a 56-character service id".to_owned(),
        ));
    }

    let decoded = decode_v3_onion_label(label)?;
    let pubkey = &decoded[..32];
    let checksum = &decoded[32..34];
    let version = decoded[34];

    if version != 3 {
        return Err(AddPeerError::InvalidOnionAddress(
            "v3 .onion version byte must be 3".to_owned(),
        ));
    }

    let expected = Sha3_256::new()
        .chain_update(b".onion checksum")
        .chain_update(pubkey)
        .chain_update([version])
        .finalize();
    if checksum != &expected[..2] {
        return Err(AddPeerError::InvalidOnionAddress(
            "v3 .onion checksum mismatch".to_owned(),
        ));
    }

    Ok(())
}

fn decode_v3_onion_label(label: &str) -> Result<[u8; 35], AddPeerError> {
    let mut out = [0u8; 35];
    let mut out_len = 0usize;
    let mut acc = 0u16;
    let mut bits = 0u8;

    for b in label.bytes() {
        let value = match b {
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => 26 + (b - b'2'),
            _ => {
                return Err(AddPeerError::InvalidOnionAddress(
                    "v3 .onion service id must be lower-case base32".to_owned(),
                ));
            }
        };

        acc = (acc << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out_len >= out.len() {
                return Err(AddPeerError::InvalidOnionAddress(
                    "v3 .onion decoded service id is too long".to_owned(),
                ));
            }
            out[out_len] = (acc >> bits) as u8;
            out_len += 1;
            acc &= (1u16 << bits) - 1;
        }
    }

    if out_len != out.len() || bits != 0 || acc != 0 {
        return Err(AddPeerError::InvalidOnionAddress(
            "v3 .onion service id has invalid base32 padding".to_owned(),
        ));
    }

    Ok(out)
}

pub async fn add_peer(pool: &PgPool, req: &AddPeerRequest) -> Result<PeerNode, AddPeerError> {
    validate_v3_onion_address(&req.onion_address)?;

    // Audit M-8: validate the peer's BJJ pubkey is a well-formed point in
    // the prime-order subgroup BEFORE persisting. A cofactor-coset or
    // off-curve point would still parse as decimal Fr values and pass
    // SQL insertion, but `verify_and_store` would later reject every
    // checkpoint signed under it — failing closed silently. Catching
    // this at the boundary turns "your peer is silently broken" into a
    // 400 with a clear cause.
    let px = crate::zk::proof::parse_fr(&req.bjj_pubkey_x)
        .map_err(|e| AddPeerError::InvalidPubkey(format!("x: {e}")))?;
    let py = crate::zk::proof::parse_fr(&req.bjj_pubkey_y)
        .map_err(|e| AddPeerError::InvalidPubkey(format!("y: {e}")))?;
    let candidate = crate::zk::witness::baby_jubjub::BabyJubJubPubKey { x: px, y: py };
    crate::zk::witness::baby_jubjub::validate_pubkey_subgroup(&candidate)
        .map_err(|e| AddPeerError::InvalidPubkey(format!("subgroup check: {e}")))?;
    let canonical_x = crate::zk::proof::fr_to_decimal(&px);
    let canonical_y = crate::zk::proof::fr_to_decimal(&py);
    let pq_key_id_hex = pq_key_id(&req.pq_public_key_hex)?;
    let cosign_types = normalize_cosign_policy(&req.cosign_credential_types)?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO peer_nodes
            (id, name, onion_address, bjj_pubkey_x, bjj_pubkey_y,
             pq_public_key_hex, pq_key_id_hex, cosign_credential_types)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(&req.name)
    .bind(&req.onion_address)
    .bind(&canonical_x)
    .bind(&canonical_y)
    .bind(&req.pq_public_key_hex)
    .bind(&pq_key_id_hex)
    .bind(serde_json::json!(cosign_types))
    .execute(pool)
    .await
    .map_err(
        |e| match e.as_database_error().and_then(|db| db.constraint()) {
            Some("peer_nodes_active_bjj_identity_unique") => AddPeerError::DuplicateIdentity,
            Some("peer_nodes_active_pq_identity_unique") => AddPeerError::DuplicatePqIdentity,
            _ => AddPeerError::Db(e),
        },
    )?;

    let row = sqlx::query_as::<_, PeerNode>("SELECT * FROM peer_nodes WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?;
    Ok(row)
}

/// Validate a peer's checkpoint SLH-DSA public key and return its key ID, the
/// identity its wire-v5 checkpoints carry. Lowercase only, so one key has one
/// stored spelling and the active-identity index can't be sidestepped.
fn pq_key_id(public_key_hex: &str) -> Result<String, AddPeerError> {
    let key = crate::anchoring::checkpoint_pq::decode_hex::<
        { olympus_crypto::signature_envelope::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN },
    >(public_key_hex, "pq_public_key_hex")
    .map_err(AddPeerError::InvalidPqKey)?;
    Ok(hex::encode(
        olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key),
    ))
}

const COSIGNABLE_CREDENTIAL_TYPES: &[&str] = &[
    "authority_sbt",
    "press_credential",
    "foia_requester",
    "court_observer",
    "verifier_only",
];

fn normalize_cosign_policy(types: &[String]) -> Result<Vec<String>, AddPeerError> {
    let mut out = std::collections::BTreeSet::new();
    for credential_type in types {
        if !COSIGNABLE_CREDENTIAL_TYPES.contains(&credential_type.as_str()) {
            return Err(AddPeerError::InvalidCosignPolicy(format!(
                "unsupported credential type {credential_type:?}"
            )));
        }
        out.insert(credential_type.clone());
    }
    Ok(out.into_iter().collect())
}

pub async fn remove_peer(pool: &PgPool, peer_id: Uuid) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE peer_nodes
            SET trust_status = 'removed', removed_at = NOW()
          WHERE id = $1 AND removed_at IS NULL",
    )
    .bind(peer_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

const VALID_TRUST_STATUSES: &[&str] = &["pending", "trusted", "blocked"];

pub async fn update_trust(
    pool: &PgPool,
    peer_id: Uuid,
    trust_status: &str,
) -> Result<bool, String> {
    if !VALID_TRUST_STATUSES.contains(&trust_status) {
        return Err(format!(
            "invalid trust_status '{trust_status}'; must be one of: {}",
            VALID_TRUST_STATUSES.join(", ")
        ));
    }
    // Removal is evidence-preserving and final for this UUID. Operators may
    // register a replacement endpoint, but cannot silently reactivate a
    // retired alias and bypass the active-identity uniqueness guards.
    let result = sqlx::query(
        "UPDATE peer_nodes
            SET trust_status = $1
          WHERE id = $2 AND removed_at IS NULL",
    )
    .bind(trust_status)
    .bind(peer_id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(result.rows_affected() > 0)
}

pub async fn touch_last_seen(pool: &PgPool, peer_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE peer_nodes
            SET last_seen_at = NOW(),
                last_pull_error_at = NULL,
                last_pull_error_msg = NULL
          WHERE id = $1",
    )
    .bind(peer_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Bound on `last_pull_error_msg` length. Picked to fit a few stack
/// frames of an HTTP transport error including timestamps and URLs,
/// without ballooning the row.
const MAX_ERROR_MSG_LEN: usize = 512;

/// Audit L-F2: persist a gossip pull failure to `peer_nodes` so an
/// operator can answer "has peer X been reachable lately?" without
/// scraping logs. The message is truncated to [`MAX_ERROR_MSG_LEN`]
/// chars to bound row size — a flapping peer logging multi-KB error
/// strings shouldn't grow the table without bound.
pub async fn record_pull_error(
    pool: &PgPool,
    peer_id: Uuid,
    message: &str,
) -> Result<(), sqlx::Error> {
    let truncated: String = message.chars().take(MAX_ERROR_MSG_LEN).collect();
    sqlx::query(
        "UPDATE peer_nodes
            SET last_pull_error_at = NOW(),
                last_pull_error_msg = $1
          WHERE id = $2",
    )
    .bind(truncated)
    .bind(peer_id)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{normalize_cosign_policy, pq_key_id, validate_v3_onion_address, AddPeerError};

    #[test]
    fn pq_key_id_is_the_checkpoint_key_id_of_a_well_formed_key() {
        let key = [3u8; 64];
        assert_eq!(
            pq_key_id(&hex::encode(key)).unwrap(),
            hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key))
        );
        for (bad, why) in [
            ("03".repeat(63), "short"),
            ("03".repeat(65), "long"),
            ("0A".repeat(64), "uppercase"),
            ("zz".repeat(64), "not hex"),
        ] {
            match pq_key_id(&bad) {
                Err(AddPeerError::InvalidPqKey(reason)) => assert_eq!(
                    reason, "pq_public_key_hex must be 128 lowercase hexadecimal characters",
                    "{why}"
                ),
                other => panic!("{why}: expected InvalidPqKey, got {other:?}"),
            }
        }
    }

    #[test]
    fn accepts_bare_v3_onion_hostname() {
        validate_v3_onion_address("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd.onion")
            .expect("valid v3 onion hostname");
    }

    #[test]
    fn rejects_non_onion_or_non_v3_hosts() {
        for bad in [
            "example.com",
            "abcd.onion",
            "localhost",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:80",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.onion",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion ",
        ] {
            let err = validate_v3_onion_address(bad).expect_err("must reject invalid host");
            assert!(matches!(err, AddPeerError::InvalidOnionAddress(_)));
        }
    }

    #[test]
    fn cosign_policy_is_explicit_normalized_and_fail_closed() {
        assert!(normalize_cosign_policy(&[]).unwrap().is_empty());
        assert_eq!(
            normalize_cosign_policy(&[
                "verifier_only".to_owned(),
                "authority_sbt".to_owned(),
                "verifier_only".to_owned(),
            ])
            .unwrap(),
            vec!["authority_sbt".to_owned(), "verifier_only".to_owned()]
        );
        assert!(matches!(
            normalize_cosign_policy(&["attacker_defined".to_owned()]),
            Err(AddPeerError::InvalidCosignPolicy(_))
        ));
    }
}
