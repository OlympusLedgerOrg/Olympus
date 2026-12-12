//! Checkpoint exchange between peers: federation wire v5.
//!
//! A wire-v5 envelope carries one format-3 checkpoint (ADR-0048 step 4): the
//! BLAKE3 snapshot root, its size and signing time, the signed prior root and
//! parser-SMT root, the append witness for the newest leaf, and the single
//! SLH-DSA-SHA2-256s signature. The signer is named only by its key ID, which
//! the receiver matches against the key it pinned for the peer.

use olympus_crypto::checkpoint_v6::CheckpointV6;
use olympus_crypto::snapshot_tree::Hash32;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::anchoring::checkpoint_pq::CheckpointPqWire;

/// Why a wire-v4 envelope is refused: it carries a Poseidon root and Baby
/// Jubjub signatures, which ADR-0048 retired.
pub const WIRE_V4_REASON: &str = "federation wire v4 predates the BLAKE3 snapshot tree \
     (ADR-0048): its Poseidon root and Baby Jubjub signatures are no longer verified; \
     the peer must upgrade to wire v5";

/// Wire format for checkpoint exchange between peers.
///
/// Field names are snake_case like the rest of the federation wire. Numbers
/// are JSON integers; Olympus canonical JSON keeps them exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCheckpoint {
    /// Wire-format version. See [`super::PEER_CHECKPOINT_WIRE_VERSION`].
    pub wire_version: u8,
    pub shard_id: String,
    /// The BLAKE3 snapshot root, 64 lowercase hex characters.
    pub snapshot_root_hex: String,
    pub tree_size: u64,
    pub signed_at_unix: u64,
    /// The snapshot root at `tree_size - 1`.
    pub prior_root_hex: String,
    /// The shard's parser-SMT subtree root (ADR-0044).
    pub blake3_smt_root_hex: String,
    /// The leaf appended at index `tree_size - 1`.
    pub appended_leaf_hex: String,
    /// Its path, `{"path_elements": [hex; 32], "path_indices": [0|1; 32]}`.
    pub append_path: serde_json::Value,
    pub pq_signature: CheckpointPqWire,
}

impl PeerCheckpoint {
    /// Current wire-format version. Use when constructing a new
    /// outbound checkpoint so the field is set explicitly rather than
    /// relying on the serde default.
    pub fn current_version() -> u8 {
        super::PEER_CHECKPOINT_WIRE_VERSION
    }

    /// The envelope for one of this node's own format-3 checkpoints.
    pub fn from_own(
        row: &crate::anchoring::own_checkpoint::OwnCheckpointRow,
    ) -> Result<Self, String> {
        Ok(Self {
            wire_version: Self::current_version(),
            shard_id: row.shard_id.clone(),
            snapshot_root_hex: row.ledger_root.clone(),
            tree_size: u64::try_from(row.tree_size).map_err(|_| "negative tree_size".to_owned())?,
            signed_at_unix: u64::try_from(row.checkpoint_timestamp)
                .map_err(|_| "negative checkpoint_timestamp".to_owned())?,
            prior_root_hex: row.prior_root.clone(),
            blake3_smt_root_hex: row.blake3_smt_root.clone(),
            appended_leaf_hex: row.appended_leaf.clone(),
            append_path: row.append_path.clone(),
            pq_signature: row.pq_signature.clone(),
        })
    }

    /// The signed fields, decoded. Hex must be 64 lowercase characters, so a
    /// root has exactly one spelling on the wire and in storage.
    pub fn checkpoint(&self) -> Result<CheckpointV6, String> {
        Ok(CheckpointV6 {
            shard_id: self.shard_id.clone(),
            snapshot_root: hash(&self.snapshot_root_hex, "snapshot_root_hex")?,
            size: self.tree_size,
            signed_at_unix: self.signed_at_unix,
            prior_root: hash(&self.prior_root_hex, "prior_root_hex")?,
            blake3_smt_root: hash(&self.blake3_smt_root_hex, "blake3_smt_root_hex")?,
        })
    }

    /// The appended leaf and its path.
    pub fn append_witness(&self) -> Result<(Hash32, Vec<Hash32>, Vec<u8>), String> {
        let (siblings, bits) = crate::anchoring::own_checkpoint::parse_path(&self.append_path)?;
        Ok((
            hash(&self.appended_leaf_hex, "appended_leaf_hex")?,
            siblings,
            bits,
        ))
    }

    /// `tree_size` and `signed_at_unix` as the BIGINT columns store them.
    pub fn db_size_and_time(&self) -> Result<(i64, i64), String> {
        let size = i64::try_from(self.tree_size).map_err(|_| "tree_size exceeds i64".to_owned())?;
        let time = i64::try_from(self.signed_at_unix)
            .map_err(|_| "signed_at_unix exceeds i64".to_owned())?;
        Ok((size, time))
    }
}

/// Kept for `cosign.rs`, which still renders BJJ field elements until the
/// Baby Jubjub removal.
pub use crate::zk::proof::fr_to_decimal;

fn hash(s: &str, field: &'static str) -> Result<Hash32, String> {
    crate::anchoring::checkpoint_pq::decode_hex::<32>(s, field)
}

/// Stored checkpoint from a peer. Wire-v5 rows name the signer in
/// `signer_key_id_hex`; rows of wire versions 1 to 4 are history and name it
/// by BJJ coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct StoredCheckpoint {
    pub id: Uuid,
    pub peer_id: Uuid,
    pub wire_version: i16,
    pub checkpoint_scope: Option<String>,
    pub shard_id: Option<String>,
    pub signer_key_id_hex: Option<String>,
    pub signer_pubkey_x: Option<String>,
    pub signer_pubkey_y: Option<String>,
    pub ledger_root: String,
    pub prior_root: Option<String>,
    pub blake3_smt_root: Option<String>,
    pub tree_size: i64,
    pub checkpoint_timestamp: i64,
    pub authority_pubkey_hash: Option<String>,
    pub bjj_signature_r8x: Option<String>,
    pub bjj_signature_r8y: Option<String>,
    pub bjj_signature_s: Option<String>,
    pub append_transition: Option<serde_json::Value>,
    pub pq_signature: Option<serde_json::Value>,
    pub smt_root_attestation: Option<serde_json::Value>,
    pub verified: bool,
    pub equivocation_detected: bool,
    pub received_at: chrono::NaiveDateTime,
}

/// Strict canonical-JSON receive gate.
///
/// Re-canonicalises the received bytes and rejects the envelope if the
/// canonical form differs from what was actually transmitted — i.e. the
/// sender's serializer is not Olympus's canonicalizer. That includes a
/// fully conformant stock JCS library: NFC normalization of keys and string
/// values, and exact-decimal numbers, both change its output. Then checks
/// the wire version before parsing the shape, so a wire-v4 envelope is
/// refused by name rather than as an unknown field. Pair to
/// [`canonical_checkpoint_bytes`]: producers emit canonical, receivers
/// require canonical, full-stop.
///
/// Rejecting non-canonical envelopes is stricter than necessary for the
/// current downstream code path (which consumes the parsed struct, not
/// the bytes) but matches the Canonical JSON invariant in `AGENTS.md` and
/// prevents a future contributor from accidentally hashing, anchoring or
/// persisting raw wire bytes that aren't byte-identical across federation
/// peers.
pub fn parse_canonical_checkpoint(bytes: &[u8]) -> Result<PeerCheckpoint, String> {
    let canonical = olympus_crypto::canonical::canonicalize_bytes(bytes)
        .map_err(|e| format!("canonicalize received envelope: {e}"))?;
    if canonical != bytes {
        return Err("checkpoint wire bytes are not Olympus canonical JSON \
             (JCS/RFC 8785 structure plus NFC normalization and \
             exact-decimal numbers; re-canonicalisation produced \
             different bytes) — rejecting non-canonical envelope"
            .to_owned());
    }
    let value: serde_json::Value =
        serde_json::from_slice(&canonical).map_err(|e| format!("parse: {e}"))?;
    let expected = super::PEER_CHECKPOINT_WIRE_VERSION;
    match value
        .get("wire_version")
        .and_then(serde_json::Value::as_u64)
    {
        Some(v) if v == u64::from(expected) => {}
        Some(v) if v < 5 => return Err(format!("{WIRE_V4_REASON} (got wire_version {v})")),
        Some(v) => {
            return Err(format!(
                "checkpoint wire_version {v} not supported (expected {expected})"
            ))
        }
        None => return Err("parse: missing or non-integer field `wire_version`".to_owned()),
    }
    serde_json::from_value(value).map_err(|e| format!("parse: {e}"))
}

/// Serialize a `PeerCheckpoint` to Olympus canonical JSON bytes — JCS
/// structure plus the NFC and exact-decimal divergences.
///
/// Used by both federation wire emission paths — gossip push
/// (`gossip::push_checkpoint`) and the GET-latest endpoint
/// (`api::get_latest_checkpoint`) — so that every checkpoint that
/// crosses the federation wire is byte-identical for the same logical
/// content. Enforces the project-wide Canonical JSON invariant in `AGENTS.md`
/// (JCS/RFC 8785 structure, plus the NFC and exact-decimal divergences) on this
/// transport. Follows the same pattern as
/// `api::credentials::canonical_details_bytes`.
pub fn canonical_checkpoint_bytes(cp: &PeerCheckpoint) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_vec(cp).map_err(|e| format!("serialize: {e}"))?;
    olympus_crypto::canonical::canonicalize_bytes(&raw).map_err(|e| format!("canonicalize: {e}"))
}

/// Build the wire-v5 envelope for the newest local format-3 checkpoint.
///
/// The row is verified again (append path, signature under the operator's pin
/// or this node's own key, anchor hash) before it is offered, so a damaged row
/// is never gossiped. `Ok(None)` means there is no checkpoint yet.
pub async fn build_own_checkpoint(pool: &PgPool) -> Result<Option<(PeerCheckpoint, Uuid)>, String> {
    let Some(row) = crate::anchoring::own_checkpoint::fetch_latest_gossipable(pool).await? else {
        return Ok(None);
    };
    row.verify_own()?;
    Ok(Some((PeerCheckpoint::from_own(&row)?, row.id)))
}

/// Store a checkpoint received from a peer, after
/// [`super::verify::verify_and_store`] verified it.
///
/// Runs on the caller's connection (`&mut PgConnection`) so it can share the
/// transaction that ran equivocation detection — see
/// [`super::verify::verify_and_store`] for why detection + store must be
/// atomic under a per-signer advisory lock (audit A1-03(a)). `equivocated`
/// stamps the incoming row's `equivocation_detected` column so a row landing
/// into an already-detected conflict is itself flagged (it was inserted after
/// `check_and_flag`'s UPDATE, so the UPDATE could not have caught it).
pub async fn store_peer_checkpoint(
    conn: &mut sqlx::PgConnection,
    peer_id: Uuid,
    cp: &PeerCheckpoint,
    verified: bool,
    equivocated: bool,
) -> Result<Uuid, String> {
    let id = Uuid::new_v4();
    let (tree_size, timestamp) = cp.db_size_and_time()?;
    let append_transition = serde_json::json!({
        "appended_leaf_hex": cp.appended_leaf_hex,
        "path": cp.append_path,
    });

    sqlx::query(
        "INSERT INTO peer_checkpoints
             (id, peer_id, wire_version, checkpoint_scope, shard_id,
              signer_key_id_hex, ledger_root, prior_root, blake3_smt_root,
              tree_size, checkpoint_timestamp, pq_signature,
              append_transition, verified, equivocation_detected, received_at)
         VALUES ($1, $2, $3, 'shard', $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 $13, $14, NOW())
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(peer_id)
    .bind(i16::from(cp.wire_version))
    .bind(&cp.shard_id)
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.snapshot_root_hex)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .bind(tree_size)
    .bind(timestamp)
    .bind(sqlx::types::Json(&cp.pq_signature))
    .bind(append_transition)
    .bind(verified)
    .bind(equivocated)
    .execute(&mut *conn)
    .await
    .map_err(|e| format!("store: {e}"))?;

    // A concurrent exact replay may win the unique-index race after the
    // pre-verification replay lookup. Return the durable row id, never the
    // discarded random UUID from an `ON CONFLICT DO NOTHING` insert. The
    // lookup keys on every column of the statement index, so a statement
    // that differs only in its prior or SMT root gets its own row's id.
    let (stored_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM peer_checkpoints
          WHERE wire_version = 5
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND ledger_root = $3
            AND tree_size = $4
            AND checkpoint_timestamp = $5
            AND prior_root = $6
            AND blake3_smt_root = $7
          LIMIT 1",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .bind(&cp.snapshot_root_hex)
    .bind(tree_size)
    .bind(timestamp)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("store: {e}"))?;

    Ok(stored_id)
}

/// List checkpoints from a specific peer, newest first.
pub async fn list_peer_checkpoints(
    pool: &PgPool,
    peer_id: Option<Uuid>,
    limit: i64,
) -> Result<Vec<StoredCheckpoint>, sqlx::Error> {
    if let Some(pid) = peer_id {
        sqlx::query_as::<_, StoredCheckpoint>(
            "SELECT * FROM peer_checkpoints WHERE peer_id = $1
             ORDER BY received_at DESC LIMIT $2",
        )
        .bind(pid)
        .bind(limit)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query_as::<_, StoredCheckpoint>(
            "SELECT * FROM peer_checkpoints ORDER BY received_at DESC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(pool)
        .await
    }
}

#[cfg(test)]
mod wire_tests {
    //! Audit L-F1: pin the wire-version behaviour so any future change
    //! to the serialised shape has to be conscious.
    use super::*;

    fn fixture() -> PeerCheckpoint {
        PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            shard_id: "files".to_owned(),
            snapshot_root_hex: "ab".repeat(32),
            tree_size: 2,
            signed_at_unix: 1_700_000_000,
            prior_root_hex: "cd".repeat(32),
            blake3_smt_root_hex: "33".repeat(32),
            appended_leaf_hex: "ef".repeat(32),
            append_path: serde_json::json!({
                "path_elements": vec!["55".repeat(32); 20],
                "path_indices": vec![0; 20],
            }),
            pq_signature: CheckpointPqWire {
                key_id_hex: "66".repeat(32),
                signature_hex: "77".repeat(8),
            },
        }
    }

    fn canonical_fixture_value() -> serde_json::Value {
        serde_json::to_value(fixture()).unwrap()
    }

    fn canonical(value: &serde_json::Value) -> Vec<u8> {
        olympus_crypto::canonical::canonicalize_bytes(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    #[test]
    fn parse_canonical_accepts_canonical_bytes() {
        let bytes = canonical_checkpoint_bytes(&fixture()).expect("canonicalize fixture");
        let cp = parse_canonical_checkpoint(&bytes).expect("canonical bytes must parse");
        assert_eq!(cp, fixture());
    }

    #[test]
    fn parse_canonical_rejects_non_canonical_bytes() {
        // Valid JSON, but pretty-printed: not the canonical byte form.
        let pretty = serde_json::to_vec_pretty(&canonical_fixture_value()).unwrap();
        let err = parse_canonical_checkpoint(&pretty)
            .expect_err("non-canonical envelope must be rejected");
        assert!(
            err.contains("not Olympus canonical JSON"),
            "error should call out the canonical-JSON violation, got: {err}"
        );
    }

    #[test]
    fn parse_canonical_rejects_invalid_json() {
        let err = parse_canonical_checkpoint(b"not even json")
            .expect_err("garbage bytes must be rejected");
        assert!(
            err.starts_with("canonicalize received envelope"),
            "got: {err}"
        );
    }

    #[test]
    fn current_version_constant_is_five() {
        // Wire version is currently 5. Any bump is intentional — this
        // test exists so the bump shows up in code review.
        assert_eq!(PeerCheckpoint::current_version(), 5);
    }

    #[test]
    fn wire_v4_envelope_is_refused_by_name() {
        // A wire-v4 peer's envelope: Poseidon decimal root, BJJ signature.
        let v4 = serde_json::json!({
            "wire_version": 4,
            "checkpoint_scope": "shard",
            "shard_id": "files",
            "ledger_root": "1",
            "tree_size": 1,
            "checkpoint_timestamp": 1700000000,
            "authority_pubkey_hash": "0",
            "bjj_signature": {"r8x": "1", "r8y": "2", "s": "3"},
        });
        let err = parse_canonical_checkpoint(&canonical(&v4)).unwrap_err();
        assert!(err.starts_with(WIRE_V4_REASON), "got: {err}");
        assert!(err.ends_with("(got wire_version 4)"), "got: {err}");
    }

    #[test]
    fn future_or_missing_wire_version_is_refused() {
        let mut future = canonical_fixture_value();
        future["wire_version"] = serde_json::json!(6);
        let err = parse_canonical_checkpoint(&canonical(&future)).unwrap_err();
        assert_eq!(err, "checkpoint wire_version 6 not supported (expected 5)");

        let mut missing = canonical_fixture_value();
        missing.as_object_mut().unwrap().remove("wire_version");
        let err = parse_canonical_checkpoint(&canonical(&missing)).unwrap_err();
        assert!(
            err.contains("missing or non-integer field `wire_version`"),
            "got: {err}"
        );
    }

    #[test]
    fn unknown_or_missing_fields_are_refused() {
        let mut extra = canonical_fixture_value();
        extra["bjj_signature"] = serde_json::json!(null);
        let err = parse_canonical_checkpoint(&canonical(&extra)).unwrap_err();
        assert!(err.contains("unknown field `bjj_signature`"), "got: {err}");

        let mut missing = canonical_fixture_value();
        missing.as_object_mut().unwrap().remove("prior_root_hex");
        let err = parse_canonical_checkpoint(&canonical(&missing)).unwrap_err();
        assert!(err.contains("missing field `prior_root_hex`"), "got: {err}");
    }

    #[test]
    fn signed_fields_have_one_hex_spelling() {
        let mut upper = fixture();
        upper.snapshot_root_hex = upper.snapshot_root_hex.to_uppercase();
        assert_eq!(
            upper.checkpoint().unwrap_err(),
            "snapshot_root_hex must be 64 lowercase hexadecimal characters"
        );

        let mut short = fixture();
        short.appended_leaf_hex.pop();
        assert_eq!(
            short.append_witness().unwrap_err(),
            "appended_leaf_hex must be 64 lowercase hexadecimal characters"
        );
    }
}
