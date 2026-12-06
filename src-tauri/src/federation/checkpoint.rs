//! Checkpoint creation, storage, and exchange.
//!
//! Checkpoints carry a shard's signed BJJ statements and SLH-DSA evidence.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Wire format for checkpoint exchange between peers.
///
/// Wire v4 carries the BJJ checkpoint statement and attestations plus a
/// mandatory SLH-DSA signature. Earlier versions are rejected by the verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerCheckpoint {
    /// Wire-format version. See [`super::PEER_CHECKPOINT_WIRE_VERSION`].
    /// `verify_and_store` rejects checkpoints whose version doesn't
    /// match the current constant.
    pub wire_version: u8,
    /// The current producer emits only `"shard"`; future global/aggregate schemes
    /// require another wire bump and proof contract.
    pub checkpoint_scope: String,
    /// Shard whose independently maintained snapshot tree this proof attests.
    pub shard_id: String,
    pub ledger_root: String,
    pub tree_size: i64,
    pub checkpoint_timestamp: i64,
    pub authority_pubkey_hash: String,
    pub pq_signature: Option<crate::anchoring::checkpoint_pq::CheckpointPqWire>,
    pub smt_root_attestation: Option<SmtRootWire>,
    pub bjj_signature: Option<BjjSignatureWire>,
    #[serde(default)]
    pub append_transition: Option<AppendTransitionWire>,
}

impl PeerCheckpoint {
    /// Current wire-format version. Use when constructing a new
    /// outbound checkpoint so the field is set explicitly rather than
    /// relying on the serde default.
    pub fn current_version() -> u8 {
        super::PEER_CHECKPOINT_WIRE_VERSION
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BjjSignatureWire {
    pub r8x: String,
    pub r8y: String,
    pub s: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendTransitionWire {
    pub previous_root_hex: String,
    pub appended_leaf_hex: String,
    pub path: serde_json::Value,
    pub signature: BjjSignatureWire,
}

/// ADR-0044 attestation carried by each wire v4 checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtRootWire {
    pub root_hex: String,
    pub signature: BjjSignatureWire,
}

/// Stored checkpoint from a peer.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct StoredCheckpoint {
    pub id: Uuid,
    pub peer_id: Uuid,
    pub wire_version: i16,
    pub checkpoint_scope: Option<String>,
    pub shard_id: Option<String>,
    pub signer_pubkey_x: Option<String>,
    pub signer_pubkey_y: Option<String>,
    pub ledger_root: String,
    pub tree_size: i64,
    pub checkpoint_timestamp: i64,
    pub authority_pubkey_hash: String,
    pub groth16_proof: Option<serde_json::Value>,
    pub public_signals: Option<serde_json::Value>,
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

pub use crate::zk::proof::fr_to_decimal;

/// Strict canonical-JSON receive gate.
///
/// Re-canonicalises the received bytes and rejects the envelope if the
/// canonical form differs from what was actually transmitted — i.e. the
/// sender's serializer is not Olympus's canonicalizer. That includes a
/// fully conformant stock JCS library: NFC normalization of keys and string
/// values, and exact-decimal numbers, both change its output. Then
/// deserialises the canonical bytes into a `PeerCheckpoint`. Pair to
/// [`canonical_checkpoint_bytes`]: producers emit canonical, receivers
/// require canonical, full-stop. Closes the CodeRabbit "JCS on the wire"
/// finding on both sides.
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
    serde_json::from_slice(&canonical).map_err(|e| format!("parse: {e}"))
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

/// Check if a peer's BJJ pubkey matches a given authority_pubkey_hash.
pub fn peer_matches_authority_hash(peer: &super::peer::PeerNode, authority_hash: &str) -> bool {
    let Ok(x) = crate::zk::proof::parse_fr(&peer.bjj_pubkey_x) else {
        return false;
    };
    let Ok(y) = crate::zk::proof::parse_fr(&peer.bjj_pubkey_y) else {
        return false;
    };
    let pubkey = crate::zk::witness::baby_jubjub::BabyJubJubPubKey { x, y };
    let Ok(hash) = pubkey.authority_hash() else {
        return false;
    };
    fr_to_decimal(&hash) == authority_hash
}

/// Build a wire v4 envelope from the newest eligible local checkpoint.
/// Return its row ID for quorum co-signature collection.
#[allow(unused_variables)]
pub async fn build_own_checkpoint(
    pool: &PgPool,
    bjj_key: &[u8; 32],
    bjj_pubkey: &crate::zk::witness::baby_jubjub::BabyJubJubPubKey,
    proofs_dir: Option<&std::path::Path>,
) -> Result<Option<(PeerCheckpoint, Uuid)>, String> {
    let Some(row) = crate::anchoring::own_checkpoint::fetch_latest_gossipable(pool).await? else {
        return Ok(None);
    };
    // Captured before the row's other fields are moved out below. Issue
    // #1633: callers that go on to request checkpoint-quorum co-signatures
    // for this exact envelope need its row identity, not just its content —
    // `collect_and_store_checkpoint_quorum` fetches by this id rather than
    // re-querying "latest gossipable" a second time, which could by then
    // point at a different (unpushed) row.
    let checkpoint_id = row.id;

    // Preserve fail-closed behavior if the durable row is incomplete.
    let (sig_r8x, sig_r8y, sig_s) = match (row.sig_r8x, row.sig_r8y, row.sig_s) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Ok(None),
    };
    let authority_pubkey_hash = match row.authority_pubkey_hash {
        Some(h) => h,
        None => return Ok(None),
    };
    let pq_signature = row.pq_signature.ok_or("checkpoint lacks a PQ signature")?;
    pq_signature.decode()?;
    let smt_root_attestation = match (
        row.blake3_smt_root,
        row.blake3_smt_sig_r8x,
        row.blake3_smt_sig_r8y,
        row.blake3_smt_sig_s,
    ) {
        (Some(root_hex), Some(r8x), Some(r8y), Some(s)) => SmtRootWire {
            root_hex,
            signature: BjjSignatureWire { r8x, r8y, s },
        },
        _ => return Err("checkpoint lacks a complete SMT root attestation".into()),
    };
    let append_transition = match (
        row.transition_original_root,
        row.transition_leaf,
        row.transition_path,
        row.transition_sig_r8x,
        row.transition_sig_r8y,
        row.transition_sig_s,
    ) {
        (
            Some(previous_root_hex),
            Some(appended_leaf_hex),
            Some(path),
            Some(r8x),
            Some(r8y),
            Some(s),
        ) => AppendTransitionWire {
            previous_root_hex,
            appended_leaf_hex,
            path,
            signature: BjjSignatureWire { r8x, r8y, s },
        },
        _ => return Err("own checkpoint lacks a complete append-consistency witness".to_owned()),
    };
    if row.format_version != i16::from(crate::anchoring::CHECKPOINT_FORMAT_VERSION) {
        return Err(format!(
            "own checkpoint {} uses legacy format version {}; refusing ambiguous federation emission",
            row.id, row.format_version
        ));
    }
    let checkpoint_scope = row
        .checkpoint_scope
        .ok_or_else(|| "v2 own checkpoint missing checkpoint_scope".to_owned())?;
    let shard_id = row
        .shard_id
        .ok_or_else(|| "v2 own checkpoint missing shard_id".to_owned())?;

    let pq_digests = crate::anchoring::checkpoint_pq::digests(
        &shard_id,
        &row.ledger_root,
        row.tree_size,
        row.checkpoint_timestamp,
        &authority_pubkey_hash,
        &append_transition.previous_root_hex,
        &smt_root_attestation.root_hex,
    )?;
    // This is our own row: accept the operator's pin when present, otherwise the
    // key this node signs with, so a registry holding only remote authorities
    // does not block own-checkpoint emission.
    crate::anchoring::checkpoint_pq::verify_own(
        &authority_pubkey_hash,
        &pq_digests,
        &pq_signature,
    )?;

    Ok(Some((
        PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            checkpoint_scope,
            shard_id,
            ledger_root: row.ledger_root,
            tree_size: row.tree_size,
            checkpoint_timestamp: row.checkpoint_timestamp,
            authority_pubkey_hash,
            pq_signature: Some(pq_signature),
            smt_root_attestation: Some(smt_root_attestation),
            bjj_signature: Some(BjjSignatureWire {
                r8x: sig_r8x,
                r8y: sig_r8y,
                s: sig_s,
            }),
            append_transition: Some(append_transition),
        },
        checkpoint_id,
    )))
}

/// Submit a checkpoint to every configured external anchor (RFC 3161 / Rekor
/// / OTS) and persist the resulting receipts linked back to a checkpoint
/// row id. Failure on any single anchor is logged but does not abort —
/// the three are intentionally redundant.
///
/// Call this after `store_peer_checkpoint` (or after `build_own_checkpoint`
/// for the local node's own checkpoint, once it's been persisted with a
/// row id) so the receipts have a stable `checkpoint_id` to link to.
pub async fn anchor_checkpoint(
    pool: &sqlx::PgPool,
    cfg: &crate::anchoring::AnchoringConfig,
    http: &reqwest::Client,
    cp: &PeerCheckpoint,
    checkpoint_id: Option<Uuid>,
) -> (usize, usize) {
    if !cfg.any_enabled() {
        return (0, 0);
    }
    let sig = cp.bjj_signature.as_ref();
    let hash = crate::anchoring::checkpoint_anchor_hash_v2(
        &cp.checkpoint_scope,
        &cp.shard_id,
        &cp.ledger_root,
        cp.tree_size,
        cp.checkpoint_timestamp,
        &cp.authority_pubkey_hash,
        sig.map(|s| s.r8x.as_str()),
        sig.map(|s| s.r8y.as_str()),
        sig.map(|s| s.s.as_str()),
    );
    let (ok, errs) = crate::anchoring::anchor_all(pool, cfg, http, hash, checkpoint_id).await;
    for (kind, e) in &errs {
        tracing::warn!(
            "federation: anchor {} failed for checkpoint {:?}: {}",
            kind.as_str(),
            checkpoint_id,
            e
        );
    }
    (ok.len(), errs.len())
}

/// Store a checkpoint received from a peer.
///
/// Runs on the caller's connection (`&mut PgConnection`) so it can share the
/// transaction that ran equivocation detection — see
/// [`super::verify::verify_and_store`] for why detection + store must be
/// atomic under a per-peer advisory lock (audit A1-03(a)). `equivocated`
/// stamps the incoming row's `equivocation_detected` column so a row landing
/// into an already-detected conflict is itself flagged (it was inserted after
/// `check_and_flag`'s UPDATE, so the UPDATE could not have caught it).
pub async fn store_peer_checkpoint(
    conn: &mut sqlx::PgConnection,
    peer_id: Uuid,
    signer_pubkey_x: &str,
    signer_pubkey_y: &str,
    cp: &PeerCheckpoint,
    verified: bool,
    equivocated: bool,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    let sig = cp.bjj_signature.as_ref();

    sqlx::query(
        "INSERT INTO peer_checkpoints
             (id, peer_id, wire_version, checkpoint_scope, shard_id,
              signer_pubkey_x, signer_pubkey_y,
              ledger_root, tree_size, checkpoint_timestamp,
              authority_pubkey_hash, pq_signature, smt_root_attestation,
              bjj_signature_r8x, bjj_signature_r8y, bjj_signature_s,
              append_transition, verified, equivocation_detected, received_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 $14, $15, $16, $17, $18, $19, NOW())
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(peer_id)
    .bind(i16::from(cp.wire_version))
    .bind(&cp.checkpoint_scope)
    .bind(&cp.shard_id)
    .bind(signer_pubkey_x)
    .bind(signer_pubkey_y)
    .bind(&cp.ledger_root)
    .bind(cp.tree_size)
    .bind(cp.checkpoint_timestamp)
    .bind(&cp.authority_pubkey_hash)
    .bind(cp.pq_signature.as_ref().map(sqlx::types::Json))
    .bind(cp.smt_root_attestation.as_ref().map(sqlx::types::Json))
    .bind(sig.map(|s| &s.r8x))
    .bind(sig.map(|s| &s.r8y))
    .bind(sig.map(|s| &s.s))
    .bind(
        cp.append_transition
            .as_ref()
            .and_then(|transition| serde_json::to_value(transition).ok()),
    )
    .bind(verified)
    .bind(equivocated)
    .execute(&mut *conn)
    .await?;

    // A concurrent exact replay may win the unique-index race after the
    // pre-verification replay lookup. Return the durable row id, never the
    // discarded random UUID from an `ON CONFLICT DO NOTHING` insert.
    let (stored_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM peer_checkpoints
          WHERE signer_pubkey_x = $1
            AND signer_pubkey_y = $2
            AND wire_version = $3
            AND checkpoint_scope = $4
            AND shard_id = $5
            AND ledger_root = $6
            AND tree_size = $7
            AND checkpoint_timestamp = $8
          LIMIT 1",
    )
    .bind(signer_pubkey_x)
    .bind(signer_pubkey_y)
    .bind(i16::from(cp.wire_version))
    .bind(&cp.checkpoint_scope)
    .bind(&cp.shard_id)
    .bind(&cp.ledger_root)
    .bind(cp.tree_size)
    .bind(cp.checkpoint_timestamp)
    .fetch_one(&mut *conn)
    .await?;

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

    fn fixture_payload_without_version() -> serde_json::Value {
        // Deliberately omits `wire_version`; v2 must not infer one.
        serde_json::json!({
            "checkpoint_scope": "shard",
            "shard_id": "files",
            "ledger_root": "1",
            "tree_size": 1,
            "checkpoint_timestamp": 1700000000,
            "authority_pubkey_hash": "0",
            "groth16_proof": null,
            "public_signals": [],
            "bjj_signature": null,
            "append_transition": null,
        })
    }

    /// Build a valid `PeerCheckpoint` and return its canonical JSON
    /// bytes — the byte-exact form a conformant peer would emit.
    fn canonical_fixture_bytes() -> Vec<u8> {
        let cp = PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            checkpoint_scope: crate::anchoring::CHECKPOINT_SCOPE_SHARD.to_owned(),
            shard_id: "files".to_owned(),
            ledger_root: "1".to_owned(),
            tree_size: 1,
            checkpoint_timestamp: 1_700_000_000,
            authority_pubkey_hash: "0".to_owned(),
            pq_signature: None,
            smt_root_attestation: None,
            bjj_signature: None,
            append_transition: None,
        };
        canonical_checkpoint_bytes(&cp).expect("canonicalize fixture")
    }

    #[test]
    fn parse_canonical_accepts_canonical_bytes() {
        // Round-trip: emitter produces canonical bytes; receiver
        // accepts them. This is the happy path between two
        // JCS-conformant peers.
        let bytes = canonical_fixture_bytes();
        let cp = parse_canonical_checkpoint(&bytes).expect("canonical bytes must parse");
        assert_eq!(cp.ledger_root, "1");
        assert_eq!(cp.tree_size, 1);
    }

    #[test]
    fn parse_canonical_rejects_non_canonical_bytes() {
        // A peer emitting "valid JSON but not canonical" (e.g. with
        // whitespace, or keys out of canonical order) gets rejected.
        // JCS sorts object keys by UTF-16 code-unit order; this
        // hand-rolled form sorts keys differently and adds whitespace.
        let non_canonical = br#"{
  "wire_version": 2,
  "checkpoint_scope": "shard",
  "shard_id": "files",
  "ledger_root": "1",
  "tree_size": 1,
  "checkpoint_timestamp": 1700000000,
  "authority_pubkey_hash": "0",
  "public_signals": ["1"],
  "groth16_proof": {"pi_a": [], "pi_b": [], "pi_c": []},
  "bjj_signature": null
}"#;
        let err = parse_canonical_checkpoint(non_canonical)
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
        // Either the canonicalize step or the parse step fails — both
        // are acceptable since both are JCS-enforcement failures.
        assert!(
            err.contains("canonicalize") || err.contains("parse"),
            "error should indicate JCS or parse failure, got: {err}"
        );
    }

    #[test]
    fn current_version_constant_is_four() {
        // Wire version is currently 4. Any bump is intentional — this
        // test exists so the bump shows up in code review.
        assert_eq!(PeerCheckpoint::current_version(), 4);
    }

    #[test]
    fn deserialise_rejects_missing_wire_version() {
        let err = serde_json::from_value::<PeerCheckpoint>(fixture_payload_without_version())
            .expect_err("ambiguous pre-v2 envelope must not be upgraded by inference");
        assert!(err.to_string().contains("wire_version"));
    }

    #[test]
    fn explicit_wire_version_round_trips() {
        let mut payload = fixture_payload_without_version();
        payload["wire_version"] = serde_json::json!(7);
        let cp: PeerCheckpoint = serde_json::from_value(payload).unwrap();
        assert_eq!(cp.wire_version, 7);
        // Serialise → re-deserialise preserves the value.
        let json = serde_json::to_value(&cp).unwrap();
        assert_eq!(json["wire_version"], 7);
    }
}
