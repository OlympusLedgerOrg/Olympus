//! Checkpoint exchange between peers: federation wire v7.
//!
//! A wire-v7 envelope carries one format-3 checkpoint (ADR-0048 step 4): the
//! BLAKE3 snapshot root, its size and signing time, the signed prior root and
//! parser-SMT root, the append witness for the newest leaf, and the single
//! SLH-DSA-SHA2-256s signature, plus an optional consistency-proof envelope
//! (Phase 3 PR-3) and an optional witness envelope carrying the
//! checkpoint-quorum approvals collected for it (checkpoint-quorum PR-5).
//! Wire v6 is refused by name: it predates witness approvals and required
//! mode, and its closed shape plus 1 MiB caps cannot carry a full quorum
//! (16 approvals are ~955 KB of hex JSON), so approvals-on-wire is a hard
//! cutover, not an additive v6 field (decision Q3). The signer is named only by its key ID, which
//! the receiver matches against the key it pinned for the peer. The proof
//! envelope is a courtesy, not the acceptance path: the sender cannot know
//! the receiver's anchor, so acceptance pulls the proof it needs
//! (`POST /federation/consistency-proof`) when the carried one does not
//! extend its anchor. `prior_root` is deliberately absent from the proof
//! envelope — the receiver's pin supplies it.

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
     the peer must upgrade to wire v7";

/// Why a wire-v5 envelope is refused: it predates consistency-proof
/// acceptance (Phase 3 PR-3, decision D4 hard cutover). There is no
/// quarantine-compatibility path for proof-less peers.
pub const WIRE_V5_REASON: &str = "federation wire v5 predates consistency-proof \
     acceptance (Phase 3): the peer must upgrade to wire v7";

/// Why a wire-v6 envelope is refused: it predates witness approvals and
/// required mode (checkpoint-quorum PR-5, decision Q3 hard cutover).
/// There is no quarantine-compatibility path for approval-less peers:
/// a required-mode receiver cannot distinguish "no quorum yet" from
/// "peer too old to carry one", so the peer must upgrade.
pub const WIRE_V6_REASON: &str = "federation wire v6 predates witness approvals \
     and required mode (checkpoint-quorum PR-5): the peer must upgrade to wire v7";

/// Optional consistency-proof envelope carried on a wire-v7 checkpoint:
/// proof that the checkpoint's tree extends the size-`prior_size` tree.
/// Nodes are untrusted — they authenticate by folding to the receiver's
/// pinned anchor root and the signed checkpoint root — and the digest is
/// always recomputed by the receiver, never trusted as supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyWire {
    pub prior_size: u64,
    /// Ordered hex hashes: frontier cover of `[0, prior_size)` then
    /// suffix cover of `[prior_size, tree_size)`, at most `2 * SNAPSHOT_DEPTH` (64).
    pub nodes: Vec<String>,
    /// `OLY:SNAP:CONSISTENCY:V1` envelope digest, 64 lowercase hex.
    pub digest: String,
}

/// One roster member of a carried witness envelope: the member's
/// checkpoint public key and the key ID derived from it, the same
/// pairing bundle v8 approvals use. The receiver recomputes the key ID
/// from the public key; a mismatched pair makes the envelope
/// unsatisfied, never trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRosterMember {
    pub key_id_hex: String,
    pub public_key_hex: String,
}

/// Optional witness envelope carried on a wire-v7 checkpoint: the
/// checkpoint-quorum parameters and approvals the origin collected for
/// exactly this checkpoint. Carried roster and approvals are evidence,
/// never trust: a required-mode receiver checks the roster against its
/// operator-listed witness set (plus its local key and the origin),
/// any pin it holds, and re-verifies every approval before the quorum
/// can satisfy acceptance. Caps are checked before any signature work:
/// roster at most 16, approvals at most the roster size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessWire {
    /// Threshold `M` every approval binds (`2 <= M <= roster size`).
    pub threshold: u32,
    pub roster: Vec<WitnessRosterMember>,
    /// Approvals as `{key_id_hex, signature_hex}`, one attempt per
    /// roster member at verification.
    pub approvals: Vec<CheckpointPqWire>,
}

impl WitnessWire {
    /// The envelope for a stored pin and its collected approvals, as
    /// the producer carries it on gossip push and pull-latest. `None`
    /// when the pin is legacy-oversized or the stored approvals exceed
    /// the roster: evidence that cannot satisfy a receiver is not
    /// carried as if it could.
    pub fn from_pin(
        pin: &crate::quorum::checkpoint::CheckpointQuorumPinV3,
        approvals: &[olympus_crypto::checkpoint_pq::CheckpointPqSignature],
    ) -> Option<Self> {
        if pin.roster.len() > olympus_crypto::checkpoint_quorum::CHECKPOINT_QUORUM_V3_MAX_ROSTER
            || approvals.len() > pin.roster.len()
            || pin.threshold < 2
            || pin.threshold as usize > pin.roster.len()
        {
            return None;
        }
        Some(Self {
            threshold: pin.threshold,
            roster: pin
                .roster
                .iter()
                .map(|key| WitnessRosterMember {
                    key_id_hex: hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(
                        key,
                    )),
                    public_key_hex: hex::encode(key),
                })
                .collect(),
            approvals: approvals
                .iter()
                .map(|a| CheckpointPqWire {
                    key_id_hex: hex::encode(a.key_id),
                    signature_hex: hex::encode(&a.signature),
                })
                .collect(),
        })
    }

    /// Decode and cap-check the envelope before any signature work:
    /// `2 <= M <= R <= 16`, approvals `K <= R`, distinct roster
    /// members, every roster key ID recomputed from its public key,
    /// every approval well-formed. An `Err` means the envelope cannot
    /// satisfy required mode — the checkpoint quarantines pending
    /// witness; it is never equivocation and never auto-block.
    pub fn decode(
        &self,
    ) -> Result<
        (
            Vec<olympus_crypto::checkpoint_quorum::CheckpointPqPublicKey>,
            Vec<olympus_crypto::checkpoint_pq::CheckpointPqSignature>,
        ),
        String,
    > {
        use olympus_crypto::checkpoint_quorum::CHECKPOINT_QUORUM_V3_MAX_ROSTER;
        if self.roster.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
            return Err(format!(
                "witness roster has {} members, over the maximum of {}",
                self.roster.len(),
                CHECKPOINT_QUORUM_V3_MAX_ROSTER
            ));
        }
        if self.approvals.len() > self.roster.len() {
            return Err(format!(
                "witness envelope presents {} approvals for a roster of {}",
                self.approvals.len(),
                self.roster.len()
            ));
        }
        if self.threshold < 2 || self.threshold as usize > self.roster.len() {
            return Err(format!(
                "witness threshold {} is outside 2..={}",
                self.threshold,
                self.roster.len()
            ));
        }
        let mut roster = Vec::with_capacity(self.roster.len());
        for member in &self.roster {
            let key = crate::anchoring::checkpoint_pq::decode_hex::<64>(
                &member.public_key_hex,
                "witness roster public key",
            )?;
            if hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key))
                != member.key_id_hex
            {
                return Err("witness roster key ID does not match its public key".to_owned());
            }
            if roster.contains(&key) {
                return Err("witness roster has a duplicate member".to_owned());
            }
            roster.push(key);
        }
        let approvals = self
            .approvals
            .iter()
            .map(|a| a.decode())
            .collect::<Result<Vec<_>, _>>()?;
        Ok((roster, approvals))
    }
}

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
    /// Optional carried consistency proof (see [`ConsistencyWire`]).
    /// Absent on envelopes this node emits today: push announces, pull
    /// anchors — the receiver fetches the proof for its own anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<ConsistencyWire>,
    /// Optional carried witness envelope (see [`WitnessWire`]). The
    /// producer attaches its stored pin and approvals on gossip push
    /// and pull-latest; absence means no quorum evidence travels with
    /// this envelope, which required mode treats as unsatisfied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<WitnessWire>,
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
            consistency: None,
            witness: None,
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

/// Stored checkpoint from a peer. Wire-v5/v6 rows name the signer in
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
    /// Phase 3 acceptance state (migration 0073). Only
    /// `anchored_accepted` rows anchor, cosign, or serve as latest.
    pub acceptance_status: String,
    pub anchor_size: Option<i64>,
    pub anchor_root: Option<String>,
    /// Carried witness envelope as stored (wire v7), for pending-witness
    /// promotion. Evidence only; re-verified at promotion. Always `None`
    /// in [`list_peer_checkpoints`], which reports only
    /// `witness_approvals`: a full envelope is up to 16 SLH-DSA
    /// signatures, too large to repeat across a list page.
    pub witness_envelope: Option<serde_json::Value>,
    /// Number of approvals in the stored envelope, unverified; set only
    /// by [`list_peer_checkpoints`].
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_approvals: Option<i32>,
    #[serde(with = "crate::time_compat::serde_naive")]
    pub received_at: time::PrimitiveDateTime,
}

// The list projection: every stored column except the witness envelope,
// which is replaced by its approval count. Spliced in with `concat!` so
// each query stays a `&'static str` (sqlx 0.9 `SqlSafeStr`).
macro_rules! list_checkpoint_columns {
    () => {
        "id, peer_id, wire_version, checkpoint_scope, shard_id, \
         signer_key_id_hex, signer_pubkey_x, signer_pubkey_y, ledger_root, prior_root, \
         blake3_smt_root, tree_size, checkpoint_timestamp, authority_pubkey_hash, \
         bjj_signature_r8x, bjj_signature_r8y, bjj_signature_s, append_transition, pq_signature, \
         smt_root_attestation, verified, equivocation_detected, acceptance_status, anchor_size, \
         anchor_root, NULL::jsonb AS witness_envelope, \
         CASE WHEN jsonb_typeof(witness_envelope -> 'approvals') = 'array' \
              THEN jsonb_array_length(witness_envelope -> 'approvals') END AS witness_approvals, \
         received_at"
    };
}

/// Strict canonical-JSON receive gate.
///
/// Re-canonicalises the received bytes and rejects the envelope if the
/// canonical form differs from what was actually transmitted — i.e. the
/// sender's serializer is not Olympus's canonicalizer. That includes a
/// fully conformant stock JCS library: NFC normalization of keys and string
/// values, and exact-decimal numbers, both change its output. Then checks
/// the wire version before parsing the shape, so a wire-v4/v5/v6 envelope is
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
        Some(6) => return Err(format!("{WIRE_V6_REASON} (got wire_version 6)")),
        Some(5) => return Err(format!("{WIRE_V5_REASON} (got wire_version 5)")),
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

/// Build the wire-v7 envelope for the newest local format-3 checkpoint.
///
/// The row is verified again (append path, signature under the operator's pin
/// or this node's own key, anchor hash) before it is offered, so a damaged row
/// is never gossiped. `Ok(None)` means there is no checkpoint yet.
/// Attach the stored witness envelope (pin + collected approvals) to
/// an own checkpoint envelope, when one is available and quorum is
/// not off for the shard. A load failure carries no envelope rather
/// than blocking emission: the checkpoint itself is verified, and a
/// required-mode receiver quarantines pending witness until a later
/// push or pull carries satisfying approvals.
async fn attach_witness_envelope(pool: &PgPool, cp: &mut PeerCheckpoint, checkpoint_id: Uuid) {
    let mode = match crate::api::shards::resolved_checkpoint_quorum_config(pool, &cp.shard_id).await
    {
        Ok((mode, _)) => mode,
        Err(e) => {
            tracing::warn!(checkpoint = %checkpoint_id, shard = %cp.shard_id, "federation: quorum mode lookup failed, carrying no envelope: {e}");
            return;
        }
    };
    if mode == crate::quorum::checkpoint::CheckpointQuorumMode::Off {
        return;
    }
    let pin = match crate::quorum::checkpoint::load_checkpoint_quorum_pin_v3(pool, checkpoint_id)
        .await
    {
        Ok(Some(pin)) => pin,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(checkpoint = %checkpoint_id, "federation: witness pin load failed, carrying no envelope: {e}");
            return;
        }
    };
    match crate::quorum::checkpoint::load_checkpoint_quorum_approvals_v3(pool, checkpoint_id).await
    {
        Ok(approvals) => cp.witness = WitnessWire::from_pin(&pin, &approvals),
        Err(e) => {
            tracing::warn!(checkpoint = %checkpoint_id, "federation: witness approvals load failed, carrying no envelope: {e}");
        }
    }
}

pub async fn build_own_checkpoint(pool: &PgPool) -> Result<Option<(PeerCheckpoint, Uuid)>, String> {
    let Some(row) = crate::anchoring::own_checkpoint::fetch_latest_gossipable(pool).await? else {
        return Ok(None);
    };
    row.verify_own()?;
    let mut cp = PeerCheckpoint::from_own(&row)?;
    attach_witness_envelope(pool, &mut cp, row.id).await;
    Ok(Some((cp, row.id)))
}

/// The wire-v7 envelope for this node's newest checkpoint of one shard
/// (Phase 3 PR-4 per-shard gossip: one shard's checkpoint must not
/// starve another's announcement behind a single latest-by-timestamp
/// selection). Verified before emission, like [`build_own_checkpoint`].
pub async fn build_own_checkpoint_for_shard(
    pool: &PgPool,
    shard_id: &str,
) -> Result<Option<(PeerCheckpoint, Uuid)>, String> {
    let Some(row) = crate::anchoring::own_checkpoint::latest_for_shard(
        pool,
        crate::anchoring::CHECKPOINT_SCOPE_SHARD,
        shard_id,
    )
    .await?
    else {
        return Ok(None);
    };
    row.verify_own()?;
    let mut cp = PeerCheckpoint::from_own(&row)?;
    attach_witness_envelope(pool, &mut cp, row.id).await;
    Ok(Some((cp, row.id)))
}

/// One verified envelope per shard this node checkpoints, newest per
/// shard, bounded so a many-shard node cannot turn one gossip round
/// into an unbounded push fan-out. A shard whose row no longer
/// verifies is skipped with a warning, never emitted and never
/// blocking the other shards.
pub async fn build_own_checkpoints_per_shard(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<(PeerCheckpoint, Uuid)>, String> {
    let shards: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT shard_id FROM own_checkpoints
          WHERE format_version = 3 AND checkpoint_scope = 'shard'
            AND shard_id IS NOT NULL
          ORDER BY shard_id
          LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query checkpoint shards: {e}"))?;
    let mut out = Vec::new();
    for (shard_id,) in shards {
        match build_own_checkpoint_for_shard(pool, &shard_id).await {
            Ok(Some(cp)) => out.push(cp),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    shard = %shard_id,
                    "federation: skipping own checkpoint emission for shard: {e}"
                );
            }
        }
    }
    Ok(out)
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
#[allow(clippy::too_many_arguments)]
pub async fn store_peer_checkpoint(
    conn: &mut sqlx::PgConnection,
    peer_id: Uuid,
    cp: &PeerCheckpoint,
    verified: bool,
    equivocated: bool,
    acceptance_status: &str,
    anchor_size: Option<i64>,
    anchor_root: Option<&str>,
) -> Result<Uuid, String> {
    let id = Uuid::new_v4();
    let (tree_size, timestamp) = cp.db_size_and_time()?;
    let append_transition = serde_json::json!({
        "appended_leaf_hex": cp.appended_leaf_hex,
        "path": cp.append_path,
    });
    // Store the carried witness envelope only when it passes the
    // pre-verify caps, so stored evidence is bounded by the roster
    // cap; an over-cap or malformed envelope is dropped, and required
    // mode simply stays unsatisfied. Re-verified at promotion.
    let witness_envelope = cp
        .witness
        .as_ref()
        .filter(|w| w.decode().is_ok())
        .and_then(|w| serde_json::to_value(w).ok());

    sqlx::query(
        "INSERT INTO peer_checkpoints
             (id, peer_id, wire_version, checkpoint_scope, shard_id,
              signer_key_id_hex, ledger_root, prior_root, blake3_smt_root,
              tree_size, checkpoint_timestamp, pq_signature,
              append_transition, verified, equivocation_detected,
              acceptance_status, anchor_size, anchor_root, witness_envelope,
              received_at)
         VALUES ($1, $2, $3, 'shard', $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 $13, $14, $15, $16, $17, $18, NOW())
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
    .bind(acceptance_status)
    .bind(anchor_size)
    .bind(anchor_root)
    .bind(witness_envelope)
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
          WHERE wire_version = 7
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
        sqlx::query_as::<_, StoredCheckpoint>(concat!(
            "SELECT ",
            list_checkpoint_columns!(),
            " FROM peer_checkpoints WHERE peer_id = $1 \
              ORDER BY received_at DESC LIMIT $2"
        ))
        .bind(pid)
        .bind(limit)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query_as::<_, StoredCheckpoint>(concat!(
            "SELECT ",
            list_checkpoint_columns!(),
            " FROM peer_checkpoints ORDER BY received_at DESC LIMIT $1"
        ))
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
            consistency: None,
            witness: None,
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
    fn current_version_constant_is_seven() {
        // Wire version is currently 7 (checkpoint-quorum PR-5 hard
        // cutover). Any bump is intentional — this test exists so the
        // bump shows up in code review.
        assert_eq!(PeerCheckpoint::current_version(), 7);
    }

    #[test]
    fn wire_v6_envelope_is_refused_by_name() {
        // A wire-v6 envelope predates witness approvals and required
        // mode; hard cutover (Q3) refuses it by name, never
        // quarantines it as approval-less.
        let mut v6 = canonical_fixture_value();
        v6["wire_version"] = serde_json::json!(6);
        let err = parse_canonical_checkpoint(&canonical(&v6)).unwrap_err();
        assert!(err.starts_with(WIRE_V6_REASON), "got: {err}");
        assert!(err.ends_with("(got wire_version 6)"), "got: {err}");
    }

    #[test]
    fn wire_v5_envelope_is_refused_by_name() {
        // A wire-v5 envelope predates consistency-proof acceptance;
        // hard cutover (D4) refuses it by name, never quarantines it.
        let mut v5 = canonical_fixture_value();
        v5["wire_version"] = serde_json::json!(5);
        let err = parse_canonical_checkpoint(&canonical(&v5)).unwrap_err();
        assert!(err.starts_with(WIRE_V5_REASON), "got: {err}");
        assert!(err.ends_with("(got wire_version 5)"), "got: {err}");
    }

    #[test]
    fn carried_consistency_envelope_round_trips() {
        let mut cp = fixture();
        cp.consistency = Some(ConsistencyWire {
            prior_size: 1,
            nodes: vec!["aa".repeat(32), "bb".repeat(32)],
            digest: "cc".repeat(32),
        });
        let bytes = canonical_checkpoint_bytes(&cp).expect("canonicalize");
        assert_eq!(parse_canonical_checkpoint(&bytes).unwrap(), cp);
        // Unknown fields inside the proof envelope are refused too.
        let mut value = serde_json::to_value(&cp).unwrap();
        value["consistency"]["prior_root"] = serde_json::json!("dd".repeat(32));
        let err = parse_canonical_checkpoint(&canonical(&value)).unwrap_err();
        assert!(err.contains("unknown field `prior_root`"), "got: {err}");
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
        future["wire_version"] = serde_json::json!(8);
        let err = parse_canonical_checkpoint(&canonical(&future)).unwrap_err();
        assert_eq!(err, "checkpoint wire_version 8 not supported (expected 7)");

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

    fn witness_member(seed: u8) -> WitnessRosterMember {
        let key = [seed; 64];
        WitnessRosterMember {
            key_id_hex: hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key)),
            public_key_hex: hex::encode(key),
        }
    }

    #[test]
    fn carried_witness_envelope_round_trips_and_caps_pre_verify() {
        let mut cp = fixture();
        cp.witness = Some(WitnessWire {
            threshold: 2,
            roster: vec![witness_member(1), witness_member(2)],
            approvals: vec![],
        });
        let bytes = canonical_checkpoint_bytes(&cp).expect("canonicalize");
        assert_eq!(parse_canonical_checkpoint(&bytes).unwrap(), cp);
        assert!(cp.witness.as_ref().unwrap().decode().is_ok());
        // Unknown fields inside the witness envelope are refused too.
        let mut value = serde_json::to_value(&cp).unwrap();
        value["witness"]["witness_status"] = serde_json::json!("satisfied");
        let err = parse_canonical_checkpoint(&canonical(&value)).unwrap_err();
        assert!(err.contains("unknown field `witness_status`"), "got: {err}");

        // Roster over the cap: refused before any signature work.
        let oversized = WitnessWire {
            threshold: 2,
            roster: (0..17).map(witness_member).collect(),
            approvals: vec![],
        };
        assert!(oversized.decode().unwrap_err().contains("over the maximum"));
        // More approvals than roster members (K > R): refused pre-verify.
        let too_many = WitnessWire {
            threshold: 2,
            roster: vec![witness_member(1), witness_member(2)],
            approvals: vec![
                CheckpointPqWire {
                    key_id_hex: "11".repeat(32),
                    signature_hex: "22".repeat(29792),
                };
                3
            ],
        };
        assert!(too_many.decode().unwrap_err().contains("3 approvals"));
        // Threshold outside 2..=R, duplicate member, and a roster key
        // ID that does not recompute from its public key all fail.
        let bad_threshold = WitnessWire {
            threshold: 3,
            roster: vec![witness_member(1), witness_member(2)],
            approvals: vec![],
        };
        assert!(bad_threshold
            .decode()
            .unwrap_err()
            .contains("witness threshold 3 is outside 2..=2"));
        let duplicate = WitnessWire {
            threshold: 2,
            roster: vec![witness_member(1), witness_member(1)],
            approvals: vec![],
        };
        assert!(duplicate.decode().unwrap_err().contains("duplicate"));
        let mut mismatched = witness_member(1);
        mismatched.key_id_hex = "00".repeat(32);
        let grafted = WitnessWire {
            threshold: 2,
            roster: vec![mismatched, witness_member(2)],
            approvals: vec![],
        };
        assert!(grafted.decode().unwrap_err().contains("does not match"));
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
