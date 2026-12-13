// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Verify-then-store pipeline for inbound peer checkpoints (wire v6).
//!
//! A checkpoint is verified completely (append witness and SLH-DSA
//! signature under the key pinned for the peer) before replay handling,
//! durable storage or equivocation detection. Signature verification is
//! necessary but not sufficient for acceptance (Phase 3 PR-3): a
//! checkpoint is `anchored_accepted` only if it extends the operator's
//! pinned anchor for `(signer, shard)` under a verifying consistency
//! proof — or the contiguous append witness, the `m = n-1` case of the
//! same check. Everything else is stored quarantined and labelled, or
//! proven equivocation. Only anchored rows anchor, cosign, or serve as
//! latest. Acceptance orders by tree size against the anchor;
//! `signed_at` is a claimed time that labels, never orders (Slice 3 H2
//! split). Fresh arrival additionally refuses a future-dated
//! `signed_at` beyond clock skew; an old checkpoint gossiping late is
//! historical and judged by proof against the anchor, not by age. The
//! peer key is pinned at registration with no validity window, so
//! window-covers-now has no surface here — pin removal (peer removal)
//! is the compromise rule.

use sqlx::PgPool;
use uuid::Uuid;

use super::checkpoint::{self, PeerCheckpoint};
use super::equivocation;
use super::peer::PeerNode;
use super::FederationConfig;
use crate::anchoring::anchor_store::{self, CheckpointAnchor};
use olympus_crypto::signature_envelope::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN;
use olympus_crypto::snapshot_tree::{empty_hashes, verify_consistency, Hash32, SNAPSHOT_DEPTH};

/// Outcome of [`verify_and_store`]. Caller can use these fields for
/// metrics / response bodies; the function itself is fail-closed and
/// will Err out on any signature failure before storing. A quarantined
/// outcome is a successful store, not an acceptance.
#[derive(Debug)]
pub struct VerifyOutcome {
    pub checkpoint_id: Uuid,
    /// Always `true` on success: the SLH-DSA signature verified under
    /// the key pinned for the peer.
    pub signature_verified: bool,
    /// True when acceptance was earned by proof: a verifying
    /// consistency proof from the anchor, the contiguous append
    /// witness, or a historical match below the anchor.
    pub proof_verified: bool,
    /// Derived evidence flag: proven equivocation or suspicious
    /// quarantine. Pending-proof and unanchored rows are not flagged —
    /// waiting for a proof or a pin is not wrongdoing.
    pub equivocation_detected: bool,
    /// `true` only for equivocation proven under the pinned key: a
    /// signature-verified same-size/same-timestamp conflict, or a
    /// signed root conflicting with the anchor at the anchor size. A
    /// bad or missing consistency proof is never proven.
    pub equivocation_proven: bool,
    /// Whether the auto-block actually fired. Always implies
    /// `signature_verified && equivocation_proven &&
    /// config.auto_block_equivocators` (default-on, decision D3).
    pub auto_blocked: bool,
    /// An already-verified statement reused its stored row. A replay
    /// may still promote a quarantined row when it now carries (or the
    /// anchor now allows) a verifying proof.
    pub replayed: bool,
    /// Phase 3 acceptance state of the stored row.
    pub acceptance_status: String,
    /// The anchor after this arrival (size/root), if one exists. A
    /// verdict names its anchor or it is unanchored.
    pub anchor_size: Option<i64>,
    pub anchor_root: Option<String>,
    /// A proven equivocation implicates the anchor checkpoint itself:
    /// no promotion or cosigning until the operator re-pins.
    pub anchor_frozen: bool,
}

/// Clock-skew allowance for a peer checkpoint's claimed `signed_at`
/// (Slice 3 H2), matching the credential fresh-acceptance skew.
const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// The checkpoint SLH-DSA public key pinned for `peer` at registration.
fn pinned_key(peer: &PeerNode) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let key_hex = peer.pq_public_key_hex.as_deref().ok_or(
        "peer has no checkpoint SLH-DSA key pinned (registered before federation wire v5)",
    )?;
    crate::anchoring::checkpoint_pq::decode_hex(key_hex, "pinned peer checkpoint PQ key")
}

/// Verify a wire-v6 checkpoint from `peer`: the envelope's version, shard
/// and encodings, that its signer is the key pinned for the peer, then
/// the append witness and the SLH-DSA signature
/// (`olympus_crypto::checkpoint_v6`). The carried consistency envelope,
/// if any, is shape-checked here; whether it extends this node's anchor
/// is acceptance, decided in [`verify_and_store`].
fn verify_checkpoint(peer: &PeerNode, cp: &PeerCheckpoint) -> Result<(), String> {
    // Wire-version gate (audit L-F1). `parse_canonical_checkpoint` already
    // refuses other versions; this keeps the guarantee for any caller that
    // built the struct some other way.
    let expected = super::PEER_CHECKPOINT_WIRE_VERSION;
    if cp.wire_version != expected {
        return Err(format!(
            "checkpoint wire_version {} not supported (expected {expected})",
            cp.wire_version
        ));
    }
    if !crate::api::ingest::sanitize_shard(&cp.shard_id) {
        return Err("checkpoint shard_id is invalid".to_owned());
    }
    cp.db_size_and_time()?;
    // Slice 3 H2 fresh-arrival gate: claimed signing time may be
    // unanchored, it may not be from the future. Checked before the
    // signature so the refusal names the reason.
    let now_unix = chrono::Utc::now().timestamp();
    if cp.signed_at_unix > (now_unix + MAX_FUTURE_SKEW_SECS).max(0) as u64 {
        return Err(format!(
            "checkpoint signed_at_unix {} is in the future (now {now_unix}, \
             allowed skew {MAX_FUTURE_SKEW_SECS}s); fresh acceptance refused",
            cp.signed_at_unix
        ));
    }
    if let Some(proof) = &cp.consistency {
        if proof.prior_size > cp.tree_size {
            return Err("consistency prior_size exceeds tree_size".to_owned());
        }
        if proof.nodes.len() > 2 * SNAPSHOT_DEPTH {
            return Err(format!(
                "consistency proof carries more than {} nodes",
                2 * SNAPSHOT_DEPTH
            ));
        }
        decode_hash(&proof.digest, "consistency digest")?;
        for node in &proof.nodes {
            decode_hash(node, "consistency node")?;
        }
    }
    let key = pinned_key(peer)?;
    let checkpoint = cp.checkpoint()?;
    let (leaf, siblings, bits) = cp.append_witness()?;
    let signature = cp.pq_signature.decode()?;
    // Name the identity mismatch before spending a signature verification on
    // it. `verify_checkpoint` checks the same binding (`key_id_mismatch`).
    if peer.pq_key_id_hex.as_deref() != Some(cp.pq_signature.key_id_hex.as_str()) {
        return Err("checkpoint key ID does not match the key pinned for this peer".to_owned());
    }
    olympus_crypto::checkpoint_v6::verify_checkpoint(
        &checkpoint,
        &leaf,
        &siblings,
        &bits,
        &key,
        &signature,
    )
    .map_err(|e| format!("checkpoint rejected: {e} ({})", e.code()))
}

fn decode_hash(s: &str, what: &str) -> Result<Hash32, String> {
    crate::anchoring::checkpoint_pq::decode_hex(s, what)
}

/// Phase 3 acceptance states (migration 0073 CHECK constraint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acceptance {
    AnchoredAccepted,
    QuarantinedUnanchored,
    QuarantinedPendingProof,
    QuarantinedSuspicious,
    HistoricalVerified,
    ProvenEquivocation,
}

impl Acceptance {
    fn as_str(self) -> &'static str {
        match self {
            Self::AnchoredAccepted => "anchored_accepted",
            Self::QuarantinedUnanchored => "quarantined_unanchored",
            Self::QuarantinedPendingProof => "quarantined_pending_proof",
            Self::QuarantinedSuspicious => "quarantined_suspicious",
            Self::HistoricalVerified => "historical_verified",
            Self::ProvenEquivocation => "proven_equivocation",
        }
    }

    /// The derived `equivocation_detected` evidence flag.
    fn flagged(self) -> bool {
        matches!(self, Self::ProvenEquivocation | Self::QuarantinedSuspicious)
    }
}

/// Classify a signature-verified arrival against the anchor. Pure: the
/// caller supplies the conflict, proof and historical-match facts it
/// established under the advisory lock.
///
/// Invalid proof is not equivocation: a size jump without a verifying
/// proof quarantines pending proof (the receiver pulls the proof, or a
/// re-push carries it), and a below-anchor arrival without a historical
/// match quarantines suspicious. Neither auto-blocks. Proven is only a
/// signed conflict: same size/timestamp against a stored statement, or
/// a signed root differing from the anchor at the anchor size.
#[allow(clippy::too_many_arguments)]
fn classify_acceptance(
    tree_size: i64,
    root_hex: &str,
    prior_root_hex: &str,
    anchor: Option<&(i64, String)>,
    conflict: bool,
    proof_verified: bool,
    historical_match: bool,
    anchor_frozen: bool,
) -> Acceptance {
    if conflict {
        return Acceptance::ProvenEquivocation;
    }
    let Some((anchor_size, anchor_root)) = anchor else {
        return Acceptance::QuarantinedUnanchored;
    };
    if tree_size == *anchor_size {
        return if root_hex == anchor_root {
            Acceptance::AnchoredAccepted
        } else {
            Acceptance::ProvenEquivocation
        };
    }
    if anchor_frozen {
        // The anchor itself is implicated: nothing promotes past it
        // until the operator re-pins. Quarantine, never guess a branch.
        return if tree_size > *anchor_size {
            Acceptance::QuarantinedPendingProof
        } else {
            Acceptance::QuarantinedSuspicious
        };
    }
    if tree_size > *anchor_size {
        let contiguous = tree_size == anchor_size + 1 && prior_root_hex == anchor_root;
        if proof_verified || contiguous {
            Acceptance::AnchoredAccepted
        } else {
            Acceptance::QuarantinedPendingProof
        }
    } else if historical_match {
        Acceptance::HistoricalVerified
    } else {
        Acceptance::QuarantinedSuspicious
    }
}

/// Does the carried consistency envelope prove extension from `anchor`
/// to this checkpoint? Every digest input is authenticated elsewhere:
/// shard/size/root from the signed checkpoint, prior size/root from
/// the operator's anchor record; nodes are untrusted and fold or fail.
fn carried_proof_verifies(cp: &PeerCheckpoint, anchor: &CheckpointAnchor) -> bool {
    let Some(proof) = &cp.consistency else {
        return false;
    };
    if proof.prior_size != anchor.anchor_size as u64 {
        return false;
    }
    let Ok(prior_root) = decode_hash(&anchor.anchor_root, "anchor root") else {
        return false;
    };
    let Ok(root) = decode_hash(&cp.snapshot_root_hex, "snapshot root") else {
        return false;
    };
    let Ok(digest) = decode_hash(&proof.digest, "consistency digest") else {
        return false;
    };
    let nodes: Result<Vec<Hash32>, String> = proof
        .nodes
        .iter()
        .map(|n| decode_hash(n, "consistency node"))
        .collect();
    let Ok(nodes) = nodes else {
        return false;
    };
    verify_consistency(
        &cp.shard_id,
        proof.prior_size,
        &prior_root,
        cp.tree_size,
        &root,
        &nodes,
        &digest,
    )
    .is_ok()
}

/// The accepted anchor for `(key_id, shard)`: the operator's anchor
/// record if one exists, else the newest anchored-accepted row.
/// Quarantined and flagged rows are evidence, never an anchor —
/// otherwise a fork branch could become the chain head future
/// checkpoints must extend.
pub async fn latest_accepted_anchor(
    conn: &mut sqlx::PgConnection,
    key_id: &str,
    shard_id: &str,
) -> Result<Option<(i64, String)>, String> {
    if let Some(anchor) = anchor_store::get_anchor_tx(conn, key_id, shard_id).await? {
        return Ok(Some((anchor.anchor_size, anchor.anchor_root)));
    }
    sqlx::query_as(
        "SELECT tree_size, ledger_root
           FROM peer_checkpoints
          WHERE wire_version IN (5, 6)
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND verified = TRUE
            AND acceptance_status = 'anchored_accepted'
          ORDER BY tree_size DESC
          LIMIT 1",
    )
    .bind(key_id)
    .bind(shard_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("latest-checkpoint lookup: {e}"))
}

/// A proven equivocation implicates the anchor checkpoint itself: a
/// proven row exists at the anchor size. The anchor freezes — no
/// promotion, no cosigning — until an explicit operator re-pin.
/// Choosing a fork branch by algorithm is what the anchor prevents.
async fn anchor_is_frozen(
    conn: &mut sqlx::PgConnection,
    key_id: &str,
    shard_id: &str,
    anchor: &CheckpointAnchor,
) -> Result<bool, String> {
    let (frozen,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM peer_checkpoints
              WHERE wire_version IN (5, 6)
                AND signer_key_id_hex = $1
                AND shard_id = $2
                AND verified = TRUE
                AND tree_size = $3
                AND acceptance_status = 'proven_equivocation'
         )",
    )
    .bind(key_id)
    .bind(shard_id)
    .bind(anchor.anchor_size)
    .fetch_one(conn)
    .await
    .map_err(|e| format!("anchor freeze lookup: {e}"))?;
    Ok(frozen)
}

/// Persist the peer frontier implied by an anchored acceptance, in the
/// acceptance transaction (Phase 3 PR-4). Two derivations, both
/// fold-verified again at store time against the signed root, so wire
/// data is never trusted as stored evidence:
///
/// - proof-carried acceptance: derive `frontier(tree_size)` from the
///   verifying proof nodes;
/// - contiguous append / anchor restatement: extend (or copy) the
///   stored frontier of the anchored row at the anchor size, when one
///   exists. A pin without a stored frontier (operator-pinned root, no
///   row) simply leaves this checkpoint frontier-less until a later
///   proof-carried acceptance derives one — absence is stated, never
///   fabricated.
async fn persist_peer_frontier_tx(
    conn: &mut sqlx::PgConnection,
    checkpoint_id: Uuid,
    cp: &PeerCheckpoint,
    anchor: &CheckpointAnchor,
    proof_verified: bool,
) -> Result<(), String> {
    let (tree_size, _) = cp.db_size_and_time()?;
    // An empty proof (prior_size == tree_size, anchor restatement)
    // carries no nodes to derive from; it falls through to the copy
    // path below.
    if proof_verified {
        if let Some(proof) = cp
            .consistency
            .as_ref()
            .filter(|p| p.prior_size < cp.tree_size)
        {
            let nodes: Result<Vec<Hash32>, String> = proof
                .nodes
                .iter()
                .map(|n| decode_hash(n, "consistency node"))
                .collect();
            let frontier =
                anchor_store::frontier_from_proof(proof.prior_size, cp.tree_size, &nodes?)?;
            return anchor_store::store_frontier_tx(
                conn,
                "peer",
                checkpoint_id,
                &cp.shard_id,
                tree_size,
                &cp.snapshot_root_hex,
                &frontier,
            )
            .await;
        }
    }
    // Contiguous append or restatement: start from the anchored row's
    // stored frontier at the anchor size, if there is one.
    let prior_row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM peer_checkpoints
          WHERE wire_version = 6
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND verified = TRUE
            AND acceptance_status = 'anchored_accepted'
            AND tree_size = $3
            AND ledger_root = $4
            AND id <> $5
          ORDER BY received_at
          LIMIT 1",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .bind(anchor.anchor_size)
    .bind(&anchor.anchor_root)
    .bind(checkpoint_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| format!("anchored frontier row lookup: {e}"))?;
    let Some((prior_id,)) = prior_row else {
        return Ok(());
    };
    let Some((shard_id, size, frontier)) =
        anchor_store::get_frontier_tx(conn, "peer", prior_id).await?
    else {
        return Ok(());
    };
    if shard_id != cp.shard_id || size != anchor.anchor_size {
        return Ok(());
    }
    let derived = if tree_size == anchor.anchor_size {
        frontier
    } else if tree_size == anchor.anchor_size + 1 && cp.prior_root_hex == anchor.anchor_root {
        let mut nodes = frontier;
        nodes.push(decode_hash(&cp.appended_leaf_hex, "appended leaf")?);
        anchor_store::frontier_from_proof(anchor.anchor_size as u64, cp.tree_size, &nodes)?
    } else {
        return Ok(());
    };
    anchor_store::store_frontier_tx(
        conn,
        "peer",
        checkpoint_id,
        &cp.shard_id,
        tree_size,
        &cp.snapshot_root_hex,
        &derived,
    )
    .await
}

/// One quarantined-pending-proof row the gossip retry loop may fetch a
/// proof for: fetchable only against a pinned anchor it is ahead of.
#[derive(Debug, Clone)]
pub struct PendingProofRow {
    pub checkpoint_id: Uuid,
    pub signer_key_id_hex: String,
    pub shard_id: String,
    pub tree_size: i64,
    pub anchor_size: i64,
    /// The peer row that delivered it; gossip tries the signer first.
    pub peer_id: Uuid,
}

/// Quarantined-pending-proof rows with a pinned anchor behind them,
/// ordered per (signer, shard) by size so the retry loop tracks each
/// anchor independently — one shard's quarantine cannot starve
/// another's promotion (Phase 3 PR-4). Bounded by `limit`.
pub async fn quarantined_pending_proof(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<PendingProofRow>, String> {
    let rows: Vec<(Uuid, String, String, i64, i64, Uuid)> = sqlx::query_as(
        "SELECT c.id, c.signer_key_id_hex, c.shard_id, c.tree_size,
                a.anchor_size, c.peer_id
           FROM peer_checkpoints c
           JOIN checkpoint_anchors a
             ON a.signer_key_id_hex = c.signer_key_id_hex
            AND a.shard_id = c.shard_id
          WHERE c.wire_version = 6
            AND c.verified = TRUE
            AND c.acceptance_status = 'quarantined_pending_proof'
            AND c.tree_size > a.anchor_size
          ORDER BY c.signer_key_id_hex, c.shard_id, c.tree_size, c.received_at
          LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("quarantined pending-proof lookup: {e}"))?;
    Ok(rows
        .into_iter()
        .map(
            |(checkpoint_id, signer_key_id_hex, shard_id, tree_size, anchor_size, peer_id)| {
                PendingProofRow {
                    checkpoint_id,
                    signer_key_id_hex,
                    shard_id,
                    tree_size,
                    anchor_size,
                    peer_id,
                }
            },
        )
        .collect())
}

/// Promote one quarantined-pending-proof row with a proof fetched by
/// gossip (Phase 3 PR-4 retry). The row's signature was verified when
/// it was stored; this re-checks everything acceptance depends on
/// under the per-(signer, shard) advisory lock: still quarantined, a
/// pinned anchor behind it, anchor not frozen, no conflicting signed
/// statement, and the fetched nodes fold from the anchor root to the
/// row's signed root with the digest recomputed. An invalid or
/// withholding proof changes nothing — the row stays quarantined,
/// never equivocation, never auto-block. On promotion the peer
/// frontier is derived and persisted in the same transaction, the
/// anchor advances, and the contiguous promotion loop runs.
pub async fn promote_with_fetched_proof(
    pool: &PgPool,
    checkpoint_id: Uuid,
    proof: &super::checkpoint::ConsistencyWire,
) -> Result<String, String> {
    // Resolve the lock identity first; the row is re-read under lock.
    let identity: Option<(String, String)> = sqlx::query_as(
        "SELECT signer_key_id_hex, shard_id FROM peer_checkpoints
          WHERE id = $1 AND wire_version = 6 AND verified = TRUE",
    )
    .bind(checkpoint_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("pending-proof row lookup: {e}"))?;
    let Some((key_id, shard_id)) = identity else {
        return Ok("not_found".to_owned());
    };
    let mut tx = pool.begin().await.map_err(|e| format!("begin tx: {e}"))?;
    let lock_identity = format!("checkpoint-signer-v6:{key_id}:{shard_id}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("advisory lock: {e}"))?;
    let row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT acceptance_status, tree_size, ledger_root
           FROM peer_checkpoints WHERE id = $1 FOR UPDATE",
    )
    .bind(checkpoint_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("pending-proof row re-read: {e}"))?;
    let Some((status, tree_size, root_hex)) = row else {
        return Ok("not_found".to_owned());
    };
    if status != "quarantined_pending_proof" {
        return Ok(status);
    }
    let Some(anchor) = anchor_store::get_anchor_tx(&mut tx, &key_id, &shard_id).await? else {
        return Ok(status);
    };
    if tree_size <= anchor.anchor_size
        || proof.prior_size != anchor.anchor_size as u64
        || anchor_is_frozen(&mut tx, &key_id, &shard_id, &anchor).await?
    {
        return Ok(status);
    }
    // A conflicting signed statement means this row is evidence, not a
    // promotion candidate; equivocation handling owns it.
    let (conflict,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM peer_checkpoints o
              WHERE o.wire_version IN (5, 6)
                AND o.signer_key_id_hex = $1
                AND o.shard_id = $2
                AND o.id <> $3
                AND o.verified = TRUE
                AND (o.tree_size = $4
                     OR o.checkpoint_timestamp =
                        (SELECT checkpoint_timestamp FROM peer_checkpoints WHERE id = $3))
                AND (o.tree_size, o.ledger_root, o.prior_root, o.blake3_smt_root)
                    IS DISTINCT FROM
                    (SELECT tree_size, ledger_root, prior_root, blake3_smt_root
                       FROM peer_checkpoints WHERE id = $3)
         )",
    )
    .bind(&key_id)
    .bind(&shard_id)
    .bind(checkpoint_id)
    .bind(tree_size)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| format!("pending-proof conflict lookup: {e}"))?;
    if conflict {
        return Ok(status);
    }
    let nodes: Result<Vec<Hash32>, String> = proof
        .nodes
        .iter()
        .map(|n| decode_hash(n, "consistency node"))
        .collect();
    let verified = (|| -> Result<Vec<Hash32>, String> {
        let nodes = nodes?;
        let prior_root = decode_hash(&anchor.anchor_root, "anchor root")?;
        let root = decode_hash(&root_hex, "checkpoint root")?;
        let digest = decode_hash(&proof.digest, "consistency digest")?;
        verify_consistency(
            &shard_id,
            proof.prior_size,
            &prior_root,
            tree_size as u64,
            &root,
            &nodes,
            &digest,
        )
        .map_err(|e| e.to_string())?;
        Ok(nodes)
    })();
    let Ok(nodes) = verified else {
        // Bad proof: quarantine stands. Withholding and forgery are
        // delay, not rejection and never equivocation.
        return Ok(status);
    };
    let frontier = anchor_store::frontier_from_proof(proof.prior_size, tree_size as u64, &nodes)?;
    sqlx::query(
        "UPDATE peer_checkpoints
            SET acceptance_status = 'anchored_accepted',
                equivocation_detected = FALSE,
                anchor_size = $2, anchor_root = $3
          WHERE id = $1",
    )
    .bind(checkpoint_id)
    .bind(anchor.anchor_size)
    .bind(&anchor.anchor_root)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("fetched-proof promotion: {e}"))?;
    anchor_store::store_frontier_tx(
        &mut tx,
        "peer",
        checkpoint_id,
        &shard_id,
        tree_size,
        &root_hex,
        &frontier,
    )
    .await?;
    anchor_store::advance_anchor_tx(&mut tx, &anchor, tree_size, &root_hex).await?;
    promote_quarantined(&mut tx, &key_id, &shard_id).await?;
    tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
    Ok("anchored_accepted".to_owned())
}

/// Promotion is a loop, not an event: while a quarantined row is the
/// contiguous extension of the current anchor (signed `prior_root`
/// equal to the anchor root, no conflicting signed statement), promote
/// it and advance the anchor, in size order, inside the caller's
/// per-(signer, shard) advisory-lock transaction. Size-jump rows need
/// a proof this loop does not hold; they promote when a re-push carries
/// one or the pull path fetches one. Returns the final anchor.
async fn promote_quarantined(
    conn: &mut sqlx::PgConnection,
    key_id: &str,
    shard_id: &str,
) -> Result<Option<CheckpointAnchor>, String> {
    loop {
        let Some(anchor) = anchor_store::get_anchor_tx(conn, key_id, shard_id).await? else {
            return Ok(None);
        };
        if anchor_is_frozen(conn, key_id, shard_id, &anchor).await? {
            return Ok(Some(anchor));
        }
        // A quarantined row restating the anchor checkpoint itself
        // (same size and root) is anchored by the pin.
        sqlx::query(
            "UPDATE peer_checkpoints
                SET acceptance_status = 'anchored_accepted',
                    equivocation_detected = FALSE,
                    anchor_size = $3, anchor_root = $4
              WHERE wire_version = 6
                AND signer_key_id_hex = $1
                AND shard_id = $2
                AND verified = TRUE
                AND acceptance_status IN
                    ('quarantined_unanchored', 'quarantined_pending_proof',
                     'quarantined_suspicious')
                AND tree_size = $3
                AND ledger_root = $4",
        )
        .bind(key_id)
        .bind(shard_id)
        .bind(anchor.anchor_size)
        .bind(&anchor.anchor_root)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("anchor restatement promotion: {e}"))?;

        let candidate: Option<(Uuid, String, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT c.id, c.ledger_root, c.append_transition
               FROM peer_checkpoints c
              WHERE c.wire_version = 6
                AND c.signer_key_id_hex = $1
                AND c.shard_id = $2
                AND c.verified = TRUE
                AND c.acceptance_status IN
                    ('quarantined_unanchored', 'quarantined_pending_proof',
                     'quarantined_suspicious')
                AND c.tree_size = $3
                AND c.prior_root = $4
                AND NOT EXISTS (
                    SELECT 1 FROM peer_checkpoints o
                     WHERE o.wire_version IN (5, 6)
                       AND o.signer_key_id_hex = c.signer_key_id_hex
                       AND o.shard_id = c.shard_id
                       AND o.id <> c.id
                       AND o.verified = TRUE
                       AND (o.tree_size = c.tree_size
                            OR o.checkpoint_timestamp = c.checkpoint_timestamp)
                       AND (o.tree_size, o.ledger_root, o.prior_root, o.blake3_smt_root)
                           IS DISTINCT FROM
                           (c.tree_size, c.ledger_root, c.prior_root, c.blake3_smt_root)
                )
              ORDER BY c.received_at
              LIMIT 1
              FOR UPDATE OF c",
        )
        .bind(key_id)
        .bind(shard_id)
        .bind(anchor.anchor_size + 1)
        .bind(&anchor.anchor_root)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("quarantine promotion lookup: {e}"))?;
        let Some((row_id, root, append_transition)) = candidate else {
            return Ok(Some(anchor));
        };
        sqlx::query(
            "UPDATE peer_checkpoints
                SET acceptance_status = 'anchored_accepted',
                    equivocation_detected = FALSE,
                    anchor_size = $2, anchor_root = $3
              WHERE id = $1",
        )
        .bind(row_id)
        .bind(anchor.anchor_size)
        .bind(&anchor.anchor_root)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("quarantine promotion: {e}"))?;
        // Peer frontier on promotion (PR-4): extend the anchored row's
        // stored frontier with the candidate's appended leaf when both
        // exist; fold-verified at store time. Absence stays absence.
        if let Some(leaf_hex) = append_transition
            .as_ref()
            .and_then(|v| v.get("appended_leaf_hex"))
            .and_then(serde_json::Value::as_str)
        {
            let prior_row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM peer_checkpoints
                  WHERE wire_version = 6
                    AND signer_key_id_hex = $1
                    AND shard_id = $2
                    AND verified = TRUE
                    AND acceptance_status = 'anchored_accepted'
                    AND tree_size = $3
                    AND ledger_root = $4
                    AND id <> $5
                  ORDER BY received_at
                  LIMIT 1",
            )
            .bind(key_id)
            .bind(shard_id)
            .bind(anchor.anchor_size)
            .bind(&anchor.anchor_root)
            .bind(row_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("anchored frontier row lookup: {e}"))?;
            if let Some((prior_id,)) = prior_row {
                if let Some((f_shard, f_size, frontier)) =
                    anchor_store::get_frontier_tx(conn, "peer", prior_id).await?
                {
                    if f_shard == shard_id && f_size == anchor.anchor_size {
                        let mut nodes = frontier;
                        nodes.push(decode_hash(leaf_hex, "appended leaf")?);
                        let derived = anchor_store::frontier_from_proof(
                            anchor.anchor_size as u64,
                            (anchor.anchor_size + 1) as u64,
                            &nodes,
                        )?;
                        anchor_store::store_frontier_tx(
                            conn,
                            "peer",
                            row_id,
                            shard_id,
                            anchor.anchor_size + 1,
                            &root,
                            &derived,
                        )
                        .await?;
                    }
                }
            }
        }
        anchor_store::advance_anchor_tx(conn, &anchor, anchor.anchor_size + 1, &root).await?;
    }
}

/// Run the promotion loop after an operator sets/re-pins an anchor
/// (admin API): pinning is what un-quarantines an honest backlog, so
/// the backlog must not wait for the next arrival. Takes the same
/// per-(signer, shard) advisory lock as acceptance.
pub async fn promote_after_anchor_set(
    pool: &PgPool,
    key_id: &str,
    shard_id: &str,
) -> Result<Option<CheckpointAnchor>, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("begin tx: {e}"))?;
    let lock_identity = format!("checkpoint-signer-v6:{key_id}:{shard_id}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("advisory lock: {e}"))?;
    let anchor = promote_quarantined(&mut tx, key_id, shard_id).await?;
    tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
    Ok(anchor)
}

struct StoredRow {
    id: Uuid,
    equivocation_detected: bool,
    acceptance_status: String,
    anchor_size: Option<i64>,
    anchor_root: Option<String>,
}

/// Find a previously verified durable row for the authenticated signed
/// statement: every signed field, including `prior_root` and
/// `blake3_smt_root`, so a checkpoint that differs only in one of those
/// is not mistaken for a replay (it reaches equivocation detection
/// instead). The unique statement index guarantees at most one match.
async fn find_verified_statement_replay(
    conn: &mut sqlx::PgConnection,
    cp: &PeerCheckpoint,
) -> Result<Option<StoredRow>, String> {
    let (tree_size, timestamp) = cp.db_size_and_time()?;
    let row: Option<(Uuid, bool, String, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT id, equivocation_detected, acceptance_status, anchor_size, anchor_root
           FROM peer_checkpoints
          WHERE wire_version = 6
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND ledger_root = $3
            AND tree_size = $4
            AND checkpoint_timestamp = $5
            AND prior_root = $6
            AND blake3_smt_root = $7
            AND verified = true
          LIMIT 1",
    )
    .bind(&cp.pq_signature.key_id_hex)
    .bind(&cp.shard_id)
    .bind(&cp.snapshot_root_hex)
    .bind(tree_size)
    .bind(timestamp)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("checkpoint replay lookup: {e}"))?;
    Ok(row.map(
        |(id, equivocation_detected, acceptance_status, anchor_size, anchor_root)| StoredRow {
            id,
            equivocation_detected,
            acceptance_status,
            anchor_size,
            anchor_root,
        },
    ))
}

fn outcome_from_row(row: &StoredRow, replayed: bool) -> VerifyOutcome {
    VerifyOutcome {
        checkpoint_id: row.id,
        signature_verified: true,
        proof_verified: matches!(
            row.acceptance_status.as_str(),
            "anchored_accepted" | "historical_verified"
        ),
        equivocation_detected: row.equivocation_detected,
        equivocation_proven: row.acceptance_status == "proven_equivocation",
        // A replay never re-fires auto-block.
        auto_blocked: false,
        replayed,
        acceptance_status: row.acceptance_status.clone(),
        anchor_size: row.anchor_size,
        anchor_root: row.anchor_root.clone(),
        anchor_frozen: false,
    }
}

/// Verify a checkpoint received from `peer` and, only if the signature
/// verifies, persist it with its Phase 3 acceptance state.
///
/// Used by both the push handler (`api::receive_checkpoint`) and the
/// pull loop (`gossip::process_received_checkpoint`). Push announces,
/// pull anchors: a quarantined-pending-proof outcome tells the pull
/// path which proof to fetch and re-present.
pub async fn verify_and_store(
    pool: &PgPool,
    config: &FederationConfig,
    peer: &PeerNode,
    cp: &PeerCheckpoint,
) -> Result<VerifyOutcome, String> {
    verify_checkpoint(peer, cp)?;
    // The signer's durable identity is the verified key ID; peer UUID
    // aliases are never identities.
    let key_id = cp.pq_signature.key_id_hex.as_str();
    let (tree_size, _) = cp.db_size_and_time()?;

    let mut tx = pool.begin().await.map_err(|e| format!("begin tx: {e}"))?;
    // Single-flight by the complete signed statement, then serialized
    // per signer and shard (audit A1-03(a)): detection, acceptance,
    // anchor advance and store are atomic, so two concurrent arrivals
    // cannot each promote past the other or race equivocation
    // detection. Keying on the key ID means two UUID aliases for one
    // key cannot race (H-12).
    let statement_lock = format!(
        "checkpoint-statement-v6:{key_id}:{}:{}:{}:{}:{}:{}",
        cp.shard_id,
        cp.snapshot_root_hex,
        cp.tree_size,
        cp.signed_at_unix,
        cp.prior_root_hex,
        cp.blake3_smt_root_hex
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(statement_lock)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("statement advisory lock: {e}"))?;
    let lock_identity = format!("checkpoint-signer-v6:{key_id}:{}", cp.shard_id);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("advisory lock: {e}"))?;

    let anchor = anchor_store::get_anchor_tx(&mut tx, key_id, &cp.shard_id).await?;
    let anchor_pair = anchor
        .as_ref()
        .map(|a| (a.anchor_size, a.anchor_root.clone()));
    let frozen = match &anchor {
        Some(a) => anchor_is_frozen(&mut tx, key_id, &cp.shard_id, a).await?,
        None => false,
    };
    let proof_verified = anchor
        .as_ref()
        .is_some_and(|a| carried_proof_verifies(cp, a));
    // Below-anchor history claim: the same size/root already anchored
    // or historical, or the genesis checkpoint itself.
    let historical_match = if anchor_pair
        .as_ref()
        .is_some_and(|(size, _)| tree_size < *size)
    {
        let (matched,): (bool,) = sqlx::query_as(
            "SELECT EXISTS(
                 SELECT 1 FROM peer_checkpoints
                  WHERE wire_version IN (5, 6)
                    AND signer_key_id_hex = $1
                    AND shard_id = $2
                    AND verified = TRUE
                    AND tree_size = $3
                    AND ledger_root = $4
                    AND acceptance_status IN ('anchored_accepted', 'historical_verified')
             )",
        )
        .bind(key_id)
        .bind(&cp.shard_id)
        .bind(tree_size)
        .bind(&cp.snapshot_root_hex)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("historical lookup: {e}"))?;
        matched
            || (tree_size == 0
                && cp.snapshot_root_hex == hex::encode(empty_hashes()[SNAPSHOT_DEPTH]))
    } else {
        false
    };

    // Replay: a quarantined row re-presented with a proof (or after a
    // pin landed) promotes in place; terminal rows return as stored.
    if let Some(row) = find_verified_statement_replay(&mut tx, cp).await? {
        let terminal = matches!(
            row.acceptance_status.as_str(),
            "anchored_accepted" | "historical_verified" | "proven_equivocation"
        );
        if terminal {
            let mut outcome = outcome_from_row(&row, true);
            outcome.anchor_frozen = frozen;
            if outcome.anchor_size.is_none() {
                outcome.anchor_size = anchor_pair.as_ref().map(|(s, _)| *s);
                outcome.anchor_root = anchor_pair.as_ref().map(|(_, r)| r.clone());
            }
            return Ok(outcome);
        }
        let acceptance = classify_acceptance(
            tree_size,
            &cp.snapshot_root_hex,
            &cp.prior_root_hex,
            anchor_pair.as_ref(),
            false,
            proof_verified,
            historical_match,
            frozen,
        );
        let stamp = match acceptance {
            Acceptance::AnchoredAccepted | Acceptance::HistoricalVerified => anchor_pair.clone(),
            _ => None,
        };
        sqlx::query(
            "UPDATE peer_checkpoints
                SET acceptance_status = $2, equivocation_detected = $3,
                    anchor_size = $4, anchor_root = $5
              WHERE id = $1",
        )
        .bind(row.id)
        .bind(acceptance.as_str())
        .bind(acceptance.flagged())
        .bind(stamp.as_ref().map(|(s, _)| *s))
        .bind(stamp.as_ref().map(|(_, r)| r.as_str()))
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("replay promotion: {e}"))?;
        let mut final_anchor = anchor.clone();
        if acceptance == Acceptance::AnchoredAccepted {
            if let Some(a) = &anchor {
                persist_peer_frontier_tx(&mut tx, row.id, cp, a, proof_verified).await?;
                if tree_size > a.anchor_size {
                    final_anchor = Some(
                        anchor_store::advance_anchor_tx(
                            &mut tx,
                            a,
                            tree_size,
                            &cp.snapshot_root_hex,
                        )
                        .await?,
                    );
                }
            }
            final_anchor = promote_quarantined(&mut tx, key_id, &cp.shard_id)
                .await?
                .or(final_anchor);
        }
        // Proven on replay means the signed root conflicts with the
        // anchor at its size; auto-block fires on the same terms as a
        // fresh arrival (signature already verified above).
        let proven = acceptance == Acceptance::ProvenEquivocation;
        let auto_blocked = if proven && config.auto_block_equivocators {
            equivocation::auto_block_identity(&mut tx, key_id)
                .await
                .map_err(|e| format!("auto-block: {e}"))?;
            true
        } else {
            false
        };
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
        return Ok(VerifyOutcome {
            checkpoint_id: row.id,
            signature_verified: true,
            proof_verified: matches!(
                acceptance,
                Acceptance::AnchoredAccepted | Acceptance::HistoricalVerified
            ),
            equivocation_detected: acceptance.flagged(),
            equivocation_proven: proven,
            auto_blocked,
            replayed: true,
            acceptance_status: acceptance.as_str().to_owned(),
            anchor_size: final_anchor.as_ref().map(|a| a.anchor_size),
            anchor_root: final_anchor.as_ref().map(|a| a.anchor_root.clone()),
            anchor_frozen: frozen
                || proven && tree_size == anchor_pair.map(|(s, _)| s).unwrap_or(-1),
        });
    }

    // Equivocation detection, before the store INSERT so it sees prior
    // rows, not this one. A same-size/same-timestamp signed conflict is
    // proven; everything else is acceptance classification.
    let conflict = equivocation::check_and_flag(&mut tx, cp)
        .await
        .map_err(|e| format!("equivocation check: {e}"))?;
    let acceptance = classify_acceptance(
        tree_size,
        &cp.snapshot_root_hex,
        &cp.prior_root_hex,
        anchor_pair.as_ref(),
        conflict,
        proof_verified,
        historical_match,
        frozen,
    );
    let proven = acceptance == Acceptance::ProvenEquivocation;

    // Auto-block is default-on (D3) and only for equivocation proven
    // under the pinned key. The signature gate above means an
    // unauthenticated push naming a peer's key never reaches here, and
    // a bad proof quarantines instead of blocking (H-12). In-tx so it
    // is atomic with detection + store.
    let auto_blocked = if proven && config.auto_block_equivocators {
        equivocation::auto_block_identity(&mut tx, key_id)
            .await
            .map_err(|e| format!("auto-block: {e}"))?;
        true
    } else {
        false
    };

    let stamp = match acceptance {
        Acceptance::AnchoredAccepted | Acceptance::HistoricalVerified => anchor_pair.clone(),
        _ => None,
    };
    let checkpoint_id = checkpoint::store_peer_checkpoint(
        &mut tx,
        peer.id,
        cp,
        true,
        acceptance.flagged(),
        acceptance.as_str(),
        stamp.as_ref().map(|(s, _)| *s),
        stamp.as_ref().map(|(_, r)| r.as_str()),
    )
    .await?;

    let mut final_anchor = anchor.clone();
    if acceptance == Acceptance::AnchoredAccepted {
        if let Some(a) = &anchor {
            persist_peer_frontier_tx(&mut tx, checkpoint_id, cp, a, proof_verified).await?;
            if tree_size > a.anchor_size {
                final_anchor = Some(
                    anchor_store::advance_anchor_tx(&mut tx, a, tree_size, &cp.snapshot_root_hex)
                        .await?,
                );
            }
        }
        final_anchor = promote_quarantined(&mut tx, key_id, &cp.shard_id)
            .await?
            .or(final_anchor);
    }

    tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;

    Ok(VerifyOutcome {
        checkpoint_id,
        signature_verified: true,
        proof_verified: matches!(
            acceptance,
            Acceptance::AnchoredAccepted | Acceptance::HistoricalVerified
        ),
        equivocation_detected: acceptance.flagged(),
        equivocation_proven: proven,
        auto_blocked,
        replayed: false,
        acceptance_status: acceptance.as_str().to_owned(),
        anchor_size: final_anchor.as_ref().map(|a| a.anchor_size),
        anchor_root: final_anchor.as_ref().map(|a| a.anchor_root.clone()),
        anchor_frozen: frozen || proven && tree_size == anchor_pair.map(|(s, _)| s).unwrap_or(-1),
    })
}

#[cfg(test)]
mod tests {
    //! Audit M-F1: the pure verification half of the pipeline, against the
    //! shared signed vector (`verifiers/test_vectors/checkpoint_v6_vectors.json`,
    //! the same one the offline verifiers load). The DB half (replay,
    //! equivocation, chain linkage) is covered by
    //! `tests/federation_equivocation.rs` against live Postgres.
    use super::*;
    use crate::anchoring::checkpoint_pq::CheckpointPqWire;
    use chrono::Utc;

    fn base() -> serde_json::Value {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../verifiers/test_vectors/checkpoint_v6_vectors.json"
        ))
        .unwrap();
        vectors["base"].clone()
    }

    fn s(v: &serde_json::Value) -> String {
        v.as_str().unwrap().to_owned()
    }

    fn signed_checkpoint() -> PeerCheckpoint {
        let b = base();
        PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            shard_id: s(&b["shard_id"]),
            snapshot_root_hex: s(&b["snapshot_root"]),
            tree_size: b["size"].as_u64().unwrap(),
            signed_at_unix: b["signed_at_unix"].as_u64().unwrap(),
            prior_root_hex: s(&b["prior_root"]),
            blake3_smt_root_hex: s(&b["blake3_smt_root"]),
            appended_leaf_hex: s(&b["append_leaf"]),
            append_path: serde_json::json!({
                "path_elements": b["append_siblings"],
                "path_indices": b["append_bits"],
            }),
            pq_signature: CheckpointPqWire {
                key_id_hex: s(&b["key_id"]),
                signature_hex: s(&b["signature"]),
            },
            consistency: None,
        }
    }

    fn pinned_peer() -> PeerNode {
        let b = base();
        PeerNode {
            id: Uuid::new_v4(),
            name: Some("test".to_owned()),
            onion_address: "abcd.onion".to_owned(),
            bjj_pubkey_x: "1".to_owned(),
            bjj_pubkey_y: "2".to_owned(),
            pq_public_key_hex: Some(s(&b["trusted_public_key"])),
            pq_key_id_hex: Some(s(&b["key_id"])),
            trust_status: "trusted".to_owned(),
            last_seen_at: None,
            added_at: Utc::now().naive_utc(),
            removed_at: None,
            last_pull_error_at: None,
            last_pull_error_msg: None,
        }
    }

    /// Flip one hex digit (the first), keeping the field well-formed.
    fn flip(hex: &mut String) {
        let first = if hex.starts_with('0') { "1" } else { "0" };
        hex.replace_range(0..1, first);
    }

    #[test]
    fn acceptance_classification_separates_proven_from_quarantine() {
        let anchor = Some((10, "aa".repeat(32)));
        let classify = |size, root: &str, prior: &str, conflict, proof, hist, frozen| {
            classify_acceptance(
                size,
                root,
                prior,
                anchor.as_ref(),
                conflict,
                proof,
                hist,
                frozen,
            )
        };
        // Contiguous extension of the anchor: append witness anchors.
        assert_eq!(
            classify(
                11,
                &"bb".repeat(32),
                &"aa".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::AnchoredAccepted
        );
        // Size jump with a verifying proof anchors in one step.
        assert_eq!(
            classify(
                100,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                true,
                false,
                false
            ),
            Acceptance::AnchoredAccepted
        );
        // Size jump without a proof (fork splice or honest jump alike)
        // quarantines pending proof — never proven, never auto-block.
        assert_eq!(
            classify(
                100,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::QuarantinedPendingProof
        );
        // Broken contiguous chain without a signed conflict on record
        // is a bad proof, not proof of equivocation.
        assert_eq!(
            classify(
                11,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::QuarantinedPendingProof
        );
        // Same size, different signed root than the anchor: proven.
        assert_eq!(
            classify(
                10,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::ProvenEquivocation
        );
        // Same-size/timestamp signed conflict: proven at any size.
        assert_eq!(
            classify(
                12,
                &"bb".repeat(32),
                &"cc".repeat(32),
                true,
                true,
                false,
                false
            ),
            Acceptance::ProvenEquivocation
        );
        // Anchor restated exactly: anchored.
        assert_eq!(
            classify(
                10,
                &"aa".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::AnchoredAccepted
        );
        // Below anchor: historical only with a match, else suspicious.
        assert_eq!(
            classify(
                9,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                true,
                false
            ),
            Acceptance::HistoricalVerified
        );
        assert_eq!(
            classify(
                9,
                &"bb".repeat(32),
                &"cc".repeat(32),
                false,
                false,
                false,
                false
            ),
            Acceptance::QuarantinedSuspicious
        );
        // Frozen anchor: nothing promotes past it.
        assert_eq!(
            classify(
                11,
                &"bb".repeat(32),
                &"aa".repeat(32),
                false,
                true,
                false,
                true
            ),
            Acceptance::QuarantinedPendingProof
        );
        // No anchor: TOFU quarantine, however good the proof looks —
        // a proof from an unpinned prior size anchors nothing.
        assert_eq!(
            classify_acceptance(
                11,
                &"bb".repeat(32),
                &"aa".repeat(32),
                None,
                false,
                true,
                false,
                false
            ),
            Acceptance::QuarantinedUnanchored
        );
        // Flag derivation: pending/unanchored are not wrongdoing.
        assert!(!Acceptance::QuarantinedPendingProof.flagged());
        assert!(!Acceptance::QuarantinedUnanchored.flagged());
        assert!(Acceptance::QuarantinedSuspicious.flagged());
        assert!(Acceptance::ProvenEquivocation.flagged());
    }

    #[test]
    fn carried_proof_verifies_only_from_the_pinned_anchor() {
        use olympus_crypto::snapshot_tree::{compute_root, consistency_digest, consistency_nodes};
        let leaves: Vec<Hash32> = (0..13u8).map(|i| [i; 32]).collect();
        let prior_root = compute_root(&leaves[..5]).unwrap();
        let root = compute_root(&leaves).unwrap();
        let nodes = consistency_nodes(&leaves, 5).unwrap();
        let digest = consistency_digest("files", 5, &prior_root, 13, &root, &nodes);
        let mut cp = signed_checkpoint();
        cp.tree_size = 13;
        cp.snapshot_root_hex = hex::encode(root);
        cp.consistency = Some(super::super::checkpoint::ConsistencyWire {
            prior_size: 5,
            nodes: nodes.iter().map(hex::encode).collect(),
            digest: hex::encode(digest),
        });
        let anchor = CheckpointAnchor {
            signer_key_id_hex: "11".repeat(32),
            shard_id: "files".to_owned(),
            anchor_size: 5,
            anchor_root: hex::encode(prior_root),
            checkpoint_statement_hash: None,
            source: "pin".to_owned(),
            pinned_at: String::new(),
            pinned_by: "test".to_owned(),
            note: None,
        };
        assert!(carried_proof_verifies(&cp, &anchor));
        // A proof from a different prior size than the pin anchors
        // nothing, and a tampered node fails the fold/digest.
        let mut wrong_anchor = anchor.clone();
        wrong_anchor.anchor_size = 6;
        assert!(!carried_proof_verifies(&cp, &wrong_anchor));
        let mut tampered = cp.clone();
        tampered.consistency.as_mut().unwrap().nodes[0] = "ff".repeat(32);
        assert!(!carried_proof_verifies(&tampered, &anchor));
        // No carried proof: false, and classification quarantines.
        cp.consistency = None;
        assert!(!carried_proof_verifies(&cp, &anchor));
    }

    #[test]
    fn accepts_the_signed_vector_under_the_pinned_key() {
        verify_checkpoint(&pinned_peer(), &signed_checkpoint()).expect("valid checkpoint");
    }

    #[test]
    fn a_future_dated_checkpoint_is_refused_on_fresh_arrival() {
        // Slice 3 H2: claimed signed_at beyond clock skew is refused by
        // name before signature verification, so no valid signature is
        // needed to prove the gate.
        let mut cp = signed_checkpoint();
        cp.signed_at_unix = (chrono::Utc::now().timestamp() + MAX_FUTURE_SKEW_SECS + 3600) as u64;
        let err = verify_checkpoint(&pinned_peer(), &cp).unwrap_err();
        assert!(err.contains("in the future"), "{err}");
    }

    /// A named mutation of a signed checkpoint and the rejection code it must
    /// produce.
    type Mutation = (&'static str, fn(&mut PeerCheckpoint), &'static str);

    #[test]
    fn every_signed_field_is_bound() {
        let peer = pinned_peer();
        let cases: [Mutation; 6] = [
            (
                "shard",
                |c| c.shard_id = "other".to_owned(),
                "signature:invalid_signature",
            ),
            ("root", |c| flip(&mut c.snapshot_root_hex), "append:"),
            ("size", |c| c.tree_size += 1, "append:"),
            (
                "time",
                |c| c.signed_at_unix += 1,
                "signature:invalid_signature",
            ),
            ("prior", |c| flip(&mut c.prior_root_hex), "append:"),
            (
                "smt",
                |c| flip(&mut c.blake3_smt_root_hex),
                "signature:invalid_signature",
            ),
        ];
        for (name, mutate, code) in cases {
            let mut cp = signed_checkpoint();
            mutate(&mut cp);
            let err = verify_checkpoint(&peer, &cp).expect_err(name);
            assert!(
                err.starts_with("checkpoint rejected:") && err.contains(&format!("({code}")),
                "{name}: expected a {code} rejection, got: {err}"
            );
        }
    }

    #[test]
    fn a_changed_signature_is_rejected() {
        let mut cp = signed_checkpoint();
        flip(&mut cp.pq_signature.signature_hex);
        let err = verify_checkpoint(&pinned_peer(), &cp).unwrap_err();
        assert!(err.ends_with("(signature:invalid_signature)"), "got: {err}");
    }

    #[test]
    fn a_checkpoint_from_another_key_is_rejected_before_the_signature() {
        let mut peer = pinned_peer();
        peer.pq_key_id_hex = Some("ab".repeat(32));
        let err = verify_checkpoint(&peer, &signed_checkpoint()).unwrap_err();
        assert_eq!(
            err,
            "checkpoint key ID does not match the key pinned for this peer"
        );
    }

    #[test]
    fn a_pinned_key_that_does_not_hash_to_the_key_id_is_rejected() {
        // The stored key ID agrees with the envelope, but the pinned key is
        // another key: the signature check binds the key ID to the key.
        let mut peer = pinned_peer();
        peer.pq_public_key_hex = Some("04".repeat(64));
        let err = verify_checkpoint(&peer, &signed_checkpoint()).unwrap_err();
        assert!(err.ends_with("(signature:key_id_mismatch)"), "got: {err}");
    }

    #[test]
    fn a_peer_without_a_pinned_key_fails_closed() {
        let mut peer = pinned_peer();
        peer.pq_public_key_hex = None;
        peer.pq_key_id_hex = None;
        let err = verify_checkpoint(&peer, &signed_checkpoint()).unwrap_err();
        assert!(
            err.starts_with("peer has no checkpoint SLH-DSA key pinned"),
            "got: {err}"
        );
    }

    #[test]
    fn malformed_envelopes_are_rejected_with_a_reason() {
        let peer = pinned_peer();

        let mut version = signed_checkpoint();
        version.wire_version = 4;
        assert_eq!(
            verify_checkpoint(&peer, &version).unwrap_err(),
            "checkpoint wire_version 4 not supported (expected 6)"
        );

        let mut shard = signed_checkpoint();
        shard.shard_id = "bad shard".to_owned();
        assert_eq!(
            verify_checkpoint(&peer, &shard).unwrap_err(),
            "checkpoint shard_id is invalid"
        );

        let mut size = signed_checkpoint();
        size.tree_size = u64::MAX;
        assert_eq!(
            verify_checkpoint(&peer, &size).unwrap_err(),
            "tree_size exceeds i64"
        );

        let mut path = signed_checkpoint();
        path.append_path["path_indices"][0] = serde_json::json!(2);
        let err = verify_checkpoint(&peer, &path).unwrap_err();
        assert!(
            err.contains("path_indices entries must be 0 or 1"),
            "got: {err}"
        );

        let mut sig = signed_checkpoint();
        sig.pq_signature.signature_hex.pop();
        let err = verify_checkpoint(&peer, &sig).unwrap_err();
        assert!(
            err.starts_with("checkpoint PQ signature must be"),
            "got: {err}"
        );
    }

    #[test]
    fn a_consistency_proof_may_carry_two_nodes_per_level() {
        // Frontier plus suffix cover is at most 2 * SNAPSHOT_DEPTH (64)
        // hashes at depth 32; one more is refused before any decoding.
        let peer = pinned_peer();
        let proof = |n: usize| super::super::checkpoint::ConsistencyWire {
            prior_size: 0,
            nodes: vec!["00".repeat(32); n],
            digest: "00".repeat(32),
        };
        let mut full = signed_checkpoint();
        full.consistency = Some(proof(2 * SNAPSHOT_DEPTH));
        verify_checkpoint(&peer, &full).expect("64 nodes are within the cap");
        let mut over = signed_checkpoint();
        over.consistency = Some(proof(2 * SNAPSHOT_DEPTH + 1));
        assert_eq!(
            verify_checkpoint(&peer, &over).unwrap_err(),
            "consistency proof carries more than 64 nodes"
        );
    }
}
