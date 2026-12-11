//! Verify-then-store pipeline for inbound peer checkpoints (wire v5).
//!
//! A checkpoint is verified completely (append witness and SLH-DSA signature
//! under the key pinned for the peer) before replay handling, durable storage
//! or equivocation detection.

use sqlx::PgPool;
use uuid::Uuid;

use super::checkpoint::{self, PeerCheckpoint};
use super::equivocation;
use super::peer::PeerNode;
use super::FederationConfig;
use olympus_crypto::signature_envelope::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN;

/// Outcome of [`verify_and_store`]. Caller can use these flags for
/// metrics / response bodies; the function itself is fail-closed and
/// will Err out on any verification failure before storing.
#[derive(Debug)]
pub struct VerifyOutcome {
    pub checkpoint_id: Uuid,
    /// Always `true` on success — kept in the response shape so a
    /// future "store-as-unverified" mode (e.g. backfill) can flip it
    /// without changing the API.
    pub signature_verified: bool,
    /// True when the signed append-consistency witness verified.
    pub proof_verified: bool,
    /// `true` iff this checkpoint conflicts with a previously-stored one
    /// from the same signer at the same timestamp or height, breaks the
    /// append chain, or arrives below / non-contiguously past the accepted
    /// anchor without a consistency proof. Only meaningful when
    /// `signature_verified == true`.
    pub equivocation_detected: bool,
    /// `true` only for equivocation proven under the pinned key: a
    /// signature-verified same-size/same-timestamp conflict or a broken
    /// contiguous append chain. Below-latest and non-contiguous arrivals
    /// are flagged but not proven, so they never auto-block.
    pub equivocation_proven: bool,
    /// Whether the auto-block actually fired. Always implies
    /// `signature_verified && equivocation_proven &&
    /// config.auto_block_equivocators`.
    pub auto_blocked: bool,
    /// An already-verified statement reused its stored row.
    pub replayed: bool,
}

/// The checkpoint SLH-DSA public key pinned for `peer` at registration.
fn pinned_key(peer: &PeerNode) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let key_hex = peer.pq_public_key_hex.as_deref().ok_or(
        "peer has no checkpoint SLH-DSA key pinned (registered before federation wire v5)",
    )?;
    crate::anchoring::checkpoint_pq::decode_hex(key_hex, "pinned peer checkpoint PQ key")
}

/// Verify a wire-v5 checkpoint from `peer`: the envelope's version, shard and
/// encodings, that its signer is the key pinned for the peer, then the append
/// witness and the SLH-DSA signature (`olympus_crypto::checkpoint_v6`).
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

/// How an arrival relates to the accepted anchor. `Proven` is the only
/// class that may auto-block: the checkpoint already verified under the
/// key pinned for the peer, so a same-size/same-timestamp conflict or a
/// broken contiguous chain is signed evidence, not an allegation a third
/// party can fabricate by naming the peer's key (H-12). `Suspicious`
/// arrivals are flagged and never anchor, but a below-latest or
/// non-contiguous checkpoint can still be honest until consistency
/// proofs (Phase 2/3) can bind it to the anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    Accepted,
    ProvenEquivocation,
    Suspicious,
}

fn classify_arrival(
    tree_size: i64,
    prior_root_hex: &str,
    anchor: Option<&(i64, String)>,
    has_flagged_history: bool,
    conflict: bool,
) -> Arrival {
    if conflict {
        return Arrival::ProvenEquivocation;
    }
    match anchor {
        Some((latest_size, latest_root)) if tree_size == latest_size + 1 => {
            if latest_root == prior_root_hex {
                Arrival::Accepted
            } else {
                Arrival::ProvenEquivocation
            }
        }
        Some((latest_size, _)) if tree_size <= *latest_size => Arrival::Suspicious,
        Some(_) => Arrival::Suspicious,
        None if has_flagged_history => Arrival::Suspicious,
        None => Arrival::Accepted,
    }
}

/// The accepted anchor for `(key_id, shard)`: newest verified row that is
/// not flagged. Flagged rows are evidence, never an anchor — otherwise a
/// fork branch could become the chain head future checkpoints must extend.
pub async fn latest_accepted_anchor(
    conn: &mut sqlx::PgConnection,
    key_id: &str,
    shard_id: &str,
) -> Result<Option<(i64, String)>, String> {
    sqlx::query_as(
        "SELECT tree_size, ledger_root
           FROM peer_checkpoints
          WHERE wire_version = 5
            AND signer_key_id_hex = $1
            AND shard_id = $2
            AND verified = TRUE
            AND equivocation_detected = FALSE
          ORDER BY tree_size DESC
          LIMIT 1",
    )
    .bind(key_id)
    .bind(shard_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("latest-checkpoint lookup: {e}"))
}

/// Promote quarantined non-contiguous rows once the accepted anchor catches
/// up and chain-binds them: a flagged, verified row at `anchor + 1` whose
/// signed `prior_root` is the anchor root, with no same-size or
/// same-timestamp conflicting row, was only ever suspicious (a proven
/// conflict always has a conflicting counterpart, and a broken-chain row's
/// prior root can never become the anchor root at that size). Without this,
/// one missed checkpoint would quarantine an honest peer forever, because
/// gossip only ever pulls the latest. Loops so a run of quarantined rows
/// promotes in order.
async fn promote_quarantined_chain(
    conn: &mut sqlx::PgConnection,
    key_id: &str,
    shard_id: &str,
) -> Result<(), String> {
    loop {
        let Some((anchor_size, anchor_root)) =
            latest_accepted_anchor(conn, key_id, shard_id).await?
        else {
            return Ok(());
        };
        let promoted = sqlx::query(
            "UPDATE peer_checkpoints c
                SET equivocation_detected = FALSE
              WHERE c.wire_version = 5
                AND c.signer_key_id_hex = $1
                AND c.shard_id = $2
                AND c.verified = TRUE
                AND c.equivocation_detected = TRUE
                AND c.tree_size = $3
                AND c.prior_root = $4
                AND NOT EXISTS (
                    SELECT 1 FROM peer_checkpoints o
                     WHERE o.wire_version = 5
                       AND o.signer_key_id_hex = c.signer_key_id_hex
                       AND o.shard_id = c.shard_id
                       AND o.id <> c.id
                       AND ((o.tree_size = c.tree_size AND o.ledger_root <> c.ledger_root)
                         OR (o.checkpoint_timestamp = c.checkpoint_timestamp
                             AND (o.tree_size <> c.tree_size
                                  OR o.ledger_root <> c.ledger_root)))
                )",
        )
        .bind(key_id)
        .bind(shard_id)
        .bind(anchor_size + 1)
        .bind(&anchor_root)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("quarantine promotion: {e}"))?;
        if promoted.rows_affected() == 0 {
            return Ok(());
        }
    }
}

/// Verify a checkpoint received from `peer` and, only if verification
/// succeeds, persist it + run equivocation detection.
///
/// Used by both the push handler (`api::receive_checkpoint`) and the
/// pull loop (`gossip::process_received_checkpoint`).
pub async fn verify_and_store(
    pool: &PgPool,
    config: &FederationConfig,
    peer: &PeerNode,
    cp: &PeerCheckpoint,
) -> Result<VerifyOutcome, String> {
    verify_checkpoint(peer, cp)?;
    // The signer's durable identity is the verified key ID; peer UUID aliases
    // are never identities.
    let key_id = cp.pq_signature.key_id_hex.as_str();

    // All mandatory evidence was checked before looking up the durable replay.
    // Key on the authenticated statement so hedged signatures can differ.
    let mut replay_conn = pool
        .acquire()
        .await
        .map_err(|e| format!("replay connection: {e}"))?;
    let initial_replay = find_verified_statement_replay(&mut replay_conn, cp).await?;
    drop(replay_conn);
    if let Some((checkpoint_id, equivocation_detected)) = initial_replay {
        return Ok(replayed(checkpoint_id, equivocation_detected));
    }

    // Single-flight by the complete signed statement. Concurrent losers wait
    // here, then observe the durable row produced by the lock holder in the
    // replay recheck below.
    let mut tx = pool.begin().await.map_err(|e| format!("begin tx: {e}"))?;
    let statement_lock = format!(
        "checkpoint-statement-v5:{key_id}:{}:{}:{}:{}:{}:{}",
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
    if let Some((checkpoint_id, equivocation_detected)) =
        find_verified_statement_replay(&mut tx, cp).await?
    {
        return Ok(replayed(checkpoint_id, equivocation_detected));
    }

    // Detection, auto-block and store are ATOMIC and serialized per signer
    // and shard (audit A1-03(a)): two concurrent pushes with the same
    // timestamp but different roots must not each detect before the other
    // stored. The transaction-scoped advisory lock makes the second wait for
    // the first to commit, then see the conflicting row. Keying it on the key
    // ID means two UUID aliases for one key cannot race past detection (H-12).
    let lock_identity = format!("checkpoint-signer-v5:{key_id}:{}", cp.shard_id);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("advisory lock: {e}"))?;

    // Append-chain linkage (fresh-height splice defence). The signature
    // covers `prior_root`, but the signer chooses it: a signer holding its own
    // key could fork its history by signing `(prior = R_n', root = R_{n+1}')`
    // after we accepted `(R_n, size n)`, with a fresh timestamp and height
    // that equivocation detection never compares. So a CONTIGUOUS checkpoint
    // (`tree_size == latest + 1`) must extend the exact root we accepted at
    // the previous height; a mismatch is a history splice and proven
    // equivocation. Below-latest and non-contiguous arrivals cannot be
    // bound to the anchor without a consistency proof, so they are flagged
    // and quarantined from anchoring until Phase 3 (see docs/federation.md).
    let anchor = latest_accepted_anchor(&mut tx, key_id, &cp.shard_id).await?;
    let (has_flagged_history,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM peer_checkpoints
              WHERE wire_version = 5
                AND signer_key_id_hex = $1
                AND shard_id = $2
                AND equivocation_detected = TRUE
         )",
    )
    .bind(key_id)
    .bind(&cp.shard_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| format!("flagged-history lookup: {e}"))?;
    let (tree_size, _) = cp.db_size_and_time()?;

    // Equivocation detection, before the store INSERT so it sees prior rows,
    // not this one. A broken contiguous chain is folded in as proven
    // equivocation; below-latest / non-contiguous arrivals are flagged
    // suspicious (quarantined from anchoring) without being treated as
    // proof, because only a consistency proof can bind them to the anchor.
    let conflict = equivocation::check_and_flag(&mut tx, cp)
        .await
        .map_err(|e| format!("equivocation check: {e}"))?;
    let arrival = classify_arrival(
        tree_size,
        &cp.prior_root_hex,
        anchor.as_ref(),
        has_flagged_history,
        conflict,
    );
    let equivocated = arrival != Arrival::Accepted;
    let equivocation_proven = arrival == Arrival::ProvenEquivocation;
    let below_anchor = matches!(&anchor, Some((latest_size, _)) if tree_size <= *latest_size);

    // Auto-block — default-on, but only for equivocation proven under the
    // pinned key. The signature gate above means a forged push naming a
    // peer's key never reaches here, preserving the H-12 defence; an
    // operator can still opt out with OLYMPUS_FEDERATION_AUTO_BLOCK=0.
    // In-tx so it's atomic with detection + store.
    let auto_blocked = if equivocation_proven && config.auto_block_equivocators {
        equivocation::auto_block_identity(&mut tx, key_id)
            .await
            .map_err(|e| format!("auto-block: {e}"))?;
        true
    } else {
        false
    };

    // A below-anchor arrival is retained as flagged evidence but not
    // stored verified: it must not anchor, be co-signed, or be replayed
    // as accepted. Other flagged rows keep verified = signature/proof
    // verified, with the flag excluding them from every anchor query.
    let stored_verified = !below_anchor;
    let checkpoint_id =
        checkpoint::store_peer_checkpoint(&mut tx, peer.id, cp, stored_verified, equivocated)
            .await?;
    if arrival == Arrival::Accepted {
        promote_quarantined_chain(&mut tx, key_id, &cp.shard_id).await?;
    }

    tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;

    Ok(VerifyOutcome {
        checkpoint_id,
        signature_verified: true,
        proof_verified: true,
        equivocation_detected: equivocated,
        equivocation_proven,
        auto_blocked,
        replayed: false,
    })
}

fn replayed(checkpoint_id: Uuid, equivocation_detected: bool) -> VerifyOutcome {
    VerifyOutcome {
        checkpoint_id,
        signature_verified: true,
        proof_verified: true,
        equivocation_detected,
        // A replay reports the stored flag only: the row may be merely
        // suspicious, and replaying it must not re-fire auto-block.
        equivocation_proven: false,
        auto_blocked: false,
        replayed: true,
    }
}

/// Find a previously verified durable row for the authenticated signed
/// statement: every signed field, including `prior_root` and
/// `blake3_smt_root`, so a checkpoint that differs only in one of those is not
/// mistaken for a replay (it reaches equivocation detection instead). The
/// unique wire-v5 statement index guarantees at most one match.
async fn find_verified_statement_replay(
    conn: &mut sqlx::PgConnection,
    cp: &PeerCheckpoint,
) -> Result<Option<(Uuid, bool)>, String> {
    let (tree_size, timestamp) = cp.db_size_and_time()?;
    sqlx::query_as(
        "SELECT id, equivocation_detected
           FROM peer_checkpoints
          WHERE wire_version = 5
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
    .map_err(|e| format!("checkpoint replay lookup: {e}"))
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
    fn arrival_classification_separates_proven_from_suspicious() {
        let anchor = Some((10, "aa".repeat(32)));
        // Contiguous extension of the anchor.
        assert_eq!(
            classify_arrival(11, &"aa".repeat(32), anchor.as_ref(), false, false),
            Arrival::Accepted
        );
        // Broken contiguous chain: proven under the pinned key.
        assert_eq!(
            classify_arrival(11, &"bb".repeat(32), anchor.as_ref(), false, false),
            Arrival::ProvenEquivocation
        );
        // Same-size/timestamp conflict: proven.
        assert_eq!(
            classify_arrival(10, &"aa".repeat(32), anchor.as_ref(), false, true),
            Arrival::ProvenEquivocation
        );
        // Below-latest and non-contiguous: flagged, never proven, so a
        // merely late or jumping honest checkpoint cannot auto-block.
        assert_eq!(
            classify_arrival(9, &"aa".repeat(32), anchor.as_ref(), false, false),
            Arrival::Suspicious
        );
        assert_eq!(
            classify_arrival(12, &"aa".repeat(32), anchor.as_ref(), false, false),
            Arrival::Suspicious
        );
        // First checkpoint anchors; with only flagged history, nothing
        // silently selects a fork branch as the new anchor.
        assert_eq!(
            classify_arrival(10, &"aa".repeat(32), None, false, false),
            Arrival::Accepted
        );
        assert_eq!(
            classify_arrival(11, &"aa".repeat(32), None, true, false),
            Arrival::Suspicious
        );
    }

    #[test]
    fn accepts_the_signed_vector_under_the_pinned_key() {
        verify_checkpoint(&pinned_peer(), &signed_checkpoint()).expect("valid checkpoint");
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
            "checkpoint wire_version 4 not supported (expected 5)"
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
}
