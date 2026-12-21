//! Equivocation detection — flag peers that publish conflicting checkpoints.
//!
//! If the same checkpoint signing key (wire v5/v6/v7: the SLH-DSA key ID) publishes
//! two different signed statements (snapshot, prior or SMT root) for the same
//! shard timestamp or shard height, that's a
//! provable equivocation (fork). Peer UUIDs are delivery/configuration
//! records, not cryptographic identities.

use sqlx::PgPool;
use uuid::Uuid;

use super::checkpoint::PeerCheckpoint;

/// Check whether the signer of `cp` already has a stored checkpoint that
/// conflicts with it. A conflict is a prior verified wire-v5/v6/v7 row from the same
/// key ID and shard with a **different** signed statement (snapshot root,
/// prior root or BLAKE3 SMT root) at **either** the same signing time **or**
/// the same tree size (audit A1-03(b): two different roots at the
/// same height but different timestamps used to escape detection). If a
/// conflict is found, mark all of the colliding rows (and, transitively, the
/// incoming row once stored) as equivocating.
///
/// Runs inside the caller's transaction (`&mut PgConnection`) so detection
/// and the subsequent [`super::checkpoint::store_peer_checkpoint`] INSERT are
/// atomic under the caller's per-signer advisory lock (audit A1-03(a): the
/// previous detect-then-store split let two concurrent conflicting pushes
/// each miss the other). **Must run BEFORE the incoming row is inserted** so
/// it sees prior rows, not itself. The caller must have verified `cp`: its
/// key ID is the identity this compares under.
///
/// Returns `true` if equivocation was detected.
pub async fn check_and_flag(
    conn: &mut sqlx::PgConnection,
    cp: &PeerCheckpoint,
) -> Result<bool, String> {
    let key_id = cp.pq_signature.key_id_hex.as_str();
    let shard_id = cp.shard_id.as_str();
    let root = cp.snapshot_root_hex.as_str();
    let (tree_size, timestamp) = cp.db_size_and_time()?;
    // No `equivocation_detected` filter — already-flagged conflicts must still
    // match so continued equivocation at a flagged timestamp/height is not
    // silently recorded (audit A1-03(b)). `FOR UPDATE` locks the matched rows
    // for the in-tx UPDATE below.
    let conflicting: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM peer_checkpoints
         WHERE wire_version IN (5, 6, 7)
           AND signer_key_id_hex = $1
           AND shard_id = $2
           AND verified = true
           AND (ledger_root, prior_root, blake3_smt_root)
               IS DISTINCT FROM ($3, $6, $7)
           AND (checkpoint_timestamp = $4 OR tree_size = $5)
         LIMIT 1
         FOR UPDATE",
    )
    .bind(key_id)
    .bind(shard_id)
    .bind(root)
    .bind(timestamp)
    .bind(tree_size)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    if conflicting.is_none() {
        return Ok(false);
    }
    tracing::warn!(
        "federation: EQUIVOCATION detected for checkpoint key {key_id} shard {shard_id} \
         at timestamp {timestamp} / tree_size {tree_size}"
    );

    // Flag the prior rows at the colliding timestamp or height. The INCOMING
    // row is flagged separately: it hasn't been inserted yet (the INSERT runs
    // after this in the same tx), so the caller passes `equivocated = true` to
    // `store_peer_checkpoint`. This UPDATE is deliberately not widened to
    // rows matching the incoming statement: that would over-flag an unrelated
    // prior row that carried the same roots at a different timestamp/height.
    // Both signed statements are proven equivocation (Phase 3 plan
    // §2): the prior rows move to `proven_equivocation` even if one
    // was previously anchored-accepted — a conflicting signed
    // statement at its size/timestamp is exactly the evidence that
    // demotes it, and the anchor freezes if implicated (verify.rs).
    sqlx::query(
        "UPDATE peer_checkpoints
         SET equivocation_detected = true,
             acceptance_status = 'proven_equivocation'
         WHERE wire_version IN (5, 6, 7)
           AND signer_key_id_hex = $1
           AND shard_id = $2
           AND verified = true
           AND (ledger_root, prior_root, blake3_smt_root)
               IS DISTINCT FROM ($3, $6, $7)
           AND (checkpoint_timestamp = $4 OR tree_size = $5)",
    )
    .bind(key_id)
    .bind(shard_id)
    .bind(root)
    .bind(timestamp)
    .bind(tree_size)
    .bind(&cp.prior_root_hex)
    .bind(&cp.blake3_smt_root_hex)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(true)
}

/// Auto-block every active peer record pinned to the equivocating key.
///
/// Runs on the caller's connection so the block lands in the same atomic
/// transaction as detection + store (audit A1-03(a)).
pub async fn auto_block_identity(
    conn: &mut sqlx::PgConnection,
    key_id_hex: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE peer_nodes
            SET trust_status = 'blocked'
          WHERE pq_key_id_hex = $1
            AND removed_at IS NULL",
    )
    .bind(key_id_hex)
    .execute(&mut *conn)
    .await?;
    tracing::warn!("federation: auto-blocked checkpoint key {key_id_hex} due to equivocation");
    Ok(())
}

/// Count the peers that have equivocated at least once.
///
/// Only proven equivocation counts. A `quarantined_suspicious` row also
/// carries `equivocation_detected = true` (the evidence flag), but it is
/// one validly signed statement below the anchor that matches no stored
/// history, not a conflict between two statements: an old checkpoint the
/// peer really signed, replayed by anyone who kept a copy, lands there.
/// Counting it would let such a replay raise a false "equivocating
/// signer" alert against an honest peer (audit V9-F1). Rows flagged
/// before migration 0073 kept the default `quarantined_unanchored`
/// status, and were only ever flagged for a real conflict, so they still
/// count. Suspicious rows are reported by [`suspicious_count`].
///
/// Counts distinct *peers* rather than distinct `(peer_id, checkpoint_timestamp)`
/// pairs: detection is now disjunctive (`same timestamp OR same tree_size`,
/// audit A1-03), so a single height-based fork can flag rows at two different
/// timestamps. Grouping on the timestamp would then report one fork as two
/// "events"; counting distinct equivocating peers is unambiguous under either
/// match dimension.
pub async fn equivocation_count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT COALESCE(
             signer_key_id_hex,
             signer_pubkey_x || ':' || signer_pubkey_y,
             peer_id::text
         ))
         FROM peer_checkpoints
         WHERE equivocation_detected = true
           AND acceptance_status <> 'quarantined_suspicious'",
    )
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// Count the `quarantined_suspicious` checkpoints: signed statements
/// below a signer's anchor that match none of its anchored history. Not
/// equivocation on their own (see [`equivocation_count`]); a second
/// signed statement at the same size or timestamp turns one into proven
/// equivocation through [`check_and_flag`].
pub async fn suspicious_count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM peer_checkpoints
          WHERE acceptance_status = 'quarantined_suspicious'",
    )
    .fetch_one(pool)
    .await?;
    Ok(count)
}
