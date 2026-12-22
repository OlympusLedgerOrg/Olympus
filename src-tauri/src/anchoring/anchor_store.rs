// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Consistency Phase 3 PR-1/PR-3: checkpoint anchor store + frontier
//! persistence. PR-1 laid the foundation; PR-3 acceptance advances
//! anchors through [`advance_anchor_tx`] inside the federation
//! acceptance transaction.
//!
//! An *anchor* is the one checkpoint per `(signer_key_id, shard)` a
//! verifier trusts as the starting point for consistency proofs
//! (Phase 3 plan §3). Anchors are set only by operator action: the
//! pins file ([`ANCHOR_PINS_FILE_ENV`], JSON, fail-closed at startup),
//! the admin API (pin / TOFU confirmation), or an explicit genesis
//! choice. Nothing here reads wire data: acceptance requires proofs
//! (PR-3) and advances the anchor only on a verifying proof or the
//! contiguous append witness. Every anchor set/re-pin
//! appends a `checkpoint_anchor_events` audit row with old and new
//! values in the same transaction.
//!
//! A *frontier* is the persisted cover of `[0, tree_size)` for one
//! checkpoint (decision D2, ≤`SNAPSHOT_DEPTH` = 32 hashes). Frontiers are fold-verified
//! against the checkpoint root before they are stored, and a stored
//! frontier is never rewritten: a conflicting re-store is an error,
//! not an update.

use std::collections::HashMap;

use olympus_crypto::snapshot_tree::{
    consistency_digest, empty_hashes, frontier_cover, node_hash, verify_consistency, Hash32,
    SNAPSHOT_CAPACITY, SNAPSHOT_DEPTH,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::own_checkpoint::{load_shard_leaves, tree_leaves};

/// Env var naming the JSON anchor-pins file (decision D5). Absent =
/// no config pins; present but malformed = startup fails closed.
pub const ANCHOR_PINS_FILE_ENV: &str = "OLYMPUS_CHECKPOINT_ANCHOR_PINS_FILE";

const MAX_PINS_FILE_BYTES: usize = 1024 * 1024;

/// One entry of the pins file: `{signer_key_id, shard, size, root}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorPin {
    pub signer_key_id: String,
    pub shard: String,
    pub size: i64,
    pub root: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// One row of `checkpoint_anchors`.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CheckpointAnchor {
    pub signer_key_id_hex: String,
    pub shard_id: String,
    pub anchor_size: i64,
    pub anchor_root: String,
    pub checkpoint_statement_hash: Option<String>,
    pub source: String,
    pub pinned_at: String,
    pub pinned_by: String,
    pub note: Option<String>,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_hash64(s: &str, what: &str) -> Result<Hash32, String> {
    if !is_lower_hex64(s) {
        return Err(format!("{what} must be 64 lowercase hex characters"));
    }
    let bytes = hex::decode(s).map_err(|e| format!("{what}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be 32 bytes"))
}

/// Validate one anchor triple. `source` is `pin`, `tofu`, or `genesis`;
/// genesis is exactly `(0, empty root)` — anything else labelled
/// genesis is a trust decision wearing a constant's clothes.
pub fn validate_anchor_input(
    signer_key_id_hex: &str,
    shard_id: &str,
    anchor_size: i64,
    anchor_root: &str,
    source: &str,
) -> Result<(), String> {
    if !is_lower_hex64(signer_key_id_hex) {
        return Err("signer_key_id must be 64 lowercase hex characters".to_owned());
    }
    if shard_id.is_empty() || !crate::api::ingest::sanitize_shard(shard_id) {
        return Err(format!("invalid shard_id {shard_id:?}"));
    }
    if anchor_size < 0 || anchor_size as u64 > SNAPSHOT_CAPACITY {
        return Err(format!(
            "anchor size {anchor_size} outside 0..={SNAPSHOT_CAPACITY}"
        ));
    }
    parse_hash64(anchor_root, "anchor root")?;
    match source {
        "pin" | "tofu" => Ok(()),
        "genesis" => {
            let empty_root = hex::encode(empty_hashes()[SNAPSHOT_DEPTH]);
            if anchor_size != 0 || anchor_root != empty_root {
                return Err(format!(
                    "genesis anchor must be size 0 with the empty-tree root {empty_root}"
                ));
            }
            Ok(())
        }
        other => Err(format!(
            "anchor source must be pin, tofu, or genesis, got {other:?}"
        )),
    }
}

/// Parse and validate pins-file JSON: an array of [`AnchorPin`], no
/// duplicate `(signer_key_id, shard)` pairs.
pub fn parse_anchor_pins(json: &str) -> Result<Vec<AnchorPin>, String> {
    let pins: Vec<AnchorPin> =
        serde_json::from_str(json).map_err(|e| format!("anchor pins file is not valid: {e}"))?;
    let mut seen = std::collections::HashSet::new();
    for pin in &pins {
        validate_anchor_input(&pin.signer_key_id, &pin.shard, pin.size, &pin.root, "pin")
            .map_err(|e| format!("anchor pin for shard {:?}: {e}", pin.shard))?;
        if !seen.insert((pin.signer_key_id.clone(), pin.shard.clone())) {
            return Err(format!(
                "anchor pins file lists signer {} shard {:?} twice",
                pin.signer_key_id, pin.shard
            ));
        }
    }
    Ok(pins)
}

/// Load the pins file named by [`ANCHOR_PINS_FILE_ENV`], if set.
/// Every failure is an error: a configured-but-unreadable pins file
/// must fail startup closed, never start unanchored by accident.
pub fn load_anchor_pins_from_env() -> Result<Option<Vec<AnchorPin>>, String> {
    let Some(path) = std::env::var_os(ANCHOR_PINS_FILE_ENV) else {
        return Ok(None);
    };
    read_anchor_pins(std::path::Path::new(&path))
        .map(Some)
        .map_err(|e| format!("{ANCHOR_PINS_FILE_ENV}={path:?}: {e}"))
}

/// Read a pins file. The path must name the file itself, not a link: the pins
/// decide which history this node accepts, like the other operator trust files
/// that go through [`super::safe_file`].
fn read_anchor_pins(path: &std::path::Path) -> Result<Vec<AnchorPin>, String> {
    let bytes = super::safe_file::read_bounded_regular_file(path, MAX_PINS_FILE_BYTES)
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    parse_anchor_pins(text)
}

/// Preflight form: `Some(reason)` when the pins configuration is
/// malformed, mirroring the checkpoint-quorum threshold check.
pub fn anchor_pins_config_error() -> Option<String> {
    load_anchor_pins_from_env().err()
}

// The column list is spliced in with `concat!` so every query stays a
// `&'static str` (sqlx 0.9 `SqlSafeStr`): no runtime string composition.
macro_rules! anchor_columns {
    () => {
        "signer_key_id_hex, shard_id, anchor_size, anchor_root, \
         checkpoint_statement_hash, source, pinned_at::text AS pinned_at, pinned_by, note"
    };
}

/// The current anchor for `(signer_key_id_hex, shard_id)`, if any.
pub async fn get_anchor(
    pool: &PgPool,
    signer_key_id_hex: &str,
    shard_id: &str,
) -> Result<Option<CheckpointAnchor>, String> {
    sqlx::query_as(concat!(
        "SELECT ",
        anchor_columns!(),
        " FROM checkpoint_anchors \
          WHERE signer_key_id_hex = $1 AND shard_id = $2"
    ))
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query checkpoint anchor: {e}"))
}

/// In-transaction anchor read for federation acceptance (PR-3): the
/// caller holds the per-(signer, shard) advisory lock, so the anchor
/// it reads is the anchor it advances.
pub async fn get_anchor_tx(
    conn: &mut sqlx::PgConnection,
    signer_key_id_hex: &str,
    shard_id: &str,
) -> Result<Option<CheckpointAnchor>, String> {
    sqlx::query_as(concat!(
        "SELECT ",
        anchor_columns!(),
        " FROM checkpoint_anchors \
          WHERE signer_key_id_hex = $1 AND shard_id = $2 FOR UPDATE"
    ))
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("query checkpoint anchor: {e}"))
}

/// Advance an existing anchor to a checkpoint whose consistency proof
/// (or contiguous append witness) verified against it, inside the
/// caller's acceptance transaction. Monotonic: the new size must
/// exceed the old, and the source/pin provenance is preserved — the
/// advance is the pin's consequence, not a new trust decision. The
/// audit event records old and new values with actor
/// `consistency-proof`.
pub async fn advance_anchor_tx(
    conn: &mut sqlx::PgConnection,
    old: &CheckpointAnchor,
    new_size: i64,
    new_root: &str,
) -> Result<CheckpointAnchor, String> {
    if new_size <= old.anchor_size {
        return Err(format!(
            "anchor advance must be monotonic: {new_size} <= {}",
            old.anchor_size
        ));
    }
    parse_hash64(new_root, "anchor root")?;
    let row: CheckpointAnchor = sqlx::query_as(concat!(
        "UPDATE checkpoint_anchors \
            SET anchor_size = $3, anchor_root = $4, pinned_at = NOW(), \
                pinned_by = 'consistency-proof' \
          WHERE signer_key_id_hex = $1 AND shard_id = $2 \
            AND anchor_size = $5 AND anchor_root = $6 \
          RETURNING ",
        anchor_columns!()
    ))
    .bind(&old.signer_key_id_hex)
    .bind(&old.shard_id)
    .bind(new_size)
    .bind(new_root)
    .bind(old.anchor_size)
    .bind(&old.anchor_root)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| format!("advance checkpoint anchor: {e}"))?
    .ok_or_else(|| {
        "anchor changed under acceptance; refusing to advance a stale anchor".to_owned()
    })?;
    sqlx::query(
        "INSERT INTO checkpoint_anchor_events \
            (id, signer_key_id_hex, shard_id, old_anchor_size, old_anchor_root, old_source, \
             new_anchor_size, new_anchor_root, new_source, actor, note) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'consistency-proof', $10)",
    )
    .bind(Uuid::new_v4())
    .bind(&old.signer_key_id_hex)
    .bind(&old.shard_id)
    .bind(old.anchor_size)
    .bind(&old.anchor_root)
    .bind(&old.source)
    .bind(new_size)
    .bind(new_root)
    .bind(&old.source)
    .bind(format!(
        "advanced on verified consistency proof {} -> {new_size}",
        old.anchor_size
    ))
    .execute(conn)
    .await
    .map_err(|e| format!("append checkpoint anchor event: {e}"))?;
    Ok(row)
}

/// Every current anchor, ordered for stable operator display.
pub async fn list_anchors(pool: &PgPool) -> Result<Vec<CheckpointAnchor>, String> {
    sqlx::query_as(concat!(
        "SELECT ",
        anchor_columns!(),
        " FROM checkpoint_anchors \
          ORDER BY signer_key_id_hex, shard_id"
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| format!("list checkpoint anchors: {e}"))
}

/// Who is setting an anchor, which decides what it may overwrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repin {
    /// An explicit operator action (admin API, tests): may move the anchor
    /// anywhere, including backwards, and demotes peer rows the old anchor
    /// accepted that the new one does not cover.
    Operator,
    /// The pins file, re-read at every startup: sets an anchor only where none
    /// exists. A stored anchor that differs is kept, because by then it has
    /// either advanced on verified proofs or been re-pinned by an operator, and
    /// replaying the file would move it backwards (V8 audit P2).
    PinsFile,
}

/// Set (or re-pin) one anchor as an operator action, appending the audit
/// event with old and new values in the same transaction. Re-setting the
/// identical anchor is a no-op that writes no event.
///
/// A re-pin that is not a forward move demotes every peer checkpoint the old
/// anchor had accepted above the new size (or at it, with another root) back to
/// `quarantined_unanchored`, so a fork of the new anchor cannot sit beside
/// rows accepted on the old branch. The admin API then runs
/// `federation::verify::promote_after_anchor_set`, which re-promotes the ones
/// that extend the new anchor.
#[allow(clippy::too_many_arguments)]
pub async fn set_anchor(
    pool: &PgPool,
    signer_key_id_hex: &str,
    shard_id: &str,
    anchor_size: i64,
    anchor_root: &str,
    source: &str,
    pinned_by: &str,
    note: Option<&str>,
) -> Result<CheckpointAnchor, String> {
    write_anchor(
        pool,
        signer_key_id_hex,
        shard_id,
        anchor_size,
        anchor_root,
        source,
        pinned_by,
        note,
        Repin::Operator,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_anchor(
    pool: &PgPool,
    signer_key_id_hex: &str,
    shard_id: &str,
    anchor_size: i64,
    anchor_root: &str,
    source: &str,
    pinned_by: &str,
    note: Option<&str>,
    repin: Repin,
) -> Result<CheckpointAnchor, String> {
    validate_anchor_input(
        signer_key_id_hex,
        shard_id,
        anchor_size,
        anchor_root,
        source,
    )?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("open anchor transaction: {e}"))?;
    // `FOR UPDATE` below locks nothing when no row exists yet, so two
    // first-time writers for one pair would both read `old = None` and the
    // second's audit event would hide the first. A transaction-scoped
    // advisory lock on the pair serialises them; the second then reads the
    // first's committed row.
    //
    // The federation acceptance lock is taken first: acceptance holds it while
    // it reads and advances this anchor row, and a re-pin rewrites the peer
    // rows acceptance stamps. Same order as acceptance (signer lock, then the
    // anchor row), so the two cannot deadlock.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "checkpoint-signer-v6:{signer_key_id_hex}:{shard_id}"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("lock checkpoint signer pair: {e}"))?;
    let lock_identity = format!("checkpoint-anchor-v1:{signer_key_id_hex}:{shard_id}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("lock checkpoint anchor pair: {e}"))?;
    let old: Option<CheckpointAnchor> = sqlx::query_as(concat!(
        "SELECT ",
        anchor_columns!(),
        " FROM checkpoint_anchors \
          WHERE signer_key_id_hex = $1 AND shard_id = $2 FOR UPDATE"
    ))
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("lock checkpoint anchor: {e}"))?;

    if let Some(old) = &old {
        let same_checkpoint = old.anchor_size == anchor_size && old.anchor_root == anchor_root;
        if same_checkpoint && (old.source == source || repin == Repin::PinsFile) {
            tx.commit()
                .await
                .map_err(|e| format!("commit anchor transaction: {e}"))?;
            return Ok(old.clone());
        }
        if repin == Repin::PinsFile {
            // Never overwrite from the pins file. The common case is benign: the
            // anchor started at this pin and advanced on verified proofs. Any
            // other difference is the operator's to resolve, through the admin
            // API, because guessing which side is right is how anchors get
            // swapped.
            let advanced_from_pin = anchor_size < old.anchor_size
                && was_anchor(
                    &mut tx,
                    signer_key_id_hex,
                    shard_id,
                    anchor_size,
                    anchor_root,
                )
                .await?;
            tx.commit()
                .await
                .map_err(|e| format!("commit anchor transaction: {e}"))?;
            if advanced_from_pin {
                tracing::debug!(
                    signer_key_id = %signer_key_id_hex,
                    shard_id = %shard_id,
                    pin_size = anchor_size,
                    anchor_size = old.anchor_size,
                    "checkpoint anchor has advanced past its pin; pin left as history"
                );
            } else {
                tracing::warn!(
                    signer_key_id = %signer_key_id_hex,
                    shard_id = %shard_id,
                    pin_size = anchor_size,
                    pin_root = %anchor_root,
                    anchor_size = old.anchor_size,
                    anchor_root = %old.anchor_root,
                    anchor_source = %old.source,
                    "pins file disagrees with the stored checkpoint anchor; kept the stored \
                     anchor. Re-pin through the admin API to change it"
                );
            }
            return Ok(old.clone());
        }
        tracing::warn!(
            signer_key_id = %signer_key_id_hex,
            shard_id = %shard_id,
            old_size = old.anchor_size,
            old_root = %old.anchor_root,
            old_source = %old.source,
            new_size = anchor_size,
            new_root = %anchor_root,
            new_source = %source,
            actor = %pinned_by,
            "checkpoint anchor re-pinned"
        );
    }

    let row: CheckpointAnchor = sqlx::query_as(concat!(
        "INSERT INTO checkpoint_anchors \
            (signer_key_id_hex, shard_id, anchor_size, anchor_root, source, pinned_by, note) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (signer_key_id_hex, shard_id) DO UPDATE SET \
            anchor_size = EXCLUDED.anchor_size, \
            anchor_root = EXCLUDED.anchor_root, \
            checkpoint_statement_hash = NULL, \
            source = EXCLUDED.source, \
            pinned_at = NOW(), \
            pinned_by = EXCLUDED.pinned_by, \
            note = EXCLUDED.note \
         RETURNING ",
        anchor_columns!()
    ))
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .bind(anchor_size)
    .bind(anchor_root)
    .bind(source)
    .bind(pinned_by)
    .bind(note)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| format!("upsert checkpoint anchor: {e}"))?;

    if let Some(old) = &old {
        if anchor_size <= old.anchor_size {
            demote_rows_off_anchor(
                &mut tx,
                signer_key_id_hex,
                shard_id,
                anchor_size,
                anchor_root,
            )
            .await?;
        }
    }

    sqlx::query(
        "INSERT INTO checkpoint_anchor_events \
            (id, signer_key_id_hex, shard_id, old_anchor_size, old_anchor_root, old_source, \
             new_anchor_size, new_anchor_root, new_source, actor, note) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(Uuid::new_v4())
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .bind(old.as_ref().map(|o| o.anchor_size))
    .bind(old.as_ref().map(|o| o.anchor_root.as_str()))
    .bind(old.as_ref().map(|o| o.source.as_str()))
    .bind(anchor_size)
    .bind(anchor_root)
    .bind(source)
    .bind(pinned_by)
    .bind(note)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("append checkpoint anchor event: {e}"))?;

    tx.commit()
        .await
        .map_err(|e| format!("commit anchor transaction: {e}"))?;
    Ok(row)
}

/// Whether `(size, root)` was ever this pair's anchor, by the audit trail.
async fn was_anchor(
    conn: &mut sqlx::PgConnection,
    signer_key_id_hex: &str,
    shard_id: &str,
    size: i64,
    root: &str,
) -> Result<bool, String> {
    let (found,): (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM checkpoint_anchor_events
              WHERE signer_key_id_hex = $1 AND shard_id = $2
                AND new_anchor_size = $3 AND new_anchor_root = $4
         )",
    )
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .bind(size)
    .bind(root)
    .fetch_one(conn)
    .await
    .map_err(|e| format!("anchor history lookup: {e}"))?;
    Ok(found)
}

/// After an operator moves an anchor backwards or sideways, the peer rows the
/// old anchor accepted beyond the new one are no longer vouched for. Return
/// them to `quarantined_unanchored` so nothing accepted on the old branch is
/// co-signed or advanced from; the promotion loop re-accepts the ones that
/// extend the new anchor. Equivocation evidence and quarantined rows are left
/// as they are.
async fn demote_rows_off_anchor(
    conn: &mut sqlx::PgConnection,
    signer_key_id_hex: &str,
    shard_id: &str,
    anchor_size: i64,
    anchor_root: &str,
) -> Result<u64, String> {
    let demoted = sqlx::query(
        "UPDATE peer_checkpoints
            SET acceptance_status = 'quarantined_unanchored',
                anchor_size = NULL, anchor_root = NULL
          WHERE signer_key_id_hex = $1
            AND shard_id = $2
            AND acceptance_status IN ('anchored_accepted', 'historical_verified')
            AND (tree_size > $3 OR (tree_size = $3 AND ledger_root <> $4))",
    )
    .bind(signer_key_id_hex)
    .bind(shard_id)
    .bind(anchor_size)
    .bind(anchor_root)
    .execute(conn)
    .await
    .map_err(|e| format!("demote peer checkpoints off the re-pinned anchor: {e}"))?
    .rows_affected();
    if demoted > 0 {
        tracing::warn!(
            signer_key_id = %signer_key_id_hex,
            shard_id = %shard_id,
            anchor_size,
            demoted,
            "checkpoint anchor re-pinned backwards; demoted peer checkpoints it no longer covers"
        );
    }
    Ok(demoted)
}

/// Apply pins-file entries as `source='pin'` anchors, only where a pair has no
/// anchor yet. The file is re-read at every startup, and by then a stored
/// anchor has advanced on verified proofs or been re-pinned by an operator;
/// letting the file win moved an advanced anchor backwards and unfroze a
/// frozen one (V8 audit P2). A pin that disagrees with the stored anchor is
/// logged and left alone; the admin API is the one way to re-pin.
pub async fn apply_anchor_pins(pool: &PgPool, pins: &[AnchorPin]) -> Result<(), String> {
    for pin in pins {
        write_anchor(
            pool,
            &pin.signer_key_id,
            &pin.shard,
            pin.size,
            &pin.root,
            "pin",
            "pins-file",
            pin.note.as_deref(),
            Repin::PinsFile,
        )
        .await?;
    }
    Ok(())
}

/// Aligned cover positions partitioning `[start, end)`: greedy largest
/// aligned blocks, mirroring `olympus_crypto::snapshot_tree` (positions
/// derive from the sizes alone). The derivation below is never trusted
/// on its own — [`store_frontier_tx`] fold-verifies the result against
/// the signed checkpoint root before storing, so a position bug here
/// fails closed instead of persisting a wrong frontier.
fn cover_positions(start: u64, end: u64) -> Vec<(u64, usize)> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let mut height = if pos == 0 {
            SNAPSHOT_DEPTH
        } else {
            pos.trailing_zeros() as usize
        };
        while pos + (1u64 << height) > end {
            height -= 1;
        }
        out.push((pos, height));
        pos += 1u64 << height;
    }
    out
}

/// Derive the frontier cover of `[0, size)` from a verifying
/// consistency proof's nodes (frontier of `[0, prior_size)` followed by
/// the suffix cover of `[prior_size, size)`), by stack-merging adjacent
/// equal-height blocks. This is how a peer checkpoint's frontier is
/// persisted on promotion (Phase 3 PR-4): the nodes are untrusted wire
/// data, but the caller only derives after `verify_consistency` folded
/// them to the pinned anchor root and the signed checkpoint root, and
/// [`store_frontier_tx`] fold-verifies the derived frontier again
/// before storing. The contiguous-append case is the same derivation
/// with `nodes = frontier(prior) ++ [appended_leaf]`. Requires
/// `prior_size < size`: an empty restatement proof derives nothing.
pub fn frontier_from_proof(
    prior_size: u64,
    size: u64,
    nodes: &[Hash32],
) -> Result<Vec<Hash32>, String> {
    if prior_size > size || size > SNAPSHOT_CAPACITY {
        return Err(format!(
            "frontier derivation sizes out of order: {prior_size} -> {size}"
        ));
    }
    let mut positions = cover_positions(0, prior_size);
    positions.extend(cover_positions(prior_size, size));
    if nodes.len() != positions.len() {
        return Err(format!(
            "frontier derivation node count {} does not match positions {} for {prior_size} -> {size}",
            nodes.len(),
            positions.len()
        ));
    }
    let mut stack: Vec<(usize, Hash32)> = Vec::new();
    for (node, &(_, height)) in nodes.iter().zip(&positions) {
        let mut height = height;
        let mut hash = *node;
        while let Some(&(top_height, top_hash)) = stack.last() {
            if top_height != height {
                break;
            }
            stack.pop();
            hash = node_hash(&top_hash, &hash);
            height += 1;
        }
        stack.push((height, hash));
    }
    Ok(stack.into_iter().map(|(_, hash)| hash).collect())
}

/// Fold-check a frontier against its checkpoint root: the frontier of
/// size `n` is exactly the consistency-proof node list for `0 -> n`,
/// so Phase 2 verification is the fold.
pub fn verify_frontier(
    shard_id: &str,
    tree_size: i64,
    root_hex: &str,
    frontier: &[Hash32],
) -> Result<(), String> {
    if tree_size < 0 || tree_size as u64 > SNAPSHOT_CAPACITY {
        return Err(format!("frontier tree size {tree_size} out of range"));
    }
    let root = parse_hash64(root_hex, "checkpoint root")?;
    let empty_root = empty_hashes()[SNAPSHOT_DEPTH];
    let digest = consistency_digest(shard_id, 0, &empty_root, tree_size as u64, &root, frontier);
    verify_consistency(
        shard_id,
        0,
        &empty_root,
        tree_size as u64,
        &root,
        frontier,
        &digest,
    )
    .map_err(|e| format!("frontier does not fold to checkpoint root: {e}"))
}

pub fn encode_frontier(frontier: &[Hash32]) -> Vec<u8> {
    frontier.iter().flat_map(|h| h.iter().copied()).collect()
}

/// Largest stored frontier: one 32-byte hash per tree level (1024 bytes at
/// depth 32). Migration `0074` holds the column to the same bound.
pub const MAX_FRONTIER_BYTES: usize = SNAPSHOT_DEPTH * 32;

pub fn decode_frontier(bytes: &[u8]) -> Result<Vec<Hash32>, String> {
    if !bytes.len().is_multiple_of(32) || bytes.len() > MAX_FRONTIER_BYTES {
        return Err(format!(
            "stored frontier is {} bytes; expected a multiple of 32 up to {MAX_FRONTIER_BYTES}",
            bytes.len()
        ));
    }
    Ok(bytes
        .chunks_exact(32)
        .map(|c| c.try_into().expect("32-byte chunk"))
        .collect())
}

/// Persist one checkpoint's frontier after fold-verifying it against
/// the checkpoint root. Insert-only: re-storing the identical frontier
/// is a no-op; a different frontier for the same checkpoint is an
/// error (leaf/checkpoint divergence must surface, not overwrite).
pub async fn store_frontier(
    conn: &mut sqlx::PgConnection,
    checkpoint_kind: &str,
    checkpoint_id: Uuid,
    shard_id: &str,
    tree_size: i64,
    root_hex: &str,
    frontier: &[Hash32],
) -> Result<(), String> {
    store_frontier_tx(
        conn,
        checkpoint_kind,
        checkpoint_id,
        shard_id,
        tree_size,
        root_hex,
        frontier,
    )
    .await
}

/// Transaction-scoped [`store_frontier`]: promotion persists the peer
/// frontier in the same transaction that anchors the checkpoint, so an
/// anchored row never lacks the frontier its proof implied.
#[allow(clippy::too_many_arguments)]
pub async fn store_frontier_tx(
    conn: &mut sqlx::PgConnection,
    checkpoint_kind: &str,
    checkpoint_id: Uuid,
    shard_id: &str,
    tree_size: i64,
    root_hex: &str,
    frontier: &[Hash32],
) -> Result<(), String> {
    if checkpoint_kind != "own" && checkpoint_kind != "peer" {
        return Err(format!("unknown checkpoint kind {checkpoint_kind:?}"));
    }
    verify_frontier(shard_id, tree_size, root_hex, frontier)?;
    let encoded = encode_frontier(frontier);
    let inserted = sqlx::query(
        "INSERT INTO checkpoint_frontiers \
            (checkpoint_kind, checkpoint_id, shard_id, tree_size, frontier) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (checkpoint_kind, checkpoint_id) DO NOTHING",
    )
    .bind(checkpoint_kind)
    .bind(checkpoint_id)
    .bind(shard_id)
    .bind(tree_size)
    .bind(&encoded)
    .execute(&mut *conn)
    .await
    .map_err(|e| format!("store checkpoint frontier: {e}"))?;
    if inserted.rows_affected() == 0 {
        let existing: Option<(String, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT shard_id, tree_size, frontier FROM checkpoint_frontiers \
              WHERE checkpoint_kind = $1 AND checkpoint_id = $2",
        )
        .bind(checkpoint_kind)
        .bind(checkpoint_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("re-read checkpoint frontier: {e}"))?;
        match existing {
            Some((s, n, bytes)) if s == shard_id && n == tree_size && bytes == encoded => Ok(()),
            Some(_) => Err(format!(
                "checkpoint {checkpoint_id} already has a different stored frontier; \
                 refusing to overwrite stored evidence"
            )),
            None => Err(format!(
                "frontier insert for checkpoint {checkpoint_id} conflicted but no row \
                 could be re-read"
            )),
        }
    } else {
        Ok(())
    }
}

/// The stored frontier for one checkpoint, if any, decoded. Callers
/// fold-verify before trusting it (the contiguous-append derivation
/// re-verifies the extended frontier against the new signed root).
pub async fn get_frontier_tx(
    conn: &mut sqlx::PgConnection,
    checkpoint_kind: &str,
    checkpoint_id: Uuid,
) -> Result<Option<(String, i64, Vec<Hash32>)>, String> {
    let row: Option<(String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT shard_id, tree_size, frontier FROM checkpoint_frontiers \
          WHERE checkpoint_kind = $1 AND checkpoint_id = $2",
    )
    .bind(checkpoint_kind)
    .bind(checkpoint_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("read checkpoint frontier: {e}"))?;
    row.map(|(shard_id, tree_size, bytes)| {
        decode_frontier(&bytes).map(|frontier| (shard_id, tree_size, frontier))
    })
    .transpose()
}

/// Compute, fold-verify, and persist the frontier for an own checkpoint
/// whose leaves are in memory (the producer hook).
pub async fn store_own_frontier(
    conn: &mut sqlx::PgConnection,
    checkpoint_id: Uuid,
    shard_id: &str,
    root_hex: &str,
    leaves: &[Hash32],
) -> Result<(), String> {
    let frontier = frontier_cover(leaves).map_err(|e| format!("frontier cover: {e}"))?;
    store_frontier(
        conn,
        "own",
        checkpoint_id,
        shard_id,
        leaves.len() as i64,
        root_hex,
        &frontier,
    )
    .await
}

/// Outcome of [`backfill_own_frontiers`]: rows stored, and one message
/// per checkpoint whose frontier could not be generated or did not
/// fold to its signed root. Failures are reported, never skipped
/// silently — a non-folding frontier means leaf/checkpoint divergence.
#[derive(Debug, Default)]
pub struct FrontierBackfillReport {
    pub stored: usize,
    pub failures: Vec<String>,
}

/// Generate frontiers for existing format-3 own checkpoints that lack
/// one, from stored leaves, fold-checking each against its signed
/// root. Idempotent; a no-op once every checkpoint has a frontier.
pub async fn backfill_own_frontiers(pool: &PgPool) -> Result<FrontierBackfillReport, String> {
    let missing: Vec<(Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT c.id, c.shard_id, c.ledger_root, c.tree_size \
           FROM own_checkpoints c \
           LEFT JOIN checkpoint_frontiers f \
             ON f.checkpoint_kind = 'own' AND f.checkpoint_id = c.id \
          WHERE c.format_version = $1 AND c.shard_id IS NOT NULL AND f.checkpoint_id IS NULL \
          ORDER BY c.shard_id, c.tree_size",
    )
    .bind(super::own_checkpoint::FORMAT_VERSION)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query checkpoints missing frontiers: {e}"))?;

    let mut report = FrontierBackfillReport::default();
    let mut leaves_by_shard: HashMap<String, Result<Vec<Hash32>, String>> = HashMap::new();
    for (id, shard_id, root_hex, tree_size) in missing {
        if !leaves_by_shard.contains_key(&shard_id) {
            let loaded = async {
                let mut conn = pool
                    .acquire()
                    .await
                    .map_err(|e| format!("acquire connection: {e}"))?;
                let rows = load_shard_leaves(&mut conn, &shard_id).await?;
                tree_leaves(&rows)
            }
            .await;
            leaves_by_shard.insert(shard_id.clone(), loaded);
        }
        let outcome = (|| -> Result<Vec<Hash32>, String> {
            let leaves = leaves_by_shard[&shard_id].as_ref().map_err(Clone::clone)?;
            if tree_size < 0 || tree_size as usize > leaves.len() {
                return Err(format!(
                    "checkpoint tree_size {tree_size} exceeds {} stored leaves",
                    leaves.len()
                ));
            }
            frontier_cover(&leaves[..tree_size as usize])
                .map_err(|e| format!("frontier cover: {e}"))
        })();
        match outcome {
            Ok(frontier) => {
                let stored = match pool.acquire().await {
                    Ok(mut conn) => {
                        store_frontier(
                            &mut conn, "own", id, &shard_id, tree_size, &root_hex, &frontier,
                        )
                        .await
                    }
                    Err(e) => Err(format!("acquire connection: {e}")),
                };
                match stored {
                    Ok(()) => report.stored += 1,
                    Err(e) => report
                        .failures
                        .push(format!("checkpoint {id} shard {shard_id}: {e}")),
                }
            }
            Err(e) => report
                .failures
                .push(format!("checkpoint {id} shard {shard_id}: {e}")),
        }
    }
    Ok(report)
}

/// Startup wiring shared by both binaries: load + apply the pins file
/// (fail-closed), then backfill own-checkpoint frontiers with a
/// fold-check report. Pins errors are fatal to the caller; backfill
/// failures are logged loudly but do not block startup — the affected
/// checkpoints simply have no frontier until the divergence is fixed,
/// and PR-2 serving must treat a missing frontier as unservable.
pub async fn startup_anchor_store(pool: &PgPool) -> Result<(), String> {
    if let Some(pins) = load_anchor_pins_from_env()? {
        apply_anchor_pins(pool, &pins).await?;
        tracing::info!(pins = pins.len(), "checkpoint anchor pins applied");
    }
    match backfill_own_frontiers(pool).await {
        Ok(report) => {
            if report.stored > 0 {
                tracing::info!(
                    stored = report.stored,
                    "backfilled own-checkpoint frontiers"
                );
            }
            for failure in &report.failures {
                tracing::error!("frontier backfill: {failure}");
            }
        }
        Err(e) => tracing::error!("frontier backfill failed: {e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    /// Assert `r` failed, and for the stated reason.
    #[track_caller]
    fn assert_err_contains<T: std::fmt::Debug>(r: Result<T, String>, reason: &str) {
        let e = r.expect_err("expected a refusal");
        assert!(e.contains(reason), "refused for {e:?}, expected {reason:?}");
    }

    #[test]
    fn a_pins_file_is_read_only_through_its_own_path() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("pins.json");
        std::fs::write(&file, "[]").unwrap();
        assert_eq!(read_anchor_pins(&file).unwrap().len(), 0);

        std::fs::write(&file, vec![b' '; MAX_PINS_FILE_BYTES + 1]).unwrap();
        assert!(read_anchor_pins(&file).is_err(), "too large");
        assert!(read_anchor_pins(directory.path()).is_err(), "a directory");
        #[cfg(unix)]
        {
            std::fs::write(&file, "[]").unwrap();
            let link = directory.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_err_contains(read_anchor_pins(&link), "link");
        }
    }

    #[test]
    fn pins_parse_and_validate() {
        let json = format!(
            r#"[{{"signer_key_id":"{}","shard":"files","size":7,"root":"{}"}}]"#,
            hex64(1),
            hex64(2)
        );
        let pins = parse_anchor_pins(&json).unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].size, 7);

        // Duplicate (signer, shard) is a configuration error.
        let dup = format!(
            r#"[{{"signer_key_id":"{0}","shard":"files","size":7,"root":"{1}"}},
                {{"signer_key_id":"{0}","shard":"files","size":8,"root":"{1}"}}]"#,
            hex64(1),
            hex64(2)
        );
        assert!(parse_anchor_pins(&dup).unwrap_err().contains("twice"));

        // Unknown fields and uppercase hex fail closed.
        let unknown = format!(
            r#"[{{"signer_key_id":"{}","shard":"files","size":7,"root":"{}","extra":1}}]"#,
            hex64(1),
            hex64(2)
        );
        assert_err_contains(parse_anchor_pins(&unknown), "unknown field `extra`");
        let upper = format!(
            r#"[{{"signer_key_id":"{}","shard":"files","size":7,"root":"{}"}}]"#,
            hex64(0xab).to_uppercase(),
            hex64(2)
        );
        assert_err_contains(
            parse_anchor_pins(&upper),
            "signer_key_id must be 64 lowercase hex characters",
        );
        assert_err_contains(
            parse_anchor_pins("not json"),
            "anchor pins file is not valid",
        );
        assert_err_contains(parse_anchor_pins("{}"), "invalid type: map");
    }

    #[test]
    fn genesis_anchor_must_be_the_empty_tree() {
        let empty_root = hex::encode(empty_hashes()[SNAPSHOT_DEPTH]);
        validate_anchor_input(&hex64(1), "files", 0, &empty_root, "genesis").unwrap();
        let genesis = "genesis anchor must be size 0 with the empty-tree root";
        assert_err_contains(
            validate_anchor_input(&hex64(1), "files", 1, &empty_root, "genesis"),
            genesis,
        );
        assert_err_contains(
            validate_anchor_input(&hex64(1), "files", 0, &hex64(2), "genesis"),
            genesis,
        );
        assert_err_contains(
            validate_anchor_input(&hex64(1), "files", 0, &hex64(2), "wire"),
            "anchor source must be pin, tofu, or genesis, got \"wire\"",
        );
        assert_err_contains(
            validate_anchor_input(&hex64(1), "files", -1, &hex64(2), "pin"),
            "anchor size -1 outside",
        );
    }

    #[test]
    fn frontier_folds_to_root_and_tampering_fails() {
        let leaves: Vec<Hash32> = (0..13u8).map(|i| [i; 32]).collect();
        let root = olympus_crypto::snapshot_tree::compute_root(&leaves).unwrap();
        let frontier = frontier_cover(&leaves).unwrap();
        verify_frontier("files", 13, &hex::encode(root), &frontier).unwrap();

        // A mutated frontier hash must not fold to the signed root.
        let mut tampered = frontier.clone();
        tampered[0][0] ^= 1;
        assert_err_contains(
            verify_frontier("files", 13, &hex::encode(root), &tampered),
            "frontier does not fold to checkpoint root: path folds to a root that differs",
        );
        // Wrong size derives a different exact node count.
        assert_err_contains(
            verify_frontier("files", 12, &hex::encode(root), &frontier),
            "proof has 3 nodes; sizes derive exactly 2",
        );
        // Encode/decode round-trips and rejects ragged storage.
        assert_eq!(
            decode_frontier(&encode_frontier(&frontier)).unwrap(),
            frontier
        );
        assert_err_contains(decode_frontier(&[0u8; 33]), "stored frontier is 33 bytes");
        // The bound is one hash per level: 1024 bytes decodes, 1056 does not.
        assert_eq!(MAX_FRONTIER_BYTES, 1024);
        assert_eq!(decode_frontier(&[0u8; 1024]).unwrap().len(), SNAPSHOT_DEPTH);
        assert_err_contains(
            decode_frontier(&[0u8; 1056]),
            "stored frontier is 1056 bytes",
        );
    }

    #[test]
    fn frontier_derived_from_proof_equals_producer_frontier() {
        use olympus_crypto::snapshot_tree::{compute_root, consistency_nodes};
        // Exhaustive small sizes: derivation from proof nodes must equal
        // the producer frontier of the full tree, and fold to its root.
        for n in 0..=64usize {
            let leaves: Vec<Hash32> = (0..n as u8).map(|i| [i.wrapping_mul(7); 32]).collect();
            let expected = frontier_cover(&leaves).unwrap();
            let root = compute_root(&leaves).unwrap();
            for m in 0..n {
                let nodes = consistency_nodes(&leaves, m as u64).unwrap();
                let derived = frontier_from_proof(m as u64, n as u64, &nodes).unwrap();
                assert_eq!(derived, expected, "m={m} n={n}");
                verify_frontier("files", n as i64, &hex::encode(root), &derived).unwrap();
            }
            // Contiguous append: frontier(n-1) ++ [leaf] derives frontier(n).
            if n > 0 {
                let mut nodes = frontier_cover(&leaves[..n - 1]).unwrap();
                nodes.push(leaves[n - 1]);
                let derived = frontier_from_proof((n - 1) as u64, n as u64, &nodes).unwrap();
                assert_eq!(derived, expected, "append n={n}");
            }
        }
        // Wrong node count and size order refuse; a tampered node derives
        // a frontier that does not fold to the signed root (fail-closed
        // at store time, never persisted).
        assert!(frontier_from_proof(5, 13, &[[0u8; 32]]).is_err());
        assert!(frontier_from_proof(13, 5, &[]).is_err());
        // Empty proof (restatement) carries no nodes to derive from.
        assert!(frontier_from_proof(13, 13, &[]).is_err());
        let leaves: Vec<Hash32> = (0..13u8).map(|i| [i; 32]).collect();
        let root = compute_root(&leaves).unwrap();
        let mut nodes = consistency_nodes(&leaves, 5).unwrap();
        nodes[0] = [0xff; 32];
        let derived = frontier_from_proof(5, 13, &nodes).unwrap();
        assert!(verify_frontier("files", 13, &hex::encode(root), &derived).is_err());
    }
}
