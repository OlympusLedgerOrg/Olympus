//! Canonical "this node's own checkpoint" producer (format 3, ADR-0048 step 4).
//!
//! A checkpoint covers one shard's BLAKE3 snapshot tree at a size `n`. It
//! carries exactly one signature: SLH-DSA-SHA2-256s over the three v6 digests
//! of [`olympus_crypto::checkpoint_v6`] (the `OLY:SNAP:ROOT:V3` statement, the
//! `OLY:SNAPSHOT:PERSIST:V2` append transition and the `OLY:SMT:ROOT:V2`
//! parser-SMT root). Baby Jubjub signs nothing here any more, and records carry
//! no signature of their own: a record's evidence is its path under a
//! checkpoint-signed root, recomputed from the shard's leaves on demand.
//!
//! Rows of formats 1 and 2 (Poseidon root, BJJ statement signature) are
//! retired history. Every query here reads format 3 only, and [`fetch_by_id`]
//! refuses an older row with a reason that names the break.

use std::collections::HashMap;

use futures_util::TryStreamExt;
use olympus_crypto::checkpoint_v6::CheckpointV6;
use olympus_crypto::snapshot_tree::Hash32;
use sqlx::PgPool;
use uuid::Uuid;

use super::checkpoint_pin::{self, SigningPin};
use super::checkpoint_pq::CheckpointPqWire;
use crate::zk::snapshot::{parse_hash, record_leaf, SNAPSHOT_SUITE_BLAKE3};

/// The checkpoint format this module produces and reads.
pub const FORMAT_VERSION: i16 = 3;

/// Error text for a checkpoint row from before the BLAKE3 break.
pub const PRE_BLAKE3_REASON: &str = "checkpoint predates the BLAKE3 snapshot tree (ADR-0048): \
     its Poseidon root and Baby Jubjub signature are no longer verified";

/// Prefix of every error that means a stored format-3 row could not be read
/// as one (a field missing or malformed), as opposed to a failed query.
/// Readers answer it as a refusal (`409`/`503`), not a database error.
pub const MALFORMED_ROW_REASON: &str = "stored checkpoint row is malformed";

/// One persisted format-3 row in `own_checkpoints`.
#[derive(Debug, Clone)]
pub struct OwnCheckpointRow {
    pub id: Uuid,
    pub shard_id: String,
    /// The BLAKE3 snapshot root, 64 lowercase hex characters.
    pub ledger_root: String,
    pub tree_size: i64,
    pub checkpoint_timestamp: i64,
    /// [`olympus_crypto::checkpoint_v6::anchor_hash`]: what external anchors
    /// timestamp.
    pub anchor_hash: [u8; 32],
    pub pq_signature: CheckpointPqWire,
    // Migration 0042 columns, retired by the PQ-only cutover (ADR-0048
    // step-5 item 2): new rows always write NULL here — no Ed25519 key
    // signs `anchor_hash`, and the ingest key is never an anchor-signer
    // fallback. Historical rows keep whatever they pinned at emission;
    // the columns stay until a later cleanup migration drops them.
    pub ed25519_pubkey_hex: Option<String>,
    pub ed25519_signature_hex: Option<String>,
    /// Snapshot root at `tree_size - 1` (stored in `transition_original_root`).
    pub prior_root: String,
    /// The leaf appended at index `tree_size - 1` (stored in `transition_leaf`).
    pub appended_leaf: String,
    /// Its path, `{"path_elements": [hex; 32], "path_indices": [0|1; 32]}`
    /// (stored in `transition_path`).
    pub append_path: serde_json::Value,
    /// The shard's parser-SMT subtree root at this checkpoint (ADR-0044).
    pub blake3_smt_root: String,
    // ADR-0033 / migration 0061: M-of-N checkpoint-quorum parameters, pinned
    // once at first collection.
    pub checkpoint_quorum_threshold: Option<i32>,
    pub checkpoint_quorum_signers: Option<serde_json::Value>,
}

/// Everything an offline verifier needs from a checkpoint to check a proof
/// against its signed root: the signed fields and the SLH-DSA signature (the
/// append witness is only for checkpoint bundles). Field names match
/// `checkpoint_v6_vectors.json` in camelCase (the Monitor API's convention);
/// numbers the signature covers are strings.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointEvidence {
    pub checkpoint_id: String,
    pub format_version: String,
    pub shard_id: String,
    pub snapshot_root: String,
    pub size: String,
    pub signed_at_unix: String,
    pub prior_root: String,
    pub blake3_smt_root: String,
    pub pq_suite: &'static str,
    pub key_id_hex: String,
    pub signature_hex: String,
}

impl OwnCheckpointRow {
    /// The checkpoint fields an evidence response carries.
    pub fn evidence(&self) -> CheckpointEvidence {
        CheckpointEvidence {
            checkpoint_id: self.id.to_string(),
            format_version: FORMAT_VERSION.to_string(),
            shard_id: self.shard_id.clone(),
            snapshot_root: self.ledger_root.clone(),
            size: self.tree_size.to_string(),
            signed_at_unix: self.checkpoint_timestamp.to_string(),
            prior_root: self.prior_root.clone(),
            blake3_smt_root: self.blake3_smt_root.clone(),
            pq_suite: olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
            key_id_hex: self.pq_signature.key_id_hex.clone(),
            signature_hex: self.pq_signature.signature_hex.clone(),
        }
    }

    /// The signed fields, decoded.
    pub fn checkpoint(&self) -> Result<CheckpointV6, String> {
        let size = u64::try_from(self.tree_size).map_err(|_| "negative tree_size".to_owned())?;
        let signed_at_unix = u64::try_from(self.checkpoint_timestamp)
            .map_err(|_| "negative checkpoint_timestamp".to_owned())?;
        Ok(CheckpointV6 {
            shard_id: self.shard_id.clone(),
            snapshot_root: hash(&self.ledger_root, "ledger_root")?,
            size,
            signed_at_unix,
            prior_root: hash(&self.prior_root, "prior_root")?,
            blake3_smt_root: hash(&self.blake3_smt_root, "blake3_smt_root")?,
        })
    }

    /// The appended leaf and its path.
    pub fn append_witness(&self) -> Result<(Hash32, Vec<Hash32>, Vec<u8>), String> {
        let (siblings, bits) = parse_path(&self.append_path)?;
        Ok((hash(&self.appended_leaf, "appended_leaf")?, siblings, bits))
    }

    /// Verify the append path and the signature of a checkpoint this node
    /// produced, under the key the trust source grants at its timestamp:
    /// the operator's pin or the locally loaded key before genesis, the
    /// Active trust-list snapshot after (see
    /// [`super::checkpoint_pq::trusted_checkpoint_key`]). Also checks that
    /// the stored anchor hash is the one the signature implies.
    pub fn verify_own(&self) -> Result<(), String> {
        let checkpoint = self.checkpoint()?;
        let signature = self.pq_signature.decode()?;
        let key = super::checkpoint_pq::trusted_checkpoint_key(
            &signature.key_id,
            self.checkpoint_timestamp,
        )?;
        let (leaf, siblings, bits) = self.append_witness()?;
        olympus_crypto::checkpoint_v6::verify_checkpoint(
            &checkpoint,
            &leaf,
            &siblings,
            &bits,
            &key,
            &signature,
        )
        .map_err(|e| format!("checkpoint {}: {} ({})", self.id, e, e.code()))?;
        if olympus_crypto::checkpoint_v6::anchor_hash(&checkpoint, &signature) != self.anchor_hash {
            return Err(format!(
                "checkpoint {}: stored anchor_hash does not match its signed statement",
                self.id
            ));
        }
        Ok(())
    }
}

fn hash(s: &str, field: &'static str) -> Result<Hash32, String> {
    parse_hash(s, field).map_err(|e| e.to_string())
}

/// Parse a stored `{"path_elements", "path_indices"}` snapshot path.
/// The shard's tip as rebuilt and checked by [`fold_and_check_tip`].
struct FoldedTip {
    leaves: Vec<Hash32>,
    root: Hash32,
    siblings: Vec<Hash32>,
    bits: Vec<u8>,
    prior_root: Hash32,
}

/// Rebuild the snapshot tree from `rows` and check it, the parser-SMT
/// subtree and prior checkpoints before the tip is signed. CPU-only, so the
/// caller runs it on the blocking pool.
fn fold_and_check_tip(
    shard_id: &str,
    rows: &[ShardLeaf],
    stored_root: &str,
    stored_path: &serde_json::Value,
    parser_leaves: &[ParserSmtLeaf],
    smt_root: &[u8; 32],
    prior_candidates: Vec<Result<OwnCheckpointRow, String>>,
) -> Result<FoldedTip, String> {
    let leaves = tree_leaves(rows)?;
    let n = leaves.len();
    let (root, siblings, bits) =
        olympus_crypto::snapshot_tree::compute_path(&leaves, (n - 1) as u64)
            .map_err(|e| format!("rebuild snapshot tree: {e}"))?;
    if hex::encode(root) != stored_root
        || parse_path(stored_path)? != (siblings.clone(), bits.clone())
    {
        return Err(
            "stored snapshot root or path does not match the canonical ordered ledger leaves"
                .to_owned(),
        );
    }
    let prior_root = olympus_crypto::snapshot_tree::compute_root(&leaves[..n - 1])
        .map_err(|e| format!("rebuild prior snapshot root: {e}"))?;
    // Audit M3: never sign the stored depth-64 node hash on trust. Recompute
    // the shard subtree root from the leaf preimages matched above — key,
    // value_hash and shard_id against the snapshot rows, plus the full
    // provenance triple (parser_id, canonical_parser_version, model_hash)
    // the leaf hash binds — and refuse on any disagreement with the stored
    // node. Cost is linear in the shard's leaf count: one fold per distinct
    // internal node below depth 64, at most 192 node hashes per leaf.
    let recomputed = recompute_shard_subtree_root(shard_id, parser_leaves);
    ensure_recomputed_smt_root(shard_id, &recomputed, smt_root)?;
    // A consistent rewrite of provenance *and* the node chain passes the
    // check above, so also hold the leaves a previous verified checkpoint
    // already signed to that checkpoint's SMT root (see
    // `ensure_prior_checkpoint_continuity`).
    ensure_prior_checkpoint_continuity(shard_id, &leaves, parser_leaves, prior_candidates)?;
    Ok(FoldedTip {
        leaves,
        root,
        siblings,
        bits,
        prior_root,
    })
}

pub fn parse_path(v: &serde_json::Value) -> Result<(Vec<Hash32>, Vec<u8>), String> {
    let elements = v
        .get("path_elements")
        .and_then(|x| x.as_array())
        .ok_or("snapshot path: path_elements missing")?;
    let indices = v
        .get("path_indices")
        .and_then(|x| x.as_array())
        .ok_or("snapshot path: path_indices missing")?;
    let siblings = elements
        .iter()
        .map(|e| hash(e.as_str().unwrap_or(""), "path element"))
        .collect::<Result<Vec<_>, _>>()?;
    let bits = indices
        .iter()
        .map(|b| match b.as_u64() {
            Some(n @ (0 | 1)) => Ok(n as u8),
            _ => Err("snapshot path: path_indices entries must be 0 or 1".to_owned()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((siblings, bits))
}

/// Encode a path the way ingest stores it.
pub fn path_json(siblings: &[Hash32], bits: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "path_elements": siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "path_indices": bits,
    })
}

/// One committed record in a shard's snapshot tree.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ShardLeaf {
    pub snapshot_index: i64,
    pub snapshot_suite: Option<i16>,
    pub content_hash: String,
    pub original_root: String,
    pub record_type: String,
    pub record_id: String,
    pub version: i32,
}

/// Every committed record of `shard_id` in snapshot order. The predicate must
/// stay identical to the one ingest uses to assign the next index
/// (`api::ingest::files::snapshot::build_snapshot_in_tx`).
pub async fn load_shard_leaves(
    conn: &mut sqlx::PgConnection,
    shard_id: &str,
) -> Result<Vec<ShardLeaf>, String> {
    sqlx::query_as(
        "SELECT snapshot_index, snapshot_suite, content_hash, original_root,
                record_type, record_id, version
           FROM ingest_records
          WHERE shard_id = $1
            AND snapshot_committed = TRUE
            AND snapshot_index IS NOT NULL
            AND original_root IS NOT NULL
          ORDER BY snapshot_index ASC",
    )
    .bind(shard_id)
    .fetch_all(conn)
    .await
    .map_err(|e| format!("load snapshot leaves for shard {shard_id}: {e}"))
}

/// Load only the signed prefix for record evidence, not the shard's unsigned
/// tail. Keep the same commit predicate as [`load_shard_leaves`]. The index
/// range uses the existing (shard_id, snapshot_index) index; LIMIT bounds the
/// result even if corrupt storage contains duplicate indices. An extra row
/// beyond the expected size is a contradiction, never silently truncated.
/// Fetch directly from the pool so no connection is held during CPU work.
pub async fn load_signed_prefix(
    pool: &PgPool,
    shard_id: &str,
    size: i64,
) -> Result<Vec<ShardLeaf>, String> {
    if !(1..=olympus_crypto::snapshot_tree::SNAPSHOT_CAPACITY as i64).contains(&size) {
        return Err("signed prefix size is outside snapshot capacity".into());
    }
    sqlx::query_as(
        "SELECT snapshot_index, snapshot_suite, content_hash, original_root,
                record_type, record_id, version
           FROM ingest_records
          WHERE shard_id = $1
            AND snapshot_committed = TRUE
            AND snapshot_index < $2
            AND original_root IS NOT NULL
          ORDER BY snapshot_index ASC
          LIMIT ($2 + 1)",
    )
    .bind(shard_id)
    .bind(size)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("load signed prefix for shard {shard_id}: {e}"))
}

/// The tree leaves of `rows`, checking that indices run 0, 1, 2, … and that
/// every row belongs to the BLAKE3 lineage.
pub fn tree_leaves(rows: &[ShardLeaf]) -> Result<Vec<Hash32>, String> {
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            if row.snapshot_index != i as i64 {
                return Err(format!(
                    "snapshot indices are not contiguous at position {i} (stored {})",
                    row.snapshot_index
                ));
            }
            if row.snapshot_suite != Some(SNAPSHOT_SUITE_BLAKE3) {
                return Err(format!(
                    "record at snapshot index {i} belongs to the retired Poseidon snapshot \
                     tree; reset the development database (ADR-0048)"
                ));
            }
            record_leaf(&row.content_hash, &row.original_root).map_err(|e| e.to_string())
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct LatestSnapshot {
    shard_id: String,
    snapshot_root: String,
    snapshot_index: i64,
    snapshot_size: i64,
    snapshot_path: serde_json::Value,
}

/// Build and persist a checkpoint for the most recently ingested shard tip.
///
/// Returns `Ok(None)` when there is nothing to checkpoint yet, or when the
/// parser SMT has not caught up with the snapshot tree.
pub async fn build_and_persist(
    pool: &PgPool,
    pq_key: Option<&std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
) -> Result<Option<OwnCheckpointRow>, String> {
    let shard: Option<String> = sqlx::query_scalar(
        "SELECT shard_id
           FROM ingest_records
          WHERE snapshot_suite = $1
            AND snapshot_committed = TRUE
          ORDER BY ts DESC
          LIMIT 1",
    )
    .bind(SNAPSHOT_SUITE_BLAKE3)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest snapshot shard: {e}"))?;
    match shard {
        Some(shard) => build_and_persist_for_shard(pool, pq_key, &shard).await,
        None => Ok(None),
    }
}

/// Build and persist a checkpoint for every shard that needs one: each shard
/// holding records no checkpoint covers yet, plus the most recently ingested
/// shard (so an unchanged tip is re-offered for anchoring, as before).
///
/// A shard that defers or fails is logged and skipped, so it never blocks the
/// others. `Err` only when the shards cannot be listed. Returns the rows
/// produced or reused, one per shard, in shard order.
pub async fn build_and_persist_pending(
    pool: &PgPool,
    pq_key: Option<&std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
) -> Result<Vec<OwnCheckpointRow>, String> {
    let mut rows = Vec::new();
    if let Some(key) = pq_key {
        if let Err(e) = pin_existing_checkpoints(pool, key).await {
            tracing::warn!("could not pin existing checkpoints: {e}");
        }
    }
    for shard in shards_awaiting_checkpoint(pool).await? {
        match build_and_persist_for_shard(pool, pq_key, &shard).await {
            Ok(Some(row)) => rows.push(row),
            Ok(None) => {}
            Err(e) => tracing::warn!(shard_id = %shard, "checkpoint skipped for this shard: {e}"),
        }
    }
    Ok(rows)
}

/// Whether the trust source grants the checkpoint key `key_id` at this
/// instant (see [`super::checkpoint_pq::trusted_checkpoint_key`]).
fn ensure_key_trusted_now(key_id: &Hash32) -> Result<(), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before the unix epoch".to_owned())?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "system clock is past i64 seconds".to_owned())?;
    super::checkpoint_pq::trusted_checkpoint_key(key_id, now).map(|_| ())
}

fn signing_key_id(
    key: &olympus_crypto::signature_envelope::SlhDsaSigningKey,
) -> Result<Hash32, String> {
    let public: [u8; 64] = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| "checkpoint key must be 64 bytes")?;
    Ok(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&public))
}

/// Pin the newest checkpoint of every shard this key signed before pins
/// existed. Without it an idle shard would stay unpinned until it next grew.
async fn pin_existing_checkpoints(
    pool: &PgPool,
    key: &olympus_crypto::signature_envelope::SlhDsaSigningKey,
) -> Result<(), String> {
    super::checkpoint_pq::register_local_key(key);
    let key_id = signing_key_id(key)?;
    for shard in checkpointed_shards(pool).await? {
        if let Err(e) = pin_existing_checkpoint(pool, &key_id, &shard).await {
            tracing::warn!(shard_id = %shard, "could not pin the existing checkpoint: {e}");
        }
    }
    Ok(())
}

async fn pin_existing_checkpoint(
    pool: &PgPool,
    key_id: &Hash32,
    shard: &str,
) -> Result<(), String> {
    let pins = checkpoint_pin::directory();
    if checkpoint_pin::read(&pins, key_id, shard)?.is_some() {
        return Ok(());
    }
    let newest = latest_verified_for_shard(pool, super::CHECKPOINT_SCOPE_SHARD, shard).await?;
    let Some(row) = newest.filter(|r| r.pq_signature.key_id_hex == hex::encode(key_id)) else {
        return Ok(());
    };
    let signed = row.checkpoint()?;
    let pin = SigningPin {
        size: signed.size,
        snapshot_root: signed.snapshot_root,
        smt_root: signed.blake3_smt_root,
    };
    checkpoint_pin::advance(&pins, key_id, shard, None, pin)
}

/// The shards [`build_and_persist_pending`] visits, in shard order: every
/// shard whose BLAKE3 tree is larger than its largest checkpoint, plus the
/// most recently ingested shard.
pub async fn shards_awaiting_checkpoint(pool: &PgPool) -> Result<Vec<String>, String> {
    sqlx::query_scalar(
        "SELECT r.shard_id
           FROM ingest_records r
          WHERE r.snapshot_suite = $1
            AND r.snapshot_committed = TRUE
          GROUP BY r.shard_id
         HAVING MAX(r.snapshot_size) > COALESCE(
                  (SELECT MAX(c.tree_size) FROM own_checkpoints c
                    WHERE c.format_version = $2
                      AND c.checkpoint_scope = 'shard'
                      AND c.shard_id = r.shard_id), 0)
             OR r.shard_id = (SELECT l.shard_id FROM ingest_records l
                               WHERE l.snapshot_suite = $1
                                 AND l.snapshot_committed = TRUE
                               ORDER BY l.ts DESC LIMIT 1)
          ORDER BY r.shard_id",
    )
    .bind(SNAPSHOT_SUITE_BLAKE3)
    .bind(FORMAT_VERSION)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query shards awaiting a checkpoint: {e}"))
}

/// Build and persist a checkpoint for one shard's current tip.
///
/// Same contract as [`build_and_persist`], for a caller that names the shard
/// (tests that must not race other shards' ingests use it directly).
pub async fn build_and_persist_for_shard(
    pool: &PgPool,
    pq_key: Option<&std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey>>,
    shard_id: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    let pq_key = pq_key.ok_or("a persisted SLH-DSA key is required before checkpointing")?;
    // Idempotent: lets `verify_own` below check this node's rows when no pin
    // is configured (the cron also registers it at startup).
    super::checkpoint_pq::register_local_key(pq_key);
    let snap: Option<LatestSnapshot> = sqlx::query_as(
        "SELECT shard_id, snapshot_root, snapshot_index, snapshot_size, snapshot_path
           FROM ingest_records
          WHERE shard_id = $2
            AND original_root IS NOT NULL
            AND snapshot_root  IS NOT NULL
            AND snapshot_index IS NOT NULL
            AND snapshot_size  IS NOT NULL
            AND snapshot_path  IS NOT NULL
            AND snapshot_suite = $1
            AND snapshot_committed = TRUE
          ORDER BY snapshot_index DESC
          LIMIT 1",
    )
    .bind(SNAPSHOT_SUITE_BLAKE3)
    .bind(shard_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest snapshot: {e}"))?;
    let Some(snap) = snap else {
        return Ok(None);
    };
    if !crate::api::ingest::sanitize_shard(&snap.shard_id) {
        return Err(format!(
            "latest snapshot has invalid shard_id {:?}; refusing to sign or anchor it",
            snap.shard_id
        ));
    }
    if snap.snapshot_size <= 0 || snap.snapshot_index != snap.snapshot_size - 1 {
        return Err(
            "latest snapshot is not the canonical final leaf of a non-empty tree".to_owned(),
        );
    }

    // One REPEATABLE READ transaction, so the snapshot leaves and the BLAKE3
    // SMT subtree root describe the same committed instant (PR #1631 review).
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("open snapshot-consistency transaction: {e}"))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("set REPEATABLE READ isolation: {e}"))?;
    let rows = load_shard_leaves(&mut tx, &snap.shard_id).await?;
    if rows.len() as i64 != snap.snapshot_size {
        return Err(format!(
            "snapshot_size={} but shard has {} committed indexed leaves; refusing an \
             incomplete witness",
            snap.snapshot_size,
            rows.len()
        ));
    }
    let Some(parser_leaves) = load_parser_smt_leaves(&mut tx, &snap.shard_id, &rows).await? else {
        // Error, not warn: the shard emits no checkpoint until the trees
        // agree. The anchor cron's parser-SMT backfill retries a transient
        // commit failure each tick; a deferral that persists past it is a
        // conflicting or missing leaf that needs an operator (V8 audit).
        tracing::error!(
            shard_id = %snap.shard_id,
            tree_size = snap.snapshot_size,
            "checkpoint deferred: parser SMT and snapshot tree cover different records"
        );
        return Ok(None);
    };
    let smt_root = shard_subtree_root_in_tx(&mut tx, &snap.shard_id).await?;
    let prior_candidates =
        load_prior_checkpoint_candidates(&mut tx, &snap.shard_id, snap.snapshot_size).await?;
    tx.commit()
        .await
        .map_err(|e| format!("commit snapshot-consistency transaction: {e}"))?;

    // Every check below is a fold linear in the shard's size, so they run
    // together on the blocking pool, after the read transaction commits (the
    // checkpoint describes the captured instant either way), instead of on a
    // runtime worker (V8 audit, ledger cost).
    let shard_id = snap.shard_id.clone();
    let (stored_root, stored_path) = (snap.snapshot_root.clone(), snap.snapshot_path.clone());
    let key_id = signing_key_id(pq_key)?;
    // Refuse before folding, advancing the pin or signing: a key the trust
    // source does not grant now (a pin past its `valid_until`, a trust-list
    // window that has closed) must produce no signature at all (audit
    // A5-P2-2). `verify_own` below re-checks at the timestamp actually signed.
    ensure_key_trusted_now(&key_id).map_err(|e| {
        format!(
            "refusing to sign a checkpoint for shard {}: {e}",
            snap.shard_id
        )
    })?;
    let FoldedTip {
        leaves,
        root,
        siblings,
        bits,
        prior_root,
    } = super::fold_lane::fold(move || {
        let pins = checkpoint_pin::directory();
        let pin = checkpoint_pin::read(&pins, &key_id, &shard_id)?;
        let tip = fold_and_check_tip(
            &shard_id,
            &rows,
            &stored_root,
            &stored_path,
            &parser_leaves,
            &smt_root,
            prior_candidates,
        )?;
        // The checkpoints compared above roll back with the database; the pin
        // does not.
        if let Some(pin) = &pin {
            ensure_signing_pin_continuity(&shard_id, &tip.leaves, &parser_leaves, pin)?;
        }
        // Written before the signature exists, so a crash in between can leave
        // a pin without a checkpoint but never a checkpoint without a pin. The
        // records it names are already committed, so the next tick signs them.
        let next = SigningPin {
            size: tip.leaves.len() as u64,
            snapshot_root: tip.root,
            smt_root,
        };
        checkpoint_pin::advance(&pins, &key_id, &shard_id, pin, next)?;
        Ok::<_, String>(tip)
    })
    .await??;
    let n = leaves.len();

    // Dedup: an unchanged tip reuses its row. The cron is the sole, serialized
    // producer, so check-then-insert needs no extra locking; the partial
    // unique index below is the fail-closed backstop (CKPT-1).
    if let Some(existing) = fetch_existing_for_snapshot(
        pool,
        &snap.shard_id,
        &snap.snapshot_root,
        snap.snapshot_size,
    )
    .await?
    {
        ensure_smt_root_reusable(&existing, &smt_root)?;
        // A reused row is re-offered for anchoring: hold it to the same bar
        // as a fresh one.
        existing.verify_own()?;
        // Phase 3 PR-1 (D2): a pre-frontier row reused here gains its
        // persisted frontier now; identical re-store is a no-op.
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| format!("acquire connection: {e}"))?;
        super::anchor_store::store_own_frontier(
            &mut conn,
            existing.id,
            &existing.shard_id,
            &existing.ledger_root,
            &leaves,
        )
        .await?;
        return Ok(Some(existing));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before the unix epoch; refusing to sign".to_owned())?
        .as_secs();
    let checkpoint = CheckpointV6 {
        shard_id: snap.shard_id.clone(),
        snapshot_root: root,
        size: n as u64,
        signed_at_unix: now,
        prior_root,
        blake3_smt_root: smt_root,
    };
    let key = std::sync::Arc::clone(pq_key);
    let to_sign = checkpoint.clone();
    let signature =
        tokio::task::spawn_blocking(move || super::checkpoint_pq::sign_v6(&key, &to_sign))
            .await
            .map_err(|e| format!("checkpoint signing task: {e}"))??;
    let anchor_hash = olympus_crypto::checkpoint_v6::anchor_hash(&checkpoint, &signature);
    let pq_signature = CheckpointPqWire {
        key_id_hex: hex::encode(signature.key_id),
        signature_hex: hex::encode(&signature.signature),
    };
    // PQ-only: the retired Ed25519 columns are NULL on every new row.
    let (ed25519_pubkey_hex, ed25519_signature_hex) = (None, None);

    let row = OwnCheckpointRow {
        id: Uuid::new_v4(),
        shard_id: snap.shard_id,
        ledger_root: snap.snapshot_root,
        tree_size: snap.snapshot_size,
        checkpoint_timestamp: now as i64,
        anchor_hash,
        pq_signature,
        ed25519_pubkey_hex,
        ed25519_signature_hex,
        prior_root: hex::encode(prior_root),
        appended_leaf: hex::encode(leaves[n - 1]),
        append_path: path_json(&siblings, &bits),
        blake3_smt_root: hex::encode(smt_root),
        checkpoint_quorum_threshold: None,
        checkpoint_quorum_signers: None,
    };
    // Refuse to persist anything this node could not itself verify.
    row.verify_own()?;

    // The checkpoint and its frontier commit together: a frontier-write
    // failure rolls the INSERT back, so no checkpoint is published without
    // the frontier that proof serving needs.
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("open checkpoint transaction: {e}"))?;
    let result = sqlx::query(
        "INSERT INTO own_checkpoints
            (id, format_version, checkpoint_scope, shard_id,
             ledger_root, tree_size, checkpoint_timestamp, anchor_hash,
             ed25519_pubkey_hex, ed25519_signature_hex,
             transition_original_root, transition_leaf, transition_path,
             blake3_smt_root, pq_signature, dedup_enforced)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, TRUE)
         ON CONFLICT (format_version, checkpoint_scope, shard_id, ledger_root, tree_size)
         WHERE dedup_enforced IS TRUE
         DO NOTHING",
    )
    .bind(row.id)
    .bind(FORMAT_VERSION)
    .bind(super::CHECKPOINT_SCOPE_SHARD)
    .bind(&row.shard_id)
    .bind(&row.ledger_root)
    .bind(row.tree_size)
    .bind(row.checkpoint_timestamp)
    .bind(&row.anchor_hash[..])
    .bind(row.ed25519_pubkey_hex.as_deref())
    .bind(row.ed25519_signature_hex.as_deref())
    .bind(&row.prior_root)
    .bind(&row.appended_leaf)
    .bind(&row.append_path)
    .bind(&row.blake3_smt_root)
    .bind(sqlx::types::Json(&row.pq_signature))
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("insert own_checkpoints: {e}"))?;

    if result.rows_affected() == 0 {
        drop(tx);
        // A row for this (shard, root, size) appeared concurrently: return the
        // survivor instead of the discarded one (CKPT-1).
        return match fetch_existing_for_snapshot(
            pool,
            &row.shard_id,
            &row.ledger_root,
            row.tree_size,
        )
        .await?
        {
            Some(existing) => {
                ensure_smt_root_reusable(&existing, &smt_root)?;
                existing.verify_own()?;
                let mut conn = pool
                    .acquire()
                    .await
                    .map_err(|e| format!("acquire connection: {e}"))?;
                super::anchor_store::store_own_frontier(
                    &mut conn,
                    existing.id,
                    &existing.shard_id,
                    &existing.ledger_root,
                    &leaves,
                )
                .await?;
                Ok(Some(existing))
            }
            None => Err(format!(
                "own_checkpoints INSERT hit ON CONFLICT for (shard_id={}, ledger_root={}, \
                 tree_size={}) but no surviving row could be re-fetched (CKPT-1)",
                row.shard_id, row.ledger_root, row.tree_size
            )),
        };
    }
    // Phase 3 PR-1 (D2): persist the frontier cover with the checkpoint,
    // fold-verified against the signed root before store.
    super::anchor_store::store_own_frontier(
        &mut tx,
        row.id,
        &row.shard_id,
        &row.ledger_root,
        &leaves,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| format!("commit checkpoint transaction: {e}"))?;
    Ok(Some(row))
}

/// `SELECT <every column CheckpointDbRow reads> FROM own_checkpoints <tail>`,
/// as a static string (sqlx refuses dynamically built SQL).
macro_rules! select_checkpoints {
    ($tail:literal) => {
        concat!(
            "SELECT id, format_version, shard_id, ledger_root, tree_size,
                    checkpoint_timestamp, anchor_hash, ed25519_pubkey_hex, ed25519_signature_hex,
                    transition_original_root, transition_leaf, transition_path, blake3_smt_root,
                    checkpoint_quorum_threshold, checkpoint_quorum_signers, pq_signature
               FROM own_checkpoints ",
            $tail
        )
    };
}

#[derive(sqlx::FromRow)]
struct CheckpointDbRow {
    id: Uuid,
    format_version: i16,
    shard_id: Option<String>,
    ledger_root: String,
    tree_size: i64,
    checkpoint_timestamp: i64,
    anchor_hash: Vec<u8>,
    ed25519_pubkey_hex: Option<String>,
    ed25519_signature_hex: Option<String>,
    transition_original_root: Option<String>,
    transition_leaf: Option<String>,
    transition_path: Option<serde_json::Value>,
    blake3_smt_root: Option<String>,
    checkpoint_quorum_threshold: Option<i32>,
    checkpoint_quorum_signers: Option<serde_json::Value>,
    // Untyped, so a malformed value is reported after the format check (a
    // legacy row is named as such) and as a malformed row, not a query error.
    pq_signature: Option<serde_json::Value>,
}

fn row_to_own_checkpoint(r: CheckpointDbRow) -> Result<OwnCheckpointRow, String> {
    if r.format_version != FORMAT_VERSION {
        return Err(format!("{PRE_BLAKE3_REASON} (format {})", r.format_version));
    }
    let anchor_hash: [u8; 32] = r.anchor_hash.as_slice().try_into().map_err(|_| {
        format!(
            "{MALFORMED_ROW_REASON}: own_checkpoints.anchor_hash is {} bytes; expected 32",
            r.anchor_hash.len()
        )
    })?;
    let missing = |c: &str| format!("{MALFORMED_ROW_REASON}: checkpoint {} lacks {c}", r.id);
    let pq_signature: CheckpointPqWire = serde_json::from_value(
        r.pq_signature.ok_or_else(|| missing("pq_signature"))?,
    )
    .map_err(|e| {
        format!(
            "{MALFORMED_ROW_REASON}: checkpoint {} pq_signature: {e}",
            r.id
        )
    })?;
    Ok(OwnCheckpointRow {
        id: r.id,
        shard_id: r.shard_id.ok_or_else(|| missing("shard_id"))?,
        ledger_root: r.ledger_root,
        tree_size: r.tree_size,
        checkpoint_timestamp: r.checkpoint_timestamp,
        anchor_hash,
        pq_signature,
        ed25519_pubkey_hex: r.ed25519_pubkey_hex,
        ed25519_signature_hex: r.ed25519_signature_hex,
        prior_root: r
            .transition_original_root
            .ok_or_else(|| missing("transition_original_root"))?,
        appended_leaf: r
            .transition_leaf
            .ok_or_else(|| missing("transition_leaf"))?,
        append_path: r
            .transition_path
            .ok_or_else(|| missing("transition_path"))?,
        blake3_smt_root: r
            .blake3_smt_root
            .ok_or_else(|| missing("blake3_smt_root"))?,
        checkpoint_quorum_threshold: r.checkpoint_quorum_threshold,
        checkpoint_quorum_signers: r.checkpoint_quorum_signers,
    })
}

/// Fetch one row by id, of any format. An older-format row is an error naming
/// the BLAKE3 break, so a bundle request for it explains itself.
pub async fn fetch_by_id(pool: &PgPool, id: Uuid) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(select_checkpoints!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("query own_checkpoint by id: {e}"))?;
    row.map(row_to_own_checkpoint).transpose()
}

/// The newest format-3 checkpoint of any shard (federation gossip).
pub async fn fetch_latest_gossipable(pool: &PgPool) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1
          ORDER BY checkpoint_timestamp DESC, id DESC LIMIT 1"
    ))
    .bind(FORMAT_VERSION)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest own_checkpoint: {e}"))?;
    row.map(row_to_own_checkpoint).transpose()
}

/// The newest checkpoint for one shard (ADR-0021 Monitor API "get-sth").
pub async fn latest_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    Ok(list_recent_for_shard(pool, checkpoint_scope, shard_id, 1)
        .await?
        .into_iter()
        .next())
}

/// Recent checkpoints for one shard, largest tree first (the tree is
/// append-only, so that is the newest state; a clock step cannot reorder it),
/// capped at `limit`.
pub async fn list_recent_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    limit: i64,
) -> Result<Vec<OwnCheckpointRow>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2 AND shard_id = $3
          ORDER BY tree_size DESC, checkpoint_timestamp DESC, id DESC LIMIT $4"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query recent own_checkpoints for shard: {e}"))?;
    rows.into_iter().map(row_to_own_checkpoint).collect()
}

/// How many malformed/unverifiable rows a verified-only reader scans past
/// before giving up. Bounded so a database full of planted rows cannot turn
/// one monitor request into unbounded SLH-DSA verifications (Slice 10);
/// one planted huge-`tree_size` row — the Slice 5 shadowing case — is
/// skipped well inside the bound.
pub const MAX_UNVERIFIED_SKIPPED: i64 = 16;

/// Keep the first `limit` candidates that decode and verify, logging and
/// skipping the rest. Split from the queries so the planted-row behaviour
/// is unit-testable without a database or a signing key.
fn retain_verified(
    candidates: Vec<Result<OwnCheckpointRow, String>>,
    limit: usize,
    verify: impl Fn(&OwnCheckpointRow) -> Result<(), String>,
) -> Vec<OwnCheckpointRow> {
    let mut kept = Vec::new();
    for candidate in candidates {
        if kept.len() >= limit {
            break;
        }
        match candidate {
            Ok(row) => match verify(&row) {
                Ok(()) => kept.push(row),
                Err(e) => tracing::warn!(
                    checkpoint = %row.id,
                    shard_id = %row.shard_id,
                    tree_size = row.tree_size,
                    "skipping unverifiable own checkpoint row: {e}"
                ),
            },
            Err(e) => tracing::warn!("skipping malformed own checkpoint row: {e}"),
        }
    }
    kept
}

fn verified_rows(
    candidates: Vec<Result<OwnCheckpointRow, String>>,
    limit: usize,
) -> Vec<OwnCheckpointRow> {
    retain_verified(candidates, limit, |row| row.verify_own())
}

/// [`list_recent_for_shard`], verified-only (Phase 3 PR-6): rows that fail
/// [`OwnCheckpointRow::verify_own`] — signature, append witness or stored
/// anchor hash — are skipped and logged, never served, so a planted
/// huge-`tree_size` row cannot shadow the real checkpoint on the monitor
/// surface. Scans at most `limit + MAX_UNVERIFIED_SKIPPED` candidates.
pub async fn list_recent_verified_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    limit: i64,
) -> Result<Vec<OwnCheckpointRow>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2 AND shard_id = $3
          ORDER BY tree_size DESC, checkpoint_timestamp DESC, id DESC LIMIT $4"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(limit + MAX_UNVERIFIED_SKIPPED)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query recent own_checkpoints for shard: {e}"))?;
    Ok(verified_rows(
        rows.into_iter().map(row_to_own_checkpoint).collect(),
        limit.max(0) as usize,
    ))
}

/// The newest *verified* checkpoint for one shard: the monitor "get-sth"
/// row. Unlike the absence route — which must refuse rather than fall
/// back to an older root — latest/list serving skips unverifiable rows,
/// because the signed checkpoint it does serve is self-authenticating
/// evidence and the planted row gains nothing by being skipped.
pub async fn latest_verified_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    Ok(
        list_recent_verified_for_shard(pool, checkpoint_scope, shard_id, 1)
            .await?
            .into_iter()
            .next(),
    )
}

/// Every shard holding a format-3 checkpoint, in shard order.
pub async fn checkpointed_shards(pool: &PgPool) -> Result<Vec<String>, String> {
    sqlx::query_scalar(
        "SELECT DISTINCT shard_id FROM own_checkpoints
          WHERE format_version = $1 AND checkpoint_scope = $2 AND shard_id IS NOT NULL
          ORDER BY shard_id",
    )
    .bind(FORMAT_VERSION)
    .bind(super::CHECKPOINT_SCOPE_SHARD)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query checkpointed shards: {e}"))
}

/// The verified checkpoint at exactly `tree_size` for one shard, for
/// consistency-proof serving. Unverifiable rows at that size are skipped;
/// two *verified* rows signing different roots at one size are own-
/// checkpoint equivocation and fail closed rather than picking one.
pub async fn verified_at_size_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2
            AND shard_id = $3 AND tree_size = $4
          ORDER BY checkpoint_timestamp DESC, id DESC LIMIT $5"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(tree_size)
    .bind(MAX_UNVERIFIED_SKIPPED + 1)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query own_checkpoint at size: {e}"))?;
    let verified = verified_rows(
        rows.into_iter().map(row_to_own_checkpoint).collect(),
        (MAX_UNVERIFIED_SKIPPED + 1) as usize,
    );
    let mut roots = verified.iter().map(|r| &r.ledger_root);
    if let Some(first) = roots.next() {
        if roots.any(|r| r != first) {
            return Err(format!(
                "multiple verified own checkpoint roots at shard {shard_id} size \
                 {tree_size}; refusing to serve proofs from an equivocated size"
            ));
        }
    }
    Ok(verified.into_iter().next())
}

/// The newest checkpoint for one shard whose signed parser-SMT root is exactly
/// `blake3_smt_root_hex` (ADR-0045 step 5). A proof against an older signed
/// root stays valid evidence, since the ledger is insert-only.
pub async fn smt_attestation_for_shard_root(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    blake3_smt_root_hex: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2
            AND shard_id = $3 AND blake3_smt_root = $4
          ORDER BY checkpoint_timestamp DESC, id DESC LIMIT 1"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(blake3_smt_root_hex)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query own_checkpoint by SMT root: {e}"))?;
    row.map(row_to_own_checkpoint).transpose()
}

/// The earliest checkpoint for one shard with `tree_size >= min_tree_size`:
/// the first that can cover the leaf at that position (ADR-0021 MMD evidence).
pub async fn first_covering_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    min_tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2
            AND shard_id = $3 AND tree_size >= $4
          ORDER BY checkpoint_timestamp ASC, id ASC LIMIT 1"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(min_tree_size)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query first covering own_checkpoint: {e}"))?;
    row.map(row_to_own_checkpoint).transpose()
}

/// [`first_covering_for_shard`], verified-only, ordered by size first: the
/// first covering checkpoint is the smallest tree that can contain the
/// leaf, and an unverifiable row — planted huge, or backdated to look
/// early — is skipped and logged instead of flipping MMD coverage
/// (Phase 3 PR-6). Scans at most `MAX_UNVERIFIED_SKIPPED + 1` candidates.
pub async fn first_covering_verified_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    min_tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = $2
            AND shard_id = $3 AND tree_size >= $4
          ORDER BY tree_size ASC, checkpoint_timestamp ASC, id ASC LIMIT $5"
    ))
    .bind(FORMAT_VERSION)
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(min_tree_size)
    .bind(MAX_UNVERIFIED_SKIPPED + 1)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query first covering own_checkpoint: {e}"))?;
    Ok(
        verified_rows(rows.into_iter().map(row_to_own_checkpoint).collect(), 1)
            .into_iter()
            .next(),
    )
}

async fn fetch_existing_for_snapshot(
    pool: &PgPool,
    shard_id: &str,
    ledger_root: &str,
    tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = 'shard'
            AND shard_id = $2 AND ledger_root = $3 AND tree_size = $4
            AND dedup_enforced IS TRUE
          ORDER BY checkpoint_timestamp DESC LIMIT 1"
    ))
    .bind(FORMAT_VERSION)
    .bind(shard_id)
    .bind(ledger_root)
    .bind(tree_size)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query existing own_checkpoint: {e}"))?;
    row.map(row_to_own_checkpoint).transpose()
}

/// Refuse to reuse a row whose signed SMT root differs from the one just
/// read. Re-signing the same (root, size) with another SMT root would
/// equivocate, so this is an error; the next ingest yields a fresh row.
fn ensure_smt_root_reusable(
    row: &OwnCheckpointRow,
    captured_root: &[u8; 32],
) -> Result<(), String> {
    let captured_hex = hex::encode(captured_root);
    if row.blake3_smt_root == captured_hex {
        return Ok(());
    }
    Err(format!(
        "existing own_checkpoint {} for (shard_id={}, tree_size={}) signs BLAKE3 SMT root {}, \
         but the matched parser SMT root is {captured_hex}; refusing to reuse or re-sign it",
        row.id, row.shard_id, row.tree_size, row.blake3_smt_root,
    ))
}

/// One parser-SMT leaf preimage for a snapshot record, as stored in
/// `smt_leaves`. `snapshot_index` is the record's position in the shard's
/// snapshot tree, so the leaves a prior checkpoint covered can be selected
/// back out (see [`ensure_prior_checkpoint_continuity`]).
#[derive(Debug, Clone)]
struct ParserSmtLeaf {
    key: [u8; 32],
    value_hash: [u8; 32],
    parser_id: String,
    canonical_parser_version: String,
    model_hash: String,
    snapshot_index: usize,
}

/// File ingest commits the snapshot tree and the parser SMT separately, so a
/// database snapshot may hold only the first write. Compare the actual leaves
/// before signing; the bookkeeping flag can lag the SMT.
///
/// Returns the shard's leaf preimages in key order when the parser SMT
/// covers exactly the snapshot records (same key, `value_hash` and
/// `shard_id` for each), or `None` when the two trees cover different
/// records and checkpointing must defer. The provenance triple has no
/// snapshot-side counterpart to compare against — it is bound by folding it
/// into the recomputed root (audit M3) — but a matched leaf whose triple
/// could never have been written (empty or NUL-bearing, both refused by the
/// SMT write path) is an error, not a deferral. Proof verification also
/// refuses empty provenance fields.
async fn load_parser_smt_leaves(
    tx: &mut sqlx::PgConnection,
    shard_id: &str,
    rows: &[ShardLeaf],
) -> Result<Option<Vec<ParserSmtLeaf>>, String> {
    use olympus_crypto::{record_key, smt::shard_record_key};

    let mut expected = HashMap::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let version = u64::try_from(row.version)
            .map_err(|_| "negative version in canonical snapshot record".to_owned())?;
        let identity = record_key(&row.record_type, &row.record_id, version);
        let key = shard_record_key(shard_id, &identity);
        let value_hash = hash(&row.content_hash, "content_hash")?;
        if expected.insert(key, (value_hash, index)).is_some() {
            return Err("duplicate parser SMT key in canonical snapshot".to_owned());
        }
    }

    // The primary-key range covers precisely the prefix whose root is signed.
    let first = shard_record_key(shard_id, &[0; 32]);
    let last = shard_record_key(shard_id, &[u8::MAX; 32]);
    let mut stored = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, String, String, String, String)>(
        "SELECT key, value_hash, shard_id, parser_id, canonical_parser_version, model_hash \
           FROM smt_leaves WHERE key >= $1 AND key <= $2 ORDER BY key ASC",
    )
    .bind(first.as_slice())
    .bind(last.as_slice())
    .fetch(&mut *tx);
    let mut leaves = Vec::with_capacity(rows.len());
    while let Some((key, value_hash, stored_shard, parser_id, cpv, model_hash)) = stored
        .try_next()
        .await
        .map_err(|e| format!("read parser SMT shard leaves: {e}"))?
    {
        let Some((expected_hash, snapshot_index)) = expected.remove(key.as_slice()) else {
            return Ok(None);
        };
        if stored_shard != shard_id || expected_hash.as_slice() != value_hash.as_slice() {
            return Ok(None);
        }
        let key: [u8; 32] = key
            .try_into()
            .map_err(|v: Vec<u8>| format!("smt_leaves.key is {} bytes; expected 32", v.len()))?;
        validate_provenance_field("parser_id", &parser_id)?;
        validate_provenance_field("canonical_parser_version", &cpv)?;
        validate_provenance_field("model_hash", &model_hash)?;
        leaves.push(ParserSmtLeaf {
            key,
            value_hash: expected_hash,
            parser_id,
            canonical_parser_version: cpv,
            model_hash,
            snapshot_index,
        });
    }
    if expected.is_empty() {
        Ok(Some(leaves))
    } else {
        Ok(None)
    }
}

/// A provenance field the SMT write path would have refused: empty (the leaf
/// hash requires non-empty fields, ADR-0003/0004) or NUL-bearing.
fn validate_provenance_field(field: &'static str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.contains('\0') {
        return Err(format!(
            "smt_leaves.{field} is empty or contains NUL; refusing to sign a checkpoint \
             over a provenance triple the SMT write path could not have committed"
        ));
    }
    Ok(())
}

/// Recompute the shard's depth-64 SMT subtree root from leaf preimages
/// alone, folding the canonical `leaf_hash` (which binds shard, key,
/// value_hash and the full provenance triple) up the 192 levels below the
/// shard prefix. `leaves` must be in key order and all belong to
/// `shard_id`; an empty slice yields the empty-subtree hash at that depth.
///
/// The fold walks the sorted leaves as a binary trie — one `node_hash` per
/// distinct internal node below depth 64, empty siblings from the
/// precomputed empty-subtree table — so it allocates no per-node paths and
/// costs at most 192 node hashes per leaf, less where leaves share
/// prefixes. It must agree with `PersistentSmt::shard_subtree_root` and
/// `olympus_crypto::smt::SparseMerkleTree::shard_subtree_root` for the same
/// leaves; the unit tests pin that against the in-memory tree.
fn recompute_shard_subtree_root(shard_id: &str, leaves: &[ParserSmtLeaf]) -> [u8; 32] {
    use olympus_crypto::smt::{empty_subtree_hash, SHARD_PREFIX_BITS, SMT_DEPTH};

    let hashed: Vec<([u8; 32], [u8; 32])> = leaves
        .iter()
        .map(|leaf| {
            (
                leaf.key,
                olympus_crypto::leaf_hash(
                    shard_id.as_bytes(),
                    &leaf.key,
                    &leaf.value_hash,
                    leaf.parser_id.as_bytes(),
                    leaf.canonical_parser_version.as_bytes(),
                    leaf.model_hash.as_bytes(),
                ),
            )
        })
        .collect();

    fn bit(key: &[u8; 32], depth: usize) -> u8 {
        (key[depth / 8] >> (7 - (depth % 8))) & 1
    }

    fn subtree(leaves: &[([u8; 32], [u8; 32])], depth: usize) -> [u8; 32] {
        if leaves.is_empty() {
            return empty_subtree_hash(SMT_DEPTH - depth);
        }
        if leaves.len() == 1 {
            // Fold the lone leaf up to `depth`, empty sibling at each level.
            let (key, mut current) = leaves[0];
            for child_depth in (depth + 1..=SMT_DEPTH).rev() {
                let empty = empty_subtree_hash(SMT_DEPTH - child_depth);
                current = if bit(&key, child_depth - 1) == 0 {
                    olympus_crypto::node_hash(&current, &empty)
                } else {
                    olympus_crypto::node_hash(&empty, &current)
                };
            }
            return current;
        }
        let split = leaves.partition_point(|(key, _)| bit(key, depth) == 0);
        let left = subtree(&leaves[..split], depth + 1);
        let right = subtree(&leaves[split..], depth + 1);
        olympus_crypto::node_hash(&left, &right)
    }

    subtree(&hashed, SHARD_PREFIX_BITS)
}

/// Refuse to sign when the root recomputed from the leaf preimages is not
/// the stored depth-64 `smt_nodes` hash: either the provenance triple (or
/// another leaf field) was altered without updating the node chain, or the
/// node chain was altered without the leaves. The two cannot be told apart
/// from the root alone, so the reason names both.
fn ensure_recomputed_smt_root(
    shard_id: &str,
    recomputed: &[u8; 32],
    stored: &[u8; 32],
) -> Result<(), String> {
    if recomputed == stored {
        return Ok(());
    }
    Err(format!(
        "parser SMT root mismatch for shard {shard_id}: root {} recomputed from smt_leaves \
         (key, value_hash, shard_id, parser_id, canonical_parser_version, model_hash) does \
         not match the stored smt_nodes depth-64 root {}; refusing to sign a checkpoint \
         over unverified provenance/node state",
        hex::encode(recomputed),
        hex::encode(stored),
    ))
}

/// Existing format-3 checkpoint rows for the shard up to and including
/// the current size, newest size first. Bound the read so malformed
/// rows cannot turn one checkpoint tick into unbounded SLH-DSA
/// verifications.
async fn load_prior_checkpoint_candidates(
    tx: &mut sqlx::PgConnection,
    shard_id: &str,
    tree_size: i64,
) -> Result<Vec<Result<OwnCheckpointRow, String>>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(select_checkpoints!(
        "WHERE format_version = $1 AND checkpoint_scope = 'shard'
            AND shard_id = $2 AND tree_size >= 1 AND tree_size <= $3
          ORDER BY tree_size DESC, checkpoint_timestamp DESC, id DESC LIMIT $4"
    ))
    .bind(FORMAT_VERSION)
    .bind(shard_id)
    .bind(tree_size)
    .bind(MAX_UNVERIFIED_SKIPPED + 1)
    .fetch_all(tx)
    .await
    .map_err(|e| format!("query prior own_checkpoints for shard: {e}"))?;
    Ok(rows.into_iter().map(row_to_own_checkpoint).collect())
}

/// Hold the leaves a previous checkpoint already signed to that checkpoint.
///
/// [`ensure_recomputed_smt_root`] catches a provenance rewrite that leaves
/// the node chain stale (and vice versa), but a consistent rewrite of both
/// recomputes cleanly. The only in-database anchor against that is the
/// newest *verified* prior checkpoint for the shard: its signed SMT root
/// commits the provenance of the first `tree_size` records, and the parser
/// SMT is write-once, so those leaves must still fold to it. At the current
/// size, both roots must match a retained verified checkpoint before reuse.
/// Only an empty candidate set permits a first checkpoint. If the bounded
/// read returns rows but no verified anchor, defer without signing.
///
/// If restored state conflicts with a retained valid signature, pause
/// publication for the shard and preserve the checkpoint and its external
/// evidence. Compare independently retained copies. Resume this shard only
/// from state that matches its signed history; if that is impossible, start
/// a separately identified and independently pinned shard without claiming
/// continuity. Never delete a signed checkpoint to make this check pass.
fn ensure_prior_checkpoint_continuity(
    shard_id: &str,
    snapshot_leaves: &[Hash32],
    parser_leaves: &[ParserSmtLeaf],
    candidates: Vec<Result<OwnCheckpointRow, String>>,
) -> Result<(), String> {
    if candidates.is_empty() {
        return Ok(());
    }
    let verified = verified_rows(candidates, (MAX_UNVERIFIED_SKIPPED + 1) as usize);
    let Some(prior_size) = verified.iter().map(|r| r.tree_size).max() else {
        return Err(format!(
            "checkpoint deferred for shard {shard_id}: retained checkpoint rows were found, \
             but no anchor verified in the bounded candidate window; refusing to sign"
        ));
    };
    let at_size: Vec<&OwnCheckpointRow> = verified
        .iter()
        .filter(|r| r.tree_size == prior_size)
        .collect();
    let prior = at_size[0];
    if at_size
        .iter()
        .any(|r| r.ledger_root != prior.ledger_root || r.blake3_smt_root != prior.blake3_smt_root)
    {
        return Err(format!(
            "multiple verified own checkpoint roots at shard {shard_id} size {prior_size}; \
             refusing to sign over an equivocated prior checkpoint"
        ));
    }
    check_prior_anchor(shard_id, snapshot_leaves, parser_leaves, prior)
}

/// The continuity comparison against one verified prior checkpoint: the
/// covered snapshot leaves must still fold to its signed snapshot root and
/// the covered parser-SMT leaves (provenance triple included) to its signed
/// SMT root.
fn check_prior_anchor(
    shard_id: &str,
    snapshot_leaves: &[Hash32],
    parser_leaves: &[ParserSmtLeaf],
    prior: &OwnCheckpointRow,
) -> Result<(), String> {
    let prior_size = prior.tree_size;
    let covered = usize::try_from(prior_size)
        .map_err(|_| "prior checkpoint tree_size does not fit usize".to_owned())?;
    if covered > snapshot_leaves.len() {
        return Err(format!(
            "prior verified checkpoint {} for shard {shard_id} covers {prior_size} records, \
             more than the current snapshot; refusing to sign",
            prior.id
        ));
    }
    let covered_root = olympus_crypto::snapshot_tree::compute_root(&snapshot_leaves[..covered])
        .map_err(|e| format!("rebuild covered snapshot root: {e}"))?;
    if hex::encode(covered_root) != prior.ledger_root {
        return Err(format!(
            "prior verified checkpoint {} for shard {shard_id} at size {prior_size} signs \
             snapshot root {}, but the first {prior_size} snapshot leaves now fold to {}; \
             refusing to sign over altered checkpointed records",
            prior.id,
            prior.ledger_root,
            hex::encode(covered_root),
        ));
    }
    let covered_leaves: Vec<ParserSmtLeaf> = parser_leaves
        .iter()
        .filter(|leaf| leaf.snapshot_index < covered)
        .cloned()
        .collect();
    if covered_leaves.len() != covered {
        return Err(format!(
            "prior verified checkpoint {} for shard {shard_id} covers {prior_size} records, \
             but only {} parser SMT leaves match them; refusing to sign",
            prior.id,
            covered_leaves.len()
        ));
    }
    let recomputed = recompute_shard_subtree_root(shard_id, &covered_leaves);
    if hex::encode(recomputed) != prior.blake3_smt_root {
        return Err(format!(
            "prior verified checkpoint {} for shard {shard_id} at size {prior_size} signs \
             BLAKE3 SMT root {}, but the covered parser SMT leaves now recompute to {}; \
             refusing to sign over altered checkpointed provenance/node state",
            prior.id,
            prior.blake3_smt_root,
            hex::encode(recomputed),
        ));
    }
    Ok(())
}

/// The same comparison against the pin kept outside the database: the first
/// `pin.size` records must still fold to both roots this key already signed.
fn ensure_signing_pin_continuity(
    shard_id: &str,
    snapshot_leaves: &[Hash32],
    parser_leaves: &[ParserSmtLeaf],
    pin: &SigningPin,
) -> Result<(), String> {
    let records = snapshot_leaves.len();
    let covered = match usize::try_from(pin.size) {
        Ok(covered) if covered <= records => covered,
        _ => return Err(checkpoint_pin::rollback(shard_id, pin, records as u64)),
    };
    let snapshot_root = olympus_crypto::snapshot_tree::compute_root(&snapshot_leaves[..covered])
        .map_err(|e| format!("rebuild pinned snapshot root: {e}"))?;
    let covered_leaves: Vec<ParserSmtLeaf> = parser_leaves
        .iter()
        .filter(|leaf| leaf.snapshot_index < covered)
        .cloned()
        .collect();
    if snapshot_root != pin.snapshot_root
        || recompute_shard_subtree_root(shard_id, &covered_leaves) != pin.smt_root
    {
        return Err(checkpoint_pin::conflict(shard_id, pin));
    }
    Ok(())
}

/// Read the shard's BLAKE3 SMT subtree root inside `tx`, at the same node
/// address as `smt::PersistentSmt::shard_subtree_root`. The snapshot is
/// non-empty and its leaves matched in this transaction, so a missing node is
/// an error.
async fn shard_subtree_root_in_tx(
    tx: &mut sqlx::PgConnection,
    shard_id: &str,
) -> Result<[u8; 32], String> {
    let prefix = olympus_crypto::smt::shard_prefix(shard_id);
    let hash: Vec<u8> =
        sqlx::query_scalar("SELECT hash FROM smt_nodes WHERE depth = $1 AND path_bits = $2")
            .bind(olympus_crypto::smt::SHARD_PREFIX_BITS as i16)
            .bind(prefix.as_slice())
            .fetch_one(tx)
            .await
            .map_err(|e| format!("read nonempty BLAKE3 SMT shard subtree root: {e}"))?;
    hash.try_into()
        .map_err(|v: Vec<u8>| format!("smt_nodes.hash is {} bytes; expected 32", v.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: i64, suite: Option<i16>) -> ShardLeaf {
        let h = |s: String| blake3::hash(s.as_bytes()).to_hex().to_string();
        ShardLeaf {
            snapshot_index: i,
            snapshot_suite: suite,
            content_hash: h(format!("c{i}")),
            original_root: h(format!("o{i}")),
            record_type: "file".into(),
            record_id: format!("r{i}"),
            version: 1,
        }
    }

    #[test]
    fn tree_leaves_requires_contiguous_blake3_rows() {
        let ok = vec![leaf(0, Some(3)), leaf(1, Some(3))];
        assert_eq!(tree_leaves(&ok).unwrap().len(), 2);
        let gap = vec![leaf(0, Some(3)), leaf(2, Some(3))];
        assert!(tree_leaves(&gap).unwrap_err().contains("not contiguous"));
        let legacy = vec![leaf(0, None)];
        assert!(tree_leaves(&legacy)
            .unwrap_err()
            .contains("retired Poseidon"));
    }

    #[test]
    fn fold_and_check_tip_refuses_a_stored_root_or_path_the_leaves_do_not_rebuild() {
        let rows = vec![leaf(0, Some(3)), leaf(1, Some(3)), leaf(2, Some(3))];
        let leaves = tree_leaves(&rows).unwrap();
        let (root, siblings, bits) =
            olympus_crypto::snapshot_tree::compute_path(&leaves, 2).unwrap();
        let path = path_json(&siblings, &bits);
        let check = |stored_root: &str, stored_path: &serde_json::Value| {
            fold_and_check_tip(
                "s",
                &rows,
                stored_root,
                stored_path,
                &[],
                &[0; 32],
                Vec::new(),
            )
            .err()
            .unwrap_or_default()
        };
        let mismatch = "does not match the canonical ordered ledger leaves";
        assert!(check(&hex::encode([7u8; 32]), &path).contains(mismatch));
        let mut wrong_bits = bits.clone();
        wrong_bits[0] ^= 1;
        assert!(check(&hex::encode(root), &path_json(&siblings, &wrong_bits)).contains(mismatch));
        // Root and path agree, so the fold reaches the SMT check, which the
        // empty parser leaves cannot satisfy against a zero stored root.
        let past = check(&hex::encode(root), &path);
        assert!(past.contains("parser SMT root mismatch"), "{past}");
    }

    #[test]
    fn path_json_round_trips() {
        let sibs = vec![[1u8; 32], [2u8; 32]];
        let bits = vec![0u8, 1];
        assert_eq!(parse_path(&path_json(&sibs, &bits)).unwrap(), (sibs, bits));
        let bad = serde_json::json!({"path_elements": [], "path_indices": [2]});
        assert!(parse_path(&bad)
            .unwrap_err()
            .contains("path_indices entries must be 0 or 1"));
        let missing = serde_json::json!({"path_elements": []});
        assert!(parse_path(&missing)
            .unwrap_err()
            .contains("path_indices missing"));
    }

    fn db_row(format_version: i16, pq_signature: Option<serde_json::Value>) -> CheckpointDbRow {
        let h = "11".repeat(32);
        CheckpointDbRow {
            id: Uuid::nil(),
            format_version,
            shard_id: Some("files".into()),
            ledger_root: h.clone(),
            tree_size: 1,
            checkpoint_timestamp: 1,
            anchor_hash: vec![0; 32],
            ed25519_pubkey_hex: None,
            ed25519_signature_hex: None,
            transition_original_root: Some(h.clone()),
            transition_leaf: Some(h.clone()),
            transition_path: Some(path_json(&[], &[])),
            blake3_smt_root: Some(h),
            checkpoint_quorum_threshold: None,
            checkpoint_quorum_signers: None,
            pq_signature,
        }
    }

    /// A legacy row is named as pre-BLAKE3 whatever its pq_signature holds;
    /// a format-3 row with an unreadable field is a malformed row, never a
    /// query error.
    #[test]
    fn row_decoding_names_legacy_and_malformed_rows() {
        let junk = Some(serde_json::json!({"unexpected": true}));
        let e = row_to_own_checkpoint(db_row(2, junk.clone())).unwrap_err();
        assert!(e.starts_with(PRE_BLAKE3_REASON), "{e}");
        let e = row_to_own_checkpoint(db_row(3, junk)).unwrap_err();
        assert!(e.starts_with(MALFORMED_ROW_REASON), "{e}");
        let e = row_to_own_checkpoint(db_row(3, None)).unwrap_err();
        assert!(
            e.starts_with(MALFORMED_ROW_REASON) && e.contains("pq_signature"),
            "{e}"
        );
        let ok = serde_json::json!({"key_id_hex": "22".repeat(32), "signature_hex": "ab"});
        assert!(row_to_own_checkpoint(db_row(3, Some(ok))).is_ok());
    }

    fn own_row(tree_size: i64) -> OwnCheckpointRow {
        let h = "11".repeat(32);
        OwnCheckpointRow {
            id: Uuid::new_v4(),
            shard_id: "files".into(),
            ledger_root: h.clone(),
            tree_size,
            checkpoint_timestamp: 1,
            anchor_hash: [0; 32],
            pq_signature: CheckpointPqWire {
                key_id_hex: "22".repeat(32),
                signature_hex: "ab".into(),
            },
            ed25519_pubkey_hex: None,
            ed25519_signature_hex: None,
            prior_root: h.clone(),
            appended_leaf: h.clone(),
            append_path: path_json(&[], &[]),
            blake3_smt_root: h,
            checkpoint_quorum_threshold: None,
            checkpoint_quorum_signers: None,
        }
    }

    /// Phase 3 PR-6: a planted huge-`tree_size` row (and a malformed one)
    /// ahead of the real checkpoint is skipped, not served and not fatal —
    /// the real row still fills the page. The verifier here is the test's
    /// stand-in for `verify_own`: only sizes the node actually signed pass.
    #[test]
    fn retain_verified_skips_planted_and_malformed_rows() {
        let candidates = vec![
            Ok(own_row(1_000_000)),
            Err(format!("{MALFORMED_ROW_REASON}: planted")),
            Ok(own_row(5)),
            Ok(own_row(3)),
        ];
        let kept = retain_verified(candidates, 2, |row| {
            if row.tree_size <= 5 {
                Ok(())
            } else {
                Err("signature:invalid_signature".into())
            }
        });
        assert_eq!(
            kept.iter().map(|r| r.tree_size).collect::<Vec<_>>(),
            vec![5, 3],
            "the planted huge row must not shadow the signed checkpoints"
        );
    }

    #[test]
    fn retain_verified_stops_at_limit_without_verifying_the_rest() {
        let verified = std::cell::Cell::new(0);
        let kept = retain_verified(vec![Ok(own_row(5)), Ok(own_row(3))], 1, |_| {
            verified.set(verified.get() + 1);
            Ok(())
        });
        assert_eq!(kept.len(), 1);
        assert_eq!(verified.get(), 1, "no verification past the page limit");
    }
    /// Parser-SMT leaves for `shard`, in key order, with distinct keys and
    /// provenance, plus the in-memory reference tree's shard root for them.
    fn parser_leaves(shard: &str, n: usize) -> (Vec<ParserSmtLeaf>, [u8; 32]) {
        use olympus_crypto::smt::{shard_record_key, SparseMerkleTree};
        let mut leaves: Vec<ParserSmtLeaf> = (0..n)
            .map(|i| {
                let identity = olympus_crypto::record_key("file", &format!("r{i}"), 1);
                ParserSmtLeaf {
                    key: shard_record_key(shard, &identity),
                    value_hash: *blake3::hash(format!("content-{i}").as_bytes()).as_bytes(),
                    parser_id: format!("parser-{i}@1.0.0"),
                    canonical_parser_version: "v1".into(),
                    model_hash: "none".into(),
                    snapshot_index: i,
                }
            })
            .collect();
        leaves.sort_by_key(|leaf| leaf.key);
        let mut reference = SparseMerkleTree::new();
        for leaf in &leaves {
            reference.update(
                leaf.key,
                leaf.value_hash,
                shard,
                &leaf.parser_id,
                &leaf.canonical_parser_version,
                &leaf.model_hash,
            );
        }
        (leaves, reference.shard_subtree_root(shard))
    }

    /// Audit M3: the recomputed root is the reference tree's root for the
    /// genuine leaves (including the singleton and empty cases), so the
    /// producer's fold is the canonical one, not a look-alike.
    #[test]
    fn recomputed_smt_root_matches_reference_tree() {
        for n in [0, 1, 2, 5, 17] {
            let (leaves, reference_root) = parser_leaves("files", n);
            assert_eq!(
                recompute_shard_subtree_root("files", &leaves),
                reference_root,
                "n={n}"
            );
            assert!(ensure_recomputed_smt_root("files", &reference_root, &reference_root).is_ok());
        }
    }

    /// Audit M3 negative cases: altering any one provenance field, or the
    /// stored node root, makes the recomputed root disagree with the stored
    /// depth-64 root, and the refusal names that disagreement. (Which side
    /// moved cannot be told from the root alone; the reason says so by
    /// naming the leaf fields and the stored node.)
    #[test]
    fn tampered_provenance_or_node_root_is_refused() {
        let (leaves, stored_root) = parser_leaves("files", 5);
        type Tampering = (&'static str, fn(&mut ParserSmtLeaf));
        let tamperings: [Tampering; 3] = [
            ("parser_id", |leaf| leaf.parser_id = "false-parser".into()),
            ("canonical_parser_version", |leaf| {
                leaf.canonical_parser_version = "v999".into()
            }),
            ("model_hash", |leaf| leaf.model_hash = "false-model".into()),
        ];
        for (field, tamper) in tamperings {
            let mut tampered = leaves.clone();
            tamper(&mut tampered[0]);
            let recomputed = recompute_shard_subtree_root("files", &tampered);
            assert_ne!(recomputed, stored_root, "{field} must move the root");
            let err = ensure_recomputed_smt_root("files", &recomputed, &stored_root)
                .expect_err("tampered provenance must be refused");
            assert!(
                err.contains("does not match the stored smt_nodes depth-64 root")
                    && err.contains(field)
                    && err.contains("refusing to sign"),
                "{field}: {err}"
            );
        }
        // The node side alone: genuine leaves, altered stored root.
        let recomputed = recompute_shard_subtree_root("files", &leaves);
        let mut altered_node = stored_root;
        altered_node[0] ^= 1;
        let err = ensure_recomputed_smt_root("files", &recomputed, &altered_node)
            .expect_err("tampered node root must be refused");
        assert!(
            err.contains("does not match the stored smt_nodes depth-64 root"),
            "{err}"
        );
        // A provenance value the write path could not have committed is
        // named by field.
        for field in ["parser_id", "canonical_parser_version", "model_hash"] {
            for bad in ["", "a\0b"] {
                let err = validate_provenance_field(field, bad).unwrap_err();
                assert!(
                    err.contains(field) && err.contains("refusing to sign"),
                    "{err}"
                );
            }
            assert!(validate_provenance_field(field, "fine").is_ok());
        }
    }

    #[test]
    fn continuity_distinguishes_first_checkpoint_from_unresolved_history() {
        assert!(ensure_prior_checkpoint_continuity("files", &[], &[], Vec::new()).is_ok());
        let malformed = (0..=MAX_UNVERIFIED_SKIPPED)
            .map(|_| Err("test row failed to decode".to_owned()))
            .collect();
        let err = ensure_prior_checkpoint_continuity("files", &[], &[], malformed)
            .expect_err("retained rows without a verified anchor must block signing");
        assert!(err.contains("no anchor verified in the bounded candidate window"));
    }

    /// Audit M3, consistent-rewrite case: provenance and the node chain
    /// altered together recompute cleanly against each other, so the leaves
    /// a prior verified checkpoint signed are held to that checkpoint's
    /// root. Here the prior row is fabricated with the genuine covered
    /// roots (its signature is not what this check reads; candidate
    /// verification is `verified_rows`' job, tested above), so this pins
    /// the continuity comparison itself.
    #[test]
    fn prior_checkpoint_continuity_catches_consistent_rewrite() {
        let shard = "files";
        let (leaves, _full_root) = parser_leaves(shard, 5);
        let snapshot_leaves: Vec<Hash32> = (0..5)
            .map(|i| *blake3::hash(format!("snap-{i}").as_bytes()).as_bytes())
            .collect();
        let covered = 3;
        let covered_leaves: Vec<ParserSmtLeaf> = leaves
            .iter()
            .filter(|leaf| leaf.snapshot_index < covered)
            .cloned()
            .collect();
        let mut prior = own_row(covered as i64);
        prior.shard_id = shard.into();
        prior.ledger_root = hex::encode(
            olympus_crypto::snapshot_tree::compute_root(&snapshot_leaves[..covered]).unwrap(),
        );
        prior.blake3_smt_root = hex::encode(recompute_shard_subtree_root(shard, &covered_leaves));

        // Genuine control: covered leaves unchanged, newer leaves added.
        check_prior_anchor(shard, &snapshot_leaves, &leaves, &prior)
            .expect("genuine covered leaves pass continuity");

        // Rewrite one covered leaf's provenance. Its recomputed root now
        // disagrees with the prior signed root even though a matching node
        // chain would satisfy `ensure_recomputed_smt_root`.
        let mut tampered = leaves.clone();
        let covered_leaf = tampered
            .iter_mut()
            .find(|leaf| leaf.snapshot_index == 0)
            .unwrap();
        covered_leaf.parser_id = "false-parser".into();
        let err = check_prior_anchor(shard, &snapshot_leaves, &tampered, &prior)
            .expect_err("rewritten checkpointed provenance must be refused");
        assert!(
            err.contains("prior verified checkpoint")
                && err.contains("altered checkpointed provenance"),
            "{err}"
        );

        // Altering a covered snapshot leaf is refused on the snapshot root.
        let mut moved_snapshot = snapshot_leaves.clone();
        moved_snapshot[0][0] ^= 1;
        let err = check_prior_anchor(shard, &moved_snapshot, &leaves, &prior)
            .expect_err("altered checkpointed record must be refused");
        assert!(err.contains("altered checkpointed records"), "{err}");
    }
}
