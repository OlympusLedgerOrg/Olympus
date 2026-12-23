// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! A committed record's snapshot-tree evidence (ADR-0048 step 4): its leaf,
//! its path under the newest checkpoint that covers it, and that checkpoint's
//! SLH-DSA signature.
//!
//! Records carry no signature of their own. Evidence for the record at
//! `snapshot_index = i` exists once a checkpoint of size `n > i` is signed: the
//! path is recomputed from the shard's first `n` leaves, so it folds to the
//! root that checkpoint signs, and `olympus_crypto::checkpoint_v6::verify_record`
//! checks both. Until then the record is `Pending`, not invalid.
//!
//! Shared by `POST /ingest/proofs/verify` (verdict only),
//! `GET /monitor/proof/{content_hash}` and
//! `GET /ingest/records/hash/{hash}/inclusion` (the raw evidence), and
//! `GET /monitor/mmd/{content_hash}` (the row), so none of them can disagree
//! about which row a hash names or what its evidence is. The BLAKE3
//! parser-SMT routes use [`fetch_record_identity_row`] for the same reason.

use olympus_crypto::snapshot_tree::Hash32;
use sqlx::PgPool;
use time::PrimitiveDateTime;

use crate::anchoring::own_checkpoint::{self, OwnCheckpointRow};
use crate::zk::snapshot::{record_leaf, SNAPSHOT_SUITE_BLAKE3};

/// One `ingest_records` row's snapshot-relevant columns, as stored.
#[derive(sqlx::FromRow)]
pub(crate) struct SnapshotRow {
    pub(crate) proof_id: String,
    pub(crate) shard_id: String,
    pub(crate) record_type: String,
    pub(crate) content_hash: String,
    /// Ingest-commit time (server clock, naive UTC), the "MMD clock start" for
    /// `api::monitor::mmd`.
    pub(crate) ts: PrimitiveDateTime,
    pub(crate) original_root: Option<String>,
    pub(crate) snapshot_index: Option<i64>,
    pub(crate) snapshot_size: Option<i64>,
    pub(crate) snapshot_suite: Option<i16>,
}

/// Fetch the earliest-committed row for `content_hash` (per-shard-unique only:
/// audit A1, earliest wins), or `None` if the hash isn't in the ledger.
pub(crate) async fn fetch_snapshot_row(
    pool: &PgPool,
    content_hash: &str,
) -> Result<Option<SnapshotRow>, sqlx::Error> {
    sqlx::query_as::<_, SnapshotRow>(
        "SELECT proof_id, shard_id, record_type, content_hash, ts, original_root, \
                snapshot_index, snapshot_size, snapshot_suite \
         FROM ingest_records WHERE content_hash = $1 \
         ORDER BY ts ASC, proof_id ASC LIMIT 1",
    )
    .bind(content_hash)
    .fetch_optional(pool)
    .await
}

/// One row's identity columns: enough to rebuild the parser-SMT key
/// (`shard_record_key(shard_id, record_key(record_type, record_id, version))`).
#[derive(sqlx::FromRow)]
pub(crate) struct RecordIdentityRow {
    pub(crate) shard_id: String,
    pub(crate) record_type: String,
    pub(crate) record_id: String,
    pub(crate) version: i32,
}

/// Same earliest-wins selection as [`fetch_snapshot_row`].
pub(crate) async fn fetch_record_identity_row(
    pool: &PgPool,
    content_hash: &str,
) -> Result<Option<RecordIdentityRow>, sqlx::Error> {
    sqlx::query_as::<_, RecordIdentityRow>(
        "SELECT shard_id, record_type, record_id, version \
         FROM ingest_records WHERE content_hash = $1 \
         ORDER BY ts ASC, proof_id ASC LIMIT 1",
    )
    .bind(content_hash)
    .fetch_optional(pool)
    .await
}

/// Why a known row has no servable evidence yet.
pub(crate) fn pending_detail(record_type: &str) -> &'static str {
    if record_type != "file" && record_type != "redaction" {
        "Record exists but has no snapshot: non-file records (legacy JSON commits \
         from the pre-H-5 route) are not in the snapshot tree."
    } else {
        "Record exists but has no snapshot yet: legacy row from before atomic \
         ingest. Re-upload the original bytes through /ingest/files."
    }
}

/// Reason given for a record from the retired Poseidon snapshot tree.
pub(crate) const PRE_BLAKE3_RECORD: &str = "Record was committed under the retired Poseidon \
     snapshot tree, which this node no longer verifies (ADR-0048). Reset the development \
     database and re-ingest to get BLAKE3 evidence.";

/// Why a record's evidence could not be produced.
#[derive(Debug)]
pub(crate) enum EvidenceError {
    /// The hash is not in the ledger.
    NotFound,
    /// Known record, no evidence yet (or never: legacy rows). Not a rejection.
    Pending(&'static str),
    /// The stored state contradicts itself. Logged; the detail is safe to show.
    Invalid(String),
    Database(String),
    /// The shared admission budget is exhausted or unavailable. Retry.
    Busy(&'static str),
}

/// A record's evidence under a signed checkpoint.
pub(crate) struct RecordEvidence {
    pub(crate) row: SnapshotRow,
    pub(crate) original_root: String,
    pub(crate) leaf: Hash32,
    pub(crate) index: u64,
    pub(crate) siblings: Vec<Hash32>,
    pub(crate) bits: Vec<u8>,
    pub(crate) checkpoint: OwnCheckpointRow,
    /// Whether `verify_record` accepts the path and the checkpoint signature
    /// under this node's pinned (or own) checkpoint key.
    pub(crate) server_reports_valid: bool,
}

/// Load `content_hash`'s evidence under the newest checkpoint of its shard.
pub(crate) async fn load_record_evidence(
    pool: &PgPool,
    content_hash: &str,
) -> Result<RecordEvidence, EvidenceError> {
    let row = fetch_snapshot_row(pool, content_hash)
        .await
        .map_err(|e| EvidenceError::Database(e.to_string()))?
        .ok_or(EvidenceError::NotFound)?;
    evidence_for_row(pool, row).await
}

/// [`load_record_evidence`] for a row the caller already fetched, so a caller
/// that reports the row's identity uses the same read as the verdict.
pub(crate) async fn evidence_for_row(
    pool: &PgPool,
    row: SnapshotRow,
) -> Result<RecordEvidence, EvidenceError> {
    let (Some(original_root), Some(index)) = (row.original_root.clone(), row.snapshot_index) else {
        return Err(EvidenceError::Pending(pending_detail(&row.record_type)));
    };
    if row.snapshot_suite != Some(SNAPSHOT_SUITE_BLAKE3) {
        return Err(EvidenceError::Pending(PRE_BLAKE3_RECORD));
    }
    let index = u64::try_from(index)
        .map_err(|_| EvidenceError::Invalid("Stored snapshot_index is negative.".into()))?;
    let leaf = record_leaf(&row.content_hash, &original_root)
        .map_err(|e| EvidenceError::Invalid(format!("Stored record leaf: {e}")))?;

    // Admit before checkpoint signature verification or any shard-sized
    // allocation. A cancelled request awaiting a running blocking fold
    // leaves its slot with the worker.
    let permit = crate::anchoring::fold_lane::acquire_shared_fold()
        .await
        .map_err(EvidenceError::Busy)?;

    // Verified-only (Phase 3 PR-6): a planted huge-`tree_size` row is
    // skipped and logged instead of shadowing the signed checkpoint that
    // actually covers this record.
    let checkpoint = own_checkpoint::latest_verified_for_shard(
        pool,
        crate::anchoring::CHECKPOINT_SCOPE_SHARD,
        &row.shard_id,
    )
    .await
    .map_err(EvidenceError::Database)?;
    // `latest_verified_for_shard` orders by tree size, so if any verified
    // checkpoint covers the record, this one does.
    let Some(checkpoint) = checkpoint.filter(|cp| cp.tree_size > index as i64) else {
        return Err(EvidenceError::Pending(
            "Record is committed but no signed checkpoint covers it yet; retry after the \
             next checkpoint.",
        ));
    };

    let size = usize::try_from(checkpoint.tree_size).map_err(|_| {
        EvidenceError::Invalid("Checkpoint size does not fit this platform.".into())
    })?;
    let rows = own_checkpoint::load_signed_prefix(pool, &row.shard_id, checkpoint.tree_size)
        .await
        .map_err(EvidenceError::Database)?;
    if rows.len() != size {
        return Err(EvidenceError::Invalid(format!(
            "Checkpoint {} covers {size} records but the signed prefix holds {}.",
            checkpoint.id,
            rows.len()
        )));
    }
    // The rebuild is linear in the shard's size and this path serves
    // unauthenticated `/monitor/proof` requests, so it runs on the blocking
    // pool behind the shared fold cap (V8 audit, ledger cost).
    let (checkpoint, siblings, bits, server_reports_valid) = permit
        .fold(move || rebuild_and_verify(rows, index, leaf, checkpoint))
        .await
        .map_err(EvidenceError::Database)??;
    Ok(RecordEvidence {
        row,
        original_root,
        leaf,
        index,
        siblings,
        bits,
        checkpoint,
        server_reports_valid,
    })
}

/// Rebuild the record's path from the first `size` shard leaves, check it
/// against the checkpoint's root, and verify it under this node's own key.
/// CPU-only, so the caller runs it on the blocking pool.
fn rebuild_and_verify(
    rows: Vec<own_checkpoint::ShardLeaf>,
    index: u64,
    leaf: Hash32,
    checkpoint: OwnCheckpointRow,
) -> Result<(OwnCheckpointRow, Vec<Hash32>, Vec<u8>, bool), EvidenceError> {
    let leaves = own_checkpoint::tree_leaves(&rows).map_err(EvidenceError::Invalid)?;
    if leaves[index as usize] != leaf {
        return Err(EvidenceError::Invalid(
            "Stored leaf order disagrees with the record's snapshot_index.".into(),
        ));
    }
    let (root, siblings, bits) = olympus_crypto::snapshot_tree::compute_path(&leaves, index)
        .map_err(|e| EvidenceError::Invalid(format!("Rebuild snapshot path: {e}")))?;
    if hex::encode(root) != checkpoint.ledger_root {
        return Err(EvidenceError::Invalid(format!(
            "Shard leaves do not rebuild the root checkpoint {} signs.",
            checkpoint.id
        )));
    }
    let server_reports_valid = verify_under_own_key(&checkpoint, &leaf, &siblings, &bits, index);
    Ok((checkpoint, siblings, bits, server_reports_valid))
}

fn verify_under_own_key(
    checkpoint: &OwnCheckpointRow,
    leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
) -> bool {
    let result = (|| -> Result<(), String> {
        let cp = checkpoint.checkpoint()?;
        let sig = checkpoint.pq_signature.decode()?;
        let key = crate::anchoring::checkpoint_pq::trusted_checkpoint_key(
            &sig.key_id,
            checkpoint.checkpoint_timestamp,
        )?;
        olympus_crypto::checkpoint_v6::verify_record(&cp, leaf, siblings, bits, index, &key, &sig)
            .map_err(|e| e.code())
    })();
    if let Err(e) = &result {
        tracing::warn!(checkpoint = %checkpoint.id, "record evidence does not verify: {e}");
    }
    result.is_ok()
}
