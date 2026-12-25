//! Parser-bound BLAKE3 SMT commit stage (ADR-0003 / ADR-0004). Soft /
//! non-fatal secondary index. Moved verbatim out of `files.rs` (pure code
//! motion).

use crate::ingest_provenance::IngestProvenance;
use crate::smt::{LeafUpdate, PersistentSmt, PgBackend, WriteOnceViolation};

/// A non-retryable write-once conflict surfaced by [`commit_to_parser_smt`]:
/// the record-identity key already holds a leaf with a *different*
/// `content_hash`. The ingest handler maps this to `409 Conflict`. It is kept
/// distinct from transient soft failures (DB/lock/etc.), which keep the
/// fire-and-forget `smt_committed = FALSE` backfill posture and never block the
/// ingest response. See ADR-0031 §2.
pub(super) struct ParserSmtConflict;

/// Commit a record into the parser-bound Sparse Merkle Tree (ADR-0003 /
/// ADR-0004): a newly-ingested one or, on re-upload, one whose earlier commit
/// never completed. This is the live consumer of the parser-version +
/// model-hash leaf binding: every record becomes a leaf keyed by its identity
/// (`shard_record_key(shard_id, record_key(type, id, version))`) whose value
/// is the committed `content_hash`, stamped with the resolved
/// [`IngestProvenance`] triple. Returns the new BLAKE3 SMT root for logging.
///
/// Soft / non-fatal for *transient* errors only: a DB/lock failure is logged
/// and swallowed (leaving `smt_committed = FALSE` as a backfill target) so the
/// ingest response is unaffected. The Poseidon snapshot tree remains the primary
/// signed/anchored ledger structure; this BLAKE3 SMT is a parallel
/// parser-provenance index.
///
/// A **write-once conflict** (ADR-0031 §2 — the record identity already holds a
/// different `content_hash`) is *not* transient and is returned as
/// [`ParserSmtConflict`] so the handler can answer `409`; it is never swallowed.
///
/// A leaf that already holds this `content_hash` under another provenance triple
/// is *not* a conflict: the flag can be unset on a committed leaf (a crash before
/// the flag update, or a pre-0038 row) and the configured provenance may have
/// changed since. The leaf keeps its provenance; only the flag is completed. A
/// leaf *written* by a retry carries the provenance configured at the retry,
/// because the original triple is recorded nowhere but in the leaf.
/// Identity + content for a single parser-SMT leaf commit. Groups the
/// record-identity fields so [`commit_to_parser_smt`] stays a 3-argument call.
pub(super) struct ParserLeafCommit<'a> {
    pub(super) shard_id: &'a str,
    pub(super) record_type: &'a str,
    pub(super) record_id: &'a str,
    pub(super) version: i32,
    pub(super) content_hash: &'a str,
    pub(super) proof_id: &'a str,
}

pub(super) async fn commit_to_parser_smt(
    pool: &sqlx::PgPool,
    provenance: &IngestProvenance,
    leaf: ParserLeafCommit<'_>,
) -> Result<(), ParserSmtConflict> {
    match commit_leaf(pool, provenance, leaf).await {
        CommitOutcome::Conflict => Err(ParserSmtConflict),
        CommitOutcome::Committed | CommitOutcome::Pending | CommitOutcome::Unusable => Ok(()),
    }
}

/// What one parser-SMT commit attempt did. The ingest route only needs to
/// tell a conflict apart; the backfill also counts the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitOutcome {
    /// The leaf holds this `content_hash` and `smt_committed` is set.
    Committed,
    /// A transient failure (DB, lock timeout, flag update): the row stays
    /// `smt_committed = FALSE` for the next attempt.
    Pending,
    /// The record identity holds a different `content_hash` (ADR-0031 §2).
    Conflict,
    /// The row cannot become a leaf (malformed hash or negative version).
    Unusable,
}

async fn commit_leaf(
    pool: &sqlx::PgPool,
    provenance: &IngestProvenance,
    leaf: ParserLeafCommit<'_>,
) -> CommitOutcome {
    let ParserLeafCommit {
        shard_id,
        record_type,
        record_id,
        version,
        content_hash,
        proof_id,
    } = leaf;

    // value_hash is the 32-byte content hash (the file's BLAKE3 digest).
    let value_hash: [u8; 32] = match hex::decode(content_hash) {
        Ok(b) if b.len() == 32 => b.try_into().expect("len checked"),
        _ => {
            tracing::warn!("parser-smt: content_hash {content_hash} is not 32-byte hex; skipping");
            return CommitOutcome::Unusable;
        }
    };

    // Tree key binds record identity. Reject a negative version rather than
    // coercing it to 0 (which would collide -1 and 0 onto the same key).
    let Ok(version_u64) = u64::try_from(version) else {
        tracing::warn!("parser-smt: negative version {version} for {content_hash}; skipping");
        return CommitOutcome::Unusable;
    };
    let rk = olympus_crypto::record_key(record_type, record_id, version_u64);
    let key = olympus_crypto::smt::shard_record_key(shard_id, &rk);

    // Audit finding 9: open without loading the hot cache. `update_batch`
    // re-loads the hot cache under the write lock before it reads any cached
    // node (H-4 part 2), so the eager top-CACHE_DEPTH SELECT that `open` does
    // is pure waste on this write-only path.
    let mut tree = PersistentSmt::open_deferred(PgBackend::new(pool.clone()));

    // Audit finding 1: the parser-provenance leaf is write-once at a given
    // record identity — silently moving a committed leaf preimage would
    // invalidate every SMT inclusion proof previously issued against the old
    // root. `update_batch_write_once` enforces this *atomically under the SMT
    // write lock* (the existence check and the write share one lock), so there
    // is no get-then-update TOCTOU. An identical re-commit is a harmless no-op.
    let update = LeafUpdate {
        key,
        value_hash,
        shard_id: shard_id.to_string(),
        parser_id: provenance.parser_id.clone(),
        canonical_parser_version: provenance.canonical_parser_version.clone(),
        model_hash: provenance.model_hash.clone(),
    };
    match tree
        .update_batch_write_once(std::slice::from_ref(&update))
        .await
    {
        Ok(root) => {
            tracing::debug!(
                "parser-smt: committed {content_hash} (parser_id={}, cpv={}, model_hash={}); root={}",
                provenance.parser_id,
                provenance.canonical_parser_version,
                provenance.model_hash,
                hex::encode(root),
            );
            mark_smt_committed(pool, proof_id, content_hash).await
        }
        Err(e) => {
            // Classify by the *typed* error variant, never by string-matching
            // the message (ADR-0031 §2). A write-once violation is a genuine,
            // non-retryable client conflict on the record identity → surface it
            // so the handler answers 409. Everything else is transient: keep the
            // fire-and-forget posture (row stays smt_committed = FALSE as a
            // queryable backfill target) and let the ingest response succeed.
            if e.downcast_ref::<WriteOnceViolation>().is_some() {
                // Leaves are never rewritten or removed, so this read cannot go
                // stale. A failed or differing read stays a conflict. The key
                // names the shard only by its 64-bit prefix, so another shard
                // sharing that prefix can hold this key: the leaf must be this
                // shard's as well as this content (deep audit A5-P3-2).
                if matches!(
                    tree.get_leaf(&key).await,
                    Ok(Some(leaf)) if leaf.value_hash == value_hash && leaf.shard_id == shard_id
                ) {
                    tracing::warn!(
                        "parser-smt: {content_hash} is already committed under another parser \
                         provenance; keeping the existing leaf"
                    );
                    return mark_smt_committed(pool, proof_id, content_hash).await;
                }
                tracing::info!(
                    "parser-smt: write-once conflict for {content_hash} \
                     (record identity already committed with a different content_hash)"
                );
                CommitOutcome::Conflict
            } else {
                tracing::warn!("parser-smt: update_batch for {content_hash}: {e}");
                CommitOutcome::Pending
            }
        }
    }
}

/// Audit finding 2: flag the soft write as complete so a row with
/// `smt_committed = FALSE` is a queryable backfill target, not a silent gap
/// between `ingest_records` and the parser SMT. Call only once the leaf is durable.
async fn mark_smt_committed(
    pool: &sqlx::PgPool,
    proof_id: &str,
    content_hash: &str,
) -> CommitOutcome {
    match sqlx::query("UPDATE ingest_records SET smt_committed = TRUE WHERE proof_id = $1")
        .bind(proof_id)
        .execute(pool)
        .await
    {
        Ok(_) => CommitOutcome::Committed,
        Err(e) => {
            tracing::warn!("parser-smt: set smt_committed for {content_hash}: {e}");
            CommitOutcome::Pending
        }
    }
}

/// Rows one backfill pass retries. A pass runs once per anchor-cron tick, so
/// the bound keeps a large backlog from holding the tick for long; the cursor
/// carries the walk across ticks.
pub const BACKFILL_BATCH: i64 = 256;

/// Outcome of one [`backfill_pending_smt_commits`] pass. `next_after` is the
/// last `proof_id` scanned when the batch was full, so the next pass resumes
/// past it; `None` means the walk reached the end and the next pass starts
/// over.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackfillReport {
    pub scanned: u64,
    pub committed: u64,
    pub pending: u64,
    pub conflicts: u64,
    pub unusable: u64,
    /// Shards that still hold an uncommitted row after this pass.
    pub stalled_shards: Vec<String>,
    pub next_after: Option<String>,
}

impl BackfillReport {
    fn record(&mut self, shard_id: &str, outcome: CommitOutcome) {
        match outcome {
            CommitOutcome::Committed => {
                self.committed += 1;
                return;
            }
            CommitOutcome::Pending => self.pending += 1,
            CommitOutcome::Conflict => self.conflicts += 1,
            CommitOutcome::Unusable => self.unusable += 1,
        }
        if !self.stalled_shards.iter().any(|s| s == shard_id) {
            self.stalled_shards.push(shard_id.to_owned());
        }
    }
}

#[derive(sqlx::FromRow)]
struct PendingRow {
    proof_id: String,
    shard_id: String,
    record_type: String,
    record_id: String,
    version: i32,
    content_hash: String,
}

/// Retry the parser-SMT commit for rows whose snapshot committed but whose
/// leaf commit did not (V8 audit, shard checkpoint stall).
///
/// A transient failure in [`commit_to_parser_smt`] (for example the SMT
/// writer lock timing out) leaves the row at `smt_committed = FALSE`, and the
/// checkpoint producer defers the whole shard until its parser SMT covers
/// every snapshot record. Before this pass nothing retried the commit except
/// a re-upload of the same file, so one transient failure stopped the shard's
/// checkpoints for good.
///
/// Each row goes through the same write-once commit ingest uses: a missing
/// leaf is written, a leaf that already holds the row's `content_hash` only
/// completes the flag, and a different `content_hash` stays a conflict and is
/// never overwritten. A leaf written here carries `provenance`, the triple
/// configured now, because the original triple is recorded nowhere but in the
/// leaf. Concurrent ingest of the same record is harmless: an identical
/// re-commit is a no-op under the SMT write lock.
pub async fn backfill_pending_smt_commits(
    pool: &sqlx::PgPool,
    provenance: &IngestProvenance,
    after: Option<&str>,
) -> Result<BackfillReport, String> {
    let rows: Vec<PendingRow> = sqlx::query_as(
        "SELECT proof_id, shard_id, record_type, record_id, version, content_hash
           FROM ingest_records
          WHERE smt_committed = FALSE
            AND snapshot_committed = TRUE
            AND ($1::text IS NULL OR proof_id > $1)
          ORDER BY proof_id ASC
          LIMIT $2",
    )
    .bind(after)
    .bind(BACKFILL_BATCH)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query rows awaiting a parser-SMT commit: {e}"))?;

    let mut report = BackfillReport::default();
    if rows.len() as i64 == BACKFILL_BATCH {
        report.next_after = rows.last().map(|r| r.proof_id.clone());
    }
    for row in &rows {
        report.scanned += 1;
        let outcome = commit_leaf(
            pool,
            provenance,
            ParserLeafCommit {
                shard_id: &row.shard_id,
                record_type: &row.record_type,
                record_id: &row.record_id,
                version: row.version,
                content_hash: &row.content_hash,
                proof_id: &row.proof_id,
            },
        )
        .await;
        report.record(&row.shard_id, outcome);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backfill_report_names_each_stalled_shard_once() {
        let mut report = BackfillReport::default();
        report.record("a", CommitOutcome::Committed);
        report.record("b", CommitOutcome::Pending);
        report.record("b", CommitOutcome::Conflict);
        report.record("c", CommitOutcome::Unusable);
        assert_eq!(report.committed, 1);
        assert_eq!(
            (report.pending, report.conflicts, report.unusable),
            (1, 1, 1)
        );
        assert_eq!(report.stalled_shards, vec!["b".to_owned(), "c".to_owned()]);
    }
}
