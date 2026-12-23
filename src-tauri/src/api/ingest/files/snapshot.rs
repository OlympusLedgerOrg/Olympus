//! Snapshot persistence stage: per-shard advisory lock + the in-transaction
//! BLAKE3 snapshot build and UPDATE (ADR-0048 step 4). Records are not signed
//! here; a checkpoint signs the root later.

use axum::http::StatusCode;

use crate::api::ingest::*;
use crate::zk::chunk::{chunk_tree_from_bytes, ChunkTree};
use crate::zk::segment::SegmentManifest;
use crate::zk::snapshot::{
    record_leaf, snapshot_new_record, LedgerSnapshot, SNAPSHOT_SUITE_BLAKE3,
};

/// `classid` for the per-shard snapshot advisory lock, taken in the two-int
/// `pg_advisory_xact_lock(int4, int4)` form (audit finding 8).
///
/// Postgres tracks the one-arg `(bigint)` and two-arg `(int4, int4)` advisory-
/// lock forms in separate keyspaces, so this lock can never collide with the
/// SMT writer lock (`smt::backend::SMT_WRITE_LOCK_KEY`, a single 64-bit key)
/// regardless of bit values. The objid half is derived from the shard.
const SNAPSHOT_LOCK_CLASSID: i32 = 0x4F4C_5331; // "OLS1" — Olympus Ledger Snapshot v1

/// The CPU-heavy half of a record's commitment: the opaque chunk tree and, for
/// a segmentable document, its segment manifest. [`prepare_commitment`] builds
/// it before the shard lock is taken (V8 audit), so a slow parse never holds
/// the lock, a transaction or an async worker.
pub(super) struct PreparedCommitment {
    chunk_tree: ChunkTree,
    segment_manifest: Option<SegmentManifest>,
}

/// Build a record's [`PreparedCommitment`]. Synchronous CPU work: the ingest
/// route runs it on the blocking pool through [`super::cpu::run_ingest_parse`].
///
/// ADR-0026: commit the **object/segment-level** root for any format we can
/// segment (traditional-xref PDF, UTF-8 text/Markdown; OOXML in Phase 3) and
/// persist the per-segment manifest so `/redaction/issue` can rebuild the
/// 1024-leaf witness from a content_hash. A `detect_format` returning `None`
/// (opaque binary, ZIP/Office until Phase 3) — OR a detected-but-unparseable
/// document (a modern cross-reference-stream PDF, whose `extract` errors)
/// falls back to the chunk root: it ingests fine but is not object-redactable.
/// The route rejects a missing `blind_secret` with 503 for redaction-capable
/// inputs before this function. `None` is reserved for the intentional opaque
/// chunk path, so production cannot silently downgrade a candidate document.
pub(super) fn prepare_commitment(
    bytes: &[u8],
    blind_secret: Option<&[u8; 32]>,
    shard_id: &str,
    granularity: crate::zk::segment::RedactionGranularity,
    content_hash: &str,
) -> Result<PreparedCommitment, ApiError> {
    let chunk_tree = chunk_tree_from_bytes(bytes).map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("snapshot: chunk tree for {content_hash}: {e}"),
        )
    })?;
    let segment_manifest = blind_secret.and_then(|secret| {
        // The manifest's blindings are bound to the shard it will be committed
        // to, so one document in two shards shares none (deep audit A3-P1-1).
        let blind = crate::zk::segment::BlindInput { secret, shard_id };
        match crate::zk::segment::segment_document_with(bytes, blind, granularity) {
            Ok(m) => Some(m),
            Err(e) => {
                tracing::info!(
                    content_hash = %content_hash,
                    error = %e,
                    "document not object-redactable; committing chunk root"
                );
                None
            }
        }
    });
    Ok(PreparedCommitment {
        chunk_tree,
        segment_manifest,
    })
}

/// Append a newly-committed file to the shard's BLAKE3 snapshot and UPDATE
/// the just-INSERTed row with the result. Runs inside the caller's
/// transaction so the INSERT and the snapshot persistence are atomic — a
/// row never ends up half-written (record present, snapshot columns NULL).
///
/// The caller MUST have already acquired the per-shard advisory lock
/// (`acquire_shard_lock`) on the same transaction before calling this so
/// concurrent commits assign monotonic `snapshot_index` values without
/// colliding. Different shards never block each other. The chunk tree and
/// segment manifest arrive already built in `prepared`.
///
/// Errors are returned as `ApiError` (HTTP 500, or 409 for a shard from the
/// retired Poseidon lineage). Because the caller has
/// not yet committed, propagating an error rolls back the INSERT — the
/// ingest fails atomically rather than leaving an un-provable row behind.
pub(super) async fn build_snapshot_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    prepared: PreparedCommitment,
    shard_id: &str,
    content_hash: &str,
    proof_id: &str,
) -> Result<Option<crate::zk::segment::SegmentFormat>, ApiError> {
    let PreparedCommitment {
        chunk_tree,
        segment_manifest,
    } = prepared;
    let chunk_hashes_json = serde_json::Value::Array(
        chunk_tree
            .chunk_hashes_hex
            .iter()
            .map(|h| serde_json::Value::String(h.clone()))
            .collect(),
    );

    // Captured before `segment_manifest` is consumed below. This is what the
    // caller is told they got: the format THIS ingest committed, or `None` when
    // the document could not be segmented and the chunk root stands instead.
    let committed_format = segment_manifest.as_ref().map(|m| m.format);
    let original_root_hex = match segment_manifest.as_ref() {
        Some(m) => m.original_root_hex.clone(),
        None => chunk_tree.original_root_hex,
    };
    let new_leaf = record_leaf(content_hash, &original_root_hex).map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("snapshot: leaf for {content_hash}: {e}"),
        )
    })?;

    // ADR-0048 clean break: a shard that already holds rows from the retired
    // Poseidon snapshot lineage (`snapshot_suite IS NULL`) cannot be extended,
    // because its indices and roots belong to a different tree. Pre-v1 the
    // remedy is a fresh database, not a migration that rewrites ledger rows
    // (the ledger is insert-only).
    let legacy_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ingest_records \
         WHERE shard_id = $1 \
           AND snapshot_committed = TRUE \
           AND snapshot_suite IS DISTINCT FROM $2",
    )
    .bind(shard_id)
    .bind(SNAPSHOT_SUITE_BLAKE3)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("snapshot: check snapshot lineage: {e}"),
        )
    })?;
    if legacy_rows > 0 {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "shard {shard_id} holds {legacy_rows} record(s) from the retired Poseidon \
                 snapshot tree; this node now uses the BLAKE3 tree (ADR-0048). Reset the \
                 development database to start a fresh ledger."
            ),
        ));
    }

    // Read existing leaves in their canonical insertion order. The
    // just-INSERTed row carries NULL original_root at this point, so the
    // `original_root IS NOT NULL` filter excludes it without needing a
    // content_hash predicate. The per-shard advisory lock that serialises
    // snapshot-index assignment is held by the caller via
    // `acquire_shard_lock` on this same `tx` (audit finding 8: two-int
    // lock form, keyspace-disjoint from the SMT writer lock).
    //
    // The predicate MUST stay identical to the one in
    // `anchoring::own_checkpoint::load_shard_leaves`, which rebuilds this same
    // leaf set to re-derive the root before it is checkpoint-signed.
    // `snapshot_new_record` takes this query's row count as the new index, so a
    // row counted here but not there shifts every later index and halts
    // checkpointing for the shard. The `NULL` guards are what make the row
    // counts agree.
    let existing: Vec<(String, String)> = sqlx::query_as(
        "SELECT content_hash, original_root FROM ingest_records \
         WHERE shard_id = $1 \
           AND snapshot_committed = TRUE \
           AND snapshot_index IS NOT NULL \
           AND original_root IS NOT NULL \
         ORDER BY snapshot_index ASC",
    )
    .bind(shard_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("snapshot: read existing leaves: {e}"),
        )
    })?;
    // A stored value that is not a canonical 32-byte hash is corruption.
    // Skipping it would shift the new index and fork the chain, so fail closed.
    let existing_leaves = existing
        .iter()
        .map(|(ch, or)| record_leaf(ch, or))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!(
                    "snapshot: stored leaf is not canonical ({e}); refusing to build snapshot"
                ),
            )
        })?;

    // The rebuild is linear in the shard's size: run it on the blocking pool
    // so a large shard doesn't hold a runtime worker (V8 audit, ledger cost).
    // The shard lock stays held, as the new index depends on it.
    let snap: LedgerSnapshot =
        crate::anchoring::fold_lane::fold(move || snapshot_new_record(&existing_leaves, new_leaf))
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("snapshot: {e}")))?
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("snapshot: build for {content_hash}: {e}"),
                )
            })?;

    let snapshot_path_json = serde_json::json!({
        "path_elements": snap.path_elements_hex,
        "path_indices": snap.path_indices,
    });

    // `snapshot_committed = TRUE` records that the snapshot write completed
    // (audit finding 2); under this atomic pipeline it is always TRUE once the
    // enclosing tx commits. `snapshot_sig` stays NULL: records carry no
    // signature of their own (ADR-0048), a checkpoint signs the root.
    sqlx::query(
        "UPDATE ingest_records SET \
             chunk_hashes = $1, \
             original_root = $2, \
             snapshot_root = $3, \
             snapshot_index = $4, \
             snapshot_size = $5, \
             snapshot_path = $6, \
             snapshot_suite = $7, \
             snapshot_committed = TRUE \
         WHERE proof_id = $8",
    )
    .bind(&chunk_hashes_json)
    .bind(&original_root_hex)
    .bind(&snap.snapshot_root)
    .bind(snap.snapshot_index as i64)
    .bind(snap.snapshot_size as i64)
    .bind(&snapshot_path_json)
    .bind(SNAPSHOT_SUITE_BLAKE3)
    .bind(proof_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("snapshot: update snapshot fields: {e}"),
        )
    })?;

    // ADR-0026: persist the segment manifest so `/redaction/issue` can rebuild the
    // witness from a content_hash. A duplicate key is accepted only when every
    // persisted field is identical; it must never preserve a stale PDF manifest
    // with different generations or a different root. The
    // `obj_id` JSON key is the generic segment id (kept for schema back-compat);
    // `label` is the producer-facing line range (null for PDF).
    if let Some(m) = segment_manifest {
        // The leaves were blinded for one shard; persisting them under another
        // would leave revealed blindings the producer cannot reproduce.
        if m.shard_id != shard_id {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "snapshot: redaction manifest was blinded for a different shard",
            ));
        }
        let segments = serde_json::Value::Array(
            m.segments
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "obj_id": s.segment_id,
                        "generation": s.generation,
                        "byte_offset": s.byte_offset,
                        "byte_length": s.byte_length,
                        "leaf_hex": s.leaf_hex,
                        "label": s.label,
                    })
                })
                .collect(),
        );
        sqlx::query(
            "INSERT INTO redaction_segment_manifests \
                 (content_hash, shard_id, format, original_root, tree_depth, max_leaves, segments) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (content_hash, shard_id) DO NOTHING",
        )
        .bind(content_hash)
        .bind(shard_id)
        .bind(m.format.as_tag())
        .bind(&m.original_root_hex)
        .bind(m.tree_depth as i32)
        .bind(m.max_leaves as i32)
        .bind(&segments)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("snapshot: persist redaction manifest: {e}"),
            )
        })?;
        let existing = sqlx::query_as::<_, (String, String, i32, i32, serde_json::Value)>(
            "SELECT format, original_root, tree_depth, max_leaves, segments \
             FROM redaction_segment_manifests \
             WHERE content_hash = $1 AND shard_id = $2",
        )
        .bind(content_hash)
        .bind(shard_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("snapshot: load redaction manifest: {e}"),
            )
        })?;
        if existing.0 != m.format.as_tag()
            || existing.1 != m.original_root_hex
            || existing.2 != m.tree_depth as i32
            || existing.3 != m.max_leaves as i32
            || existing.4 != segments
        {
            return Err(err(
                StatusCode::CONFLICT,
                "snapshot: existing redaction manifest differs from this ingest",
            ));
        }
    }

    Ok(committed_format)
}

/// Acquire the per-shard advisory lock on `tx`. Held for the lifetime of
/// the transaction (`xact_lock`), so concurrent ingests in the same shard
/// serialize for snapshot-index assignment without blocking other shards.
pub(super) async fn acquire_shard_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    shard_id: &str,
) -> Result<(), ApiError> {
    // Audit finding 8: use the two-int advisory-lock form (classid =
    // snapshot namespace, objid = shard digest) so this lock lives in a
    // Postgres keyspace disjoint from the SMT writer lock, which uses the
    // single 64-bit form — the two can never collide regardless of bit values.
    let shard_digest = blake3::hash(shard_id.as_bytes());
    let lock_objid = i32::from_le_bytes(shard_digest.as_bytes()[..4].try_into().unwrap());
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(SNAPSHOT_LOCK_CLASSID)
        .bind(lock_objid)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("snapshot: advisory lock: {e}"),
            )
        })?;
    Ok(())
}
