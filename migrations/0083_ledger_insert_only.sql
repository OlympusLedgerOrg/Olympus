-- SPDX-License-Identifier: Apache-2.0
--
-- 0083_ledger_insert_only.sql
--
-- The ledger is insert-only (ADR-0031 §2), but until now only
-- `anchor_receipts` (0054) enforced that in the database. A session with
-- write access could rewrite or delete `ingest_records`, `smt_leaves` or
-- `own_checkpoints`, and deleting a shard's checkpoint rows made the
-- continuity check (`ensure_prior_checkpoint_continuity`) treat the next
-- checkpoint as the shard's first, so the cron would sign a rewritten
-- history under the real key.
--
-- These triggers refuse every UPDATE, DELETE and non-empty TRUNCATE on the
-- three tables, with one exception: `ingest_records` rows are filled in
-- after insert, inside the same ingest transaction (snapshot fields, then
-- `smt_committed`), and later by `smt_reconcile`. That fill is allowed only
-- as a one-way transition:
--
--   * the snapshot columns may go from NULL to a value, never from one value
--     to another or back to NULL;
--   * `snapshot_committed` and `smt_committed` may go from FALSE to TRUE,
--     never back.
--
-- Every other column, including any column added by a later migration, is
-- compared whole through `to_jsonb`, so a new column is immutable by default
-- rather than writable by omission.
--
-- `smt_nodes` is not covered: an SMT insert rewrites internal node hashes by
-- design. Its leaves are write-once here, and the continuity check recomputes
-- the node chain from them against the newest signed checkpoint.
--
-- TRUNCATE of an EMPTY table is permitted, for the reasons 0054 gives
-- (race-free under ACCESS EXCLUSIVE, and unreachable by emptying the table
-- first because DELETE is refused).
--
-- A later migration that must change these rows has to drop or disable the
-- trigger explicitly and say why. Tests that tamper with rows to prove the
-- application notices do so with `session_replication_role = replica` in a
-- transaction of their own.

-- ── ingest_records ──────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION reject_ingest_record_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    fill_columns CONSTANT text[] := ARRAY[
        'chunk_hashes',
        'original_root',
        'snapshot_root',
        'snapshot_index',
        'snapshot_size',
        'snapshot_path',
        'snapshot_sig',
        'snapshot_suite',
        'snapshot_committed',
        'smt_committed'
    ];
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT 1 FROM ingest_records) THEN
            RAISE EXCEPTION 'ingest_records is insert-only'
                USING ERRCODE = '23514';
        END IF;
        RETURN NULL;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ingest_records is insert-only'
            USING ERRCODE = '23514';
    END IF;

    IF (to_jsonb(NEW) - fill_columns) IS DISTINCT FROM (to_jsonb(OLD) - fill_columns) THEN
        RAISE EXCEPTION 'ingest_records identity and content are immutable'
            USING ERRCODE = '23514';
    END IF;

    IF NOT (
        (OLD.chunk_hashes IS NULL OR NEW.chunk_hashes IS NOT DISTINCT FROM OLD.chunk_hashes)
        AND (OLD.original_root IS NULL OR NEW.original_root IS NOT DISTINCT FROM OLD.original_root)
        AND (OLD.snapshot_root IS NULL OR NEW.snapshot_root IS NOT DISTINCT FROM OLD.snapshot_root)
        AND (OLD.snapshot_index IS NULL OR NEW.snapshot_index IS NOT DISTINCT FROM OLD.snapshot_index)
        AND (OLD.snapshot_size IS NULL OR NEW.snapshot_size IS NOT DISTINCT FROM OLD.snapshot_size)
        AND (OLD.snapshot_path IS NULL OR NEW.snapshot_path IS NOT DISTINCT FROM OLD.snapshot_path)
        AND (OLD.snapshot_sig IS NULL OR NEW.snapshot_sig IS NOT DISTINCT FROM OLD.snapshot_sig)
        AND (OLD.snapshot_suite IS NULL OR NEW.snapshot_suite IS NOT DISTINCT FROM OLD.snapshot_suite)
        AND (NOT OLD.snapshot_committed OR NEW.snapshot_committed)
        AND (NOT OLD.smt_committed OR NEW.smt_committed)
    ) THEN
        RAISE EXCEPTION 'ingest_records snapshot and commit fields are set once'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS ingest_records_insert_only ON ingest_records;
CREATE TRIGGER ingest_records_insert_only
BEFORE UPDATE OR DELETE ON ingest_records
FOR EACH ROW
EXECUTE FUNCTION reject_ingest_record_mutation();

DROP TRIGGER IF EXISTS ingest_records_no_truncate ON ingest_records;
CREATE TRIGGER ingest_records_no_truncate
BEFORE TRUNCATE ON ingest_records
FOR EACH STATEMENT
EXECUTE FUNCTION reject_ingest_record_mutation();

-- ── smt_leaves ──────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION reject_smt_leaf_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT 1 FROM smt_leaves) THEN
            RAISE EXCEPTION 'smt_leaves is write-once'
                USING ERRCODE = '23514';
        END IF;
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'smt_leaves is write-once'
        USING ERRCODE = '23514';
END;
$$;

DROP TRIGGER IF EXISTS smt_leaves_write_once ON smt_leaves;
CREATE TRIGGER smt_leaves_write_once
BEFORE UPDATE OR DELETE ON smt_leaves
FOR EACH ROW
EXECUTE FUNCTION reject_smt_leaf_mutation();

DROP TRIGGER IF EXISTS smt_leaves_no_truncate ON smt_leaves;
CREATE TRIGGER smt_leaves_no_truncate
BEFORE TRUNCATE ON smt_leaves
FOR EACH STATEMENT
EXECUTE FUNCTION reject_smt_leaf_mutation();

-- ── own_checkpoints ─────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION reject_own_checkpoint_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT 1 FROM own_checkpoints) THEN
            RAISE EXCEPTION 'own_checkpoints is insert-only'
                USING ERRCODE = '23514';
        END IF;
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'own_checkpoints is insert-only'
        USING ERRCODE = '23514';
END;
$$;

DROP TRIGGER IF EXISTS own_checkpoints_insert_only ON own_checkpoints;
CREATE TRIGGER own_checkpoints_insert_only
BEFORE UPDATE OR DELETE ON own_checkpoints
FOR EACH ROW
EXECUTE FUNCTION reject_own_checkpoint_mutation();

DROP TRIGGER IF EXISTS own_checkpoints_no_truncate ON own_checkpoints;
CREATE TRIGGER own_checkpoints_no_truncate
BEFORE TRUNCATE ON own_checkpoints
FOR EACH STATEMENT
EXECUTE FUNCTION reject_own_checkpoint_mutation();
