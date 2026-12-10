-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 4: the ledger snapshot tree moves from Poseidon to BLAKE3 and
-- checkpoints are signed by SLH-DSA alone (checkpoint format 3, bundle v6).
--
-- This is a pre-v1 clean break, not a data migration. No ledger row is
-- rewritten or deleted (the ledger is insert-only, ADR-0031 §2):
--
--   * ingest_records.snapshot_suite marks which tree a row's snapshot columns
--     belong to. Existing rows stay NULL (the retired Poseidon lineage); new
--     rows are written with 3 (`OLY:SNAP:ROOT:V3`). Ingest refuses to extend a
--     shard that holds a NULL-suite snapshot row, so an old database must be
--     reset rather than mixed.
--   * own_checkpoints accepts format_version 3: the 64-hex BLAKE3 snapshot
--     root in ledger_root, an SLH-DSA signature in pq_signature, and no BJJ
--     signature columns. Format 1 and 2 rows remain readable history.

ALTER TABLE ingest_records
    ADD COLUMN snapshot_suite SMALLINT NULL;

ALTER TABLE ingest_records
    ADD CONSTRAINT ingest_records_snapshot_suite_check CHECK (
        snapshot_suite IS NULL OR snapshot_suite = 3
    );

ALTER TABLE own_checkpoints
    DROP CONSTRAINT own_checkpoints_v2_scope_check;

ALTER TABLE own_checkpoints
    ADD CONSTRAINT own_checkpoints_v2_scope_check CHECK (
        CASE
            WHEN format_version = 1 THEN TRUE
            WHEN format_version = 2 THEN
                checkpoint_scope IS NOT NULL
                AND checkpoint_scope = 'shard'
                AND shard_id IS NOT NULL
                AND length(shard_id) BETWEEN 1 AND 128
                AND shard_id ~ '^[A-Za-z0-9:._-]+$'
                AND tree_size >= 0
                AND checkpoint_timestamp >= 0
                AND ledger_root ~ '^(0|[1-9][0-9]*)$'
                AND length(ledger_root) <= 78
                AND ledger_root::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND ledger_root = (ledger_root::numeric)::text
            WHEN format_version = 3 THEN
                checkpoint_scope IS NOT NULL
                AND checkpoint_scope = 'shard'
                AND shard_id IS NOT NULL
                AND length(shard_id) BETWEEN 1 AND 128
                AND shard_id ~ '^[A-Za-z0-9:._-]+$'
                AND tree_size >= 1
                AND checkpoint_timestamp >= 0
                -- COALESCE: a NULL column makes `~` NULL, which a CHECK
                -- would accept. Every signed field must be present.
                AND COALESCE(ledger_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(transition_original_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(transition_leaf ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(jsonb_typeof(transition_path) = 'object', FALSE)
                AND COALESCE(blake3_smt_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(jsonb_typeof(pq_signature) = 'object', FALSE)
                -- `->>` would render a JSON number as digits: require strings.
                AND COALESCE(jsonb_typeof(pq_signature->'key_id_hex') = 'string', FALSE)
                AND COALESCE(jsonb_typeof(pq_signature->'signature_hex') = 'string', FALSE)
                AND COALESCE(pq_signature->>'key_id_hex' ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(length(pq_signature->>'signature_hex') = 59584
                    AND pq_signature->>'signature_hex' ~ '^[0-9a-f]+$', FALSE)
                AND sig_r8x IS NULL
                AND sig_r8y IS NULL
                AND sig_s IS NULL
                AND transition_sig_r8x IS NULL
                AND transition_sig_r8y IS NULL
                AND transition_sig_s IS NULL
                AND blake3_smt_sig_r8x IS NULL
                AND blake3_smt_sig_r8y IS NULL
                AND blake3_smt_sig_s IS NULL
            ELSE FALSE
        END
    );
