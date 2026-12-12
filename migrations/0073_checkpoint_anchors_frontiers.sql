-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0073_checkpoint_anchors_frontiers.sql
--
-- Consistency Phase 3 PR-1 (anchor store + frontier persistence; no
-- acceptance or wire change). Decisions D2/D5/D8 and Phase 3 plan §3/§4:
--
--   * checkpoint_anchors: one trusted anchor per (signer_key_id_hex,
--     shard_id) — the checkpoint a verifier's consistency proofs must
--     extend. Set only by an operator action (pins file, admin API
--     pin/TOFU confirmation, or explicit genesis), never from wire data.
--   * checkpoint_anchor_events: append-only audit trail of every anchor
--     set/re-pin with old and new values; the recovery evidence if an
--     anchor is ever disputed. Insert-only for the runtime role.
--   * checkpoint_frontiers: the persisted frontier cover (decision D2,
--     <= 20 ordered 32-byte hashes, positions derived from tree_size)
--     per checkpoint, fold-verified against the checkpoint root before
--     store. Insert-only; a stored frontier is never rewritten.
--   * peer_checkpoints.acceptance_status (+ anchor_size/anchor_root):
--     the Phase 3 acceptance state machine's column, added now so PR-3
--     is a behaviour change only. Existing rows backfill to
--     'quarantined_unanchored' — they were accepted without consistency
--     proofs and must not silently become anchors. Nothing reads the
--     column until PR-3.
--   * ingest_records (shard_id, snapshot_index) index: suffix/frontier
--     generation reads leaves as a range scan, not a shard scan
--     (audit Slice 10 M2).
--
-- Runtime grants: checkpoint_anchors SELECT/INSERT plus column-scoped
-- UPDATE for re-pin/advance; checkpoint_anchor_events and
-- checkpoint_frontiers SELECT/INSERT only. The external-Postgres
-- semantic-inventory digest must be regenerated for this schema before
-- merge (protocol in db/external/inventory.rs).

CREATE TABLE checkpoint_anchors (
    signer_key_id_hex TEXT NOT NULL,
    shard_id          TEXT NOT NULL,
    anchor_size       BIGINT NOT NULL,
    anchor_root       TEXT NOT NULL,
    checkpoint_statement_hash TEXT,
    source            TEXT NOT NULL,
    pinned_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    pinned_by         TEXT NOT NULL,
    note              TEXT,
    PRIMARY KEY (signer_key_id_hex, shard_id),
    CONSTRAINT ck_checkpoint_anchors_signer CHECK (
        signer_key_id_hex ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_checkpoint_anchors_root CHECK (
        anchor_root ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_checkpoint_anchors_statement_hash CHECK (
        checkpoint_statement_hash IS NULL
        OR checkpoint_statement_hash ~ '^[0-9a-f]{64}$'
    ),
    -- Snapshot tree capacity is 2^20 leaves (SNAPSHOT_DEPTH = 20).
    CONSTRAINT ck_checkpoint_anchors_size CHECK (
        anchor_size >= 0 AND anchor_size <= 1048576
    ),
    CONSTRAINT ck_checkpoint_anchors_source CHECK (
        source IN ('pin', 'tofu', 'genesis')
    ),
    CONSTRAINT ck_checkpoint_anchors_shard CHECK (length(shard_id) > 0)
);

CREATE TABLE checkpoint_anchor_events (
    id                UUID PRIMARY KEY,
    signer_key_id_hex TEXT NOT NULL,
    shard_id          TEXT NOT NULL,
    old_anchor_size   BIGINT,
    old_anchor_root   TEXT,
    old_source        TEXT,
    new_anchor_size   BIGINT NOT NULL,
    new_anchor_root   TEXT NOT NULL,
    new_source        TEXT NOT NULL,
    actor             TEXT NOT NULL,
    note              TEXT,
    recorded_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_checkpoint_anchor_events_signer CHECK (
        signer_key_id_hex ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_checkpoint_anchor_events_new_root CHECK (
        new_anchor_root ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_checkpoint_anchor_events_old_root CHECK (
        old_anchor_root IS NULL OR old_anchor_root ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_checkpoint_anchor_events_new_source CHECK (
        new_source IN ('pin', 'tofu', 'genesis')
    ),
    CONSTRAINT ck_checkpoint_anchor_events_old_source CHECK (
        old_source IS NULL OR old_source IN ('pin', 'tofu', 'genesis')
    )
);

CREATE INDEX ix_checkpoint_anchor_events_signer_shard
    ON checkpoint_anchor_events (signer_key_id_hex, shard_id, recorded_at);

CREATE TABLE checkpoint_frontiers (
    checkpoint_kind TEXT NOT NULL,
    checkpoint_id   UUID NOT NULL,
    shard_id        TEXT NOT NULL,
    tree_size       BIGINT NOT NULL,
    -- Ordered 32-byte subtree hashes partitioning [0, tree_size);
    -- count derives from tree_size alone, at most 20 hashes (640 B).
    frontier        BYTEA NOT NULL,
    stored_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (checkpoint_kind, checkpoint_id),
    CONSTRAINT ck_checkpoint_frontiers_kind CHECK (
        checkpoint_kind IN ('own', 'peer')
    ),
    CONSTRAINT ck_checkpoint_frontiers_size CHECK (
        tree_size >= 0 AND tree_size <= 1048576
    ),
    CONSTRAINT ck_checkpoint_frontiers_frontier CHECK (
        octet_length(frontier) <= 640
        AND octet_length(frontier) % 32 = 0
    ),
    CONSTRAINT ck_checkpoint_frontiers_shard CHECK (length(shard_id) > 0)
);

CREATE INDEX ix_checkpoint_frontiers_shard_size
    ON checkpoint_frontiers (shard_id, tree_size);

ALTER TABLE peer_checkpoints
    ADD COLUMN acceptance_status TEXT NOT NULL DEFAULT 'quarantined_unanchored',
    ADD COLUMN anchor_size BIGINT,
    ADD COLUMN anchor_root TEXT;

ALTER TABLE peer_checkpoints
    ADD CONSTRAINT ck_peer_checkpoints_acceptance_status CHECK (
        acceptance_status IN (
            'quarantined_unanchored',
            'quarantined_pending_proof',
            'quarantined_suspicious',
            'anchored_accepted',
            'historical_verified',
            'proven_equivocation'
        )
    ),
    ADD CONSTRAINT ck_peer_checkpoints_anchor_root CHECK (
        anchor_root IS NULL OR anchor_root ~ '^[0-9a-f]{64}$'
    ),
    ADD CONSTRAINT ck_peer_checkpoints_anchor_size CHECK (
        anchor_size IS NULL OR (anchor_size >= 0 AND anchor_size <= 1048576)
    );

CREATE INDEX ix_ingest_records_shard_snapshot_index
    ON ingest_records (shard_id, snapshot_index);
