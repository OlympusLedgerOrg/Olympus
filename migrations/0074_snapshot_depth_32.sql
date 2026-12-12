-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0074_snapshot_depth_32.sql
--
-- ADR-0050: the per-shard BLAKE3 snapshot tree goes from depth 20 to depth
-- 32 (`olympus_crypto::snapshot_tree::SNAPSHOT_DEPTH`), so a shard holds up
-- to 2^32 = 4,294,967,296 records instead of 2^20 = 1,048,576. Migration
-- 0073 bounded three tree sizes at 2^20 and the stored frontier at 20
-- hashes (640 bytes); this migration widens those CHECKs to 2^32 and 32
-- hashes (1024 bytes, `anchoring::anchor_store::MAX_FRONTIER_BYTES`).
-- Column types are unchanged: every size and index column is already
-- BIGINT.
--
-- Data: every snapshot root, path and frontier changes with the depth, and
-- nothing here rewrites stored rows. A database that holds depth-20 rows
-- must be reset (see ADR-0050 "Migration"); the CHECKs below only widen,
-- so they apply cleanly either way.

ALTER TABLE checkpoint_anchors
    DROP CONSTRAINT ck_checkpoint_anchors_size;
ALTER TABLE checkpoint_anchors
    ADD CONSTRAINT ck_checkpoint_anchors_size CHECK (
        anchor_size >= 0 AND anchor_size <= 4294967296
    );

ALTER TABLE checkpoint_frontiers
    DROP CONSTRAINT ck_checkpoint_frontiers_size,
    DROP CONSTRAINT ck_checkpoint_frontiers_frontier;
ALTER TABLE checkpoint_frontiers
    ADD CONSTRAINT ck_checkpoint_frontiers_size CHECK (
        tree_size >= 0 AND tree_size <= 4294967296
    ),
    ADD CONSTRAINT ck_checkpoint_frontiers_frontier CHECK (
        octet_length(frontier) <= 1024
        AND octet_length(frontier) % 32 = 0
    );

ALTER TABLE peer_checkpoints
    DROP CONSTRAINT ck_peer_checkpoints_anchor_size;
ALTER TABLE peer_checkpoints
    ADD CONSTRAINT ck_peer_checkpoints_anchor_size CHECK (
        anchor_size IS NULL OR (anchor_size >= 0 AND anchor_size <= 4294967296)
    );
