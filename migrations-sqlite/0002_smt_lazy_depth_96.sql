-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0002_smt_lazy_depth_96.sql
--
-- SQLite counterpart of PostgreSQL migration 0086 (ADR-0022 Amendment 1,
-- audit A5-P2-4). `LAZY_DEPTH` in `src-tauri/src/smt/tree.rs` moved from 72 to
-- 96. A tree written under depth 72 has no persisted nodes at depths 73..96, and
-- the read path takes a missing node there as an empty subtree, so it would
-- serve proofs that do not verify against the stored root. SQL cannot rebuild
-- those BLAKE3 nodes, so this refuses a file that still holds SMT rows. On a
-- fresh file it does nothing.
--
-- SQLite has no procedural block, so a temporary trigger carries the refusal.

CREATE TEMP TABLE smt_lazy_depth_96_guard (stored_rows INTEGER NOT NULL);

CREATE TEMP TRIGGER smt_lazy_depth_96_guard_refuse
BEFORE INSERT ON smt_lazy_depth_96_guard
WHEN NEW.stored_rows > 0
BEGIN
    -- One string literal: an expression here needs SQLite 3.47 or later.
    SELECT RAISE(ABORT, 'migration 0002: this SQLite file holds a sparse Merkle tree stored under the retired 72-bit canopy depth, which the 96-bit layout cannot read; pre-v1 SMT data is not migrated, so start from a new file (ADR-0022 Amendment 1)');
END;

INSERT INTO smt_lazy_depth_96_guard (stored_rows)
SELECT (SELECT count(*) FROM smt_leaves) + (SELECT count(*) FROM smt_nodes);

DROP TRIGGER smt_lazy_depth_96_guard_refuse;
DROP TABLE smt_lazy_depth_96_guard;
