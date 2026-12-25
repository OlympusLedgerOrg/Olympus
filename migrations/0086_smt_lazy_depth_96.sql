-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0086_smt_lazy_depth_96.sql
--
-- SMT lazy deep-node storage depth 72 -> 96 (ADR-0022 amendment, audit A5-P2-4).
--
-- `smt_nodes` persists internal nodes with depth <= LAZY_DEPTH and recomputes
-- deeper ones from the canopy of leaves under them. LAZY_DEPTH was 72, which
-- after the 64-bit shard prefix left 8 record bits: every shard's records fell
-- into 256 canopies of about N/256 leaves, so proofs and updates slowed in step
-- with the shard. It is now 96 (32 record bits), so canopies are singletons.
--
-- A tree written under depth 72 has no persisted nodes at depths 73..96, and
-- the read path takes a missing node there as an empty subtree, so it would
-- serve wrong roots and proofs. SQL cannot rebuild those BLAKE3 nodes. Pre-v1
-- data is disposable (single development deployment), so instead of a rebuild
-- this migration refuses a database that still holds SMT rows. Start the node
-- from a fresh data directory (ADR-0022 Amendment 1); on a fresh database this
-- does nothing. `migrations-sqlite/0002_smt_lazy_depth_96.sql` is the same guard
-- for the SQLite SMT backend.
--
-- The constants are mirrored from `src-tauri/src/smt/tree.rs` (`LAZY_DEPTH`) and
-- `src-tauri/src/api/smt_stats.rs`.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM smt_leaves) OR EXISTS (SELECT 1 FROM smt_nodes) THEN
        RAISE EXCEPTION USING
            MESSAGE = 'migration 0086: this database holds a sparse Merkle tree stored '
                      'under the retired 72-bit canopy depth, which the 96-bit layout '
                      'cannot read',
            HINT = 'Pre-v1 SMT data is not migrated. Start the development node from '
                   'a fresh Olympus data directory (database, keys and retained pins '
                   'together) as ADR-0022 Amendment 1 describes. Dropping only the '
                   'database is not enough: an existing embedded cluster does not '
                   'recreate it, and the retained pins refuse an empty history.';
    END IF;
END
$$;
