-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0081_peer_drop_baby_jubjub.sql
--
-- Baby Jubjub removal (ADR-0048, post-quantum only). Since federation wire v5
-- (migration 0070) a peer is identified by its checkpoint SLH-DSA key ID, and
-- nothing verifies anything under the Baby Jubjub key a peer was registered
-- with. The BJJ identity columns, their shape CHECK and their active-identity
-- unique index (migration 0051) go.
--
-- An active peer must now carry its pinned SLH-DSA key. A peer still active
-- without one was registered before wire v5 and every checkpoint from it is
-- already refused; it is retired here the way 0051 retires duplicate
-- identities (trust_status 'removed', removed_at stamped), so the row and the
-- checkpoints that reference it stay as history. Re-register it with
-- `pq_public_key_hex`. As with the rest of the ADR-0048 format break, dev
-- databases are expected to be reset.

UPDATE peer_nodes
   SET trust_status = 'removed',
       removed_at = NOW()
 WHERE removed_at IS NULL
   AND pq_key_id_hex IS NULL;

DROP INDEX IF EXISTS peer_nodes_active_bjj_identity_unique;

ALTER TABLE peer_nodes
    DROP CONSTRAINT IF EXISTS peer_nodes_active_bjj_coordinates_check;

ALTER TABLE peer_nodes
    DROP COLUMN bjj_pubkey_x,
    DROP COLUMN bjj_pubkey_y;

ALTER TABLE peer_nodes
    ADD CONSTRAINT peer_nodes_active_pq_identity_required CHECK (
        removed_at IS NOT NULL OR pq_key_id_hex IS NOT NULL
    );
