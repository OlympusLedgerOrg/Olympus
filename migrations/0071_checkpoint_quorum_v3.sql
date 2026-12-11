-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0071_checkpoint_quorum_v3.sql
--
-- ADR-0033 checkpoint quorum on SLH-DSA (ADR-0048 step 4, PR 8b). Federation
-- peers co-sign this node's format-3 checkpoints with
-- `olympus_crypto::checkpoint_quorum` (`OLY:CHECKPOINT:QUORUM:V3`), each
-- under its own checkpoint SLH-DSA key, the identity wire v5 pins on
-- `peer_nodes`.
--
--   * checkpoint_quorum_pins_v3 holds the quorum parameters every approval
--     binds: the threshold M and the roster of N checkpoint public keys. It
--     is written once, on the first collection attempt, so approvals collected
--     in later gossip rounds sign the same message. Insert-only: a second
--     attempt's INSERT ... ON CONFLICT DO NOTHING keeps the first pin.
--   * checkpoint_quorum_approvals_v3 holds one SLH-DSA approval per roster
--     member, named by its key ID. A row can exist only under a pin.
--
-- The BJJ-era `own_checkpoints.checkpoint_quorum_threshold` /
-- `checkpoint_quorum_signers` columns and `checkpoint_quorum_signatures`
-- table stay as history; nothing writes them for a format-3 checkpoint.
-- Both new tables need only SELECT and INSERT from the runtime role.

CREATE TABLE checkpoint_quorum_pins_v3 (
    checkpoint_id UUID PRIMARY KEY REFERENCES own_checkpoints (id) ON DELETE CASCADE,
    threshold     INTEGER NOT NULL,
    -- JSON array of 128-character lowercase hex SLH-DSA-SHA2-256s public keys,
    -- canonical order (sorted, deduplicated) as the approval message hashes it.
    roster        JSONB NOT NULL,
    pinned_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- ADR-0048: 2 <= M <= N, N >= 2.
    CONSTRAINT checkpoint_quorum_pins_v3_bounds CHECK (
        jsonb_typeof(roster) = 'array'
        AND jsonb_array_length(roster) >= 2
        AND threshold >= 2
        AND threshold <= jsonb_array_length(roster)
    )
);

CREATE TABLE checkpoint_quorum_approvals_v3 (
    checkpoint_id     UUID NOT NULL
        REFERENCES checkpoint_quorum_pins_v3 (checkpoint_id) ON DELETE CASCADE,
    signer_key_id_hex TEXT NOT NULL,
    signature_hex     TEXT NOT NULL,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (checkpoint_id, signer_key_id_hex),
    CONSTRAINT checkpoint_quorum_approvals_v3_key_id CHECK (
        signer_key_id_hex ~ '^[0-9a-f]{64}$'
    ),
    -- One SLH-DSA-SHA2-256s signature: 29,792 bytes.
    CONSTRAINT checkpoint_quorum_approvals_v3_signature CHECK (
        length(signature_hex) = 59584 AND signature_hex ~ '^[0-9a-f]+$'
    )
);
