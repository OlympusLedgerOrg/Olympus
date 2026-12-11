-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 4, federation wire v5: peers exchange format-3 checkpoints
-- (BLAKE3 snapshot root, one SLH-DSA-SHA2-256s signature) and a peer is
-- identified by its checkpoint SLH-DSA key ID instead of a Baby Jubjub key.
--
--   * peer_nodes gains the peer's pinned checkpoint public key and its key ID.
--     Rows registered before this migration keep NULL, and every wire-v5
--     checkpoint from such a peer is refused. There is no update path: like
--     the rest of ADR-0048 step 4 this is a clean break, and dev databases
--     are reset. The BJJ columns stay until the Baby Jubjub removal.
--   * peer_checkpoints accepts wire_version 5: the signer is the key ID in
--     signer_key_id_hex, ledger_root is the 64-hex BLAKE3 snapshot root, and
--     the signed prior root and parser-SMT root get their own columns. No BJJ
--     column and no authority hash is written for v5, so authority_pubkey_hash
--     loses NOT NULL. Rows of wire versions 1 to 4 stay as history.

ALTER TABLE peer_nodes
    ADD COLUMN pq_public_key_hex TEXT NULL,
    ADD COLUMN pq_key_id_hex TEXT NULL;

ALTER TABLE peer_nodes
    ADD CONSTRAINT peer_nodes_pq_identity_check CHECK (
        (pq_public_key_hex IS NULL AND pq_key_id_hex IS NULL)
        OR (
            COALESCE(pq_public_key_hex ~ '^[0-9a-f]{128}$', FALSE)
            AND COALESCE(pq_key_id_hex ~ '^[0-9a-f]{64}$', FALSE)
        )
    );

CREATE UNIQUE INDEX peer_nodes_active_pq_identity_unique
    ON peer_nodes (pq_key_id_hex)
    WHERE removed_at IS NULL AND pq_key_id_hex IS NOT NULL;

ALTER TABLE peer_checkpoints
    ADD COLUMN signer_key_id_hex TEXT NULL,
    ADD COLUMN prior_root TEXT NULL,
    ADD COLUMN blake3_smt_root TEXT NULL,
    ALTER COLUMN authority_pubkey_hash DROP NOT NULL;

-- Recreated with a wire-v5 branch. The v1 to v4 branches are unchanged from
-- 0065, plus `authority_pubkey_hash IS NOT NULL`, which the column's dropped
-- NOT NULL used to guarantee.
ALTER TABLE peer_checkpoints DROP CONSTRAINT peer_checkpoints_current_identity_check;

ALTER TABLE peer_checkpoints
    ADD CONSTRAINT peer_checkpoints_current_identity_check CHECK (
        CASE
            WHEN wire_version = 1 THEN authority_pubkey_hash IS NOT NULL
            WHEN wire_version IN (2, 3, 4) THEN
                checkpoint_scope IS NOT NULL
                AND checkpoint_scope = 'shard'
                AND shard_id IS NOT NULL
                AND length(shard_id) BETWEEN 1 AND 128
                AND shard_id ~ '^[A-Za-z0-9:._-]+$'
                AND authority_pubkey_hash IS NOT NULL
                AND signer_pubkey_x IS NOT NULL
                AND signer_pubkey_y IS NOT NULL
                AND bjj_signature_r8x IS NOT NULL
                AND bjj_signature_r8y IS NOT NULL
                AND bjj_signature_s IS NOT NULL
                AND tree_size >= 0
                AND checkpoint_timestamp >= 0
                AND signer_pubkey_x ~ '^(0|[1-9][0-9]*)$'
                AND signer_pubkey_y ~ '^(0|[1-9][0-9]*)$'
                AND ledger_root ~ '^(0|[1-9][0-9]*)$'
                AND authority_pubkey_hash ~ '^(0|[1-9][0-9]*)$'
                AND bjj_signature_r8x ~ '^(0|[1-9][0-9]*)$'
                AND bjj_signature_r8y ~ '^(0|[1-9][0-9]*)$'
                AND bjj_signature_s ~ '^(0|[1-9][0-9]*)$'
                AND length(signer_pubkey_x) <= 78
                AND length(signer_pubkey_y) <= 78
                AND length(ledger_root) <= 78
                AND length(authority_pubkey_hash) <= 78
                AND length(bjj_signature_r8x) <= 78
                AND length(bjj_signature_r8y) <= 78
                AND length(bjj_signature_s) <= 78
                AND signer_pubkey_x = (signer_pubkey_x::numeric)::text
                AND signer_pubkey_y = (signer_pubkey_y::numeric)::text
                AND ledger_root = (ledger_root::numeric)::text
                AND authority_pubkey_hash = (authority_pubkey_hash::numeric)::text
                AND bjj_signature_r8x = (bjj_signature_r8x::numeric)::text
                AND bjj_signature_r8y = (bjj_signature_r8y::numeric)::text
                AND bjj_signature_s = (bjj_signature_s::numeric)::text
                AND signer_pubkey_x::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND signer_pubkey_y::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND ledger_root::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND authority_pubkey_hash::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND bjj_signature_r8x::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND bjj_signature_r8y::numeric < 21888242871839275222246405745257275088548364400416034343698204186575808495617
                AND bjj_signature_s::numeric < 2736030358979909402780800718157159386076813972158567259200215660948447373041
                AND (
                    wire_version < 4
                    OR (
                        tree_size > 0
                        AND pq_signature IS NOT NULL
                        AND jsonb_typeof(pq_signature) = 'object'
                        AND COALESCE(pq_signature->>'key_id_hex' ~ '^[0-9a-f]{64}$', FALSE)
                        AND COALESCE(length(pq_signature->>'signature_hex') = 59584
                            AND pq_signature->>'signature_hex' ~ '^[0-9a-f]+$', FALSE)
                        AND smt_root_attestation IS NOT NULL
                        AND jsonb_typeof(smt_root_attestation) = 'object'
                    )
                )
                AND (
                    wire_version = 2
                    OR (
                        append_transition IS NOT NULL
                        AND jsonb_typeof(append_transition) = 'object'
                    )
                )
            WHEN wire_version = 5 THEN
                -- Every signed field is required: a NULL would make the regex
                -- clauses below pass. `->>` renders a JSON number as digits,
                -- so both pq_signature members must also be JSON strings.
                COALESCE(checkpoint_scope = 'shard', FALSE)
                AND COALESCE(length(shard_id) BETWEEN 1 AND 128
                    AND shard_id ~ '^[A-Za-z0-9:._-]+$', FALSE)
                AND tree_size > 0
                AND checkpoint_timestamp >= 0
                AND COALESCE(signer_key_id_hex ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(ledger_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(prior_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(blake3_smt_root ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(jsonb_typeof(pq_signature) = 'object', FALSE)
                AND COALESCE(jsonb_typeof(pq_signature->'key_id_hex') = 'string', FALSE)
                AND COALESCE(jsonb_typeof(pq_signature->'signature_hex') = 'string', FALSE)
                AND COALESCE(pq_signature->>'key_id_hex' = signer_key_id_hex, FALSE)
                AND COALESCE(length(pq_signature->>'signature_hex') = 59584
                    AND pq_signature->>'signature_hex' ~ '^[0-9a-f]+$', FALSE)
                AND COALESCE(jsonb_typeof(append_transition) = 'object', FALSE)
                AND COALESCE(append_transition->>'appended_leaf_hex' ~ '^[0-9a-f]{64}$', FALSE)
                AND COALESCE(jsonb_typeof(append_transition->'path') = 'object', FALSE)
                AND authority_pubkey_hash IS NULL
                AND signer_pubkey_x IS NULL
                AND signer_pubkey_y IS NULL
                AND bjj_signature_r8x IS NULL
                AND bjj_signature_r8y IS NULL
                AND bjj_signature_s IS NULL
                AND smt_root_attestation IS NULL
            ELSE FALSE
        END
    );

-- Wire-v5 counterparts of 0064's statement, height and timestamp indexes,
-- keyed by the signer's key ID. The statement key holds every signed field
-- (the v6 signature also covers prior_root and blake3_smt_root), so two
-- signed checkpoints that differ only in one of those are two statements:
-- the second is stored and flagged as equivocation, never taken as a replay.
CREATE UNIQUE INDEX peer_checkpoints_v5_statement_unique
    ON peer_checkpoints (
        signer_key_id_hex,
        shard_id,
        ledger_root,
        tree_size,
        checkpoint_timestamp,
        prior_root,
        blake3_smt_root
    )
    WHERE wire_version = 5;

CREATE INDEX peer_checkpoints_v5_equivocation_height
    ON peer_checkpoints (signer_key_id_hex, shard_id, tree_size)
    WHERE wire_version = 5;

CREATE INDEX peer_checkpoints_v5_equivocation_timestamp
    ON peer_checkpoints (signer_key_id_hex, shard_id, checkpoint_timestamp)
    WHERE wire_version = 5;
