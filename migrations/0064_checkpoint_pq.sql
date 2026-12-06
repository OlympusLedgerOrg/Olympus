-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0046. Older checkpoints have no PQ signature and are kept for local audit.
ALTER TABLE own_checkpoints ADD COLUMN pq_signature JSONB;
ALTER TABLE peer_checkpoints
    ADD COLUMN pq_signature JSONB,
    ADD COLUMN smt_root_attestation JSONB,
    ALTER COLUMN groth16_proof DROP NOT NULL,
    ALTER COLUMN public_signals DROP NOT NULL;

ALTER TABLE peer_checkpoints DROP CONSTRAINT peer_checkpoints_current_identity_check;
ALTER TABLE peer_checkpoints
    ADD CONSTRAINT peer_checkpoints_current_identity_check CHECK (
        CASE
            WHEN wire_version = 1 THEN TRUE
            WHEN wire_version IN (2, 3, 4) THEN
                checkpoint_scope IS NOT NULL
                AND checkpoint_scope = 'shard'
                AND shard_id IS NOT NULL
                AND length(shard_id) BETWEEN 1 AND 128
                AND shard_id ~ '^[A-Za-z0-9:._-]+$'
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
                        AND groth16_proof IS NULL
                        AND public_signals IS NULL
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
            ELSE FALSE
        END
    );

-- Migration 0058 already dropped the 0051-era `_v2_*` names and owns the
-- current ones. `CREATE INDEX IF NOT EXISTS` is a no-op when the name already
-- exists, so 0058's `IN (2, 3)` indexes must be dropped here or wire-v4 rows
-- stay unindexed (and the unique dedup backstop keeps its narrower predicate).
DROP INDEX IF EXISTS peer_checkpoints_statement_unique;
DROP INDEX IF EXISTS peer_checkpoints_equivocation_height;
DROP INDEX IF EXISTS peer_checkpoints_equivocation_timestamp;

CREATE UNIQUE INDEX IF NOT EXISTS peer_checkpoints_statement_unique
    ON peer_checkpoints (
        signer_pubkey_x,
        signer_pubkey_y,
        wire_version,
        checkpoint_scope,
        shard_id,
        ledger_root,
        tree_size,
        checkpoint_timestamp
    )
    WHERE wire_version IN (2, 3, 4);

CREATE INDEX IF NOT EXISTS peer_checkpoints_equivocation_height
    ON peer_checkpoints (
        signer_pubkey_x,
        signer_pubkey_y,
        checkpoint_scope,
        shard_id,
        tree_size
    )
    WHERE wire_version IN (2, 3, 4);

CREATE INDEX IF NOT EXISTS peer_checkpoints_equivocation_timestamp
    ON peer_checkpoints (
        signer_pubkey_x,
        signer_pubkey_y,
        checkpoint_scope,
        shard_id,
        checkpoint_timestamp
    )
    WHERE wire_version IN (2, 3, 4);
