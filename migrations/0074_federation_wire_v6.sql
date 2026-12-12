-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0074_federation_wire_v6.sql
--
-- Consistency Phase 3 PR-3 (federation acceptance, wire v6 hard
-- cutover, decision D4). Wire v6 is the wire-v5 signed checkpoint plus
-- an optional consistency-proof envelope, which is not stored: the
-- proof is judged against the receiver's anchor at acceptance and the
-- resulting acceptance_status/anchor stamp (migration 0073) is the
-- durable record. So the schema change is only admission:
--
--   * peer_checkpoints identity CHECK gains wire 6 on the wire-5
--     branch (same signed fields, same signer identity);
--   * statement/equivocation indexes for wire 6, mirroring 0070. The
--     statement index is per-version on purpose: a wire-v6 restatement
--     of a quarantined wire-v5 statement must store and promote, not
--     collide with the pre-cutover row.
--
-- Existing wire-v5 rows stay quarantined_unanchored (0073 backfill):
-- they were accepted without proofs and must not silently become
-- anchors. Operators re-anchor per (signer, shard); the promotion
-- loop then anchors the honest backlog and surfaces any fork branch.
--
-- The external-Postgres semantic-inventory digest must be regenerated
-- for this schema before merge (protocol in db/external/inventory.rs).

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
            WHEN wire_version IN (5, 6) THEN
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

CREATE UNIQUE INDEX peer_checkpoints_v6_statement_unique
    ON peer_checkpoints (
        signer_key_id_hex,
        shard_id,
        ledger_root,
        tree_size,
        checkpoint_timestamp,
        prior_root,
        blake3_smt_root
    )
    WHERE wire_version = 6;

CREATE INDEX peer_checkpoints_v6_equivocation_height
    ON peer_checkpoints (signer_key_id_hex, shard_id, tree_size)
    WHERE wire_version = 6;

CREATE INDEX peer_checkpoints_v6_equivocation_timestamp
    ON peer_checkpoints (signer_key_id_hex, shard_id, checkpoint_timestamp)
    WHERE wire_version = 6;
