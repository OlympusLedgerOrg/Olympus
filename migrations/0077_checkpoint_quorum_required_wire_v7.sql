-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0077_checkpoint_quorum_required_wire_v7.sql
--
-- Checkpoint-quorum PR-5: required mode + federation wire v7 hard
-- cutover (decision Q3). Wire v7 is the wire-v6 signed checkpoint plus
-- an optional witness envelope (threshold, roster, approvals); the
-- envelope is stored as evidence for pending-witness promotion and
-- re-verified there, never trusted as stored.
--
--   * peer_checkpoints identity CHECK gains wire 7 on the wire-5/6
--     branch (same signed fields, same signer identity);
--   * acceptance_status gains 'quarantined_pending_witness': a
--     consistency-anchored checkpoint required mode is holding for an
--     anchored-satisfied witness quorum. It does not anchor, cosign
--     or serve as latest;
--   * witness_envelope JSONB stores the carried envelope, bounded to
--     the 1.25 MiB wire cap (the roster/approval caps are enforced
--     before storage in code);
--   * shards.checkpoint_quorum_mode_override carries the per-shard
--     mode override ('off'/'evidence'/'required'), mirroring the
--     threshold override (0062); NULL derives from env/threshold;
--   * statement/equivocation indexes for wire 7, mirroring 0075, plus
--     a pending-witness retry index. The statement index is
--     per-version on purpose: a wire-v7 restatement of a quarantined
--     wire-v6 statement must store and promote, not collide with the
--     pre-cutover row.
--
-- Existing rows are unchanged: wire-v5/v6 rows keep their acceptance
-- states as evidence, and no row is promoted or demoted by this
-- migration. Wire v6 arrivals are refused by name from this release.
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
            WHEN wire_version IN (5, 6, 7) THEN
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


ALTER TABLE peer_checkpoints
    DROP CONSTRAINT ck_peer_checkpoints_acceptance_status;

ALTER TABLE peer_checkpoints
    ADD CONSTRAINT ck_peer_checkpoints_acceptance_status CHECK (
        acceptance_status IN (
            'quarantined_unanchored',
            'quarantined_pending_proof',
            'quarantined_pending_witness',
            'quarantined_suspicious',
            'anchored_accepted',
            'historical_verified',
            'proven_equivocation'
        )
    );

ALTER TABLE peer_checkpoints
    ADD COLUMN witness_envelope JSONB;

ALTER TABLE peer_checkpoints
    ADD CONSTRAINT ck_peer_checkpoints_witness_envelope CHECK (
        witness_envelope IS NULL
        OR (
            jsonb_typeof(witness_envelope) = 'object'
            AND octet_length(witness_envelope::text) <= 1310720
        )
    );

ALTER TABLE shards
    ADD COLUMN checkpoint_quorum_mode_override TEXT;

ALTER TABLE shards
    ADD CONSTRAINT ck_shards_checkpoint_quorum_mode_override CHECK (
        checkpoint_quorum_mode_override IS NULL
        OR checkpoint_quorum_mode_override IN ('off', 'evidence', 'required')
    );

CREATE UNIQUE INDEX peer_checkpoints_v7_statement_unique
    ON peer_checkpoints (
        signer_key_id_hex,
        shard_id,
        ledger_root,
        tree_size,
        checkpoint_timestamp,
        prior_root,
        blake3_smt_root
    )
    WHERE wire_version = 7;

CREATE INDEX peer_checkpoints_v7_equivocation_height
    ON peer_checkpoints (signer_key_id_hex, shard_id, tree_size)
    WHERE wire_version = 7;

CREATE INDEX peer_checkpoints_v7_equivocation_timestamp
    ON peer_checkpoints (signer_key_id_hex, shard_id, checkpoint_timestamp)
    WHERE wire_version = 7;

CREATE INDEX peer_checkpoints_pending_witness_retry
    ON peer_checkpoints (signer_key_id_hex, shard_id, tree_size)
    WHERE wire_version = 7
      AND acceptance_status = 'quarantined_pending_witness';
