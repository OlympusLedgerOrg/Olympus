-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0045 step 7: drop the Groth16 columns. Nothing has written them since
-- steps 2-4 (checkpoints carry no proof, wire v4 forbids one, the quorum
-- circuit and the cached document_existence bundle are gone), and every
-- reader was removed with this migration. Dropping a column is irreversible:
-- any proof data still held in rows written before ADR-0045 is discarded.
--
--   own_checkpoints.groth16_proof / public_signals         (0041)
--   peer_checkpoints.groth16_proof / public_signals        (0025)
--   key_credentials.quorum_proof / quorum_proof_signals    (0032)
--   ingest_records.zk_bundle                               (0029)
--
-- peer_checkpoints_current_identity_check (0064) references the two peer
-- columns. PostgreSQL would silently drop that whole multi-column CHECK along
-- with them, so it is dropped explicitly first and recreated below,
-- unchanged except for the two `IS NULL` clauses on the removed columns.

ALTER TABLE peer_checkpoints DROP CONSTRAINT peer_checkpoints_current_identity_check;

ALTER TABLE own_checkpoints
    DROP COLUMN groth16_proof,
    DROP COLUMN public_signals;

ALTER TABLE peer_checkpoints
    DROP COLUMN groth16_proof,
    DROP COLUMN public_signals;

ALTER TABLE key_credentials
    DROP COLUMN quorum_proof,
    DROP COLUMN quorum_proof_signals;

ALTER TABLE ingest_records
    DROP COLUMN zk_bundle;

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
