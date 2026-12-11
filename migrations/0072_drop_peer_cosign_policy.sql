-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0072_drop_peer_cosign_policy.sql
--
-- ADR-0048 step 4 (PR 8d). `peer_nodes.cosign_credential_types` (migration
-- 0053) was the per-peer list of credential types this node would co-sign
-- for that peer under Baby Jubjub. Nothing reads it since credential
-- co-signing moved to SLH-DSA (migration 0069): the co-sign policy now lives
-- on the requester's pin in OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS
-- (`cosign_credential_types` there), and checkpoint co-signing is not
-- credential-typed. Registration stops accepting the field, and the column
-- and its CHECK go.

ALTER TABLE peer_nodes
    DROP CONSTRAINT IF EXISTS peer_nodes_cosign_credential_types_check;

ALTER TABLE peer_nodes
    DROP COLUMN IF EXISTS cosign_credential_types;
