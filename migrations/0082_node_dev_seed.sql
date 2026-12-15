-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0082_node_dev_seed.sql
--
-- Baby Jubjub removal (ADR-0048, post-quantum only): the node's Baby Jubjub
-- authority key goes. It signs nothing any more (credentials are SLH-DSA
-- since migration 0069, checkpoints are format 3 since 0068, API keys are
-- independent secrets since 0078), and nothing publishes or verifies its
-- public key. Its only remaining job was to seed the development-only key
-- derivations (the dev credential and redaction SLH-DSA keys, the dev Ed25519
-- ingest key and the dev redaction blinding secret). Those need 32 random
-- bytes, not a curve point, so the seed gets its own table and the authority
-- registry goes:
--
--   * node_dev_seed holds the one 32-byte development seed. Bootstrap writes
--     it only in development/test (production and preview derive nothing
--     from it and never read it). The table is insert-only: a seed is never
--     rewritten.
--   * An existing development database keeps its derived keys: the active
--     authority row's bjj_private_dev (written only in development) becomes
--     the seed, byte for byte, so every dev key derived from it is unchanged.
--   * The public history of every authority key (active, revoked or
--     superseded) is copied into retired_bjj_authority_keys first: key ID,
--     public key coordinates, validity window, revocation time and successor
--     link, exactly as 0056's registry kept them, and never a private byte.
--     Format 1/2 own_checkpoints rows, kept as history, carry a hash of the
--     authority key that signed them (NULL on unsigned rows, 0041), its
--     coordinates (authority_pubkey_x/y) only when written after 0053, and
--     never its validity window or successor; this archive keeps that
--     lifecycle.
--     Nothing reads it at runtime and nothing writes it after this
--     migration (the runtime role may only SELECT).
--   * Then the authority rows, the single-active-authority index (0056) and
--     the bjj_pubkey_x, bjj_pubkey_y (0023) and bjj_private_dev (0033)
--     columns are dropped. OLYMPUS_BJJ_AUTHORITY_KEY and
--     OLYMPUS_AUTHORITY_ROTATION are no longer read.

CREATE TABLE node_dev_seed (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    seed BYTEA NOT NULL CHECK (octet_length(seed) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO node_dev_seed (seed)
SELECT bjj_private_dev
  FROM account_signing_keys
 WHERE purpose = 'authority'
   AND revoked_at IS NULL
   AND octet_length(bjj_private_dev) = 32
 ORDER BY created_at, key_id
 LIMIT 1;

CREATE TABLE retired_bjj_authority_keys (
    key_id             VARCHAR(36) PRIMARY KEY,
    bjj_pubkey_x       VARCHAR(78),
    bjj_pubkey_y       VARCHAR(78),
    created_at         TIMESTAMPTZ NOT NULL,
    valid_from         TIMESTAMPTZ,
    valid_until        TIMESTAMPTZ,
    revoked_at         TIMESTAMPTZ,
    replaced_by_key_id VARCHAR(36),
    archived_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO retired_bjj_authority_keys
    (key_id, bjj_pubkey_x, bjj_pubkey_y, created_at, valid_from, valid_until,
     revoked_at, replaced_by_key_id)
SELECT key_id, bjj_pubkey_x, bjj_pubkey_y, created_at, valid_from, valid_until,
       revoked_at, replaced_by_key_id
  FROM account_signing_keys
 WHERE purpose = 'authority';

DELETE FROM account_signing_keys WHERE purpose = 'authority';

DROP INDEX IF EXISTS ix_account_signing_keys_single_active_authority;

ALTER TABLE account_signing_keys
    DROP COLUMN bjj_pubkey_x,
    DROP COLUMN bjj_pubkey_y,
    DROP COLUMN bjj_private_dev;
