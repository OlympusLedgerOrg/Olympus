-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 6: API keys stop deriving from Baby Jubjub.
--
-- Epoch 1 keys were "oly_" || hex(BLAKE3("OLY:APIKEY:V1" || bjj_priv)), with
-- the matching BJJ public key stored on the row and named in every SBT holder
-- string. Shor's algorithm recovers bjj_priv from that public key, and with it
-- the API key, so every epoch 1 key is revoked here. That is the clean break
-- ADR-0048's acceptance scope orders: no bridge, and the bootstrap mints a new
-- system key on the next start.
--
-- Epoch 2 keys come from independent secret material: a fresh 32-byte root
-- derived with BLAKE3 derive_key("OLY:APIKEY:V2", root) (bootstrap and admin
-- minting), or 32 bytes of OS randomness (self-service keys). Rows that never
-- carried a BJJ public key were always random, so they are epoch 2 as they are.
--
-- SBT holders move from "bjj:x:y" to "user:<user_id>". Only a key minted as
-- an SBT holder (the bootstrap system key, admin-minted keys) reads its
-- account's credentials, which keeps self-service keys from inheriting them
-- exactly as before, when only BJJ-bound keys did.
ALTER TABLE api_keys
    ADD COLUMN key_epoch SMALLINT NOT NULL DEFAULT 2,
    ADD COLUMN sbt_holder BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE api_keys
   SET key_epoch = 1,
       revoked_at = COALESCE(revoked_at, NOW())
 WHERE bjj_pubkey_x IS NOT NULL OR bjj_pubkey_y IS NOT NULL;

ALTER TABLE api_keys
    ADD CONSTRAINT ck_api_keys_key_epoch CHECK (key_epoch IN (1, 2)),
    ADD CONSTRAINT ck_api_keys_epoch_1_revoked
        CHECK (key_epoch <> 1 OR revoked_at IS NOT NULL),
    ADD CONSTRAINT ck_api_keys_sbt_holder_epoch_2
        CHECK (NOT sbt_holder OR key_epoch = 2);

DROP INDEX ix_api_keys_bjj_pubkey;

ALTER TABLE api_keys
    DROP COLUMN bjj_pubkey_x,
    DROP COLUMN bjj_pubkey_y;
