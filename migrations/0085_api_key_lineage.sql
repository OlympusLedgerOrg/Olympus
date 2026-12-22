-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0085_api_key_lineage.sql
--
-- Records which API key created which. `POST /auth/keys` lets a key create
-- another key for the same account; without this link, revoking a leaked key
-- left every key it had created working. `parent_key_id` is the creating key,
-- and revoking a key now revokes its descendants too.
--
-- NULL means "not created by a key": registration, password reissue, admin
-- minting and bootstrap. Keys that exist before this migration are NULL
-- because their origin was never recorded.
--
-- ON DELETE SET NULL is a backstop only. Keys are deleted together with their
-- account, and a parent and its children always share an account.

ALTER TABLE api_keys
    ADD COLUMN parent_key_id VARCHAR(36)
        REFERENCES api_keys (id) ON DELETE SET NULL;

CREATE INDEX idx_api_keys_parent_key_id
    ON api_keys (parent_key_id)
    WHERE parent_key_id IS NOT NULL;
