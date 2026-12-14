-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- Make 0079's key_credentials_commitment_consistency_chk NULL-safe.
--
-- 0079 compared commitment_version with `= 1` / `= 2`. For a row with a NULL
-- commitment_version, NULL commitment_x/y and a non-NULL commitment_hex, every
-- branch is FALSE or UNKNOWN, so the whole CHECK is UNKNOWN, which PostgreSQL
-- accepts. `IS NOT DISTINCT FROM` makes those tests FALSE instead. The plaintext,
-- version 1 and version 2 shapes 0079 admits are unchanged.
ALTER TABLE key_credentials
    DROP CONSTRAINT key_credentials_commitment_consistency_chk;

ALTER TABLE key_credentials
    ADD CONSTRAINT key_credentials_commitment_consistency_chk
    CHECK (
        (commitment_version IS NULL
         AND commitment_x IS NULL
         AND commitment_y IS NULL
         AND commitment_hex IS NULL)
        OR
        (commitment_version IS NOT DISTINCT FROM 1
         AND commitment_x IS NOT NULL
         AND commitment_y IS NOT NULL
         AND commitment_hex IS NULL)
        OR
        (commitment_version IS NOT DISTINCT FROM 2
         AND commitment_x IS NULL
         AND commitment_y IS NULL
         AND commitment_hex IS NOT NULL
         AND commitment_hex ~ '^[0-9a-f]{64}$')
    );
