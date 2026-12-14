-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 7: SBT commitments move from Pedersen on Baby Jubjub to BLAKE3.
--
-- Version 2 commitment, issued for every `commit: true` credential from now on:
--   m = BLAKE3("OLY:SBT:OPEN:V2" || jcs(details))
--   C = BLAKE3("OLY:SBT:COMMIT:V2" || lp(m) || lp(r)), r = 32 random bytes
-- stored as 64-char lowercase hex in commitment_hex with commitment_version = 2,
-- and bound into commit_id under "OLY:SBT:COMMIT-BIND:V2".
--
-- Version 1 rows (commitment_x/y, Pedersen) stay readable and verifiable until
-- step 8 removes Baby Jubjub; nothing issues them any more.
ALTER TABLE key_credentials
    ADD COLUMN commitment_hex VARCHAR(64);

ALTER TABLE key_credentials
    DROP CONSTRAINT key_credentials_commitment_consistency_chk;

-- The version tests are NULL-safe: with `= 1` / `= 2`, a row with a NULL
-- version and a commitment_hex makes the whole CHECK UNKNOWN, which PostgreSQL
-- accepts.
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
