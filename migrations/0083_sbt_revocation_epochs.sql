-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- 0083_sbt_revocation_epochs.sql (ADR-0052)
--
-- Revocation state leaves the credential row. Audit M8 bound quorum policy
-- into the V2 issue/revoke signatures, but clearing both revoked_at and
-- revoked_pq_signature restored the genuine pre-revocation row, and no
-- row-local signature can distinguish that from never-revoked. These two
-- insert-only tables are the anchored replacement:
--
--   * sbt_revocation_records: one row per revoked credential, keyed by
--     commit_id, carrying the V2 revoke digest that is the leaf value in
--     the `sbt-revocations` SMT shard.
--   * sbt_revocation_epochs: one issuer-signed epoch per revocation
--     (genesis epoch 0 is the empty set). Each epoch binds the previous
--     epoch digest, the revoked-set shard root, and the revoked count
--     under OLY:SBT:REVOCATION-EPOCH:V1; "not revoked" is a non-membership
--     proof against that signed root, never a NULL column.
--
-- The runtime role holds SELECT/INSERT only (db/external/grants.rs):
-- records and epochs are append-only evidence. Existing revoked rows are
-- imported by the producer as successive epochs on first use, after their
-- stored V2 revocation signatures verify; this migration deliberately
-- does not fabricate digests in SQL.

CREATE TABLE sbt_revocation_epochs (
    epoch            BIGINT PRIMARY KEY CHECK (epoch >= 0),
    prev_epoch_digest BYTEA NOT NULL CHECK (octet_length(prev_epoch_digest) = 32),
    set_root         BYTEA NOT NULL CHECK (octet_length(set_root) = 32),
    revoked_count    BIGINT NOT NULL CHECK (revoked_count >= 0),
    issued_at_unix   BIGINT NOT NULL,
    epoch_digest     BYTEA NOT NULL UNIQUE CHECK (octet_length(epoch_digest) = 32),
    key_id           BYTEA NOT NULL CHECK (octet_length(key_id) = 32),
    signature        BYTEA NOT NULL CHECK (octet_length(signature) = 29792),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (revoked_count = epoch)
);

CREATE TABLE sbt_revocation_records (
    commit_id       BYTEA PRIMARY KEY CHECK (octet_length(commit_id) = 32),
    revoke_digest   BYTEA NOT NULL CHECK (octet_length(revoke_digest) = 32),
    credential_id   VARCHAR(36) NOT NULL,
    revoked_at_unix BIGINT NOT NULL,
    epoch           BIGINT NOT NULL REFERENCES sbt_revocation_epochs (epoch),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX ix_sbt_revocation_records_epoch
    ON sbt_revocation_records (epoch);
