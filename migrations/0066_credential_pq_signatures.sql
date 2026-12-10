-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 3: the SLH-DSA-SHA2-256s leg of credential issue and
-- revocation signatures (olympus_crypto::sbt_pq), stored beside the Baby
-- Jubjub columns. Verification requires both legs, so a row written before
-- this migration (NULL here) no longer verifies and grants no scopes; the
-- node re-mints its own authority SBT at the next start. ADR-0048's
-- acceptance scope has no legacy bridge, and nothing outside this node holds
-- these rows yet.
ALTER TABLE key_credentials
    ADD COLUMN issued_pq_signature JSONB,
    ADD COLUMN revoked_pq_signature JSONB;

ALTER TABLE key_credentials
    ADD CONSTRAINT key_credentials_issued_pq_signature_shape CHECK (
        issued_pq_signature IS NULL
        OR (
            jsonb_typeof(issued_pq_signature) = 'object'
            AND COALESCE(issued_pq_signature->>'key_id_hex' ~ '^[0-9a-f]{64}$', FALSE)
            AND COALESCE(length(issued_pq_signature->>'signature_hex') = 59584
                AND issued_pq_signature->>'signature_hex' ~ '^[0-9a-f]+$', FALSE)
        )
    ),
    ADD CONSTRAINT key_credentials_revoked_pq_signature_shape CHECK (
        revoked_pq_signature IS NULL
        OR (
            revoked_at IS NOT NULL
            AND jsonb_typeof(revoked_pq_signature) = 'object'
            AND COALESCE(revoked_pq_signature->>'key_id_hex' ~ '^[0-9a-f]{64}$', FALSE)
            AND COALESCE(length(revoked_pq_signature->>'signature_hex') = 59584
                AND revoked_pq_signature->>'signature_hex' ~ '^[0-9a-f]+$', FALSE)
        )
    );
