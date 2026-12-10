-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 3, OLY:SBT:QUORUM:V3. A quorum credential pins one SLH-DSA
-- public key per signer (the roster, lowercase hex) and stores the approvals
-- collected over that roster and quorum_threshold, beside the BJJ V2
-- co-signatures in credential_quorum_signatures. Verification requires both.
-- A quorum row written before this migration has neither and no longer
-- verifies; there is no bridge (ADR-0048 acceptance scope).
ALTER TABLE key_credentials
    ADD COLUMN quorum_pq_roster JSONB,
    ADD COLUMN quorum_pq_approvals JSONB;

ALTER TABLE key_credentials
    ADD CONSTRAINT key_credentials_quorum_pq_shape CHECK (
        (quorum_pq_roster IS NULL AND quorum_pq_approvals IS NULL)
        OR (
            quorum_threshold IS NOT NULL
            AND jsonb_typeof(quorum_pq_roster) = 'array'
            AND jsonb_typeof(quorum_pq_approvals) = 'array'
        )
    );
