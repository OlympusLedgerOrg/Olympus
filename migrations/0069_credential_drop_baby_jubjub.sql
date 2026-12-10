-- SPDX-FileCopyrightText: 2026 Olympus Contributors
-- SPDX-License-Identifier: Apache-2.0

-- ADR-0048 step 3, post-quantum only: credential signatures are SLH-DSA
-- (migrations 0066 and 0067) and nothing else. The Baby Jubjub issuer key,
-- its issuance and revocation signatures, the pinned BJJ quorum signer set
-- and the OLY:SBT:QUORUM:V2 co-signature table go. An issuer is now named
-- only by the key ID inside issued_pq_signature.
--
-- Rows are kept: a row with SLH-DSA signatures still verifies, and a row
-- without them (minted before 0066) already verifies as invalid, the clean
-- break ADR-0048 orders. Nothing here reads the dropped columns.
DROP TABLE credential_quorum_signatures;

ALTER TABLE key_credentials
    DROP COLUMN issuer_pubkey_x,
    DROP COLUMN issuer_pubkey_y,
    DROP COLUMN issued_sig_r8x,
    DROP COLUMN issued_sig_r8y,
    DROP COLUMN issued_sig_s,
    DROP COLUMN revoked_sig_r8x,
    DROP COLUMN revoked_sig_r8y,
    DROP COLUMN revoked_sig_s,
    DROP COLUMN quorum_signers;
