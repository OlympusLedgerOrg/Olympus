-- SPDX-License-Identifier: Apache-2.0
--
-- 0076_checkpoint_quorum_caps.sql
--
-- Checkpoint-quorum caps core: roster at most 16 distinct members, and at
-- most one stored approval per roster member (approvals presented beyond
-- the roster size are refused by every verifier before signature work).
--
-- The pin constraint is NOT VALID: a legacy pin over the cap stays stored
-- as evidence, labelled by the collector and never truncated, while every
-- new pin is held to the cap. The approvals trigger locks the pin row so
-- concurrent inserts serialize on the count check; it caps stored rows at
-- min(roster size, 16), so a legacy oversized pin cannot accumulate more
-- than the cap either.

ALTER TABLE checkpoint_quorum_pins_v3
    ADD CONSTRAINT checkpoint_quorum_pins_v3_roster_cap CHECK (
        jsonb_typeof(roster) = 'array'
        AND jsonb_array_length(roster) <= 16
    ) NOT VALID;

CREATE OR REPLACE FUNCTION checkpoint_quorum_approvals_v3_cap()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    roster_size INTEGER;
    approval_count INTEGER;
BEGIN
    SELECT jsonb_array_length(roster)
      INTO roster_size
      FROM checkpoint_quorum_pins_v3
     WHERE checkpoint_id = NEW.checkpoint_id
       FOR UPDATE;
    IF roster_size IS NULL THEN
        -- No pin: the foreign key refuses the row.
        RETURN NEW;
    END IF;
    SELECT COUNT(*)
      INTO approval_count
      FROM checkpoint_quorum_approvals_v3
     WHERE checkpoint_id = NEW.checkpoint_id
       AND signer_key_id_hex <> NEW.signer_key_id_hex;
    IF approval_count >= LEAST(roster_size, 16) THEN
        RAISE EXCEPTION 'checkpoint quorum approvals exceed the roster cap'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS checkpoint_quorum_approvals_v3_cap
    ON checkpoint_quorum_approvals_v3;
CREATE TRIGGER checkpoint_quorum_approvals_v3_cap
BEFORE INSERT OR UPDATE OF checkpoint_id, signer_key_id_hex
ON checkpoint_quorum_approvals_v3
FOR EACH ROW
EXECUTE FUNCTION checkpoint_quorum_approvals_v3_cap();
