// SPDX-License-Identifier: Apache-2.0

use super::grants::{
    EXTERNAL_PG_ENUM_TYPES, EXTERNAL_PG_SEQUENCE_GRANTS, EXTERNAL_PG_TABLE_GRANTS,
};
use super::session::{session_policy_error, ExternalPgSessionPolicyError};
use sqlx::postgres::PgConnection;

/// BLAKE3 of the canonical PostgreSQL table, column, sequence, enum, routine,
/// trigger, index, and constraint inventory produced by
/// `external_pg_semantic_inventory_digest`. This is populated from the
/// reviewed v0.10.0 migration result and pins executable write semantics.
///
/// The inventory query pins `COLLATE "C"` on all four sort keys (issue
/// #1613.1): the canonical ordering must not depend on the cluster's default
/// collation. Validated 2026-08-12 against real PostgreSQL 16.13 databases
/// created with `LC_COLLATE 'C'` and `LC_COLLATE 'en_US.UTF-8'`: the as-is
/// query reproduced this exact constant on BOTH (675 rows — the current
/// catalog's total order coincides under the two collations, so the drift was
/// latent, not active), and the `COLLATE "C"` form reproduces it identically,
/// which is why the pinned value did not change with the query hardening.
///
/// Regenerated for the merged migration set ending in
/// `0063_trust_list_transitions`:
///
/// - `0058_peer_checkpoints_v3_indexes` drops the three `wire_version = 2`
///   partial indexes on `peer_checkpoints` (`peer_checkpoints_v2_statement_unique`,
///   `_v2_equivocation_height`, `_v2_equivocation_timestamp`) and recreates
///   them under new names predicated on `wire_version IN (2, 3)`. Object count
///   unchanged (675 -> 675): three index *definitions* change, not the number
///   of inventory objects.
/// - `0059_redaction_blind_secret_registry` adds the
///   single-active-redaction-blind-secret partial index
///   (`purpose = 'redaction_blind_secret'`, docs/guides/key-rotation.md — redaction
///   blind-secret rotation registry) — 675 inventory rows before, 676 after.
/// - `0060_own_checkpoints_smt_root_attestation` (ADR-0044) adds four nullable
///   columns to `own_checkpoints` (`blake3_smt_root`, `blake3_smt_sig_r8x`,
///   `blake3_smt_sig_r8y`, `blake3_smt_sig_s`) — 676 inventory rows before,
///   680 after.
/// - `0061_own_checkpoints_quorum_params` (ADR-0033 producer) adds two
///   nullable columns to `own_checkpoints` (`checkpoint_quorum_threshold`,
///   `checkpoint_quorum_signers`) plus the guarded
///   `ck_own_checkpoints_quorum_threshold_positive` CHECK constraint — 680
///   inventory rows before, 683 after.
/// - `0062_shards_checkpoint_quorum_threshold` (ADR-0033 per-shard threshold
///   override) adds one nullable column to `shards`
///   (`checkpoint_quorum_threshold_override`) plus the guarded
///   `ck_shards_checkpoint_quorum_threshold_positive` CHECK constraint — 683
///   inventory rows before, 685 after.
/// - `0063_trust_list_transitions` (ADR-0041 §6) adds the three append-only
///   trust-transition tables (`trust_transition_candidates`,
///   `trust_candidate_events`, `trust_accepted_transitions`) with their
///   CHECK/UNIQUE constraints, foreign keys, and partial/expression unique
///   indexes — 685 inventory rows before, 747 after.
///
/// The previous value was
/// `f4a75b468899d53e052916b79c160b03b64348388fd301740e00eca695cffb2d` (itself
/// set by `0062_shards_checkpoint_quorum_threshold`, 683 -> 685; reproduced
/// exactly against the pre-0063 migration set as the regeneration protocol's
/// control run).
///
/// Regenerated 2026-11-26 with the documented helper against the verified
/// **PostgreSQL 15.16** embedded package (`pg-embed-local`'s `PG_V15`):
/// `OLYMPUS_INVENTORY_REGEN_URL=… cargo test -p olympus-desktop --lib
/// regen_semantic_inventory_digest -- --ignored --nocapture` reported 747
/// inventory rows and produced this value. 15 is the only major the runtime
/// accepts: both `validate_external_pg_migration_maintenance_authority` and
/// `validate_external_pg_session` require `150_000..160_000`.
///
/// The digest normalizes CRLF to LF in each definition before hashing
/// (`external_pg_semantic_inventory_digest`). Migration files carry the
/// checkout's line endings, and PostgreSQL stores routine source verbatim in
/// `prosrc`, so a CRLF Windows checkout used to hash differently from an LF
/// Linux checkout of the same commit (747 rows both ways). The normalized
/// value therefore matches every checkout and the Linux CI fixture.
///
/// Regenerated 2026-12-06 for `0064_checkpoint_pq`'s wire-v4 indexes. The
/// migration now drops the names `0058` actually creates
/// (`peer_checkpoints_statement_unique`, `peer_checkpoints_equivocation_height`,
/// `peer_checkpoints_equivocation_timestamp`) before recreating them, so those
/// indexes carry `wire_version IN (2, 3, 4)` instead of leaving
/// `CREATE INDEX IF NOT EXISTS` a no-op over 0058's `IN (2, 3)` predicate. The
/// reviewed catalog therefore changed. Per the regeneration protocol, the
/// control run against the pre-change migration set reproduced the previous
/// value exactly (`96dde6f59c9e3a7c4330c373197ab7abfa526fcb3f1489e1f649894cffa3a433`,
/// 750 rows), and the post-change run produced this value over the same
/// 750-row inventory.
///
/// Regenerated 2026-12-09 for `0065_drop_groth16_columns` (ADR-0045 step 7),
/// which drops seven Groth16 columns (`own_checkpoints` and `peer_checkpoints`
/// `groth16_proof`/`public_signals`, `key_credentials`
/// `quorum_proof`/`quorum_proof_signals`, `ingest_records.zk_bundle`) and
/// recreates `peer_checkpoints_current_identity_check` without its two clauses
/// on the dropped peer columns — 750 inventory rows before, 743 after. Run
/// with the documented helper against the verified PostgreSQL 15.16 package
/// (and repeated on 16, with identical results); the control run against the
/// pre-change migration set reproduced the previous value
/// (`988f2c3bb6f36ceb9f621888e4bf83f3b2e4ffbf10b90c959aa99f99e449f6c4`,
/// 750 rows) exactly.
///
/// Regenerated 2026-12-10 for `0066_credential_pq_signatures` (ADR-0048 step
/// 3), which adds `key_credentials.issued_pq_signature` and
/// `revoked_pq_signature` with one shape CHECK each — 743 inventory rows
/// before, 747 after. Run with the documented helper against the verified
/// PostgreSQL 15.16 package; the control run against the pre-change migration
/// set reproduced the previous value
/// (`39bbdd6eae68212ceb3cddd4c6c2795f272a433654a38a4d6954aac24eafaac9`,
/// 743 rows) exactly. The 0066 result was
/// `d307f69747db18b83cd66e77437eecea5fcbce3732642ad66380a84a6e85e4d9`
/// (747 rows).
///
/// Regenerated 2026-12-10 for `0067_credential_quorum_v3` (ADR-0048 step 3),
/// which adds `key_credentials.quorum_pq_roster` and `quorum_pq_approvals`
/// with one shape CHECK — 747 inventory rows before, 750 after. The control
/// run (0066 applied, 0067 absent) reproduced the 0066 result above.
///
/// Regenerated 2026-12-10 for `0068_blake3_snapshot_tree` (ADR-0048 step 4),
/// renumbered from 0066 when `0066_credential_pq_signatures` and
/// `0067_credential_quorum_v3` landed first. It adds
/// `ingest_records.snapshot_suite` with its check constraint and recreates
/// `own_checkpoints_v2_scope_check` with a format-3 branch — 750 inventory
/// rows before, 752 after. Every signed format-3 field (`transition_leaf`,
/// `transition_path`, the two roots and the `pq_signature` key ID and length)
/// must be present, since a NULL made the old regex clauses pass, and both
/// `pq_signature` members must be JSON strings (`->>` renders a number as
/// digits). The control run (0066 and 0067 applied, 0068 absent) reproduced
/// the 0067 result above. The 0068 result was
/// `13497db9d47648deedb3f7165b4eb104c0bd8856d586b8bd110973babcbf1aa5`
/// (752 rows).
///
/// Regenerated 2026-12-10 for `0069_credential_drop_baby_jubjub` (ADR-0048
/// step 3, post-quantum only; written as 0068 and renumbered when
/// `0068_blake3_snapshot_tree` landed first), which drops the nine Baby
/// Jubjub credential columns on `key_credentials` and the
/// `credential_quorum_signatures` table — 752 inventory rows before,
/// 728 after. Run with the documented helper against the verified
/// PostgreSQL 15.16 package; the control run (0068 applied, 0069 absent)
/// reproduced the 0068 result above exactly. The 0069 result was
/// `14c03a0da6480236dcf5d5aebf8c2ef2d0aa72f3dd491d3f61b5629fd73468fc` (728 rows).
///
/// Regenerated 2026-12-10 for `0070_federation_wire_v5` (ADR-0048 step 4,
/// federation wire v5). It adds `peer_nodes.pq_public_key_hex` and
/// `pq_key_id_hex` with a shape CHECK and an active-identity unique index,
/// adds `peer_checkpoints.signer_key_id_hex`, `prior_root` and
/// `blake3_smt_root`, drops NOT NULL from `authority_pubkey_hash`, recreates
/// `peer_checkpoints_current_identity_check` with a wire-v5 branch, and adds
/// three wire-v5 indexes — 728 inventory rows before, 738 after. The control
/// run (0069 applied, 0070 absent) reproduced the 0069 result above.
/// Regenerated again 2026-12-11 when the wire-v5 statement index gained
/// `prior_root` and `blake3_smt_root` (row count unchanged, 738).
///
/// Regenerated 2026-12-11 for `0071_checkpoint_quorum_v3` (ADR-0033 on
/// SLH-DSA, ADR-0048 step 4). It adds the insert-only
/// `checkpoint_quorum_pins_v3` and `checkpoint_quorum_approvals_v3` tables
/// with their keys, foreign keys and CHECKs — 738 inventory rows before, 757
/// after. The control run (0070 applied, 0071 absent) reproduced the 0070
/// result above.
///
/// Regenerated 2026-12-11 for `0072_drop_peer_cosign_policy` (ADR-0048 step
/// 4, PR 8d). It drops `peer_nodes.cosign_credential_types` and its CHECK —
/// 757 inventory rows before, 755 after. The control run (0071 applied, 0072
/// absent) reproduced the 0071 result above.
///
/// Regenerated 2026-12-12 for `0073_checkpoint_anchors_frontiers`
/// (ADR-0049 Phase 3 PR-1). It adds the `checkpoint_anchors`,
/// `checkpoint_anchor_events` and `checkpoint_frontiers` tables with their keys,
/// CHECKs and indexes — 755 inventory rows before, 815 after. Computed with
/// this file's SQL and digest over the sqlx-applied migration set on
/// PostgreSQL 16; the control run (0072 applied, 0073 absent) reproduced the
/// 0072 result above exactly (755 rows).
///
/// Regenerated 2026-12-12 for `0074_snapshot_depth_32` (ADR-0050). It only
/// widens the `checkpoint_anchors`, `checkpoint_frontiers` and
/// `peer_checkpoints` size and frontier CHECKs to depth 32, so the row count
/// stays at 815 and only those CHECK definitions change. Computed with this
/// file's SQL and digest on PostgreSQL 16 over the migration set applied one
/// transaction per file after creating sqlx's `_sqlx_migrations` table; the
/// control run (0073 applied, 0074 absent) reproduced the 0073 result above
/// exactly (815 rows). The 0074 result was
/// `3b4c65229ab258f182ba329819cc2271fa2cefd30e6e5909db646408cd52e66b`
/// (815 rows).
///
/// Regenerated 2026-12-12 for `0075_federation_wire_v6` (ADR-0049 Phase 3
/// PR-3, written as 0074 and renumbered when `0074_snapshot_depth_32`
/// landed first) — 815 inventory rows before, 818 after. Run with the
/// documented helper against the verified PostgreSQL 15.16 package; the
/// control run (0074 applied, 0075 absent) reproduced the 0074 result above
/// exactly. The 0075 result was
/// `1713169385cffa2ed43f476f9a3b606605605a189a8d35222689eb5d741ff6fe`
/// (818 rows).
///
/// Regenerated 2026-12-13 for `0076_checkpoint_quorum_caps` — 818 inventory
/// rows before, 821 after. Run on PostgreSQL 15.16 over the migration set
/// applied with sqlx's migrator; the control run (0075 applied, 0076 absent)
/// reproduced the 0075 result above exactly.
///
/// Regenerated 2026-12-13 for `0077_checkpoint_quorum_required_wire_v7`
/// (checkpoint-quorum PR-5) — 821 inventory rows before, 829 after. Run on
/// PostgreSQL 15.16 over the migration set applied with sqlx's migrator; the
/// control run (0076 applied, 0077 absent) reproduced the 0076 result
/// `f445121cd58c4d9e8d87d54d81be8dcb9273fd380c3bece529ba17e767176bde`
/// (821 rows) exactly. The 0077 result was
/// `e20bcd39005c20269bd52891c6fce4bc71a670126f05310fd698c50fe969e1ce`
/// (829 rows).
///
/// Regenerated 2026-12-14 for `0078_api_key_epoch_2` (ADR-0048 step 6). It
/// adds `api_keys.key_epoch` and `api_keys.sbt_holder` with three CHECKs and
/// drops `bjj_pubkey_x`, `bjj_pubkey_y` and `ix_api_keys_bjj_pubkey` — 829
/// inventory rows before, 831 after. Run with the documented helper on
/// PostgreSQL 16 over the migration set applied with sqlx's migrator; the
/// control run (0077 applied, 0078 absent) reproduced the 0077 result above
/// exactly. The 0078 result was
/// `9de54cc7c64e016eb9bbd08fa910954fd93b66cd4be19f5091578797ad8b6817`
/// (831 rows).
///
/// Regenerated 2026-12-14 for `0079_sbt_commitment_v2` (ADR-0048 step 7). It
/// adds `key_credentials.commitment_hex` and replaces
/// `key_credentials_commitment_consistency_chk` to admit version 2 rows — 831
/// inventory rows before, 832 after. Same helper and PostgreSQL 16; the
/// control run (0078 applied, 0079 absent) reproduced the 0078 result exactly.
/// The 0079 result was
/// `11590ce98f9290107cb8c45623ec06dbd8cf928b1da0717c6ca0886dee663fa7`
/// (832 rows).
///
/// Regenerated 2026-12-14 for `0080_sbt_commitment_check_null_safe`. It
/// recreates `key_credentials_commitment_consistency_chk` with NULL-safe
/// version tests (`IS NOT DISTINCT FROM`), so only that CHECK's definition
/// changes — 832 inventory rows before and after. Same helper and PostgreSQL
/// 16; the control run (0079 applied, 0080 absent) reproduced the 0079 result
/// above exactly.
///
/// Regenerated 2026-12-15 for `0081_peer_drop_baby_jubjub` (Baby Jubjub
/// removal). It retires active peers that carry no checkpoint SLH-DSA key,
/// drops `peer_nodes.bjj_pubkey_x`/`bjj_pubkey_y` with their 0051 CHECK and
/// active-identity unique index, and adds
/// `peer_nodes_active_pq_identity_required` — 832 inventory rows before, 829
/// after. Run against the verified PostgreSQL 15.16 package; the control run
/// (0080 applied, 0081 absent) reproduced the 0080 result above exactly.
/// The 0081 result was
/// `e81bf85ec0d203a4d89af27791d24ccd9da243a618b22503540af3acced9cfbf`
/// (829 rows).
///
/// Regenerated 2026-12-15 for `0082_node_dev_seed` (Baby Jubjub removal). It
/// adds the insert-only `node_dev_seed` table (singleton key, 32-byte CHECK)
/// and the read-only `retired_bjj_authority_keys` archive (the authority keys'
/// public history), and drops `ix_account_signing_keys_single_active_authority`
/// with the `account_signing_keys.bjj_pubkey_x`, `bjj_pubkey_y` and
/// `bjj_private_dev` columns — 829 inventory rows before, 845 after. Same helper and PostgreSQL
/// 15.16 package; the 0081 result above, produced the same day, is the
/// control for this migration set.
///
/// Regenerated 2026-12-18 for `0083_ledger_insert_only` (V8 audit, ledger
/// tables). It adds three trigger functions and six triggers making
/// `ingest_records`, `smt_leaves` and `own_checkpoints` insert-only (a
/// one-way snapshot fill on `ingest_records`) — 845 inventory rows before,
/// 854 after. Run with the same helper query, sqlx migrator and digest on
/// PostgreSQL 16.15; the control run (0082 applied, 0083 absent) reproduced
/// the 0082 value `b4d90f9a13c200b152a56ceda07d9606c73fd08030a8880b0b1bd35d67fa00de`
/// (845 rows) exactly.
///
/// Regenerated 2026-12-18 for `0084_sbt_revocation_epochs` (ADR-0052), which
/// adds the insert-only epoch and record tables, their constraints and the
/// epoch index. PostgreSQL 15.16 with the app migrator produced 889 rows.
/// Removing only the new tables in a rolled-back control transaction
/// reproduced the 0083 inventory digest above exactly (854 rows).
///
/// Regenerated 2026-12-22 for `0085_api_key_lineage`, which adds
/// `api_keys.parent_key_id` with its self-referencing foreign key and partial
/// index — 889 inventory rows before, 892 after. Run with the documented
/// helper against the verified PostgreSQL 15.16 package; the control run
/// (0084 applied, 0085 absent) reproduced the 0084 value
/// `a3bbbe2a6b2fb2ff89be736d7417a2def48a8e91f5054c09e15cd426ecae58ab`
/// (889 rows) exactly.
const EXTERNAL_PG_SEMANTIC_INVENTORY_BLAKE3: &str =
    "9e6afdc78bb80d4f77a37f2fbaeb0372a6531369adb011e2552c3a19c4e16c8a";

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct ExternalPgTrustedBoundaryProbe {
    pub(super) has_untrusted_boundary: bool,
}

const EXTERNAL_PG_TRUSTED_BOUNDARY_PROBE_SQL: &str = r#"
WITH RECURSIVE
current_db AS (
    SELECT database.oid, database.datdba, database.datacl
    FROM pg_catalog.pg_database AS database
    WHERE database.datname = current_database()
),
migration_role AS (
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    WHERE role.rolname = $1
),
runtime_role AS (
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    WHERE role.rolname = $2
),
database_owner_role AS (
    SELECT
        role.oid,
        role.rolcanlogin,
        role.rolsuper,
        role.rolcreaterole,
        role.rolcreatedb,
        role.rolreplication,
        role.rolbypassrls
    FROM current_db
    JOIN pg_catalog.pg_roles AS role
      ON role.oid = current_db.datdba
),
pg_database_owner_role AS (
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    WHERE role.rolname = 'pg_database_owner'
),
trusted_acl_roles AS (
    SELECT oid FROM database_owner_role
    UNION
    SELECT oid FROM migration_role
    UNION
    SELECT oid FROM runtime_role
    UNION
    SELECT oid FROM pg_database_owner_role
),
trusted_creator_roles AS (
    SELECT oid FROM database_owner_role
    UNION
    SELECT oid FROM migration_role
),
trusted_grantor_roles AS (
    SELECT oid FROM database_owner_role
    UNION
    SELECT oid FROM migration_role
    UNION
    SELECT oid FROM pg_database_owner_role
),
protected_roles AS (
    SELECT oid FROM database_owner_role
    UNION
    SELECT oid FROM migration_role
    UNION
    SELECT oid FROM runtime_role
),
protected_role_members(oid) AS (
    SELECT membership.member
    FROM pg_catalog.pg_auth_members AS membership
    JOIN protected_roles AS protected
      ON protected.oid = membership.roleid
    UNION
    SELECT membership.member
    FROM pg_catalog.pg_auth_members AS membership
    JOIN protected_role_members AS inherited_member
      ON inherited_member.oid = membership.roleid
),
default_object_types(object_type) AS (
    VALUES
        ('r'::"char"),
        ('S'::"char"),
        ('f'::"char"),
        ('T'::"char"),
        ('n'::"char")
),
effective_global_defaults AS (
    SELECT
        creator.oid AS creator_oid,
        object_types.object_type,
        default_privilege.*
    FROM trusted_creator_roles AS creator
    CROSS JOIN default_object_types AS object_types
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(
            (
                SELECT default_acl.defaclacl
                FROM pg_catalog.pg_default_acl AS default_acl
                WHERE default_acl.defaclrole = creator.oid
                  AND default_acl.defaclnamespace = 0
                  AND default_acl.defaclobjtype = object_types.object_type
            ),
            pg_catalog.acldefault(object_types.object_type, creator.oid)
        )
    ) AS default_privilege
),
effective_schema_defaults AS (
    SELECT
        default_acl.defaclrole AS creator_oid,
        default_acl.defaclobjtype AS object_type,
        default_privilege.*
    FROM pg_catalog.pg_default_acl AS default_acl
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        default_acl.defaclacl
    ) AS default_privilege
    WHERE default_acl.defaclnamespace <> 0
),
semantic_object_owners AS (
    SELECT collation_record.collowner AS owner_oid
    FROM pg_catalog.pg_collation AS collation_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = collation_record.collnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT conversion_record.conowner
    FROM pg_catalog.pg_conversion AS conversion_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = conversion_record.connamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT operator_record.oprowner
    FROM pg_catalog.pg_operator AS operator_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = operator_record.oprnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT operator_class_record.opcowner
    FROM pg_catalog.pg_opclass AS operator_class_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = operator_class_record.opcnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT operator_family_record.opfowner
    FROM pg_catalog.pg_opfamily AS operator_family_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = operator_family_record.opfnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT text_search_config_record.cfgowner
    FROM pg_catalog.pg_ts_config AS text_search_config_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = text_search_config_record.cfgnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT text_search_dictionary_record.dictowner
    FROM pg_catalog.pg_ts_dict AS text_search_dictionary_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = text_search_dictionary_record.dictnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
    UNION ALL
    SELECT statistics_record.stxowner
    FROM pg_catalog.pg_statistic_ext AS statistics_record
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = statistics_record.stxnamespace
    WHERE namespace.nspname <> 'information_schema'
      AND namespace.nspname !~ '^pg_'
)
SELECT (
    NOT EXISTS (SELECT 1 FROM migration_role)
    OR NOT EXISTS (SELECT 1 FROM runtime_role)
    OR EXISTS (
        SELECT 1
        FROM migration_role
        CROSS JOIN runtime_role
        CROSS JOIN database_owner_role
        WHERE migration_role.oid = runtime_role.oid
           OR migration_role.oid = database_owner_role.oid
           OR runtime_role.oid = database_owner_role.oid
    )
    OR EXISTS (
        SELECT 1
        FROM database_owner_role
        WHERE database_owner_role.rolcanlogin
           OR database_owner_role.rolsuper
           OR database_owner_role.rolcreaterole
           OR database_owner_role.rolcreatedb
           OR database_owner_role.rolreplication
           OR database_owner_role.rolbypassrls
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        WHERE membership.member IN (
            SELECT oid FROM migration_role
            UNION
            SELECT oid FROM runtime_role
            UNION
            SELECT oid FROM database_owner_role
        )
    )
    OR EXISTS (
        SELECT 1
        FROM current_db
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                current_db.datacl,
                pg_catalog.acldefault('d', current_db.datdba)
            )
        ) AS object_acl
        WHERE object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
           OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND namespace.nspowner NOT IN (
              SELECT oid FROM trusted_acl_roles
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                namespace.nspacl,
                pg_catalog.acldefault('n', namespace.nspowner)
            )
        ) AS object_acl
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND (
              object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
              OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND relation.relowner NOT IN (
              SELECT oid FROM trusted_creator_roles
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                relation.relacl,
                pg_catalog.acldefault(
                    (
                        CASE
                            WHEN relation.relkind = 'S' THEN 'S'
                            ELSE 'r'
                        END
                    )::"char",
                    relation.relowner
                )
            )
        ) AS object_acl
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
          AND (
              object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
              OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        JOIN pg_catalog.pg_class AS relation
          ON relation.oid = attribute.attrelid
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute.attacl
        ) AS object_acl
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
          AND (
              object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
              OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS routine
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = routine.pronamespace
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND routine.proowner NOT IN (
              SELECT oid FROM trusted_creator_roles
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS routine
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = routine.pronamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                routine.proacl,
                pg_catalog.acldefault('f', routine.proowner)
            )
        ) AS object_acl
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND (
              object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
              OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS data_type
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = data_type.typnamespace
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND data_type.typowner NOT IN (
              SELECT oid FROM trusted_creator_roles
          )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS data_type
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = data_type.typnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                data_type.typacl,
                pg_catalog.acldefault('T', data_type.typowner)
            )
        ) AS object_acl
        WHERE namespace.nspname <> 'information_schema'
          AND namespace.nspname !~ '^pg_'
          AND data_type.typelem = 0
          AND (
              data_type.typrelid = 0
              OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.pg_class AS type_relation
                  WHERE type_relation.oid = data_type.typrelid
                    AND type_relation.relkind = 'c'
              )
          )
          AND (
              object_acl.grantee NOT IN (
                  SELECT oid FROM trusted_acl_roles
              )
              OR object_acl.grantor NOT IN (
                  SELECT oid FROM trusted_grantor_roles
              )
          )
    )
    OR EXISTS (
        SELECT 1
        FROM semantic_object_owners
        WHERE semantic_object_owners.owner_oid NOT IN (
            SELECT oid FROM trusted_creator_roles
        )
    )
    OR EXISTS (
        SELECT 1
        FROM effective_global_defaults AS default_privilege
        WHERE default_privilege.grantor <> default_privilege.creator_oid
           OR default_privilege.grantee <> default_privilege.creator_oid
    )
    OR EXISTS (
        SELECT 1
        FROM effective_schema_defaults AS default_privilege
        WHERE default_privilege.creator_oid NOT IN (
                  SELECT oid FROM trusted_creator_roles
              )
           OR default_privilege.grantor <> default_privilege.creator_oid
           OR default_privilege.grantee <> default_privilege.creator_oid
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl AS default_acl
        WHERE default_acl.defaclrole NOT IN (
            SELECT oid FROM trusted_creator_roles
        )
    )
    OR EXISTS (SELECT 1 FROM protected_role_members)
) AS has_untrusted_boundary
"#;

pub(super) async fn probe_external_pg_trusted_boundary(
    connection: &mut PgConnection,
    migration_role: &str,
    runtime_role: &str,
) -> Result<ExternalPgTrustedBoundaryProbe, sqlx::Error> {
    sqlx::query_as::<_, ExternalPgTrustedBoundaryProbe>(EXTERNAL_PG_TRUSTED_BOUNDARY_PROBE_SQL)
        .bind(migration_role)
        .bind(runtime_role)
        .fetch_one(&mut *connection)
        .await
}

pub(super) fn validate_external_pg_trusted_boundary(
    probe: &ExternalPgTrustedBoundaryProbe,
) -> Result<(), ExternalPgSessionPolicyError> {
    if probe.has_untrusted_boundary {
        return Err(session_policy_error(
            "external PostgreSQL contains an untrusted owner, ACL grantor/grantee, default-ACL creator, or role membership",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct ExternalPgClosedCatalogProbe {
    pub(super) has_unsupported_object: bool,
}

const EXTERNAL_PG_CLOSED_CATALOG_PROBE_SQL: &str = r#"
WITH
expected_tables(name) AS (
    SELECT pg_catalog.unnest($1::text[])
    UNION ALL
    SELECT '_sqlx_migrations'::text
),
expected_enums(name) AS (
    SELECT pg_catalog.unnest($2::text[])
),
expected_sequences(name) AS (
    SELECT pg_catalog.unnest($3::text[])
),
accepted_base_types AS (
    SELECT data_type.oid
    FROM pg_catalog.pg_type AS data_type
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = data_type.typnamespace
    JOIN expected_enums
      ON expected_enums.name = data_type.typname
    WHERE namespace.nspname = current_schema()
      AND data_type.typtype = 'e'
    UNION
    SELECT data_type.oid
    FROM pg_catalog.pg_type AS data_type
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = data_type.typnamespace
    JOIN pg_catalog.pg_class AS relation
      ON relation.oid = data_type.typrelid
    JOIN expected_tables
      ON expected_tables.name = relation.relname
    WHERE namespace.nspname = current_schema()
      AND data_type.typtype = 'c'
      AND relation.relkind IN ('r', 'p')
),
accepted_types AS (
    SELECT oid FROM accepted_base_types
    UNION
    SELECT array_type.oid
    FROM pg_catalog.pg_type AS array_type
    JOIN pg_catalog.pg_namespace AS namespace
      ON namespace.oid = array_type.typnamespace
    JOIN accepted_base_types
      ON accepted_base_types.oid = array_type.typelem
    WHERE namespace.nspname = current_schema()
)
SELECT (
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
          AND relation.relkind IN ('r', 'p')
          AND relation.relname NOT IN (
              SELECT expected_tables.name FROM expected_tables
          )
    )
    OR EXISTS (
        SELECT 1
        FROM expected_tables
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class AS relation
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = relation.relnamespace
            WHERE namespace.nspname = current_schema()
              AND relation.relname = expected_tables.name
              AND relation.relkind IN ('r', 'p')
        )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
          AND relation.relkind = 'S'
          AND relation.relname NOT IN (
              SELECT expected_sequences.name FROM expected_sequences
          )
    )
    OR EXISTS (
        SELECT 1
        FROM expected_sequences
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class AS relation
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = relation.relnamespace
            WHERE namespace.nspname = current_schema()
              AND relation.relname = expected_sequences.name
              AND relation.relkind = 'S'
        )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
          AND relation.relkind NOT IN ('r', 'p', 'S', 'i', 'I')
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
          AND relation.relkind IN ('r', 'p')
          AND (relation.relrowsecurity OR relation.relforcerowsecurity)
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_rewrite AS rewrite_rule
        JOIN pg_catalog.pg_class AS relation
          ON relation.oid = rewrite_rule.ev_class
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_policy AS policy
        JOIN pg_catalog.pg_class AS relation
          ON relation.oid = policy.polrelid
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS data_type
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = data_type.typnamespace
        WHERE namespace.nspname = current_schema()
          AND data_type.oid NOT IN (SELECT oid FROM accepted_types)
    )
    OR EXISTS (
        SELECT 1
        FROM expected_enums
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_type AS data_type
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = data_type.typnamespace
            WHERE namespace.nspname = current_schema()
              AND data_type.typname = expected_enums.name
              AND data_type.typtype = 'e'
        )
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_collation AS collation_record
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = collation_record.collnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_conversion AS conversion_record
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = conversion_record.connamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_operator AS operator_record
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = operator_record.oprnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_opclass AS operator_class
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = operator_class.opcnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_opfamily AS operator_family
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = operator_family.opfnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_ts_config AS text_search_config
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = text_search_config.cfgnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_ts_dict AS text_search_dictionary
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = text_search_dictionary.dictnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_ts_parser AS text_search_parser
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = text_search_parser.prsnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_ts_template AS text_search_template
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = text_search_template.tmplnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_statistic_ext AS statistics_record
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = statistics_record.stxnamespace
        WHERE namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_cast AS cast_record
        JOIN pg_catalog.pg_type AS source_type
          ON source_type.oid = cast_record.castsource
        JOIN pg_catalog.pg_namespace AS source_namespace
          ON source_namespace.oid = source_type.typnamespace
        JOIN pg_catalog.pg_type AS target_type
          ON target_type.oid = cast_record.casttarget
        JOIN pg_catalog.pg_namespace AS target_namespace
          ON target_namespace.oid = target_type.typnamespace
        WHERE source_namespace.nspname = current_schema()
           OR target_namespace.nspname = current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM (
            SELECT 1
            FROM pg_catalog.pg_class AS relation
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = relation.relnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_proc AS routine
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = routine.pronamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_type AS data_type
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = data_type.typnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_collation AS collation_record
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = collation_record.collnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_conversion AS conversion_record
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = conversion_record.connamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_operator AS operator_record
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = operator_record.oprnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_opclass AS operator_class
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = operator_class.opcnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_opfamily AS operator_family
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = operator_family.opfnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_ts_config AS text_search_config
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = text_search_config.cfgnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_ts_dict AS text_search_dictionary
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = text_search_dictionary.dictnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_ts_parser AS text_search_parser
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = text_search_parser.prsnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_ts_template AS text_search_template
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = text_search_template.tmplnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
            UNION ALL
            SELECT 1
            FROM pg_catalog.pg_statistic_ext AS statistics_record
            JOIN pg_catalog.pg_namespace AS namespace
              ON namespace.oid = statistics_record.stxnamespace
            WHERE namespace.nspname <> current_schema()
              AND namespace.nspname <> 'information_schema'
              AND namespace.nspname !~ '^pg_'
        ) AS off_path_object
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger_record
        JOIN pg_catalog.pg_class AS relation
          ON relation.oid = trigger_record.tgrelid
        JOIN pg_catalog.pg_namespace AS relation_namespace
          ON relation_namespace.oid = relation.relnamespace
        JOIN pg_catalog.pg_proc AS trigger_function
          ON trigger_function.oid = trigger_record.tgfoid
        JOIN pg_catalog.pg_namespace AS function_namespace
          ON function_namespace.oid = trigger_function.pronamespace
        WHERE relation_namespace.nspname = current_schema()
          AND NOT trigger_record.tgisinternal
          AND function_namespace.nspname <> current_schema()
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_extension AS extension_record
        WHERE extension_record.extname <> 'plpgsql'
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_event_trigger
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_publication
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_foreign_server
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_user_mappings
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_cast AS cast_record
        WHERE cast_record.oid >= 16384
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_transform AS transform_record
        WHERE transform_record.oid >= 16384
    )
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_publication_rel AS publication_relation
        JOIN pg_catalog.pg_class AS relation
          ON relation.oid = publication_relation.prrelid
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = current_schema()
    )
) AS has_unsupported_object
"#;

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct ExternalPgSemanticInventoryRow {
    pub(super) object_kind: String,
    pub(super) parent_name: String,
    pub(super) object_name: String,
    pub(super) definition: String,
}

pub(super) const EXTERNAL_PG_SEMANTIC_INVENTORY_SQL: &str = r#"
SELECT object_kind, parent_name, object_name, definition
FROM (
SELECT
    'table'::text AS object_kind,
    ''::text AS parent_name,
    relation.relname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'kind', relation.relkind::text,
        'persistence', relation.relpersistence::text,
        'replica_identity', relation.relreplident::text,
        'access_method', COALESCE(access_method.amname, ''),
        'tablespace', COALESCE(tablespace.spcname, ''),
        'options', COALESCE(
            pg_catalog.to_jsonb(relation.reloptions),
            '[]'::pg_catalog.jsonb
        ),
        'is_partition', relation.relispartition,
        'parents', COALESCE(
            (
                SELECT pg_catalog.jsonb_agg(
                    '<application-schema>.'
                    || pg_catalog.quote_ident(parent_relation.relname)
                    ORDER BY inheritance.inhseqno
                )
                FROM pg_catalog.pg_inherits AS inheritance
                JOIN pg_catalog.pg_class AS parent_relation
                  ON parent_relation.oid = inheritance.inhparent
                JOIN pg_catalog.pg_namespace AS parent_namespace
                  ON parent_namespace.oid = parent_relation.relnamespace
                WHERE inheritance.inhrelid = relation.oid
            ),
            '[]'::pg_catalog.jsonb
        ),
        'partition_key', COALESCE(
            pg_catalog.pg_get_partkeydef(relation.oid),
            ''
        ),
        'partition_bound', COALESCE(
            pg_catalog.pg_get_expr(
                relation.relpartbound,
                relation.oid,
                true
            ),
            ''
        )
    )::text AS definition
FROM pg_catalog.pg_class AS relation
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = relation.relnamespace
LEFT JOIN pg_catalog.pg_am AS access_method
  ON access_method.oid = relation.relam
LEFT JOIN pg_catalog.pg_tablespace AS tablespace
  ON tablespace.oid = relation.reltablespace
WHERE namespace.nspname = current_schema()
  AND relation.relkind IN ('r', 'p')
UNION ALL
SELECT
    'column'::text AS object_kind,
    relation.relname::text AS parent_name,
    attribute.attname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'position', attribute.attnum,
        'type', pg_catalog.format_type(
            attribute.atttypid,
            attribute.atttypmod
        ),
        'not_null', attribute.attnotnull,
        'identity', attribute.attidentity::text,
        'generated', attribute.attgenerated::text,
        'dimensions', attribute.attndims,
        'inherited_count', attribute.attinhcount,
        'is_local', attribute.attislocal,
        'storage', attribute.attstorage::text,
        'compression', attribute.attcompression::text,
        'has_missing_value', attribute.atthasmissing,
        'missing_value', COALESCE(attribute.attmissingval::text, ''),
        'options', COALESCE(
            pg_catalog.to_jsonb(attribute.attoptions),
            '[]'::pg_catalog.jsonb
        ),
        'foreign_options', COALESCE(
            pg_catalog.to_jsonb(attribute.attfdwoptions),
            '[]'::pg_catalog.jsonb
        ),
        'collation', CASE
            WHEN attribute.attcollation = 0 THEN ''
            ELSE attribute.attcollation::pg_catalog.regcollation::text
        END,
        'default', COALESCE(
            pg_catalog.pg_get_expr(
                column_default.adbin,
                column_default.adrelid,
                true
            ),
            ''
        )
    )::text AS definition
FROM pg_catalog.pg_attribute AS attribute
JOIN pg_catalog.pg_class AS relation
  ON relation.oid = attribute.attrelid
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = relation.relnamespace
LEFT JOIN pg_catalog.pg_attrdef AS column_default
  ON column_default.adrelid = attribute.attrelid
 AND column_default.adnum = attribute.attnum
WHERE namespace.nspname = current_schema()
  AND relation.relkind IN ('r', 'p')
  AND attribute.attnum > 0
  AND NOT attribute.attisdropped
UNION ALL
SELECT
    'sequence'::text AS object_kind,
    ''::text AS parent_name,
    relation.relname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'type', pg_catalog.format_type(sequence.seqtypid, NULL),
        'start', sequence.seqstart,
        'increment', sequence.seqincrement,
        'maximum', sequence.seqmax,
        'minimum', sequence.seqmin,
        'cache', sequence.seqcache,
        'cycle', sequence.seqcycle,
        'owned_by', COALESCE(
            (
                SELECT pg_catalog.jsonb_agg(
                    pg_catalog.jsonb_build_object(
                        'table',
                            '<application-schema>.'
                            || pg_catalog.quote_ident(owned_relation.relname),
                        'column', owned_attribute.attname,
                        'dependency_type', dependency.deptype::text
                    )
                    ORDER BY
                        owned_namespace.nspname,
                        owned_relation.relname,
                        owned_attribute.attnum,
                        dependency.deptype
                )
                FROM pg_catalog.pg_depend AS dependency
                JOIN pg_catalog.pg_class AS owned_relation
                  ON owned_relation.oid = dependency.refobjid
                JOIN pg_catalog.pg_namespace AS owned_namespace
                  ON owned_namespace.oid = owned_relation.relnamespace
                JOIN pg_catalog.pg_attribute AS owned_attribute
                  ON owned_attribute.attrelid = dependency.refobjid
                 AND owned_attribute.attnum = dependency.refobjsubid
                WHERE dependency.classid =
                      'pg_catalog.pg_class'::pg_catalog.regclass
                  AND dependency.objid = relation.oid
                  AND dependency.objsubid = 0
                  AND dependency.refclassid =
                      'pg_catalog.pg_class'::pg_catalog.regclass
                  AND dependency.deptype IN ('a', 'i')
            ),
            '[]'::pg_catalog.jsonb
        )
    )::text AS definition
FROM pg_catalog.pg_sequence AS sequence
JOIN pg_catalog.pg_class AS relation
  ON relation.oid = sequence.seqrelid
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = relation.relnamespace
WHERE namespace.nspname = current_schema()
UNION ALL
SELECT
    'enum-label'::text AS object_kind,
    data_type.typname::text AS parent_name,
    enum_record.enumlabel::text AS object_name,
    pg_catalog.jsonb_build_object(
        'sort_order', enum_record.enumsortorder::text
    )::text AS definition
FROM pg_catalog.pg_enum AS enum_record
JOIN pg_catalog.pg_type AS data_type
  ON data_type.oid = enum_record.enumtypid
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = data_type.typnamespace
WHERE namespace.nspname = current_schema()
UNION ALL
SELECT
    'routine'::text AS object_kind,
    ''::text AS parent_name,
    (
        routine.proname
        || '('
        || pg_catalog.pg_get_function_identity_arguments(routine.oid)
        || ')'
    )::text AS object_name,
    pg_catalog.jsonb_build_object(
        'kind', routine.prokind::text,
        'language', language.lanname,
        'arguments', pg_catalog.pg_get_function_arguments(routine.oid),
        'result', pg_catalog.pg_get_function_result(routine.oid),
        'returns_set', routine.proretset,
        'variadic_type', CASE
            WHEN routine.provariadic = 0 THEN ''
            ELSE pg_catalog.format_type(routine.provariadic, NULL)
        END,
        'transform_types', COALESCE(
            (
                SELECT pg_catalog.jsonb_agg(
                    pg_catalog.format_type(
                        transform_type_oid,
                        NULL
                    )
                    ORDER BY transform_position
                )
                FROM pg_catalog.unnest(
                    routine.protrftypes::oid[]
                ) WITH ORDINALITY AS transform_type(
                    transform_type_oid,
                    transform_position
                )
            ),
            '[]'::pg_catalog.jsonb
        ),
        'volatility', routine.provolatile::text,
        'parallel', routine.proparallel::text,
        'strict', routine.proisstrict,
        'security_definer', routine.prosecdef,
        'leakproof', routine.proleakproof,
        'cost', routine.procost::text,
        'rows', routine.prorows::text,
        'support', CASE
            WHEN routine.prosupport = 0 THEN ''
            ELSE routine.prosupport::pg_catalog.regprocedure::text
        END,
        'configuration', COALESCE(
            pg_catalog.to_jsonb(routine.proconfig),
            '[]'::pg_catalog.jsonb
        ),
        'binary', COALESCE(routine.probin, ''),
        'source', routine.prosrc,
        'sql_body', COALESCE(
            pg_catalog.pg_get_expr(routine.prosqlbody, 0, true),
            ''
        )
    )::text AS definition
FROM pg_catalog.pg_proc AS routine
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = routine.pronamespace
JOIN pg_catalog.pg_language AS language
  ON language.oid = routine.prolang
WHERE namespace.nspname = current_schema()
UNION ALL
SELECT
    'trigger'::text AS object_kind,
    relation.relname::text AS parent_name,
    trigger_record.tgname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'function',
            '<application-schema>.'
            || pg_catalog.quote_ident(trigger_function.proname)
            || '('
            || pg_catalog.pg_get_function_identity_arguments(
                trigger_function.oid
            )
            || ')',
        'type', trigger_record.tgtype,
        'enabled', trigger_record.tgenabled::text,
        'deferrable', trigger_record.tgdeferrable,
        'initially_deferred', trigger_record.tginitdeferred,
        'columns', trigger_record.tgattr::text,
        'arguments_hex', pg_catalog.encode(trigger_record.tgargs, 'hex'),
        'when', COALESCE(
            pg_catalog.pg_get_expr(
                trigger_record.tgqual,
                trigger_record.tgrelid,
                true
            ),
            ''
        ),
        'constraint', COALESCE(trigger_constraint.conname, ''),
        'constraint_relation', COALESCE(
            constraint_relation.relname,
            ''
        ),
        'parent_trigger', COALESCE(parent_trigger.tgname, ''),
        'parent_relation', COALESCE(parent_relation.relname, ''),
        'old_transition_table', COALESCE(trigger_record.tgoldtable, ''),
        'new_transition_table', COALESCE(trigger_record.tgnewtable, '')
    )::text AS definition
FROM pg_catalog.pg_trigger AS trigger_record
JOIN pg_catalog.pg_class AS relation
  ON relation.oid = trigger_record.tgrelid
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = relation.relnamespace
JOIN pg_catalog.pg_proc AS trigger_function
  ON trigger_function.oid = trigger_record.tgfoid
JOIN pg_catalog.pg_namespace AS trigger_function_namespace
  ON trigger_function_namespace.oid = trigger_function.pronamespace
LEFT JOIN pg_catalog.pg_constraint AS trigger_constraint
  ON trigger_constraint.oid = trigger_record.tgconstraint
LEFT JOIN pg_catalog.pg_class AS constraint_relation
  ON constraint_relation.oid = trigger_record.tgconstrrelid
LEFT JOIN pg_catalog.pg_trigger AS parent_trigger
  ON parent_trigger.oid = trigger_record.tgparentid
LEFT JOIN pg_catalog.pg_class AS parent_relation
  ON parent_relation.oid = parent_trigger.tgrelid
WHERE namespace.nspname = current_schema()
  AND NOT trigger_record.tgisinternal
UNION ALL
SELECT
    'index'::text AS object_kind,
    parent.relname::text AS parent_name,
    index_relation.relname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'access_method', access_method.amname,
        'persistence', index_relation.relpersistence::text,
        'tablespace', COALESCE(tablespace.spcname, ''),
        'relation_options', COALESCE(
            pg_catalog.to_jsonb(index_relation.reloptions),
            '[]'::pg_catalog.jsonb
        ),
        'keys', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.pg_get_indexdef(
                    index_relation.oid,
                    key_position,
                    true
                )
                ORDER BY key_position
            )
            FROM pg_catalog.generate_series(
                1,
                index_record.indnatts
            ) AS key_position
        ),
        'key_count', index_record.indnkeyatts,
        'collations', (
            SELECT pg_catalog.jsonb_agg(
                CASE
                    WHEN collation_oid = 0 THEN ''
                    ELSE pg_catalog.quote_ident(collation_namespace.nspname)
                         || '.'
                         || pg_catalog.quote_ident(collation_record.collname)
                END
                ORDER BY collation_position
            )
            FROM pg_catalog.unnest(
                index_record.indcollation::oid[]
            ) WITH ORDINALITY AS index_collation(
                collation_oid,
                collation_position
            )
            LEFT JOIN pg_catalog.pg_collation AS collation_record
              ON collation_record.oid = index_collation.collation_oid
            LEFT JOIN pg_catalog.pg_namespace AS collation_namespace
              ON collation_namespace.oid = collation_record.collnamespace
        ),
        'operator_classes', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.quote_ident(operator_namespace.nspname)
                || '.'
                || pg_catalog.quote_ident(operator_class.opcname)
                ORDER BY operator_position
            )
            FROM pg_catalog.unnest(
                index_record.indclass::oid[]
            ) WITH ORDINALITY AS index_operator_class(
                operator_class_oid,
                operator_position
            )
            JOIN pg_catalog.pg_opclass AS operator_class
              ON operator_class.oid =
                 index_operator_class.operator_class_oid
            JOIN pg_catalog.pg_namespace AS operator_namespace
              ON operator_namespace.oid = operator_class.opcnamespace
        ),
        'options', index_record.indoption::text,
        'predicate', COALESCE(
            pg_catalog.pg_get_expr(
                index_record.indpred,
                index_record.indrelid,
                true
            ),
            ''
        ),
        'unique', index_record.indisunique,
        'nulls_not_distinct', index_record.indnullsnotdistinct,
        'primary', index_record.indisprimary,
        'exclusion', index_record.indisexclusion,
        'immediate', index_record.indimmediate,
        'clustered', index_record.indisclustered,
        'valid', index_record.indisvalid,
        'check_xmin', index_record.indcheckxmin,
        'ready', index_record.indisready,
        'live', index_record.indislive,
        'replica_identity', index_record.indisreplident
    )::text AS definition
FROM pg_catalog.pg_index AS index_record
JOIN pg_catalog.pg_class AS index_relation
  ON index_relation.oid = index_record.indexrelid
JOIN pg_catalog.pg_class AS parent
  ON parent.oid = index_record.indrelid
JOIN pg_catalog.pg_namespace AS namespace
  ON namespace.oid = parent.relnamespace
JOIN pg_catalog.pg_am AS access_method
  ON access_method.oid = index_relation.relam
LEFT JOIN pg_catalog.pg_tablespace AS tablespace
  ON tablespace.oid = index_relation.reltablespace
WHERE namespace.nspname = current_schema()
UNION ALL
SELECT
    'constraint'::text AS object_kind,
    COALESCE(parent.relname::text, data_type.typname::text, '') AS parent_name,
    constraint_record.conname::text AS object_name,
    pg_catalog.jsonb_build_object(
        'definition', pg_catalog.pg_get_constraintdef(
            constraint_record.oid,
            true
        ),
        'type', constraint_record.contype::text,
        'deferrable', constraint_record.condeferrable,
        'deferred', constraint_record.condeferred,
        'validated', constraint_record.convalidated,
        'noinherit', constraint_record.connoinherit,
        'is_local', constraint_record.conislocal,
        'inheritance_count', constraint_record.coninhcount,
        'backing_index', COALESCE(constraint_index.relname, ''),
        'parent_constraint', COALESCE(parent_constraint.conname, ''),
        'parent_constraint_table', COALESCE(
            parent_constraint_relation.relname,
            ''
        )
    )::text AS definition
FROM pg_catalog.pg_constraint AS constraint_record
LEFT JOIN pg_catalog.pg_class AS parent
  ON parent.oid = constraint_record.conrelid
LEFT JOIN pg_catalog.pg_type AS data_type
  ON data_type.oid = constraint_record.contypid
LEFT JOIN pg_catalog.pg_class AS constraint_index
  ON constraint_index.oid = constraint_record.conindid
LEFT JOIN pg_catalog.pg_constraint AS parent_constraint
  ON parent_constraint.oid = constraint_record.conparentid
LEFT JOIN pg_catalog.pg_class AS parent_constraint_relation
  ON parent_constraint_relation.oid = parent_constraint.conrelid
WHERE constraint_record.connamespace = (
    SELECT namespace.oid
    FROM pg_catalog.pg_namespace AS namespace
    WHERE namespace.nspname = current_schema()
)
-- PostgreSQL only allows bare result-column names in a UNION's ORDER BY, so
-- the union is wrapped in a subquery and the collation-pinned sort applied
-- outside it.
) AS semantic_inventory
ORDER BY
    object_kind COLLATE "C",
    parent_name COLLATE "C",
    object_name COLLATE "C",
    definition COLLATE "C"
"#;

pub(super) fn external_pg_semantic_inventory_digest(
    rows: &[ExternalPgSemanticInventoryRow],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:EXTERNAL-PG:SEMANTIC-INVENTORY:V1");
    for row in rows {
        let definition = normalized_semantic_definition(&row.definition);
        for value in [
            row.object_kind.as_bytes(),
            row.parent_name.as_bytes(),
            row.object_name.as_bytes(),
            definition.as_bytes(),
        ] {
            hasher.update(&(value.len() as u64).to_be_bytes());
            hasher.update(value);
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Definitions are JSON text, so a CR in a stored definition is the two-byte
/// escape `\r` rather than a raw control character. Normalizing the escape
/// keeps the digest independent of the checkout's line endings without
/// changing any value PostgreSQL reports.
fn normalized_semantic_definition(definition: &str) -> std::borrow::Cow<'_, str> {
    if definition.contains("\\r\\n") {
        std::borrow::Cow::Owned(definition.replace("\\r\\n", "\\n"))
    } else {
        std::borrow::Cow::Borrowed(definition)
    }
}

pub(super) async fn probe_external_pg_closed_catalog(
    connection: &mut PgConnection,
) -> Result<
    (
        ExternalPgClosedCatalogProbe,
        Vec<ExternalPgSemanticInventoryRow>,
    ),
    sqlx::Error,
> {
    let expected_tables = EXTERNAL_PG_TABLE_GRANTS
        .iter()
        .map(|grant| grant.name.to_owned())
        .collect::<Vec<_>>();
    let expected_enums = EXTERNAL_PG_ENUM_TYPES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let expected_sequences = EXTERNAL_PG_SEQUENCE_GRANTS
        .iter()
        .map(|grant| grant.name.to_owned())
        .collect::<Vec<_>>();
    let unsupported =
        sqlx::query_as::<_, ExternalPgClosedCatalogProbe>(EXTERNAL_PG_CLOSED_CATALOG_PROBE_SQL)
            .bind(expected_tables)
            .bind(expected_enums)
            .bind(expected_sequences)
            .fetch_one(&mut *connection)
            .await?;
    let semantic_inventory =
        sqlx::query_as::<_, ExternalPgSemanticInventoryRow>(EXTERNAL_PG_SEMANTIC_INVENTORY_SQL)
            .fetch_all(&mut *connection)
            .await?;
    Ok((unsupported, semantic_inventory))
}

pub(super) fn validate_external_pg_closed_catalog(
    unsupported: &ExternalPgClosedCatalogProbe,
    semantic_inventory: &[ExternalPgSemanticInventoryRow],
) -> Result<(), ExternalPgSessionPolicyError> {
    if unsupported.has_unsupported_object {
        return Err(session_policy_error(
            "the application schema contains an unsupported executable or semantic object class",
        ));
    }
    if external_pg_semantic_inventory_digest(semantic_inventory)
        != EXTERNAL_PG_SEMANTIC_INVENTORY_BLAKE3
    {
        return Err(session_policy_error(
            "the application semantic inventory differs from the reviewed release",
        ));
    }
    Ok(())
}
