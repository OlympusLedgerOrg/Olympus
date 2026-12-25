# Backup and restore runbook

Olympus does not currently provide a node backup or restore command.
Checkpoint bundles can be exported, but a bundle is evidence, not a node
backup. Backup is an operator procedure over several pieces of state that
must be captured consistently and escrowed under separate access control.

A database copy by itself is not a restorable Olympus node: without the
signing keys it cannot produce new evidence under the same identities, and
without an independently retained revocation freshness pin a restored
database can roll revocation state backwards. This runbook describes the
state that exists today; it does not turn a pre-v1 development database into
a production durability guarantee.

## Locations

Desktop app-data uses the Tauri identifier for the build channel:

- stable: `io.olympus.ledger`
- preview: `io.olympus.ledger.preview`

Headless state uses `OLYMPUS_DATA_DIR` (default `./olympus-data`) where the
table says `<data-dir>`. Do not assume the stable and preview directories
are interchangeable.

## State inventory

| State | Where it lives | Backup rule |
| --- | --- | --- |
| Embedded PostgreSQL | `<app-data or data-dir>/olympus-pg/` plus `olympus-pg.password` | Copy only after Olympus and embedded PostgreSQL have stopped cleanly. Never copy the live cluster. Do not restore stale lock or `postmaster.pid` files. |
| External PostgreSQL | Database named by `DATABASE_URL` / `OLYMPUS_DATABASE_MIGRATION_URL` | Use a verified PostgreSQL backup under the database operator's procedure. Roles, ownership, ACLs, `search_path`, and default privileges are catalog state and must be recreated as in [external-postgresql-roles.md](../reference/external-postgresql-roles.md). |
| Checkpoint PQ private key | `OLYMPUS_CHECKPOINT_PQ_KEY_FILE`, or desktop-provisioned `<app-data>/keys/checkpoint-pq.key` | Escrow separately from database backups. Exactly 128 bytes, regular non-symlink file, single hard link, owner-matched, not group/world-accessible. |
| Credential PQ private key | `OLYMPUS_CREDENTIAL_PQ_KEY_FILE`; in explicit development/test mode it may instead derive from the database `node_dev_seed` | Record which source the deployment actually used. Escrow file/env keys separately; a dev/test database backup contains seed material for derived keys. |
| Redaction PQ private key | `OLYMPUS_REDACTION_PQ_KEY_FILE`; development/test derivation as above | Same rule as credential key. |
| Ingest Ed25519 key | `OLYMPUS_INGEST_SIGNING_KEY`; development/test derivation as above | Production does not persist the private key. Escrow is the durable copy. |
| Redaction blind secret | `OLYMPUS_REDACTION_BLIND_SECRET`; development/test derivation as above | Protect like a root key. Only a fingerprint is stored in production; losing or rotating it makes prior blindings unreproducible. |
| Development seed | `node_dev_seed` row in explicit development/test databases | Treat the whole database backup as secret-bearing. Restoring it restores derived credential/redaction/ingest/blind identities; losing it loses those identities unless explicit keys were configured. Production/preview do not derive these keys. |
| Admin/database credentials and TLS material | Environment/secret manager; external PostgreSQL may also need an `sslrootcert` file | Escrow through the deployment secret manager, not in the database backup. Record unset-versus-empty status where it changes behavior. |
| Trusted public-key pins | `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`, `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`, `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS` | Preserve current and historical public pins, roles, and validity windows needed to verify old evidence. Public pins are not secrets, but integrity matters. |
| Checkpoint anchor pins | `OLYMPUS_CHECKPOINT_ANCHOR_PINS_FILE` | Preserve with integrity protection. The file only seeds missing `(signer, shard)` anchors; it does not overwrite or repair an anchor regressed by restoring an older database. |
| Revocation freshness pin | `OLYMPUS_REVOCATION_PIN_FILE`, else desktop `<app-data>/keys/revocation-epoch.pin`, else `<data-dir>/keys/revocation-epoch.pin` | Preserve the newest pin independently of the database snapshot. Install it before first start against a restored database. Never restore an older pin over a newer retained pin. |
| Checkpoint signing pins | `OLYMPUS_CHECKPOINT_PIN_DIR`, else desktop `<app-data>/keys/`, else `<data-dir>/keys/`; one `checkpoint-<key>-<shard>.pin` per checkpoint key and shard | Same rule as the revocation pin: preserve the newest copies independently of the database snapshot, install them before first start, and never restore an older pin over a newer one. |
| Database-resident trust state | Checkpoint anchors/frontiers, peer pins and trust/block state, peer checkpoints, quorum pins/approvals, shard registry/overrides, accounts/API-key hashes, signing-key history, blind-secret fingerprint | This rolls back with the database. The revocation and signing pins do not protect it; use the newest consistent database and record checkpoint sizes/anchor state in the manifest. |
| Accepted trust list | Database; `olympus-trust reconstruct` exports it as signed files | This rolls back with the database, and no pin outside it notices. Export after every rotation, keep the files off-host, and follow [key-rotation.md](key-rotation.md#rotating-the-trust-list) after restoring an older database. |
| Federation Tor identity | Desktop `<app-data>/tor/`; headless `<data-dir>/tor/`; identity subtree `tor/state/keystore/hss/olympus-federation/` | Back up separately if peers pin the `.onion` address. Restore with ownership/permissions preserved while federation is disabled. |
| Configuration that changes identity/evidence | `OLYMPUS_ENV`, channel, federation/quorum settings, ingest parser ID/version/model hash, RFC 3161/OTS/Rekor trust settings, anchor interval, embedded PG port, checkpoint-archive publishing credentials/pins if used | Capture in the deployment manifest. Parser provenance is bound into future leaf hashes; quorum/federation settings change acceptance behavior. |
| Client/operator material | Dataset CLI `--key-file`, dataset `sidecar.json`, registered operator Ed25519 private keys, raw client API keys, relying-party public pins | Back up under their owners' policies. The database stores hashes/public keys, not raw API keys or client private keys. |
| Desktop API-key keychain entry and startup profile | OS keychain service `olympus-desktop:<identifier>`, account `api_key`; webview `localStorage` profile | Convenience state, not node authority. A restore must not depend on it; a stale profile can hold an API key absent from the restored database. |
| Source documents, dataset manifests, exported bundles | Operator storage outside Olympus | Olympus proofs do not recreate source bytes. Back these up under their own retention policy. The database still contains sensitive derived state, so encrypt it as secret-bearing. |

## Backup procedure

1. Record the Olympus version/source commit, channel, deployment mode,
   database mode, database snapshot point, checkpoint sizes, revocation
   epoch/digest, anchor state, Tor address if used, and public key IDs for
   checkpoint/credential/redaction roles. Record which source each private
   key actually came from: file, environment, or dev/test seed derivation.
   Do not record private bytes in the manifest.
2. Capture configuration and public pins from the secret manager/deployment
   system. Confirm every private key has an escrow copy under access
   control separate from the database backup.
3. Quiesce writers or use a transactionally consistent database snapshot.
   Capture the revocation pin, signing pins and configuration after the
   database snapshot point and record that ordering; mixed-time captures can
   restore a database, pin, key set, and peer state that never coexisted.
4. Preserve the newest revocation pin and checkpoint signing pins
   independently. A pin copied from the same whole-machine snapshot as the
   database does not protect against whole-machine rollback.
5. Embedded PostgreSQL: stop Olympus cleanly and confirm no embedded
   postmaster remains. Copy `olympus-pg/` and `olympus-pg.password`
   together, preserving ownership/permissions, excluding stale lock/pid
   files. The cluster is PostgreSQL 15 and is not a portable cross-OS,
   cross-architecture, or cross-major backup. Treat the password file as a
   required part of the backup: a malformed file blocks startup, and a
   missing file triggers an offline credential-rotation attempt that must
   not be relied on as the recovery path.
6. External PostgreSQL: take and verify the database backup with the
   provider's restore tooling. Also capture role attributes, ownership,
   ACLs, `search_path`, default privileges, extensions, and TLS material
   needed by [external-postgresql-roles.md](../reference/external-postgresql-roles.md).
   A single-database logical dump alone may not recreate that contract.
7. Back up Tor identity and client/operator material separately when those
   identities must survive.
8. Encrypt backup media, hash every artifact, and store manifest/hashes
   separately from the backup. A backup containing the database and every
   private key under one credential is a single point of total compromise.
9. Test the restore. An untested backup is a hypothesis, not a recovery
   plan.

## Restore procedure

1. Install the same Olympus version/channel that produced the backup first.
   Do not combine disaster restore with an untested upgrade or migration.
2. Restore configuration, public pins, anchor pins, and private-key escrow
   with correct ownership/permissions. PQ key files must remain exactly the
   files Olympus provisioned or generated; do not copy one role's key to
   another. Do not run desktop first-operator setup against a fresh
   database before restoring the real database and checkpoint key: setup
   creates an account and provisions a new checkpoint identity.
3. Restore the database:
   - Embedded: place `olympus-pg/` and `olympus-pg.password` under the new
     app-data/data directory before first start, preserving ownership and
     permissions and excluding stale lock/pid files. First start may need
     network access or a warm cache for the pinned PostgreSQL binaries.
   - External: provision PostgreSQL 15 roles/ownership/`search_path`/
     default ACLs first, restore as the correct owner, verify catalog/ACLs,
     keep runtime `CONNECT` withheld until Olympus maintenance completes,
     and unset ambient `PG*` variables. Follow
     [external-postgresql-roles.md](../reference/external-postgresql-roles.md) exactly.
4. Restore Tor state before enabling federation.
5. Install the newest independently retained revocation pin before first
   start. This ordering matters: if no pin exists, Olympus can publish a
   pin from the restored database head after verifying its signature and
   record set, which proves authenticity but not freshness. Starting or
   verifying against a rolled-back database before installing the retained
   pin can therefore re-pin the rolled-back head. If the restored database
   is older than the retained pin, leave the pin in place, do not accept
   ingest or produce checkpoints, and restore a database containing the
   pinned revocation history. Never rewind the pin to make an old database
   start cleanly. `OLYMPUS_REVOCATION_RECOVERY_PIN` advances an existing
   retained pin under the ADR-0052 procedure; it does not recover a lost
   pin.
   Install the newest checkpoint signing pins at the same time. If the
   restored database is behind one, or its records differ, that shard signs
   nothing and the log names `checkpoint_rollback_below_signing_pin` or
   `checkpoint_conflicts_with_signing_pin`. That refusal is correct: restore
   a newer database. If none exists, continuing is a deliberate step: switch
   to a successor checkpoint key ([key-rotation.md](key-rotation.md)), which
   starts without pins, keep the old public key pinned, and tell relying
   parties why. Do not delete a pin to make the old key sign again. Ingest is
   not stopped by the refusal, so keep it off until this is settled.
6. Snapshot the restored database/pin before first start. Make the first
   start isolated: federation disabled, external anchoring disabled or
   network-isolated, and no client ingest. Startup runs migrations and
   bootstrap, can create system state, register keys, publish the
   revocation pin, spawn anchor/OTS crons, and start federation if enabled;
   it is not a read-only inspection.
7. Verify, in order:
   - an actual database-backed record/checkpoint lookup succeeds (health
     alone does not query the database);
   - account/API-key access works without relying on the old OS keychain;
   - a known record verifies against its covering checkpoint;
   - the checkpoint public key is pinned in
     `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` before first start, so restored
     checkpoints are visible immediately; without a self-pin, monitor
     serving can skip own checkpoints until the anchor cron loads the local
     private key, and without the private key they remain invisible unless
     pinned;
   - checkpoint production is enabled under the expected checkpoint key ID,
     and a new checkpoint appears when a shard has grown and cadence allows;
   - credential verification reports the expected revocation verdict/epoch;
   - an exported checkpoint bundle verifies offline against an independently
     pinned checkpoint public key;
   - federation identity and peer pins are the expected ones, if used.
8. Only after those checks pass, enable federation/anchoring and resume
   ingest/publication. Keep the pre-restore backup and pre-start snapshot
   untouched until the restored node has produced and verified new
   evidence.

## Loss scenarios

| Loss | Consequence | Recovery |
| --- | --- | --- |
| Database only, keys and pin retained | Records/checkpoints and DB-resident trust state after the backup are gone; identities survive. | Restore the newest consistent database. If it predates the revocation pin, obtain a database containing the pinned history instead of rewinding the pin. |
| Database older than a checkpoint this node already signed, signing pins retained | The affected shards sign nothing (see restore step 5). Without that refusal the next checkpoint would conflict with the published one under the same key, which anyone holding both can prove. | Restore a newer database, or continue under a successor checkpoint key and tell relying parties why. |
| Database older than a published checkpoint, signing pins lost or rolled back with it | The node cannot tell. Its next checkpoint then conflicts with the published one under the same key. A peer that holds both stops accepting and cosigning this node's checkpoints until its operator re-pins. | Before allowing ingest, compare the restored database's largest checkpoint per shard with the largest one published (peers, archive, exported bundles). If a published one is larger, follow the row above. |
| Checkpoint PQ key | Old checkpoints remain verifiable under the retained public pin; the node cannot sign new checkpoints, federation checkpoints, quorum approvals, or persistence challenges as that identity. | Generate a successor, re-register it with peers, create new anchor/quorum state for the new signer, and publish the change out of band. The old consistency anchor does not transfer. |
| Credential PQ key | Old credentials remain verifiable under the retained public pin; issuance/revocation under that authority stops. | Generate a successor with correct roles, validity windows, and cosign types. Revocation chaining still depends on the retained pin or a still-trusted revocation signer for the old head. |
| Redaction PQ key | Old V5 bundles remain verifiable under the retained public pin; new redaction issuance stops. | Generate and pin a successor; retain the old public pin for historical verification. |
| Ingest Ed25519 key | Production startup/registration of the historical issuer public key is affected; it does not sign new checkpoints or V5 redactions. | Restore from escrow or rotate under [key-rotation.md](key-rotation.md), preserving public-key history. |
| Redaction blind secret | Prior blindings become unreproducible; the stored fingerprint cannot recover the secret. A changed fingerprint fails closed unless rotation is confirmed. | Restore from escrow. Without escrow, rotate only with the consequences in [key-rotation.md](key-rotation.md). |
| Dev/test database containing `node_dev_seed` | Derived credential/redaction/ingest/blind identities are lost with the database unless explicit keys were configured. | Restore the database or re-pin successor identities. Treat dev/test database backups as secret-bearing. |
| Revocation pin only | Freshness evidence outside the database is lost. Olympus may re-pin the current database head on startup/verify, but that does not prove the head is the newest. | Stop before starting against an untrusted/rolled-back database. Recover freshness from externally published epoch digests or a relying-party pin; ADR-0052 recovery requires an existing retained pin. |
| Database and pin rolled back together | Local checks cannot distinguish the rollback from the earlier genuine state. | Detect against externally published epoch digests or a relying-party pin; without one, this residual remains. |
| Embedded PostgreSQL password | A malformed `olympus-pg.password` blocks startup. A missing file triggers offline credential rotation; if that does not restore login, the preserved cluster still cannot be opened by Olympus. | Restore the backed-up password file with the cluster. Do not delete or replace it as a repair step without a pre-start snapshot. |
| Tor identity | The `.onion` address changes and peers that pinned it cannot reach the node. | Restore Tor state or re-register the new address with every peer. |
| OS keychain/profile only | Saved desktop access convenience is lost; node evidence and keys are unaffected. | Sign in with the account password or mint a replacement API key through the operator/admin path. |

## Drill cadence

Run a restore drill after every backup-format, key-custody, database-mode,
or major-version change, and periodically even when nothing changed. The
drill is complete only when the restored node verifies old evidence offline
and produces new evidence under the expected identities. Record backup age,
restore duration, Olympus version, and every manual step the runbook failed
to predict.
