# Key rotation runbook

This is the operational procedure for rotating each long-lived Olympus secret in **v0.10.x, as
the code works today**. It documents what is currently possible, what each rotation breaks, and
the exact order of operations that avoids the known traps. There is no Baby Jubjub authority
key any more (migration `0082`, see the retired-key section below); credential issuer keys are
SLH-DSA key-ID pins that carry role-scoped grants and validity windows (an
[ADR-0041](../adr/ADR-0041-role-separated-trust-list-rotation.md) subset) until a node accepts a
signed trust list. From then on that list replaces the checkpoint and credential pins, and it is
rotated as described in [Rotating the trust list](#rotating-the-trust-list).

Security assumptions behind every procedure here are the ones stated in
[threat-model.md](../threat-model.md), in particular its non-protections: key compromise itself is
outside the protocol's guarantees, and **v0.10 has no in-band revocation** — historical
verification of old-key signatures rests entirely on the operator-configured trusted-issuer
windows and on out-of-band notice to relying parties. Rotation limits future exposure; it does
not retroactively distrust anything a compromised key already signed within its window.

Read [court-evidence.md §6.1](../reference/court-evidence.md#61-bundle-byte-identity-and-checkpoint-key-rotation)
if you export checkpoint bundles for legal use — it explains why historical export survives
rotation (per-row pinned keys) and what escrow still buys you.

## Key inventory

| Key                              | Purpose                                                                 | Persistence                                                                                                | Rotation today                                                                    |
| -------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Development seed (`node_dev_seed`) | Dev/test only: derives the credential and redaction SLH-DSA keys, ingest key and blind secret when unset | Database row (insert-only, migration `0082`); none in production | Not rotated: a new seed comes with a fresh development database |
| `OLYMPUS_INGEST_SIGNING_KEY`     | Ed25519 ingest signing                                | Env var only; Olympus never persists it — operator escrow in a secret manager is the required durable copy | Manual procedure below                                                            |
| `OLYMPUS_ANCHOR_SIGN_KEY` (retired) | Was Ed25519 anchoring/receipt signing; **signs nothing** since the checkpoint PQ cutover | If set, ignored with a loud startup warning; a pre-cutover `<app-data>/keys/anchor-ed25519.key` is inert, warned about, and never auto-deleted | Unset it; the operator may delete the retired file. The ingest key is never an anchor-signer fallback |
| `OLYMPUS_ADMIN_KEY`              | `x-admin-key` break-glass admin header                                  | Env var                                                                                                    | Restart with new value                                                            |
| `OLYMPUS_REDACTION_BLIND_SECRET` | Redaction blinding salt                                                 | Env var, or derived from the development seed (dev only)                                                  | **Avoid rotating** — detected + gated via `OLYMPUS_BLIND_SECRET_ROTATION=confirm` (see below) |
| Ceremony coordinator key         | Signed Groth16 ceremony manifests (retired, ADR-0045)                   | Offline, operator-held                                                                                     | No longer gates anything; bound or delete its issuer entry                        |
| API keys                         | HTTP caller authentication                                              | `api_keys` table (BLAKE3 hash)                                                                             | Supported: issue new + revoke old                                                 |
| Account Ed25519 signing keys     | User/operator payload signing                                           | `account_signing_keys` (public keys only)                                                                  | Supported: register + revoke with `replaced_by_key_id`                            |
| Federation onion identity        | Tor hidden-service address                                              | Arti key files                                                                                             | Supported: `POST /federation/identity/rotate` ([federation.md §3](federation.md)) |
| Checkpoint PQ key (`OLYMPUS_CHECKPOINT_PQ_KEY_FILE`) | SLH-DSA-SHA2-256s checkpoint/quorum/persistence signing | Env-named file, else desktop-provisioned `<app-data>/keys/checkpoint-pq.key`; 128-byte raw, owner-only (below) | Generate successor + re-pin (below); never auto-regenerated |
| Credential PQ key (`OLYMPUS_CREDENTIAL_PQ_KEY_FILE`) | SLH-DSA-SHA2-256s credential issue/revoke/quorum signing | 128-byte raw key file, owner-only (below) | Generate successor + re-pin (below) |

API keys, account signing keys and the federation onion identity already have complete in-band
flows and are only summarised here. The PQ rows are covered in their own section below; the
rest of this document covers the remaining keys.

## Retired: the Baby Jubjub authority key

Migration `0082` (ADR-0048) removed the Baby Jubjub authority key, its registry rows and the
`OLYMPUS_AUTHORITY_ROTATION` restart-time rotation. It no longer signs anything: credentials are
signed by the credential PQ key, checkpoints by the checkpoint PQ key (both below), and API keys
are minted from fresh randomness. If `OLYMPUS_BJJ_AUTHORITY_KEY` or `OLYMPUS_AUTHORITY_ROTATION`
is still set, bootstrap logs a warning and ignores it: unset both. The desktop's OS keychain
entry for it (account `bjj_authority_key`) is no longer read and can be deleted.

The retired keys' public history (key ID, coordinates, validity window, revocation time and
successor link; never a private byte) stays in the read-only `retired_bjj_authority_keys` table
for audit. Escrowed old private keys sign nothing new; keep them only if your retention policy
requires it for material signed before the cutover, which no current verifier accepts.

### On suspected compromise of a credential or checkpoint key

Stop using the key, switch to a successor and re-pin as described in the PQ section below, and
publish an out-of-band revocation notice. **There is no in-band revocation mechanism for
compromised old keys in v0.10** — a relying party that does not receive your notice will
continue to accept old-key signatures within the window you configured. See
[court-evidence.md §6.1](../reference/court-evidence.md).

## Rotating the Ed25519 ingest signing key

Olympus never persists this key (no database row, no keychain entry — memory only, zeroized on
shutdown), so the escrowed copy in your secret manager **is** the key: losing it is
unrecoverable, and rotating it means replacing that escrowed value. Note the retention split:
the old **private** key needs no retention after rotation (nothing re-signs under it), but the
old **public** key must stay available to bundle verifiers — via each bundle's embedded
`signer_pubkey` plus your out-of-band distribution — which is a different mechanism from the
credential-key pin retention described below.

Set the new `OLYMPUS_INGEST_SIGNING_KEY` and restart. Consequences to handle:

- **Checkpoints:** unaffected. Checkpoints are SLH-DSA-signed; new rows write NULL Ed25519
  columns and no checkpoint path resolves the ingest key as a signer.
- **Historical Ed25519 redactions only:** `GET /redaction/issuer-key` (`src-tauri/src/api/redaction/issuer_key.rs`)
  now serves history, not just the current key. Every ingest signing pubkey this instance
  successfully _registers_ is recorded in `account_signing_keys` (`purpose = 'ingest_signing'`,
  migration 0057) by `bootstrap::ensure_ingest_signing_key`, which runs automatically at startup
  whenever the resolved key changes — no confirmation flag needed, since the ingest key was
  never protected against accidental swap to begin with (see below). The response's `history`
  array lists every registered key with its `validFrom`/`validUntil` window, so a verifier who
  only has the live endpoint (not an out-of-band archive) can still resolve which key signed an
  older bundle. This history is a discovery aid, not an independent trust pin. Registration is logged-and-non-fatal on failure, so `history` is not a guaranteed-
  complete record: it is empty (not an error) on installs with no DB pool or that haven't
  restarted since upgrading to this registry, and even the _current_ key can be absent from it if
  its own startup registration call hit a transient error — treat any gap (missing entry, or an
  empty array) as "unknown", never as "no prior keys existed" or "this cannot be the active key",
  and still archive old keys out-of-band as a durability backstop.
- **Anchoring:** unaffected by ingest rotation. Desktop first-operator setup provisions only
  the checkpoint PQ key under `<app-data>/keys/` (0600, no overwrite) when no environment key
  is configured. There is no Ed25519 anchor signer any more (checkpoint PQ cutover; Olympus is not PQ-only overall): new checkpoints
  write NULL Ed25519 columns, `OLYMPUS_ANCHOR_SIGN_KEY` is ignored with a loud warning, a
  pre-cutover `anchor-ed25519.key` is inert and never auto-deleted, and the ingest key never
  falls back as an anchor signer. Rekor submission is likewise off: no dedicated Rekor signing
  key configuration exists, so `OLYMPUS_ANCHOR_REKOR_URL` is ignored with a warning rather than
  borrowing the retired anchor or ingest key; re-enabling Rekor requires a deliberate dedicated
  optional Rekor key config.
- Legacy note: rows flagged `snapshot_sig_legacy` (pre-BJJ Ed25519 snapshot signatures,
  migration `0034`) are permanently `Pending` and unaffected by any rotation.

## Rotating `OLYMPUS_ADMIN_KEY`

Generate a new value (≥ 32 chars; the production preflight rejects placeholder-like values),
update the environment, restart. There is no overlap window — the old value stops working at
restart, so coordinate with anyone holding the old key. The comparison is constant-time and the
key is never persisted, so no database or keychain step exists. ADR-0036 signed-request
enforcement is a separate factor and is unaffected.

## Recovering a lost or expired admin key

The first operator's API key expires 90 days after setup unless it is replaced. Replace it while it
still works: `POST /admin/users/{user_id}/keys` mints another admin key, and wherever signed admin
requests are required (always in production) that call needs an
[ADR-0036](../adr/ADR-0036-network-security-and-request-envelopes.md) envelope. `POST /auth/keys` and
`POST /auth/reissue-key` never grant `admin`.

If the admin API key has expired or is lost, or the operator signing key bound to it is lost, use
the break-glass route. It needs two secrets: `OLYMPUS_ADMIN_KEY` and the password of an account
whose role is `admin`. Neither is enough alone. It also revokes every other API key of that account,
so that a lost key cannot be used to revoke its replacement.

```bash
# recover.json: {"email":"you@example.org","password":"your account password"}
curl -sS -X POST http://127.0.0.1:3737/auth/recovery/admin-key \
  -H "x-admin-key: $OLYMPUS_ADMIN_KEY" -H 'content-type: application/json' \
  -d @recover.json
```

1. Save `api_key` from the response; it is shown once and expires after 90 days. Delete
   `recover.json`.
2. Generate a **new** Ed25519 key and enroll it with the recovered API key at
   `POST /key/operator/enroll`. A public key that was enrolled before is refused with `409`. Until
   this step is done, the recovered key cannot make a signed admin request.
3. Replace the key in anything else that used one of this account's old keys, such as a script or a
   service: those keys stopped working too. Create new ones at `POST /auth/reissue-key`. A key made at
   `POST /auth/keys` would work too, but it expires and is revoked with the recovered key.

Recovery cannot help if the admin account's password is also lost, or if no account has the `admin`
role: production has no other route for either case.

## Avoid rotating `OLYMPUS_REDACTION_BLIND_SECRET`

This value is a deterministic salt, not a signing key: the per-object redaction blinding (BLAKE3 hiding leaves, ADR-0048; Pedersen commitments are retired) for
every object-level redaction is derived from `(secret, content_hash, obj_id)`
(`state::resolve_redaction_blind_secret`), so it must reproduce byte-identically across restarts
and re-ingests. **Rotating it makes every blinding computed under the prior secret permanently
unreproducible** — there is no way to recover them afterward. If it is explicitly set, protect it
like a root key; in development it is derived from the development seed instead.

Unlike the ingest signing key above, a change here is not silently adopted. At startup, if a pool
is available and `OLYMPUS_ENV=production`, `bootstrap::ensure_redaction_blind_secret_fingerprint`
(migration `0059`) compares a domain-separated BLAKE3 **fingerprint** of the resolved secret
against the fingerprint recorded in `account_signing_keys`
(`purpose = 'redaction_blind_secret'`) for the active row:

- **No active row yet** (first boot with this registry, or a fresh database): the fingerprint is
  recorded unbounded (`valid_from = NULL`), same as every pre-registry secret.
- **Fingerprint matches**: normal restart, no-op.
- **Fingerprint differs**: refused by default. The mismatched secret is **discarded** —
  `redaction_blind_secret` is left `None` for this process, so object-redaction ingest/issue
  fail closed with `503` instead of silently producing blindings the registry has no record of.
  A structured `tracing::error!` names the old `key_id` and points at this section.

To perform a deliberate rotation anyway (e.g. after a suspected compromise, accepting that old
blindings become unreproducible): set the new `OLYMPUS_REDACTION_BLIND_SECRET`, restart once with
`OLYMPUS_BLIND_SECRET_ROTATION=confirm`, confirm the `tracing::warn!` "REDACTION BLIND SECRET
ROTATED" line, then **unset the confirm flag** before the next restart — leaving it set would
silently authorise a future accidental swap. The registry keeps both fingerprints (append-only,
`valid_until` windowed on the old row), but that is a detection record, not a recovery
mechanism — it cannot reconstruct the old secret or its blindings.

Only a domain-separated **fingerprint** (`state::fingerprint_redaction_blind_secret`) is ever
stored — never the secret itself, encrypted or otherwise. This tracking is production-only (gated
on `OLYMPUS_ENV=production` and a DB pool); a dev install with no pool, or `OLYMPUS_ENV` unset,
gets no rotation detection, matching the lower stakes of the dev-derived fallback secret.

## Ceremony coordinator keys (retired)

Ceremony manifests were verified at startup against a coordinator key's trusted-issuer entry,
which made retiring that key a trap for legacy (schema ≤ 2) manifests. ADR-0045 step 6 removed
the Groth16 stack and every manifest check with it, so a coordinator key no longer gates
anything: bound or delete its issuer entry like any other retired key.
Nothing reads `OLYMPUS_CEREMONY_COORDINATOR_KEY` since ADR-0045 step 7 deleted the setup scripts. The `ceremony_coordinator` role tag is
still accepted in trusted-issuer entries because it is part of the ADR-0041 trust-list wire
format, and an entry restricted to it still grants no credential or checkpoint trust.

## External PostgreSQL credentials

See [external-postgresql-roles.md](../reference/external-postgresql-roles.md#credential-rotation) for
rotating the `olympus_runtime` / `olympus_migrator` role passwords.

## Post-quantum signing keys (checkpoint, credential and redaction)

The checkpoint, credential and redaction roles each hold a persistent
SLH-DSA-SHA2-256s key in a 128-byte raw key file named by
`OLYMPUS_CHECKPOINT_PQ_KEY_FILE` / `OLYMPUS_CREDENTIAL_PQ_KEY_FILE` /
`OLYMPUS_REDACTION_PQ_KEY_FILE`. The redaction key signs V5 redaction bundles
(ADR-0048 step 5). In production both redaction issuance routes return `503`
without it; the ingest key is never a fallback. Distribute the issuer public
key independently to auditors as their pin; `GET /redaction/issuer-key` is
for discovery. No bundle carries an authoritative issuer public key.
Generate each role's key separately — never copy one role's file to
another, and never reuse fixture or random bytes:

Build the operator tool from the repository root (it is not bundled in the desktop
installer), then generate each key:

```bash
cargo build --locked --release --bin olympus-pq-keygen
./target/release/olympus-pq-keygen --purpose checkpoint --out /path/to/checkpoint-pq.key
./target/release/olympus-pq-keygen --purpose credential --out /path/to/credential-pq.key
./target/release/olympus-pq-keygen --purpose redaction --out /path/to/redaction-pq.key
# Windows: .\target\release\olympus-pq-keygen.exe (same arguments)
```

The command draws FIPS 205 seeds from the OS CSPRNG, creates the file
owner-only (Unix `0600`, Windows owner-only DACL), refuses to overwrite,
proves the encoded private/public halves are consistent with a sign/verify
self-test before writing and on readback, and prints only the public key and key
ID for pinning in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` /
`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` / `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS`. If provisioning fails after creating a Unix
file, the tool leaves the path untouched rather than risk deleting a replacement.
Inspect the reported output before retrying or choose a new path.

At load, Olympus refuses a PQ key file that is a symlink/reparse point,
has multiple hard links, is not exactly 128 bytes, is group/world
accessible or owned by another user (Unix), or whose Windows DACL grants
access beyond owner/SYSTEM/Administrators. It also refuses the same
path, file, bytes, or public key serving two PQ roles, and key material
embedding an ingest or blind secret **when that secret is configured
through its environment variable**. Secrets resolved only from the OS keychain,
database, or a derivation path are not visible to this check; that residual is
closed by the Phase 1 custody store, not by Phase 0 file hardening. Refusals name the
remediation; Olympus never auto-chmods a secret file. Existing files
that fail these checks must be fixed (`chmod 600`, correct owner/ACL) or
regenerated and re-pinned — there is no silent acceptance.

**Rotation:** generate a successor file, pin its public key alongside the
old one with a validity window, switch the env path, restart, then bound
the old pin's window where consumers enforce it. For the checkpoint key, keep
the old key pinned and close its window at the switch, not before: the node
refuses to sign under a key outside its window, so a window that closes while
that key is still loaded stops every shard's checkpoints, and unpinning the old
key stops its checkpoints from exporting. After an ADR-0041 genesis the
trust list replaces the checkpoint and credential pins: grant the successor in
the next renewal and carry the old key's window forward, closed at the switch,
so what it signed still verifies. A later list cannot restore a window that a
renewal left out ([court-evidence.md §6.1](../reference/court-evidence.md#61-bundle-byte-identity-and-checkpoint-key-rotation)).
**Compromise:** stop using
the compromised signer, switch its configured file to the successor, and
restart. Publish an out-of-band notice and remove the compromised pin from
every trust store that must reject its signatures; in a trust list, drop the
key from the next renewal instead of closing its window. Every reader checks a
pin's window against the checkpoint time, and the node refuses to sign under a
key outside its window, so every shard stops checkpointing until a successor is
pinned and loaded. A window cutoff is not revocation: rows a stolen key signed
with a timestamp inside the window still verify, so remove a compromised pin;
removing it also makes legitimate older evidence under that key unverifiable.
**Escrow:** both key
files (and retired predecessors) are part of key custody below — losing
one means that role cannot sign new material until a successor is pinned,
and nothing can re-sign history under the lost key.


## Rotating the trust list

After `olympus-trust init-genesis`, a signed trust list (ADR-0041) decides which checkpoint and
credential keys the node trusts. It expires, so it must be renewed even when no key changes: once the
Active snapshot is past `expires_at` or `OLYMPUS_TRUST_LIST_MAX_AGE_SECS`, every trust decision is
refused, and a production node does not start.

Build the tool from the same release as the node; it refuses a running node of another release:

```bash
cargo build --locked --release --bin olympus-trust
```

**Which node.** `status`, `stage`, `accept` and `reconstruct` work while the node runs and while it is
stopped.

- Embedded database: pass `--data-dir` with the node's data directory (`OLYMPUS_DATA_DIR`, or the
  desktop app-data directory), as the operating-system user the node runs as. Set `OLYMPUS_PG_PORT` if
  the node does. On a stopped node the tool starts the database, applies pending migrations as a node
  start would, and stops it again.
- External database: set `DATABASE_URL` to the node's runtime URL and omit `--data-dir`. Do not run a
  command while a node is starting on that database: the start can fail and must then be repeated.

**Which rules.** Production rules apply unless you pass `--development-rules`. `OLYMPUS_ENV` alone never
relaxes them, and the flag is refused where `OLYMPUS_ENV` asks for production.

**Which limits.** Set `OLYMPUS_TRUST_LIST_MAX_AGE_SECS` and `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS` to
**the node's values**; `stage` and `accept` print the ones in use. `accept` refuses a snapshot that would
be stale before the node has had a minute to activate it, but it can only judge by the values you give it.

**An accepted snapshot that the node never activates blocks every later rotation.** Lists activate
strictly in order, so nothing accepted behind it can take effect, and no command removes it. Once the
Active list goes stale, the node trusts no key. This can happen in two ways:

- `accept` ran with looser limits than the node's. If the snapshot has not expired, raising the node's
  limit to cover it lets it activate.
- The node was stopped from `activation_at` until the snapshot was no longer fresh. Leave days, not
  minutes, between the two.

### Procedure

1. Check the node and export its list. `status` exits 1 and prints `PROBLEM:` lines when the node would
   not serve the list as it stands.

   ```bash
   olympus-trust status --data-dir "$DATA_DIR"
   olympus-trust reconstruct --data-dir "$DATA_DIR" --out-dir ./accepted
   ```

   Use the export only if the command exited 0 and ended with `reconstructed N accepted transition(s)`.
   It writes to `accepted.partial` and renames that to `accepted` when every file is complete. If a
   `.partial` directory is left over, the export failed: delete it and run the command again.

2. Copy the highest-numbered file and edit the copy into the successor:
   - set `kind` to `rotation`, empty `approvals`, and remove `genesis_approval_policy`,
     `recovery_role` and `recovery_reason` if present;
   - raise `snapshot.sequence` by one, and set `snapshot.previous_snapshot_digest` to the digest
     `reconstruct` printed for the file you copied;
   - set `issued_at`, `activation_at` and `expires_at` (Unix seconds). `activation_at` may not be
     earlier than the predecessor's;
   - set each key's window, as described under [Key windows in a renewal](#key-windows-in-a-renewal).
3. Each signer compares `olympus-trust inspect --file next.json` with the others over a separate
   channel, and keeps the `snapshot_digest`. They then sign in turn. Every role that changes needs its
   threshold of signatures under the policy in the **current** list; a renewal that changes no role, or
   one that adds a role, needs every active role's threshold.

   ```bash
   olympus-trust sign --file next.json --key signer-a.key --out next-a.json
   olympus-trust sign --file next-a.json --key signer-b.key --out next-ab.json
   ```

4. Check the result against the exported predecessor, then stage it:

   ```bash
   olympus-trust verify --file next-ab.json --previous ./accepted/<the file you copied>
   olympus-trust stage --file next-ab.json --data-dir "$DATA_DIR"
   ```

   `verify` applies production rules unless it is given `--allow-local-only`; `--development-rules`
   does not change it. On a development node whose list uses a `local_only` policy, add
   `--allow-local-only` to `verify`.

5. Accept it at a terminal. The command shows the current list, the new sequence number and what
   changes for each role, then asks for the snapshot digest. Type the one from step 3.

   ```bash
   olympus-trust accept --candidate <id> --data-dir "$DATA_DIR"
   ```

   **This cannot be undone.** Only one successor can ever hold a sequence number. The next rotation can
   correct a mistake in a list that activates. It cannot correct one that never does: see "Which limits"
   above.

6. The node activates the snapshot itself once `activation_at` has passed: within a minute while
   running, otherwise at its next start. There is no command to activate one early. Confirm that
   `status` shows it as `active`, then export again to a new directory, because `reconstruct` refuses
   one that exists, and keep the files off the host:

   ```bash
   olympus-trust reconstruct --data-dir "$DATA_DIR" --out-dir ./accepted-<new sequence>
   ```

   `status` reads the node's database. A running node serves the new list once its log shows
   `trust: Active snapshot advanced` to the new sequence. If it logs `activation scheduler pass
   failed` instead, it keeps serving the list it last verified, and a key the rotation removed stays
   trusted there until a later pass succeeds. That message also says that a production node restarted
   on such a chain refuses to start.

### Key windows in a renewal

A new `expires_at` does **not** extend any key. Each key stops being trusted at its own `valid_until`,
even while the list itself is fresh, and `status` does not warn about it: it prints each issuer's window
for you to check. Decide for every key:

| Key | `valid_from` | `valid_until` |
| --- | --- | --- |
| Still trusted | Copy unchanged | **Extend** past the next planned renewal, at most to the new `expires_at` |
| Retired | Copy unchanged | The moment it retired. Never extend it; what it signed before then still verifies |
| Compromised | Remove the key from the list | A closed window would still verify what it signed |
| New | `issued_at` or later | At most the new `expires_at` |

Never move a `valid_from` earlier: the node refuses a list that adds to the past. Renew before a key's
window ends. Once it has ended, a later list cannot extend it across the gap, and you need a new key.

For example, a list issued on 1 March expires on 1 June, and its checkpoint key is valid from 1 March to
1 June. The renewal issued on 1 May expires on 1 August:

| | Issued | List expires | Key `valid_from` | Key `valid_until` |
| --- | --- | --- | --- | --- |
| Current list | 1 March | 1 June | 1 March | 1 June |
| Wrong renewal | 1 May | 1 August | 1 March | 1 June: the key stops counting two months early |
| Right renewal | 1 May | 1 August | 1 March | 1 August |

Extending a window changes that role, so it needs the role's threshold of signatures.

### Special cases

**Changing the node's own checkpoint or credential key.** The node does not sign checkpoints under a
key the Active list does not grant at that moment. Grant the successor key from `activation_at` in the
new list, close the old key's window there, and switch the key file and restart at that time. The
checkpoint signing pins need no change: they are kept per key, and a new key starts without any.

**After restoring an older database.** The accepted list rolls back with the database, and no pin
outside it notices. Compare `status` with your exported files before you start the node. Stage and
accept each missing file again, in order, and never a different successor for the same sequence number.
A file that has since expired or passed the maximum age cannot be accepted again; restore a newer
database instead.

**Not available yet.** Recovery with a role's offline recovery key (ADR-0041 §7) has no command, so
`stage` refuses a recovery file. If a role loses its signing quorum, that role cannot be rotated.

## Key custody and backups

Pair PostgreSQL backups with separate, access-controlled escrow for the
active ingest signing key, redaction blind secret, and all three active PQ
signing keys: checkpoint, credential (also the revocation authority), and
redaction. The ingest key and blind secret may be database-seed-derived in
development. The ceremony coordinator key no longer needs escrow because
nothing verifies its signatures since ADR-0045. Keep the trusted **public**
key history needed to verify past evidence; retired private keys are not
required for historical verification.

Preserve the newest protected `revocation-epoch.pin` independently of the
database backup (see `OLYMPUS_REVOCATION_PIN_FILE` and
[ADR-0052](../adr/ADR-0052-revocation-epochs.md)). When restoring PostgreSQL, do
not replace that pin with an older copy from the same snapshot. Keep an
independent off-host copy or trusted head evidence so a whole-machine
rollback does not erase the only freshness record. If the database is
older than the retained pin, leave the pin in place and restore a database
that contains the pinned history. For a head whose signer was withdrawn, use
the [ADR-0052 recovery procedure](../adr/ADR-0052-revocation-epochs.md#recover-a-committed-head-after-signer-withdrawal)
only with independently retained evidence.

Preserve the newest `checkpoint-*.pin` files the same way (see
`OLYMPUS_CHECKPOINT_PIN_DIR` and [backup-restore.md](backup-restore.md)). They
record what each checkpoint key last signed for each shard, so a restored
database cannot sign a second history under that key. Pins are per key: a
successor key starts without any, so rotating needs no change to them.
