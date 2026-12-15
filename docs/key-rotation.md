# Key rotation runbook

This is the operational procedure for rotating each long-lived Olympus secret in **v0.10.x, as
the code works today**. It documents what is currently possible, what each rotation breaks, and
the exact order of operations that avoids the known traps. The BJJ authority key now rotates
in-band through the authority-key registry (migration `0056`: identity-immutable supersession
with validity windows, loaded into the trusted-issuer set at startup), and trusted-issuer
entries carry role-scoped grants (an
[ADR-0041](adr/ADR-0041-role-separated-trust-list-rotation.md) subset — see the
role-scoped coordinator section below). Signed trust-list snapshots and quorum rotation per
ADR-0041 remain roadmap work — see [ROADMAP.md](ROADMAP.md).

Security assumptions behind every procedure here are the ones stated in
[threat-model.md](threat-model.md), in particular its non-protections: key compromise itself is
outside the protocol's guarantees, and **v0.10 has no in-band revocation** — historical
verification of old-key signatures rests entirely on the operator-configured trusted-issuer
windows and on out-of-band notice to relying parties. Rotation limits future exposure; it does
not retroactively distrust anything a compromised key already signed within its window.

Read [court-evidence.md §6.1](court-evidence.md#61-bundle-byte-identity-and-checkpoint-key-rotation)
if you export checkpoint bundles for legal use — it explains why historical export survives
rotation (per-row pinned keys) and what escrow still buys you.

## Key inventory

| Key                              | Purpose                                                                 | Persistence                                                                                                | Rotation today                                                                    |
| -------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `OLYMPUS_BJJ_AUTHORITY_KEY`      | SBT/credential signing, checkpoint attestations, trusted-issuer entry 0 | Env var (production's sole surface); OS keychain and DB column (dev only)                                  | Supported: registry supersession via `OLYMPUS_AUTHORITY_ROTATION=confirm` (below) |
| `OLYMPUS_INGEST_SIGNING_KEY`     | Ed25519 shard/redaction/snapshot signing                                | Env var only; Olympus never persists it — operator escrow in a secret manager is the required durable copy | Manual procedure below                                                            |
| `OLYMPUS_ANCHOR_SIGN_KEY`        | Ed25519 anchoring/receipt signing                                       | Env var; **falls back to the ingest key when unset**                                                       | Same as ingest key                                                                |
| `OLYMPUS_ADMIN_KEY`              | `x-admin-key` break-glass admin header                                  | Env var                                                                                                    | Restart with new value                                                            |
| `OLYMPUS_REDACTION_BLIND_SECRET` | Redaction blinding salt                                                 | Env var, or derived from the BJJ key                                                                       | **Avoid rotating** — detected + gated via `OLYMPUS_BLIND_SECRET_ROTATION=confirm` (see below) |
| Ceremony coordinator key         | Signed Groth16 ceremony manifests (retired, ADR-0045)                   | Offline, operator-held                                                                                     | No longer gates anything; bound or delete its issuer entry                        |
| API keys                         | HTTP caller authentication                                              | `api_keys` table (BLAKE3 hash)                                                                             | Supported: issue new + revoke old                                                 |
| Account Ed25519 signing keys     | User/operator payload signing                                           | `account_signing_keys` (public keys only)                                                                  | Supported: register + revoke with `replaced_by_key_id`                            |
| Federation onion identity        | Tor hidden-service address                                              | Arti key files                                                                                             | Supported: `POST /federation/identity/rotate` ([federation.md §3](federation.md)) |
| Checkpoint PQ key (`OLYMPUS_CHECKPOINT_PQ_KEY_FILE`) | SLH-DSA-SHA2-256s checkpoint/quorum/persistence signing | 128-byte raw key file, owner-only (below) | Generate successor + re-pin (below) |
| Credential PQ key (`OLYMPUS_CREDENTIAL_PQ_KEY_FILE`) | SLH-DSA-SHA2-256s credential issue/revoke/quorum signing | 128-byte raw key file, owner-only (below) | Generate successor + re-pin (below) |

API keys, account signing keys and the federation onion identity already have complete in-band
flows and are only summarised here. The PQ rows are covered in their own section below; the
rest of this document covers the remaining keys.

## Rotating the BJJ authority key

The BJJ authority key is the trust root: it signs SBT credentials, anchors the trusted-issuer
set (entry 0; its validity window is tightened to the active registry row's), signs checkpoint transition
attestations, and binds checkpoint bundles. Rotation is a restart-time supersession driven by
bootstrap — there is no HTTP endpoint (a network-reachable trust-root rotation would be a
bigger attack surface than the key change it performs). The procedure is:

### 1. Before rotating — escrow and record

- **Escrow the old private key** (offline, access-controlled). It is the only way to ever
  re-sign historical material, and the only recovery path if the rotation is aborted.
- Record the old public key coordinates for your own rotation log. The registry retains them
  too: they are `bjj_pubkey_x` / `bjj_pubkey_y` on the active `purpose = 'authority'` row in
  `account_signing_keys`.
- Checkpoint-bundle export does **not** depend on the live key: every checkpoint row pins its
  issuing pubkey, and the producer validates against the row's own pinned material
  (`src-tauri/src/api/checkpoint_bundle.rs`). Pre-exporting bundles is good hygiene, not a
  rotation prerequisite.

### 2. Rotate: new env key + explicit confirmation

Stop the node, then restart with **both**:

```bash
OLYMPUS_BJJ_AUTHORITY_KEY=<new 64-char hex>
OLYMPUS_AUTHORITY_ROTATION=confirm
```

Bootstrap (`src-tauri/src/bootstrap.rs::ensure_bjj_authority`) compares the env key against
the active authority row and, with the confirmation flag set, performs a **registry
supersession** (migration `0056`): the old row is revoked and windowed (`revoked_at` +
`valid_until` = rotation time, `replaced_by_key_id` = successor) and the new key is inserted
with `valid_from` = rotation time — matching how user signing keys already rotate. Identity
columns of historical rows are never rewritten; rotation stamps the predecessor's one-shot
lifecycle columns (`revoked_at`, `valid_until`, `replaced_by_key_id`) — exactly the
`account_signing_keys` columns the external-PostgreSQL DML contract whitelists for UPDATE —
so the registry keeps the full audit chain, and a partial unique index guarantees at most one
active authority at any time. (ADR-0031's insert-only invariant governs ledger tables, not
the key registry.)

Without the flag, a mismatched env key **refuses to start** with instructions — a pasted wrong
key cannot silently become the signing authority. **Unset `OLYMPUS_AUTHORITY_ROTATION` after
the rotation restart**: leaving it set would authorise a future accidental swap (bootstrap
logs a warning if it sees the flag with no rotation pending).

### 3. Historical trust is automatic (env override still available)

The trusted-issuer set is loaded from the registry at startup
(`trusted_issuers::load_trusted_issuers_with_registry`): the retired key stays trusted for
exactly its recorded window, so credentials issued under it keep resolving scopes and
verifying — no hand-crafted JSON required. `OLYMPUS_BJJ_TRUSTED_ISSUERS_JSON` remains as an
operator **override** (entries win over registry rows for the same pubkey): use it on
suspected compromise to bound the old key _earlier_ than its rotation time:

```json
[{ "x": "<old_x_decimal>", "y": "<old_y_decimal>", "valid_until": LAST_TRUSTED_UNIX_SECONDS }]
```

`LAST_TRUSTED_UNIX_SECONDS` is a placeholder — the Unix timestamp of the last moment you
consider the old key's signatures trustworthy. Malformed entries are dropped with a warning,
not a startup failure — check the logs for `trusted_issuers:` warnings after restart.

Retired-key windows are effective for **record snapshots** because the snapshot signature
authenticates its own signing time: every snapshot signed since the V2 digest landed folds a
`signed_at` timestamp into the BJJ-signed message, and `POST /ingest/proofs/verify` accepts a
`checkpoint_authority` issuer only if its window `covers(signed_at)` — so an old snapshot
keeps verifying under the retired key exactly as long as the window you configured says it
should, and editing the stored timestamp breaks the signature rather than the window check.
Historical snapshots without a `signed_at` (pre-V2 rows) carry no signature-covered signing
time, so issuer-window evaluation is skipped for them: the signature still binds each such
snapshot to its own signing key, but that key's `checkpoint_authority` entry is accepted
regardless of its validity window — the pre-rotation behavior those rows were written under.

> **No ceremony-manifest exception any more.** Earlier versions had to keep an old authority
> key valid at the current time when it had coordinator-signed a legacy ceremony manifest.
> Nothing verifies ceremony manifests since ADR-0045 step 6 retired Groth16, so rotation
> needs no such override.

On **dev installs**, also update or clear the OS keychain entry (service
`olympus-desktop:<app identifier>`; for the normal desktop app that is
`olympus-desktop:io.olympus.ledger`, account `bjj_authority_key`): a stale keychain entry
deriving to the old pubkey will hard-fail
startup with "keychain-key/pubkey mismatch" the moment the env var is absent. Production never
reads or writes the keychain — the env var is its sole persistence surface (audit M-7), so no
keychain step exists there.

### 4. Restart and verify

Restart with the new `OLYMPUS_BJJ_AUTHORITY_KEY`. Then verify:

- Old SBT credentials still resolve scopes (issue a request with a key backed by an
  old-key-signed credential, or `POST /credentials/verify` one).
- New credential issuance works and verifies under the new key.
- The system authority SBT: the bootstrap self-mint is idempotent on the _existence_ of a
  non-revoked `olympus:system` / `authority_sbt` row, so the old self-signed SBT remains and
  verifies via the old key's trusted-issuer entry. If you want the system SBT re-issued under
  the new key, revoke the old one first (`POST /credentials/{id}/revoke`) and restart.
- Ceremony manifests still verify (dev: check startup logs; production: startup would `exit(2)`
  on failure).
- Old checkpoint bundles you exported in step 1 still verify offline.

### On suspected compromise

Everything above, plus: set `valid_until` on the compromised key's issuer entry to the last
moment you consider its signatures trustworthy, and publish an out-of-band revocation notice.
**There is no in-band revocation mechanism for compromised old keys in v0.10** — a relying
party that does not receive your notice will continue to accept old-key signatures within the
window you configured. See [court-evidence.md §6.1](court-evidence.md).

## Rotating the Ed25519 ingest signing key

Olympus never persists this key (no database row, no keychain entry — memory only, zeroized on
shutdown), so the escrowed copy in your secret manager **is** the key: losing it is
unrecoverable, and rotating it means replacing that escrowed value. Note the retention split:
the old **private** key needs no retention after rotation (nothing re-signs under it), but the
old **public** key must stay available to bundle verifiers — via each bundle's embedded
`signer_pubkey` plus your out-of-band distribution — which is a different mechanism from the
BJJ trusted-issuer retention described above.

Set the new `OLYMPUS_INGEST_SIGNING_KEY` and restart. Consequences to handle:

- **Checkpoints:** unaffected. Each `own_checkpoints` row pins the signing pubkey at emission;
  bundle verification uses the pinned key, never the live one.
- **Redaction bundles:** `GET /redaction/issuer-key` (`src-tauri/src/api/redaction/issuer_key.rs`)
  now serves history, not just the current key. Every ingest signing pubkey this instance
  successfully _registers_ is recorded in `account_signing_keys` (`purpose = 'ingest_signing'`,
  migration 0057) by `bootstrap::ensure_ingest_signing_key`, which runs automatically at startup
  whenever the resolved key changes — no confirmation flag needed, since the ingest key was
  never protected against accidental swap to begin with (see below). The response's `history`
  array lists every registered key with its `validFrom`/`validUntil` window, so a verifier who
  only has the live endpoint (not an out-of-band archive) can still resolve which key signed an
  older bundle. Each bundle also embeds its own `signer_pubkey`, which is what `bundle_v3::verify`
  actually checks against — the registry is a discovery aid for verifiers, not part of the trust
  decision. Registration is logged-and-non-fatal on failure, so `history` is not a guaranteed-
  complete record: it is empty (not an error) on installs with no DB pool or that haven't
  restarted since upgrading to this registry, and even the _current_ key can be absent from it if
  its own startup registration call hit a transient error — treat any gap (missing entry, or an
  empty array) as "unknown", never as "no prior keys existed" or "this cannot be the active key",
  and still archive old keys out-of-band as a durability backstop.
- **Anchoring:** if `OLYMPUS_ANCHOR_SIGN_KEY` is unset, anchoring falls back to the ingest key
  (`src-tauri/src/anchoring/own_checkpoint.rs`, `rekor.rs`) — rotating the ingest key then also
  rotates your anchoring identity. Set a dedicated `OLYMPUS_ANCHOR_SIGN_KEY` to decouple them.
- Legacy note: rows flagged `snapshot_sig_legacy` (pre-BJJ Ed25519 snapshot signatures,
  migration `0034`) are permanently `Pending` and unaffected by any rotation.

## Rotating `OLYMPUS_ADMIN_KEY`

Generate a new value (≥ 32 chars; the production preflight rejects placeholder-like values),
update the environment, restart. There is no overlap window — the old value stops working at
restart, so coordinate with anyone holding the old key. The comparison is constant-time and the
key is never persisted, so no database or keychain step exists. ADR-0036 signed-request
enforcement is a separate factor and is unaffected.

## Avoid rotating `OLYMPUS_REDACTION_BLIND_SECRET`

This value is a deterministic salt, not a signing key: the per-object Pedersen blinding for
every object-level redaction is derived from `(secret, content_hash, obj_id)`
(`state::resolve_redaction_blind_secret`), so it must reproduce byte-identically across restarts
and re-ingests. **Rotating it makes every blinding computed under the prior secret permanently
unreproducible** — there is no way to recover them afterward. If it is explicitly set, protect it
like the BJJ key it defaults to being derived from.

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
silently authorise a future accidental swap, the same anti-footgun reasoning as
`OLYMPUS_AUTHORITY_ROTATION` below. The registry keeps both fingerprints (append-only,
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

See [external-postgresql-roles.md](external-postgresql-roles.md#credential-rotation) for
rotating the `olympus_runtime` / `olympus_migrator` role passwords.

## Post-quantum signing keys (checkpoint, credential and redaction)

The checkpoint, credential and redaction roles each hold a persistent
SLH-DSA-SHA2-256s key in a 128-byte raw key file named by
`OLYMPUS_CHECKPOINT_PQ_KEY_FILE` / `OLYMPUS_CREDENTIAL_PQ_KEY_FILE` /
`OLYMPUS_REDACTION_PQ_KEY_FILE`. The redaction key will sign V5 redaction
bundles (ADR-0048 step 5); for now `GET /redaction/issuer-key` only publishes it.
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
embedding a BJJ, ingest, blind, or anchor secret **when that secret is configured
through its environment variable**. Secrets resolved only from the OS keychain,
database, or a derivation path are not visible to this check; that residual is
closed by the Phase 1 custody store, not by Phase 0 file hardening. Refusals name the
remediation; Olympus never auto-chmods a secret file. Existing files
that fail these checks must be fixed (`chmod 600`, correct owner/ACL) or
regenerated and re-pinned — there is no silent acceptance.

**Rotation:** generate a successor file, pin its public key alongside the
old one with a validity window, switch the env path, restart, then bound
the old pin's window where consumers enforce it. **Compromise:** stop using
the compromised signer, switch its configured file to the successor, and
restart. Publish an out-of-band notice and remove the compromised pin from
every trust store that must reject its signatures. The persistence-challenge
path checks `valid_until` against the checkpoint time, but snapshot-evidence
verification resolves the pin by key ID without checking that cutoff.
Setting a cutoff alone does not revoke the pin for those readers; removing
it can also make legitimate older evidence under that key unverifiable.
**Escrow:** both key
files (and retired predecessors) are part of key custody below — losing
one means that role cannot sign new material until a successor is pinned,
and nothing can re-sign history under the lost key.


## Key custody and backups

A database backup without key custody is an unverifiable restore. Whatever backs up PostgreSQL
must be paired with escrow of: the current BJJ authority key, any escrowed prior authority keys,
the ingest signing key (or the knowledge that it is env-derived in dev), the redaction blind
secret, the anchor signing key when dedicated, and both PQ key files (checkpoint and
credential) plus any retired PQ predecessors still pinned for historical verification. (A ceremony
coordinator key no longer needs escrow: nothing verifies what it signed since ADR-0045.) Store them under separate access control from the database backups.
