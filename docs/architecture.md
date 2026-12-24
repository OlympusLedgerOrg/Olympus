# Olympus Architecture

This is the authoritative navigation reference for the Olympus
repository at **v0.10.0**.

For a 5-minute orientation see [`README.md`](../README.md). For the
change log see [`CHANGELOG.md`](../CHANGELOG.md).

## Stack at a glance

```text
Tauri 2 desktop binary
├── Frontend       — React + TypeScript + Vite + Tailwind  (app/public-ui/)
├── Axum server    — embedded HTTP API                     (src-tauri/src/server/, api/)
├── pg_embed       — embedded PostgreSQL                   (vendor/pg-embed-local/)
├── sqlx           — migrations + queries                  (migrations/)
└── ZK runtime     — RISC Zero receipt verification for canonicalization
                     (no Groth16; Baby Jubjub and Poseidon retired, ADR-0048)
                                                           (src-tauri/src/zk/, proofs/)
```

Python and Go are retired from the runtime (replaced in v0.9.0). The Rust +
TypeScript ownership boundary is the only one that matters now; `clients/python`
is a verify-only SDK, not a service.

Quality tooling across both halves: `cargo nextest`, `cargo test --doc`,
`cargo clippy`, `cargo fmt`; ESLint + TypeScript on the frontend.

## Language ownership — hard boundaries

```text
Rust       → Tauri app, Axum HTTP server, cryptographic hot path: BLAKE3,
             Ed25519, SLH-DSA, SMT, canonicalization, embedded PostgreSQL,
             all DB operations, SBT issue/verify/revoke, anchoring
             (RFC 3161 / OpenTimestamps), federation
             (Tor hidden service + checkpoint gossip).
TypeScript → React frontend in app/public-ui/.
```

There is **no** Python in the runtime. The `verifiers/` directory ships
**Rust** and **JavaScript** reference verifiers for offline / cross-impl
conformance only.

## CD-HS-ST: Constant-Depth Hierarchical Sparse Tree

Olympus is built on the **CD-HS-ST** — a single global 256-level Sparse Merkle
Tree where shard identity is encoded directly into the leaf key rather than
maintained as a separate per-shard tree.

```text
key = H(GLOBAL_KEY_PREFIX || shard_id || record_key)
```

where `record_key = H(KEY_PREFIX || len(type) || type || len(id) || id || version)`.

Both inputs are **length-prefixed** before hashing to prevent field-boundary
collisions. This replaces the earlier two-tree model (per-shard SMT + forest
SMT), which had TOCTOU and consistency hazards.

## Dataset provenance layer (AI training data)

Two commitment layers sit **above** the ledger. Neither changes a ledger hash or
a migration.

1. **Dataset manifests (ADR-0027, implemented).** `olympus build` hashes each
   record with the canonical `leaf_hash` — so shard, `parser_id`,
   `canonical_parser_version` and `model_hash` are bound into every leaf — into
   the existing 256-level SMT. `model_hash` is the parser's model artifact that
   produced the records, not the model trained on the dataset. `manifest_root`
   is that tree's global root. The
   committed manifest document is small (metadata, per-shard roots and counts),
   so one `/ingest/files` commit anchors millions of records. `olympus prove`
   emits an inclusion or exclusion bundle; `olympus verify` checks it offline
   against the anchored root. The Python package re-verifies the same layout.
2. **Content-addressed commitments (RFC-0000, draft; exact P1 core in
   `olympus_manifest::content`).** Items are keyed by canonical content rather
   than a committer-chosen `record_id`, so a rights holder can compute the key
   from their own copy and ask whether a committed version contains it. The
   library implements extraction and canonicalization tables (both bound into
   `global_root`), item commitments with blinded per-occurrence provenance, the
   partitioned tree, the global root, and M1/M1-open/N1/MD1 proofs, including
   MD1's check that an entry's `extraction_index` names a row of the table.
   `uri-sanitize/1` — the normalizer the extraction profiles specify — is not
   implemented. The signed header, ledger commit, sidecar persistence, CLI and
   non-Rust verifiers are not implemented.

The [dataset-provenance overview](reference/dataset-provenance.md) is the canonical summary;
the [EU AI Act crosswalk](compliance/eu-ai-act-mapping.md) maps these fields to
training-data documentation duties. Both layers prove what was **committed**,
not that the committed hashes faithfully represent the source files, and not
which data a model actually trained on.

## Service architecture

```text
+---------------------------------------------------+
|  Tauri 2 Desktop App                              |
|  - React + TypeScript + Vite frontend             |
|  - Native OS integration (file I/O, tray, etc.)  |
+-------------------+-------------------------------+
                    | Tauri commands / IPC
                    v
+---------------------------------------------------+
|  Axum HTTP Server (src-tauri/src/)                |
|  - Ingest, ledger, redaction, admin routes        |
|  - Auth middleware (API key validation)           |
|  - Canonicalization receipts, SLH-DSA checkpoints |
+-------------------+-------------------------------+
                    | sqlx
                    v
+---------------------------------------------------+
|  pg_embed (embedded PostgreSQL)                   |
|  - No external database process required          |
|  - sqlx migrations (migrations/)                  |
|  - Global 256-level SMT in smt_nodes table        |
+---------------------------------------------------+
```

## Ingest pipeline

```text
Ingest -> Canonicalize -> Hash -> Commit -> Prove -> Verify
```

All stages are independently verifiable. The canonicalization version is
currently **`canonical_v2`** (see [`CHANGELOG.md`](../CHANGELOG.md)).

## Cryptographic primitives

| Primitive | Where used |
|-----------|-----------|
| BLAKE3 (domain-separated) | All ledger hashing, CD-HS-ST leaf/node hashes, global keys |
| Ed25519 (ed25519-dalek) | Signed admin requests, dataset headers (the CLI is Ed25519-only), the persistent ingest key, signature-envelope/hybrid suites, Tor onion identity, RFC 3161 CMS algorithm recognition, and historical redaction V4 verification. It does not sign checkpoint evidence (SLH-DSA; bundle v9 has no Ed25519 leg). ML-DSA is not implemented, so Olympus is not PQ-only |
| SLH-DSA-SHA2-256s (FIPS 205) | The one signature on every checkpoint (ADR-0048 step 4); federation co-signatures and persistence-challenge answers by the same checkpoint key; credential signatures under a separate key (ADR-0048 step 3) |
| BN254 scalar field (arkworks) | Range checks on decimal field-element encodings that wire formats still carry, such as the redaction `recipient_id`. Baby Jubjub, Pedersen and Poseidon were retired in ADR-0048 step 8, and no code computes them. The persistence-challenge digest still binds a legacy `poseidon_root` decimal string as opaque ASCII |
| RISC Zero 3.2.0 | Fixed-image canonicalization receipt, composed with a signed BLAKE3 SMT membership proof as `canonicalization_receipt_inclusion` (ADR-0045) |
| Tor (arti-client 0.49) | Federation hidden services + peer checkpoint gossip (optional `federation` feature) |
| RFC 3161 | TSA receipts on checkpoints, when a TSA is configured (`anchoring/rfc3161.rs`) |
| Sigstore Rekor | **Disabled.** The client code remains (`anchoring/rekor.rs`), but nothing is submitted |
| OpenTimestamps + Bitcoin | Bitcoin-anchored receipts upgradeable from pending → full block-header path (`anchoring/ots.rs`) |

## Repository layout

```text
.
├── app/public-ui/                  React + TS + Vite frontend
├── src-tauri/                      Tauri 2 desktop binary (entry point of the app)
│   ├── src/main.rs                 Tauri entry: module wiring + main() orchestration
│   ├── src/startup/                proofs_dir resolution, production config gates, bring-up
│   ├── src/lib.rs                  shared lib for tests
│   ├── src/server/mod.rs           Axum router wiring
│   ├── src/api/                    HTTP route handlers (see below)
│   ├── src/api/middleware/auth.rs  AuthenticatedKey, RateLimit, API-key auth, SBT-scope resolver
│   ├── src/state.rs                AppState (DB pool, key/trust state, proofs_dir, rate limiters)
│   ├── src/bootstrap.rs            first-launch: keys, authority SBT, system user
│   ├── src/integrity/              file-level integrity helpers
│   ├── src/zk/                     receipt verification, BLAKE3 snapshot tree, redaction
│   │   ├── canonicalization.rs     fixed-image RISC Zero receipt verification
│   │   └── snapshot.rs             depth-32 BLAKE3 ledger snapshot (ADR-0048 step 4, ADR-0050)
│   ├── src/federation/             Tor hidden service + peer gossip (feature = "federation")
│   └── src/anchoring/              RFC 3161 + OpenTimestamps clients (Rekor client disabled)
├── crates/olympus-crypto/          shared crypto utilities (no PyO3)
├── crates/olympus-manifest/        dataset manifests (ADR-0027) + content-addressed commitments (RFC-0000 draft)
├── clients/cli/                    standalone `olympus` dataset-manifest CLI
├── clients/python/                 verify-only Python SDK (`olympus-manifest`)
├── vendor/pg-embed-local/                 pg_embed fork with workspace-local patches
├── migrations/                     sqlx migrations (0001 … 0083)
├── proofs/
│   └── zkvm/                       pinned RISC Zero canonicalization guest + build script
└── verifiers/
    ├── rust/                       offline Rust verifier
    ├── javascript/                 offline JS verifier
    └── test_vectors/vectors.json   cross-impl conformance vectors
```

## HTTP API surface

All routes mount on the embedded Axum server. Authentication is via
`X-API-Key` or `Authorization: Bearer`; rate limiting is per-IP via
`governor`.

| Path | Purpose | Required scope |
|---|---|---|
| `/health` | liveness | (none) |
| `/ingest` | append a record (commit) | `ingest` or `commit` |
| `/ingest/records` | list ingest history | `read` / `verify` / `admin` |
| `/ingest/files` | multipart file commit | `ingest` or `commit` |
| `/ledger/*` | Merkle/SMT inclusion + non-inclusion proofs | `read` / `verify` / `admin` |
| `/redaction/*` | redaction proofs + links | scope-gated per endpoint |
| `/zk/verify` | `canonicalization_receipt_inclusion`: fixed-image RISC Zero receipt plus signed BLAKE3 SMT membership; retired Groth16 identifiers answer `410` | `verify` / `read` / `admin` |
| `/zk/prove` | optional local RISC Zero canonicalization proving; retired Groth16 identifiers answer `410` | `prove` / `admin` |
| `/credentials` (POST) | issue SBT | `admin` + signed admin envelope (ADR-0036) |
| `/credentials` (GET) | list SBTs | `read` / `verify` / `admin` |
| `/credentials/{id}` (GET) | one SBT with signatures | `read` / `verify` / `admin` |
| `/credentials/{id}/revoke` | revoke SBT | `admin` + signed admin envelope (ADR-0036) |
| `/credentials/{id}/verify` | server-side re-verify | `verify` / `read` / `admin` |
| `/admin/users/*` | mint keys / edit scopes / promote roles | `admin` |
| `/admin/users` (GET) | list users | `admin` |
| `/key/admin/generate` | mint an admin key | `x-admin-key` header (`OLYMPUS_ADMIN_KEY`) |
| `/key/admin/reload-keys` | hot-reload signing keys | `x-admin-key` header |
| `/anchors` | RFC 3161 / OTS receipts, plus any older Rekor receipts | `read` / `verify` / `admin` |
| `/anchors/{id}` | one anchor receipt (JSON metadata) | `read` / `verify` / `admin` |
| `/anchors/{id}/receipt` | raw receipt bytes (verifier-friendly Content-Type) | `read` / `verify` / `admin` |
| `/anchors/calendars/reachability` | whether this node can reach its configured OTS calendars (submits nothing) | `admin` role + scope, or `x-admin-key` |
| `/auth/*` | self-service auth (login / whoami / recovery) | varies |
| `/public/stats`, `/v1/public/stats` | counters for the frontend home page | (none) |

The revocation producer commits the credential update, its revocation record,
and its signed epoch together. Pin publication follows the database commit.
If publishing fails, retry the same revoke after fixing the pin directory;
the retry reconciles the already-committed epoch without signing again.
Use an operator-owned pin directory that other users cannot modify.
Bootstrap attempts legacy import separately from fresh revocations. Check
the service log for a named import refusal, restore independently verifiable
evidence as needed, and retry bootstrap before relying on epoch evidence.

## Authentication and scopes

Two-tier auth, all in [`src-tauri/src/api/middleware/auth.rs`](../src-tauri/src/api/middleware/auth.rs):

1. **API key lookup.** `BLAKE3(raw_key)` → `api_keys.key_hash` →
   row with `revoked_at IS NULL` and `expires_at IS NULL OR > NOW()`.
2. **Effective-scope resolution** (v0.9.1, PR #949). The effective
   scope set is the **union** of:
   - the legacy `api_keys.scopes` column (fallback for system-bootstrap
     and any pre-#945 row), plus
   - scopes derived from active SBTs the holder owns. Only a key minted
     as an SBT holder (the bootstrap system key and admin-minted keys,
     `api_keys.sbt_holder`) reads its account's credentials, joined via
     `holder_key = "user:{user_id}"` (migration `0078`).

Mapping `credential_type → scopes` is hardcoded in
`scopes_for_credential_type` and **fail-closed**: unknown types grant
nothing.

| `credential_type` | Scopes granted |
|---|---|
| `authority_sbt` | `admin, prove, ingest, commit, write, read, verify` |
| `press_credential` | `read, verify, ingest, commit` |
| `foia_requester` | `read, verify, ingest` |
| `court_observer` | `read, verify` |
| `verifier_only` | `read, verify` |
| _anything else_ | _(none)_ |

To make the mapping runtime-configurable, promote it to `AppState` and
load from a signed manifest — but the current shape treats it as
federation security policy, not config.

## API keys (epoch 2)

API keys are independent secret material, not derived from any signing
key. Epoch 1 keys were derived from a Baby Jubjub private key whose
public key was stored on the row, so a quantum break of that curve would
have recovered the API key; migration `0078` (ADR-0048 step 6) revoked
every epoch 1 key and dropped the `bjj_pubkey_x/y` columns. Epoch 2 keys
come from a fresh 32-byte root via BLAKE3 `derive_key("OLY:APIKEY:V2",
root)` (bootstrap and admin minting) or 32 bytes of OS randomness
(self-service keys); only the BLAKE3 hash is persisted. SBT holders are
named `holder_key = "user:{user_id}"`, and only keys minted as SBT
holders (`api_keys.sbt_holder`) resolve scopes from `key_credentials`.

## SBTs (Soulbound Tokens)

Olympus issues its own SBTs natively — no EVM mirror, no chain. Every
row in `key_credentials` is signed with SLH-DSA-SHA2-256s (ADR-0048
step 3) over a BLAKE3 commitment of its fields, at issue time and again
at revocation time; Baby Jubjub signs no credential. Verifiers re-check
offline using the issuer's SLH-DSA public key resolved from their own
trust pins (`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`), never from the row —
no callback to the node. See [`docs/guides/sbt-deployment.md`](guides/sbt-deployment.md) for the
verification protocol and [`src-tauri/src/api/credentials/`](../src-tauri/src/api/credentials/)
for the implementation.

## ZK proof pipeline

No proof Olympus serves or checks is a Groth16 proof. ADR-0045 retired the
Circom/Groth16 stack in steps: `federation_quorum` (an explicit signature set
attests quorums), `non_existence` (anchored absence is
`GET /monitor/proof/blake3/absence`), `document_existence` (record existence is
the record's depth-32 BLAKE3 snapshot path under a signed checkpoint, from
`GET /monitor/proof/{content_hash}`; ADR-0048 step 4 replaced the Poseidon tree),
and the `unified_*` canonicalization circuits. Step 6 deleted the prover,
verifier, key loaders, witness builders and ceremony-manifest checks from the
desktop crate, and step 7 deleted the Circom sources, ceremony keys, setup
scripts and the database columns that held proofs. `/zk/prove` and `/zk/verify` answer every retired identifier
`410 Gone` with a pointer to its replacement.

Anchored absence uses the shard's latest format-3 checkpoint, whose SLH-DSA
signature covers the shard's BLAKE3 SMT root (`OLY:SMT:ROOT:V2`): the server
verifies that signature under a pinned (or its own) checkpoint key, never
falling back to an older root, and checks that the non-existence proof folds
to the signed SMT root. The endpoint requires
`read`, `verify`, or `admin` scope and is excluded from the Tor public router
because its present/absent response would expose an existence oracle.

The one live `/zk/verify` statement is `canonicalization_receipt_inclusion`
(ADR-0045 step 5). A RISC Zero receipt from the fixed guest image runs the
shared Rust JCS/NFC/decimal canonicalizer over private source bytes and commits
a journal holding a source commitment, the canonical length and the canonical
digest. The verifier authenticates the receipt, matches the caller's source
commitment, verifies a stored format-3 checkpoint's SLH-DSA signature, which
covers the shard's SMT root, under a pinned (or its own) checkpoint key, folds
the BLAKE3 SMT membership proof to that root,
and requires the leaf's `value_hash` to equal the canonical digest. That holds
because `/ingest/files` commits the canonical form of declared JSON.

A verdict names what it covers instead of answering a bare `valid: true`.
Whenever the receipt verifies, the response carries `binding`: the `imageId`
the receipt verified under (computed from the committed guest ELF and checked
against the committed image ID), the receipt-authenticated `journal` (its
`OLYCAN02` encoding, the SHA-256 journal `digest` the receipt claim commits to,
and the decoded lengths, source commitment, canonical digest and content hash),
and the `shardId` and `blake3SmtRoot` the membership step used. A
`valid: false` verdict keeps the binding, and `detail` names the step that
failed.

The `redaction_validity` circuit was removed earlier (ADR-0030): redaction
is a signed Merkle fold, not a SNARK. Current V5 bundles carry an
SLH-DSA-SHA2-256s signature over a variable-depth BLAKE3 fold of
per-segment hiding leaves (ADR-0048 steps 5 and 7). The Ed25519-signed V4
bundle is retired, and no verifier accepts it.

RISC Zero receipt verification is cross-platform and remains available in the
native Windows desktop. Local receipt generation is compiled only with the
`zkvm-prover` feature on a supported Linux target; Windows operators can run
that prover explicitly under WSL2. Unsupported builds return an explicit
service-unavailable error and never substitute a fake receipt, an unproved host
claim, or an implicit remote prover.

## Anchoring

External anchoring binds a signed checkpoint to time through independent
third-party services. It is optional, and each backend needs its own
configuration:

- **RFC 3161** TSA (`src-tauri/src/anchoring/rfc3161.rs`) — receipts
  stored verbatim for `openssl ts -verify`.
- **OpenTimestamps** (`src-tauri/src/anchoring/ots.rs`) — calendar
  receipts upgradeable to Bitcoin block headers; verifiable with
  `ots verify`.

**Sigstore Rekor is disabled.** No dedicated Rekor signing key exists and no other
key is borrowed for it, so `OLYMPUS_ANCHOR_REKOR_URL` only logs a warning.
Receipts from older builds stay stored and can be checked with `rekor-cli`.

The anchored payload is the **domain-separated** BLAKE3 digest
`OLY:CHECKPOINT_ANCHOR:V3 || pq_message || lp(signature)`, not the raw
snapshot root. `pq_message` is the `OLY:CHECKPOINT:PQ:V1` message the
checkpoint's one SLH-DSA signature covers: the signer's key ID and three
digests binding shard, snapshot root, tree size and timestamp
(`OLY:SNAP:ROOT:V3`), the append transition from `prior_root`
(`OLY:SNAPSHOT:PERSIST:V2`) and the shard's SMT root (`OLY:SMT:ROOT:V2`). So
shard, height, timestamp and the signature itself cannot be relabeled after
anchoring (`olympus_crypto::checkpoint_v6`).
See [`docs/reference/court-evidence.md`](reference/court-evidence.md) for the expert-witness
verification protocol.

## Federation (optional feature)

Built with `cargo tauri build --features federation`. Adds:

- Tor hidden service (`arti-client 0.49`) for inbound peer traffic
- Outbound `.onion` HTTP via the same Arti runtime
- Peer node management (add/remove/trust transitions)
- Wire v5 checkpoint gossip: a peer's format-3 checkpoint is stored only if
  it verifies under the SLH-DSA key pinned for that peer at registration
- Checkpoint co-signatures (`OLY:CHECKPOINT:QUORUM:V3`) and persistence
  challenges (`OLY:PERSISTENCE:CHALLENGE:V2`), both by the checkpoint key
- Equivocation detection keyed on the signer's key ID, with auto-blocking

See [`src-tauri/src/federation/`](../src-tauri/src/federation/) for the
implementation.

## Database

Embedded PostgreSQL via `pg_embed`. Schema is in `migrations/`, applied
on startup by `sqlx::migrate!` in both the `init_embedded` and
`connect_external` paths. Migrations through 0052 include scoped checkpoint
identity plus durable anchor-submission and OTS-upgrade retry state.

Key tables:

| Table | Source migration |
|---|---|
| `anchor_submission_claims` | 0052 (leased idempotency + bounded retry state) |
| `api_keys` | 0010 (+ 0020 revoke/expire, 0028 bjj_pubkey_x/y) |
| `users`, `account_signing_keys` | 0010, 0015 |
| `key_credentials` | 0001 (+ 0002 revocation_commit_id, 0015 burn_authorization, 0027 SBT signatures) |
| `credential_consents`, `credential_ledger_events` | 0015 |
| `merkle_nodes`, `ledger_records` | 0001, 0019 |
| `peer_nodes`, `peer_checkpoints` | 0024, 0025 |
| `anchor_receipts` | 0026 |

Set `DATABASE_URL` to bypass `pg_embed` and use an external PostgreSQL runtime
role. Production also requires a distinct `OLYMPUS_DATABASE_MIGRATION_URL` role
on the same database and a neutral `NOLOGIN` database owner. The exclusive form
of a database-scoped lifecycle lock covers runtime `CONNECT` revocation,
quiescence, pre/post hardening, migrations, closed-catalog verification, exact
grant provisioning, and runtime `CONNECT` restoration. A migration-session
shared hold bridges exclusive release to the first runtime connection without
an unlocked gap. Every physical runtime connection then holds the shared form
for its lifetime and is attested on every checkout for the lock, identity,
owner/membership, database/schema/object/default ACLs, off-path access, and the
[release semantic and DML manifest](reference/external-postgresql-roles.md). SQLx/libpq
`PG*` environment shaping and URL session/target overrides are forbidden.

## Critical invariants

These are non-negotiable correctness properties. Breaking any of them
invalidates historical proofs.

- **Leaf hashes** use the ADR-0005 structured binary prefix:
  `u8(0x01) || "OLY" || u8(0x01)=LEAF || u8(0x01)=V1 || lp(shard_id)`,
  followed by a `0x05` count-framed body
  `lp(key) || value_hash || lp(parser_id) || lp(canonical_parser_version) || lp(model_hash)`.
  The old `OLY:LEAF:V1` marker remains pinned only as a legacy reference
  constant; it is not the live leaf preimage.
- **Node / empty-leaf / signing domains** stay versioned and disjoint:
  `OLY:NODE:V1`, `OLY:EMPTY-LEAF:V1`, `OLY:SBT:PQ:ISSUE:V2`,
  `OLY:SBT:PQ:REVOKE:V2`, `OLY:SBT:QUORUM:V3`,
  `OLY:CHECKPOINT:PQ:V1`, `OLY:CHECKPOINT:PQ:KEY:V1`, `OLY:SNAP:LEAF:V1`,
  `OLY:SNAP:NODE:V1`, `OLY:SNAP:ROOT:V3`, `OLY:SNAPSHOT:PERSIST:V2`,
  `OLY:SMT:ROOT:V2`, `OLY:CHECKPOINT_ANCHOR:V3`,
  `OLY:CHECKPOINT:QUORUM:V3`, `OLY:PERSISTENCE:CHALLENGE:V2`, and
  `OLY:APIKEY:V2`.
- **Persistent Ed25519 ingest-signing key** — ephemeral keys make
  historical signed roots unverifiable.
- **Persistent SLH-DSA checkpoint, credential and redaction keys** —
  same property. There is no Baby Jubjub authority key (migration
  `0082`); in development and test the credential and redaction keys
  derive from the persisted `node_dev_seed`. The checkpoint signing key is
  provisioned as a separate file and must be backed up separately from the
  database. A database-only restore may need a separately configured trusted
  public-key pin to verify old checkpoints. `OLYMPUS_BJJ_AUTHORITY_KEY`
  is ignored with a warning.
- **Canonical JSON**: JCS / RFC 8785 structure, raw UTF-8 strings, plus two
  deliberate divergences that make it non-interoperable with a stock JCS
  library: NFC normalization of keys and string values, and exact-decimal
  numbers instead of RFC 8785's ECMAScript double serialization.
  `crates/olympus-crypto/src/canonical.rs` is authoritative.
- **SBT scope mapping is hardcoded** — `scopes_for_credential_type` in
  `auth.rs`. Treat as security policy; do not move to runtime config
  without a signed-manifest design.

## What is live at v0.10

The app is self-contained — no external services are required to run a base node.

- Tauri 2 desktop shell with React frontend
- Axum HTTP server (ingest, ledger, redaction, admin, auth, federation, ZK, anchoring routes)
- Embedded PostgreSQL via pg_embed + sqlx migrations. External deployments use
  a neutral database owner plus a locked `OLYMPUS_DATABASE_MIGRATION_URL`
  maintenance lifecycle that revokes runtime login, proves quiescence, hardens
  ACLs, verifies the closed semantic catalog, and restores the least-privileged
  `DATABASE_URL` runtime only after attestation; identity, owner/membership,
  path, ACL, grant-option, off-path, and catalog checks repeat on every pool
  checkout. See [`external-postgresql-roles.md`](reference/external-postgresql-roles.md).
- BLAKE3 CD-HS-ST sparse Merkle tree
- Ed25519 where it remains load-bearing: signed admin requests, dataset
  headers, the persistent ingest key, signature envelopes, Tor identity
  and RFC 3161 CMS recognition (not checkpoint evidence; ML-DSA is not
  implemented, so Olympus is not PQ-only)
- SLH-DSA-SHA2-256s checkpoints over a depth-32 BLAKE3 snapshot tree (ADR-0048
  step 4); no Groth16 prover or verifier (ADR-0045)
- `/zk/prove` and `/zk/verify` HTTP endpoints for RISC Zero canonicalization
  receipts bound to a signed BLAKE3 SMT root (scope-gated via API key)
- Federation feature (`--features federation`): Tor hidden service, peer trust
  management, wire-v7 checkpoint gossip, SLH-DSA checkpoint co-signing,
  equivocation detection
- External anchoring (RFC 3161 / OpenTimestamps), when configured: checkpoints
  can be timestamped by a TSA and committed to Bitcoin via OTS — giving outside parties
  verification paths that do not require trusting the Olympus federation. See
  [`court-evidence.md`](reference/court-evidence.md).

No trusted setup remains: the Groth16 ceremony and its circuits were retired
and deleted (ADR-0045).

## Key developer entrypoints

| What | Where |
|------|-------|
| Tauri entry point | `src-tauri/src/main.rs` |
| Axum server / router | `src-tauri/src/server/mod.rs` |
| Snapshot/redaction/receipt helpers (BLAKE3 snapshot tree, redaction, canonicalization receipts) | `src-tauri/src/zk/` |
| Shared crypto crate | `crates/olympus-crypto/` |
| Frontend API client | `app/public-ui/src/lib/api/` |
| sqlx migrations | `migrations/` |
| RISC Zero canonicalization guest | `proofs/zkvm/` |
| Verifiers | `verifiers/` |

## Where to look next

- [`CHANGELOG.md`](../CHANGELOG.md) — what shipped when
- [`docs/guides/development.md`](guides/development.md) — common workflows
- [`docs/guides/quickstart.md`](guides/quickstart.md) — install / build from source
- [`docs/reference/court-evidence.md`](reference/court-evidence.md) — anchoring verification protocol
- [`docs/guides/sbt-deployment.md`](guides/sbt-deployment.md) — SBT issuance + offline verification
- [`docs/threat-model.md`](threat-model.md) — adversaries and assurances
- [`docs/audits/2026-07-26-security-audit-report-v6.md`](audits/2026-07-26-security-audit-report-v6.md) — latest security audit (V6; supersedes [V5](audits/archive/SECURITY_AUDIT_REPORT_V5.md))
