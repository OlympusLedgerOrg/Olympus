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
├── pg_embed       — embedded PostgreSQL                   (pg-embed-local/)
├── sqlx           — migrations + queries                  (migrations/)
└── ZK runtime     — arkworks 0.6 + ark-circom (in-process Groth16)
                     RISC Zero receipt verification for canonicalization
                     vendored light-poseidon 0.4 (arkworks 0.6 bump)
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
             Ed25519, Poseidon, SMT, canonicalization, embedded PostgreSQL,
             all DB operations, SBT issue/verify/revoke, anchoring
             (RFC 3161 / Sigstore Rekor / OpenTimestamps), federation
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

Two commitment layers sit **above** the ledger. Neither changes a ledger hash, a
migration, or a ceremony artifact.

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

The [dataset-provenance overview](dataset-provenance.md) is the canonical summary;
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
|  - ZK proof generation (Baby Jubjub + Groth16)   |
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
| Ed25519 (ed25519-dalek) | Shard header signing, checkpoint roots |
| Baby Jubjub + Poseidon (BN254) | ZK circuit commitments and EdDSA signatures |
| Groth16 (native Rust / arkworks 0.6) | ZK proofs: `document_existence`, `unified_section_commitment_inclusion_root` |
| RISC Zero 3.1.0 | Fixed-image canonicalization receipt composed with Groth16 as `unified_canonicalization_inclusion_root` |
| Tor (arti-client 0.49) | Federation hidden services + peer checkpoint gossip (optional `federation` feature) |
| RFC 3161 | Accredited TSA receipts on every checkpoint (`anchoring/rfc3161.rs`) |
| Sigstore Rekor | Append-only public transparency log entry per checkpoint (`anchoring/rekor.rs`) |
| OpenTimestamps + Bitcoin | Bitcoin-anchored receipts upgradeable from pending → full block-header path (`anchoring/ots.rs`) |

## Repository layout

```text
.
├── app/public-ui/                  React + TS + Vite frontend
├── src-tauri/                      Tauri 2 desktop binary (entry point of the app)
│   ├── src/main.rs                 Tauri entry: module wiring + main() orchestration
│   ├── src/startup/                proofs_dir resolution, placeholder gate, ceremony manifests, bring-up
│   ├── src/lib.rs                  shared lib for tests
│   ├── src/server/mod.rs           Axum router wiring
│   ├── src/api/                    HTTP route handlers (see below)
│   ├── src/api/middleware/auth.rs  AuthenticatedKey, RateLimit, BJJ-derived API keys, SBT-scope resolver
│   ├── src/state.rs                AppState (DB pool, BJJ keys, proofs_dir, rate limiters)
│   ├── src/bootstrap.rs            first-launch: keys, authority SBT, system user
│   ├── src/merkle.rs               BLAKE3 + Poseidon Merkle tree
│   ├── src/integrity/              file-level integrity helpers
│   ├── src/zk/                     in-process proof composition + verification
│   │   ├── canonicalization.rs     fixed-image RISC Zero receipt verification
│   │   ├── prove.rs                /zk/prove backend
│   │   ├── verify.rs               /zk/verify backend with embedded vkeys (include_str!)
│   │   ├── zkey.rs                 arkworks .ark.zkey loader
│   │   ├── vkey.rs                 snarkjs vkey JSON parser
│   │   └── witness/                circuit-specific witness builders
│   ├── src/federation/             Tor hidden service + peer gossip (feature = "federation")
│   ├── src/anchoring/              RFC 3161 + Rekor + OpenTimestamps clients
│   └── src/bin/export_ark_zkey.rs  one-shot CLI: snarkjs .zkey → arkworks .ark.zkey
├── crates/olympus-crypto/          shared crypto utilities (no PyO3)
├── crates/olympus-manifest/        dataset manifests (ADR-0027) + content-addressed commitments (RFC-0000 draft)
├── crates/light-poseidon/          vendored upstream + arkworks 0.6 bump
├── clients/cli/                    standalone `olympus` dataset-manifest CLI
├── clients/python/                 verify-only Python SDK (`olympus-manifest`)
├── pg-embed-local/                 pg_embed fork with workspace-local patches
├── migrations/                     sqlx migrations (0001 … 0052)
├── proofs/                         Circom circuits + setup pipeline
│   ├── circuits/*.circom           document_existence,
│   │                               unified_canonicalization_inclusion_root_sign
│   ├── setup_circuits.sh           dev / single-contributor setup
│   ├── phase2_ceremony.sh          multi-contributor v1.0 ceremony orchestration
│   ├── zkvm/                       pinned canonicalization guest + build script
│   └── keys/                       runtime artifacts (.wasm, .r1cs, .ark.zkey, vkeys)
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
| `/zk/verify` | in-process Groth16 verification, plus fixed-image RISC Zero receipt composition for canonicalization claims | `verify` / `read` / `admin` |
| `/zk/prove` | in-process Groth16 proving; optional local RISC Zero canonicalization proving | `prove` / `admin` |
| `/credentials` (POST) | issue SBT | `admin` |
| `/credentials` (GET) | list SBTs | `read` / `verify` / `admin` |
| `/credentials/{id}` (GET) | one SBT with signatures | `read` / `verify` / `admin` |
| `/credentials/{id}/revoke` | revoke SBT | `admin` |
| `/credentials/{id}/verify` | server-side re-verify | `verify` / `read` / `admin` |
| `/admin/users/*` | mint keys / edit scopes / promote roles | `admin` |
| `/admin/users` (GET) | list users | `admin` |
| `/key/admin/generate` | mint an admin key | `x-admin-key` header (`OLYMPUS_ADMIN_KEY`) |
| `/key/admin/reload-keys` | hot-reload signing keys | `x-admin-key` header |
| `/anchors` | RFC 3161 / Rekor / OTS receipts | `read` / `verify` / `admin` |
| `/anchors/{id}` | one anchor receipt (JSON metadata) | `read` / `verify` / `admin` |
| `/anchors/{id}/receipt` | raw receipt bytes (verifier-friendly Content-Type) | `read` / `verify` / `admin` |
| `/auth/*` | self-service auth (login / whoami / recovery) | varies |
| `/public/stats`, `/v1/public/stats` | counters for the frontend home page | (none) |

## Authentication and scopes

Two-tier auth, all in [`src-tauri/src/api/middleware/auth.rs`](../src-tauri/src/api/middleware/auth.rs):

1. **API key lookup.** `BLAKE3(raw_key)` → `api_keys.key_hash` →
   row with `revoked_at IS NULL` and `expires_at IS NULL OR > NOW()`.
2. **Effective-scope resolution** (v0.9.1, PR #949). The effective
   scope set is the **union** of:
   - the legacy `api_keys.scopes` column (fallback for system-bootstrap
     and any pre-#945 row), plus
   - scopes derived from active SBTs the holder owns, joined via
     `holder_key = "bjj:{x}:{y}"` against the new
     `api_keys.bjj_pubkey_x/y` columns from PR #945.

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

## The unified-key story

Before v0.9.0 there were two parallel secrets per identity: an opaque
API key (hash persisted) and a Baby Jubjub private key (only the pubkey
persisted). In v0.9.0 they were unified:

```text
api_key = "oly_" || hex(BLAKE3("OLY:APIKEY:V1" || bjj_priv))
```

Holders manage one secret (the BJJ private key). The API key is a
one-way derivation, so leaking the API key cannot reveal the BJJ key.
Holders who keep the BJJ key can re-derive the API key losslessly.

Migration `0028_api_keys_bjj_pubkey.sql` adds `bjj_pubkey_x/y` to
`api_keys` so the server can pivot from an authenticated API key to the
holder's BJJ identity — which is the join key into `key_credentials`
for SBT-scope resolution.

## SBTs (Soulbound Tokens)

Olympus issues its own SBTs natively — no EVM mirror, no chain. Every
row in `key_credentials` is BJJ-EdDSA-signed by the federation authority
key at issue time, and again at revocation time. Verifiers re-check
offline using just the federation's BJJ public key — no callback to the
node. See [`docs/sbt-deployment.md`](sbt-deployment.md) for the
verification protocol and [`src-tauri/src/api/credentials/`](../src-tauri/src/api/credentials/)
for the implementation.

## ZK proof pipeline

Two Circom circuits compile to Groth16 over BN254. ADR-0045 removed
`federation_quorum` (the explicit BJJ signature set attests quorums) and
`non_existence` (anchored absence is `GET /monitor/proof/blake3/absence`;
`/zk/prove` and `/zk/verify` answer the old identifier `410 Gone`):

| Circuit | Purpose |
|---|---|
| `document_existence` | proves a document hash is in the Merkle root |
| `unified_canonicalization_inclusion_root_sign` | historical artifact stem for structured section commitment + Merkle inclusion + ledger-root SMT inclusion; it proves neither canonicalization nor signatures |

Anchored absence uses the shard's signed `SmtRootAttestation`: the server
verifies its signature under a trusted `CheckpointAuthority` key and checks
that the non-existence proof folds to that root. The endpoint requires
`read`, `verify`, or `admin` scope and is excluded from the Tor public router
because its present/absent response would expose an existence oracle.

The public `unified_canonicalization_inclusion_root` protocol composes a RISC
Zero receipt with the last circuit. The fixed guest image executes the exact
shared Rust JCS/NFC/decimal canonicalizer over private source bytes and commits a
one-section journal containing a source commitment, canonical length, and
canonical digest. After authenticating that receipt, the verifier derives the
existing eight-slot section witness and requires its commitment to equal the
Groth16 public `canonicalHash`. The historical
`unified_canonicalization_inclusion_root_sign` public identifier remains retired;
the same string survives only as the legacy circuit/artifact stem.

The `redaction_validity` circuit was removed (ADR-0030): redaction now uses a
signed Merkle fold (Ed25519 signature over a variable-depth Poseidon root of the
per-segment hiding leaves), not a SNARK. The remaining circuits are compiled by
`setup_circuits.sh` and wired for both `/zk/prove` and `/zk/verify`. The unified
circuit's verification key is produced by the trusted setup and is gitignored
until then, so verifying its proofs requires a real ceremony run for that circuit.

This composition does not modify the executable Circom constraints, R1CS,
public signals, proving key, verification key, or signed ceremony manifest, so
it requires no Groth16 ceremony. The repository's atomic ceremony rule still
applies to any future executable circuit or artifact change.

At runtime the server loads the arkworks-serialized `.ark.zkey` once
into a `OnceLock`-backed verifier and proves/verifies in-process — no
Node.js, no snarkjs subprocess, no shelling out. The `_final.zkey`
exported by snarkjs is converted to `.ark.zkey` via
[`src-tauri/src/bin/export_ark_zkey.rs`](../src-tauri/src/bin/export_ark_zkey.rs)
as part of the setup pipeline.

RISC Zero receipt verification is cross-platform and remains available in the
native Windows desktop. Local receipt generation is compiled only with the
`zkvm-prover` feature on a supported Linux target; Windows operators can run
that prover explicitly under WSL2. Unsupported builds return an explicit
service-unavailable error and never substitute a fake receipt, an unproved host
claim, or an implicit remote prover.

## Anchoring

External anchoring to three independent third-party services binds a
signed checkpoint to time, evidence-grade:

- **RFC 3161** TSA (`src-tauri/src/anchoring/rfc3161.rs`) — receipts
  stored verbatim for `openssl ts -verify`.
- **Sigstore Rekor** (`src-tauri/src/anchoring/rekor.rs`) — signed
  `hashedrekord/v0.0.1` entries; verifiable with `rekor-cli`.
- **OpenTimestamps** (`src-tauri/src/anchoring/ots.rs`) — calendar
  receipts upgradeable to Bitcoin block headers; verifiable with
  `ots verify`.

The anchored payload is the **domain-separated, shard-scoped v2** BLAKE3
digest (`OLY:CHECKPOINT_ANCHOR:V2 || version || lp(scope) || lp(shard_id) ||
lp(ledger_root) || tree_size || timestamp || lp(authority) ||
lp(sig_r8x_dec) || lp(sig_r8y_dec) || lp(sig_s_dec)`),
not the raw `ledger_root`. The BJJ signature covers the corresponding
`OLY:CHECKPOINT:STATEMENT:V2` tuple, so scope, shard, height, and timestamp
cannot be relabeled after signing.
See [`docs/court-evidence.md`](court-evidence.md) for the expert-witness
verification protocol.

## Federation (optional feature)

Built with `cargo tauri build --features federation`. Adds:

- Tor hidden service (`arti-client 0.49`) for inbound peer traffic
- Outbound `.onion` HTTP via the same Arti runtime
- Peer node management (add/remove/trust transitions)
- BJJ-signed checkpoint gossip
- Equivocation detection with an in-memory seen-set + auto-blocking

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
[release semantic and DML manifest](external-postgresql-roles.md). SQLx/libpq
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
  `OLY:NODE:V1`, `OLY:EMPTY-LEAF:V1`, `OLY:SBT:OPEN:V1`,
  `OLY:SBT:COMMIT:V1`, `OLY:SBT:REVOKE:V1`, `OLY:SBT:QUORUM:V2`,
  `OLY:CHECKPOINT:QUORUM:V2`, `OLY:CHECKPOINT:STATEMENT:V2`,
  `OLY:CHECKPOINT_ANCHOR:V2`,
  `OLY:APIKEY:V1`, and `OLY:SNAPSHOT:PERSIST:V1`.
- **Persistent Ed25519 ingest-signing key** — ephemeral keys make
  historical signed roots unverifiable.
- **Persistent Baby Jubjub authority key** — same property, and
  required for SBT signing + unified-API-key derivation.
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
  checkout. See [`external-postgresql-roles.md`](external-postgresql-roles.md).
- BLAKE3 CD-HS-ST sparse Merkle tree
- Ed25519 root signing (persistent authority key)
- Native Rust Groth16 prover + verifier (arkworks 0.6, Baby Jubjub + Poseidon BN254)
- `/zk/prove` and `/zk/verify` HTTP endpoints (scope-gated via API key)
- Federation feature (`--features federation`): Tor hidden service, peer trust
  management, checkpoint gossip, equivocation detection
- External anchoring (RFC 3161 / Sigstore Rekor / OpenTimestamps): every
  checkpoint can be co-signed by an accredited TSA, registered in a public
  transparency log, and committed to Bitcoin via OTS — giving outside parties
  verification paths that do not require trusting the Olympus federation. See
  [`court-evidence.md`](court-evidence.md).

**Remaining external dependency (one-time):** the Groth16 trusted setup. Under
`OLYMPUS_ENV=production` the binary refuses to start if any circuit artifact is
still a build-time placeholder. See
[`quickstart.md`](quickstart.md#one-time-zk-setup-for-real-proofs-or-production-bundles).

## Key developer entrypoints

| What | Where |
|------|-------|
| Tauri entry point | `src-tauri/src/main.rs` |
| Axum server / router | `src-tauri/src/server/mod.rs` |
| ZK proof generation | `src-tauri/src/zk/` |
| Shared crypto crate | `crates/olympus-crypto/` |
| Frontend API client | `app/public-ui/src/lib/api/` |
| sqlx migrations | `migrations/` |
| ZK circuits | `proofs/circuits/` |
| Verifiers | `verifiers/` |

## Where to look next

- [`CHANGELOG.md`](../CHANGELOG.md) — what shipped when
- [`docs/development.md`](development.md) — common workflows
- [`docs/quickstart.md`](quickstart.md) — install / build from source
- [`docs/court-evidence.md`](court-evidence.md) — anchoring verification protocol
- [`docs/sbt-deployment.md`](sbt-deployment.md) — SBT issuance + offline verification
- [`docs/threat-model.md`](threat-model.md) — adversaries and assurances
- [`docs/audits/2026-07-26-security-audit-report-v6.md`](audits/2026-07-26-security-audit-report-v6.md) — latest security audit (V6; supersedes [V5](audits/archive/SECURITY_AUDIT_REPORT_V5.md))
