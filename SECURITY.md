# Security Policy

Olympus is a civic integrity primitive: it stores cryptographic proofs for
government documents. We treat security reports with the same urgency as any
production outage. Thank you for helping keep the audit trail trustworthy.

---

## Supported Versions

Only the current `main` branch receives security patches.

| Version / Branch | Supported          |
| ---------------- | ------------------ |
| `main` (0.x)     | :white_check_mark: |
| Older tags       | :x:                |

---

## Responsible Disclosure Policy

We follow a **coordinated disclosure** model:

1. **Report privately** — Do **not** open a public GitHub issue for security
   vulnerabilities. Instead, use the GitHub **"Report a vulnerability"** button
   in the Security tab of this repository (GitHub Private Security Advisory).

2. **Include in your report:**
   - A short description of the class of vulnerability (e.g. hash-length
     extension, chain-linkage bypass, SMT root forgery).
   - Steps to reproduce or a proof-of-concept (even a sketch is helpful).
   - The affected component(s): `crates/olympus-crypto/`, `src-tauri/` (Axum API, SMT, ZK, anchoring), `proofs/`, or `verifiers/`.
   - Your estimate of severity (CVSS score appreciated but not required).

3. **Expected response timeline:**

   | Stage                        | Target SLA                                       |
   | ---------------------------- | ------------------------------------------------ |
   | Acknowledgment               | ≤ 2 business days                                |
   | Triage / severity assessment | ≤ 5 business days                                |
   | Patch or mitigation plan     | ≤ 30 days for critical; ≤ 90 days for others     |
   | Public disclosure            | Coordinated with reporter; default 90-day window |

4. **What to expect:**
   - We will not pursue legal action against researchers acting in good faith.
   - Credit will be given in the release notes and commit history (with your
     consent).
   - We aim to maintain a public advisory once patched.
   - If we cannot reproduce the issue we will ask for clarification before
     closing.

5. **Scope** — see the [threat model](docs/threat-model.md) and the
   [external audit scope](docs/audits/core-external-audit-scope.md).

### Contact

- **Preferred:** the GitHub Private Security Advisory ("Report a vulnerability"
  button in the Security tab), which is always available.
- **Email:** `olympusledgerorg@gmail.com`. No PGP key is published for it,
  so send sensitive details through the GitHub advisory instead.

---

## External Audits and Coordinated Disclosure

We welcome independent audits of Olympus protocol and implementation layers
(`crates/olympus-crypto/`, `src-tauri/`, `proofs/`, `verifiers/`).

> **There is no bug bounty, and no payment of any kind.** Olympus is an
> unfunded pre-v1 project. It pays no bounties, rewards, fees, or expenses for
> vulnerability reports, and it operates no bounty platform program. Please do
> not submit a report expecting payment, and do not treat anything in this
> repository as an offer of compensation. We would still much rather hear about
> a flaw than not — reports are genuinely welcome on those terms. If funded
> bounties ever become possible, this file will say so and state the terms
> before any claim can be made against them.

- **Audit coordination:** Open a private GitHub Security Advisory first so we
  can share test vectors and scope details safely.
- **What we can offer instead of money:** public credit in the advisory,
  release notes, and commit history under whatever name or handle you choose
  (or no credit, if you would rather stay anonymous); a coordinated disclosure
  timeline you agree to; and the commitment above not to pursue researchers
  acting in good faith.
- **Audit scope baseline:** [`docs/audits/core-external-audit-scope.md`](docs/audits/core-external-audit-scope.md)
  (draft; no auditor engaged)

Post-audit remediations are tracked as regular pull requests so fixes remain
publicly reviewable and reproducible.

For an incident that has already happened (a leaked key, a bad release, a compromised
dependency or GitHub account), follow
[`docs/guides/incident-response.md`](docs/guides/incident-response.md).

---

## Threat Model Summary

The threat model is described in detail in:

- [`docs/threat-model.md`](docs/threat-model.md) — Adversary model, security goals, and threat-to-mitigation mapping

Key properties Olympus aims to protect:

- **Chain integrity** — An attacker who can write to the database cannot
  silently reorder or delete ledger entries.
- **Hash preimage resistance** — BLAKE3 hashes are one-way; committed content
  cannot be reverse-engineered from its hash alone.
- **Merkle inclusion proof soundness** — A presented proof cannot be forged
  for a leaf that was never committed to the tree.
- **Redaction proof binding** — A revealed portion cannot be made to look
  like it came from a different original document.

---

## Security Hardening in CI

| Control                                                           | Where                                                             |
| ----------------------------------------------------------------- | ----------------------------------------------------------------- |
| CodeQL extended query suite (rust, javascript-typescript, python) | `.github/workflows/codeql.yml`                                    |
| Rust dependency audit (cargo-audit)                               | `.github/workflows/ci.yml` — `supply-chain` job                   |
| Rust dependency review baseline (cargo-vet)                       | `.github/workflows/ci.yml` — `supply-chain` job                   |
| Node.js dependency audit (npm audit)                              | `.github/workflows/ci.yml` — `supply-chain` job                   |
| SBOM generation (CycloneDX, Rust + Node)                          | `.github/workflows/ci.yml` — `supply-chain` job                   |
| Release checksums, build provenance, and SBOM attestations        | `.github/workflows/tauri-release.yml`, `scripts/verify-release.*` |
| Dependabot version updates                                        | `.github/dependabot.yml` — cargo, npm, github-actions             |
| Mutation testing / differential fuzzing                           | `.github/workflows/mutation-testing.yml`, `fuzz/`                 |

---

## Observability and Monitoring

Olympus implements structured observability for detecting security and integrity issues:

| Component                        | Purpose                                             | Documentation                                                                                                     |
| -------------------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| OpenTelemetry traces             | End-to-end flow tracing (commit/verify/redact)      | `docs/observability-deployment.md` (planned)                                                                      |
| Prometheus metrics               | Proof latency, ledger height, SMT divergence alerts | `docs/prometheus-alerting.md` (planned)                                                                           |
| SMT root divergence alerting     | Detects tampering or replication bugs               | Federation checkpoint gossip + offline verifiers (`verifiers/`) compare signed roots; dedicated metric is planned |
| Federation checkpoint comparison | Cross-operator root agreement                       | `src-tauri/src/federation/` (feature-gated)                                                                       |

> The Python telemetry module and `tests/chaos/` fault-injection suite from the
> pre-v0.9.0 stack were retired with the FastAPI server. Integrity divergence is
> currently surfaced through signed-root comparison in the offline verifiers and
> federation checkpoint gossip; a first-class Prometheus divergence metric is on
> the observability roadmap above.

---

## Known Limitations (Non-Goals)

The following are **by design** outside the current threat model:

- **Key management** — In-band signing-key rotation, HSM integration, and
  revocation are future work. The currently-possible manual rotation
  procedures (and what each rotation breaks) are documented in
  [docs/guides/key-rotation.md](docs/guides/key-rotation.md).
- **Completeness guarantees** — Olympus cannot force submission of all records.
- **Content confidentiality** — Documents are stored as hashes; access control
  to the raw content is a deployment concern.
- **Single-operator availability** — Multi-node Guardian replication is a planned future enhancement; a single operator deletion of the only copy destroys history.

---

## Deployment Security Requirements

The following operational security practices are **required** for production deployments:

### Signing Key Protection

A production node holds five signing and blinding secrets, each with its own job:

- `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` — the SLH-DSA key that signs checkpoints, which
  cover each shard's roots. Whoever holds it can sign a false history. Without it
  the node signs no checkpoints.
- `OLYMPUS_CREDENTIAL_PQ_KEY_FILE` — the SLH-DSA key that issues and revokes
  credentials, which grant API scopes.
- `OLYMPUS_REDACTION_PQ_KEY_FILE` — the SLH-DSA key that signs redaction bundles.
- `OLYMPUS_INGEST_SIGNING_KEY` — the Ed25519 ingest key. It signs neither
  checkpoints nor current (V5) redaction bundles.
- `OLYMPUS_REDACTION_BLIND_SECRET` — the blinding secret that keeps redacted
  content hidden.

The three `*_KEY_FILE` variables name a file; the other two hold the secret
itself. When no checkpoint key file is configured, desktop first-operator setup
creates one at `<app-data>/keys/checkpoint-pq.key`. Generate SLH-DSA keys with
`olympus-pq-keygen`, a separate key for each role, as described in
[docs/guides/key-rotation.md](docs/guides/key-rotation.md#post-quantum-signing-keys-checkpoint-credential-and-redaction).

**These secrets must be protected with the following controls:**

1. **Never commit to source control** — Use secret managers (HashiCorp Vault, AWS
   Secrets Manager, Azure Key Vault, or GCP Secret Manager). Keep key files
   readable by their owner only; Olympus refuses to load an SLH-DSA key file that
   other users can access.
2. **Persist, then rotate carefully** — Keep an access-controlled backup of every
   secret above, separate from the database backup. Olympus never writes
   `OLYMPUS_INGEST_SIGNING_KEY` to disk or database, so your copy is the only
   durable one. A lost signing key cannot sign anything new, so a successor has to
   be generated and pinned. Rotate only by following
   [docs/guides/key-rotation.md](docs/guides/key-rotation.md) (and immediately on suspected
   compromise). After a routine rotation, keep the retired **public** key
   available so that historical signatures still verify. Checkpoint and credential
   keys are pinned by key ID in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` and
   `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`, with optional validity windows, until the
   node accepts an ADR-0041 genesis; after that the active trust list decides.
   Do not rotate the blinding secret as routine: see the
   [runbook](docs/guides/key-rotation.md#avoid-rotating-olympus_redaction_blind_secret).
3. **Restrict process access** — Run the Olympus API in a container or VM with
   restricted process listing (`hidepid=2` for procfs) to prevent extraction
   of the environment-held secrets from `/proc/PID/environ`.
4. **Audit access** — Log all access to the secret manager containing the keys.
5. **Hardware security modules (HSM)** — For high-assurance deployments, consider
   using an HSM or cloud KMS for key material (integration is future work).

### API Key Management

API keys are stored in the database (`api_keys`), as BLAKE3 hashes only. The raw
key is shown once, when it is created. `OLYMPUS_API_KEYS_JSON` belonged to the
retired Python server: nothing reads it, so setting it neither adds nor revokes a
key. Operators should:

1. **Limit scopes** — Give each key only the scopes it needs. The valid scopes are
   `read`, `write`, `ingest`, `commit`, `verify`, `prove` and `admin`.
2. **Watch expiry** — Keys created through `POST /auth/keys` last 90 days by
   default. Pass `expires_at` to choose another date, but a key never outlives the
   key that created it. Keys minted through `POST /admin/users/{user_id}/keys`
   **do not expire**, so review them regularly and revoke any that are no longer
   needed.
3. **Replace, then revoke** — Rotate by creating a new key and revoking the old
   one. A lost key cannot be recovered from its hash.

### Ed25519 Signing Keys

Ed25519 signing keys are operator/account signing identities and are separate
from Olympus API keys. API keys authenticate HTTP callers; Ed25519 keys sign
ledger, dataset, witness, or federation payloads.

Current provisioning:

- The node's ingest key comes from `OLYMPUS_INGEST_SIGNING_KEY` in the operator
  environment. Production refuses to start when the dev-signing-key flag is
  enabled. Checkpoints are signed with the SLH-DSA checkpoint key, not this one.
- Account signing keys are registered as public keys via `POST /key/signing`.
  The database stores only public key material plus account binding and audit
  metadata.
- Generate account Ed25519 keypairs locally. The private key stays with the
  operator/user and must not be sent to Olympus.
- `POST /key/signing/dev-generate` is a first-boot convenience path that returns
  private key material once. It is gated behind the **opt-in `dev-signing-route`
  Cargo feature, which is OFF by default** — production builds (and ordinary
  `cargo tauri dev`) do not register the route at all. When the feature is
  enabled it is additionally gated at runtime to `OLYMPUS_ENV=development` +
  `OLYMPUS_ALLOW_DEV_SIGNING_KEY_BOOTSTRAP=1`, and it enforces the same
  label/purpose validation as `POST /key/signing`.

Password recovery must never create, rotate, revoke, or expose Ed25519 signing
keys. Recovery changes account credentials/API keys only; registered signing-key
public records remain unchanged.

Signing-key rotation is explicit: register the replacement key, then revoke the
old key with `/key/signing/{key_id}` and optional `replaced_by_key_id`. Revoked
registered signing keys cannot be used for dataset commits.

### Account Recovery

The preferred recovery path is tokenized:

- `POST /auth/recovery/request` accepts an email address and always returns the
  same generic 202 response. If the account exists, a single-use recovery token
  is created and stored as a hash.
- `POST /auth/recovery/complete` consumes the token, resets the account password,
  and issues a recovered API key.

Recovery tokens are account-bound, expire after a short TTL, and are marked used
on successful completion so they cannot be replayed. Production responses never
include the raw token; local development and tests may set
`OLYMPUS_RETURN_RECOVERY_TOKEN=1` with `OLYMPUS_ENV=development` to return it in
the response when no email delivery service is configured.

Recovery key issuance is intentionally scoped:

1. **No scope escalation** — Recovered keys may only request scopes already present
   on the account's active, unexpired API keys. Accounts with no active keys can
   recover `read`/`verify` only.
2. **No account overwrite** — Token completion derives the account from the stored
   token record and does not accept caller-supplied user IDs.
3. **Existing keys are revoked by default** — Tokenized recovery revokes active
   API keys before issuing the recovered key unless the caller explicitly opts
   out with `revoke_existing_keys=false`.
4. **Abuse control** — The endpoint uses the shared per-IP `RateLimit`
   dependency. Deployments should also apply network-layer rate limits for
   distributed attacks.

The legacy password-based `POST /auth/reissue-key` endpoint remains available
for users who know their current password. It is also scope-capped and does not
reset passwords or revoke existing keys.

None of these routes grants `admin`. An administrator whose key expired or was
lost uses `POST /auth/recovery/admin-key`, which requires both
`OLYMPUS_ADMIN_KEY` (in `x-admin-key`) and the password of an account whose
current role is `admin`. It is exempt from the ADR-0036 signed-request gate,
because its caller has lost the identity that would sign, but the key it issues
is not: it must be enrolled before it can make a signed admin request. See the
[runbook](docs/guides/key-rotation.md#recovering-a-lost-or-expired-admin-key).

### Request Size Limits

Deploy Olympus behind a reverse proxy (nginx, HAProxy, AWS ALB) configured with:

- **Maximum request body size:** 10 MB (prevents payload-based DoS)
- **Connection timeouts:** 30-60 seconds (prevents slowloris attacks)
- **Rate limiting at network layer:** Additional protection against distributed DoS

### Database Security

- **Production TLS is fail-closed** — `DATABASE_URL` and
  `OLYMPUS_DATABASE_MIGRATION_URL` must set `?sslmode=verify-full`. Olympus then
  verifies both the complete server certificate chain and the requested
  database hostname. Public certificates use the built-in WebPKI roots;
  private deployments must add `sslrootcert=/path/to/reviewed-ca.pem` to both
  URLs. `verify-ca`, `require`, `prefer`, and plaintext modes are rejected in
  production.
- **Migration/runtime roles are separated** — Both URLs must target the same
  host, port, and database but authenticate as distinct roles, under a neutral
  `NOLOGIN` database owner. One migration connection holds the exclusive form
  of a database-scoped lifecycle lock while Olympus revokes runtime `CONNECT`,
  proves zero runtime sessions/prepared transactions, hardens before and after
  migrations, verifies the closed catalog, installs exact grants, and restores
  runtime `CONNECT` last. A gap-free exclusive-to-shared handoff leaves every
  physical runtime connection holding the shared form for its lifetime, so a
  competing starter fails before any maintenance mutation. It never falls back
  to running production
  migrations through `DATABASE_URL`, and production rejects either half of the
  two-URL configuration when provided alone.
- **Connection URLs are treated as secrets** — Production requires explicit
  user, password field, host, port, and database components. Unsupported URL query
  parameters are rejected before SQLx parses them, and dependency tracing is
  suppressed during URL and `.pgpass` parsing so parameter or credential values
  cannot be echoed into application logs. PostgreSQL `options` /
  `options[...]` URL parameters and target overrides are forbidden. Every
  SQLx/libpq-shaped `PG*` variable listed in the external-role contract,
  including `PGHOST`, `PGSSLROOTCERT`, and `PGOPTIONS`, must be unset.
- **Live sessions are attested** — The migration connection and every runtime
  pool connection must report `session_user = current_user`, the
  configured login role and database, and the same non-temporary current schema
  and search path. Both roles must be non-superusers without cluster-level
  administrative attributes, database ownership, database `TEMPORARY`/`CREATE`,
  membership in a role that restores database/schema/object authority. The
  runtime identity must also be distinct from and not a member of the migration
  role. Attestation errors and logs contain only static policy text, never the
  observed role, database, schema, URL, or driver error. Each physical runtime
  session acquires the shared lifecycle lock exactly once and both that lock
  and the rest of the session policy are re-attested before every pool
  checkout.
- **Least privilege** — Grant the runtime role only the reviewed table/column DML
  operations in the
  [v0.10.0 external-role contract](docs/reference/external-postgresql-roles.md). The
  neutral `NOLOGIN` role owns the database; the migration role directly owns
  the sole application schema and every migrated object. Bootstrap grants only
  migration `CONNECT WITH GRANT OPTION`; runtime database/schema access is
  installed after the closed release inventory passes. Olympus clears global
  and per-schema defaults for future tables, sequences, functions, types, and
  schemas. Arbitrary ACL grantors/grantees, grant options, off-path access,
  mixed ownership, and unexpected semantic object classes are rejected.
  Neither application role may assume another role.
- **Development compatibility is explicit** —
  `OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL=true` permits one local/CI role, but
  production rejects the flag and it cannot be combined with a migration URL.
- **Connection encryption** — Ensure all connections are encrypted in transit.

### CORS Configuration

The embedded Axum server emits CORS headers only for the desktop app's own
origins, the Vite dev server in development, and the origins listed in the
`CORS_ORIGINS` environment variable (explicit, comma-separated; **no
wildcards**). For browser-based clients, set `CORS_ORIGINS` rather than relaxing
the server default.

The main API listener also refuses, with `403`, any request that a browser marks
(`Sec-Fetch-Site`) as coming from another site or another local port, unless its
`Origin` is on that same list. This includes following a link from another site
to an API address. It limits what a web page can do through the operator's
browser; it does not authenticate anyone, and a program that sends no
`Sec-Fetch-Site` header is unaffected.

### API Authentication & Authorization Model

Authentication and authorization are enforced in
`src-tauri/src/api/middleware/auth.rs`, not by a separate sequencer service (the
Go sequencer and its `X-Sequencer-Token` were retired in v0.9.0).

- **API keys** — Requests authenticate with an API key. Every key (epoch 2,
  ADR-0048 step 6) is derived from a fresh random root secret that is wiped once
  the key exists; only its hash is stored, so a key cannot be re-derived. The
  bootstrap system key is surfaced once on first launch; further keys are
  minted through the `x-admin-key`-gated `POST /admin/users/{user_id}/keys`.
- **SBT-driven scopes** — Authorization is resolved from the caller's
  Soul-Bound Tokens. The `credential_type → scopes` mapping is **hardcoded and
  fail-closed**: an unknown credential type grants no scopes. Treat the mapping
  as security policy, not configuration.
- **Admin surface** — `x-admin-key` (`OLYMPUS_ADMIN_KEY`) gates
  `/key/admin/generate`, `/key/admin/reload-keys`, and shard registration
  (`POST /admin/shards`); an `admin`-role + `admin`-scope API key is also
  accepted via `require_admin_auth`.
- **First-boot registration** — public `POST /auth/register` creates
  ordinary users only, including on a fresh development database. The
  desktop's one-time first-operator setup is a separate native-confirmed
  action, not an HTTP endpoint, and closes once any non-system account
  exists. Use it before public signup on a new desktop node. On a headless
  node, provision privileged accounts through the operator-authenticated
  `POST /auth/admin/users` endpoint. Production requires `OLYMPUS_ADMIN_KEY`.
  Public registration does not accept HMAC approval headers.
- **Shard-write authorization** — `POST /ingest/files` calls
  `api::shards::authorize_write` unconditionally (fail-closed): a `shard_id`
  absent or inactive in the `shards` registry is rejected `403`, and a shard
  bound to an owner accepts writes only from that account or an `admin` key.
  This closes the historical gap where any token holder could attribute leaves
  to any `shard_id`.
- **Rate limiting** — the `RateLimit` middleware enforces per-key limits in
  process; network-layer limits at a reverse proxy remain a recommended defense
  in depth.

**Trust assumption:** the cryptographic chain proves _what_ was appended and _in
what order_ under a given signed root. Per-shard authorization is now enforced by
the shard registry, but a compromised `admin`/owner key can still append or
backdate leaves up to the next signed root; once included in a signed root, a
leaf is permanently part of the ledger. Multi-operator trust distribution is the
role of federation checkpoint gossip / quorum credentials.

### Database-Tier Integrity

> **Note (v0.9.x):** Earlier releases described an `OLYMPUS_NODE_REHASH_GATE_SECRET`
> environment variable and PostgreSQL "trigger gates" (`olympus.allow_smt_insert`,
> `olympus.allow_node_rehash`). Those were part of the **retired Python
> (`storage/postgres.py`, `storage/gates.py`) backend** and **do not exist in the
> current Rust/Tauri app.** The variable is read by no code; do not set it.

SMT writes are serialized — not gated by a session secret — through
`NodeBackend::begin_write`, whose transaction covers the whole read-modify-write
in `update_batch` (`pg_advisory_xact_lock` on PostgreSQL, `BEGIN IMMEDIATE` on
SQLite, or an in-memory `tokio::Mutex`). This is a **concurrency** control (it prevents stale-cache
stomp between concurrent writers), **not** an authorization control against an
attacker with direct database access.

**Threat model for a database-tier attacker.** The application does not, and
cannot, defend ledger rows against an adversary who already has direct write
access to the PostgreSQL data files or socket. Integrity at that tier relies on:

1. **Infrastructure access controls** — the embedded PostgreSQL listens on
   loopback only; restrict OS-level access to the data directory and the
   process. Do not expose the database socket off-host.
2. **Disk encryption** — encrypt the volume holding the data directory (e.g.
   LUKS, AWS EBS encryption, FileVault). This protects the at-rest signing-key
   material and ledger contents from offline/storage-layer compromise.
3. **The signed-root chain** — tampering that is not reflected in a validly
   signed checkpoint root is detectable by any verifier (the cryptographic
   chain proves _what_ was appended and _in what order_ under a given signed
   root). Federation checkpoint gossip / quorum credentials distribute that
   trust across operators so a single compromised host cannot silently rewrite
   accepted history.

### ZK Verifier Security

Olympus has no Groth16 prover or verifier, and so no verification or proving
key to swap (ADR-0045 retired the Circom stack and deleted its circuits,
ceremony keys and manifests). The one zero-knowledge statement `/zk/verify`
checks is `canonicalization_receipt_inclusion`: a RISC Zero receipt verified
against the guest image ID pinned in the binary, composed with a BLAKE3 SMT
membership proof under a shard root that a stored checkpoint covers, where that
checkpoint's SLH-DSA signature verifies under a trusted checkpoint key. Changing the pinned image ID is a code
change, not a file on disk.
