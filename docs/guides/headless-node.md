# Running a node without the desktop app

How to boot an Olympus node on a plain Linux machine, with no Tauri window, so
the `olympus` CLI can anchor a dataset manifest (`olympus commit`) and pull a
record's ledger evidence (`olympus fetch`). Read [`dataset-provenance.md`](../reference/dataset-provenance.md)
first for what those proofs mean.

> **Status: preview, not a production daemon.** The headless binary is
> `src-tauri/src/bin/olympus-server.rs`. It refuses modes that enforce
> production security gates (including preview and production) by design,
> and a running node reports itself as pre-v1 (see
> [Known limits](#known-limits)). Use it for evaluation, development and
> labs' internal trials. Do not treat data on it as durable.

Everything under [Verified on](#verified-on) was run; anything in
[Not tested](#not-tested) was not.

## What the binary is

`olympus-server` runs the same embedded Axum server and `pg_embed` PostgreSQL
the desktop app starts, minus the window. Its header comment lists the
deliberate differences from `main.rs`. The ones that matter to an operator:

- Data dir comes from `OLYMPUS_DATA_DIR` (default `./olympus-data`).
- It exits with code 2 before opening any database whenever the shared
  environment classifier requires production security gates. Only explicit
  development (`development` or `dev`) or test mode is supported.
- The server binds **127.0.0.1 only** and exits if it would bind elsewhere.
  Reach it remotely through an SSH tunnel, not by exposing the port
  (`docker/compose.audit.yml` explains the same constraint).
- The repo's other users are the audit harness (`docker/Dockerfile.audit`,
  `docker/compose.audit.yml`, which is test tooling, not a deployment) and
  interim SSH-tunnelled servers.

## Prerequisites

Linux, Rust 1.94 or newer, and the system libraries the desktop crate links
even though no window opens. On Ubuntu 24.04 (the package list from
`docker/Dockerfile.audit`):

```bash
sudo apt-get install -y --no-install-recommends \
  build-essential pkg-config libmagic1 libmagic-dev libssl-dev libsqlite3-dev \
  cmake libgtk-4-dev libwebkitgtk-6.0-dev libappindicator3-dev librsvg2-dev \
  patchelf mold libicu74 zlib1g curl
```

The runtime also needs `libwebkitgtk-6.0-4 libgtk-4-1 libappindicator3-1
librsvg2-2` (the `-dev` packages above pull them in on a build machine).

You need outbound HTTPS on first boot: `pg_embed` downloads PostgreSQL 15 into
`~/.cache/pg-embed/` (set `XDG_CACHE_HOME` to move it). If you are behind a
TLS-inspecting proxy, make sure the *user running the node* can read the CA
bundle (see [Obstacles](#obstacles-met-on-the-way)).

## Build

```bash
cargo build --locked --bin olympus-server        # from the repo root
```

No circuit or ceremony setup is needed (ADR-0045 retired Groth16).
`docker/Dockerfile.audit` builds with
`--release --features federation`; the default features above
were what was tested.

## Start the node

The node must **not** run as root (PostgreSQL refuses to). Choose an
operator admin key once and keep it; it is how you mint API keys later:

```bash
export OLYMPUS_ADMIN_KEY=$(openssl rand -hex 32)   # store this like a root key
export OLYMPUS_ENV=development      # must be explicit; see below
export OLYMPUS_API_PORT=3737
export OLYMPUS_DATA_DIR=$HOME/olympus-data
./olympus-server
```

Readiness is one greppable line on stdout (and `listening on …` on stderr):

```text
OLYMPUS_SERVER_LISTENING http://127.0.0.1:3737
```

```bash
curl -sS http://127.0.0.1:3737/health
```

```json
{"db":"ok","release":{"channel":"stable","data_durability":"development-disposable","notice":"Pre-v1 development databases are disposable; durable reliance begins with v1 production signing keys, documented migrations, and verifier-compatible proof bundles.","preview_tag":null,"production_trust_ready":false,"stage":"pre-v1"},"service":"olympus-desktop","status":"ok"}
```

First boot took under a minute here, including the PostgreSQL download,
`initdb` and migrations.

### Why `OLYMPUS_ENV=development`

An unset, empty, or unrecognised `OLYMPUS_ENV` resolves to the release
channel default (production on stable, preview on preview). Both modes
enforce production security gates, so the headless binary refuses them
before opening a database. Development explicitly enables keys derived
from the development seed (below) instead of requiring each one to be
provisioned. Set it explicitly for evaluation only.

## Keys on first run

ADR-0043 (local secret storage and recovery) is **Proposed, not implemented**:
it leaves "what happens on headless first-run" as an open question. What the
code does (`src-tauri/src/bootstrap.rs`; there is no Baby Jubjub authority key
since migration `0082`):

- **Development seed.** In development and test, bootstrap loads the 32-byte
  `node_dev_seed` row, or generates and stores it on a fresh database. The
  credential and redaction SLH-DSA keys, the Ed25519 ingest key and the
  redaction blinding secret are derived from it when not set explicitly. It
  lives in the database, so it survives restarts with the same data dir and
  is gone with it. Not for anything you want to keep.
- **Production** has no seed and requires explicitly provisioned secrets
  and signing keys. Setting those variables does not enable production
  mode in this headless binary; the startup preflight remains unavailable.
- `OLYMPUS_BJJ_AUTHORITY_KEY` and `OLYMPUS_AUTHORITY_ROTATION` are retired: if
  set, bootstrap logs a warning and ignores them.

### Get an API key

On a fresh database bootstrap mints a `system-bootstrap` API key from fresh
randomness and stores only its hash. `olympus-server` does not print it (the
desktop app shows it once), and it cannot be re-derived. Mint your own with
the admin key instead; the system user is
`00000000-0000-0000-0000-000000000001`:

```bash
curl -sS -X POST http://127.0.0.1:3737/admin/users/00000000-0000-0000-0000-000000000001/keys \
  -H "x-admin-key: $OLYMPUS_ADMIN_KEY" -H 'content-type: application/json' \
  -d '{"name":"cli","scopes":["read","write"]}'
```

The response's `raw_key` (`oly_…`) is shown once. Treat it as a secret and
export it as `OLY_API_KEY` for the steps below.

## Point the CLI at the node

Build the CLI with the `server` feature (it is its own Cargo workspace):

```bash
cargo build --release --features server --manifest-path clients/cli/Cargo.toml
```

Using the manifest from [`dataset-quickstart.md`](dataset-quickstart.md)
(`manifest_root f81856ac…`):

```bash
olympus commit --manifest manifest.json --server http://127.0.0.1:3737 --api-key "$OLY_API_KEY"
```

```text
committed dataset 'demo-seaborn' v1 to http://127.0.0.1:3737
  shard:         files
  record_id:     demo-seaborn:v1
  manifest_root: f81856ac978aee295ce570520d61fbb6b4e92777e0b3dd138a127c2672e891e5
  node response: {"proof_id":"6c0bcc71-…","content_hash":"1eb6d866407a5033ea10b498d4ae697cb25fabf736059506645b858294beea78","record_id":"demo-seaborn:v1","shard_id":"files","deduplicated":false,"redaction_format":null}
```

`content_hash` equals the `blake3:` digest of `manifest.json` that
`olympus build` printed. Then pull the record's ledger evidence (no API key
was needed):

```bash
olympus fetch --hash 1eb6d866407a5033ea10b498d4ae697cb25fabf736059506645b858294beea78 \
  --server http://127.0.0.1:3737 --out ledger.json
```

Other behaviour seen:

- No `--api-key`: `401 {"code":"AUTH_MISSING"}`.
- Committing the same manifest again: `"deduplicated": true`, same `proof_id`.
- `--shard nope`: `403`, because shards are operator-registered
  (`POST /admin/shards`, gated by `OLYMPUS_ADMIN_KEY`). The seeded `files`
  shard is the default.
- `fetch` still worked after a restart with the same key.

### Ledger evidence and offline verification (not re-run)

The 2026-11-29 run fetched a Poseidon-era proof with a Baby Jubjub
signature. That format is gone (ADR-0048 step 4), and the steps below
describe the current code; they were not re-run on a headless node.

`fetch` now saves the body of `GET /ingest/records/hash/{hash}/inclusion`:
the record's BLAKE3 snapshot-tree path (`recordLeaf`, `recordIndex`,
`recordSiblings`, `recordBits`) under the newest checkpoint that covers it,
plus that checkpoint's signed fields and its SLH-DSA-SHA2-256s signature.
Two consequences for a headless node:

- **The node needs a checkpoint key.** Without
  `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` it still ingests but signs no checkpoints,
  so `fetch` gets `503` (the record is pending). Generate the key with
  `olympus-pq-keygen --purpose checkpoint`
  ([`key-rotation.md`](key-rotation.md)).
- **A new record is pending until the next anchor tick**
  (`OLYMPUS_ANCHOR_INTERVAL_SECS`), which signs a checkpoint covering it.
  Until then `fetch` gets `503`.

Verify the evidence offline under the checkpoint public key, obtained out
of band (the keygen prints it; `GET /monitor/checkpoint-authorities` lists
the keys a node accepts, but a key read from the node you are checking
proves nothing about that node):

```bash
olympus verify ledger.json --manifest manifest.json --pq-public-key <hex>
```

It recomputes the leaf from `contentHash` and `originalRoot`, folds the path
to the signed snapshot root, checks the signer's key ID against the pin and
verifies the signature, then binds `manifest.json` to `contentHash`
([`clients/cli/README.md`](../../clients/cli/README.md#offline-ledger-evidence-verification)).
The retired `olympus-proof-v1` bundle and `--authority-key` flag are refused
by name.

## Stop the node

Ctrl-C or `SIGTERM`. Observed log:

```text
[olympus-server] shutdown signal received; stopping…
[olympus-server] embedded postgres stopped cleanly
```

and no `olympus-server` or `postgres` process remained. Hard kills were not
tested; use SIGTERM so the embedded PostgreSQL stops cleanly.

## External PostgreSQL

Setting `DATABASE_URL` skips `pg_embed`. Production-style external roles are
described in [`external-postgresql-roles.md`](../reference/external-postgresql-roles.md);
this was not tested here.

## Known limits

- **Pre-v1.** `/health` reports `stage: pre-v1`, `production_trust_ready:
  false`, `data_durability: development-disposable`. Do not use the node for
  durable production records. Groth16 and its ceremony are retired
  ([README, Current status](../../README.md#current-status)).
- **Cannot run in production or preview mode.** The headless binary exits 2
  when the environment classifier enforces production security gates.
  The desktop preflight (secret and credential checks, dev-flag refusal,
  quorum configuration and canonicalization guest-image checks) must be
  shared with headless startup before production deployment is supported
  (header comment of `olympus-server.rs`).
- **Loopback only**, no TLS, no packaged service unit, no container image meant
  for production.
- **Key custody is unfinished** (ADR-0043 Proposed). A wrong or missing key can
  leave a running, "healthy" node that cannot ingest.
- The CLI carries the API key on the command line (`--api-key`), visible in
  process listings.

## Verified on

Ubuntu 24.04 x86_64, 4 cores, Rust 1.95.0, 2026-11-29. Debug build of
`olympus-server` (default features) in about 9 minutes. Ran as a non-root user
with `OLYMPUS_ENV=development`. Commands above are the real ones; the outputs
are copied from the run (ids shortened where marked).

## Not tested

- Release build, `--features federation`, or the Docker harness.
- `/zk/*` endpoints.
- Federation/Tor, anchoring backends (RFC 3161, OpenTimestamps).
- External PostgreSQL; production mode; hard-kill recovery; concurrent clients.
- Whether explicitly derived development keys survive a restart.
- Fetching and verifying BLAKE3 ledger evidence on a headless node (the
  section above describes the code, not a run).
- Anything on macOS or Windows.

## Obstacles met on the way

- The WebKit/GTK `-dev` packages were absent, so the first build would not
  link until the apt list above was installed.
- The first boot failed in `pg_embed`'s PostgreSQL download (`builder error`)
  because the unprivileged user could not read the sandbox's TLS CA bundle,
  which lived under `/root`. Copying the bundle somewhere the user can read
  and pointing `SSL_CERT_FILE` at it fixed it, with TLS verification left on.
  This is specific to a proxied environment.
