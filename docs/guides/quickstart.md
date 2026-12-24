# Olympus Quick Start

Olympus v0.10.0 is a **Tauri 2 desktop application** with an embedded Axum HTTP
server and embedded PostgreSQL (`pg_embed`). There is no separate Python
service, no Docker requirement, and no external database to provision for local
use.

> **Release status:** v0.10 installer assets are not currently published. The
> GitHub Releases page may contain older demonstration builds; contributors
> should build the current application from source.

---

## Build from source

### Prerequisites

| Tool | Why | How |
|---|---|---|
| Rust **1.94 or newer** | Tauri + Axum + arkworks; the resolved SQLx 0.9 toolchain requires Rust 1.94, while `pg-embed-local` also uses edition 2024 | `rustup update stable` |
| Node.js ≥ 22.12 and `pnpm` 11.1.2 | Frontend build | `corepack enable && corepack prepare pnpm@11.1.2 --activate` |
| Tauri CLI 2 | Provides the `cargo tauri` command | `cargo install tauri-cli --version "^2.0.0" --locked` |
| Tauri 2 system dependencies | WebView + native bundlers | see [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) |

Windows additionally needs the WiX toolset (for MSI) and NSIS (for the setup
`.exe`) when building installer bundles.

Linux bundle builds additionally need `libwebkitgtk-6.0-dev`,
`libsoup-3.0-dev`, `libssl-dev`, `libgtk-4-dev`, `librsvg2-dev`, `patchelf`, and
`appimagetool`.

### Clone and install dependencies

```bash
git clone https://github.com/OlympusLedgerOrg/Olympus.git
cd Olympus
pnpm install --frozen-lockfile
```

### Run in development

Olympus intentionally treats an unset or unrecognized `OLYMPUS_ENV` as
production on stable builds, so development mode must be explicit. Preview
builds resolve it to a distinct preview mode instead: they start without
production secrets, but enforce the production security gates and refuse
development fallbacks — preview is not development.

**Bash / Zsh:**

```bash
OLYMPUS_ENV=development OLYMPUS_API_PORT=3737 cargo tauri dev
```

**PowerShell:**

```powershell
$env:OLYMPUS_ENV = "development"
$env:OLYMPUS_API_PORT = "3737"
cargo tauri dev
```

The frontend hot-reloads via Vite; the Rust process restarts on `src-tauri/`
changes. No circuit or ceremony setup is needed: Olympus left Groth16
(ADR-0045), so there are no proving or verifying keys to generate.

### Build a production bundle

Before running in production, configure stable,
independent 32-byte-hex values for both `OLYMPUS_INGEST_SIGNING_KEY` and
`OLYMPUS_REDACTION_BLIND_SECRET`, plus `OLYMPUS_ADMIN_KEY`. The blind secret is
required for object-redaction ingest and issuance; keeping it independent
ensures compromise of another key cannot retroactively de-hide historical
redactions. Then build with production mode
explicit:

**Bash / Zsh:**

```bash
OLYMPUS_ENV=production cargo tauri build
```

**PowerShell:**

```powershell
$env:OLYMPUS_ENV = "production"
cargo tauri build
```

Outputs land under `target/release/bundle/` — `msi/` and `nsis/` on Windows,
`deb/`, `rpm/`, `appimage/` on Linux. A fresh install needs no post-install
setup.

## Dataset manifests (AI training data)

The desktop node is not required to build or verify a dataset manifest. The
`olympus` CLI is a standalone Cargo workspace. Install from the repository
root at the exact Olympus revision you trust (the internal protocol crates
are intentionally unpublished):

```bash
cargo install --locked --path clients/cli                    # offline build/prove/verify/diff/link/hash
cargo install --locked --path clients/cli --features server  # adds commit/fetch
```

Then follow [`clients/cli/README.md`](../../clients/cli/README.md) for the
build → commit → prove → verify loop. The commitment design is
[ADR-0027](../adr/ADR-0027-dataset-manifest-commitments.md); the regulatory
crosswalk is [`compliance/eu-ai-act-mapping.md`](../compliance/eu-ai-act-mapping.md).
The content-addressed variant in
[RFC-0000](../rfcs/0000-content-addressed-dataset-commitments.md) is still a
draft; its `dataset-build` and `dataset-verify` commands are documented in
the CLI README.

---

## First-launch sanity checks

Once the development app is running:

1. **Frontend** opens to a verify page; the WhoAmI chip in the header shows the
   bootstrap user and effective scopes.
2. **API health**: `curl http://127.0.0.1:3737/health` returns 200 when you use
   the pinned development port above.
3. **Authentication**:
   `curl -H "X-Admin-Key: $OLYMPUS_ADMIN_KEY" http://127.0.0.1:3737/admin/users`
   returns the users list if you configured the operator key. A separately
   provisioned admin also works via its `X-API-Key` header.
4. **ZK verify**: after generating real artifacts, a small `POST /zk/verify`
   with one of the test vectors in `verifiers/test_vectors/vectors.json` should
   return 200 with `{"valid": true}`.

If any of these fail, see [`development.md`](development.md#troubleshooting).

### Provision a human administrator

Public signup creates a regular user, even on an empty database. For an
administrator account, configure an independently generated
`OLYMPUS_ADMIN_KEY` on the node, then use the operator-only
`POST /auth/admin/users` endpoint locally with the `x-admin-key` header, role
`admin`, and the `admin` scope. Existing administrators and their keys are
unchanged. The optional public-write registration setting in explicit
development or test mode does not permit the `admin` scope.

In production this endpoint also requires a signed request from an administrator
who already exists
([ADR-0036](../adr/ADR-0036-network-security-and-request-envelopes.md)), so
`OLYMPUS_ADMIN_KEY` alone cannot create the first one. Create it with the desktop
app's one-time first-operator setup, before any other account exists.

**Before upgrading:** If you used the automatically derived system key for
admin operations, configure a distinct operator key or verify that your
existing human administrator can sign in independently. The old system key
continues to work for routine API operations but cannot administer the node,
even if an older record still lists the `admin` scope. No database reset is needed.

### Where `<bootstrap_key>` comes from

On the very first launch against an empty database, bootstrap mints a non-admin
system API key (an `oly_…` string) and shows it in a one-shot "save this now" modal
(`InitialSecretsModal`). That modal is the only place the raw key is ever
displayed: the database stores just its BLAKE3 hash, and the key is
deliberately never written to logs, stdout, or stderr.

The modal hands the key to the frontend's in-memory API key store for ingest.
It never prefills the separate operator-admin key. It is **not**
persisted: `app/public-ui/src/lib/storage.ts` keeps API keys and the admin key
in module-level variables only, never in `localStorage`, `sessionStorage`,
`IndexedDB`, or cookies (audit F-4). A page reload, a webview restart, or a Vite
hot-reload discards them and you paste the key back in. Only the operator's
"I have saved these" acknowledgement is stored persistently — that flag is not
secret material.

So the modal is the one chance to copy the key. `curl` does not share the
frontend's memory either way, so command-line checks always need the copied
value.

If you dismissed the modal without saving, the key is gone: it was minted from
fresh randomness that is wiped once the key exists (ADR-0048 step 6), so
nothing can re-derive it.

Mint a replacement through an account that still has
`admin` scope (`POST /admin/users/{user_id}/keys`), or, in development, set
`OLYMPUS_ADMIN_KEY` and use the `x-admin-key` operator path on the same endpoint. In
production that header alone mints nothing; an administrator who has lost their
own key gets a new one through
[admin key recovery](key-rotation.md#recovering-a-lost-or-expired-admin-key), which
needs `OLYMPUS_ADMIN_KEY` and their password. Re-bootstrapping is **not** the
answer for any database holding real records: the ledger is append-only, and
dropping it destroys committed records and every proof that referenced them.
Deleting the data directory and letting bootstrap run again is only appropriate
for a throwaway development database you are willing to lose entirely.

Use `<bootstrap_key>` only in the `X-API-Key` header for non-admin functions.
The independent `x-admin-key` operator secret is compared against
`OLYMPUS_ADMIN_KEY`, which is unset by default in development.
