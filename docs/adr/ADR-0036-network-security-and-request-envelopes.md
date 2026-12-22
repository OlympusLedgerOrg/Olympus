# ADR-0036: Network security and signed request envelopes

Status: Accepted; extractor + opt-in admin mutation gate implemented (2026-07-03)

## Context

Olympus v0.10 is a Rust/Tauri desktop app with an embedded Axum HTTP server and
embedded PostgreSQL. The retired FastAPI/Go services are not part of the live
runtime. The live network model is:

- local app zone: Tauri webview, Axum on loopback, local verifier tooling;
- embedded data zone: `pg_embed` PostgreSQL on loopback;
- public verification zone: read/verify endpoints, including the Tor-facing
  federation subset when the `federation` feature is enabled;
- federation zone: Tor hidden-service proxying to a separate loopback listener.

The current backend already has important local-hardening controls:

- `server::start` binds Axum to `127.0.0.1` and refuses non-loopback binds;
- `start_tor_listener` uses a separate loopback listener with only public
  read/verify and federation peer routes;
- `validate_loopback_host` rejects non-loopback `Host` headers to reduce DNS
  rebinding risk;
- CORS allows fixed Tauri origins plus exact `CORS_ORIGINS` entries and ignores
  wildcard entries;
- `refuse_cross_site` rejects browser requests whose `Sec-Fetch-Site` names
  another site or local port, unless their `Origin` is one CORS allows (main
  listener only; the Tor-facing listener is public);
- `db::patch_pg_conf` forces embedded PostgreSQL to `listen_addresses =
  '127.0.0.1'`;
- shared auth extractors reject expired/revoked API keys and ignore
  caller-provided forwarding metadata; rate limits use connection identity.

## Decision

Treat network security as its own roadmap, separate from experimental crypto.
The first implementation slice is local lockdown:

- Vite dev server binds explicitly to `127.0.0.1:5173` with `strictPort`;
- Tauri dev URL points at `http://127.0.0.1:5173`;
- `scripts/doctor-network-windows.ps1` fails when watched Olympus/dev ports are
  listening on `0.0.0.0` or `::`.

The next protocol slice is now scaffolded: a signed request envelope for
sensitive network-facing actions. The extractor is reusable by typed handlers,
and the router includes an opt-in admin mutation gate controlled by
`OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS=true`.

```text
SignedRequestV1 {
  operator_id,
  key_id,
  method,
  path,
  body_hash,
  timestamp_utc,
  nonce,
  scope,
  signature_alg,
  signature
}
```

The signed message must be domain-separated and length-prefixed:

```text
BLAKE3(
  OLY:REQUEST:V1 ||
  lp(operator_id) ||
  lp(key_id) ||
  lp(method) ||
  lp(path) ||
  body_hash_32 ||
  timestamp_be_i64 ||
  lp(nonce) ||
  lp(scope)
)
```

Verification order is fail-closed and split by cost:

1. parse the envelope and check method, path, body hash, domain, and timestamp;
2. verify the cheap Ed25519 leg in the signature envelope;
3. bind the verified Ed25519 public key to an active operator/API-key identity
   before reserving replay state;
4. reserve `(key_id, nonce)` in the replay cache;
5. verify expensive hybrid/PQC legs, if policy requires them, on a blocking
   worker thread;
6. roll back the reserved nonce if expensive verification fails;
7. deserialize the inner payload and let the handler enforce the existing route
   auth policy.

### Operator enrollment

Standard builds ship `POST /key/operator/enroll` to create the database binding
required by step 3. The caller must use an API key whose current owner has an
`admin` or `system` role and whose effective scopes include `admin`. The body is
the normal signing-key registration shape with `purpose: "operator"` and a
`proof_signature` over
`OLYMPUS:SIGNING_KEY_BINDING:V1` (the same possession proof documented for
`POST /key/signing`). On success the response returns the `operator_id` and
`api_key_id` that must be placed in `SignedRequestV1`.

Enrollment is deliberately not subject to the signed-admin middleware because
it establishes the first signing identity. It remains protected by live
role-and-scope authorization, Ed25519 possession proof, an active-key check, and
an atomic `operators`/`api_keys` transaction. An API key already bound to a
different or revoked operator identity fails closed instead of silently
rotating trust.

This keeps invalid signatures from touching shared replay state while avoiding
the asymmetric DoS trap where an attacker forces ML-DSA verification before
replay rejection. The replay cache is touched only after Ed25519 proves
cryptographic intent, and expensive verification is isolated from Tokio's async
worker threads.

The initial wire body carries `payload_canonical_b64`, not an arbitrary nested
JSON object. The decoded bytes must already be JCS canonical JSON and
`body_hash` is `BLAKE3(payload_canonical_bytes)`. That avoids hashing a
parser-dependent reserialization of the request body.

### Admin key recovery (added 2026-12-22)

`POST /auth/recovery/admin-key` is the second deliberate exemption from the
signed-admin middleware. Step 3 needs an unexpired API key bound to a signing key
the operator still holds, so an administrator who lost either one could not sign
the request that would replace it, and `OLYMPUS_ADMIN_KEY` alone does not pass
the gate.

The route demands two independent secrets instead: `OLYMPUS_ADMIN_KEY` and the
password of an account whose current role is `admin`. It does not depend on the
absence of a live admin key, because a lost key is still live in the database.
It issues one API key with the default 90-day lifetime. That key gives no signing
identity: it must be enrolled as above before it can pass the gate. The route
cannot promote an account or reset a password.

## Scope Matrix Direction

Existing route handlers already use `AuthenticatedKey`, `require_admin_auth`,
and local scope checks. With
`OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS=true`, the high-risk admin mutation
families below must also carry a signed request envelope with `scope = "admin"`;
the middleware unwraps the verified canonical payload and then the existing
handler still enforces `x-admin-key` or admin-role/admin-scope API-key auth.
A follow-up should turn the remaining implicit policies into a tested matrix:

| Endpoint family | Required boundary |
| --- | --- |
| `/health`, `/public/*`, `/v1/public/*`, `/zk/verify` | public/read-only |
| `/ingest/*`, `/ledger/ingest/*` | authenticated write/commit scope |
| `/redaction/*` mutating routes | authenticated redaction/create scope |
| `POST /credentials`, `POST /credentials/{id}/revoke` | signed envelope (`scope=admin`) plus admin auth when the gate is enabled: the node SLH-DSA-signs on the caller's behalf, so an admin API key alone must not mint or revoke a credential (V8 audit) |
| Mutating `/admin/*`, `/auth/admin/*`, `/key/admin/*`, and selected federation admin routes (`POST`/`PATCH`/`DELETE`/`PUT`) | signed envelope (`scope=admin`) plus admin role/admin scope or configured operator key when the opt-in gate is enabled |
| federation Tor routes | peer registry identity plus signed artifact verification |

## Consequences

- No ledger hash, SMT, ZK circuit, ceremony, or database change in the local
  lockdown slice.
- Public bind remains opt-in only via a future, separately reviewed deployment
  mode; localhost remains the desktop default.
- Signed request envelopes use a persistence-backed replay cache
  (`signed_request_nonces`). Admin mutation enforcement is opt-in for v0.10 via
  `OLYMPUS_REQUIRE_SIGNED_ADMIN_REQUESTS=true`, preserving local desktop
  compatibility while giving public/federated operators a fail-closed switch.
- Operator enrollment is available in ordinary production builds; the
  private-key-generating development helper remains feature- and environment-
  gated and is not required for production enrollment.
- The default freshness window is five minutes, tunable by
  `OLYMPUS_SIGNED_REQUEST_FRESHNESS_SECS` and capped at one hour to tolerate
  desktop clock drift without making replay windows unbounded.
- mTLS remains a channel protection for future public/federated deployment; it
  does not replace Olympus artifact signatures or signed request envelopes.

## Non-goals

This ADR does not add:

- direct public Axum binding;
- TLS termination inside the desktop app;
- a second API authority in the frontend;
- new Python or Go services;
- changes to existing BJJ, Ed25519, Groth16, or SMT semantics.
