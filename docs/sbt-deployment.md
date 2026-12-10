# Native Soulbound Tokens (SBTs)

Olympus issues credentials as **Olympus-native** Soulbound Tokens —
non-transferable records stored in the embedded PostgreSQL and signed
twice: once with BJJ-EdDSA and once with SLH-DSA-SHA2-256s (FIPS 205,
ADR-0048 step 3). Every credential row carries the issuer's BJJ public
key and both signatures over a BLAKE3 commitment of its fields, so anyone
with the federation's public keys can verify a credential offline without
contacting the issuing node. A credential is valid only when **both**
signatures verify; neither leg can stand in for the other.

There is no blockchain mirror. An earlier draft (see git history
prior to migration 0027) wired the schema for an optional ERC-5484
EVM projection; that path was retired alongside the rest of the
EVM/sequencer stack in #927 and dropped from the schema in migration 0027.

## Trust model

A credential is bound to a `holder_key` — an opaque string that can be
a UUID, an email, a `bjj:<x>:<y>` pubkey, an ENS name, or anything
else the issuer chooses. Olympus treats it as opaque bytes for the
hash; the issuer is responsible for whatever real-world binding they
attach to it (notarised ID, key-signing party, etc.).

The signature is BJJ-EdDSA over `Fr_from_le_bytes(commit_id)` where:

```
commit_id = BLAKE3(
    "OLY:SBT:V1"
    | len(holder_key) || holder_key
    | len(credential_type) || credential_type
    | issued_at_unix (i64 big-endian)
    | len(details_json) || details_json
)
```

`details_json` is `serde_json::to_vec(&details)` of the issuer's JSON —
verifiers must match byte-for-byte. Length-prefixing every variable
field prevents boundary-collision attacks.

Revocation gets its own digest (`OLY:SBT:REVOKE:V1 | commit_id_hex |
revoked_at_unix`) so a captured issuance signature cannot be replayed
as a revocation.

### Post-quantum leg (SLH-DSA)

Issuance and revocation each also carry an SLH-DSA-SHA2-256s signature
(`crates/olympus-crypto/src/sbt_pq.rs`). Each signs a 32-byte BLAKE3
digest, with the domain string doubling as the FIPS 205 context:

```text
key_id  = BLAKE3("OLY:SBT:PQ:KEY:V1" || pk)            # pk: 64 bytes
issue   = BLAKE3("OLY:SBT:PQ:ISSUE:V1"
                 || lp("slh-dsa-sha2-256s") || key_id || commit_id)
revoke  = BLAKE3("OLY:SBT:PQ:REVOKE:V1"
                 || lp("slh-dsa-sha2-256s") || key_id || commit_id
                 || i64be(revoked_at_unix))
```

`lp(·)` is a `u32` big-endian length prefix and `commit_id` is the raw
32 bytes. The stored signature is `{"key_id_hex", "signature_hex"}`
(29,792 bytes, 59,584 hex characters). A verifier resolves the issuer's
SLH-DSA key from its own trust configuration, never from the credential:
`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` pins keys by the issuer's BJJ public
key, and a node also accepts its own key for credentials it issued. The
`key_id` in the row must match the pinned key.

The signing key comes from `OLYMPUS_CREDENTIAL_PQ_KEY_FILE`, a persistent
128-byte raw FIPS 205 private key separate from the checkpoint key. Like
the BJJ authority key it must be persisted: a lost key leaves every
credential it signed unverifiable. In production a node without it
answers `503` to issue and revoke. A development node
(`OLYMPUS_ENV=development`) derives a stable key from its BJJ authority
key instead. `.env.example` documents both variables.

The scope resolver in `auth.rs` grants scopes from a credential only when
both legs verify, so a credential with a missing or forged SLH-DSA leg
grants nothing.

### Quorum credentials (`OLY:SBT:QUORUM:V3`)

A federation quorum credential keeps its BJJ co-signatures
(`OLY:SBT:QUORUM:V2`, see `src-tauri/src/quorum/mod.rs`) and adds a
post-quantum roster and one SLH-DSA approval per member, as ADR-0048's
[Quorum approvals](adr/ADR-0048-post-quantum-archival-suite.md#quorum-approvals)
defines:

```text
roster_entry = lp(suite) || lp(pubkey)
approval     = BLAKE3("OLY:SBT:QUORUM:V3" || lp(commit_id)
                      || u32be(threshold) || u32be(roster_size)
                      || Σ roster_entry)       # sorted, deduplicated
```

Both are pinned on the row (`quorum_pq_roster`, `quorum_pq_approvals`,
migration 0067). Issuance requires 2 ≤ M ≤ N, a pinned SLH-DSA key for
every signer, and at least M valid V3 approvals; a peer counts only if
both its BJJ and SLH-DSA approvals verify. Verification rebuilds the
message from the row, counts at most one approval per roster member, and
requires the roster to hold one key per BJJ signer.

## API surface

All routes are HTTP and require API-key auth with `admin` (issue,
revoke) or `read`/`verify`/`admin` (read, list, server-side verify).

| Route                      | Method | Scope                   | Purpose                                          |
| -------------------------- | ------ | ----------------------- | ------------------------------------------------ |
| `/credentials`             | POST   | `admin`                 | Issue a new credential                           |
| `/credentials`             | GET    | `read`/`verify`/`admin` | List, optionally filtered by `holder` and `type` |
| `/credentials/{id}`        | GET    | `read`/`verify`/`admin` | Read one credential with signatures attached     |
| `/credentials/{id}/revoke` | POST   | `admin`                 | Sign + record a revocation                       |
| `/credentials/{id}/verify` | POST   | `verify`/`read`/`admin` | Re-verify on the server (debug convenience)      |

The full credential JSON includes:

```jsonc
{
  "id": "…uuid…",
  "holder_key": "user:abc",
  "credential_type": "press_credential",
  "issued_at": "2026-05-22T17:30:00+00:00",
  "revoked_at": null,
  "issuer": "olympus:federation",
  "commit_id": "<64 hex chars>",
  "details": { "claims": ["FOIA filer"] },
  "issuer_pubkey": { "r8x": "<decimal Fr>", "r8y": "<decimal Fr>", "s": "" },
  "issued_signature": { "r8x": "…", "r8y": "…", "s": "…" },
  "revoked_signature": null,
  "issued_pq_signature": { "key_id_hex": "<64 hex>", "signature_hex": "<59,584 hex>" },
  "revoked_pq_signature": null,
}
```

## Issuing a credential

```bash
curl -X POST "$OLYMPUS_API/credentials" \
  -H "X-API-Key: $OLYMPUS_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "holder_key": "email:alice@example.com",
    "credential_type": "press_credential",
    "details": {
      "outlet": "ExampleWire",
      "issued_for": "2026 election coverage"
    }
  }'
```

Response is the full credential JSON with the freshly-computed
`issued_signature` and `issued_pq_signature` populated. The same JSON is what a verifier
ingests later; Olympus does not need to be online for the verifier to
check it.

### Expiry (optional)

Pass `"expires_at": <unix seconds>` (strictly in the future) in the issue
request to mint an expiring credential. The value is embedded into the
signed `details` object as `details.expires_at` **before**
canonicalization, so it is covered by `commit_id` and the issuer
signature — a database write cannot extend it without breaking the
signature. Enforcement is coupled everywhere that matters: the scope
resolver grants nothing for an expired credential, and
`POST /credentials/{id}/verify` reports `expired` and folds it into
`valid`. A credential without the key never expires (that is also the
shape of every credential issued before expiry support, so nothing
changes retroactively). Not supported together with `commit: true`:
committed details are opaque to the server, so a committed expiry would
be unenforceable and issuance rejects the combination. A malformed
`details.expires_at` (anything but an integer) is rejected at issuance
and treated as expired by enforcement — fail closed.

## Offline verification (no Olympus node)

A holder, lawyer, or auditor can verify a credential against the
federation's public keys by recomputing `commit_id` and checking the
BJJ-EdDSA signature and the SLH-DSA signature. Olympus pins this interoperability contract through the
Rust implementation in [`crates/olympus-crypto`](../crates/olympus-crypto), the
maintained JavaScript verifier in
[`verifiers/javascript/`](../verifiers/javascript/), and their shared test
vectors. The snippet below is illustrative pseudocode of the digest formula:

```text
# Illustrative pseudocode — see verifiers/{rust,javascript}/ for the real reference.
commit = BLAKE3(
    "OLY:SBT:V1"
    || len32(holder)    || holder
    || len32(ctype)     || ctype
    || i64_be(issued_at)
    || len32(details)   || details
)
msg = int_le(commit) mod BN254_FR
assert babyjubjub.verify(pubkey, signature, msg)
assert slh_dsa_sha2_256s.verify(pinned_pq_pk, issue_digest(pinned_pq_pk, commit),
                                pq_signature, context="OLY:SBT:PQ:ISSUE:V1")
```

The JavaScript verifier (`verifiers/javascript/slh_dsa.js`) and the
Python client (`clients/python/src/olympus_manifest/slh_dsa.py`) verify
the SLH-DSA issue and revoke legs, and the JavaScript verifier also
verifies V3 quorum approvals, all against `verifiers/test_vectors/sbt_pq_v1.json`.
Neither yet verifies a whole credential file end to end, and the Rust
offline verifier in `verifiers/rust` does not check the SLH-DSA leg.

## UI

Operators with an `admin`-scoped API key issue, list, revoke, and
re-verify credentials at `/credentials` in the desktop app. See
`app/public-ui/src/pages/CredentialsPage.tsx`.

## Bootstrap-minted authority credential

On first boot the federation also issues itself a single
`authority_sbt` credential (see `src-tauri/src/bootstrap.rs`
`ensure_system_sbt`). It serves as a self-bound declaration that the
BJJ pubkey is the federation's authority key. It carries both signatures.
A node without a credential SLH-DSA key logs a warning and mints none,
and an existing authority credential without an SLH-DSA leg no longer
counts: the next boot that has the key mints a fresh one beside it. Pre-migration-0027
this row was created without a signature; if you upgrade an existing
deployment, the row is preserved but its `issued_signature` will be
`null`. Re-issue via `POST /credentials` to obtain a signed authority
claim on the upgraded schema.
