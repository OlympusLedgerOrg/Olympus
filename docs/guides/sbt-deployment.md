# Native Soulbound Tokens (SBTs)

Olympus issues credentials as **Olympus-native** Soulbound Tokens —
non-transferable records stored in the embedded PostgreSQL and signed
with SLH-DSA-SHA2-256s (FIPS 205, post-quantum only since ADR-0048 step 3;
Baby Jubjub signs no credential). Every credential row carries the
issuer's signature over a BLAKE3 commitment of its fields, and the
signature's key ID names the issuer, so anyone with the issuer's public
key can verify a credential offline without contacting the issuing node.

There is no blockchain mirror. An earlier draft (see git history
prior to migration 0027) wired the schema for an optional ERC-5484
EVM projection; that path was retired alongside the rest of the
EVM/sequencer stack in #927 and dropped from the schema in migration 0027.

## Trust model

A credential is bound to a `holder_key` — an opaque string that can be
a UUID, an email, a `user:<user_id>` account name, an ENS name, or
anything else the issuer chooses. Olympus treats it as opaque bytes for the
hash; the issuer is responsible for whatever real-world binding they
attach to it (notarised ID, key-signing party, etc.).

The issuer signs `commit_id` (see [Signatures](#signatures-slh-dsa) below), where:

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

### Signatures (SLH-DSA)

Credentials are post-quantum only (ADR-0048 step 3): issuance and
revocation each carry one SLH-DSA-SHA2-256s signature and nothing else
(`crates/olympus-crypto/src/sbt_pq.rs`). Revocation has its own domain, so
a captured issuance signature cannot be replayed as a revocation. Each
signs a 32-byte BLAKE3
digest, with the domain string doubling as the FIPS 205 context:

```text
key_id  = BLAKE3("OLY:SBT:PQ:KEY:V1" || pk)            # pk: 64 bytes
policy  = u8(quorum_required) || u32be(threshold_or_0)
          || u32be(roster_size) || Σ lp("slh-dsa-sha2-256s") || lp(pk)
issue   = BLAKE3("OLY:SBT:PQ:ISSUE:V2"
                 || lp("slh-dsa-sha2-256s") || key_id || commit_id || policy)
revoke  = BLAKE3("OLY:SBT:PQ:REVOKE:V2"
                 || lp("slh-dsa-sha2-256s") || key_id || commit_id
                 || i64be(revoked_at_unix) || policy)
```

`lp(·)` is a `u32` big-endian length prefix and `commit_id` is the raw
32 bytes. The policy tail (audit M8) binds whether a quorum is required
and, when it is, the exact threshold and canonical roster; the non-quorum
policy is signed explicitly (`u8(0) || u32be(0) || u32be(0)`), so nulling
a quorum credential's threshold/roster/approvals breaks the issuer
signature instead of downgrading it to single-signer. The retired V1
statements bound `commit_id` only and verify nowhere.

Credential cutover (audit M8, hard cutover with no legacy fallback):

- **What breaks.** Every credential issued before the upgrade carries a V1
  issuer signature (and a V1 revocation signature if it was revoked).
  These stay unverifiable forever: `POST /credentials/{id}/verify` reports
  `issued_signature_valid: false`, and scope resolution grants nothing
  from them, so any key whose scopes came from such an SBT loses those
  scopes at the upgrade.
- **Finding them.** List credentials (`GET /credentials`, or the
  `/credentials` page) and re-verify each one. A live credential whose
  issuer signature no longer verifies is a _candidate_, not proof: the
  same result comes from a missing signature or an issuer key that is no
  longer trusted. Confirm each candidate against your own issuance
  records (in SQL, `issued_at` earlier than the deploy time) before
  reissuing it.
- **Reissuing.** Revoke nothing (revocation refuses a credential whose
  issuer key is still trusted but whose signature does not verify); issue
  a fresh credential to the same holder with the same type and details,
  and retire the old row from your records. A credential that carried a
  quorum (`quorum_threshold` and `quorum_pq_roster` set) must be reissued as
  a quorum credential with the same threshold over the intended roster,
  with fresh approvals collected. If those peers cannot approve, stop:
  do not reissue it as a single-issuer credential, which would grant the
  same scopes without the approvals the original required. The system authority credential is the exception: bootstrap
  re-mints it on the next start when its stored signature does not verify
  as V2.
- **No mixed versions.** Do not run a pre-cutover binary against a
  database after the upgrade, alongside or as a rollback: it writes V1
  revocation signatures that no V2 node verifies, and the guarded
  revocation write cannot replace them.

The stored signature is `{"key_id_hex", "signature_hex"}`
(29,792 bytes, 59,584 hex characters). A verifier resolves the issuer's
SLH-DSA key from its own trust configuration, never from the credential.
The `key_id` is the issuer's whole identity: `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`
maps key IDs to public keys, each optionally limited to some of the roles
`credential_authority`, `revocation_authority` and `federation_authority`
and to a `valid_from`/`valid_until` window, and a node trusts its own key
for every role unless it pins it. An issuance verifies only under a key
holding `credential_authority` at `issued_at`; a revocation needs
`revocation_authority` at `revoked_at`. `.env.example` shows the format.

Claimed time (audit Slice 3 H2): `issued_at` is signer-claimed, so a
window checked only there lets a retired or compromised key whose pin is
retained sign new credentials backdated into its window. Fresh
acceptance therefore also requires the window to cover _now_ and refuses
future-dated `issued_at` (300 s clock skew): scope grants and quorum
acceptance use that rule, and co-signing during issuance additionally
requires `issued_at` within the last hour. Historical verification
against a retained closed-window pin stays possible and is labelled
claimed-time (`verdict: "VALID_CLAIMED_TIME"`, `time_anchor:
"claimed-time"`, `fresh_acceptance: false`) — never plain VALID. On
compromise, remove the pin: that refuses the key entirely, historical
verdicts included, and is the operator rule the split does not replace.

The signing key comes from `OLYMPUS_CREDENTIAL_PQ_KEY_FILE`, a persistent
128-byte raw FIPS 205 private key separate from the checkpoint key. Like
every signing key it must be persisted: a lost key leaves every
credential it signed unverifiable. In production a node without it
answers `503` to issue and revoke. A development node
(`OLYMPUS_ENV=development`) derives a stable key from a persisted
development secret instead. `.env.example` documents both variables.

The scope resolver in `auth.rs` grants scopes from a credential only when
this signature verifies under a trusted key whose window covers now, so
a credential with a missing, forged or untrusted signature — or one
backdated into a since-closed window — grants nothing.

### Quorum credentials (`OLY:SBT:QUORUM:V3`)

A federation quorum credential pins a roster of SLH-DSA keys and collects
one approval per member, as ADR-0048's
[Quorum approvals](../adr/ADR-0048-post-quantum-archival-suite.md#quorum-approvals)
defines:

```text
roster_entry = lp(suite) || lp(pubkey)
approval     = BLAKE3("OLY:SBT:QUORUM:V3" || lp(commit_id)
                      || u32be(threshold) || u32be(roster_size)
                      || Σ roster_entry)       # sorted, deduplicated
```

Both are pinned on the row (`quorum_pq_roster`, `quorum_pq_approvals`,
migration 0067). The roster is every key trusted for
`federation_authority` at issuance, this node's own included. Issuance
requires 2 ≤ M ≤ N and at least M valid approvals. A peer co-signs only
when the requester's own approval verifies over the same roster and the
peer pins the requester's key with `credential_authority` and lists the
credential type under `cosign_credential_types`. Verification rebuilds the
message from the row, counts at most one approval per roster member, and
requires one approval under a key trusted to issue at `issued_at`, so a
roster grafted onto the row by a database write cannot verify.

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
`issued_pq_signature` populated. The same JSON is what a verifier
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

A holder, lawyer, or auditor can verify a credential's issuer
signature against the issuer's public key by recomputing `commit_id`,
rebuilding the quorum policy from the credential's `quorum` object
(`threshold` and `pq_roster`; no quorum when `quorum` is absent), and
checking the SLH-DSA signature. That check covers the signature alone:
quorum approvals (`OLY:SBT:QUORUM:V3`) and revocation are separate
checks. Olympus pins this interoperability contract through the
Rust implementation in [`crates/olympus-crypto`](../../crates/olympus-crypto), the
maintained JavaScript verifier in
[`verifiers/javascript/`](../../verifiers/javascript/), and their shared test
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
key_id = BLAKE3("OLY:SBT:PQ:KEY:V1" || pinned_pq_pk)
assert key_id == pq_signature.key_id
# Explicit policy: never inferred from a missing roster alone.
if credential.quorum is None:
    policy = u8(0) || u32_be(0) || u32_be(0)
else:
    roster = sorted(set(credential.quorum.pq_roster))  # 64-byte keys
    policy = u8(1) || u32_be(credential.quorum.threshold) || u32_be(len(roster))
             || Σ (len32("slh-dsa-sha2-256s") || "slh-dsa-sha2-256s"
                   || len32(pk) || pk  for pk in roster)
issue_digest = BLAKE3("OLY:SBT:PQ:ISSUE:V2"
                      || len32("slh-dsa-sha2-256s") || "slh-dsa-sha2-256s"
                      || key_id || commit || policy)
assert slh_dsa_sha2_256s.verify(pinned_pq_pk, issue_digest,
                                pq_signature.signature,
                                context="OLY:SBT:PQ:ISSUE:V2")
# Signature only: check quorum approvals and revocation separately.
```

The JavaScript verifier (`verifiers/javascript/slh_dsa.js`) and the
Python client (`clients/python/src/olympus_manifest/slh_dsa.py`) verify
the SLH-DSA issue and revoke signatures, and the JavaScript verifier also
verifies V3 quorum approvals, all against `verifiers/test_vectors/sbt_pq_v2.json`.
Neither yet verifies a whole credential file end to end, and the Rust
offline verifier in `verifiers/rust` does not check SLH-DSA credential signatures yet.

## UI

Operators with an `admin`-scoped API key issue, list, revoke, and
re-verify credentials at `/credentials` in the desktop app. See
`app/public-ui/src/pages/CredentialsPage.tsx`.

## Bootstrap-minted authority credential

On first boot the federation also issues itself a single
`authority_sbt` credential (see `src-tauri/src/bootstrap.rs`
`ensure_system_sbt`), held by the system account (`user:<user_id>`,
which survives API-key rotation) and signed with its SLH-DSA credential
key. An authority credential issued to the retired `bjj:<x>:<y>` holder
no longer counts. A node without a credential SLH-DSA key
logs a warning and mints none, and an existing authority credential
without an SLH-DSA signature no longer counts: the next boot that has the
key mints a fresh one beside it.

## Mobile wallet presentation foundation

The SBT page can export a local `olympus-wallet-pass-draft/v1` JSON for
eligible plaintext press, FOIA, court-observer, and research credentials.
An operator must explicitly confirm the export; the page re-fetches the
admin-only credential and asks the node to check fresh acceptance (including
anchored revocation state) before preparing the draft. Private commitments,
system authority credentials, unsupported types, missing signatures,
revoked/expired credentials, and historical-only or unanchored verdicts
are excluded. No wallet account or third-party request is involved.

The allowlisted projection contains a fixed display label, optional
expiry, and the credential ID, commitment ID and issuer key ID. These
references are linkable; keep the draft private. It omits the holder key,
arbitrary details, issuer display string, signatures, private commitment
openings, API keys, node URLs and all wallet-provider secrets.

This is **not an installable pass or a signed credential export**. Its
status is always `requires_verification` and its QR payload is null.
A fresh node check is only a preparation gate, not a guarantee about a
later relying party's view. A wallet pass may be copied, and cannot prove
identity, possession, current validity or non-transferability by itself.
It must never grant scopes or replace the original credential and a
trusted freshness/revocation check.

Future Google Wallet, Samsung Wallet and Apple Wallet adapters should
take a separately authorized, freshly reverified credential reference,
use provider-specific pass-signing credentials (never the Olympus
issuer or checkpoint keys), and disclose only reviewed display data.
A public verification QR requires an explicit privacy-reviewed resolver,
not the admin-only credential read route or a loopback URL. Add revocation
and expiry updates and clearly display the last checked state; a saved
or offline pass must not imply current validity. Vendor onboarding,
certificates, provider calls, real QR issuance and wallet installation
are deliberately deferred.
