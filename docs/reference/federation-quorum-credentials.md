# M-of-N Federation Quorum Credentials

_Audience: operators and developers. For the operational runbook context see
[`docs/guides/federation.md`](../guides/federation.md) §7; for why the design looks like this see
the [Design rationale](#appendix-design-rationale) appendix below._

## Motivation

Olympus credentials (SBTs, `src-tauri/src/api/credentials/`) are normally
signed by one SLH-DSA-SHA2-256s issuer key (ADR-0048 step 3). For high-stakes
credential types a single issuing key is a single point of compromise. This
feature lets a credential require an **M-of-N federation quorum**: `M` members
of a pinned roster of `N` SLH-DSA keys must each approve the credential before
it is valid.

It uses the same post-quantum signature suite as every other credential
signature, the same trust configuration (`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`),
no chain, and it works offline: anyone holding the roster and an independently
pinned set of trusted issuer keys re-verifies the quorum with no node contact.
Baby Jubjub plays no part; the V2 co-signatures and their table were dropped by
migration `0069`.

## Trust model

- **Signers are SLH-DSA keys, named by key ID.** A key ID is
  `BLAKE3("OLY:SBT:PQ:KEY:V1" || pk)`. Public keys come from
  `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` (keyed by key ID, with optional `roles`
  and a `valid_from`/`valid_until` window) or this node's own key — never from
  the credential row. The peer table supplies onion addresses for co-sign
  requests, not identities.
- **N (the roster)** is every key holding the `federation_authority` role at
  issue time (`pq::federation_roster`). The issuing node's own key must be on
  it, or issuance answers `422`. The roster is **pinned on the row**
  (`key_credentials.quorum_pq_roster`, lowercase hex public keys) and is
  sorted and deduplicated before it is signed, so verification is
  reproducible after federation membership changes.
- **M (the threshold)** is `quorum_threshold` on the request, defaulting to
  `OLYMPUS_FEDERATION_QUORUM_THRESHOLD`, and is pinned on the row. A genuine
  quorum requires `2 ≤ M ≤ N ≤ 10`; anything else is `422` at issuance and
  invalid at verification.
- **Acceptance** needs at least `M` distinct roster members whose approvals
  verify **and** one of those approvals made by a key trusted to issue
  (`credential_authority`) at `issued_at`. That issuer anchor is what stops a
  database-tier attacker from grafting their own roster and approvals onto a
  genuine credential (audit H-1). Fail closed throughout: a non-member, a
  duplicate key ID, a malformed field, or more approvals than roster members
  never counts toward the quorum.

## Message domain

Every roster member signs the same 32-byte digest:

```text
approval_msg = BLAKE3(
    "OLY:SBT:QUORUM:V3"
    || lp(commit_id)
    || u32_be(M)
    || u32_be(N)
    || Σ over the sorted, deduplicated roster: lp("slh-dsa-sha2-256s") || lp(pk)
)
```

`lp(·)` is a `u32` big-endian length prefix and `commit_id` is the raw 32-byte
digest. Each approval is one SLH-DSA-SHA2-256s signature with
`OLY:SBT:QUORUM:V3` also used as the FIPS 205 context string
(`crates/olympus-crypto/src/sbt_pq.rs`).

Binding `M` and the roster means neither can be altered after issuance
without invalidating every approval (audit R3-01). The domain keeps an approval
disjoint from an issuance signature (`OLY:SBT:PQ:ISSUE:V2`) and a revocation
signature (`OLY:SBT:PQ:REVOKE:V2`), so a signature made in one role can never
be replayed in another. **Do not build a verifier from a shortened form of this
preimage**: omitting any field gives a different digest and rejects every valid
approval.

## Issuance flow

`POST /credentials` with `{"quorum": true, "quorum_threshold": M}`:

1. Compute `commit_id` exactly as for a single-issuer credential: over the
   plaintext `details` (`OLY:SBT:V1`), or over the BLAKE3 version 2 commitment
   for `commit: true` rows (`OLY:SBT:COMMIT-BIND:V2`). The issuer's
   `OLY:SBT:PQ:ISSUE:V2` signature is produced after the quorum is built
   and before the row is stored; it is stored with the quorum columns and
   binds this credential's quorum policy (threshold and roster, audit M8),
   so nulling the quorum columns later breaks the issuer signature instead
   of downgrading the credential.
2. Assemble the roster from the `federation_authority` pins plus this node,
   and check `2 ≤ M ≤ N ≤ 10`.
3. The issuing node signs `approval_msg` with its credential key. That
   approval counts toward the quorum and authenticates the co-sign requests.
4. **Collect peer approvals over Tor** (`federation::cosign::collect_cosignatures`,
   `federation` builds only): for each trusted peer, `POST /federation/cosign`.
   Each returned approval is verified against the roster before it counts, once
   per key ID. Collection stops once the threshold is reached.
5. If fewer than `M` approvals verify, issuance **fails closed with
   `409 Conflict`**; nothing partial is stored.
6. Persist `quorum_threshold`, `quorum_pq_roster` and `quorum_pq_approvals` on
   the row in the same insert as the credential.

### The co-sign endpoint (`POST /federation/cosign`)

Peer-facing, Tor-exposed, **no API key**: it is authenticated
cryptographically. A co-signer:

1. Independently **recomputes `commit_id`** from the request fields
   (`holder_key`, `credential_type`, `issued_at_unix`, and either `details` or
   the version 2 `commitment` hex) and refuses a mismatch. It never signs a
   digest it did not derive. The retired Pedersen `commitment_x`/`commitment_y`
   fields are refused as unknown.
2. Refuses a roster over 10 entries before decoding any key.
3. Authenticates the requester: the request's `requester_approval` must verify
   over this `commit_id`, threshold and roster from a roster member, and that
   key must be pinned here, hold `credential_authority` both at `issued_at` and
   now, list the `credential_type` under its `cosign_credential_types`, and
   `issued_at` must be within the last hour. An unlisted type, a bare pin, or
   this node's own unpinned key is refused.
4. Approves only a roster that contains its own key.
5. Applies its responder policy (`federation::cosign_policy`): every roster
   member must be a `federation_authority` pin or this node, duplicates are
   refused, and `M` must be at or above this node's configured threshold. A
   requester therefore cannot obtain this node's approval under a Sybil-padded
   roster or a lowered threshold. Refusals carry a stable `reason` code
   (`unknown_roster_member`, `threshold_below_local_minimum`, …) and are logged
   with the roster hash.
6. Signs under a per-requester budget of 20 requests a minute (`429` beyond it)
   and a shared two-permit signing semaphore (10 s queue, then `503`), and
   returns `{"approval": {"key_id_hex", "signature_hex"}}`.

Each node therefore applies its own membership and issuance policy: it only
co-signs the credential types its operator listed for that requester's key.

## Verification

`POST /credentials/{id}/verify` reads the pinned roster, threshold and
approvals from the row and reports
`quorum: {threshold, roster_size, valid_approvals, satisfied, issuer_anchored,
rejection}`. The credential is `valid` only when the quorum is satisfied and
anchored and its roster meets the `M ≥ 2` over `N ≥ 2` bounds, on top of the
single-issuer checks (issuer signature, trusted issuer, not revoked, not
expired). The verdict is `VALID_CLAIMED_TIME`, never plain `VALID`, because
`issued_at` is signer-claimed.

API-key scope resolution (`auth.rs`) uses the fresh form: the issuer anchor's
window must also cover now. `OLYMPUS_FEDERATION_QUORUM_THRESHOLD` is read only
at issuance, never at verification.

Offline, the JavaScript (`verifiers/javascript/slh_dsa.js`, `verifySbtQuorumV3`)
and Python (`clients/python/src/olympus_manifest/slh_dsa.py`,
`verify_sbt_quorum_v3`) readers apply the same rules from the pinned roster,
threshold and approvals. Both require a non-empty trusted-issuer set supplied
by the caller and fail closed without one; accept only when the result reports
`accepted`.

## Schema

- `key_credentials.quorum_threshold INTEGER`: `M`; NULL on single-issuer rows
  (migration `0032`).
- `key_credentials.quorum_pq_roster JSONB`: the pinned roster, an array of
  lowercase hex SLH-DSA public keys (migration `0067`).
- `key_credentials.quorum_pq_approvals JSONB`: the approvals, an array of
  `{key_id_hex, signature_hex}` (migration `0067`). A `CHECK` requires both
  arrays together with a threshold.
- Migration `0069` dropped the Baby Jubjub `quorum_signers` column and the
  `credential_quorum_signatures` table. A quorum row from before migration
  `0067` has no V3 roster and no longer verifies; there is no bridge.

## Configuration

- `OLYMPUS_CREDENTIAL_PQ_KEY_FILE`: this node's credential signing key.
- `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`: the pins. `federation_authority` keys
  form the roster; `cosign_credential_types` on a pin lists the types this node
  co-signs at that key's request (none by default). `.env.example` gives the
  full shape.
- `OLYMPUS_FEDERATION_QUORUM_THRESHOLD`: default `M`; issuance requires
  `2 ≤ M ≤ N`.
- Build features: `federation` (peer co-sign transport). Without it a quorum
  credential can only collect the local approval, so it cannot reach `M ≥ 2`.

---

## Appendix: Design rationale

_Folded in from the 2026-05-26 design/gating audit record (consolidated here per
security audit V4), and updated for ADR-0048: the quorum moved from Baby Jubjub
EdDSA-Poseidon (V2) to SLH-DSA (V3), and the ZK attestation was removed by
ADR-0045._

### Why this design (not EVM, not a new chain)

The federation already gossips and co-signs checkpoints between pinned peers
over Tor. Making credential issuance harder to compromise is **M-of-N
federation co-signing with the signature suite already in the stack**, not an
on-chain multisig. It works offline, has no chain dependency, and the same
pinned-key trust configuration supplies the roster.

### One layer

| Layer | What it proves | Status | Trust |
|-------|----------------|--------|-------|
| Explicit approval set (`OLY:SBT:QUORUM:V3`) | `M` distinct roster members each signed the approval message, and one of them is a trusted issuer | **Production**, always compiled, unit-tested | Authoritative |
| ZK quorum proof (`federation_quorum` circuit) | `≥ M of N` signed **without revealing which** | **Removed** (ADR-0045), never had a trusted setup | None |

The ZK proof was planned as a privacy layer hiding *which* peers signed, but
the node stores every approval in clear, so it would have hidden nothing.

### Security properties

- **Domain separation.** `OLY:SBT:QUORUM:V3` is disjoint from issuance and
  revocation signatures and is also the FIPS 205 context. No cross-role replay.
- **Pinned and bound roster.** `N` and `M` are frozen on the row and inside
  every approval, so verification is reproducible and a later edit to either
  invalidates all approvals.
- **Issuer anchor.** A satisfied count is not enough: one counted approval
  must come from a key trusted to issue at `issued_at`, so a grafted roster
  counts but is never accepted.
- **Distinctness.** Approvals count once per key ID, so one key cannot
  satisfy a threshold of two.
- **Fail-closed.** Non-member approvals, malformed fields and oversized
  approval sets are dropped or refused, never counted. An empty or corrupt
  roster yields zero valid approvals.
- **Co-sign authorization.** A node only approves for pinned requesters whose
  pin lists the credential type, under its own roster and threshold policy, and
  always recomputes `commit_id` itself.
