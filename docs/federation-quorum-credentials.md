# M-of-N Federation Quorum Credentials

_Audience: operators and developers. For the operational runbook context see
[`docs/federation.md`](federation.md) §7; for the next-phase ZK gating decision
see the [Design Rationale & Gating Decision](#appendix-design-rationale--gating-decision) appendix below._

## Motivation

Olympus credentials (SBTs, `src-tauri/src/api/credentials/`) are normally
signed by a single BJJ authority key. For high-stakes credential types a single
issuing key is a single point of compromise. This feature lets a credential
require an **M-of-N federation quorum**: `M` of a pinned set of `N` known
federation signers must co-sign before the credential is considered valid.

This is the natural evolution of the federation that already exists — the same
Baby Jubjub EdDSA-Poseidon primitive that signs checkpoints
(`zk::witness::baby_jubjub`), the same pinned-peer trust model (`peer_nodes`),
no new chain dependency, and it works offline. A holder of the `N` public keys
re-verifies the quorum with no node contact.

## Trust model

- **N (the signer set)** = the issuing node's BJJ authority key + every
  `trusted` peer's pinned authority key (`peer_nodes`), assembled at issue time
  by `quorum::trusted_signer_set`. It is **pinned on the credential row**
  (`key_credentials.quorum_signers`, JSONB) so verification is reproducible even
  if federation membership later changes — exactly like the single-issuer
  `issuer_pubkey_{x,y}` columns.
- **M (the threshold)** = `quorum_threshold` on the request, defaulting to
  `OLYMPUS_FEDERATION_QUORUM_THRESHOLD`. Pinned on the row. A genuine quorum
  requires `2 ≤ M ≤ N` and `N ≥ 2`; 1-of-N credentials are rejected.
- A credential is valid iff `M` **distinct** members of the pinned set have a
  signature that verifies over the quorum message. Fail-closed throughout: an
  unknown signer, a non-member signature, a duplicate signer, or any parse
  failure simply doesn't count toward the quorum.

## Message domain

Every quorum signer signs the same field element:

```text
quorum_msg = Fr_le( BLAKE3("OLY:SBT:QUORUM:V2" | len(commit_id_hex) || commit_id_hex) )
```

The `OLY:SBT:QUORUM:V2` tag keeps a quorum co-signature structurally disjoint
from a single-issuer signature (over the bare `commit_id`) and from a
revocation signature (`OLY:SBT:REVOKE:V1`). A signature minted in one role can
never be replayed in another. `commit_id` itself length-prefixes every
component, so it already binds `(holder, type, issued_at, details|commitment)`.

## Issuance flow

`POST /credentials` with `{"quorum": true, "quorum_threshold": M}`:

1. Compute `commit_id` (plaintext details, or the Pedersen commitment for
   `commit: true` rows) — unchanged from the single-sig path. The single-issuer
   signature is still produced and stored, but a row marked as quorum-backed
   grants no scopes unless its pinned M-of-N signatures also verify and the
   trusted issuer anchors that exact signer set and threshold.
2. Assemble the pinned signer set `N`.
3. The issuing node signs `quorum_msg` with its authority key — this is both one
   of the `N` signatures and the authentication token for the co-sign requests.
4. **Collect peer co-signatures over Tor** (`federation::cosign::collect_cosignatures`):
   for each trusted peer, `POST /federation/cosign`. Each returned signature is
   verified against the peer's *pinned* pubkey before counting — a peer can only
   contribute a signature attributed to its registered identity. Collection
   stops once the threshold is reached.
5. Verify `valid ≥ M` (`quorum::verify_quorum`). If not, **fail closed with
   `409 Conflict`** — nothing partial is accepted.
6. Persist `quorum_threshold`, `quorum_signers` on the row and the collected
   signatures in `credential_quorum_signatures`.
7. Best-effort: build the ZK quorum proof (see below) and store it.

### The co-sign endpoint (`POST /federation/cosign`)

Peer-facing, Tor-exposed, **no API key** — authenticated cryptographically. A
co-signer:

1. Independently **recomputes `commit_id`** from the request fields (it never
   signs an opaque digest it didn't derive) and rejects a mismatch.
2. Verifies the requester's quorum signature over `quorum_msg`.
3. Checks the requester is one of *its own* active trusted peers and the
   requested `credential_type` appears in that peer's explicit
   `cosign_credential_types` policy. Empty policy is fail-closed.
4. Only then signs `quorum_msg` with its authority key and returns the
   signature.

This means each node applies its own membership and issuance policy: it only
co-signs types its operator explicitly authorized for that trusted peer.

## Verification

`POST /credentials/{id}/verify` and API-key scope resolution load the pinned
signer set + stored signatures, recompute `commit_id`, and run
`quorum::verify_quorum`. The
response carries `quorum: {threshold, total_signers, valid_signatures,
satisfied}`. This is the authoritative check and needs no federation feature —
any party with the pinned pubkeys can replicate it offline.

## No ZK attestation (removed by ADR-0045)

There used to be a feature-gated `federation_quorum` Groth16 circuit meant to
prove "≥ M of these N pinned signers co-signed" without revealing which subset
signed. It never had a trusted setup and nothing read its proofs, and ADR-0045
removed it with its `quorum-circuit` feature. Its hiding goal protected
nothing: the node stores every co-signature in clear in
`credential_quorum_signatures`. The explicit signature set above is the only
quorum mechanism, and there is no limit on `N` beyond what issuance validates.

## Schema (migration 0032)

- `key_credentials.quorum_threshold INTEGER` — `M`; NULL on single-sig rows.
- `key_credentials.quorum_signers JSONB` — pinned `N` set.
- `key_credentials.quorum_proof JSONB` / `quorum_proof_signals JSONB` — no
  longer written (the circuit was removed by ADR-0045); dropped in ADR-0045's
  final column migration.
- `credential_quorum_signatures` — one row per `(credential, signer)`; the
  UNIQUE constraint makes a double-submitted signer a no-op.

## Configuration

- `OLYMPUS_FEDERATION_QUORUM_THRESHOLD` — default `M`; issuance requires
  `2 ≤ M ≤ N`.
- Build features: `federation` (peer co-sign transport).

---

## Appendix: Design Rationale & Gating Decision

_Folded in from the 2026-05-26 design/gating audit record (consolidated here per security audit V4). The explicit M-of-N signature-set quorum is production code — always compiled and unit-tested. The privacy-preserving ZK attestation (`federation_quorum` circuit) that this record gated as next-phase was later removed by ADR-0045._

## Why this design (not EVM / not a new chain)

The federation already has multi-node checkpoint gossip + equivocation
detection over Tor, all built on Baby Jubjub EdDSA-Poseidon. The natural
evolution of "make credential issuance harder to compromise" is **M-of-N
federation co-signing using the cryptography already in the stack** — not an
on-chain multisig. It works offline, has no chain dependency, and the existing
`peer_nodes` trust model supplies the signer set.

## Two layers, two trust postures

| Layer | What it proves | Status | Trust |
|-------|----------------|--------|-------|
| Explicit signature set (`crate::quorum`) | `M` distinct pinned signers each produced a valid BJJ-EdDSA signature over the quorum message | **Production** — always compiled, unit-tested | Authoritative |
| ZK quorum proof (`federation_quorum` circuit) | `≥ M of N` signed **without revealing which** | **Removed** (ADR-0045) — never had a trusted setup | — |

The explicit set is the only mechanism. The ZK proof was planned as an optional
privacy layer hiding *which* peers signed, but the node stores every
co-signature in clear, so it would have hidden nothing; ADR-0045 removed it.

## Security properties (explicit set)

- **Domain separation.** Quorum co-signatures use the `OLY:SBT:QUORUM:V2` tag,
  disjoint from single-issuer (bare `commit_id`) and revocation
  (`OLY:SBT:REVOKE:V1`) signatures. No cross-role replay.
- **Pinned set.** `N` and `M` are frozen on the row at issue time → verification
  is reproducible and independent of later membership changes.
- **Distinctness.** Signers are de-duplicated by canonical (`Fr`-normalised)
  identity, so one signer can't satisfy a threshold of two.
- **Fail-closed.** Non-member signatures, malformed fields, and non-canonical
  encodings are dropped, never counted. An empty/corrupt pinned set yields zero
  valid signatures → not satisfied.
- **Subgroup / malleability guards.** Each signature goes through
  `baby_jubjub::verify_signature`, which enforces R8 + pubkey prime-order
  subgroup membership and a canonical `S < l` bound (audit C-1 hardening).
- **Co-sign authorization.** A node only co-signs for active issuers in *its
  own* trusted-peer set when the credential type is explicitly allowed by that
  peer's local `cosign_credential_types` policy, and always recomputes
  `commit_id` itself — it never signs an opaque digest. The requester's own
  quorum signature authenticates the request.
