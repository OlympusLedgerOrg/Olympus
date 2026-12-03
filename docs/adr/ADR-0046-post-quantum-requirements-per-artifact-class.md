# ADR-0046: Post-quantum requirements per artifact class

**Status:** Proposed (2026-12-03). **Decision document only** — no code, no
dependency, no migration, no wire-format change.

**Builds on:** [ADR-0031](ADR-0031-transition-attestations-insert-only-ledger.md)
(transition attestations), [ADR-0044](ADR-0044-smt-root-attestation.md) (SMT
root attestation), [ADR-0035](ADR-0035-crypto-agility-signature-envelopes.md)
(hybrid signature envelopes), [ADR-0038](ADR-0038-experimental-post-quantum-hybrid-envelopes.md)
(experimental post-quantum envelopes), [ADR-0043](ADR-0043-local-secret-storage-and-recovery.md)
(local secret storage and recovery), [ADR-0045](ADR-0045-leave-groth16.md)
(leaving Groth16), and the "The Quantum Adversary" section of
[`docs/threat-model.md`](../threat-model.md).

## Context

Olympus has three post-quantum surfaces in three different states, and prose
has already blurred them.

**ADR-0035 is implemented and dormant.**
`crates/olympus-crypto/src/signature_envelope.rs` has a real v3 envelope: the
suite and the ordered algorithm list are inside the BLAKE3-256 signed digest,
so a signed hybrid envelope cannot be relabelled and a leg cannot be stripped.
Ed25519 is required; an ML-DSA-65 leg exists behind the `ml-dsa` feature, which
is off by default. No workspace `Cargo.toml` enables it: `crates/olympus-manifest`
enables `smt, signature-envelope`, and `src-tauri` enables
`signature-envelope`. `ml-dsa` 0.1.2 is held by a cargo-vet *exemption*, not an
audit.

**Two live consumers verify, and both are classical.**
`crates/olympus-manifest/src/content/header.rs::verify` — reached through
`Sidecar::load_authenticated` and the CLI's `dataset verify` — and
`src-tauri/src/api/middleware/signed_request.rs` both call
`envelope.verify(...)`. Both are classical today, and both **refuse a hybrid
suite outright**: with `ml-dsa` off, `HybridRequired` returns
`UnsupportedAlgorithm(MlDsa65)`
(`hybrid_suite_cannot_be_hybrid_verified_until_ml_dsa_exists`; the v7 audit's
A-P2-2). That refusal is fail-closed, so it is not a live hole. It is the
state the gate in §5 exists to keep, because on the day the feature is enabled
`header.rs::verify` would check the ML-DSA leg against the key the envelope
carries while pinning only Ed25519, and `signed_request.rs` would do the same.
`header.rs::verify` already takes a `trusted_key` for Ed25519; it must pin the
post-quantum key too, or stop carrying one. The correct call,
`verify_hybrid_with_keys`, exists and has no production caller. The
repository's own test
`a_substituted_pq_key_passes_unpinned_verify_but_not_the_pin` records what
happens on that day: an attacker can replace the post-quantum key and its
signature without touching the Ed25519 leg, and the unpinned check accepts it.

**ADR-0038 is a format and a vector set, not a feature.**
`verifiers/rust/tests/pq_envelope_vectors.rs` says it plainly: no experimental
primitive is linked. There is no ML-KEM code, no producer and no consumer.
**SLH-DSA is absent**; it appears once in ADR-0035 as future work.

**The offline verifiers are not equal.**
`verifiers/javascript/verify.js` checks Ed25519 and BJJ, but its only argument
is `--bundle`, and it reads the keys from the bundle; as invoked it proves
internal consistency, not authorship. `clients/python` does not check
signatures at all — its own docstring defers that to the Rust verifier.

**The threat model had no quantum adversary** until this ADR added one, and
the 2026-11-22 audit's status lines have partly aged: "no ML-DSA
implementation" and "no ML-DSA crate in `Cargo.lock`" are now false, while "no
shipped ML-DSA control" is still true.

**The gap is time.** A format that has never shipped is cheap to change. The
same format after the first artifact is emitted is a migration, a
compatibility window and a verifier change. The KEM composition and the digest
width are both in the first category today and in the second tomorrow.

**Plain terms.** A *digest* is a fingerprint: a short value computed from a
file that changes completely if the file changes. A *collision* is two
different files with the same fingerprint. A *preimage* is the file that
produced a given fingerprint. *Grover's algorithm* is a known quantum search
method, named after Lov Grover, that speeds up finding a preimage. *Hybrid*
means two different kinds of mathematics must both hold for a signature to
count. *Fail-closed* means the system says no when it is unsure. *ML-KEM*,
*ML-DSA* and *SLH-DSA* are the three new post-quantum standards: a padlock,
a signature, and a slower signature built only on fingerprints.

## Decision

### 1. One requirement per artifact class

A requirement is one of: **confidentiality** (the content must stay hidden for
a defined period), **future re-verification** (a verifier who was not present
must still be able to decide authenticity later), **both**, or **neither**
(the check is live and short-lived, or it is integrity of public data only).

| Artifact class | Required property | Today | Required post-quantum leg | Enforced at |
| --- | --- | --- | --- | --- |
| Ingest record leaf and SMT node | Integrity only, over time | BLAKE3-256 | None. No signature can raise the hash ceiling (§3). | None (hash-only; the ~85-bit bound in §3). |
| File-commit snapshot (`snapshot_root`) | Future re-verification | BJJ EdDSA-Poseidon over the signed Poseidon `snapshot_root` | SLH-DSA-SHA2-192s over the same root | Lazy-bundle read verifier. |
| Own checkpoint (`own_checkpoints`) | Future re-verification | BJJ EdDSA-Poseidon statement plus Ed25519 over the anchor hash | SLH-DSA-SHA2-192s sidecar over the same 32-byte anchor digest | Evidence verifier suite policy (new), plus pinned authority key. |
| Transition attestation (`OLY:SNAPSHOT:PERSIST:V1`, ADR-0031 §2, migration 0049) | Future re-verification | BJJ EdDSA-Poseidon over the `original_root → snapshot_root` digest | SLH-DSA-SHA2-192s over the same digest | Evidence verifier suite policy. |
| SMT root attestation (`OLY:SMT:ROOT:V1`, ADR-0044, migration 0060) | Future re-verification | BJJ EdDSA-Poseidon over the shard's `BLAKE3` root bound to `(ledger_root, tree_size)` | SLH-DSA-SHA2-192s over the same digest | Evidence verifier suite policy. |
| Peer checkpoint and federation gossip | Future re-verification, peer authenticity | BJJ statement plus a Tor onion identity (Ed25519) | SLH-DSA-SHA2-192s sidecar, and a post-quantum peer key in the peer registry | Federation receiver policy: a missing leg is a refusal, not a downgrade. |
| Checkpoint bundle (`olympus-checkpoint-bundle/v4`, v5 after ADR-0045) | Future re-verification | Ed25519, BJJ statement, BLAKE3 anchor | The checkpoint's SLH-DSA leg, carried in the bundle | Bundle verifier, Rust and JavaScript. |
| Record (zk) bundle, standalone | Future re-verification | BJJ `snapshot_sig` plus the inclusion proof | Its own SLH-DSA-SHA2-192s leg, because a standalone bundle may not carry the checkpoint | Bundle verifier. |
| Dataset header and sidecar (`olympus-manifest`) | Future re-verification | Ed25519; hybrid suite parse-only | ML-DSA-65 operational leg plus SLH-DSA-192s archival leg; **both** keys pinned | `DatasetHeader::verify`, the CLI, and the JavaScript verifier. |
| Redaction bundle | Future re-verification of the release decision | Ed25519 over the segment table, Pedersen and Poseidon commitments | SLH-DSA-SHA2-192s over the release statement | Redaction verifier. The **confidentiality** of the hidden content is a separate requirement this ADR does not meet (§4, §"Non-goals"). |
| SBT credential | Future re-verification and authorization | BJJ EdDSA over a `BLAKE3-XOF`-derived scalar (`m = BLAKE3-XOF(64) mod l`) | An issuer SLH-DSA-192s leg over the credential statement; ML-DSA-65 optional per signer | Trusted issuers (ADR-0041) plus the credential verifier. |
| Trust list (`TrustListSnapshotV1`, ADR-0041) | Future re-verification | BJJ EdDSA approvals over the 32-byte `snapshot_digest` | SLH-DSA-SHA2-192s over the same digest | Trust and quorum resolution, with pinned approval signers. |
| Federation quorum co-signature | Future re-verification | Explicit BJJ M-of-N set (the authoritative check) | ML-DSA-65 per signer (3,309 B each) **or** one issuer SLH-DSA-192s over the credential; never N × 16 KB by default | Credential verifier. |
| Signed admin request (`SignedRequestV1`) | Neither — live authorization (five-minute freshness, replay cache) | Ed25519, plus a dormant ML-DSA leg | None. If a hybrid leg is carried, both keys must be pinned. | Signed-request middleware. |
| Operator identity and API key | Neither — live authentication | API key derived from the BJJ private key; the BJJ **public** key is stored | None for the format. Identities must be re-rooted or rotated at the transition. | Authentication plus a rotation plan (open question). |
| Ceremony and protocol manifest | Future re-verification | Manifest digests with contributor and coordinator signatures | SLH-DSA-SHA2-192s over the manifest digest | Production ceremony gate. |
| Transferable post-quantum envelope (ADR-0038) | Confidentiality | Specification and conformance vectors only | Hybrid `X25519 + ML-KEM-768` (ML-KEM-1024 for high assurance), plus the hybrid signature | On implementation; no emission today. |
| Local secret store and backups (ADR-0043) | Confidentiality | Argon2id plus XChaCha20-Poly1305, which is post-quantum-fine; the passphrase is the weak spot | Optional ML-KEM recovery wrap of the data key; not required for the symmetric blob | ADR-0043 tiers. |
| Redaction and ZK privacy | Confidentiality of hidden content, over time | Pedersen and Poseidon commitments, Groth16 (leaving per ADR-0045) | **Not provided by ML-KEM or SLH-DSA.** It needs a post-quantum commitment and proof system. | Out of scope; a separate ADR. |
| Transport (loopback, Tor, TSA and Rekor HTTPS) | Confidentiality in transit | No post-quantum key exchange in the Olympus protocol; Tor's onion identity is Ed25519 | A post-quantum hybrid TLS group for any remote transfer of sensitive data; Tor is Tor's to change | Deployment, not the ledger. |

Two classes are deliberately marked **neither**. A signed admin request is
authorized now and expires in five minutes; it is not evidence, so a
post-quantum signature adds size and latency without adding a property. An
operator API key is live authentication, not an archival claim — but it is a
transition blocker, because the key is derived from the Baby Jubjub private key
while the public key is stored, so one future break of that curve yields a
working key for any identity that has not rotated. The requirement for those
identities is a rotation deadline; that is an operational process, not a
property these two algorithms provide.

### 2. Algorithm roles, and what is never asked of them

- **ML-KEM is confidentiality only.** It is a padlock, not a signature and not
  an identity. In the protocol it belongs in ADR-0038's envelopes and in
  ADR-0043's recovery wrap, nowhere else; the transport row is deployment,
  not the protocol.
- **ML-DSA-65 is the operational signature.** 3,309 bytes, roughly 0.26 ms to
  sign and 0.03 ms to verify. It fits high-frequency and short-lived work.
- **SLH-DSA-SHA2-192s is the archival signature.** 16,224 bytes, roughly
  1.04 s to sign and 0.86 ms to verify in Rust. Its security rests only on
  hash functions, which is the property a fifty-year claim needs. It belongs on
  roots and rare statements, never on per-record ingest or per-request signing.
  SLH-DSA-128s is the fallback only where size dominates and category 1 is
  acceptable; 256s is not justified while the digest is 256-bit (§3).
- **Every leg inside an ADR-0035 envelope signs the same domain-separated
  32-byte digest.** This reuses the v3 envelope: a new algorithm is a new
  suite name, and the suite and ordered algorithm list are inside the signed
  message. No new domain tag and no new signed field set is introduced here.
  Outside an envelope (checkpoint statements, SBT credentials, manifests), a
  leg signs that artifact's own statement.
- **Hybrid means both.** In every hybrid lane, a verifier that accepts one
  leg alone has chosen route one below. "Hybrid" describes the required check, not
  the optional one.
- **No algorithm is an identity.** A KEM key or a signature key proves a
  secret or a statement, never a person; the identity binding in ADR-0038 stays
  the model.

### 3. The ~2^85 ceiling, stated honestly

The record-level signed artifacts in this repository commit to a **32-byte
digest**: a BLAKE3 leaf hash, a BLAKE3 SMT root, the anchor digest, the
transition and SMT-root attestation digests, the Poseidon snapshot root, or
the ADR-0035 envelope message.
That digest is where the long-term ceiling lives — not in the signature scheme,
which cannot raise it. Two classes are different: an SBT credential signs a
64-byte `BLAKE3-XOF` output reduced mod the subgroup order, and a quorum
co-signature signs its own message; their collision posture is comparable but
is not this 32-byte figure, and their exact bound is an open question below.

- Classically, a 256-bit hash gives about 128-bit collision resistance.
- Against a quantum collision search, the best known cost is about **2^85**
  operations — roughly 4 × 10^25. Preimage search is halved by Grover (2^128
  instead of 2^256); collision search is not halved, it falls to about 2^85.
- A collision lets an attacker substitute one record for another under the same
  root, which is exactly the substitution an evidence system exists to detect.

Two consequences follow, and they are the point of this section.

1. **A post-quantum signature cannot raise this ceiling.** It stops a forged
   key; it does not make a 256-bit digest collision-resistant at 128 bits.
   SLH-DSA-256s over a 256-bit digest buys a label, not the property.
2. **Widening only the envelope digest would not raise record integrity.** The
   leaf hash and the SMT node hash are 256-bit too, so the tree's collision
   resistance stays at ~2^85. Raising the record-integrity ceiling means
   widening the ledger hash itself: leaf format, both SMTs, both offline
   verifiers and the Python client, plus both generated vector sets — the
   four-implementation rule in `AGENTS.md`.

**Decision:** this ADR accepts roughly **85-bit post-quantum collision
resistance** for signed artifacts and requires every post-quantum claim to say
so. It makes **no claim above that** for record integrity or for any signature
over a 256-bit digest. A 128-bit post-quantum claim requires a separate ADR
and a ledger-wide hash-format change; it is not part of this decision. The
classical 128-bit bar is unchanged. The bound must be printed next to the
claim, because a reader who assumes 128 bits will trust the evidence for
longer than its own assumptions support.

### 4. Verifier policy and pinned keys are preconditions, not follow-ups

A post-quantum leg only counts if the verifier **refuses anything weaker** and
**pins the key**. There are two ways past it.

- **Route one, after the machine exists.** An attacker recovers an Ed25519
  private key from a public key recorded today, builds a fresh classical-only
  envelope over the same digest, and sends it. A verifier that accepts the
  classical suite alone accepts it, and the post-quantum leg is never seen.
- **Route two, the day the feature is enabled.** An attacker keeps an honest
  hybrid envelope and replaces only the post-quantum key and its signature.
  The Ed25519 leg still verifies, because the signed message covers the suite
  and the algorithm list but not the key bytes. A verifier that checks the
  post-quantum leg against the key the envelope carries accepts it. This is
  **not live today**: with `ml-dsa` off, both live paths refuse a hybrid
  suite with `UnsupportedAlgorithm(MlDsa65)`. It becomes live the moment the
  feature is enabled before the pinned call lands.

So the rule has two halves, and it needs both: a **minimum suite per artifact
class**, fail-closed, and **pinned keys** resolved from an authenticated
source. `verify_hybrid_with_keys` is that call; the unpinned `verify` is not.
`header.rs::verify` and `signed_request.rs` must use the pinned call before
the `ml-dsa` feature is enabled, because enabling it first would make route
two live on the two paths that already parse hybrid suites. The JavaScript
verifier must gain a trusted-key argument for the same reason. In the CLI,
`--public-key` — not the self-consistent `--key-id` — is the trust input.

### 5. Gates before any emission

No post-quantum leg is emitted for an artifact class in §1 until all of these
hold:

1. this ADR is accepted;
2. the minimum-suite policy and the pinned-key calls are implemented and
   tested in every verifier named above, Rust and JavaScript;
3. the conformance vectors exist, and Rust and JavaScript agree on them;
4. the owner has approved each new dependency (`ml-kem`, `slh-dsa`, and any
   JavaScript equivalent) and its audit posture is recorded, as `ml-dsa`'s is;
5. ADR-0038 is amended to the hybrid KEM in §1, while nothing emits that
   format.

Until then, the `ml-dsa` feature stays off, and the experimental suites stay
`experimental: true`.

### 6. Documentation corrections

- The v7 audit's "No code path signs hybrid (`sign_ed25519` is the only
  constructor), and no ML-DSA crate appears in `Cargo.lock`" is stale on both
  halves: `sign_hybrid_ed25519_ml_dsa_65` exists behind the feature, and
  `ml-dsa` 0.1.2 is pinned. Its "no shipped ML-DSA control" is still true.
  ADR-0035's "nothing in Olympus enables the feature or emits hybrid
  envelopes yet" is still true and must stay.
- ADR-0038's status should distinguish "format agreed, vectors exist" from
  "implemented".

## Consequences

- No migration, no hash change, no wire change and no new dependency in this
  ADR. It is docs only, and it is a separate PR from any implementation.
- The ceiling is now an explicit, checkable statement: any 128-bit claim, or
  any document that omits the bound, is a defect.
- Nothing is at risk today: the feature is off and both live paths refuse a
  hybrid suite. The gate exists so the feature cannot be switched on first.
- The verifier policy becomes the gate that makes every later algorithm
  meaningful; without it, the algorithms are decoration.
- Operator identities need a rotation or re-rooting plan at the transition,
  or a future break of the stored Baby Jubjub public key yields a working API
  key.
- The first implementation PR after this is crypto-sensitive: it changes
  verification semantics, it is its own PR, and it needs top-tier review
  under `AGENTS.md`.

## Alternatives considered

- **ML-DSA only.** Rejected as archival: a lattice assumption is newer and
  less battle-tested than a hash. Kept as the operational signature.
- **SLH-DSA only.** Rejected as universal: too slow and too large for
  requests and per-record paths. Kept as the archival signature.
- **Both, with roles.** Chosen, per §2.
- **Do nothing until a quantum computer exists.** Rejected: the format and
  digest decisions are cheap now and expensive after emission, and the
  unpinned verifier becomes live the day the feature is enabled.
- **Widen the digest now.** Deferred, not rejected: widening only the
  envelope does not raise record integrity (§3), and widening the ledger hash
  is a ledger-wide change that needs its own ADR.
- **Use a KEM as an identity or a signature.** Rejected: category error, and
  ADR-0038 already says so.

## Open questions

- Whether a standalone record bundle carries its own SLH-DSA leg (the
  recommendation here) or references a post-quantum-signed checkpoint root.
- The post-quantum shape of a quorum: per-signer ML-DSA, one issuer SLH-DSA,
  or both.
- Whether federal or national-security-adjacent deployment is a goal. If it is,
  CNSA 2.0 requires ML-DSA-87 and ML-KEM-1024, and explicitly does not
  approve SLH-DSA for any national-security use.
- Whether a 128-bit post-quantum claim is ever required; if so, the ledger
  hash width, and then a separate ADR.
- Where the new keys are stored: the ADR-0043 tiers, not a new store.
- Whether the JavaScript verifier's trusted-key input should be a path, a
  fingerprint, or the trust-list format from ADR-0041.

## Non-goals

This ADR does not:

- write code, add a dependency, change a hash, a domain tag, a wire format, a
  migration, or the ZK layer;
- change the leaf hash, the SMT, canonical JSON, Groth16/ADR-0045, or any
  existing signature domain;
- claim that Olympus is post-quantum, or that any artifact is protected above
  the bound in §3;
- claim CNSA 2.0 compliance;
- move redaction or ZK privacy to a post-quantum footing;
- make SLH-DSA a replacement for the explicit quorum signature set, which
  remains authoritative.

## References

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
- FIPS 204, *Module-Lattice-Based Digital Signature Standard*.
- FIPS 205, *Stateless Hash-Based Digital Signature Standard*.
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final,
  October 2026): deprecate quantum-vulnerable public-key cryptography after
  2030, disallow after 2035.
- NSA, *CNSA 2.0 and Quantum Computing FAQ* v2.2 (October 2026): ML-KEM-1024
  and ML-DSA-87, LMS/XMSS for firmware; SLH-DSA is not approved for any
  national-security use.
- RustCrypto `ml-kem` 0.3.4 and `slh-dsa` 0.1.0 — both unaudited, both
  dependency-approval items.
