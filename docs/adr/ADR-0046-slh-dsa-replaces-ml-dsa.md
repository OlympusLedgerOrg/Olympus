# ADR-0046: SLH-DSA replaces ML-DSA, and signs every checkpoint

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-03
**Supersedes (on acceptance):** the ML-DSA legs of ADR-0035 and ADR-0038.
ADR-0038's ML-KEM and HKDF/AEAD choices are unchanged.
**Relates to:** ADR-0045 (leave Groth16), ADR-0033 (checkpoint quorum),
ADR-0041 (trust-list rotation).

## Context

ADR-0035 and ADR-0038 added ML-DSA (FIPS 204) as the post-quantum leg of a
hybrid signature, always paired with Ed25519. The owner wants a hash-based
post-quantum signature instead: SLH-DSA (FIPS 205), whose security reduces to
the hash function and needs no lattice assumption. The owner also wants it on
checkpoints, which today carry only BJJ signatures.

Findings from the source, against `origin/main` at `3bd5c5c`:

- **ML-DSA is not load-bearing anywhere.** The `ml-dsa` feature of
  `olympus-crypto` is off by default (`crates/olympus-crypto/Cargo.toml`), and
  without it `HybridRequired` fails closed with `UnsupportedAlgorithm`. The
  signed-request middleware turns that into a 401, "ML-DSA-65 verification is
  not enabled" (`src-tauri/src/api/middleware/signed_request.rs:666-667`). No
  checkpoint, attestation, SBT or bundle path uses the envelope.
- **Where ML-DSA is named**, and so what removal touches:
  `crates/olympus-crypto/src/signature_envelope.rs` (the `MlDsa65` algorithm,
  the `hybrid-ed25519-ml-dsa-65` suite, `MlDsa65SigningKey`, the feature and
  the `ml-dsa` 0.1.2 dependency), `crates/olympus-manifest/src/content/header.rs`
  (the `ml_dsa_65_key_id` wire field and the suite string),
  `crates/olympus-manifest/src/content/sidecar.rs`, `clients/cli/src/dataset.rs`,
  `verifiers/test_vectors/pq_envelope_v1.json` with its Rust and JavaScript
  tests, and the `ml-dsa` exemption in `supply-chain/config.toml`.
- **Checkpoints are signed by BJJ only.** The statement signature, the ADR-0031
  `TransitionAttestation` and the ADR-0044 `SmtRootAttestation` are all BJJ.
  ADR-0033 adds BJJ quorum co-signatures. BJJ is an elliptic curve, so a
  quantum attacker can forge all of them. ADR-0035's Ed25519 envelope is not
  used on checkpoints.

## Decision

1. **Remove ML-DSA.** Delete the `ml-dsa` feature and dependency, the
   `MlDsa65` algorithm and suite, `MlDsa65SigningKey`, the manifest header's
   `ml_dsa_65_key_id`, the vectors that name it, and the supply-chain
   exemption. Nothing ships on it, so there is no migration path to preserve.
2. **Add SLH-DSA as the post-quantum leg.** The envelope suite becomes
   `hybrid-ed25519-slh-dsa-<parameter set>`. Both legs must verify, as today.
   The ADR-0035 message construction, domain separation and the rule that the
   suite is inside the signed message are unchanged. SLH-DSA is called with a
   context string equal to the envelope prefix, as the ML-DSA leg was.
3. **Every own-checkpoint carries one SLH-DSA signature**, in addition to the
   BJJ signatures it has today. It signs a single digest, under a new
   domain tag `OLY:CHECKPOINT:PQ:V1`, that binds the same statement the BJJ
   statement signature covers, together with the `TransitionAttestation` and
   `SmtRootAttestation` messages. One signature per row, not one per
   attestation, so the extra bytes are paid once. The exact preimage framing is
   fixed in the implementation PR and then pinned by vectors.
4. **The checkpoint rule is AND, and mandatory.** A verifier accepts a
   checkpoint only if the BJJ signatures and the SLH-DSA signature all verify
   against pinned keys. A missing SLH-DSA signature is a rejection, not a
   downgrade. BJJ remains mandatory for the first wire v4 and bundle v5
   release. This AND rule is one verification path with two required
   signatures, not a legacy compatibility path: under wire v4 a
   classical-only checkpoint is rejected, and
   [ADR-0048's acceptance scope](ADR-0048-post-quantum-archival-suite.md#acceptance-scope)
   records the pre-v1 cutover. [ADR-0048](ADR-0048-post-quantum-archival-suite.md)
   supersedes its retention for the final archival format and defines the
   SBT and quorum transition.
5. **The SLH-DSA key is pinned and persisted.** Its public key (32 to 64 bytes,
   by parameter set) goes in the trust list under ADR-0041's role-separated
   rotation. The signing key follows the same rule as the Ed25519 and BJJ
   keys: it must be persisted, because a regenerated key cannot re-sign
   history. A node that cannot load it emits no checkpoints, the same posture
   as a missing BJJ key.
6. **The signature is part of the first wire v4 and bundle v5 release.**
   ADR-0045 proposes that federation wire v4 and checkpoint bundle v5 be
   breaking changes; this ADR does not introduce that break. They are defined to carry the SLH-DSA signature and its key id
   as required fields. A producer cannot emit a v4 or v5 artifact without
   them, and a verifier rejects one that lacks them. There is no release in
   which the new formats exist but the signature is optional or absent, so no
   artifact produced in a gap can fail verification when the requirement
   starts. Checkpoint signing therefore merges before, or in the same release
   as, the format change. If ADR-0045 step 4 is ready first, it carries this
   change too, as stacked PRs released together.

### Existing checkpoints and bundles

This applies before production, where ADR-0045 already treats stored data as
dev-only and needs no backfill.

- Every checkpoint row and bundle that exists today is BJJ-only. After the
  cutover those rows are not gossiped, not exported, and rejected by verifiers
  of the new formats. A v5 bundle verifier does not accept a v4 bundle
  (ADR-0045). The rows stay in the database for local audit and are not
  verifiable under the new rules.
- There is no retroactive signing. An SLH-DSA signature made now over an old
  checkpoint proves only that the key holder signs it now. It carries no
  evidence of when the checkpoint was made, so it adds nothing a verifier could
  use (see "Key eligibility" below).
- The append-only chain continues. The first new-format checkpoint builds on
  the same ledger state and carries the ADR-0031 transition attestation as
  usual.
- After production, any change of this kind needs its own dual-version
  decision. This ADR does not design one.

### Parameter set

[ADR-0048](ADR-0048-post-quantum-archival-suite.md), as amended on
2026-12-10, selects **SLH-DSA-SHA2-256s** (FIPS 205 category 5,
29,792-byte signature, 64-byte public key) for the archival checkpoint
suite, including the first hybrid checkpoint format. It is what
`olympus-crypto`'s `checkpoint_pq` and signature envelope implement. The
2026-12-06 text selected SHA2-192s; the amendment records why that changed.
The `s` variant favors signature size for infrequent checkpoints. The sizes
below are for comparison; measured bundle sizes are in
[`docs/benchmarks/slh-dsa-parameter-sets.md`](../benchmarks/slh-dsa-parameter-sets.md).

| Set (SHA2 or SHAKE) | Public key | Signature | NIST category |
| ------------------- | ---------- | --------- | ------------- |
| 128s                | 32 B       | 7,856 B   | 1             |
| 128f                | 32 B       | 17,088 B  | 1             |
| 192s                | 48 B       | 16,224 B  | 3             |
| 192f                | 48 B       | 35,664 B  | 3             |
| 256s                | 64 B       | 29,792 B  | 5             |
| 256f                | 64 B       | 49,856 B  | 5             |

### Signing mode

FIPS 205 prefers hedged (randomized) signing and permits a deterministic
variant. The ML-DSA leg signed deterministically from a seed so its vectors
reproduce. Hedged SLH-DSA signatures do not reproduce, so the vectors pin
verification only: fixed `(public key, message, signature)` triples, plus
negative cases that mutate one byte of each. The implementation PR states which
mode the producer uses and why.

## Pinning

Three things are pinned, so that no signature check depends on input the
signer controls, no upgrade changes behaviour silently, and no implementation
drifts from the others.

### Key pins

- Verifiers take the Ed25519 and SLH-DSA public keys from the trust list
  (ADR-0041), never from the envelope or the checkpoint. The current
  `SignatureVerificationMode::HybridRequired` verifies the post-quantum leg
  against the key carried in the envelope, and its own doc comment says an
  unpinned key "adds no authenticity". The unpinned path is removed.
  `verify_hybrid_with_keys` becomes the only hybrid verify entry point.
- A signature names its key by key id: the BLAKE3 of the encoded public key
  under a domain tag. ADR-0038 binds a recipient key id to the public key or
  its digest but does not define this derivation, so the domain-separated
  BLAKE3 key-id derivation is new in this ADR. The key id is inside the signed digest, so a signature cannot be re-attributed to
  another key. The verifier resolves the id in the trust history and rejects an
  id that is absent, not eligible under "Key eligibility and historical
  verification" below, or whose key bytes do not hash to it.
- Each suite id fixes exactly one SLH-DSA parameter set. The verifier checks the
  public-key and signature lengths for that set before verifying, and never
  infers the set from a length.

### Dependency pins

- **Rust:** the SLH-DSA crate is pinned to an exact `=x.y.z` version in
  `Cargo.toml`, with `Cargo.lock` committed. Pre-1.0 crates can change behaviour
  in a patch release, so a caret range is not enough. It gets a `cargo vet`
  entry or an exemption with a written rationale in `supply-chain/`, replacing
  the removed `ml-dsa` exemption, and must pass the `cargo deny` bans, licenses
  and sources checks.
- **JavaScript and Python:** exact versions with integrity hashes, through the
  lockfile or hash-pinned requirements each package already uses. No range
  specifiers for these libraries.
- **Chosen verifier libraries** (evaluated against PyPI and npm metadata and
  package contents; not yet integrated, so no lockfile entry exists):
  - JavaScript: `@noble/post-quantum` `0.7.1` (MIT). It has FIPS 205
    `slh_dsa_sha2_256s` with a `context` option, and shares an author and
    API style with `@noble/curves` and `@noble/hashes`, which
    `verifiers/javascript` already uses.
  - Python: `pqcrypto` `1.0.0` (Apache-2.0). It wraps Rust implementations
    through PyO3, publishes abi3 wheels, exposes all twelve FIPS 205 sets and
    a context string. Ruled out: `slh-dsa` (LGPL), `pyspx` (round-3 SPHINCS+,
    wire-incompatible with FIPS 205), `cryptography` (ML-DSA only, no SLH-DSA),
    and `liboqs-python` (MIT, but needs a separately built liboqs C library,
    which a verify-only SDK should not require).
  - Neither is a final decision until it reproduces the pinned vectors. A
    library that disagrees with the Rust verifier on any vector is rejected.
    Adding either is a new dependency and needs owner approval first.
- A bump of any of these is a crypto-sensitive PR. It must pass the pinned
  vectors below unchanged before it merges.

### Vector pins

- **One shared vector file** under `verifiers/test_vectors/`, loaded directly by
  the Rust verifier, the JavaScript verifier and the Python client, the way the
  SMT vectors are. It holds fixed `(public key, context, message, signature)`
  triples for the chosen parameter set, plus the envelope and checkpoint-digest
  cases below.
- **Known-answer tests** from the NIST test material for FIPS 205, where it
  covers the chosen parameter set, so the library is checked against more than
  Olympus's own output.
- **The checkpoint digest preimage is pinned byte for byte**: the exact bytes of
  `OLY:CHECKPOINT:PQ:V1`'s input for a fixed checkpoint, and the digest. Every
  implementation must compute the same digest from the same fields. A test that
  recomputes the preimage with the code that built it proves agreement only, so
  the vectors are generated once and committed, not regenerated in CI.
- **Negative cases mutate one byte** of each of: public key, key id, message,
  context, suite id and signature, plus a truncated and an extended signature
  and the missing-leg case. Each test names why it rejected, so a rejection for
  the wrong reason fails the test.

## Key eligibility and historical verification

ADR-0041 gives each issuer a window (`valid_from`, `valid_until`). Evaluating a
window needs a time for the signature, and a timestamp signed by the
checkpoint key establishes only the time the signer claims. A compromised key
can claim any time. `docs/guides/key-rotation.md` already evaluates BJJ snapshot
windows against a signed `signed_at`, and says there is no in-band revocation
for compromised old keys in v0.10. The SLH-DSA leg does not inherit that rule.
Its eligibility never uses a signer-claimed time.

1. **Trust history.** The verifier is given the ADR-0041 snapshot chain, from a
   genesis digest it pins out of band to a current snapshot. It checks each
   link's sequence, predecessor digest and role approvals. Checkpoint bundle v5
   carries the chain from genesis to the newest snapshot the exporter holds. A
   verifier that holds newer state of its own may use that instead. The key
   must appear under the checkpoint-authority role with the SLH-DSA
   algorithm. ADR-0041's `TrustedIssuer` holds a Baby Jubjub key only, so it
   needs an entry type for post-quantum keys (open question).
2. **Time evidence.** The time used for a window is an upper bound `T` taken
   from independent evidence over the checkpoint digest **and its SLH-DSA
   signature together** (a digest over the length-prefixed pair): an RFC 3161
   token under a pinned time-stamping authority, or an OpenTimestamps proof
   verified to a Bitcoin block header. Evidence over the checkpoint digest
   alone dates only the digest, and a key holder could sign it later, so it
   does not date the signature and does not count. The evidence shows the
   signed artifact existed no later than `T`. It never shows how much earlier
   it was signed, so the rules below use it only as an upper bound. A skew
   allowance does not turn header time into a consensus-backed publication
   time: a strict UTC cutoff needs independent evidence that the signed
   artifact was observed by the cutoff.
3. **Eligibility.** A checkpoint's SLH-DSA signature is accepted when the
   evidence gives `T`, the key is listed with `valid_from <= T < valid_until`,
   and, if a snapshot records a compromise cutoff for the key, `T` is below it.
4. **No evidence.** A checkpoint with no time evidence is accepted only against
   the trust state current at verification time: the key is inside its window
   now, not revoked, and the newest snapshot is not past its `expires_at`. The
   result is reported as present-time only. Once the key retires, such a
   checkpoint fails closed. It is never accepted on the strength of its
   signed time.
5. **Revocation and compromise.** A new snapshot (ADR-0041's emergency
   revocation path) sets the key's `valid_until` to the last moment the
   operator can vouch for the key. After that, checkpoints with `T` below the
   cutoff stay valid, and those with a later `T` or no evidence are rejected.
   The limit is stated plainly: evidence does not help if an attacker obtained
   it for a forged checkpoint before the cutoff. The cutoff must therefore be
   the last known-good time, not the discovery time. Checkpoints between the
   two are untrusted, and federation peers' stored checkpoints can help detect
   a fork.
6. **Evidence strength.** RFC 3161 tokens are signed with classical keys, so a
   quantum adversary could forge old ones later. OpenTimestamps rests on hashes
   and Bitcoin proof of work. A high-assurance verifier requires OpenTimestamps
   evidence, and the default accepts either and reports which it used.

### Non-guarantees and fail-closed behaviour

The rules above are only as strong as what they rest on. Stated plainly:

- **Not a signing-time window.** `T` is an upper bound on when the digest
  existed. It does not show the signature was made at or after `valid_from`: a
  signature made before the window, with evidence that also falls inside it,
  passes item 3. The rule limits late use of a key, not early use.
- **Block-header time is not a strict bound.** A Bitcoin header's time is
  constrained against earlier blocks (it must exceed their median and may not
  run far ahead of network time), not against when the block was published.
  A verifier therefore compares a cutoff against `T` plus an explicit skew
  allowance, and treats evidence whose `T` falls within that allowance of a
  cutoff as past it. The allowance is a verifier parameter, not a constant this
  ADR fixes (open question).
- **A header proof is not chain membership.** Linking a proof to a block header
  shows nothing unless the header is authenticated. A verifier must hold a
  header chain it has checked for proof of work, or a pinned checkpoint of one,
  and require a configured confirmation depth above the block. Checking covers
  each header's work against its target, the difficulty-retarget transitions,
  and best-chain selection by most cumulative work, not by length or by the
  first chain seen. The chain view must itself be recent: it is subject to the
  same `max_head_age` rule as the trust-chain head, since a stale view can end
  on a branch that has since been displaced. The view comes from the
  verifier's own full node or from several independently operated sources
  whose best tips agree; one source is never enough. Its age is measured from
  the verifier's own clock to the moment the view's best tip was last
  confirmed against those sources, not from a time the source reports. A
  recent query does not show the view is synchronized: the verifier also
  requires the tip's most recent header time to be near its own clock, within a
  verifier parameter (open question), and otherwise treats the view as stale.
  This does not defend against an eclipse of every source the verifier asks, so
  a verifier whose only view comes from one network path reports that
  limitation. A missing, stale, unsynchronized, disagreeing or unverifiable
  view fails closed, the same as no evidence (item 4). Chain validation does
  not make header time a strict publication-time bound and does not establish
  a UTC cutoff. The confirmation depth is a policy value the owner sets (open
  question). It must not
  cache an accepted result across a reorganisation: evidence is re-checked at
  each verification, and a block no longer in the best chain is no evidence.
  Without such a chain the evidence counts as absent (item 4), never as
  accepted.
- **The trust chain is classical.** ADR-0041 role approvals are Baby Jubjub
  signatures, which a quantum attacker can forge. Such an attacker could extend
  a bundle-supplied chain with a successor that lists an attacker-held SLH-DSA
  key, and the window and cutoff checks would accept it. So the SLH-DSA leg
  protects keys the verifier already trusts, and is **not** quantum-resistant
  for a key introduced through the chain alone. A verifier reports which basis
  it used (`pinned-key` or `classical-chain`), and may claim post-quantum
  assurance only for `pinned-key`. A result is `pinned-key` only when the
  SLH-DSA public key (or its key id) was configured out of band by the
  verifier's operator, or was accepted from a trust-history snapshot before the
  verifier's own cutoff for when classical signatures stop being trusted, and
  the key was matched by exact bytes without consulting a chain supplied with
  the artifact. Any key resolved through a chain delivered with the artifact is
  `classical-chain`. Anchoring the trust history with a
  post-quantum signature is an open question.
- **Freshness.** An exporter can supply a chain that ends before a compromise
  cutoff was recorded. A verifier without newer state of its own therefore
  cannot show it has the current head. Its result carries the head's sequence
  and age, compromise-cutoff checks cover only what that chain records, and the
  result is labelled `head-unverified`. A high-assurance verifier fails closed
  unless it holds a head obtained over an authenticated channel whose sequence
  is no lower than the chain it was given, and in every mode an expired
  `expires_at` fails closed. When that head is newer than the supplied chain,
  the verifier validates and uses the history through the head, matching its
  sequence and digest, or through a proven newer descendant; if the needed
  links are missing or conflict, it fails closed, so a compromise cutoff
  recorded between the two cannot be skipped. The head evidence must resist
  replay (it carries a verifier-chosen nonce or a signed time the verifier
  checks against its own clock), and the time a stale head was fetched is not
  proof it is current. The highest accepted sequence and digest are stored
  outside anything the exporter supplies, as ADR-0041 requires for its trust
  list. Remaining limits: staleness is bounded by `max_head_age`, not
  eliminated, and the result is only as trustworthy as the source of the head.
  With no acceptable head evidence available offline, the result stays
  `head-unverified` and a high-assurance verifier rejects. Authentication and sequence alone do not show
  recency, so a verifier also takes a `max_head_age` parameter (a policy
  value, open question) and fails closed when the authenticated head was
  obtained longer ago than that. It persists the highest sequence and digest
  it has accepted, never moves back to a lower sequence, and rejects any chain
  that shows a different digest at a sequence it has already accepted.

This rule governs the SLH-DSA leg only. The BJJ legs keep their present rules,
including the signed-time limitation above. Whether to move them onto the same
evidence-based rule is an open question.

## Consequences

- **Verifier inputs.** An offline verifier now needs the trust-snapshot chain,
  a pinned genesis digest, and time evidence per checkpoint. Bundle v5 gets
  larger and the verifier gets more complex, in exchange for not trusting a
  time the signer chose.
- **Size.** Each checkpoint row, gossip envelope and checkpoint bundle grows by
  one 29,792-byte raw signature at SHA2-256s (59,584 hex characters on the
  wire), plus key metadata and any encoding overhead. Every peer stores the
  peer rows it receives. Storage, gossip and bundle encodings are measured in
  [`docs/benchmarks/slh-dsa-parameter-sets.md`](../benchmarks/slh-dsa-parameter-sets.md).
  ADR-0045 retains the depth-20 sibling path size.
- **Signing cost.** The `s` sets sign slowly and verify quickly. Signing runs
  on the checkpoint cron, not on the ingest path. Measured on 2026-12-10 with
  the pinned `slh-dsa` crate: about 0.4 s to sign and 0.55 ms to verify at
  SHA2-256s on one cloud x86 core (the same benchmark file).
- **Checkpoints become PQ-forgery resistant** for the first time, for the
  statement and both attestations, at the cost of a second persisted key. This
  holds only for a verifier whose result is `pinned-key` (see "Non-guarantees
  and fail-closed behaviour"); a `classical-chain` result does not claim it.
- **A conservative second assumption.** The hybrid is now classical
  (Ed25519 or BJJ) plus hash-based. Neither leg depends on lattices.
- **Dependencies.** The Rust crate for SLH-DSA, a JavaScript implementation for
  `verifiers/javascript`, and a Python one for `clients/python` are all new.
  AGENTS.md requires asking the owner before any new dependency, and this ADR
  is that request. Candidates are named in the implementation PRs, with their
  audit status checked then. The `ml-dsa` crate and its `cargo vet` exemption
  go away, which offsets one.

## What this does not do

- It does not move BJJ off SBTs, quorum co-signatures (ADR-0033) or the
  `TransitionAttestation` and `SmtRootAttestation` signatures themselves in
  this intermediate format. Those keep their BJJ signature, and the
  checkpoint's SLH-DSA signature covers their messages. ADR-0048 moves them
  for the final format.
- It does not post-quantum-protect request authentication in this intermediate
  format. The Ed25519 leg of the signed-request envelope stays classical here;
  ADR-0048 replaces live admin authentication with a keyed BLAKE3 MAC.
- It does not change external anchors. RFC 3161 and Rekor anchors still rest
  on classical signatures. OpenTimestamps rests on hash chaining.
- It does not change ML-KEM, HKDF or the AEAD in ADR-0038.

## Sequencing

Each step passes the gate and builds on its own, and follows AGENTS.md. The
envelope change is expand, migrate, contract: the new suite is added first,
every caller moves to it, and only then is the old variant removed. Nothing is
removed while a caller still names it. That is a build order for code, not an
artifact compatibility window: nothing ships the ML-DSA suite, so no release
verifies an ML-DSA artifact.

1. This ADR.
2. **Expand.** Add the SLH-DSA algorithm, suite, feature and exact-version
   dependency to `olympus-crypto` beside ML-DSA, with `verify_hybrid_with_keys`.
   Additive: nothing is removed. Crypto-sensitive.
3. **Verifiers.** JavaScript and Python gain SLH-DSA verification and the
   shared vectors. Additive.
4. **Migrate callers.** The manifest header (suite parsing, validation,
   verification, key-id field), sidecar, CLI, signed-request middleware and the
   fuzz target move to the SLH-DSA suite. ML-DSA still exists, so this builds.
5. **Contract.** Remove the ML-DSA variant, algorithm, feature, dependency,
   supply-chain exemptions, and the unpinned `HybridRequired` path. Update the
   ADR-0035 and ADR-0038 status lines and the vectors that name ML-DSA.
   Steps 2, 4 and 5 may be one PR only if every commit builds and passes the
   gate, and step 5 never comes before step 4.
6. **Checkpoint signing** with the migration, trust-history key type, wire v4
   and bundle v5 fields, and the mandatory verifier rule. It lands before, or in
   the same release as, the format change that ADR-0045 step 4 owns (see
   decision 6). A migration that touches tables must regenerate
   `EXTERNAL_PG_SEMANTIC_INVENTORY_BLAKE3`.

## Open questions

- How ADR-0041's `TrustedIssuer` carries a post-quantum key, which is an
  amendment to a Proposed ADR that is not yet implemented. Until it is, the
  eligibility rules apply to a statically pinned key set with no rotation.
- The post-quantum anchor for the trust history, which decides whether
  `classical-chain` results can ever claim post-quantum assurance, and the skew
  allowance, confirmation depth and `max_head_age` for Bitcoin and trust-chain
  evidence. Both are policy
  values the owner sets; the non-guarantees above hold until they are.
- Whether to add Rekor entries as acceptable time evidence, and whether the
  BJJ legs should move onto the evidence-based eligibility rule.
- Whether the standalone `hybrid-ed25519-slh-dsa-*` request envelope should
  ship at all, or only the checkpoint signature, given that nothing
  consumes a post-quantum request signature today.
