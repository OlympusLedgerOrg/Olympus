# ADR-0046: SLH-DSA replaces ML-DSA, and signs every checkpoint

**Status:** Proposed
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
   downgrade. BJJ stays because the SBT and quorum paths still use it. This
   ADR does not move them.
5. **The SLH-DSA key is pinned and persisted.** Its public key (32 to 64 bytes,
   by parameter set) goes in the trust list under ADR-0041's role-separated
   rotation. The signing key follows the same rule as the Ed25519 and BJJ
   keys: it must be persisted, because a regenerated key cannot re-sign
   history. A node that cannot load it emits no checkpoints, the same posture
   as a missing BJJ key.
6. **The checkpoint change rides ADR-0045's breaks.** Federation wire v4 and
   checkpoint bundle v5 are already breaking. The SLH-DSA signature and key
   id join those formats in the same release, so there is not a second break.
   Before production there is no dual-version window to design.

### Parameter set

Proposed: **SLH-DSA-SHA2-256s** (FIPS 205 category 5, 29,792-byte signature,
64-byte public key). The `s` variants are chosen because checkpoints are
infrequent and size matters more than signing time. This is an open question
for the owner (below). The sizes are:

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
  under a domain tag, as ADR-0038 already does for ML-KEM recipient keys. The
  key id is inside the signed digest, so a signature cannot be re-attributed to
  another key. The verifier resolves the id in the trust list and rejects an id
  that is absent, retired for the signing time, or whose key bytes do not hash
  to it.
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

## Consequences

- **Size.** Each checkpoint row, gossip envelope and checkpoint bundle grows by
  one signature, about 30 KB at 256s. Every peer stores the peer rows it
  receives. ADR-0045 keeps the path data at about its current size, so nothing
  offsets it.
- **Signing cost.** The `s` sets sign slowly and verify quickly. Signing runs
  on the checkpoint cron, not on the ingest path. The cost has not been
  measured here and must be before the parameter set is final.
- **Checkpoints become PQ-forgery resistant** for the first time, for the
  statement and both attestations, at the cost of a second persisted key.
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
  `TransitionAttestation` and `SmtRootAttestation` signatures themselves. Those
  keep their BJJ signature, and the checkpoint's SLH-DSA signature covers their
  messages.
- It does not post-quantum-protect request authentication. The Ed25519 leg of
  the signed-request envelope stays classical.
- It does not change external anchors. RFC 3161 and Rekor anchors still rest
  on classical signatures. OpenTimestamps rests on hash chaining.
- It does not change ML-KEM, HKDF or the AEAD in ADR-0038.

## Sequencing

Each step is its own PR, passes alone, and follows AGENTS.md. The crypto steps
are separate from docs and from each other.

1. This ADR.
2. **Replace the envelope leg** in `olympus-crypto`: remove ML-DSA, add
   SLH-DSA with the exact-version pin, remove the unpinned verify path, add the
   shared vectors and the Rust verifier. Crypto-sensitive.
3. **JavaScript and Python verifiers** gain SLH-DSA verification and the new
   vectors. Separate from step 2 if the diff is large.
4. **Clean up the callers**: manifest header field, sidecar, signed-request
   mapping, CLI comment, supply-chain exemption, ADR-0035 and ADR-0038 status
   lines.
5. **Checkpoint signing** with the migration, trust-list key, wire v4 and
   bundle v5 fields, and the mandatory verifier rule. This lands with or after
   ADR-0045 step 4, which owns wire v4 and bundle v5. A migration that touches
   tables must regenerate `EXTERNAL_PG_SEMANTIC_INVENTORY_BLAKE3`.

## Open questions

- Parameter set: 256s as proposed, or 192s (16,224 B) if checkpoint volume
  makes 30 KB per row too heavy. Measure signing time first.
- SHA2 or SHAKE. Both are in FIPS 205. SHA2 is proposed for hardware speed on
  verifiers. Nothing in Olympus depends on the choice.
- Whether ADR-0033 quorum co-signatures should also gain a post-quantum leg.
  Left out here to keep the change to the checkpoint's own signature.
- Which SLH-DSA libraries are acceptable in JavaScript and Python.
- Whether the standalone `hybrid-ed25519-slh-dsa-*` request envelope should
  ship at all, or only the checkpoint signature, given that nothing
  consumes a post-quantum request signature today.
