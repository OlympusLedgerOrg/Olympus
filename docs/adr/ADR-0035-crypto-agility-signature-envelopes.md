# ADR-0035: Crypto-agility signature envelopes

Status: Accepted; scaffold implemented (2026-07-03)

## Context

Olympus already has production signature surfaces: BJJ-EdDSA-Poseidon for
ledger checkpoints and SBT policy, Ed25519 for anchor/court bundles and
redaction bundles, and explicit BJJ quorum co-signatures for federation. Those
surfaces are intentionally stable. Experimental cryptography must not change
SMT keys, leaf hashes, checkpoint roots, Groth16 public inputs, or existing
signature domains.

Post-quantum signatures are still useful as sidecars. The first target is a
hybrid shape that can carry:

- a required Ed25519 leg; and
- an experimental ML-DSA-65 leg.

## Decision

Add `olympus_crypto::signature_envelope` behind the opt-in
`signature-envelope` feature. The module defines:

- `SignatureEnvelopeV3`
- `SignatureSuite`
- `SignatureAlgorithm`
- `SignatureVerificationMode`
- `DomainSeparator`
- `SuiteDescriptor`

Every component signs the same envelope message:

```text
BLAKE3(
  OLY:SIGNATURE-ENVELOPE:V3 ||
  lp(domain_separator_utf8) ||
  lp(payload_digest_32) ||
  lp(suite_wire_name) ||
  u32_be(algorithm_count) ||
  for each algorithm in the suite's canonical order: lp(algorithm_wire_name)
)
```

v3 is a deliberate breaking revision of v2, which signed only the domain and
payload digest. In v2 the suite label and the algorithm list were unauthenticated
metadata: a hybrid envelope could be relabelled as `ed25519` and its PQ leg
stripped while the Ed25519 signature still verified (audit A-P2-1). Binding both
into the message means any relabel, leg addition, or leg removal invalidates the
Ed25519 signature. The algorithm list is taken from the suite descriptor, not
from the serialized component order, so reordering JSON cannot change the digest.

The payload is a 32-byte digest produced by the caller's existing domain, not a
replacement for that domain. This keeps ADR-0005 framing and existing
checkpoint/redaction domains intact.

The first implementation verifies Ed25519. It can carry a
`hybrid-ed25519-ml-dsa-65` suite, but `HybridRequired` verification fails closed
with `UnsupportedAlgorithm(MlDsa65)` until Olympus intentionally accepts and
audits an ML-DSA implementation. Production consumers should use
`ClassicalRequired` unless an experimental PQC build explicitly requires the
hybrid leg.

### SLH-DSA-only suite (`slh-dsa` feature, 2026-12-14)

ADR-0048 step 5 adds a third suite, `slh-dsa-sha2-256s`, with one
SLH-DSA-SHA2-256s leg and no Ed25519 leg. The leg signs the same v3 envelope
message under the same FIPS 205 context as the hybrid leg, but with the hedged
variant: `sign_slh_dsa_sha2_256s` takes a fresh 32-byte randomizer from the
caller. `verify_slh_dsa_with_key` checks it against a pinned public key and
refuses every other suite; `verify_classical` and `verify_hybrid_with_keys`
report its Ed25519 leg missing. The descriptor is not experimental. Nothing
emits the suite yet: dataset headers adopt it in a later change.

### ML-DSA-65 leg (`ml-dsa` feature, 2026-11-30)

> **Replaced by ADR-0046.** The ML-DSA-65 leg described in this section was
> removed and replaced by an SLH-DSA-SHA2-256s leg behind the `slh-dsa` feature,
> and `verify(HybridRequired)` no longer exists: hybrid verification is
> `verify_hybrid_with_keys` only. The text below is kept as history.

`olympus-crypto`'s `ml-dsa` feature (off by default) implements the hybrid
leg with RustCrypto `ml-dsa` 0.1.2. Builds without it are unchanged: they still
fail `HybridRequired` closed. With it:

- `sign_hybrid_ed25519_ml_dsa_65` signs the same 32-byte v3 envelope message
  with both keys, so stripping or relabelling either leg breaks the other's
  binding as before. The ML-DSA leg uses FIPS 204 `ML-DSA.Sign` (deterministic
  variant) with context string `OLY:SIGNATURE-ENVELOPE:V3`
  (`ML_DSA_65_CONTEXT`); verification is `ML-DSA.Verify` with that context.
  The key is the 32-byte FIPS 204 seed and must be persisted like an Ed25519
  seed.
- `verify(HybridRequired)` verifies the ML-DSA leg against the public key
  *carried in the envelope*. That key is attacker-replaceable: anyone can
  re-sign the public envelope message with their own ML-DSA key. Relying
  parties therefore use `verify_hybrid_with_keys`, which also pins both public
  keys to values from an authenticated key directory. Only the pinned call
  gives the PQ leg any authenticity.
- The PQ leg signs a BLAKE3-256 digest, so its strength is bounded by BLAKE3's
  collision resistance (about 2^128 classically, roughly 2^85 against a
  quantum collision search), as it already is for the Ed25519 leg.

This does not make the hybrid suite production-ready. The `ml-dsa` crate is
pinned by cargo-vet *exemption*, not audit; the suite descriptor stays
`experimental: true`; nothing in Olympus enables the feature or emits hybrid
envelopes yet; and neither offline verifier (`verifiers/rust`,
`verifiers/javascript`) checks the ML-DSA leg. Those are separate decisions.

## Consequences

- No database migration.
- No verifier vector migration.
- No ceremony or circuit change.
- No new trust in unaudited PQC code by default: the ML-DSA implementation is
  compiled only with the opt-in `ml-dsa` feature.
- v3 changes the signed bytes and the schema tag; envelopes produced by v2 do
  not verify and must be re-signed. There is no deployed consumer of v2.
- Future ML-DSA or SLH-DSA support can be added behind a separate feature while
  keeping the v3 envelope bytes stable.

## Non-goals

This ADR does not change:

- SMT key format or leaf layout;
- BLAKE3 root hashing;
- canonical document hashes;
- redaction signed-Merkle semantics;
- Groth16 verifier paths;
- existing Ed25519 or BJJ authority keys.
