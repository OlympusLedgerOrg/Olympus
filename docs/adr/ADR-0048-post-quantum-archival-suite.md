# ADR-0048: Post-quantum archival suite

**Status:** Accepted (2026-12-06)
**Owner acceptance:** Accepted 2026-12-06 in the [PR #1975 acceptance comment](https://github.com/OlympusLedgerOrg/Olympus/pull/1975#issuecomment-7451397664).
**Date:** 2026-12-05
**Depends on acceptance of:** [ADR-0045](ADR-0045-leave-groth16.md),
[ADR-0046](ADR-0046-slh-dsa-replaces-ml-dsa.md), and
[ADR-0047](ADR-0047-post-quantum-requirements-per-artifact-class.md).

## Decision

Olympus-issued archival evidence will verify without a classical public-key
assumption. Replace Baby Jubjub and Ed25519 evidence signatures with
SLH-DSA. Retire the Circom circuits and remove BN254 pairings from the native
Rust verifier, including the RISC Zero Groth16 wrapper. Keep the pinned
succinct RISC Zero canonicalization receipt. Tauri verifies it in native Rust
and requires no WASM verifier. The canonicalization proof flow carries the
receipt. Checkpoints, gossip, and record and checkpoint bundles carry paths
and signatures. The receipt has its own proof-system and hash assumptions,
independent of the Olympus ledger hash.

Shor's algorithm attacks the discrete logarithms behind Baby Jubjub,
Ed25519, and the BN254 groups used in Groth16. Poseidon is a hash
and the same argument does not apply to it. Olympus used BN254 Poseidon for
arithmetic-circuit efficiency. Once those circuits and field-based signatures
are gone, BLAKE3 replaces Olympus's remaining Poseidon hashing and the
Pedersen commitments built on Baby Jubjub, reducing the field and hash code we
maintain and relying on the more established BLAKE-family design. The
retirement removes an Olympus dependency on BN254 circuit arithmetic; it does
not claim that Poseidon is broken. Poseidon instantiated over another field is
possible and would be a different hash suite with new vectors. This decision
leaves the RISC Zero receipt's internal hash choices to its pinned proof
system.

This applies to Olympus evidence and the trust history needed to verify it.
Tor identity, HTTPS, RFC 3161 and Rekor timestamps retain their own
assumptions. An external timestamp can be carried as separate evidence. A
claim whose validity requires that classical timestamp or an old
classical-only trust root cannot inherit the assurance of the SLH-DSA
signature. A signing timestamp authenticates the issuer's statement of time.
Historical trust requires independently authenticated chronology where the
policy depends on chronology, as in ADR-0046.

### Archival signature and trust policy

Select **SLH-DSA-SHA2-192s** for the target archival suite. Its public key is
48 bytes and its signature is 16,224 bytes. SHA2-256s uses a 64-byte key
and a 29,792-byte signature. The smaller set saves 13,568 raw bytes per
signature, before encoding, storage and gossip overhead. The larger set does
not raise the collision-query bound for the 256-bit content and tree
commitments. Follow FIPS 205 and
pin the suite and signing context in the format. Require measurements of
signing, verification, and encoded message size at actual artifact volumes
before first emission. [FIPS 205, Table 2](https://doi.org/10.6028/NIST.FIPS.205)

For collision-dependent claims, the 256-bit BLAKE3 commitments retain
ADR-0047's ceiling of about 85 bits in the generic quantum query model
(`2^(256/3)`, compared with `2^128` classical collision work). This is a
query-cost estimate with strong quantum memory assumptions. It gives no
estimate of the cost of a practical attack and no assurance level for the
whole protocol. Signature categories, hiding, receipt soundness and
collision resistance describe distinct properties.
[Brassard, Høyer and Tapp](https://arxiv.org/abs/quant-ph/9705002)

Every claim below that rests on a 256-bit BLAKE3 collision — the chunk
commitment, the snapshot leaf and node hashes, the redaction commitment, the
SBT credential commitment, and the byte-for-byte digest equality of the
canonicalization composite — carries that ~85-bit generic query bound. It is
not a 128-bit claim.

On coordinated acceptance, this ADR resolves ADR-0046's 192s/256s choice in
favor of 192s for archival evidence, including the first hybrid checkpoint
format before it ships. Its hybrid AND rule remains mandatory for that
format. ADR-0047's pinned-key, minimum-suite, vector and dependency gates
carry forward. Its archival sidecars and operational ML-DSA proposals do not
define the final archival suite. A live admin MAC is a separate
authorization mechanism. The transfer-envelope KEM and deployment transport
policies remain separate decisions.

A verifier pins authorized keys, the expected authority role, and the
minimum suite for each artifact class before accepting evidence. Public keys
supplied by bundles are identifiers or hints. Rust, JavaScript, and Python
entry points must resolve them against authenticated trust input wherever
they verify these artifacts. Trust-list approvals and rotation history must
root in independently provisioned post-quantum trust before they can
authorize final-format evidence. Key persistence, key epochs, historical
eligibility, revocation and domain separation carry forward.

## Replacement commitments

The following framing fixes the boundary between tree inputs and signed
statements. Here `lp(x)` is a four-byte big-endian byte length followed by
`x`. Hashes are raw 32-byte values. Integer fields use unsigned big-endian
encoding as shown. Formats reject noncanonical encodings, unknown suites, and
mixed tree or statement versions.

### Snapshot tree and record statement

Today `src-tauri/src/zk/snapshot.rs` uses a depth-20 Poseidon append tree
whose leaves are record `original_root` values. The live opaque-file and
segmentation-failure fallback still uses a depth-4 Poseidon root over
field-reduced chunk digests. File ingest stores that root as
`original_root`, which checkpoint construction and record bundle
verification consume. ADR-0025 deprecates chunk-based redaction, while
this ingest fallback still supplies snapshot leaves. `crates/olympus-crypto/src/ledger_snapshot.rs`
mirrors the snapshot signing digest and
`src-tauri/tests/snapshot_cross_crate_parity.rs` checks agreement.

Replace the live fallback root with a separately domain-separated BLAKE3
commitment over the ordered chunk digests. Pin the chunking, length,
padding, and chunk domains in vectors. The depth-20 snapshot covers
1,048,576 slots. Keep the 20 × 32-byte sibling hashes plus directions per
record path. Replace the Poseidon signing left-fold with one BLAKE3
statement digest. Signature growth is its own cost: 16,224 bytes per
SLH-DSA-SHA2-192s signature before encoding. Canonicalization requests and
responses carry the RISC Zero receipt; checkpoints and bundles omit it.

```text
leaf = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
node = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
empty[0] = BLAKE3("OLY:SNAP:EMPTY:V1")
empty[d+1] = node(empty[d], empty[d])
statement = BLAKE3("OLY:SNAP:SIG:V3" || lp(shard_id) || lp(snapshot_root)
                   || lp(leaf) || u64be(index) || u64be(size)
                   || lp(content_hash) || lp(original_root)
                   || lp(u64be(signed_at_unix)))
snapshot_sig = SLH-DSA-SHA2-192s(statement)
```

Sign the 32-byte statement as the message using the suite's pure SLH-DSA
mode. The root, size, index and time belong in the statement. Putting the
root inside a leaf would make computing the root circular. Recursively
deriving empty subtree roots keeps a default subtree consistent with
ordinary folding. No field reduction participates in either hash.

Keep depth 20, capacity 1,048,576, zero-based indices and leaf-to-root path
order. Require 20 siblings and direction bits, derive the index from the
bits, and enforce `index < size <= 2^20`. An append transition must also
require the size to advance by one and bind the last index. Fold the same
path with the empty leaf and the appended leaf to reconstruct the prior and
resulting signed roots under the same tree suite. Verify against the pinned
authority and shard. Use new domains for checkpoint, transition,
persistence-challenge and SMT attestation messages that refer to the new
roots. The existing BLAKE3 parser SMT hash layout stays as specified in
ADR-0044 and ADR-0005.

### Redaction and credential commitments

For the ADR-0030 segment table, derive 32-byte `content` from framed segment
identity and bytes using domain-separated BLAKE3. Derive 32-byte
`blinding` with a separate keyed BLAKE3 domain and secret, binding the
document and segment identity. Preserve the format-specific segmenter,
segment ordering, signed table, and the variable-depth fold rules.

```text
C    = BLAKE3("OLY:REDACT:COMMIT:V1" || lp(content) || lp(blinding))
leaf = BLAKE3("OLY:REDACT:LEAF:V1" || C)
node = BLAKE3("OLY:REDACT:NODE:V1" || left || right)
```

Hidden inputs rely on pseudorandom blinding, secret custody and keeping
hidden openings out of exported bundles. Binding relies on collision
resistance. The replacement gives up Pedersen additivity. The Rust
verifier's additivity exercise is a conformance test. Before replacing the
commitment, check all issuance, zero-blinding, opening, aggregation, and
verification callers for reliance on linearity or current point encodings.
Publish opening and hidden-segment vectors. Use a separately versioned,
domain-separated commitment for SBT openings and keep issuance,
co-signature, and revocation messages distinct.

### Section commitments

Delete the Poseidon section-commitment equation with the unified circuit
and its verifier branches after ADR-0045's receipt-plus-path verifier is
wired. It must verify the pinned succinct receipt and caller's source
commitment, authenticate the shard SMT root with a pinned authority, and
compare the proven leaf's `value_hash` to the journal's `canonical_digest`
byte-for-byte. The file-ingest parser SMT
(`src-tauri/src/api/ingest/files/parser_smt.rs`) uses the file-content digest.
Before enabling
the composite, verify which JSON ingest path supplies the matching
canonical digest. If the recipes differ, Phase 4 must bind the actual
ingest recipe in a new guest image and pin it under ADR-0040 before
shipping the composite. Delete the section equation only after the
authenticated byte equality is enforced.

## Sequencing and release gates

0. Accept ADR-0045, ADR-0046, ADR-0047 and this retirement decision together
   for implementation, with this ADR resolving the archival-suite choice
   and final cutover. This PR records the decisions for owner acceptance.
1. Introduce `StatementSigner` and `verify_statement` around the existing
   BJJ call sites. Use the current call-site inventory as the starting
   point. Preserve emitted bytes, acceptance rules, and existing
   fixtures at this seam.
2. Version and bind the byte statements for the checkpoint, both
   attestations, quorum, gossip and bundle. Coordinate the first
   federation wire v4 and checkpoint bundle v5 release with ADR-0046's
   mandatory hybrid check and pinning. Carry the SLH-DSA signature once
   over the checkpoint and both attestation statements.
3. Move SBT issuers and trust-list signers to the new suite. One issuer
   signature covers issuer-backed credentials. A claim of M-of-N approval
   still requires explicit, pinned, post-quantum approvals by M distinct
   members of the signed roster. An issuer signature authenticates the
   issuer's assertion and cannot stand in for those approvals. Measure
   the separate wire cost of threshold evidence.
4. Switch the depth-20 snapshot and live chunk fallback commitments,
   record bundle signature, append transitions, and persistence challenge.
   Complete the receipt-to-SMT binding gate before removing the section
   equation. Bind the tree suite to the checkpoint format.
5. Move archival Ed25519 paths to SLH-DSA, including redaction releases,
   dataset headers and sidecars, and anchor statements. For live admin
   requests, use a separately scoped keyed BLAKE3 MAC preserving replay
   and freshness enforcement.
6. Replace `derive_api_key_from_bjj` and other BJJ-derived secrets with
   independently generated 32-byte secret material and purpose-separated
   derivation. Version the key epoch and document provisioning, migration,
   revocation and rotation of live credentials.
7. Switch redaction and SBT commitments and their bundle schemas. Check
   the producer and every supported reader against the same vectors.
8. Remove Circom/Groth16 support and obsolete Olympus dependencies as their
   last consumers leave. Audit all supported build graphs and verifier
   entry points for the retired path, including `babyjubjub-permissive`,
   `light-poseidon`, the direct `ark-bn254` and `ark-ff` dependencies where
   used only by retired code, `babyJubjub.ts`, `PEDERSEN_H_PREFIX` and
   `SBT_OPEN_PREFIX`. `risc0-groth16` stays as an unused transitive dependency
   of `risc0-zkvm` and keeps its own `ark-bn254` 0.5.0 until an upstream
   feature change or patch removes it; track that before claiming the BN254
   link is gone. Update the AGENTS.md invariants in that
   removal PR.

### Versions and rollback

| Release | Required evidence |
| --- | --- |
| Federation wire **v4** + checkpoint bundle **v5** | Existing classical signatures **and** the pinned SLH-DSA signature |
| Federation wire **v5** + checkpoint bundle **v6** | BLAKE3 snapshot fold + pinned SLH-DSA-only checkpoint signatures |

Each emitted semantic break has its own version. A missing signature required
by the version is a verification failure.

Before first emission, disable staged emission or revert the release.
After first emission, pause affected producers, preserve artifacts and
trust history, and fix forward. Verifiers keep enforcing each version's
required suite throughout recovery.

A pre-production hash reset starts a fresh lineage. Preserve prior
exports or databases for local audit as needed. Treating the prior root as
a root of the new hash suite or re-signing old evidence as proof of its
original time would create a false continuity claim. A deployment that
needs continuity across the hash change requires a separate decision
before cutover.

Each implementation phase is a focused crypto PR with top-tier review
under AGENTS.md. Update active producers, Rust and JavaScript verifiers,
and affected Python APIs together. Generate shared vectors for each changed
format once and check them in every supported reader. Include mutations of
paths, indices, roots, domains, timestamps, suite tags and trust pins.
Require the full `verify-gate` for each diff and the four AGENTS.md
`proofs/` checks while Circom remains. Before claiming an artifact meets
this ADR, verify it offline using independently provisioned trust and
exercise its normal export and import paths.
