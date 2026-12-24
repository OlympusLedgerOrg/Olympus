# ADR-0048: Post-quantum archival suite

**Status:** Accepted (2026-12-06); implementation gated on readiness items
(see [Acceptance scope](#acceptance-scope)). Parameter set amended to
SLH-DSA-SHA2-256s on 2026-12-10 (see
[Amendment](#amendment-2026-12-10-slh-dsa-sha2-256s)). Step 5 formats
proposed on 2026-12-14 (see
[Amendment](#amendment-2026-12-14-proposed-step-5-formats)); the owner
chose the derived admin MAC key the same day. Step-5 item 2 (checkpoint
anchor statement / bundle v9) was accepted by the owner on 2026-12-15
("I want pq"); items 1 and 3 are implemented, item 2 is in progress, and
item 4 (live admin MAC) is pending and explicitly **not** accepted by
that acceptance.
**Owner acceptance:** Approved 2026-12-06 in the [PR #1975 acceptance comment](https://github.com/OlympusLedgerOrg/Olympus/pull/1975#issuecomment-7451397664).
The scope decisions in that approval are recorded in
[Acceptance scope](#acceptance-scope); this ADR, not the comment, is the
authoritative text.
**Date:** 2026-12-05
**Depends on acceptance of:** [ADR-0045](ADR-0045-leave-groth16.md),
[ADR-0046](ADR-0046-slh-dsa-replaces-ml-dsa.md), and
[ADR-0047](ADR-0047-post-quantum-requirements-per-artifact-class.md).

## Decision

Olympus-issued archival evidence will verify without a classical public-key
assumption. Replace Baby Jubjub and Ed25519 evidence signatures with
SLH-DSA. Retire the Circom circuits and remove BN254 pairings from the native
Rust verifier, including the RISC Zero Groth16 wrapper's verifier parameters
and trust root. Keep the pinned succinct RISC Zero canonicalization receipt.
Tauri verifies it in native Rust and requires no WASM verifier. The canonicalization proof flow carries the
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

Select **SLH-DSA-SHA2-256s** (FIPS 205 category 5) for the target archival
suite, as amended on 2026-12-10. Its public key is 64 bytes and its signature
is 29,792 bytes; SHA2-192s would use a 48-byte key and a 16,224-byte
signature. The larger set does not raise the collision-query bound for the
256-bit content and tree commitments; what it raises is forgery resistance,
which protects every record, not only adversarially paired ones (see the
[Amendment](#amendment-2026-12-10-slh-dsa-sha2-256s)). Follow FIPS 205 and
pin the suite and signing context in the format. The signing, verification
and encoded-size measurements this ADR required are recorded in
[`docs/benchmarks/slh-dsa-parameter-sets.md`](../benchmarks/slh-dsa-parameter-sets.md).
[FIPS 205, Table 2](https://doi.org/10.6028/NIST.FIPS.205)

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
favor of 256s for archival evidence (as amended on 2026-12-10), including
the first hybrid checkpoint format before it ships. Its hybrid AND rule
remains mandatory for that format. ADR-0047's pinned-key, minimum-suite, vector and dependency gates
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

That trust input is ADR-0041's role-separated trust list, which is still
Proposed and whose `TrustedIssuer` holds a Baby Jubjub key only. Phase 3
therefore requires an accepted ADR-0041 amendment that gives trusted issuers
and approval signers a pinned post-quantum key and suite. Until that
amendment lands, final-format evidence can verify only against a statically
pinned key set with no rotation. ADR-0041's approval profiles apply
unchanged: `LocalOnly` may use threshold 1, `Production` requires
threshold ≥ 2, and a production verifier rejects a `LocalOnly` policy.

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
record path. Replace the Poseidon signing left-fold with one BLAKE3 root
statement digest, folded into the checkpoint's single SLH-DSA signature
instead of a per-record signature. Signature growth is its own cost: 29,792
bytes per SLH-DSA-SHA2-256s signature before encoding, amortized across
every record the checkpoint covers. Canonicalization requests and responses
carry the RISC Zero receipt; checkpoints and bundles omit it.

```text
leaf = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))
node = BLAKE3("OLY:SNAP:NODE:V1" || left || right)
empty[0] = BLAKE3("OLY:SNAP:EMPTY:V1")
empty[d+1] = node(empty[d], empty[d])
root_statement = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
                        || u64be(size) || u64be(signed_at_unix))
# checkpoint_sig is ADR-0046's single OLY:CHECKPOINT:PQ:V1 signature over
# (root_statement, transition_attestation, smt_root_attestation)
```

`root_statement` is the checkpoint's statement component. The checkpoint's
one SLH-DSA signature is ADR-0046 §3's `OLY:CHECKPOINT:PQ:V1` digest over
that statement, the `TransitionAttestation` and the `SmtRootAttestation`;
there is no second signature over the root alone, and ADR-0046 owns the
exact preimage framing. One signature covers every leaf the root commits
to. A record proves its position with its leaf, its 20 sibling hashes and
direction bits. A standalone record bundle carries the root statement, both
attestation statements, and the checkpoint signature and its key ID, so the
combined digest can be rebuilt and the one signature verified; it mints no
signature of its own. The verifier recomputes
`leaf = BLAKE3("OLY:SNAP:LEAF:V1" || lp(content_hash) || lp(original_root))`
from the record's fields, folds that leaf over the presented path and
direction bits, and requires the result to equal the signed root it ships
with. A bundle that presents a different leaf is rejected. An exporter that
holds a path frozen at an earlier size recomputes it under the signed root
rather than pairing the two. Its direction bits must derive the claimed
`snapshot_index`, and `snapshot_index < size`. A record ingested after the
latest checkpoint cannot produce a signed bundle until the next checkpoint
covers it; the exporter returns a retryable error rather than an unsigned
bundle. The checkpoint's `signed_at_unix` is the authenticated signing time
for every record the root covers; the record's own ingest time is not
separately signed in this format, and a claim that needs it must carry
separate evidence. This is the amortized design ADR-0047 §2 requires:
SLH-DSA belongs on roots and rare statements, never on per-record ingest,
so record ingest performs no archival signing. The root, size and time
belong in the statement; an individual leaf is bound by its path instead.
Putting the root inside a leaf would make computing the root circular.
Recursively deriving empty subtree roots keeps a default subtree
consistent with ordinary folding. No field reduction participates in
either hash. Fixed-width integers (`size`, `signed_at_unix`) are bare
`u64be` with no length prefix; only variable-length and hash fields use
`lp`.

Keep depth 20, capacity 1,048,576, zero-based indices and leaf-to-root path
order. Require 20 siblings and direction bits, derive the index from the
bits, enforce `index < size <= 2^20`, and require an append path to address
`index == size - 1`. Fold the same path with the empty leaf and the appended
leaf to reconstruct the prior and resulting signed roots under the same tree
suite. Verify the statement against the pinned authority for the shard. Use
new domains for checkpoint, transition, persistence-challenge and SMT
attestation messages that refer to the new roots. The existing BLAKE3 parser
SMT hash layout stays as specified in ADR-0044 and ADR-0005.

### Append acceptance

A verifier keeps, per `shard_id`, the accepted chain of verified
`(size, root)` entries and its head (root, size, authority key epoch). The
authority and epoch are authenticated on every transition; the pin is the
post-quantum `CheckpointAuthority` entry added by the Phase 3 ADR-0041
amendment, or the static pinned key set until that amendment lands. A
realm-governed shard additionally requires its ADR-0042 realm binding and
epoch. A key rotation adds an epoch and does not start a new chain: the
first transition under a new pinned key must still chain to the head, or it
is a fork.

A verifier with no accepted chain boots on the first transition that
verifies under the pinned authority and folds its path correctly, at any
size, and records its resulting root as the shard's anchor. This is trust on
first use under that authority: a verifier that sees a fork first anchors on
it. A deployment that needs a fixed starting root pins one out of band,
which removes that residual risk.

A transition is handled as follows.

- **Extend.** Accept it when `size == head_size + 1`, its authority is the
  pinned authority for the shard, and its `prior_root` equals the head root.
  Its resulting root and size are appended to the chain and become the head.
- **Already held.** If its resulting `(size, root)` is already in the
  accepted chain and the statement verifies under an authorized key, accept
  it idempotently. When the chain holds a predecessor at `size - 1`, its
  `prior_root` must equal that predecessor; for the bootstrap anchor, the
  statement must be the byte-identical one already held. Return the held
  checkpoint, verify the leaf and path, and leave the chain unchanged.
  Duplicate gossip and a re-delivery of an accepted transition take this
  path, not the fork path.
- **Fork or rollback.** Reject every other transition. A transition at
  `head_size + 1` whose `prior_root` differs from the head root, a different
  root at a size that is already held, and a `size <= head_size` whose
  resulting root is not already held are all forks or rollbacks. A rejected
  transition never advances the chain and is recorded as equivocation for
  that peer.
- **Out of order.** A transition more than one position above the head
  cannot be chained. Hold it in a bounded reorder set of at most 64 positions
  per shard, and apply it only once every lower position links to the head.
  Drop and refetch a statement more than 64 positions ahead of the head, or
  one whose predecessor is refused. A held statement never advances the
  chain. Freshness here is a position bound, not a wall-clock one:
  `signed_at_unix` orders statements but is not a trusted clock, and
  ADR-0046 owns chronological trust.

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
root = BLAKE3("OLY:REDACT:ROOT:V1" || u32be(N) || top)
```

The fold pads `N` leaves to a power of two with 32 zero bytes, and the root
binds `N` over the top node. Signing `N` alone does not stop the issuer
signing a bundle that claims a zero pad leaf as an extra hidden segment, or
parent nodes as the leaves of a shallower tree, under the same anchored root
(deep audit C1-P3-4); binding `N` into the root does.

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

## Quorum approvals

The framing defined under [Replacement commitments](#replacement-commitments)
applies. An SBT claim of M-of-N approval is a set of post-quantum approvals,
not an issuer signature. Each distinct member of the pinned roster signs the same
32-byte message:

```text
roster_entry = lp(suite_id) || lp(pubkey_bytes)
approval = BLAKE3("OLY:SBT:QUORUM:V3" || lp(claim_id)
                  || u32be(threshold) || u32be(roster_size)
                  || Σ roster_entry)
approval_sig = SLH-DSA-SHA2-256s(approval)
```

`claim_id` is the 32-byte credential commitment (`commit_id` in the current
format). `suite_id` is the suite's stable wire name, UTF-8 and `lp`-framed
as in the ADR-0035 envelope, and `pubkey_bytes` is that member's pinned
public key for the suite. The roster is sorted and deduplicated by
`roster_entry` before hashing, as `quorum_cosign_message` canonicalizes the
BJJ signer set; `roster_size` is the deduplicated count. The message binds
the credential and its pinned quorum parameters, so neither the threshold
nor the roster can be changed after approval without invalidating every
collected signature. The verifier rebuilds the message from the pinned
credential row's roster and threshold, never from values carried beside the
signatures, and rejects the claim if that reconstruction differs. The digest
is signed as the message in the suite's pure mode, as for the snapshot
statement. A verifier counts at most one approval per distinct roster member
and rejects the claim unless at least `threshold` members signed this exact
message.

SBT quorum credentials require 2 ≤ M ≤ N ≤ 10 with N ≥ 2: the roster is
capped at ten distinct members, bounding the worst-case bundle, and a
bundle presenting more approvals than roster members is refused before any
signature is checked. Issuance must reject a
request outside that bound, and verification must reject a
credential whose pinned `quorum_threshold` or roster violates it, using the
threshold pinned on the credential row. Acceptance also requires the issuer
anchor in every verifier, offline ones included: at least one counted
approval must come from a key in the verifier's independently pinned
trusted-issuer set, and a verifier given no trust set fails closed rather
than reporting an unanchored count. This is separate from ADR-0041's
`LocalOnly` 1-of-1 configuration, which covers local checkpoint and
trust-list signing and never authorizes an SBT quorum credential.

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
   over the checkpoint and both attestation statements, as ADR-0046 §3
   defines the combined digest.
3. Move SBT issuers and trust-list signers to the new suite. One issuer
   signature covers issuer-backed credentials. A claim of M-of-N approval
   still requires explicit, pinned, post-quantum approvals by M distinct
   members of the signed roster, each signing the message defined under
   [Quorum approvals](#quorum-approvals), which fixes 2 ≤ M ≤ N with N ≥ 2
   at issuance and verification using the threshold pinned on the credential
   row, and keeps ADR-0041's `LocalOnly` 1-of-1 configuration separate from
   SBT quorum credentials. An issuer signature authenticates the issuer's
   assertion and cannot stand in for those approvals. Measure the separate
   wire cost of threshold evidence.
4. Switch the depth-20 snapshot and live chunk fallback commitments,
   record bundle evidence (the root statement, both attestation statements,
   the checkpoint signature and key ID, and the record path), append
   transitions, and persistence challenge.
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
required suite throughout recovery: for these releases each verifier is
pinned to one version and rejects an artifact of another, so no verifier
accepts two versions.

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

## Acceptance scope

The owner approved this ADR and ADR-0045 to ADR-0047 on 2026-12-06 against a
pre-v1, single-developer baseline with no external production artifacts. The
approval fixes the following scope.

- **No legacy migration bridge.** There is no dual-version acceptance
  window in this cutover, no Poseidon-to-BLAKE3 continuity checkpoint, and
  no path that re-signs or re-roots prior evidence. Existing dev fixtures are
  regenerated under the new formats, and the pre-production hash reset
  starts a fresh lineage as described under
  [Versions and rollback](#versions-and-rollback). This does not remove a
  release: wire v4 + bundle v5 still requires the classical signatures
  **and** the pinned SLH-DSA signature, and wire v5 + bundle v6 is
  SLH-DSA-only. Each version is accepted by exact match; neither is a
  bridge to the other.
- **Parameters.** SLH-DSA-SHA2-256s (amended from 192s on 2026-12-10) and
  256-bit BLAKE3 are accepted. The BLAKE3 output is not widened. The ~85-bit generic quantum collision bound
  stays printed on every claim that rests on a 256-bit BLAKE3 collision;
  declining to widen the output does not remove the bound from those claims.
- **1-of-1 dev key configuration.** Local development runs checkpoint and
  trust-list signing with one key under ADR-0041's `LocalOnly` profile:
  `LocalOnly` may use threshold 1, `Production` requires threshold ≥ 2, and
  a production verifier rejects a `LocalOnly` policy. The wire formats still
  define explicit M-of-N approvals and pinned key epochs, so multi-operator
  deployment needs no schema change. A one-key node makes no M-of-N claim
  and produces no checkpoint quorum evidence; ADR-0033's collector is a
  no-op below two pinned signers. SBT credential quorums are separate:
  [Quorum approvals](#quorum-approvals) fixes the bound at issuance and
  verification, so a 1-of-N SBT quorum is still rejected.
- **Ordering guardrails.** These constrain the phases above and are release
  gates, not new phases.
  1. Native Rust path-index validation (20 siblings, index derived from the
     direction bits, `index < size <= 2^20`) lands with tests before any
     change removes a Groth16 verification path, including the ADR-0045
     circuit removals and Phase 8.
  2. The byte and canonical-JSON encoding of every new commitment and
     statement is pinned in shared vectors in the same change that swaps in
     the BLAKE3 commitment, and before the Poseidon section equation is
     deleted.

Acceptance records the decision. These readiness items gate the first
implementation PR that emits a new format, and stay open until each is
recorded:

- trust provisioning and key-epoch plan reviewed;
- rollback rehearsal recorded;
- verifier readiness (Rust, JavaScript, Python) recorded;
- Phase 0 validation passes.

## Consequences

- Olympus archival evidence stops depending on discrete-logarithm hardness.
  Its forgery resistance rests on SLH-DSA under pinned trust, and its
  collision-dependent claims on 256-bit BLAKE3 at the ~85-bit generic
  quantum bound.
- Every checkpoint row, gossip envelope and bundle grows by at least one
  29,792-byte raw signature (about 27 KB more JSON per bundle than 192s would
  cost, measured in `docs/benchmarks/slh-dsa-parameter-sets.md`). Record ingest grows by none: one checkpoint
  signature covers every record the checkpoint commits to, and a standalone
  record bundle re-carries it and the statements it binds. Explicit
  post-quantum M-of-N approvals add one signature per approving member.
- A record's exact ingest time is no longer separately signed. The
  checkpoint's `signed_at_unix` is the authenticated upper bound for every
  record it covers.
- The pre-production cutover starts a fresh lineage. Prior dev roots are not
  evidence under the new suite.
- Redaction loses Pedersen additivity, and no proof system is ready for a
  future hiding requirement.
- Phase 3 depends on an ADR-0041 amendment that does not yet exist.
- `risc0-groth16` and its `ark-bn254` remain linked through `risc0-zkvm`
  until upstream changes, so "no BN254 in the build graph" cannot yet be
  claimed.
- The field, curve and circuit code Olympus maintains shrinks once Phase 8
  completes.

## Alternatives considered

- **SLH-DSA-SHA2-192s.** Selected on 2026-12-06 and replaced on 2026-12-10.
  It saves 13,568 raw bytes per signature (27 KB of hex JSON per bundle or
  credential signature) and signs no faster in the pinned implementation.
  It lowers forgery resistance from category 5 to category 3, below the
  second-preimage bound of the 256-bit commitments. See the
  [Amendment](#amendment-2026-12-10-slh-dsa-sha2-256s).
- **SLH-DSA SHAKE variants.** Both are in FIPS 205. SHA2 is chosen for
  hardware acceleration on verifiers; nothing else in Olympus depends on the
  choice.
- **ML-DSA.** Rejected by ADR-0046 for archival signatures in favor of a
  hash-based assumption.
- **Poseidon over another field.** It would be a new hash suite with new
  vectors, kept only for circuits that this decision removes.
- **Keeping Groth16 or RISC Zero's Groth16 wrapper.** The BN254 pairing is
  classical and fails the archival post-quantum requirement (ADR-0045).
- **A dual-version bridge with continuity checkpoints.** Rejected for the
  pre-v1 baseline: no external artifacts need continuity, and a bridge would
  create a false continuity claim across the hash change. A deployment that
  needs continuity requires a separate decision.

## Amendment (2026-12-10): SLH-DSA-SHA2-256s

**Decision.** The archival suite is **SLH-DSA-SHA2-256s**, replacing the
SHA2-192s selection of 2026-12-06. Every place this ADR names the suite now
says 256s. Nothing else in this ADR changes: the framing, domains, phases,
quorum rule and acceptance scope are as accepted.

**Why the original choice was 192s.** The 2026-12-06 text gave three reasons:
192s saves 13,568 raw bytes per signature; 256s "does not raise the
collision-query bound" of the 256-bit BLAKE3 commitments, so ADR-0047 §3 called
256s over a 256-bit digest "a label, not the property"; and the owner judged
category 3 sufficient "at the measured artifact volumes". No size measurement
at artifact volumes was recorded then: ADR-0046 said the cost "has not been
measured here", and this ADR required one before first emission.

**What the measurement shows.** Recorded in
[`docs/benchmarks/slh-dsa-parameter-sets.md`](../benchmarks/slh-dsa-parameter-sets.md):

- A checkpoint bundle, and an ADR-0048 record bundle, carries one PQ
  signature. It is 37.8 KB of JSON at 192s and 64.9 KB at 256s (22.4 KB and
  38.2 KB gzipped).
- A credential with one issuer signature is 33.6 KB against 60.7 KB; a 2-of-3
  quorum credential is 66.1 KB against 120.4 KB.
- Signing takes the same time for both sets (about 0.4 s); verification
  costs 0.17 ms more at 256s.
- The checkpoint cron emits a new row only when a shard's tree has grown,
  at most once per `OLYMPUS_ANCHOR_INTERVAL_SECS`. Per shard, each node
  storing the rows holds about 0.24 GB a year more at the 3600 s default,
  2.9 GB at the 300 s cadence in `.env.example`, and 14 GB at the cron's
  60 s floor, in today's hex JSONB encoding; raw bytes halve each figure.

These are kilobytes per artifact that a person downloads, attaches to a
filing or verifies offline, and a quarter of a gigabyte a year per shard at
the default cadence. Only an operator who runs the 60 s floor on a shard that
grows every minute reaches double-digit gigabytes a year, and that operator
can halve it by storing raw bytes. None is a constraint for a desktop ledger
node at the default.

**Why 256s is not a label.** The collision argument holds for what it covers:
neither set raises the ~85-bit generic quantum collision bound, and that bound
stays printed on every claim that rests on a BLAKE3 collision. But a collision
helps only an attacker who authored both colliding inputs before they were
committed. To substitute a record someone else committed, the attacker needs a
second preimage, which costs about 2^128 under Grover. A signature forgery is
different in kind: it lets an attacker sign any checkpoint statement under the
authority's key, which defeats every record at once. Category 3 is defined
against AES-192 key search (about 2^96 under generic Grover); category 5 against
AES-256 (about 2^128). At 192s the signature would be the weakest link for
records the attacker did not author; at 256s it matches the second-preimage
bound. These are generic query estimates, which NIST's depth limits raise for
both sets, not a practical attack cost for either.

**Why now.** The code already signs with 256s: `olympus-crypto`'s
`checkpoint_pq` and the hybrid envelope use `Sha2_256s`, and
`docs/reference/checkpoint-bundle-schema.md` already specifies the 59,584-character
signature for bundle v5. Keeping 256s needs no code change, no new vectors,
no key regeneration and no re-signing. Switching after v1 would need a new
suite name, new vectors, new keys and a dual-version decision under
[Versions and rollback](#versions-and-rollback); switching before v1 to save
27 KB per artifact would give up forgery margin for no constraint the
measurement found.

**Follow-on.** ADR-0046's parameter-set section and ADR-0047's
artifact-class table and §2 are amended to match in the same change.
Storing `pq_signature` as raw bytes rather than hex JSON would halve the
storage figure; that is an encoding decision for the wire v5 / bundle v6
format, not for this amendment.

## Amendment (2026-12-14, proposed): step 5 formats

**Status.** Proposed 2026-12-14. Item 2 was accepted by the owner on
2026-12-15 ("I want pq"). Items 1 (redaction V5) and 3 (dataset
`slh-dsa-sha2-256s` suite) are implemented; item 2 (checkpoint anchor
statement, bundle v9) is in progress; item 4 (live admin MAC) is pending
and explicitly not accepted — the 2026-12-15 acceptance covers item 2
only and does not implicitly accept item 4.
Step 5 says to move the archival Ed25519 paths to SLH-DSA and to give live
admin requests a keyed BLAKE3 MAC, but the steps above do not fix the
formats. This amendment proposes them, following the precedents of
`checkpoint_pq` (ADR-0046) and the SBT issuer legs (step 3).

**Shared rules.** Each artifact class gets its own SLH-DSA-SHA2-256s key,
its own `OLY:<CLASS>:PQ:KEY:V1` key-ID domain
(`key_id = BLAKE3(domain || public_key)`), and its own digest domain, which
is also the FIPS 205 context. Signing is hedged, with fresh OS randomness for
every signature. A verifier resolves the key ID against its own pinned key
set for that class and never trusts a key carried in the artifact. Existing
Ed25519 artifacts stay verifiable as legacy and are labelled classical-only,
as [Versions and rollback](#versions-and-rollback) requires, except for the
explicit pre-v1 checkpoint-bundle cutover in item 2.

1. **Redaction bundles (V5).** The V4 segment table, signed payload and
   nullifier are unchanged except for the `:V5` payload domain
   (`OLY:REDACTION_BUNDLE:V5`). The issuer signs
   `BLAKE3(OLY:REDACTION:PQ:V1 || lp(key_id) || BLAKE3(signed payload))`
   with a dedicated redaction key loaded from
   `OLYMPUS_REDACTION_PQ_KEY_FILE`. `GET /redaction/issuer-key` serves the
   public key, its key ID and the key history. Verifiers pin keys through
   `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS` (server) or an explicit trust input
   (offline Rust, JavaScript and the browser). The producer stops minting V4
   once V5 ships.
2. **Checkpoint anchor statement.** A format-3 checkpoint's `anchor_hash`
   already commits to the SLH-DSA checkpoint signature
   (`checkpoint_v6::anchor_hash`), so the separate Ed25519 signature over
   `anchor_hash` (red-team C1, migration 0042) adds no authenticity that a
   post-quantum verifier relies on. Checkpoint bundle schema v9 drops the
   `ed25519` block; pre-v1 hard cutover, no dual-acceptance window: v8/v7/v6
   bundles are refused by name as superseded schema (UNANCHORED class,
   never VALID), not verified under the old rules. Retain the original
   exported bytes, the matching historical verifier and its independent
   trust inputs if a historical bundle still needs to be checked. New
   checkpoints stop writing the Ed25519 columns, which stay for history. No
   Ed25519 anchor key is provisioned for this leg; an existing
   `anchor-ed25519.key` file is inert and is not auto-deleted. Federation
   acceptance carries no Ed25519 leg (wire v7 checkpoints verify under the
   pinned SLH-DSA key only; the only Ed25519 in `federation/` is Tor onion
   identity), so no wire bump is required for this item.
3. **Dataset headers and sidecars.** Add an SLH-DSA-only header suite,
   `slh-dsa-sha2-256s`, beside `ed25519` and
   `hybrid-ed25519-slh-dsa-sha2-256s`, signed through the existing
   ADR-0035 envelope v3 with a dedicated dataset key. New headers use it.
   Readers keep accepting the two older suites as legacy. Sidecars are
   private witness files with no signature of their own: loading one checks
   it against the signed header's envelope, so they follow the header's
   suite and need no format change.
4. **Live admin requests (ADR-0036).** The request fields and
   `signed_request_message` stay. The Ed25519 envelope is replaced by a tag:

   ```text
   mac_key = BLAKE3-keyed(admin_mac_master,
                          "OLY:ADMIN-MAC:KEY:V1" || lp(operator_id) || lp(key_id))
   tag     = BLAKE3-keyed(mac_key, "OLY:REQUEST:MAC:V1" || signed_request_message)
   ```

   `admin_mac_master` is a new 32-byte production secret,
   `OLYMPUS_ADMIN_MAC_MASTER_KEY`, separate from `OLYMPUS_ADMIN_KEY` and
   from every signing key. The server stores no per-key MAC secret: it
   derives `mac_key` on demand, and hands it to the operator once, when the
   operator's API key is created. The tag is compared in constant time.
   Freshness, the `signed_request_nonces` replay table, the API-key binding
   and the per-route scopes stay as they are. Revoking the API key revokes
   its MAC key. Rotating the master revokes every MAC key at once. Operator
   Ed25519 keys stop authorizing admin requests once the MAC ships.

**Order.** One PR per artifact class, each with its own vectors and the
Rust and JavaScript verifiers in step: redaction V5, then the checkpoint
anchor statement, then dataset headers, then the admin MAC.

**MAC key decision (owner, 2026-12-14).** The admin MAC key is derived
from the master secret as above, not generated per key and stored
encrypted. Derivation needs no new table and no stored secret. The cost is
that a leaked master forges every operator's requests until it is rotated,
so the master is held like the other production secrets and rotated on any
suspicion of exposure.

## Implementation progress

Step 3 (SBT issuers), landing as a PR stack: every credential carries an
SLH-DSA-SHA2-256s issue leg and, once revoked, a revoke leg beside its BJJ
signatures (`OLY:SBT:PQ:ISSUE:V1`, `OLY:SBT:PQ:REVOKE:V1`, migration 0066),
and quorum credentials pin a post-quantum roster and `OLY:SBT:QUORUM:V3`
approvals (migration 0067). The BJJ legs stay, and both are required, as
ADR-0046 requires for hybrid checkpoints. The suite is 256s, matching the
checkpoint key; the
[2026-12-10 amendment](#amendment-2026-12-10-slh-dsa-sha2-256s) settled it. Issuer keys verify
against the static pins in `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`, with no
rotation, until the ADR-0041 amendment gives trusted issuers a
post-quantum key. Trust-list signers remain BJJ until that amendment.
`docs/guides/sbt-deployment.md` describes the formats.

## Amendment (2026-12-17): credential statements bind the quorum policy (audit M8)

The V1 issue/revoke statements above bound `commit_id` only. Whether a
quorum was required, its threshold and roster, and whether the credential
was revoked were read from unsigned row columns, so a database-tier write
could null `quorum_threshold`/`quorum_pq_roster`/`quorum_pq_approvals` to
downgrade a quorum credential to single-signer, or clear a revocation.
Migration 0067's shape CHECK constrained only which columns are present
together; it authenticated none of them.

Issuance and revocation are now `OLY:SBT:PQ:ISSUE:V2` /
`OLY:SBT:PQ:REVOKE:V2`, each binding a policy tail
`u8(quorum_required) || u32be(threshold_or_0) || u32be(roster_size) ||
Σ lp(suite) || lp(public_key)` over the canonical roster. The non-quorum
policy is signed explicitly. Partial quorum columns are refused by name
(`quorum_policy_partial`) and never read as non-quorum in the verify
endpoint and in scope resolution; the JavaScript and Python offline
verifiers take no stored columns and instead require the policy as an
explicit argument, throwing when it is missing. This is a
hard cutover with no legacy fallback: V1 signatures verify nowhere, and
the bootstrap authority SBT re-mints when its stored signature does not
verify as V2. Vectors: `verifiers/test_vectors/sbt_pq_v2.json`.

Residual, stated plainly: clearing *both* revocation columns restores the
genuine pre-revocation row, and no row-local signature can distinguish
that rollback from never-revoked. Closing it needs an external monotonic
anchor for revocation state (for example checkpoint-anchored revocation
records with anchored absence), which is a separate leg. Half-cleared
revocations (either column alone) fail closed today.
