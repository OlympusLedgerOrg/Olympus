<!-- SPDX-FileCopyrightText: 2026 Olympus Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0049: Snapshot-tree consistency proofs

**Status:** Accepted (2026-12-12)
Phase 2 core and Phase 3 acceptance wiring (PR-1…PR-6) are implemented; this ADR freezes the formats below
(decision D1).
**Date:** 2026-12-11; accepted 2026-12-12

## Context

Checkpoint verification authenticates each snapshot root independently.
Nothing proved that a later checkpoint's tree extends an earlier one's:
a fork splice — accept size `n`, later present a rewritten history at
`n + k` — verified checkpoint by checkpoint (audit Slices 4/5, High
H1). Phase 0 made padding canonical (hidden leaves beyond the signed
size are refused) and Phase 1 made equivocation response policy
(flagged rows never anchor). This ADR records the Phase 2 proof core;
Phase 3 acceptance wiring and Phase 4 claim wording are separate.

Honest scope: a consistency proof proves *tree B extends tree A*. It is
only as strong as the prior checkpoint A the verifier already trusts
(pinned/genesis anchor, later quorum-witnessed). It does not stop a
fork presented to a fresh verifier from before that verifier's anchor,
and no document may claim unanchored append-only.

## Decision

**Current scope.** ADR-0050 raises the depth to 32 and the proof bound
to 64 hashes. ADR-0051 adds the v8 witness verdicts to the consistency
rules below. A satisfied quorum cannot promote an UNANCHORED bundle.
See the [bundle schema](../reference/checkpoint-bundle-schema.md) for precedence.

For the depth-20 BLAKE3 snapshot tree (ADR-0048 step 4), the proof that
the size-`n` tree extends the size-`m` tree (`0 <= m <= n <= 2^20`) is
the ordered hash list:

- **Frontier cover of `[0, m)`**: the minimal aligned-subtree partition
  of the prior range (at most 20 nodes).
- **Suffix cover of `[m, n)`**: the minimal aligned-subtree partition
  of the appended range.

Node positions are derived from `(m, n)` alone; no indices travel on
the wire. The verifier folds frontier + canonical empty padding to the
prior root and frontier + suffix + canonical empty padding to the new
root; both must match roots the caller has already authenticated
(checkpoint signatures bind shard/root/size). Special cases: `m = n`
is the empty proof and requires equal roots (different roots at equal
size is equivocation, not consistency); `m = 0` requires the prior root
to be `empty[20]`, enforced by the fold or, for the empty `0 -> 0`
proof, by a direct comparison; `n = m + 1` agrees with the
existing append verification. At most 40 hashes (1,280 bytes raw);
exhaustive small sizes and sampled capacity boundaries measure at most
39.

The envelope digest binds the proof to its context so it cannot be
transplanted across shards, sizes or checkpoint pairs:

```text
digest = BLAKE3("OLY:SNAP:CONSISTENCY:V1" || lp(shard_id)
                || u64be(m) || u64be(n)
                || lp(prior_root) || lp(root)
                || u64be(node_count) || nodes…)
```

The digest binds; it does not authenticate. Phase 3 authentication is by
construction, with no added signature over the envelope: `shard_id`, `n`
and `root_n` come from the candidate checkpoint, whose SLH-DSA signature
under the pinned key binds them; `m` and `root_m` come from the
verifier's own anchor record, never from the wire, the bundle, or the
serving peer; `nodes` are untrusted and authenticate themselves by
folding to both roots. Verification recomputes the digest from those
inputs. Without an anchor pin the offline verifier checks the envelope
shape only. UNANCHORED makes no claim about its digest or folds.
Proof *serving* therefore needs no signer authentication
for soundness — anyone may serve nodes, because the folds decide —
while the checkpoint itself still needs its signature under the pin.

## Frozen formats (D1)

- **Federation wire v6** envelope: optional
  `consistency: {prior_size, nodes, digest}`. `prior_root` is
  deliberately absent: it is the verifier's anchor, and carrying it
  invites trusting it. Wire v5 and older are refused by name (hard
  cutover, D4); there is no dual-accept window, because a window is a
  downgrade path.
- **Checkpoint bundle v7** (`olympus-checkpoint-bundle/v7`):
  `consistency: {anchor_size, anchor_root, nodes, digest} | null` plus
  an `anchoring` label travelling with the artifact. Here
  `anchor_root` *is* carried, because a bundle is evidence for a third
  party — but it is evidence, not trust: the verifier compares it
  against the operator's pin and only then folds. A bundle whose
  carried anchor differs from the pin is INVALID for that pin, not
  "valid under its own anchor."
- **Verdicts, identical in JS/Rust/Python:** VALID (exit 0) only with a
  pinned key and a pinned anchor exactly matching the carried anchor
  and a proof folding from that anchor, and the verdict names its
  anchor. For supported bundles, UNANCHORED (exit 3) means cryptography
  verifies but anchoring is absent (no pin or no proof). After the v9
  cutover, superseded v8/v7/v6 bundles also exit 3 with UNANCHORED,
  but with reason `superseded_schema_v8`, `superseded_schema_v7`, or
  `superseded_schema_v6` and witness status `superseded`. That is a format
  refusal, not a signature check; do not infer authentication from the
  verdict or exit code alone. INVALID (exit 1) is for failed checks.
  ADR-0051 refines the anchored verdict
  with VALID_WITNESSED (exit 0) and WITNESS_UNSATISFIED (exit 3).
- **Acceptance:** advancement requires a verifying consistency proof
  or the contiguous append witness. Any required quorum must also pass. The same
  size and root restate the pin without advancing it. A smaller checkpoint
  matching verified history can be `historical_verified`. Only anchored rows
  anchor, cosign, or serve as latest. An invalid or withheld proof is
  never sufficient for equivocation or auto-blocking. Two conflicting
  signed statements provide transferable evidence. Local federation
  policy also classifies a signed contradiction of the operator's pin
  at the same size as `proven_equivocation`, even if the pin was entered
  manually and no earlier signed row exists (see D3 and
  [federation H-12](../guides/federation.md)). That local freeze alone does
  not establish a pair of signed statements.
- **Claimed time:** `signed_at` is signer-claimed time. It never
  orders acceptance (tree size against the anchor does), and verdicts
  label it claimed-time. Fresh acceptance paths require fresh time;
  historical verification against a retained closed-window pin is
  labelled claimed-time, never plain VALID. Pin removal on compromise
  remains the operator rule. The offline bundle interfaces accept static
  keys and have no validity-window or stored-history lookup. Federation
  checks a 300-second future bound and stored history under a pinned
  peer key. Neither surface establishes key authorization at claimed time.

Verification check order, identical in every runtime: size within
capacity, `m <= n`, exact node count derived from `(m, n)`, envelope
digest, frontier fold to prior root, frontier+suffix fold to root.
Reason codes: `size_too_large`, `consistency_size_order`,
`consistency_node_count`, `consistency_digest_mismatch`,
`prior_root_mismatch`, `root_mismatch`.

Surfaces: producer generation + verification in
`olympus_crypto::snapshot_tree` (`consistency_nodes`, `frontier_cover`,
`consistency_digest`, `verify_consistency`); verification + digest in
the independent Rust verifier, the JavaScript verifier and the Python
port, held to shared vectors in
`verifiers/test_vectors/snapshot_tree_vectors.json` (`consistency_cases`)
plus exhaustive `m <= n <= 64` tests: against brute-force roots in the
JavaScript and Python suites, and in the producer against the sparse
`compute_root`, which a unit test checks against a naive full build.

## Decisions (accepted 2026-12-11)

- **D1 — Format freeze timing.** Design Phase 3 wire needs before
  freezing `V1`; freeze with this ADR's acceptance. Done: the frozen
  formats are recorded above.
- **D2 — Frontier persistence.** Persist the frontier cover per
  checkpoint (ordered hash list, positions derived from size, at most
  640 bytes) rather than regenerating from leaves. The producer API
  (`frontier_cover`) and the frontier schema (`checkpoint_frontiers`,
  migration `0073`, from Phase 3 PR-1) are in this PR; the serving
  path is Phase 3 PR-2.
- **D3 — Auto-block scope.** Proven-equivocation-only, default-on
  (flipped in Phase 3 PR-3; merged Phase 1 code was opt-in, and the
  earlier text claiming otherwise was wrong). The signature gate runs
  before classification, so a forged push cannot block a peer, and a
  bad proof quarantines instead of blocking.
  `OLYMPUS_FEDERATION_AUTO_BLOCK=0` opts out.
- **D4 — Mixed-version federation.** Hard cutover pre-v1; no
  capability negotiation or quarantine compatibility for proof-less
  peers (Phase 3).
- **D5 — Anchor UX.** Both config-file pin and CLI pin, fail-closed;
  trust-on-first-use only as an explicit, labelled confirmation
  (Phase 3).
- **D6 — SMT root.** Snapshot consistency does not prove the SMT
  append-only; state that residual in the threat model for v1 rather
  than building an SMT consistency package now (Phase 4 wording).
- **D7 — Equivocation evidence gossip.** Later, after Phase 3;
  acceptance rule first, split-view evidence second.
- **D8 — Bundle format.** Version bump for anchor + proof inclusion;
  unanchored bundles remain producible but are never VALID-labelled
  (Phase 3).

## Consequences

- Phase 3 acceptance is wired (federation, gossip, monitor, offline
  bundle/CLI) against the tested core. The honest claim is anchored
  extension: a checkpoint proven to extend the verifier's pinned
  anchor. No surface may claim unanchored append-only, and a fork
  shown to a fresh verifier before that verifier's anchor is not
  stopped by this mechanism — pinning (or explicit, labelled TOFU
  confirmation) is the operator act that creates the anchor.
- New public API and new `SnapshotTreeError` variants are breaking for
  exhaustive matches pre-v1: `olympus-crypto` 0.5.0 -> 0.6.0,
  `olympus-verifier` and `@olympus/verifier` 0.2.0 -> 0.3.0, Python
  `olympus-manifest` 0.3.0 -> 0.4.0, lockfiles updated.
- Proof generation from a leaf list is linear in the suffix subtree
  sizes; serving is checkpoint-sizes-only, bounded by the persisted
  frontier (D2) plus on-demand suffix generation under a shared
  rate/concurrency budget. Leaves and frontiers are retained
  indefinitely for v1; pruning would make old anchors unprovable and
  must become part of the anchor contract before it ships.
- Residual (D6): snapshot consistency does not prove the SMT
  append-only. A checkpoint binds both roots at one size; SMT history
  rewriting between checkpoints remains a stated residual for v1 (see
  the threat model).
