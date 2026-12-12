<!-- SPDX-FileCopyrightText: 2026 Olympus Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0049: Snapshot-tree consistency proofs

**Status:** Proposed (2026-12-11; Phase 2 core implemented, wire format not frozen until Phase 3 design D1).
The Phase 2 proof core is implemented in the PR introducing this ADR; the
wire format is **not frozen** until the Phase 3 acceptance design is
reviewed (decision D1 below), at which point this ADR is accepted with the
frozen format or amended.
**Date:** 2026-12-11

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

The digest binds; it does not authenticate. Phase 3 must carry it over
an authenticated channel (signed federation push / cosignature) or take
shard and roots from signature-bound checkpoints, and must state which.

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
  freezing `V1`; freeze with this ADR's acceptance. This PR therefore
  ships the core and a Proposed ADR, not a frozen wire format.
- **D2 — Frontier persistence.** Persist the frontier cover per
  checkpoint (ordered hash list, positions derived from size, at most
  640 bytes) rather than regenerating from leaves. The producer API
  (`frontier_cover`) and the frontier schema (`checkpoint_frontiers`,
  migration `0073`, from Phase 3 PR-1) are in this PR, and so is the
  serving path (Phase 3 PR-2), which reads the persisted frontier.
- **D3 — Auto-block scope.** Proven-equivocation-only, default-off:
  operators opt in with `OLYMPUS_FEDERATION_AUTO_BLOCK=1`. Already
  merged in Phase 1.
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

- Phase 3 can wire acceptance (federation, gossip, monitor, offline
  bundle/CLI) against a tested core; until then no acceptance behaviour
  changes and no append-only claim strengthens.
- New public API and new `SnapshotTreeError` variants are breaking for
  exhaustive matches pre-v1: `olympus-crypto` 0.5.0 -> 0.6.0,
  `olympus-verifier` and `@olympus/verifier` 0.2.0 -> 0.3.0, Python
  `olympus-manifest` 0.3.0 -> 0.4.0, lockfiles updated.
- Proof generation from a leaf list is linear in the suffix subtree
  sizes; serving arbitrary historical proofs is bounded by the
  persisted frontier (D2) plus on-demand suffix generation, with
  rate limits a Phase 3 / Slice 10 concern.
