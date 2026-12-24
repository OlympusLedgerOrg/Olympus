# ADR-0051: Checkpoint quorum as a witness layer on anchored acceptance

- **Status:** Accepted (2026-12-13); implemented (PR-1…PR-5)
  across the checkpoint-quorum stack (caps, trusted-witness anchor API, cosign responder policy,
  evidence mode + bundle v8, required mode + wire v7). This ADR is the
  normative record for that stack; `docs/guides/federation.md` §6 is the operator
  runbook and `docs/reference/checkpoint-bundle-schema.md` the bundle contract.
- **Builds on:** ADR-0049 (snapshot consistency proofs — the acceptance
  anchor this layer sits on), ADR-0048 (post-quantum archival suite —
  SLH-DSA-SHA2-256s checkpoint keys), ADR-0033 (checkpoint-quorum
  co-signatures; its V2 BabyJubJub scheme is superseded by the V3
  SLH-DSA scheme recorded here — see "Relation to ADR-0033").
- **Decisions:** Q1–Q8 of the checkpoint-quorum package plan, accepted
  2026-12-12: roster cap 16; evidence mode is the default when a
  threshold ≥ 2 is configured, required mode opt-in; approvals-on-wire
  is a wire-version hard cutover, not an additive field; the witnessed
  verdict is a distinct label (`VALID_WITNESSED`); the credential
  cosign door shares the responder policy; the Python SBT-quorum wrapper
  ships with the caps work; required-mode witnesses are one node-wide
  operator-listed set (shards override mode and threshold only); cost budgets T1–T6 are acceptance budgets, measured in
  PR-1/PR-3/PR-4.

## Context

Consistency proofs (ADR-0049) answer one question: does this checkpoint
extend the history the verifier already pinned? They do not answer a
second, independent question: did other operators see this statement?
A signer can equivocate toward a fresh verifier who has no anchor yet,
and a lone operator's checkpoint carries no evidence that anyone else
observed it. Checkpoint quorum is the witness layer for that second
question: M of N pinned operators co-sign the origin's signed
checkpoint statement.

The audit (Slice 5, Slice 10 M4) found the pre-existing quorum
collected but never required, uncapped (unbounded SLH-DSA verifications,
repeated invalid approvals re-verified, no early exit), and unanchored —
a grafted roster of attacker keys could "satisfy" it. This ADR records
the corrected design.

## Decision

### Witness, never anchor

Quorum is a witness layer on top of anchored acceptance, not a
replacement anchor. The two properties are independent and both are
named in every verdict:

- Consistency anchoring proves extension of trusted history.
- Witness quorum proves M operators saw the statement.

An unanchored checkpoint stays UNANCHORED however many witnesses sign.
An anchored checkpoint without satisfied quorum is anchored and
labelled witness-unsatisfied. Only the conjunction earns
`VALID_WITNESSED`, naming both anchors (consistency size/root and
roster pin identity). No verdict is ever derived from stored counters;
satisfaction is always recomputed by the verifier against its own pins.

### Approval scheme (V3)

Each approval is an SLH-DSA-SHA2-256s signature by a peer's pinned
checkpoint key over the origin's signed checkpoint message, the
threshold, and the sorted roster, under domain
`OLY:CHECKPOINT:QUORUM:V3`. Binding threshold and roster into the
signed message means neither can be altered after collection without
invalidating every approval. `(M, roster)` is pinned once per
checkpoint, insert-only; a later configuration change never re-scopes
an already-pinned checkpoint.

### Caps and counting (PR-1)

Identical in producer Rust, independent Rust, JS, and Python:
`2 ≤ M ≤ N ≤ 16`; more approvals than roster members (`K > R`) is
refused before any signature is checked. Each roster member gets one
attempt — a later approval naming an attempted member is a duplicate
and is never verified, even after an invalid first attempt. Attempts
are ordered origin first, then trusted witnesses, then the rest, and
stop at the threshold, reporting `duplicate_approvals` and
`not_checked`. A legacy pin over the cap is retained as evidence,
never truncated, and nothing collects or satisfies under it.

### Trusted-witness anchoring (PR-2)

Counting is not acceptance. The anchored verifiers
(`verify_checkpoint_quorum_v3` offline,
`verify_checkpoint_quorum_v3_federation` exact-pin, and their
Rust/JS/Python ports) require:

- an explicit, non-empty trusted-witness set — empty fails closed
  (`empty_trusted_witness_set`); trust is never taken from the artifact
  under test;
- the origin on the roster with a counted approval;
- at least one counted non-origin approval from the trusted set.

Offline, every non-origin roster member must be trusted, so a grafted
roster counts but never anchors (`roster_not_subset_of_trusted`). In
federation, where the node holds a pin for the checkpoint (the
producer, for its own checkpoints), the roster must exactly match it
(`roster_pin_mismatch`); a receiver judging a peer's checkpoint holds
no pin for it and applies the subset rule against its own trusted set.
A witness whose active peer record is blocked, or that was removed and
not re-added, no longer anchors. The bare count survives only as
`count_checkpoint_quorum_v3_approvals_unanchored`, documented
non-authoritative and used for collection bookkeeping.

### Cosign responder policy (PR-3)

A node signs only parameters it also trusts, on both cosign doors
(checkpoint and credential, Q5). The presented roster must be a subset
of the responder's locally trusted set; an unknown member is refused
by key ID (`unknown_roster_member`), never dropped, because dropping
one changes the signed message. Duplicates are refused, and `M` must
not be below the responder's configured threshold
(`threshold_below_local_minimum`), so a requester cannot pad the
roster with Sybil keys or lower the threshold this node endorses. A
frozen anchor stops cosigning until an operator re-pins
(`anchor_frozen`). Signing runs under a per-requester rate budget and
a shared two-permit semaphore. A repeated request is answered with the
approval already made, and a checkpoint its origin has replaced draws on
a separate budget, so replaying an origin's requests cannot spend the
budget it needs for its newest checkpoint; refusals carry stable reason codes,
are logged with the roster hash, and never yield a partial signature.
The checkpoint door additionally approves only a checkpoint this node
already stored as `anchored_accepted` from that signer, equal in every
signed field — a node never blindly co-signs a statement it has not
itself anchored.

### Modes (PR-4 evidence, PR-5 required)

- **Off** — threshold 1 collects nothing; named as disable.
- **Evidence** — the default when `M ≥ 2` is configured (Q2).
  Approvals are collected, stored, exported in bundle v8, and labelled
  on monitor rows as stored evidence only; acceptance never waits for
  them.
- **Required** — opt-in per shard, the only liveness-changing mode.
  A consistency-anchored checkpoint whose carried witness envelope is
  not anchored-satisfied against the operator-listed witnesses
  quarantines as `quarantined_pending_witness`: it does not anchor,
  cosign, or serve as latest, and promotes on re-push, pull, or gossip
  retry when satisfaction is established under the acceptance lock.
  Invalid or withheld approvals are delay, never equivocation and
  never auto-block. Required mode prefers stall over unwitnessed
  advance; witness downtime holds the shard's anchored tip, visibly.

Mode, threshold, and witness configuration are validated together:
an invalid environment combination fails startup in every binary, and
the per-shard admin endpoints refuse an override that would make an
invalid combination with the environment. A stored override that the
environment later invalidates fails closed at verification time
(required mode quarantines pending witness). Required-mode
witnesses are operator-listed (Q7), plus the local key.

**Bootstrap rule:** a node only cosigns checkpoints it has itself
anchored, so an all-required federation cannot bootstrap a quorum from
nothing. Witnesses must first be able to anchor in evidence/off mode,
or approvals must already exist, before required receivers can
promote. Enable required mode only after evidence mode shows the
quorum actually forming.

### Wire v7 and bundle v8

Approvals travel on the federation wire from PR-5 as an optional
`witness` envelope (`{threshold, roster, approvals}`) on gossip push
and pull-latest, with pre-verify caps and 1.25 MiB body caps sized for
a full 16-approval quorum. Wire v6 was a closed shape
(`deny_unknown_fields`) whose 1 MiB caps a full quorum exceeds, so per
Q3 this is the wire-v7 hard cutover, not an additive v6 field: v6 and
older are refused by name, mixed fleets partition until upgraded, and
there is no dual-accept downgrade window.

Bundle export is schema v8: a `witness` block (threshold, roster,
stored approvals, producer `witness_status`; `null` when quorum is
off; legacy oversized pins export as evidence only) beside the v7
consistency block. Verifiers check it against the caller's own
`--witness-pin`; `--require-witness` makes an unsatisfied witness exit
3 (`WITNESS_UNSATISFIED`) instead of plain VALID. Legacy v7 bundles
verify witness-absent; v6 bundles verify as UNANCHORED. Monitor rows
carry stored-evidence labels only and assert no satisfaction.

## Relation to ADR-0033

ADR-0033 recorded the V2 scheme: BabyJubJub EdDSA-Poseidon approvals
over a BLAKE3 fold binding chain, epoch, root, threshold, and signer
set. The post-quantum migration (ADR-0046/0048) replaced checkpoint
signing with SLH-DSA, and the V3 scheme above is its successor:
approvals sign the origin's checkpoint message itself rather than a
re-derived fold. ADR-0033 remains the historical record of the V2
design and its pin-on-first-attempt rationale, which V3 retains;
where the two conflict, this ADR governs.

## Consequences and residuals

- A fresh verifier with no pins is still not protected against a fork
  shown before its anchor. Quorum narrows this — the fork must also
  gather M trusted witnesses — but does not close it; pins remain the
  trust root.
- Snapshot consistency does not prove the SMT append-only between
  checkpoints (ADR-0049 decision D6 residual); quorum does not change
  that.
- `signed_at` inside checkpoint statements is signer-claimed time,
  labelled claimed-time in verdicts, and never orders acceptance.
  Witness approvals attest observation of the statement, not its
  timestamp.
- Equivocation-evidence gossip remains deferred (ADR-0049 decision
  D7); invalid proofs or approvals quarantine and are never treated
  as equivocation — only conflicting signed statements prove it.
- Required mode trades liveness for witness assurance by design.
  Operators who cannot staff the witness set should stay in evidence
  mode, which is why evidence is the default.
- Cost is bounded and measured: cap-size verification is ~13 ms in
  Rust, adversarial over-cap input is refused pre-verify in
  nanoseconds, signing is ~0.9 s per approval under a two-permit
  bound, and a cap-size bundle is ~1.0 MB inside the 1.25 MiB budget.
  Browser verification cost and peak memory remain unmeasured and are
  not claimed.
