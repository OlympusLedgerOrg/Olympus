# ADR-0031: Transition attestations + enforced insert-only ledger (and the peer-coverage gap)

- **Status:** **Accepted, implemented (2026-06-16); §4 decided 2026-12-03 (Option 1).**
  Hardened 2026-07-22. PR1 transition-attestation primitives and PR2
  write-once enforcement are live.
  Migration `0053` corrects the original `0049` emission semantics by storing
  the actual previous snapshot root, appended leaf, and Merkle path. The
  cross-peer coverage question (§4) is decided — Option 1, submitter-scoped —
  and PR3 is not yet implemented; local insert-only enforcement is no longer
  merely proposed.
- **Superseded in part by ADR-0048 step 4** (2026-12-10, BLAKE3 snapshot
  tree and SLH-DSA-only format-3 checkpoints): the Baby Jubjub
  `TransitionAttestation` described in §1–§2 is no longer written. A format-3
  checkpoint's single SLH-DSA-SHA2-256s signature (`olympus_crypto::checkpoint_v6`)
  covers the append transition `prior_root → snapshot_root` under
  `OLY:SNAPSHOT:PERSIST:V2`, which binds the shard, so there is no separate
  attestation or BJJ key. Format 1/2 rows that carry the old attestation stay
  as history and are refused by name where an explicit lookup reaches them.
  The §4 persistence challenge is answered as `challenge_version` 3, an
  `OLY:PERSISTENCE:CHALLENGE:V2` SLH-DSA signature by the checkpoint key. The
  insert-only enforcement of §2 (the write-once guard) is unchanged. This ADR
  remains the record of why the transition is signed.
- **Builds on:**
  - ADR-0005 (structured length-prefix framing — `lp(x)` is the normative byte
    encoding for the new `persist_message`).
  - ADR-0009 (Poseidon / BJJ-EdDSA — the attestation is signed under the BJJ
    authority key, the same key family that signs SBTs and own-checkpoints).
  - ADR-0021 (SMT + CT-style operational hardening — the §4
    persistence-challenge is a CT-style "prove-you-still-hold-it" probe).
  - ADR-0022 (lazy deep-node storage — the enforcement check in PR2 lives inside
    `update_batch_inner`, which already owns the H-4 write lock).
- **Protocol change:** checkpoint bundle and peer wire formats advance to v3 to
  carry the append witness. No leaf/node hash, circuit, vkey, ceremony manifest,
  existence/unified circuit, or SSMF golden vector changes. There is **no
  migration-class hash event** here.

## Context

Olympus commits ingested records into a parser-bound sparse Merkle tree and
periodically emits a signed checkpoint (`anchoring/own_checkpoint.rs::build_and_persist`)
that signs the Poseidon `snapshot_root` under the BJJ authority key, anchors a
domain-separated digest externally (RFC 3161 / Rekor / OTS), and — under the
`federation` feature — gossips a `PeerCheckpoint` to peers over Tor.

Three properties are weaker than the threat model assumes:

1. **Insert-only is implied but not stated as an invariant.** The persistent
   writer (`PersistentSmt::update_batch_inner`, `src-tauri/src/smt/tree.rs:264`)
   has a `write_once` guard that rejects rewriting an existing key to a
   *different* `value_hash` — but it is a *parameter* (`update_batch_write_once`
   sets it `true`; `update_batch` sets it `false`). There is **no leaf-delete /
   tombstone path** anywhere (`LeafUpdate` is the only mutation entry; there is
   no `remove` and no `DELETE FROM smt_*`). So the ledger is *already* physically
   insert-only — but nothing names it as a guaranteed invariant, nothing signs an
   attestation that two consecutive roots are related by *append only*, and the
   non-`write_once` ingest path can silently overwrite a value.

2. **A checkpoint says "I am at root R over N leaves" — it does not say "and R is
   R_prev plus appends."** A peer (or an external verifier) receiving two
   checkpoints `(R_prev, N_prev)` then `(R, N)` cannot tell a legitimate
   append-only transition from a rewrite/rollback that happens to land on a
   well-formed root. The signed checkpoint binds *a* state, not the *transition*
   between states.

3. **Peers have ~zero witness coverage of each other's records.** Gossip exchanges
   **only** `PeerCheckpoint { ledger_root, tree_size, timestamp, authority_pubkey_hash,
   groth16_proof, public_signals, bjj_signature, append_transition }`
   (`src-tauri/src/federation/checkpoint.rs:20`)
   via `POST /federation/checkpoint` (`federation/gossip.rs:172`). No key-level or
   record-level data crosses the wire. So a node that *withholds* or *loses* an
   individual record — while continuing to publish well-formed checkpoints over
   the records it does keep — is **undetectable by peers**. This is the coverage
   ("W" / withholding) gap, and it is the crux that §4 must answer.

## Decision

Ship two foundational changes now (PR1, PR2), and answer the coverage question
(§4) with Option 1 — submitter-scoped — which is what PR3 builds.

### 1. `TransitionAttestation` primitive (PR1 — `olympus-crypto`)

Add a domain-separated, length-prefixed message and a signable attestation type to
`crates/olympus-crypto`, so every consumer (the checkpoint producer, the future
challenge path, both reference verifiers) derives the exact same bytes:

- `SNAPSHOT_PERSIST_PREFIX: &[u8] = b"OLY:SNAPSHOT:PERSIST:V1"` — a new ASCII
  domain prefix, registered next to `SBT_OPEN_PREFIX` / `SBT_COMMIT_BIND_PREFIX`
  in `crates/olympus-crypto/src/lib.rs`, with a pinned equality assertion in the
  same `#[test]` block that pins the other prefixes (the constant-stability test).
- `persist_message(original_root, snapshot_root, snapshot_size) -> [u8; 32]` —
  `BLAKE3(SNAPSHOT_PERSIST_PREFIX || lp(original_root) || lp(snapshot_root) || lp(u64_be(snapshot_size)))`,
  using the ADR-0005 `lp(x)` length-prefix framing already used by `leaf_hash`.
- `TransitionAttestation` — a crypto-only struct holding `original_root: [u8;32]`,
  `snapshot_root: [u8;32]`, `snapshot_size: i64`, plus a `message(&self) -> [u8;32]`
  helper that returns `persist_message(...)`. It carries the data + recomputes the
  signing digest; it does **not** know about the DB or the wire envelope (those live
  in `src-tauri`).

The signature itself is **BJJ-EdDSA over the digest reduced mod l**, exactly the
SBT-open pattern (`m = BLAKE3(prefix | …) reduced mod l`), so it reuses the
persisted BJJ authority key and the existing offline BJJ verifier.

**Invariant added to CLAUDE.md:** the `OLY:SNAPSHOT:PERSIST:V1` prefix and
`persist_message` framing live **only** in `olympus-crypto`; changing either is a
breaking signature change that must update both reference verifiers in the same
commit.

### 2. Enforce insert-only + emit the attestation (PR2 — `src-tauri`)

- **Make insert-only the enforced ledger invariant, not an opt-in flag.** The
  ingest write path must always run with the write-once guard. Concretely: route
  ledger ingest through `update_batch_write_once` (or flip the ingest caller's
  `write_once` to `true`) so an attempt to rewrite a committed key to a different
  `value_hash` is rejected `400`/`409` instead of silently overwriting. The guard
  already lives in the correct place — inside `update_batch_inner`, under the H-4
  write lock, against the leaves `build_working_set` just read — so this is a
  caller/wiring change plus a regression test, not a new TOCTOU surface. Removal is
  *already* impossible (no delete path); document that as the second half of the
  invariant.
- **Emit a `TransitionAttestation` at checkpoint time.** In
  `anchoring/own_checkpoint.rs::build_and_persist` (which already resolves the BJJ
  key, first rebuild and signature-check the complete canonical shard snapshot.
  Derive `previous_root` by folding the empty leaf over the last-leaf path, then
  construct `TransitionAttestation { original_root: previous_root,
  snapshot_root, snapshot_size }`. Persist the previous root, appended leaf,
  path, and BJJ signature alongside the checkpoint. Bundle v3 exports these
  fields so an offline verifier can reconstruct both roots and verify the signed
  one-leaf append without trusting PostgreSQL witness columns.

PR2 **imports `TransitionAttestation`, `SNAPSHOT_PERSIST_PREFIX`, and
`persist_message` from `olympus-crypto`** — so PR1 must land first (see
"Sequencing").

### 3. What this buys (and what it does not)

- An external verifier holding two consecutive own-checkpoints + their transition
  attestations can confirm the issuer *asserted* "R_prev → R over N_prev → N is a
  persist (append-only) transition" under the BJJ key. Combined with the enforced
  insert-only writer, a rollback/rewrite requires the issuer to sign a *false*
  transition attestation — which is now a detectable, attributable equivocation
  (it pairs with `federation/equivocation.rs`).
- It proves the one-leaf append directly from the exported Poseidon path (not in
  zero knowledge), but it does **not** close the peer-coverage gap (§3.3). A node can still withhold an
  individual record and sign perfectly honest checkpoints + attestations over the
  records it *does* keep. That is §4.

### 4. Cross-peer coverage — DECIDED: Option 1, submitter-scoped

The gap in §3.3 is real: gossip exchanges `PeerCheckpoint`s, never records, so a
node that drops a record it previously accepted and keeps checkpointing is
invisible to every peer. No peer-side mechanism closes that without a new
privacy-sensitive wire format (Option 2). Olympus therefore answers the question
from the data-owner side, and states exactly how far that reaches. The design
rationale and the rejected variants are in
[`docs/plans/ADR-0031-PR3-submitter-challenge-decision-brief.md`](../plans/ADR-0031-PR3-submitter-challenge-decision-brief.md);
this section is the decision of record.

**Decision.** Build PR3: `POST /federation/persistence-challenge`, a
submitter-scoped "is my record still in the tree you are signing?" probe.

- **Shape.** Request: `{ challenge_version, content_hash, shard_id, nonce }`.
  Response: `challenge_version`, `status`, `reason`, `nonce`, `content_hash`,
  `shard_id`, `answered_at`, `checkpoint`, `smt`, `receipt` and
  `answer_signature`. `checkpoint` is the `CheckpointSummary` object
  `GET /monitor/checkpoints/latest` serves — scope, shard, root, size,
  timestamp, authority hash and the BJJ signature — so the answer is
  independently verifiable without a second fetch. `smt` carries
  `blake3_smt_root`, the `olympus_crypto::smt::Proof` value (untagged), and the
  attestation tuple. `receipt` is the object `GET /ingest/records/{proof_id}`
  returns. Both are embedded verbatim: the challenge does not re-shape or
  re-case either one. `checkpoint` is `null` only when no attestation exists;
  `smt` is `null` only for `not_found` and `no_attestation` — every other status
  carries it, including `untrusted_attestation`, where the attestation is
  exactly what a verifier must inspect and reject; `receipt` is `null` where the
  record has no Poseidon snapshot. `not_found` still carries `checkpoint` when
  the shard has one, so the denial is bound to a signed state.
- **Request** (~2 KiB cap): `{ challenge_version: 1, content_hash, shard_id,
  nonce }`. `shard_id` is **required**, not inferred: dedup is scoped per
  `(content_hash, shard_id)` (migration `0038`, which replaced a global index
  precisely because the same bytes can live in two shards), so a hash alone can
  name several records, and every caller already knows its shard because
  `POST /ingest/files` returns one. `not_found` is therefore scoped — no row for
  *that* `(content_hash, shard_id)` — and a mistyped shard is a true denial
  rather than a claim about another shard's copy. Bodies are JCS/RFC 8785
  canonical, re-canonicalised and byte-compared on receive (the
  `parse_canonical_checkpoint` pattern), and an unknown `challenge_version` is
  rejected rather than inferred. The leaf key is built from the **stored row's**
  `record_type`/`record_id`/`version`, never from caller input: dedup returns an
  existing identity, so a re-upload of the same bytes can name a different
  `record_id` than the row the hash resolves to.
- **Exposure.** The route is unauthenticated and mounted on both the loopback
  listener and the Tor listener (`build_tor_router`, which merges
  `federation::api::tor_router`) — a challenge only a local process could make
  would be useless to a remote submitter. It reveals only that someone is
  watching a hash the node already stores, and every answer is a proof about
  already-public commitments; nothing crosses peer gossip.
- **Proof.** A BLAKE3 CD-HS-ST SMT membership proof for the record's leaf,
  recomputed at answer time and folded to the **shard subtree root** attested
  by the shard's latest own-checkpoint (`SmtRootAttestation`, ADR-0044) — not
  to `proof.root_hash`, which is the tree's global root. The record's signed
  Poseidon snapshot witness rides along as its *ingest receipt*, and the
  response says which artifact is which. No new proof type, circuit, vkey or
  ceremony.
- **Statuses.** `pending` carries a machine-readable `reason`, and only
  `unproven` is an accusation. Classification order is fixed — row, attestation
  presence, attestation trust, proof fold, flag — so two implementations cannot
  label the same state differently: `not_found` and `no_attestation`
  short-circuit, `untrusted_attestation` outranks `awaiting_checkpoint`, and the
  flag is consulted only on a *non-existence* result.
  - `proven` — `prove` returns an existence proof folding to the attested shard
    root, the leaf's `value_hash` equals the challenged `content_hash`, **and**
    at least one trusted `CheckpointAuthority` issuer verifies the attestation
    with a validity window covering the checkpoint timestamp. The value check is
    not redundant with the fold: a leaf rewritten at the same key still folds,
    but it is no longer the record the caller asked about. The trust anchor is
    the same one the BLAKE3 membership route computes, including its non-empty
    `bjj_trusted_issuers` gate; a root no third party would accept is not a
    `proven`.
  - `pending` / `awaiting_checkpoint` — `prove` returns an existence proof, but
    it folds to the live root and not to the attested one: the latest
    checkpoint predates the leaf (the staleness the absence route answers with
    `409`). A *non-existence* proof that does not fold to the attested root also
    answers this: absence relative to a state the checkpoint does not sign is
    not evidence of absence, so it must not reach `unproven`.
  - `pending` / `untrusted_attestation` — no trusted in-window
    `CheckpointAuthority` key verifies the attestation. Trust is checked before
    the fold and independently of it, so this answer does not depend on the
    proof; the node refuses to claim `proven`, because that would be a claim
    nobody else can check. (The absence route refuses harder — `503` — because
    an unverifiable root leaves it nothing honest to serve at all; here a signed
    `pending` is the honest answer.)
  - `pending` / `smt_commit_pending` — `prove` returns non-existence and the
    row's `smt_committed` is `FALSE`: either the parser-SMT write never landed,
    or it landed and the best-effort flag update was lost. The probe cannot
    tell those apart, so it does not accuse.
  - `pending` / `no_attestation` — the shard has no signed SMT root yet.
  - `unproven` — `prove` returns *non-existence* while `smt_committed` is
    `TRUE` (set only after a durable leaf, and never un-set).
  - `not_found` — no row for that `(content_hash, shard_id)`.

  **Two consequences worth stating plainly.** Rows ingested before
  migration `0038` carry `smt_committed = FALSE` even when their leaf exists,
  because there was no per-row trace to backfill from; the tree decides for
  them (`proven` when the leaf proves), but a *lost* pre-0038 leaf cannot be
  told from a never-written one and stays `pending`, so the oldest records are
  the set `unproven` cannot reach. PR3 therefore ships the reconciliation as an
  operator-invoked, idempotent step: walk `smt_committed = FALSE` per shard,
  prove each key, set the flag where a leaf exists. It writes only the
  bookkeeping column, never the tree, and it is what lets the oldest records
  reach a verdict at all. And the flag is bookkeeping, not the tree: a `FALSE`
  row whose leaf is live answers `proven`, so a lost flag update never turns a
  good record into an accusation.
- **Answer.** `status`, `reason`, `nonce`, `content_hash`, `shard_id`,
  `answered_at`, the checkpoint it is relative to, the SMT bundle, and the
  receipt when one exists — all covered by one BJJ-EdDSA signature over a
  BLAKE3 digest in which `status`, `reason` and `nonce` are inside the
  preimage, so an answer cannot be reinterpreted or replayed onto a different
  challenge. Presence is encoded explicitly for the checkpoint and the receipt
  (a one-byte flag each, not a missing field), because a fresh shard and a
  non-file row legitimately have neither and two implementations must not
  disagree about the signed bytes; `reason` is always present as a string,
  empty when `status` is not `pending`. The prefix is
  `OLY:PERSISTENCE:CHALLENGE:V1`, registered in `olympus-crypto` next to
  `SNAPSHOT_PERSIST_PREFIX` and `SMT_ROOT_ATTEST_PREFIX` with the
  pinned-equality constant test. The byte layout is normatively defined once, in
  that crate, with a pinned digest test and a golden vector: `verifiers/rust` is
  a separate workspace with no `olympus-crypto` dependency, so it carries its
  own pinned copy of the prefix and framing (as it already does for
  `OLY:SNAPSHOT:PERSIST:V1`) and must agree through the vector, never by sharing
  code. The signature is BJJ over the digest reduced mod l — the
  `TransitionAttestation` pattern, reusing the persisted authority key.
  **Negative answers are signed and served as `200`**, so a signed denial held
  against the submitter's ingest receipt for the same shard is a provable
  contradiction; `4xx` is reserved for malformed requests (non-JCS body, bad
  hash, unknown version) and `429` for the limiter.
- **Rate limiting.** The Tor listener charges **every** request to one shared
  60/min bucket (`rate_limit_auth_attempts`, keyed `{origin: Tor, ip:
  127.0.0.1}`) before any per-route limiter runs, so a dedicated governor
  cannot keep challenges out of the gossip budget — the charge is already
  paid. PR3 therefore caps its own contribution instead of pretending to
  isolate: a per-route governor at 6/min per `(origin, shard_id, content_hash)`
  and **20/min per origin** (env-tunable), a 2 KiB body limit, and
  single-flight `prove` per hash. Worst case a challenger spends a third of the
  shared Tor budget and leaves 40/min for checkpoint gossip and cosigning;
  20 `prove` walks a minute is already more than a periodic submitter needs
  (the per-hash limit is what a poller hits). The route is not exempted from
  the shared charge, and `build_tor_router`'s layering is left alone —
  exempting a path there is how other paths get exempted by accident. Per-peer
  buckets stay impossible pre-auth: a peer's identity lives in the signed
  checkpoint body, parsed only after this guard.
- **Ingest receipt.** `POST /ingest/files` also returns the same receipt object
  `GET /ingest/records/{proof_id}` already serves — among other fields,
  `original_root`, `poseidon_root`/`merkle_root`, `leaf_index`,
  `snapshot_size`, `signature`, and `merkle_proof` as `{hash, position}` pairs —
  with no new receipt type and no second naming of the same fields.
  `signature.signed_at` is absent on legacy V1 rows and the receipt is `null`
  where none exists, which is what the presence flag above covers. This adds no
  cryptography; it makes possession of the receipt a property of submitting
  rather than of remembering to fetch it later, which is what lets a `not_found`
  answer be attributed.

**Scope, fixed so it cannot drift.** This is *commitment persistence*: a node
that keeps its SMT nodes and deletes the file bytes passes every challenge.
Proving the bytes are still held would need a sampled-preimage protocol and is
out of scope. Coverage is **submitter-scoped**: §3.3 stands unchanged, peers
still learn nothing about each other's records, and Option 2 remains the only
route to peer coverage. `pending` is not evidence of wrongdoing — it is the
honest state while the latest checkpoint does not yet cover the current tree,
or while the shard has stalled. Detection latency is therefore bounded by
checkpoint *production*, not by the MMD policy alone: `OLYMPUS_MMD_SECONDS`
(24 h default) is the window a challenger compares against
(`GET /monitor/mmd/{content_hash}`), while nothing forces a checkpoint to
arrive. A node that stops checkpointing leaves every record committed after its
last checkpoint at `pending` indefinitely, and a single un-backfilled
`smt_committed = FALSE` row stalls its whole shard (`build_and_persist` returns
no row and logs `checkpoint deferred`). Both are pre-existing properties, and
PR3 adds no checkpoint trigger to hide them: the only producer today is the
checkpoint cron (`anchoring/cron.rs`), and a route that forces one would be a
new admin mutation with its own ADR-0036 signed-envelope registration —
explicitly not part of this PR. (Update, V8 audit: the checkpoint cron now
retries unfinished parser-SMT commits each tick with the same write-once rules
as ingest, so a transient failure no longer stalls a shard; a conflicting or
unusable row still does, and is logged at error level with its shard.)

**Cost.** A stack of small PRs, ~700–1,000 lines with tests in total — the repo's
one-concern and crypto-PR rules forbid shipping this as one diff: (1) the
prefix, digest and signed-message helper in `olympus-crypto` with its pinned
test; (2) the route, taxonomy, limiter and `smt_committed` reconciliation walk in
`src-tauri` (the response envelope stays there too, per §1's boundary); (3) the
independent digest re-derivation in `verifiers/rust` pinned to a golden vector,
plus a `docs/federation.md` section. No hash, circuit, vkey, ceremony, key or
migration change.

**Still required.** Option 3's documentation duty is not discharged by this
decision: a record nobody challenges is still unprotected, so
`docs/threat-model.md` keeps the limitation on the record, narrowed to
"authenticated absence only for whoever asks, is answered, and still holds the
`content_hash`".

**Alternatives considered.** Option 2 (opt-in blinded record gossip) is the only
route to peer coverage and is not rejected — it needs a new commitment scheme,
a privacy-sensitive wire format and a ceremony, so it stays behind its own ADR.
Option 3 (accept the limitation) is rejected as *the* answer but retained as a
documentation duty, above.

## Sequencing

```
PR1 (olympus-crypto primitives)  →  PR2 (enforce + emit)  →  [§4: Option 1]  →  PR3 (challenge path)
```

PR2 has a hard compile-time dependency on PR1 (`use olympus_crypto::{TransitionAttestation,
SNAPSHOT_PERSIST_PREFIX, persist_message}`). Hand them to an implementation agent
**in this order**, or instruct the agent to land them together as a stacked pair —
never PR2 alone (it would otherwise stub the constants locally, violating the
"domain constants live only in olympus-crypto" law).

## Consequences

- **No hash/circuit/ceremony change.** Pure additive signature primitive + a
  caller-wiring change + a forward-only migration adding nullable columns.
- The insert-only invariant becomes *stated and enforced* rather than incidental,
  closing the silent-overwrite window on the non-`write_once` ingest path.
- Transition attestations make rollback/rewrite an attributable signed
  equivocation rather than an invisible state swap.
- The peer-coverage gap is answered where it can be answered: a submitter can
  demand, and hold, a signed "still in the tree" answer for their own record
  (§4). Peers still cannot witness each other's records.

## Related: ADR-0044 (BLAKE3 SMT root attestation)

ADR-0044 adds a second attestation type, `SmtRootAttestation`, that reuses
this ADR's `TransitionAttestation` shape and BJJ-EdDSA-over-reduced-digest
signing pattern to sign the BLAKE3 CD-HS-ST SMT's root (which, unlike the
Poseidon `snapshot_root` this ADR covers, had no signed statement at all
before ADR-0044). The two attestations are domain-separated
(`OLY:SNAPSHOT:PERSIST:V1` vs `OLY:SMT:ROOT:V1`) and independent — see
ADR-0044 for the BLAKE3-side statement and its own scope boundary.
