# Decision brief — ADR-0031 §4, Option 1 (submitter-challenge)

> **Status:** decided 2026-12-03 — **Option 1, submitter-scoped**, recorded in
> [ADR-0031 §4](../adr/ADR-0031-transition-attestations-insert-only-ledger.md).
> Nothing implemented yet; this brief is PR3's design input.
> **Authority:** where this brief and ADR-0031 §4 disagree, the ADR wins. Several
> points below were reconciled to the decision: the request names its shard,
> `pending` carries a reason, the receipt is the Monitor API's own response shape,
> and the limiter caps this route's share of the shared Tor bucket instead of
> assuming isolation.
> **Question it answered:** if we pick Option 1, what exactly gets built, what does it
> actually prove, and is that worth a PR?

## The short version

Option 1 builds one new endpoint that lets whoever submitted a record ask a node:
*"prove that my record is still in the tree your latest signed checkpoint covers."*

It is cheap and additive — no new circuit, no ceremony, no migration, no change to any
existing hash. It reuses two proof surfaces the codebase already has.

But two things must be understood before saying yes:

1. **It proves the record's *commitment* is still in the tree, not that the file's
   bytes are still on disk.** A node that keeps its Merkle nodes and deletes the
   original file passes every challenge. "Persistence" here means "I have not removed
   your entry from my signed ledger", not "I still hold your document."
2. **It gives coverage to the submitter only, never to peers.** The §3.3 sentence
   "undetectable by peers" stays true. If the goal was mutual peer witnessing, this
   option does not deliver it and Option 3 (document the limit) is the honest cheap
   answer until Option 2's privacy machinery exists.

If the goal is *"a data owner can catch a node that quietly rebuilt its ledger without
their record"*, Option 1 is the right tool and is worth building. That was the
recommendation, and it is what ADR-0031 §4 now records, with one small addition.

---

## 1. The problem, in plain terms

Olympus periodically publishes a signed checkpoint: "my ledger root is R, it contains
N entries." The signature covers that single statement.

Nothing in the protocol says R came from the previous root by *adding* entries. That
gap was closed for the *local* writer by ADR-0031 PR2 (insert-only is enforced, and
each checkpoint carries a signed append-only transition). But it was not closed for
*coverage*: a node can rebuild its database from a backup that is missing record `k`,
carry on issuing perfectly valid checkpoints over the records it does have, and no
peer can tell — because gossip exchanges roots, never records (§3.3).

So the failure mode Option 1 targets is not "the operator signed a lie". It is
"the operator lost or dropped one record and its own ledger no longer contains it,
while every published statement remains technically true". Pr1/PR2 made the *insert*
side honest; §4 is about noticing an *absence*.

## 2. What Option 1 is, precisely

A submitter who committed record `k` (and therefore knows `content_hash(k)` and the
shard it went to) periodically asks a node:

```text
POST /federation/persistence-challenge      { content_hash, shard_id, nonce }
```

The node answers with a self-contained evidence bundle: the record's membership proof,
the signed root it was proved against, and the node's own signature over the whole
answer, bound to the challenger's `nonce`.

Anyone holding that bundle can check it offline with code that already exists. The
challenger keeps the bundle. A sequence of good bundles is evidence the record stayed;
a signed *negative* answer, or a run of unanswered challenges, is the evidence of loss.

The endpoint is asked **by the data owner, not by peers**. That is the whole trade:
no new gossip format, no privacy surface, and the coverage gained is exactly one
submitter wide.

## 3. Proof type — which proof answers the question

There are three candidate proofs in the tree. Only one answers *"is `k` in the root you
are signing today?"*, because the other two are frozen in the past.

| Candidate | What it actually proves | Verdict |
| --- | --- | --- |
| Poseidon ledger-snapshot witness (`GET /monitor/proof/{content_hash}`) | Record `k` was the leaf at index `i` of a depth-20 tree of size `n` with root `R_k` — **at ingest time**. `R_k` is frozen; later appends move the checkpoint root past it. | Useful as *ingest evidence*, cannot answer "still there now". |
| BLAKE3 CD-HS-ST SMT membership (`GET /monitor/proof/blake3/{content_hash}`) | Record `k`'s leaf is in the **current** parser-bound tree, and the path folds to the shard subtree root signed by the latest `SmtRootAttestation` (ADR-0044). | **This is the challenge proof.** |
| `document_existence` Groth16 | A leaf exists at an index under a root, in zero knowledge. | Wrong tool: needs a witness per answer, proves nothing extra here, and adds proving cost. |

So: **the proof type is a BLAKE3 SMT membership proof folded to the shard's signed
subtree root.** Concretely, the same objects `api::monitor::proof_blake3` already
produces today:

- `PersistentSmt::prove(&shard_record_key(shard_id, record_key(record_type, record_id, version)))`
  — recomputed *at answer time*, which is what makes the answer live rather than a
  replay of something stored.
- `olympus_crypto::smt::verify_existence_proof_against_shard_root(proof, shard_id, root)`
  — folds the leaf-side 192 siblings to the 64-bit shard subtree root, not to
  `proof.root_hash` (the global 256-depth root). This distinction is the one ADR-0044
  documents; getting it wrong silently breaks every answer.
- `own_checkpoint::latest_smt_attestation_for_shard(...)` for the signed root, and
  `own_checkpoint::verify_smt_root_attestation(...)` to check it.

The Poseidon frozen witness should still ride along in the response, because it is the
only artifact that binds `content_hash → leaf` under the authority's signature at a
signed instant. It is the record's *receipt*, not its persistence proof. The response
says which is which so no consumer can confuse them.

**No new proof type, no new circuit, no vkey, no ceremony.** The only genuinely new
cryptographic object is the node's signature over the answer (next section).

### The freshness wrinkle this design must handle

`latest_smt_attestation_for_shard` returns the last checkpoint's root, and the SMT keeps
moving between checkpoints. If a commit landed after the last checkpoint, the proof for
`k` folds to the *current* root, which is not the *signed* root — the existing absence
route already treats exactly this case as `409 CONFLICT` ("retry after the next
checkpoint"). The challenge maps that to `pending / awaiting_checkpoint`, **not** to
`unproven`, so it cannot accuse an honest node during the window between two
checkpoints. Detection latency is bounded by checkpoint *production*, not by
`OLYMPUS_MMD_SECONDS` — that is a classification window, not a producer. A node that
stops checkpointing leaves every record committed after its last checkpoint at
`pending` indefinitely, and one un-backfilled `smt_committed = FALSE` row stalls its
whole shard (`build_and_persist` emits no row and logs `checkpoint deferred`). No
route forces a checkpoint.

## 4. Wire format — rationale (ADR-0031 §4 is normative)

ADR-0031 §4 lists every field, the nullability rule and the statuses; this section
explains the choices behind them. If the two disagree, §4 wins.

Project conventions apply unchanged and are not optional here:

- request and response bodies are **JCS / RFC 8785 canonical JSON**, byte-exact on
  receive (`parse_canonical_checkpoint` is the model — re-canonicalise, compare, reject
  on mismatch);
- every signed digest is **domain-separated and `lp(x)` length-prefixed** (ADR-0005
  framing, as `persist_message` and `smt_root_attest_message` already do);
- the domain constant lives **only** in `crates/olympus-crypto`, registered next to
  `SNAPSHOT_PERSIST_PREFIX` and `SMT_ROOT_ATTEST_PREFIX` with the pinned-equality
  constant-stability test;
- the envelope carries an explicit version, and a mismatch is rejected rather than
  inferred (the `PeerCheckpoint` L-F1 pattern).

New domain prefix (checked: not currently used anywhere in the tree):

```text
OLY:PERSISTENCE:CHALLENGE:V1
```

### 4.1 Request

The canonical envelope is ADR-0031 §4 — `challenge_version`, `content_hash`,
`shard_id`, `nonce` — and is not restated here. The rules that matter:

- `shard_id` is **required**, not inferred. Dedup is scoped per
  `(content_hash, shard_id)` (migration `0038` replaced a global index precisely
  because the same bytes can be a different record in another shard), so a hash alone
  can name several records. Every submitter already has the value: `POST /ingest/files`
  returns the shard it committed to. `not_found` is scoped to the pair, so a mistyped
  shard is a true denial rather than a verdict on another shard's copy.
- Bodies are JCS/RFC 8785 canonical and byte-compared after re-canonicalisation, the
  `parse_canonical_checkpoint` pattern; an unknown `challenge_version` is rejected, not
  inferred.
- The body cap is in ADR-0031 §4 (mirroring `MAX_CHECKPOINT_BYTES`). This endpoint
  takes no file bytes and no path.
- `nonce` is the freshness anchor: it is the only reason an answer cannot be replayed
  from before a deletion.

### 4.2 Response

ADR-0031 §4 names every field, the nullability rule and the statuses, and pins the
embedded objects to the ones the Monitor and ingest APIs already serve
(`CheckpointSummary` for `checkpoint`, the `GET /ingest/records/{proof_id}` receipt for
`receipt`) rather than inventing a third shape. What the shape alone does not explain:

- `smt.proof` is serialised verbatim from `olympus_crypto::smt::Proof` (the type
  `MonitorBlake3ProofResponse` already exposes) — no new proof struct, no re-encoding
  that could drift from the producer. `smt` itself is `null` only for `not_found`
  and `no_attestation`; every other status carries it.
- `receipt` is the record's frozen Poseidon snapshot, using the receipt fields
  `GET /ingest/records/{proof_id}` already returns (`poseidon_root` mirrors
  `merkle_root`, among other fields), or `null` for records that have none (non-file
  legacy commits; `snapshot_sig_legacy` rows). Its presence is not required for
  `proven`.
- **Negative answers are signed too.** `pending`, `unproven` and `not_found` all carry
  an `answer_signature` and HTTP `200`. This is deliberate: a signed denial, held
  alongside the submitter's signed receipt **for the same shard**, is a provable
  contradiction. A `404` with no body would throw that evidence away. `4xx` is reserved
  for malformed requests (non-canonical JCS, bad hash, bad version) and `429` for rate
  limiting.
- **Statuses, reasons and their precedence are defined once, in ADR-0031 §4.** Only
  the wire-level consequence is repeated here: `reason` is always present in the
  envelope (the empty string when there is none), so the digest is unambiguous.
- `checkpoint` is `null` when there is no signed attestation for the shard yet
  (fresh node) — that is `pending`, not a failure — and it is present on
  `not_found` whenever the shard has one, so a denial is bound to a signed state.

### 4.3 The answer digest

```text
BLAKE3(
  OLY:PERSISTENCE:CHALLENGE:V1 ||
  lp(u16_be(challenge_version)) || lp(status) || lp(reason) ||
  lp(nonce) || lp(content_hash) || lp(shard_id) ||
  lp(u8(has_checkpoint)) || [ lp(checkpoint_id) || lp(ledger_root) ||
    lp(u64_be(tree_size)) || lp(i64_be(checkpoint_timestamp)) ||
    lp(blake3_smt_root) ] ||
  lp(u8(has_receipt)) || [ lp(poseidon_root) ||
    lp(u64_be(leaf_index)) || lp(u64_be(snapshot_size)) ] ||
  lp(i64_be(answered_at))
)
```

`reason` is always present (the empty string when there is none); the checkpoint and
the receipt each carry an explicit presence byte, because a fresh shard and a non-file
row legitimately have neither and two implementations must not disagree about the
signed bytes. Field order and framing are normative only in `olympus-crypto`, with a
pinned digest test; `verifiers/rust` is a separate workspace and carries its own
pinned copy (as it already does for `OLY:SNAPSHOT:PERSIST:V1`), agreeing through a
golden vector rather than shared code.

`status` and `nonce` are inside the digest, so an answer cannot be reinterpreted or
moved to a different challenge. Signature is **BJJ-EdDSA over the digest reduced mod l**
— the exact `TransitionAttestation` / `SmtRootAttestation` / SBT-open pattern, reusing
the persisted authority key and the existing offline BJJ verifier. No new key material.

Why a new signature at all, when the pieces it wraps are already signed? Because the
already-signed pieces are *historical*. An SMT proof served from before a deletion still
folds to the old signed root and verifies perfectly; only a signature over
`(nonce, status, checkpoint, root, answered_at)` turns the answer into a statement made
*now, about this challenge*. Without it, a challenger cannot distinguish a live answer
from an archived one, and the whole probe degrades to "show me a proof from any time",
which a withholding node can always do.

### 4.4 Verification recipe (what a third party does offline)

1. Recompute the answer digest from the response fields; verify `answer_signature`
   under the checkpoint authority key (the same key that signed the checkpoint).
   A `proven` answer is only `proven` if steps 2–3 also pass under a trusted,
   in-window `CheckpointAuthority` issuer — the membership route computes exactly
   that predicate as `server_reports_valid` but does not refuse on it;
   `untrusted_attestation` is the signed admission that it did not.
2. Verify the checkpoint signature over `(scope, shard, ledger_root, tree_size, ts,
   authority_hash)` — existing `checkpoint_signing_message_v2`.
3. Verify `smt.attestation` with `verify_smt_root_attestation(shard, ledger_root,
   tree_size, blake3_smt_root, pubkey, sig)` — this is what ties the BLAKE3 root to the
   same instant as the Poseidon-side checkpoint.
4. Fold `smt.proof` with `verify_existence_proof_against_shard_root` to
   `blake3_smt_root`.
5. Optionally verify `receipt` with `ledger_snapshot::verify_snapshot`, which checks
   `content_hash → original_root → snapshot_root` under the authority key and covers
   `signed_at`.

Every step is an existing function. The new work is step 1's digest and the route that
assembles the bundle — that is the honest size of PR3.

## 5. Rate limiting and cost

### What exists today (verified in the tree)

- One shared governor limiter: **60 req/min**, keyed on
  `RateLimitKey { origin: Local | Tor, ip }`, env-tunable via
  `OLYMPUS_RATE_LIMIT_PER_MIN`.
- `rate_limit_auth_attempts` charges **every** request on the Tor listener, plus local
  requests carrying `x-api-key` / `authorization` / `x-admin-key`. Plain local
  unauthenticated requests are uncapped by it.
- Federation `tor_router` handlers (`/federation/checkpoint`, `/federation/cosign`,
  `/federation/checkpoint-cosign`) take **no** `RateLimit` extractor; they get only that
  shared bucket.
- `client_ip` never trusts forwarding headers, and Tor streams arrive over loopback — so
  **`ip` is `127.0.0.1` for all peer traffic**. The Tor origin and the local origin are
  separate buckets, but within the Tor bucket there is exactly one key.

Consequence: a challenge endpoint dropped into `tor_router` today shares a 60/min
bucket with checkpoint gossip, checkpoint cosigning and the Monitor API — and the
charge is taken by the router-wide guard *before* any per-route limiter runs, so a
second governor cannot keep challenges out of that budget. The fix is to bound this
route's share, not to imagine isolation: the per-origin ceiling in ADR-0031 §4 leaves
the bulk of the bucket for gossip, which is the mechanism that detects equivocation.

### Why the caps take this shape

The caps, their env vars and the body limit are in ADR-0031 §4. What belongs here is
the shape they take:

- Per-hash, not per-IP: on Tor every caller is `127.0.0.1`, so IP keying would let one
  peer consume everyone's allowance (the exact M-18 class of bug the origin split fixed).
- The expensive part is `PersistentSmt::prove`, a 256-level walk with lazy deep-node
  reads, run once per distinct `(shard_id, content_hash, checkpoint)`. Cheap for
  unknown hashes (one indexed `ingest_records` lookup, no tree work), which is what
  makes an unauthenticated endpoint survivable: garbage hashes never reach `prove`.
- Single-flight per hash collapses a repeated challenger into one proof per checkpoint,
  and the assembled bundle is cacheable until `latest_smt_attestation_for_shard` changes.
- The per-origin ceiling is what protects gossip: it keeps this route inside the
  shared charge instead of asking `build_tor_router` to exempt a path — exempting one
  path there is how others get exempted by accident.

No new auth. No new secret. No change to the existing limiter's semantics.

## 6. Who may challenge, and what it reveals

Challenging does not require an API key, for the same reason `/monitor/proof/*` does
not: the caller must already know a 64-hex `content_hash` and the shard it was
committed to, and the answer is a proof about commitments that are already public.
The route belongs on both the loopback listener and the Tor listener
(`build_tor_router`, which merges `federation::api::tor_router`); a challenge only a
local process can make is useless to a submitter whose node is remote.

What it reveals:

- to the node: that someone is watching that hash — but the node already stores the
  hash, so nothing new;
- to the challenger: the inclusion path and the checkpoint it belongs to — public
  commitments;
- to no one else: nothing crosses peer gossip at all. This is the privacy advantage over
  Option 2, and it is real.

What it does **not** do is bind the challenge to an authorized submitter. There is no
submitter column: `ingest_records` (migration 0019 + the snapshot columns) records no
uploader, `api_key_id` or user id, and `shards.owner_user_id` is the only account-level
ownership concept in the schema. So "the data owner challenges" is a social fact, not an
enforced one — which is acceptable precisely because the answer is a public-commitment
proof, not a disclosure.

## 7. What it detects

Status names and precedence are ADR-0031 §4's; this table only maps situations to the
kind of answer they produce.

| Situation | Detected? | How |
| --- | --- | --- |
| Node rebuilt its ledger without `k` and keeps checkpointing | **Yes** | Signed `not_found` if the ledger row went with it, signed `unproven` if the row survived with `smt_committed = TRUE`; in neither case can a proof for `k` fold to the signed shard root. |
| Node drops `k` and claims it never received it | **Yes, but only with the receipt** | Signed `not_found` + submitter's signed snapshot receipt for the same `(hash, shard)` is a provable contradiction. Without the receipt, this is unattributable. |
| Node rolls its own state backwards | **Yes** | The answer names a `tree_size`/root older than one the challenger already holds; pairs with the append-only transition chain and `equivocation.rs`. |
| Node serves a stale proof from before a deletion | **Yes** | The answer is signed over the live `nonce` and the checkpoint it names; an archived bundle fails both. |
| Node is merely late (record committed, checkpoint not yet covering it) | Visible, not proved | `pending / awaiting_checkpoint`; the reason separates "checkpoint behind" from "never written", so the two no longer look alike — but a verdict still waits on checkpoint production. |
| Record ingested before migration `0038` is later dropped | **No** | Its `smt_committed` was never backfilled, so a lost pre-0038 leaf is indistinguishable from a write that never landed: `pending`, not `unproven`. |
| Record still in the tree but the original bytes are gone | **No** | The SMT stores commitments, not content. See §8.1. |
| Node withholds *someone else's* record | **No** | Coverage is one submitter wide. Peers learn nothing. |
| Node never answers, or 503s | **No** | Indistinguishable from downtime. Only "I challenged N times and hold no signed answer" is evidence, and only rhetorically. |
| Node withholds a record nobody challenges | **No** | There is no monitor obligation and no default probing. |

## 8. What it does not do

1. **It does not prove data custody.** A node that keeps its SMT leaves and node hashes
   but deletes the original file passes every challenge. Proving *bytes* are still held
   would need a sampled-preimage / proof-of-retrievability style challenge (return a
   random chunk's preimage and check it hashes to the committed leaf) — a different,
   larger protocol, and out of scope here. The ADR says "commitment
   persistence", never "prove you still hold it", because that follow-on is not
   built.
2. **It does not give peers coverage.** §3.3's sentence survives verbatim: two peers
   still cannot witness each other's record sets. Only each submitter can.
3. **It does not make withholding attributable on its own.** Attribution needs
   submission-time evidence. `POST /ingest/files` returns `CommitResult`
   (`proof_id`, `content_hash`, `record_id`, `shard_id`, `deduplicated`,
   `redaction_format`) — **not** the snapshot signature; the receipt exists and is
   served by `GET /ingest/records/{proof_id}`, but a submitter who never fetched it
   holds nothing. PR3 therefore returns that same receipt object from the commit
   response too (§10), so possession is a property of submitting.
4. **It does not replace the missing ingest timestamp proof.** `ingest_records.ts` is an
   unsigned server clock, which ADR-0021 already documents as the reason MMD evidence is
   a classification and not non-repudiable proof. A signed snapshot `signed_at` narrows
   this but does not close it: it proves the node signed "committed at T", not that the
   submitter asked at T.
5. **It does not detect withholding of a record the node never accepted.** That is a
   refusal-to-ingest problem, which is an ingest receipt and MMD question, not a
   coverage one.
6. **It does not make challenges compulsory.** Nothing in the protocol requires a node
   to answer, and nothing requires a submitter to ask.
7. **It does not reach records ingested before migration `0038` until the
   reconciliation runs.** Their `smt_committed` flag was never backfilled, so a
   lost pre-0038 leaf answers `pending / smt_commit_pending` rather than
   `unproven`. PR3 ships the reconciliation as an operator-invoked, idempotent step
   (walk `smt_committed = FALSE`, prove each leaf, set the flag where it exists);
   it writes only the bookkeeping column, never the tree.

## 9. Cost, risk, and shape of PR3

Additive; no hash, circuit, vkey, ceremony or migration change.

| Area | Change |
| --- | --- |
| `crates/olympus-crypto` | `PERSISTENCE_CHALLENGE_PREFIX`, the digest helper and the status/reason constants, plus the constant-stability test entry. The response envelope stays in `src-tauri`. |
| `src-tauri` (reconciliation) | Operator-invoked, idempotent walk of `smt_committed = FALSE`: prove each key, set the flag where a leaf exists. Writes only the bookkeeping column. |
| `src-tauri/src/federation/` | New `persistence_challenge.rs`: JCS parse, row lookup, `prove`, attestation-trust check, the status/reason taxonomy, bundle assembly, sign, cache. Route added to `tor_router` (and therefore the Tor public surface) with its own `DefaultBodyLimit`. |
| `AppState` | One keyed governor + env parsing, mirroring `rate_limiter`; keys, caps and env vars are in ADR-0031 §4. |
| `verifiers/rust` | Independent digest re-derivation + bundle check, pinned to a golden vector (the same pattern `verifiers/rust/src/smt_root.rs` follows). |
| `verifiers/javascript` | Optional; only if we want browser-side bundle checking. |
| Docs | A `docs/federation.md` section; ADR-0031 §4 and its index row already record the decision. |

Rough size: a stack of three small PRs, ~700–1,000 lines in total — (1) the
`olympus-crypto` prefix and digest (crypto changes get their own PR), (2) the route,
taxonomy, limiter and reconciliation in `src-tauri`, (3) the `verifiers/rust` vector
and docs. Risk is concentrated in four places: getting the shard-subtree fold right (not the global root), not mislabeling
`pending` as `unproven` (the flag decides only on non-existence), requiring the
attestation to verify before claiming `proven`, and capping this route's share so
gossip cannot be starved.

Non-negotiable tests, given how this repo treats crypto surfaces:

- fold succeeds only against the shard root, and fails against the global
  `proof.root_hash` (the ADR-0044 distinction, asserted directly);
- a checkpoint that does not yet cover the current tree yields `pending`, never
  `unproven`;
- the answer digest changes if `nonce`, `status`, `checkpoint_id`, or `answered_at`
  changes;
- a signed `not_found` plus a receipt for the same `(hash, shard)` is detectable by
  the verifier;
- the per-hash and per-origin limiters each reject one request past their cap
  (ADR-0031 §4), so the route's share is bounded and gossip keeps its budget;
- `smt_committed = FALSE` with a non-existence proof is `pending /
  smt_commit_pending`, never `unproven`; the same flag with a live leaf is `proven`;
- an attestation that fails the trusted-issuer or validity-window check answers
  `pending / untrusted_attestation`, never `proven`;
- a request naming a second shard with the same `content_hash` answers about that
  shard, not the earliest row in another one;
- canonical-JSON round trip: a non-canonical request is rejected before any DB work.

## 10. What the decision includes — and what it excludes

**Included: the endpoint and the ingest receipt.** The receipt is not a new object:
`GET /ingest/records/{proof_id}` already serves `original_root`,
`poseidon_root`/`merkle_root`, `leaf_index`, `snapshot_size`, the `signature` and the
`merkle_proof` path (as `{hash, position}` pairs). PR3 returns that same shape from
`POST /ingest/files`, so every submitter holds "the node signed: I committed your hash
at T" from the moment of upload, and the signed denial in §4.2 becomes evidence rather
than a he-said. PR3 also ships the operator-invoked reconciliation walk, so
pre-`0038` records can reach a verdict. `signature.signed_at` is absent on legacy V1 rows and the receipt is
`null` where none exists — the digest's presence byte covers both.

**Excluded, deliberately:** a forced-checkpoint route (the only producer is the cron in
`anchoring/cron.rs`; adding one is a separate admin mutation with ADR-0036
registration), peer coverage (Option 2, its own ADR), and byte-custody proofs (a
sampled-preimage protocol).

## 11. Decision

**Decided 2026-12-03, recorded in
[ADR-0031 §4](../adr/ADR-0031-transition-attestations-insert-only-ledger.md): build
PR3, scoped as "submitter-scoped commitment persistence", with the ingest receipt.**

The reasons stand: it closes a named gap (a node can rebuild without your record and
no one notices) using proofs that already exist; it needs no new circuit, ceremony,
migration or key; it adds no privacy surface and no gossip field; and every answer is
offline verifiable with the current verifiers. The cost is a small stack of PRs, not
new cryptography.

The conditions the ADR records, so they cannot drift:

- the claim is **commitment persistence**, not byte custody, and the wording must not
  slide into "prove-you-still-hold-it";
- `pending` is not evidence of wrongdoing, and latency is bounded by checkpoint
  production, not by the MMD window;
- coverage is submitter-scoped: §3.3's peer limitation is unchanged, and Option 2 stays
  the only path to mutual peer coverage;
- Option 3's documentation duty still holds for every record nobody challenges;
- pre-`0038` rows reach `unproven` only once PR3's reconciliation has run, which is
  in its scope.

If the requirement ever becomes mutual peer coverage, **do not extend PR3** — pick
Option 2's ADR, because PR3 does not get you closer to it.

## 12. Questions this brief put to the decision — and the answers

| Question | Answer (2026-12-03) |
| --- | --- |
| Owner-coverage or peer-coverage? | **Owner.** Peer coverage is Option 2's job; §3.3 stands. |
| Is commitment-level persistence enough to say out loud? | **Yes**, with the wording fixed: commitment persistence, never byte custody. |
| Accept latency tied to checkpoint production, or add a forced-checkpoint knob? | **Accept**, and add no knob; a forced checkpoint is a separate admin route. |
| Add the ingest receipt now, or ship the endpoint alone? | **Now.** Without it a signed `not_found` is unattributable. |
