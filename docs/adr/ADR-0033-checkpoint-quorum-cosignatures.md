# ADR-0033: Checkpoint-quorum co-signatures (`OLY:CHECKPOINT:QUORUM:V2`)

- **Status:** Accepted; implemented — 2026-08-13. **Superseded in part by
  [ADR-0051](ADR-0051-checkpoint-quorum-witness-layer.md)** (2026-12-13):
  the V3 SLH-DSA witness layer, caps, trusted-witness anchoring, cosign
  responder policy, evidence/required modes, wire v7 and bundle v8 are
  recorded there and govern where they conflict with the V2 scheme below.
  This ADR remains the historical record of the V2 design. The live
  helper/verifier/signing primitive and persistence format are implemented in
  `src-tauri/src/quorum/checkpoint.rs` as V2. V2 binds `chain_id` + epoch in
  addition to the checkpoint root. The earlier V1 root-only format had no
  producer and minted no live signatures. The producer (peer co-sign
  collection over Tor) landed in `src-tauri/src/federation/checkpoint_cosign.rs`
  — see "Producer — implemented" below.
- **Builds on:**
  - ADR-0032 (retire witness-over-root) — chose to provide institutional root
    co-signing by reusing the SBT-quorum primitive under a new domain tag rather
    than a second Ed25519 stack. This ADR is that scheme.
  - ADR-0009 (Poseidon / BJJ-EdDSA) — signatures are BabyJubJub EdDSA-Poseidon
    over BN254, the curve that is provable in-circuit (the gated
    `federation_quorum` circuit).
  - ADR-0005 (length-prefixed framing) — `lp(x)` is the normative encoding for
    every variable-length field in the co-sign message.
- **Does not change:** any leaf/node hash, any circuit, any vkey, any ceremony
  manifest, the SBT quorum message (`OLY:SBT:QUORUM:V2`), or the existing
  **single-signer** checkpoint signature (`federation::verify::verify_checkpoint_signature`,
  where one authority signs the bare `ledger_root`). No migration-class hash event.

## Context

Olympus emits a signed checkpoint that binds the Poseidon `snapshot_root` under
the node's own BJJ authority key (single signer), anchors a digest externally
(RFC 3161 / Rekor / OTS), and — under the `federation` feature — gossips a
`PeerCheckpoint` to peers (ADR-0031). What is missing is a way for **M of N
pinned institutions to jointly attest a checkpoint root** — the property the
deleted witness-over-root scaffold aimed at (ADR-0032).

The live SBT-quorum primitive (`quorum::verify_quorum`) already solves M-of-N
co-signing correctly: pinned signer set, member-only counting, dedup by
normalized key, threshold bound into the signed message with a `≥ 1` floor,
fail-closed, offline-verifiable, full adversarial test suite. Its message is a
generic length-prefixed BLAKE3 fold; it binds a `commit_id` today. Checkpoint-
quorum is the same primitive over a **ledger root** under a disjoint domain tag.

## Decision

### Domain tag

`CHECKPOINT_QUORUM_PREFIX = b"OLY:CHECKPOINT:QUORUM:V2"`, disjoint from
`OLY:SBT:QUORUM:V2` (SBT quorum), the bare-`commit_id` single-issuer signature,
and `OLY:SBT:REVOKE:V1` (revocation). The tag enters the BLAKE3 pre-image, so a
signature minted in one role can never verify in another. V2 also binds
`chain_id` and `epoch` into the preimage, so a checkpoint quorum signature cannot
be replayed onto a different ledger identity or checkpoint height.

### Co-sign message (normative)

Every signer signs the BN254 scalar `msg`:

```text
msg = Fr_le( BLAKE3(
    "OLY:CHECKPOINT:QUORUM:V2"
  | u32_be(len(chain_id_dec)) || chain_id_dec
  | i64_be(epoch)
  | u32_be(len(root_dec)) || root_dec
  | u32_be(threshold)
  | u32_be(N) || for each canonical signer in sorted order:
                   u32_be(len(x)) || x || u32_be(len(y)) || y
) )
```

- `chain_id_dec = fr_to_decimal(chain_id)` — the canonical decimal of the
  issuing ledger identity. Olympus uses the node authority-pubkey hash as the
  per-ledger identity.
- `epoch` is the checkpoint height (`tree_size`) encoded as fixed-width
  big-endian `i64`.
- `root_dec = fr_to_decimal(root)` — the canonical decimal of the checkpoint
  root field element. Canonicalization makes `"007"`, `"7"`, and any value `≥ r`
  collapse to one representation, so they cannot produce distinct messages.
- `threshold` is a **`u32`** at the API boundary (not `usize`), so the value
  bound into the fixed 4-byte field can never silently truncate. `N` is the
  count of distinct canonical signers.
- Signers are normalized (`parse_fr → fr_to_decimal`), **deduplicated**, and
  **sorted** as `(x, y)` decimal-string tuples (a `BTreeSet<(String, String)>`),
  so the digest is independent of input ordering and of non-canonical encodings.
- `Fr_le` reduces the 32-byte BLAKE3 digest as a little-endian integer modulo
  the BN254 scalar field `r` (`Fr::from_le_bytes_mod_order`). The signature
  scheme is BabyJubJub EdDSA-Poseidon over that `msg`.

Binding `chain_id`, `epoch`, `root`, `threshold`, and the signer set into the
message (the R3-01 property the SBT quorum already has) means none of those
fields can be altered after the fact without invalidating every collected
signature — the verifier then counts zero and reports `satisfied = false`
(fail-closed).

### Verification (`verify_checkpoint_quorum`)

A co-signature counts toward the quorum iff ALL hold:

1. its signer is a member of the pinned `signers` set;
2. the BJJ-EdDSA signature verifies over `msg` (which enforces subgroup +
   malleability guards in `baby_jubjub::verify_signature`);
3. the signer has not already been counted (distinctness, keyed on the
   normalized pubkey — one key under two labels counts once).

`satisfied` requires `valid_signatures ≥ threshold` **and** `threshold ≥ 1`. Any
parse failure on a signer or signature drops that entry rather than aborting.

### Conformance

The byte layout is pinned by a golden vector
(`verifiers/test_vectors/checkpoint_quorum_vectors.json`, a per-concern fixture
file alongside `parser_vectors.json` / `redaction_vectors.json`) generated by
`cargo run -p olympus-desktop --example gen_checkpoint_quorum_vectors` and
verified by two independent implementations: the Rust authoritative verifier
(`golden_vectors_match_committed_file`) and an independent Node verifier
(`verifiers/javascript/test_checkpoint_quorum.js`) that re-derives `msg` from
scratch with local circom-compatible primitives. Cases cover
satisfied/insufficient quorum, non-member rejection, duplicate dedup, wrong-root,
tampered signature, threshold downgrade, and the zero-threshold invariant.

## Consequences

- Institutional root co-signing reuses one hardened co-sign surface (the
  `quorum` module) instead of a parallel scheme, and stays on the BN254-provable
  BJJ curve, so an in-circuit "≥ M institutions attested this root" proof remains
  reachable.
- The scheme is disjoint from, and does not replace, the single-signer checkpoint
  signature; a node can carry both.

## Producer — implemented

`src-tauri/src/federation/checkpoint_cosign.rs` (feature `federation`) is the
checkpoint analogue of `federation::cosign`:

- **`checkpoint_cosign`** — the Tor-exposed `POST /federation/checkpoint-cosign`
  endpoint. Authenticates the requester as a trusted peer via its own quorum
  signature over the checkpoint-quorum message (mirroring the SBT co-sign
  path), then — the one property this protocol needs beyond the credential
  path, since there is no local computation that independently recomputes a
  `ledger_root` — requires that this node has **already independently
  received and verified** a matching checkpoint from that exact requester via
  ordinary gossip pull (`peer_checkpoints`, `verified = TRUE`). Without this
  gate a peer would blindly co-sign any `(chain_id, epoch, root)` triple a
  requester cared to ask for.
- **`collect_and_store_checkpoint_quorum`** — the gossip loop's per-round
  entry point, called from `federation::gossip::sync_round` with the exact
  `own_checkpoints` row `id` that round's push loop just _attempted_ to push
  to every trusted peer (so, for any peer the push actually reached, its
  synchronous `receive_checkpoint` handler has already verified-and-stored it
  before collection asks for a co-signature; a peer the push missed just
  rejects this round's request and the next round tries again). The
  collector fetches that row **by id** (`own_checkpoint::fetch_by_id`) rather
  than independently re-deriving "latest gossipable" — closing issue #1633:
  the anchor cron is an independent producer, and re-deriving "latest" a
  second time could, in the window between the push loop and this call, pick
  up a newer row no peer has actually received yet. Self-signs first,
  collects remaining co-signatures up to the pinned threshold, and is a
  no-op (not an error) when: the id no longer resolves to a row, fewer than
  two pinned signers (no trusted peers — a 1-of-1 "quorum" would be a
  self-satisfied no-op not worth persisting every round), the configured
  threshold exceeds the signer set (mathematically unsatisfiable — skipped
  and logged rather than pinned, so a later signer-set change gets a fresh
  attempt), or the checkpoint's quorum is already satisfied by
  previously-collected signatures.

The signer set is sourced from `quorum::trusted_signer_set` (the trusted-peer
registry), and the threshold from `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD`
(defaulting to `1` when unset; an explicitly-set empty, non-integer, or zero
value refuses startup instead of silently degrading to 1-of-N — audit D-P2-1)
— a dedicated env var, distinct from
`OLYMPUS_FEDERATION_QUORUM_THRESHOLD` (which scopes SBT credential quorums),
so an operator can run different M-of-N policies for the two, unless the
checkpoint's shard carries a per-shard override (see "Per-shard threshold
override" below), which takes precedence. Migration
`0061_own_checkpoints_quorum_params.sql` adds `checkpoint_quorum_threshold` /
`checkpoint_quorum_signers` to `own_checkpoints`, pinned **once**, on the
**first attempt** (not the first time the threshold is _met_ — see below),
via `own_checkpoint::set_checkpoint_quorum_params`'s one-shot `WHERE
checkpoint_quorum_threshold IS NULL` guard — so a later env change or
trusted-peer-list edit cannot silently re-scope an already-pinned
checkpoint's quorum out from under its stored signatures. Collected
signatures persist via `store_checkpoint_quorum_signatures` (migration
`0048_checkpoint_quorum_signatures.sql`), giving reproducible offline
verification against the pinned `(threshold, signer-set)` on the row.

**Why pin on first attempt, not first success.** Pinning is what lets
signatures accumulate _across_ gossip rounds against the same signed
message: a later round reuses the pinned `(threshold, signers)` instead of
recomputing fresh ones (which could legitimately drift if a peer is
added/removed between rounds — `checkpoint_quorum_message` binds both into
the signed digest, so a different signer set is a different message).
Deferring the pin until the threshold is met would mean every unsatisfied
round signs a _different_ message, so nothing collected in an earlier round
would ever count toward a later one — the checkpoint could never accumulate
its way to quorum at all. The one real failure mode this trades in — a
threshold pinned above the live signer count — is closed separately, above:
that specific case is refused before it is ever pinned.

**Per-shard threshold override.** The credential path's `quorum_threshold`
request field has no direct checkpoint analogue, since checkpoints are
produced by the cron/gossip loop, not a per-call API request that could carry
its own override — so the operator-facing knob instead lives on the shard
registry (`shards.checkpoint_quorum_threshold_override`, migration
`0062_shards_checkpoint_quorum_threshold.sql`), reusing the same
operator-controlled model shard creation already uses (CLAUDE.md "Shard
creation is operator-controlled"). An operator sets or clears it via `PATCH
/admin/shards/{shard_id}/checkpoint-quorum-threshold` (`api::shards::
set_quorum_threshold`), admin-gated the same way `POST
/admin/shards` is (`require_admin_auth` + the ADR-0036 signed-envelope
policy for high-risk admin mutations). `collect_and_store_checkpoint_quorum`
reads it (`api::shards::checkpoint_quorum_threshold_override`) only in the
fresh-pin branch — a shard override takes precedence over
`OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` when set, `None` falls back to the env
default unchanged. Because pinning is still one-shot on first attempt (see
above), setting or clearing the override never retroactively changes an
already-pinned checkpoint row — it only takes effect on that shard's _next_
checkpoint. The override is deliberately not validated against the live
trusted-peer count at set time; that would be a second, driftable source of
truth for a check the pin-time path (`threshold as usize > signers.len()`
above) already performs correctly against the live set.
