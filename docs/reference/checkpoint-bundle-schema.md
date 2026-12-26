# Checkpoint Bundle Schema (`bundle.json`)

> **Status:** v9 (checkpoint format 3, ADR-0048 step 5 item 2): v8 minus
> the `ed25519` block. A checkpoint covers one shard's depth-32 BLAKE3
> snapshot tree and carries **one** signature, SLH-DSA-SHA2-256s, plus an
> optional consistency proof from a carried anchor and a witness block of
> stored checkpoint-quorum approvals. There is no Ed25519 leg: the anchor
> digest already commits to the PQ message and signature bytes, so an
> Ed25519 signature over it authenticated nothing a PQ verifier does not
> already get. Hard cutover, pre-v1: superseded v8/v7/v6 bundles are
> refused by name as **UNANCHORED** (exit 3, `superseded_schema_v8` /
> `_v7` / `_v6`), never verified under the superseded rules and never
> VALID; an `ed25519` block injected into a v9 bundle is an unknown
> field (MALFORMED, exit 2). Bundles of schema v5 and older bound a
> Poseidon snapshot root and Baby Jubjub signatures; the node no longer
> emits them and the verifiers refuse them by name.

`docs/reference/court-evidence.md` §3 documents:

```bash
node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <128-lowercase-hex> --anchor <size>:<64-lowercase-hex-root> [--witness-pin <witnesses.json>] [--require-witness]
```

This file specifies the wire format of `<bundle.json>` so the JavaScript
verifier in `verifiers/javascript/verify.js`, the Rust verifier
(`olympus-verifier verify-checkpoint`), the Python verifier
(`olympus-py verify-checkpoint --openssl <abs path>`) and the producer in
`src-tauri/src/api/checkpoint_bundle.rs` agree on the same bytes. Shared
differential fixtures:
`verifiers/test_vectors/checkpoint_bundle_v9_vectors.json`. The
digest recipes are `olympus_crypto::checkpoint_v6`, re-derived
independently in `verifiers/javascript/checkpoint_v6.js`; both are pinned by
`verifiers/test_vectors/checkpoint_v6_vectors.json`.

## Producer

The bundle is produced by the admin-gated route:

```
GET /api/admin/checkpoints/{id}/bundle
Headers: x-admin-key: <OLYMPUS_ADMIN_KEY>
```

`{id}` is the `own_checkpoints.id` UUID, as listed by `GET /monitor/checkpoints`
or logged by the anchoring cron. Before emitting, the node verifies the
append path and the SLH-DSA signature (under a pinned key, else its own key
when the key ID matches). It answers `409` for a format 1 or 2 row
(pre-BLAKE3) or a malformed row. A format-3 checkpoint with a valid PQ
signature is always bundleable, whether or not an Ed25519 anchor key ever
signed it; stored Ed25519 columns on pre-cutover rows are history the
bundle does not carry.

With `?anchor_size=<n>` (`0` is genesis) the bundle is
`anchoring: "anchored"` and carries a consistency proof from that size,
generated through the shared proof-serving budget; the size must be
anchor-plausible (genesis or a stored own-checkpoint size) or the export
is refused `422`. Without it the bundle is `anchoring: "unanchored"` with
`consistency: null` — producible, and labelled so the label travels with
the artifact. Neither label is a verdict. The `witness` block carries the
stored `OLY:CHECKPOINT:QUORUM:V3` approvals for the checkpoint and the
producer's `witness_status` against its locally trusted witness set
(`satisfied`, `unsatisfied`, or `legacy_oversized_roster` for a retained
pin over the roster cap, evidence only); it is `null` when quorum is off
(threshold 1). At threshold 2 or higher, evidence mode reports quorum
without gating acceptance. Required mode gates federation advancement
on quorum as well as consistency (ADR-0051).

## Three distinct statuses

The wire fields are unchanged. In a v9 checkpoint bundle, `anchoring:
"anchored"` means a consistency proof is included, not that the recipient
has verified it. In record path evidence (`GET /monitor/proof/{content_hash}`),
`anchoring: "unanchored"` means there is no separate history-consistency
proof, even when the record path and the checkpoint signature check.

| Human-readable claim | Path evidence | Checkpoint bundle v9 |
| --- | --- | --- |
| Included in signed checkpoint | After verifying the record path and signature under the trusted checkpoint key. | Checkpoint and its append proof; a specific record still needs its inclusion path. |
| History consistency proof included | No history consistency proof in this export. | Included when `consistency` is non-null; otherwise absent. Verify against the caller's independently trusted checkpoint pin before claiming history consistency. |
| External timestamp pending / confirmed / none | Not checked in path evidence. | Not implied by the bundle's `anchoring` label. Check the separate timestamp receipt; a pending calendar receipt is not Bitcoin confirmation. |

Neither export's producer label establishes an external time bound.
`VALID` and `UNANCHORED` retain their verifier meanings below.

## Schema (v9)

Integers the cryptography commits to are **strings** of canonical decimal
digits (`0`, or a non-zero digit followed by digits, at most `2^64 - 1`),
never JSON numbers, so a JavaScript reader cannot round them. Hex fields are
lowercase, without `0x` or whitespace. Every object has exactly the keys
below. The descriptive fields `digests.doc`, `pq_signature.doc` and
`anchor_hash.recompute_doc` must be strings even though their text is outside the signed statement.
Each `append_bits` element is a literal JSON number token `0` or `1`.
Verify the original JSON text to check token spelling before a generic
decoder can turn `-0`, `0.0` or `1e0` into an integer.

The CLIs read strict UTF-8 with byte limits of 2 MiB per bundle and
64 KiB per witness pin file. Omit the witness pin to supply no trust
set. An explicitly empty set is malformed in both the CLI and library,
whether witnessing is optional or required.

```json
{
  "schema": "olympus-checkpoint-bundle/v9",
  "anchoring": "anchored" | "unanchored",
  "checkpoint": {
    "id": "<uuid>",
    "format_version": "3",
    "checkpoint_scope": "shard",
    "shard_id": "<1-128 ASCII alphanumeric, colon, dot, underscore or hyphen>",
    "snapshot_root": "<64 hex: BLAKE3 snapshot tree root>",
    "size": "<decimal: records the root covers>",
    "signed_at_unix": "<decimal: Unix seconds>",
    "prior_root": "<64 hex: the root at size - 1>",
    "blake3_smt_root": "<64 hex: the shard's parser-SMT subtree root>"
  },
  "append": {
    "append_leaf": "<64 hex: the leaf at index size - 1>",
    "append_siblings": ["<64 hex>", "... 32 entries, leaf to root"],
    "append_bits": [0, "... 32 entries, each 0 or 1, leaf to root"]
  },
  "digests": {
    "statement": "<64 hex>",
    "transition": "<64 hex>",
    "smt_root": "<64 hex>",
    "doc": "<text>"
  },
  "pq_signature": {
    "suite": "slh-dsa-sha2-256s",
    "key_id_hex": "<64 hex>",
    "signature_hex": "<59,584 hex: 29,792 bytes>",
    "doc": "<text>"
  },
  "anchor_hash": {
    "algorithm": "BLAKE3",
    "domain": "OLY:CHECKPOINT_ANCHOR:V3",
    "value_hex": "<64 hex>",
    "recompute_doc": "<text>"
  },
  "consistency": {
    "anchor_size": "<decimal: size the proof extends from>",
    "anchor_root": "<64 hex: root at anchor_size, carried as evidence>",
    "nodes": ["<64 hex>", "... at most 64: frontier then suffix cover"],
    "digest": "<64 hex: OLY:SNAP:CONSISTENCY:V1 envelope digest>"
  } | null,
  "witness": {
    "threshold": "<decimal: M the approvals bind>",
    "roster": ["<128 hex: roster public keys, canonical order>"],
    "approvals": [
      { "key_id_hex": "<64 hex>", "signature_hex": "<59,584 hex>" }
    ],
    "witness_status": "satisfied" | "unsatisfied" | "legacy_oversized_roster"
  } | null
}
```

`anchoring` must agree with `consistency` being non-null; a disagreement
is malformed. Every object has exactly the keys shown: an `ed25519` block
injected into a v9 bundle is an unknown field, refused as MALFORMED. In a
witness block the roster is sorted and deduplicated, approvals never outnumber roster members, and
`legacy_oversized_roster` holds exactly when the roster exceeds the cap
of 16 — such evidence is retained, never satisfiable. An empty roster
appears only with `unsatisfied` and no approvals (evidence mode
configured, no pin yet). The roster pin identity a verdict names is
`BLAKE3("OLY:CHECKPOINT:QUORUM:PIN:V1" || u32be(threshold) ||
Σ lp(roster_key))`.

## Digests

`lp(x)` is `u32_be(byte_length(x)) || x`; text is UTF-8; `u64be` is eight
bytes big-endian. Hashes enter as their 32 raw bytes.

```text
statement  = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
                    || u64be(size) || u64be(signed_at_unix))
transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
                    || lp(snapshot_root) || u64be(size))
smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
                    || u64be(size) || lp(blake3_smt_root))

key_id     = BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || public_key)
pq_message = BLAKE3("OLY:CHECKPOINT:PQ:V1" || lp("slh-dsa-sha2-256s") || key_id
                    || statement || transition || smt_root)
signature  = SLH-DSA-SHA2-256s(pq_message), FIPS 205 context "OLY:CHECKPOINT:PQ:V1"

anchor     = BLAKE3("OLY:CHECKPOINT_ANCHOR:V3" || pq_message || lp(signature))
```

The snapshot tree's leaf, node and empty-subtree hashes
(`OLY:SNAP:LEAF:V1`, `OLY:SNAP:NODE:V1`, `OLY:SNAP:EMPTY:V1`) are in ADR-0048
and `verifiers/javascript/snapshot_tree.js`.

## Field-by-field

| Field                                      | Source                                                        | Notes                                                                                                                                                  |
| ------------------------------------------ | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `checkpoint.id`                            | `own_checkpoints.id`                                          | UUID. Not signed.                                                                                                                                      |
| `checkpoint.format_version`                | `own_checkpoints.format_version`                              | Exactly `"3"`.                                                                                                                                         |
| `checkpoint.checkpoint_scope`              | `own_checkpoints.checkpoint_scope`                            | Exactly `"shard"`. A shard snapshot is not presented as a node-wide checkpoint.                                                                        |
| `checkpoint.shard_id`                      | `own_checkpoints.shard_id`                                    | Bound by all three digests.                                                                                                                            |
| `checkpoint.snapshot_root`                 | `own_checkpoints.ledger_root`                                 | The BLAKE3 snapshot root, lowercase hex.                                                                                                               |
| `checkpoint.size`                          | `own_checkpoints.tree_size`                                   | Number of records the root covers.                                                                                                                     |
| `checkpoint.signed_at_unix`                | `own_checkpoints.checkpoint_timestamp`                        | Bound by the statement digest.                                                                                                                         |
| `checkpoint.prior_root`                    | `own_checkpoints.transition_original_root`                    | Snapshot root at `size - 1` (ADR-0031 append-only transition).                                                                                         |
| `checkpoint.blake3_smt_root`               | `own_checkpoints.blake3_smt_root`                             | The shard's parser-bound SMT subtree root at the same instant (ADR-0044).                                                                              |
| `append.*`                                 | `own_checkpoints.transition_leaf`, `transition_path`          | One-leaf append witness: folding the empty leaf gives `prior_root`, folding `append_leaf` gives `snapshot_root`, and the bits encode index `size - 1`. |
| `digests.*`                                | recomputed by the node                                        | Convenience only. A verifier recomputes them and must not trust these values.                                                                          |
| `pq_signature.key_id_hex`, `signature_hex` | `own_checkpoints.pq_signature`                                | The signer is named by key ID. The public key is **not** in the bundle.                                                                                |
| `anchor_hash.value_hex`                    | `own_checkpoints.anchor_hash`                                 | The digest submitted to external timestamping.                                                                                                         |

## Verification

The verifiers exit `2` for a malformed bundle, an unknown schema version
or bad arguments, `1` (INVALID) when a check fails, `3` when anchoring
is absent (UNANCHORED — including a superseded v8/v7/v6 schema refused
by name, whose cryptography is not checked) or a required witness is
unsatisfied (WITNESS_UNSATISFIED), and `0` only for VALID (anchored) or
VALID_WITNESSED (anchored and witness-satisfied):

1. **Digests.** Recompute `statement`, `transition` and `smt_root` from the
   `checkpoint` fields and require the `digests` block to state the same
   values.
2. **Checkpoint.** `size` must be at least 1. The append path must fold the
   empty leaf to `prior_root` and `append_leaf` to `snapshot_root` with bits
   encoding index `size - 1`. Then the SLH-DSA signature is verified under
   the 64-byte public key passed with `--pq-public-key`, which the caller
   obtained from a trusted source outside the bundle; its key ID must equal
   `pq_signature.key_id_hex`. Failures carry the reason codes of
   `olympus_crypto::checkpoint_v6` (`empty_checkpoint`, `append:…`,
   `signature:…`).
3. **Anchor.** Recompute `anchor` and require it to equal
   `anchor_hash.value_hex`.
4. **Consistency / anchoring.** VALID requires the caller's pinned anchor
   (`--anchor <size>:<root>`): the carried `anchor_size`/`anchor_root`
   must match it exactly (`anchor_mismatch` otherwise — a bundle is never
   "valid under its own anchor") and the proof must fold from the pinned
   anchor to the signed root, envelope digest recomputed. No pin
   (`no_anchor_pin`) or no proof (`no_consistency_proof`) is UNANCHORED,
   exit `3` —
   however many witnesses signed; quorum never substitutes for
   consistency anchoring. A missing proof takes precedence over a missing
   pin. With a well-formed proof but no pin, the verifier skips the
   consistency digest and fold. With a matching pin of size `m`, a
   candidate of size `n < m` fails with `consistency_size_order`. At
   `n = m`, require equal roots and a digest-bound proof with zero nodes.
   An empty node list is distinct from a missing proof.
5. **Witness.** The carried roster and approvals are evidence, checked
   against the caller's witness pin (`--witness-pin witnesses.json`,
   `{"witnesses": ["<128 hex>", ...]}`, fail-closed on a malformed or
   empty pin file). Witness-satisfied means the anchored quorum verdict:
   threshold met, origin approval counted, a counted non-origin approval
   from the pinned witness set, and the roster a subset of
   `pinned ∪ {origin}` — a grafted roster counts but never anchors.
   Anchored plus witness-satisfied is **VALID_WITNESSED**, naming both
   anchors (consistency size/root and roster pin identity). Without a
   witness pin, a quorum reaching the count threshold is `unanchored`,
   a short count is `unsatisfied`, and absent, off and oversized evidence
   retain their own statuses. With verified consistency, optional
   witnessing returns VALID for any of these statuses.
   With verified consistency and `--require-witness`, anything short of satisfied
   is WITNESS_UNSATISFIED, exit `3`
   (`witness_required_unsatisfied`, or `witness_required_no_pin` when no
   pin was supplied). A producer `satisfied` label whose approvals do
   not even count to the threshold is INVALID
   (`witness_status_mismatch`), even without a consistency pin.

## Producer round trip

Run from the repository root with the JavaScript verifier dependencies
installed, Python with `blake3`, and OpenSSL 3.5+. Use embedded Postgres
or point `OLYMPUS_TEST_PG_URL` at a disposable test database. Adjust the
binary path for a custom Cargo target directory. The test runs the producer
in a child process so its synthetic signing, admin and quorum settings
stay out of the other tests and offline verifier processes.

```bash
cargo build --locked --manifest-path verifiers/rust/Cargo.toml --bin olympus-verifier
OLYMPUS_TEST_OPENSSL="$(command -v openssl)" \
OLYMPUS_TEST_RUST_VERIFIER="$PWD/verifiers/rust/target/debug/olympus-verifier" \
cargo test --locked -p olympus-desktop --no-default-features \
  --test checkpoint_v6_producer witnessed_export_matches_offline_clis -- --ignored --exact
```

The test checks the original HTTP response bytes with all three CLIs,
including a separate export with satisfied witnesses and no proof.

## Time and inclusion

The SLH-DSA check uses a static, present-time pin: the verifier has no key
validity windows, so it does not show that the key was authorised at
`signed_at_unix`, which is signer-claimed time (Slice 3 H2) and is
labelled claimed-time in every verdict. External timestamps over `anchor_hash.value_hex` (RFC 3161,
OpenTimestamps, or Rekor on older checkpoints; `docs/reference/court-evidence.md` §3) are checked separately.

A record's inclusion under a checkpoint uses the same signature with the
record's own path (`verifyRecord` in `checkpoint_v6.js`); this bundle carries
only the append witness.

## Why these fields, not a freer envelope

Every signed field is the byte sequence the cryptography commits to. Adding a
field after the fact signs nothing new, and reading a different column or
trimming whitespace invalidates the signature. So:

- no human-readable formatting (times stay numeric);
- no JSON numbers for committed integers;
- explicit scope and shard, so a shard snapshot cannot pass as a node-wide checkpoint;
- the `*doc` fields are documentation only and take part in no digest.

An incompatible change bumps the schema version. There is no
mixed-version acceptance: v9 is the only schema the verifiers accept.
Superseded v8/v7/v6 bundles are refused by name as UNANCHORED
(`superseded_schema_v8` / `_v7` / `_v6`, exit `3`, witness status
`superseded`) without checking their cryptography — pre-v1, with no
production artifacts, a legacy reader would be a deliberate decision,
not a default.
