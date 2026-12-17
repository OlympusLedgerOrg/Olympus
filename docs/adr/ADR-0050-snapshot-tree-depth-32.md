<!-- SPDX-FileCopyrightText: 2026 Olympus Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0050: Snapshot tree depth 32

**Status:** Proposed (2026-12-12)
**Date:** 2026-12-12
**Amends:** ADR-0048 ("Keep depth 20, capacity 1,048,576"), ADR-0049 (bounds stated for depth 20)

## Context

ADR-0048 step 4 fixed the per-shard BLAKE3 snapshot tree at depth 20, so a
shard holds at most 2^20 = 1,048,576 records. That ceiling is reachable for
a busy shard: once it is full, ingest into the shard must stop or the
operator must open a new shard and every verifier must learn the split.
The tree is pre-v1 and the BLAKE3 suite has no production ledgers yet
(development databases only), so the depth can still change without a
migration of signed history.

## Decision

Raise `SNAPSHOT_DEPTH` from 20 to 32 everywhere the BLAKE3 snapshot tree is
implemented, so a shard holds up to 2^32 = 4,294,967,296 records.

Everything else in ADR-0048 step 4 and ADR-0049 is unchanged: the leaf,
node and empty domains (`OLY:SNAP:LEAF:V1`, `OLY:SNAP:NODE:V1`,
`OLY:SNAP:EMPTY:V1`), the root statement (`OLY:SNAP:ROOT:V3`), the
consistency envelope (`OLY:SNAP:CONSISTENCY:V1`), zero-based indices,
leaf-to-root path order, canonical padding, `snapshot_suite = 3` and
checkpoint format 3. Only the depth and the bounds that follow from it move:

| Bound | Depth 20 | Depth 32 |
| --- | --- | --- |
| Records per shard | 2^20 = 1,048,576 | 2^32 = 4,294,967,296 |
| Inclusion / append path | 20 siblings + 20 bits | 32 siblings + 32 bits |
| Consistency proof | at most 40 hashes | at most 64 hashes (63 observed, e.g. `m = 1, n = 2^32 - 1`) |
| Stored frontier | at most 20 hashes, 640 bytes | at most 32 hashes, 1,024 bytes |
| Hashes to fold one path | 20 node hashes | 32 node hashes |

The domain tags are deliberately not versioned. Depth is a parameter of the
suite, not of a hash input: a depth-20 root and a depth-32 root over the same
leaves differ (the root sits 12 more node hashes up), so a root from one
depth cannot verify under the other, and a path of the wrong length is
rejected before any hashing (`path_length`). No prior depth-20 data is
carried forward (see Consequences), so there is nothing a version bump
would need to tell apart.

Implementations changed together, pinned by regenerated vectors:

- `crates/olympus-crypto` (`snapshot_tree`, the canonical producer), with
  leaf counts above 2^32 refused before any work.
- The Rust verifier (`verifiers/rust`), the JavaScript verifier
  (`verifiers/javascript`) and the Python client (`clients/python`).
- `src-tauri`: the stored frontier limit (`MAX_FRONTIER_BYTES`, now derived
  as `SNAPSHOT_DEPTH * 32`) and migration `0074_snapshot_depth_32.sql`, which
  widens the 2^20 size CHECKs from migration 0073 to 2^32 and the frontier
  length CHECK from 640 to 1,024 bytes. The columns were already `BIGINT`.

`verifiers/test_vectors/snapshot_tree_vectors.json` and
`checkpoint_v6_vectors.json` are regenerated. New vectors cover indices and
sizes at and above 2^31, built from uniform synthetic subtrees, because a
JavaScript bitwise operator works on signed 32-bit integers: `x << level`,
`x >> level` and `pos & -pos` give wrong answers for values at or above
2^31. The JavaScript verifier now does that arithmetic with plain division
and multiplication, which is exact up to 2^53. The vector "level-31 sibling
bit flipped" and the `2^31` inclusion, append and consistency cases
pin that arithmetic in every runtime.

The legacy Poseidon ledger snapshot (`ledger_snapshot`, the web app's
`ledgerSnapshot.ts`, `verifiers/rust/src/transition.rs`) is a separate,
retired tree and stays at depth 20.

## Migration

Migration `0074_snapshot_depth_32.sql` only widens the CHECKs from migration
0073 (sizes to 2^32, the stored frontier to 1,024 bytes) and rewrites no
stored rows, so it applies cleanly to any database. It does not convert
depth-20 data: a database that holds depth-20 snapshot roots, paths,
frontiers or checkpoints must be reset (see Consequences).

## Consequences

- **Every root changes.** Each snapshot root, record path, append path,
  frontier and consistency proof produced at depth 20 is invalid at depth 32.
  Development databases that ingested records under the BLAKE3 suite must be
  reset; there is no in-place conversion. This is acceptable only because
  no ledger outside development uses the BLAKE3 suite yet.
- **Cost per proof.** Folding a path takes 32 BLAKE3 node hashes instead
  of 20 (about 60% more hashing, measured in microseconds). Paths grow from
  20 to 32 siblings (640 to 1,024 bytes of hashes), consistency proofs from
  at most 40 to at most 64 hashes, frontiers from 640 to 1,024 bytes.
  Signatures and statement sizes are unchanged.
- **Ingest still scales with shard size, not depth.** Record ingest
  (`api/ingest/files/snapshot.rs`) and checkpoint signing
  (`anchoring/own_checkpoint.rs::load_shard_leaves`) read every leaf of the
  shard and rebuild the whole tree on each call. That is `O(n)` in the
  shard's record count and is the real limit on deep shards; the depth
  change neither causes nor fixes it. Reaching sizes anywhere near 2^32
  needs ingest to extend the stored frontier instead of rebuilding from
  leaves. That optimization is out of scope here.
- **No rebuilt guest or WASM.** The zkVM guest and the canonical WASM build
  depend on `olympus-crypto` with the `canonical` feature only, which does
  not compile `snapshot_tree`, and the crate version is unchanged, so this
  change requires no Docker guest or WASM rebuild.
- **Schema digest.** Migration 0074 changes CHECK definitions, so the
  external-PostgreSQL semantic inventory digest must be regenerated, as it
  already must be for migration 0073.
