//! Persistent, batched Sparse Merkle Tree over a [`NodeBackend`].
//!
//! This is the scaling wrapper around the pure in-memory tree in
//! `olympus-crypto::smt`. It keeps the canonical hashing/path/proof logic in
//! the crypto crate (so roots, proofs and the offline verifiers are byte-for-
//! byte identical) and adds the three things the in-memory tree can't do at
//! scale:
//!
//!  1. **Write-behind cache** — the upper `CACHE_DEPTH` levels stay resident in
//!     memory; everything below lives in `smt_nodes`. Each operation prefetches
//!     exactly the sibling nodes it needs in a couple of bulk queries, computes
//!     in memory, then flushes dirty nodes in batched upserts.
//!  2. **Shard-parallel inserts** — a batch is grouped by 64-bit shard prefix.
//!     Each shard's subtree (depths 64..256) is disjoint from every other
//!     shard's, so they recompute concurrently on the blocking pool; only the
//!     top 64 levels are merged sequentially.
//!  3. **Batched proofs** — siblings for a whole batch of keys are resolved
//!     from one prefetched working set, so keys sharing a prefix share lookups.
//!
//! Correctness is anchored by parity tests at the bottom of this file: for
//! random inputs the persistent tree's root and proofs must equal those of
//! `olympus_crypto::smt::SparseMerkleTree`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use olympus_crypto::smt::{
    empty_subtree_hash, key_to_path_bits, path_to_key, shard_prefix, sibling_path, ExistenceProof,
    NonExistenceProof, Proof, SHARD_PREFIX_BITS, SMT_DEPTH,
};
use olympus_crypto::{leaf_hash, node_hash};

use super::backend::{
    LeafRecord, NodeBackend, NodePath, NodeRead, NodeReadTransaction, NodeWriteTransaction,
};

/// A [`PersistentSmt::prove_batch`] request asked for more than
/// [`MAX_PROOF_BATCH_KEYS`] keys and was refused before any I/O.
///
/// Typed, like [`WriteOnceViolation`], so a caller classifies it by
/// `downcast_ref` rather than string-matching: this is a non-retryable
/// *request-shape* error (an HTTP caller should answer 4xx and split the
/// request), never a transient DB/lock failure worth retrying. `max` is carried
/// on the error so a caller can compute its own chunk size without duplicating
/// the constant.
#[derive(Debug, thiserror::Error)]
#[error(
    "proof batch of {requested} keys exceeds the {max}-key limit; \
     split the request into chunks of at most {max}"
)]
pub struct ProofBatchTooLarge {
    pub requested: usize,
    pub max: usize,
}

/// Where the two conflicting records for a key came from. Both are the same
/// non-retryable client conflict; the distinction only makes the error message
/// and the operator's log line accurate about *which* record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictScope {
    /// The key is already durably committed with a different record.
    Committed,
    /// The key appears twice **within the submitted batch** with two different
    /// records, so no single insert-only outcome exists (ADR-0031 §2). Rejected
    /// before anything is persisted, and independently of whether the key is
    /// already committed — the alternative, silently letting one of the two win,
    /// would make the batch's outcome depend on commit history.
    Batch,
}

impl std::fmt::Display for ConflictScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Committed => f.write_str("a leaf is already committed with a different record"),
            Self::Batch => f.write_str("the batch carries two different records for this key"),
        }
    }
}

/// The ledger's insert-only invariant was violated: two different records exist
/// for `key` — either the key is already committed with a different record, or
/// the submitted batch itself carries two — so the batch was rejected and
/// nothing was persisted (ADR-0031 §2). `scope` says which.
///
/// Returned (boxed inside the `anyhow::Error` from
/// [`PersistentSmt::update_batch_write_once`]) as a **typed** variant so callers
/// can classify a genuine, non-retryable client conflict apart from transient
/// DB/lock errors by `downcast_ref`, never by string-matching the message.
#[derive(Debug, thiserror::Error)]
#[error(
    "write-once violation at key {}: {}; refusing to overwrite \
     (would invalidate prior inclusion proofs)",
    hex::encode(.key),
    .scope
)]
pub struct WriteOnceViolation {
    pub key: [u8; 32],
    pub scope: ConflictScope,
}

/// Upper levels kept resident in the write-behind cache. 20 levels cover the
/// whole shard-prefix region with room to spare (≤ 2^20 nodes) and every
/// operation touches them, so caching avoids a DB round-trip on the hot path.
const CACHE_DEPTH: usize = 20;

/// Deepest node depth persisted to `smt_nodes` (ADR-0022). Nodes at
/// `depth ≤ LAZY_DEPTH` are stored; deeper internal nodes are **recomputed** on
/// demand from the leaves of the *canopy* beneath them (the leaves sharing the
/// first `LAZY_DEPTH` key bits). It is byte-aligned (`96 / 8 = 12`) so a canopy
/// is a contiguous tree-key prefix range that recompute can fold with a single
/// ordered leaf scan.
///
/// What bounds a canopy is the record bits inside it, **not** the depth: a tree
/// key is the 64-bit shard prefix (`SHARD_PREFIX_BITS`) followed by record-key
/// bits, so every leaf of a shard shares the first 64 bits, and a canopy is
/// set by the `LAZY_DEPTH - 64` record bits after them. Record keys are uniform
/// BLAKE3 hashes (`olympus_crypto::record_key`), so a shard of `N` records has
/// canopies of about `N / 2^(LAZY_DEPTH - 64)` leaves.
///
/// `96` leaves 32 record bits: canopies stay singletons (or pairs) until a
/// shard nears ~2^16 records by the birthday bound, and still average one leaf
/// at ~2^32 records per shard. It was `72`, which left only 8 record bits:
/// 256 canopies of ~`N / 256` leaves each, so a shard of 1,000 records already
/// folded about four leaves per proof and one of 250,000 about 1,000, under
/// the global SMT write lock on every ingest (audit A5-P2-4; the earlier doc
/// here counted the shard prefix as record bits and promised singleton
/// canopies up to ~2^36 leaves). Moving from 72 to 96 needs no data migration
/// only because no tree under the old depth is kept: migration `0086` refuses
/// a database that still holds SMT rows (pre-v1 data is disposable).
///
/// A canopy can still grow large under prefix collisions or
/// non-hashed/adversarial record keys; the `CANOPY_RECOMPUTE_CAP` fallback below
/// keeps prove/update latency bounded regardless of key distribution.
///
/// Pinned (not operator-tunable); changing it is a migration-class event
/// (ADR-0022).
const LAZY_DEPTH: usize = 96;

/// Byte width of a canopy's tree-key prefix (`LAZY_DEPTH` bits). `LAZY_DEPTH`
/// must be a whole number of bytes so a canopy maps to a contiguous key range.
const LAZY_PREFIX_BYTES: usize = LAZY_DEPTH / 8;

/// Maximum number of leaves a single on-demand canopy recompute will fold.
/// Beyond this the canopy is treated as "hot": instead of recomputing its deep
/// subtree we read the persisted deep sibling nodes directly, so a pathological
/// canopy (`LAZY_DEPTH`-bit prefix collisions, or non-hashed record keys) can't turn one
/// `prove`/`update_batch` into an unbounded scan + fold. For uniform-hash keys
/// canopies are singletons, so this fallback is essentially never taken; it is a
/// worst-case latency guard, not the common path.
///
/// The fallback relies on deep nodes being present in `smt_nodes`. In this
/// (read-path) increment the write path still persists every node, so they
/// always are. The follow-up lazy-flush change (ADR-0022 PR 2/2) must keep
/// persisting deep nodes for any canopy that exceeds this cap, so the fallback
/// stays valid once shallow-only flushing lands.
const CANOPY_RECOMPUTE_CAP: usize = 1024;

/// Maximum number of keys a single [`PersistentSmt::prove_batch`] call accepts.
///
/// `prove_batch` costs are **linear in the key count and paid up front**, held
/// live together inside one read snapshot:
///
///  - every key contributes a `SMT_DEPTH`-long sibling vector to the returned
///    proof — `256 × 32 B = 8 KiB` each, so the result alone is `keys × 8 KiB`
///    (`8 MiB` at this cap);
///  - each *distinct* canopy costs one `get_leaves_in_range` round-trip. The
///    batch's own doc promises keys sharing a prefix share lookups, but that
///    only helps when they *do* share one: for uniform-hash keys every key is
///    its own canopy, so scans scale 1:1 with the key count. A caller cannot
///    rely on the sharing, and an adversarial one can defeat it outright by
///    picking keys in distinct canopies.
///
/// So the cap is what actually bounds the work; the prefix sharing is an
/// optimisation for favourable inputs, not a guard. Pinned rather than
/// operator-tunable, matching `LAZY_DEPTH` / `CANOPY_RECOMPUTE_CAP`.
///
/// Sized well above any legitimate batch: the only in-tree callers are
/// [`PersistentSmt::prove`] (always one key) and tests. Requests above it fail
/// with [`ProofBatchTooLarge`] rather than being silently truncated — a short
/// proof list would be indistinguishable from keys that legitimately produced
/// no proof, and callers zip proofs back onto their key list positionally.
///
/// Public so a caller can chunk its request *before* submitting it. The limit
/// also rides on [`ProofBatchTooLarge::max`], but that only helps once a
/// request has already been refused; a caller splitting a large key list up
/// front needs the value without provoking an error first.
pub const MAX_PROOF_BATCH_KEYS: usize = 1024;

// Compile-time invariants the recompute logic relies on.
const _: () = {
    assert!(
        LAZY_DEPTH.is_multiple_of(8),
        "LAZY_DEPTH must be byte-aligned"
    );
    assert!(
        LAZY_DEPTH >= SHARD_PREFIX_BITS,
        "LAZY_DEPTH must persist all per-shard subtree roots"
    );
    assert!(
        CACHE_DEPTH <= LAZY_DEPTH,
        "the hot cache must be within the persisted region"
    );
    assert!(
        LAZY_DEPTH < SMT_DEPTH,
        "LAZY_DEPTH must leave a deep region to recompute"
    );
};

/// A single leaf insert/update. Build `key` via
/// `olympus_crypto::smt::shard_record_key`.
#[derive(Debug, Clone)]
pub struct LeafUpdate {
    pub key: [u8; 32],
    pub value_hash: [u8; 32],
    /// Shard identifier, bound into the leaf domain prefix (ADR-0005).
    pub shard_id: String,
    pub parser_id: String,
    pub canonical_parser_version: String,
    /// Parser model-artifact hash, bound into the leaf domain (ADR-0004).
    pub model_hash: String,
}

/// The prefetched in-memory slice an operation works against.
struct WorkingSet {
    /// Internal nodes (depths `1..=255`) plus the root (depth 0) that were
    /// found in the cache or backend.
    nodes: HashMap<NodePath, [u8; 32]>,
    /// Existing leaf records relevant to the operation. For a canopy resolved by
    /// recompute (i.e. *not* in `over_cap_canopies`) this holds the canopy's
    /// **entire** leaf set; for an over-cap canopy it holds only the specifically
    /// queried keys.
    leaves: HashMap<[u8; 32], LeafRecord>,
    /// `LAZY_DEPTH`-bit prefixes of canopies that exceeded `CANOPY_RECOMPUTE_CAP`
    /// (so their deep region was read from persisted nodes rather than
    /// recomputed). The write path uses this to keep their deep nodes durable
    /// (ADR-0022); the read path ignores it.
    over_cap_canopies: HashSet<NodePath>,
}

/// Persistent SMT. Holds the backend and the resident hot cache.
pub struct PersistentSmt<B: NodeBackend> {
    backend: B,
    /// Resident copy of every node with depth `<= CACHE_DEPTH` as of the last
    /// commit **this handle** published.
    ///
    /// It is **not** authoritative: another process or backend handle can commit
    /// at any time and this map keeps the pre-commit view, with no local signal
    /// that it happened. Nothing may read it without first proving it belongs to
    /// the root it is about to be used against — go through
    /// [`hot_cache_if_current`](Self::hot_cache_if_current), which is the only
    /// read path, rather than touching the field. Writers don't consult it at
    /// all: `update_batch` reloads hot nodes inside its own write transaction.
    cache: HashMap<NodePath, [u8; 32]>,
}

impl<B: NodeBackend> PersistentSmt<B> {
    /// Open the tree, loading the hot upper levels into memory.
    pub async fn open(backend: B) -> anyhow::Result<Self> {
        let cache = backend.load_hot(CACHE_DEPTH).await?;
        Ok(Self { backend, cache })
    }

    /// Open the tree **without** loading the hot upper-level cache.
    ///
    /// [`update_batch`] reloads hot nodes inside its write transaction, and
    /// proof reads reload them inside a stable read snapshot when the resident
    /// cache has no matching root. Deferred handles are therefore correct for
    /// every operation, but repeated proofs pay the extra `load_hot` query until
    /// this handle performs a successful write and publishes a current cache.
    pub fn open_deferred(backend: B) -> Self {
        Self {
            backend,
            cache: HashMap::new(),
        }
    }

    /// The resident hot cache, but only when it belongs to `root`.
    ///
    /// The cache's entry at the empty path *is* the root every other entry was
    /// computed against, so comparing it to a root read inside the caller's own
    /// snapshot is a complete version check: equal roots mean equal upper
    /// levels. `None` means the cache is stale (or empty, after `open_deferred`
    /// or an ambiguous-commit invalidation) and the caller must reload hot nodes
    /// inside its snapshot instead.
    ///
    /// This exists so the check can't be forgotten. Reading [`cache`](Self::cache)
    /// directly and passing it to `build_working_set_from` would mix upper-level
    /// nodes from one commit with leaves and deep nodes from another, yielding a
    /// proof that verifies against neither root.
    fn hot_cache_if_current(&self, root: [u8; 32]) -> Option<&HashMap<NodePath, [u8; 32]>> {
        let empty: NodePath = Vec::new();
        (self.cache.get(&empty).copied() == Some(root)).then_some(&self.cache)
    }

    /// Current durable global root. This is a primary-key probe rather than an
    /// unconditional cache hit so handles observe commits made by other
    /// processes or backend instances.
    pub async fn root(&self) -> anyhow::Result<[u8; 32]> {
        let empty: NodePath = Vec::new();
        let got = self.backend.get_nodes(std::slice::from_ref(&empty)).await?;
        Ok(got
            .get(&empty)
            .copied()
            .unwrap_or_else(|| empty_subtree_hash(SMT_DEPTH)))
    }

    /// Per-shard subtree root: the node at depth `SHARD_PREFIX_BITS` along the
    /// shard's prefix (empty-subtree hash when the shard has no records).
    pub async fn shard_subtree_root(&self, shard_id: &str) -> anyhow::Result<[u8; 32]> {
        let bits = bytes_to_bits(&shard_prefix(shard_id));
        let got = self.backend.get_nodes(std::slice::from_ref(&bits)).await?;
        Ok(got
            .get(&bits)
            .copied()
            .unwrap_or_else(|| empty_subtree_hash(SMT_DEPTH - SHARD_PREFIX_BITS)))
    }

    /// Value hash stored at `key`, if present.
    pub async fn get(&self, key: &[u8; 32]) -> anyhow::Result<Option<[u8; 32]>> {
        Ok(self.get_leaf(key).await?.map(|r| r.value_hash))
    }

    /// The whole leaf record stored at `key`, if present. A key names its
    /// shard only through a 64-bit prefix, so a caller asking whether *its*
    /// record is committed must compare the record's `shard_id` too.
    pub async fn get_leaf(&self, key: &[u8; 32]) -> anyhow::Result<Option<LeafRecord>> {
        let mut got = self.backend.get_leaves(std::slice::from_ref(key)).await?;
        Ok(got.remove(key))
    }

    /// Insert/update a single leaf. Returns the new global root.
    pub async fn update(
        &mut self,
        key: [u8; 32],
        value_hash: [u8; 32],
        shard_id: &str,
        parser_id: &str,
        canonical_parser_version: &str,
        model_hash: &str,
    ) -> anyhow::Result<[u8; 32]> {
        self.update_batch(&[LeafUpdate {
            key,
            value_hash,
            shard_id: shard_id.to_string(),
            parser_id: parser_id.to_string(),
            canonical_parser_version: canonical_parser_version.to_string(),
            model_hash: model_hash.to_string(),
        }])
        .await
    }

    /// Insert a batch of leaves. Identical records — whether repeated inside the
    /// batch or already committed — are harmless no-ops; two *differing* records
    /// for one key fail with [`WriteOnceViolation`], from either source
    /// ([`ConflictScope`]). Returns the new root.
    pub async fn update_batch(&mut self, updates: &[LeafUpdate]) -> anyhow::Result<[u8; 32]> {
        self.update_batch_inner(updates).await
    }

    /// Compatibility alias for [`update_batch`](Self::update_batch). All
    /// persistent updates now enforce the same append-only contract atomically
    /// inside the write transaction.
    pub async fn update_batch_write_once(
        &mut self,
        updates: &[LeafUpdate],
    ) -> anyhow::Result<[u8; 32]> {
        self.update_batch_inner(updates).await
    }

    /// Audit H-4: the read-modify-write sequence below
    /// (`build_working_set` → in-memory recompute → `put_nodes` +
    /// `put_leaves`) is NOT atomic with respect to a concurrent writer
    /// against the same database (e.g. a federation peer or a second
    /// process). Two racing writers can each read a stale working set,
    /// compute disjoint dirty internal-path sets, and then upsert; the
    /// second writer's `put_nodes` silently overwrites overlapping paths
    /// from the first, leaving the tree's invariant
    /// `root == reconstruct(leaves)` broken until a full recompute.
    ///
    /// We close the window with a backend-owned transaction that both
    /// serialises writers and atomically publishes leaves plus nodes. Postgres
    /// uses `pg_advisory_xact_lock`; SQLite uses `BEGIN IMMEDIATE`; the
    /// in-memory backend stages a snapshot behind an async mutex.
    async fn update_batch_inner(&mut self, updates: &[LeafUpdate]) -> anyhow::Result<[u8; 32]> {
        if updates.is_empty() {
            return self.root().await;
        }

        // Operational telemetry (ADR-0022): emitted once per batch at the end.
        // Cheap — only counters already computed below, plus a wall timer that
        // includes write-lock wait so it reflects real commit latency.
        let started = std::time::Instant::now();

        // Collapse repeats of a key. Under insert-only semantics a repeat is only
        // meaningful when the two records are *identical* (an idempotent
        // re-submission); two different records for one key have no single
        // insert-only outcome, so the batch is rejected here rather than silently
        // letting one win. Letting the last one win would make the outcome depend
        // on commit history — `[A=1, A=2]` would succeed on a fresh key but fail
        // once `A=1` was durable — and would hide the conflict from the storage
        // boundary's own guard (`backend::ensure_write_once_leaves`), which never
        // sees the discarded record because dedup already dropped it.
        let mut latest: HashMap<[u8; 32], LeafRecord> = HashMap::new();
        for u in updates {
            // Reject malformed provenance with an error instead of panicking —
            // these come off request / federation paths, so a bad row must not
            // crash the writer. Same checks as the in-memory tree's asserts.
            if u.shard_id.is_empty() {
                return Err(anyhow::anyhow!("shard_id must be non-empty"));
            }
            if u.shard_id.contains('\0') {
                return Err(anyhow::anyhow!("shard_id must not contain NUL"));
            }
            if !olympus_crypto::smt::shard_id_matches_key(&u.shard_id, &u.key) {
                return Err(anyhow::anyhow!(
                    "shard_id must hash to the key's 64-bit prefix (ADR-0005 authority); \
                     build the key with shard_record_key(shard_id, record_key)"
                ));
            }
            if u.parser_id.is_empty() {
                return Err(anyhow::anyhow!("parser_id must be non-empty"));
            }
            if u.parser_id.contains('\0') {
                return Err(anyhow::anyhow!("parser_id must not contain NUL"));
            }
            if u.canonical_parser_version.is_empty() {
                return Err(anyhow::anyhow!(
                    "canonical_parser_version must be non-empty"
                ));
            }
            if u.canonical_parser_version.contains('\0') {
                return Err(anyhow::anyhow!(
                    "canonical_parser_version must not contain NUL"
                ));
            }
            if u.model_hash.is_empty() {
                return Err(anyhow::anyhow!("model_hash must be non-empty"));
            }
            if u.model_hash.contains('\0') {
                return Err(anyhow::anyhow!("model_hash must not contain NUL"));
            }
            let record = LeafRecord {
                value_hash: u.value_hash,
                shard_id: u.shard_id.clone(),
                parser_id: u.parser_id.clone(),
                canonical_parser_version: u.canonical_parser_version.clone(),
                model_hash: u.model_hash.clone(),
            };
            // Checked before `begin_write`, so a malformed batch never takes the
            // writer lock. Identical repeats fall through as no-ops.
            if latest.get(&u.key).is_some_and(|prior| prior != &record) {
                return Err(anyhow::Error::new(WriteOnceViolation {
                    key: u.key,
                    scope: ConflictScope::Batch,
                }));
            }
            latest.insert(u.key, record);
        }
        let requested_keys: Vec<[u8; 32]> = latest.keys().copied().collect();

        // Acquire writer ownership only after request validation. Every read
        // below, including the cache refresh and canopy scans, uses this same
        // transaction; leaves and nodes therefore commit or roll back together.
        let transaction = self.backend.begin_write().await?;

        // SQLx also rolls back on Drop as a cancellation/panic safety net, but
        // ordinary errors explicitly roll back so writer ownership is released
        // immediately. The macro's error branch consumes the transaction and
        // always returns from this function.
        macro_rules! rollback_on_err {
            ($result:expr) => {
                match $result {
                    Ok(value) => value,
                    Err(error) => {
                        let error: anyhow::Error = error.into();
                        if let Err(rollback_error) = transaction.rollback().await {
                            tracing::error!(
                                target: "olympus::smt",
                                error = %rollback_error,
                                "smt: explicit transaction rollback failed"
                            );
                        }
                        return Err(error);
                    }
                }
            };
        }

        // Audit H-4 part 2: refresh after acquiring writer ownership. Keep the
        // refreshed cache local until commit succeeds, so an error cannot move
        // the in-memory view ahead of durable state.
        let durable_cache = rollback_on_err!(transaction.load_hot(CACHE_DEPTH).await);

        // 1. Prefetch the sibling working set, then overlay the updated leaves.
        let ws = rollback_on_err!(
            self.build_working_set_from(&transaction, &durable_cache, &requested_keys)
                .await
        );
        let mut nodes = ws.nodes;
        let mut leaves = ws.leaves;
        // Canopies that were already over-cap before this batch (their deep
        // region was read from persisted nodes, not recomputed). Used by the
        // flush filter below; counts only grow, so these stay over-cap.
        let over_cap_before = ws.over_cap_canopies;

        // Enforce immutable value and provenance inside the write transaction,
        // against the same leaf snapshot used for recomputation. This closes the
        // get-then-update TOCTOU window and protects every persistent entry
        // point, while the backend repeats the check as a storage-boundary guard.
        for (key, record) in &latest {
            if let Some(existing) = leaves.get(key) {
                if existing != record {
                    let error = anyhow::Error::new(WriteOnceViolation {
                        key: *key,
                        scope: ConflictScope::Committed,
                    });
                    if let Err(rollback_error) = transaction.rollback().await {
                        tracing::error!(
                            target: "olympus::smt",
                            error = %rollback_error,
                            "smt: explicit transaction rollback failed"
                        );
                    }
                    return Err(error);
                }
            }
        }

        latest.retain(|key, _| !leaves.contains_key(key));
        if latest.is_empty() {
            let root = durable_cache
                .get(&Vec::<u8>::new())
                .copied()
                .unwrap_or_else(|| empty_subtree_hash(SMT_DEPTH));
            transaction.rollback().await?;
            self.cache = durable_cache;
            return Ok(root);
        }
        let keys: Vec<[u8; 32]> = latest.keys().copied().collect();

        for (k, rec) in &latest {
            leaves.insert(*k, rec.clone());
        }
        // Seed every known leaf hash at its depth-256 path so the recompute
        // reads sibling leaves (updated or pre-existing) uniformly.
        for (k, rec) in &leaves {
            nodes.insert(key_to_path_bits(k), leaf_hash_of(k, rec));
        }

        // 2. Group changed keys by their 64-bit shard prefix.
        let mut groups: HashMap<[u8; 8], Vec<NodePath>> = HashMap::new();
        for k in &keys {
            let mut g = [0u8; 8];
            g.copy_from_slice(&k[..8]);
            groups.entry(g).or_default().push(key_to_path_bits(k));
        }

        // 3. Shard-parallel recompute of depths 256→64 (disjoint per shard).
        //
        // Partition the working set by shard prefix in a *single* pass. Slicing
        // per shard inside the loop below would rescan all of `nodes` once per
        // group — O(shards × |nodes|) prefix comparisons for the same total
        // volume of cloned entries, since the shard subtrees are disjoint.
        // `nodes` is deliberately left intact rather than drained: step 4 merges
        // through it, and the deep-region flush below reads the canopy nodes
        // that `build_working_set` recomputed but that `dirty` does not carry.
        let mut slices: HashMap<[u8; 8], HashMap<NodePath, [u8; 32]>> =
            groups.keys().map(|g| (*g, HashMap::new())).collect();
        for (path, hash) in &nodes {
            if path.len() < SHARD_PREFIX_BITS {
                continue; // above the shard region; merged sequentially in step 4
            }
            let mut prefix = [0u8; 8];
            for (byte, bits) in prefix
                .iter_mut()
                .zip(path[..SHARD_PREFIX_BITS].chunks_exact(8))
            {
                *byte = bits.iter().fold(0u8, |acc, bit| (acc << 1) | bit);
            }
            if let Some(slice) = slices.get_mut(&prefix) {
                slice.insert(path.clone(), *hash);
            }
        }

        let mut handles = Vec::with_capacity(groups.len());
        for (g, frontier_paths) in &groups {
            let slice = slices.remove(g).unwrap_or_default();
            let frontier: HashSet<NodePath> = frontier_paths.iter().cloned().collect();
            handles.push(tokio::task::spawn_blocking(move || {
                compute_subtree(slice, frontier, SMT_DEPTH, SHARD_PREFIX_BITS)
            }));
        }
        let mut dirty: Vec<(NodePath, [u8; 32])> = Vec::new();
        for h in handles {
            dirty.extend(rollback_on_err!(h.await));
        }

        // 4. Merge: fold the changed shard roots up through the top 64 levels.
        for (p, h) in &dirty {
            nodes.insert(p.clone(), *h);
        }
        let merge_frontier: HashSet<NodePath> = groups.keys().map(|g| bytes_to_bits(g)).collect();
        let merged = recompute_up(&mut nodes, merge_frontier, SHARD_PREFIX_BITS, 0);
        for p in merged {
            dirty.push((p.clone(), nodes[&p]));
        }

        // 5. Persist leaves, then the (filtered) dirty internal nodes.
        //
        // Persist leaves first so the over-cap canopy check below observes the
        // post-batch leaf set — exactly what a subsequent read's
        // `build_working_set` will see — keeping the read and write paths'
        // notion of "hot canopy" identical (ADR-0022).
        let leaf_rows: Vec<([u8; 32], LeafRecord)> = latest.into_iter().collect();
        rollback_on_err!(transaction.put_leaves(&leaf_rows).await);

        // Lazy deep-node storage (ADR-0022): persist internal nodes with
        // `depth ≤ LAZY_DEPTH` unconditionally; drop deeper nodes (the read path
        // recomputes them from the leaf canopy) — *except* for a "hot" canopy
        // whose live leaf count exceeds `CANOPY_RECOMPUTE_CAP`, where the read
        // path falls back to reading persisted deep nodes and so they MUST stay
        // durable.
        //
        // Over-cap membership is the *post-batch* live count, so it matches what
        // a subsequent read (committed state) will see. We compute it without
        // extra queries: a canopy already over-cap before this batch
        // (`over_cap_before`) stays over-cap (counts only grow); any other
        // canopy was recomputed by `build_working_set`, so `leaves` — now
        // overlaid with this batch — holds its *entire* post-batch leaf set, and
        // we just count those. A canopy crossing the cap in this batch is thus
        // detected here, and its whole deep subtree is already resident in
        // `nodes` (recomputed for the under-cap read, then folded with this
        // batch's changes in step 4), so flushing the deep region materialises
        // the complete canopy.
        let mut leaves_per_canopy: HashMap<[u8; LAZY_PREFIX_BYTES], usize> = HashMap::new();
        for k in leaves.keys() {
            let mut pfx = [0u8; LAZY_PREFIX_BYTES];
            pfx.copy_from_slice(&k[..LAZY_PREFIX_BYTES]);
            *leaves_per_canopy.entry(pfx).or_insert(0) += 1;
        }
        let mut over_cap_bits: HashSet<NodePath> = over_cap_before;
        let mut seen_canopy: HashSet<[u8; LAZY_PREFIX_BYTES]> = HashSet::new();
        for k in &keys {
            let mut pfx = [0u8; LAZY_PREFIX_BYTES];
            pfx.copy_from_slice(&k[..LAZY_PREFIX_BYTES]);
            if !seen_canopy.insert(pfx) {
                continue;
            }
            let canopy_bits = key_to_path_bits(k)[..LAZY_DEPTH].to_vec();
            if over_cap_bits.contains(&canopy_bits) {
                continue; // already over-cap (counts only grow)
            }
            if leaves_per_canopy.get(&pfx).copied().unwrap_or(0) > CANOPY_RECOMPUTE_CAP {
                over_cap_bits.insert(canopy_bits); // crossed the cap this batch
            }
        }

        let mut flush: Vec<(NodePath, [u8; 32])> = Vec::with_capacity(dirty.len());
        for (p, h) in &dirty {
            if p.len() <= LAZY_DEPTH {
                flush.push((p.clone(), *h));
            }
        }
        if !over_cap_bits.is_empty() {
            for (p, h) in &nodes {
                // Internal nodes only (skip the depth-256 leaf-hash entries
                // seeded earlier); deep region only; over-cap canopies only.
                if p.len() > LAZY_DEPTH
                    && p.len() < SMT_DEPTH
                    && over_cap_bits.contains(&p[..LAZY_DEPTH])
                {
                    flush.push((p.clone(), *h));
                }
            }
        }

        // Build the next cache (depth ≤ CACHE_DEPTH ≤ LAZY_DEPTH, so always in
        // `flush`) without publishing it until the transaction commits.
        let mut next_cache = durable_cache;
        for (p, h) in &flush {
            if p.len() <= CACHE_DEPTH {
                next_cache.insert(p.clone(), *h);
            }
        }
        rollback_on_err!(transaction.put_nodes(&flush).await);

        let root = nodes
            .get(&Vec::<u8>::new())
            .copied()
            .unwrap_or_else(|| empty_subtree_hash(SMT_DEPTH));
        if let Err(error) = transaction.commit().await {
            // A failed COMMIT can be outcome-ambiguous (e.g. connection loss
            // after the server made it durable), so never retain a possibly
            // stale resident view. The next write reloads it under its lock.
            self.cache.clear();
            return Err(error);
        }
        self.cache = next_cache;

        // A non-zero `over_cap_canopies` is the operational signal that some
        // canopy exceeded `CANOPY_RECOMPUTE_CAP` (`LAZY_DEPTH`-bit prefix collisions or
        // non-hashed keys) and is now retaining persisted deep nodes — worth
        // watching, since it's off the uniform-hash happy path.
        tracing::debug!(
            target: "olympus::smt",
            updates = updates.len(),
            shards = groups.len(),
            nodes_flushed = flush.len(),
            over_cap_canopies = over_cap_bits.len(),
            elapsed_ms = started.elapsed().as_secs_f64() * 1e3,
            "smt update_batch committed",
        );

        // Operational alert (ADR-0022): an over-cap canopy is off the
        // uniform-hash happy path — it can only arise from `LAZY_DEPTH`-bit prefix
        // collisions or non-hashed/adversarial record keys, and it makes this
        // shard's reads/writes pay the persisted-deep-node fallback instead of a
        // cheap singleton recompute. Surface it at WARN so operators see drift
        // toward pathological key distribution; it stays silent (no event) on
        // the normal path.
        if !over_cap_bits.is_empty() {
            tracing::warn!(
                target: "olympus::smt",
                over_cap_canopies = over_cap_bits.len(),
                cap = CANOPY_RECOMPUTE_CAP,
                "smt: canopy exceeded CANOPY_RECOMPUTE_CAP — non-uniform record \
                 keys? reads/writes for it now use the persisted deep-node fallback",
            );
        }

        Ok(root)
    }

    /// Existence/non-existence proof for a single key.
    pub async fn prove(&self, key: &[u8; 32]) -> anyhow::Result<Proof> {
        Ok(self
            .prove_batch(std::slice::from_ref(key))
            .await?
            .pop()
            .expect("prove_batch returns one proof per key"))
    }

    /// Proofs for a batch of keys from one prefetched working set. Keys sharing
    /// a prefix share sibling lookups.
    ///
    /// At most [`MAX_PROOF_BATCH_KEYS`] keys per call; a larger request is
    /// refused with [`ProofBatchTooLarge`] before any snapshot is opened, since
    /// the cost is linear in the key count and cannot be recovered once the read
    /// is under way. Returns one proof per key, positionally aligned with `keys`.
    pub async fn prove_batch(&self, keys: &[[u8; 32]]) -> anyhow::Result<Vec<Proof>> {
        // Checked before `begin_read`, so an oversized request never opens a
        // snapshot or issues a query. Deliberately rejects rather than
        // truncating: callers zip the result back onto `keys` by position.
        if keys.len() > MAX_PROOF_BATCH_KEYS {
            return Err(anyhow::Error::new(ProofBatchTooLarge {
                requested: keys.len(),
                max: MAX_PROOF_BATCH_KEYS,
            }));
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let started = std::time::Instant::now();
        let snapshot = self.backend.begin_read().await?;
        let proof_result: anyhow::Result<(Vec<Proof>, usize)> = async {
            // Establish the snapshot with the root probe. A resident hot cache
            // is safe to reuse only when it belongs to this exact root;
            // otherwise reload the upper nodes inside the same snapshot.
            let empty: NodePath = Vec::new();
            let root_row = snapshot.get_nodes(std::slice::from_ref(&empty)).await?;
            let root_hash = root_row
                .get(&empty)
                .copied()
                .unwrap_or_else(|| empty_subtree_hash(SMT_DEPTH));
            let cache: Cow<'_, HashMap<NodePath, [u8; 32]>> =
                match self.hot_cache_if_current(root_hash) {
                    Some(current) => Cow::Borrowed(current),
                    None => Cow::Owned(snapshot.load_hot(CACHE_DEPTH).await?),
                };
            let ws = self
                .build_working_set_from(&snapshot, cache.as_ref(), keys)
                .await?;
            let over_cap = ws.over_cap_canopies.len();
            let mut out = Vec::with_capacity(keys.len());
            for key in keys {
                let path = key_to_path_bits(key);
                let mut siblings = Vec::with_capacity(SMT_DEPTH);
                for level in 0..SMT_DEPTH {
                    let bit_pos = SMT_DEPTH - 1 - level;
                    let sib = sibling_path(&path[..=bit_pos]);
                    siblings.push(resolve_sibling(&ws, &sib, level));
                }
                let proof = match ws.leaves.get(key) {
                    Some(rec) => Proof::Existence(ExistenceProof {
                        key: *key,
                        value_hash: rec.value_hash,
                        shard_id: rec.shard_id.clone(),
                        parser_id: rec.parser_id.clone(),
                        canonical_parser_version: rec.canonical_parser_version.clone(),
                        model_hash: rec.model_hash.clone(),
                        siblings,
                        root_hash,
                    }),
                    None => Proof::NonExistence(NonExistenceProof {
                        key: *key,
                        siblings,
                        root_hash,
                    }),
                };
                out.push(proof);
            }
            Ok((out, over_cap))
        }
        .await;

        let finish_result = snapshot.finish().await;
        let (out, over_cap) = match proof_result {
            Ok(value) => {
                finish_result?;
                value
            }
            Err(error) => {
                if let Err(finish_error) = finish_result {
                    tracing::error!(
                        target: "olympus::smt",
                        error = %finish_error,
                        "smt: failed to close read snapshot after proof error"
                    );
                }
                return Err(error);
            }
        };
        tracing::debug!(
            target: "olympus::smt",
            keys = keys.len(),
            over_cap_canopies = over_cap,
            elapsed_ms = started.elapsed().as_secs_f64() * 1e3,
            "smt prove_batch served",
        );
        Ok(out)
    }

    /// Transaction-aware working-set loader. Update paths pass their write
    /// transaction and its post-lock durable cache; proof paths pass a stable
    /// read snapshot and a root-validated hot cache. Keeping the reader explicit
    /// prevents a future edit from escaping either transaction boundary.
    async fn build_working_set_from<R: NodeRead + ?Sized>(
        &self,
        reader: &R,
        cache: &HashMap<NodePath, [u8; 32]>,
        keys: &[[u8; 32]],
    ) -> anyhow::Result<WorkingSet> {
        let mut nodes: HashMap<NodePath, [u8; 32]> = HashMap::new();
        let mut want_nodes: HashSet<NodePath> = HashSet::new();
        let mut want_leaves: HashSet<[u8; 32]> = HashSet::new();

        // Keys grouped by canopy (their shared `LAZY_PREFIX_BYTES` prefix), so
        // each canopy is scanned once and its over-cap fallback covers every key
        // beneath it.
        let mut keys_by_canopy: HashMap<[u8; LAZY_PREFIX_BYTES], Vec<[u8; 32]>> = HashMap::new();

        for key in keys {
            let path = key_to_path_bits(key);
            for level in 0..SMT_DEPTH {
                let bit_pos = SMT_DEPTH - 1 - level;
                let sib = sibling_path(&path[..=bit_pos]);
                if sib.len() == SMT_DEPTH {
                    want_leaves.insert(path_to_key(&sib));
                } else if sib.len() <= CACHE_DEPTH {
                    if let Some(h) = cache.get(&sib) {
                        nodes.insert(sib, *h);
                    } else {
                        // `open_deferred` and ambiguous-commit invalidation
                        // deliberately leave the cache empty. A miss must fall
                        // through to durable storage, not an empty-subtree hash.
                        want_nodes.insert(sib);
                    }
                } else if sib.len() <= LAZY_DEPTH {
                    want_nodes.insert(sib);
                }
                // Siblings deeper than LAZY_DEPTH are not fetched here; they are
                // recomputed from the canopy of leaves below (see ADR-0022), or
                // — for an over-cap canopy — fetched in the fallback below.
            }
            want_leaves.insert(*key);

            let mut prefix = [0u8; LAZY_PREFIX_BYTES];
            prefix.copy_from_slice(&key[..LAZY_PREFIX_BYTES]);
            keys_by_canopy.entry(prefix).or_default().push(*key);
        }

        let node_query: Vec<NodePath> = want_nodes.into_iter().collect();
        for (p, h) in reader.get_nodes(&node_query).await? {
            nodes.insert(p, h);
        }
        let leaf_query: Vec<[u8; 32]> = want_leaves.into_iter().collect();
        let mut leaves = reader.get_leaves(&leaf_query).await?;
        let mut over_cap_canopies: HashSet<NodePath> = HashSet::new();

        // Materialise the deep region (`depth > LAZY_DEPTH`) one canopy at a time.
        // `LAZY_DEPTH` is byte-aligned, so a canopy is exactly the leaves sharing
        // the first `LAZY_PREFIX_BYTES` of the tree key — a contiguous key range.
        // For uniform-hash keys a canopy is a single leaf; we scan it (capped at
        // `CANOPY_RECOMPUTE_CAP + 1`) and fold it up to `LAZY_DEPTH`, which
        // materialises every deep internal node along (and adjacent to) each
        // path. Absent deep siblings stay absent and resolve to the empty-subtree
        // hash, identical to the full tree.
        for (prefix, canopy_keys) in &keys_by_canopy {
            let mut lo = [0u8; 32];
            lo[..LAZY_PREFIX_BYTES].copy_from_slice(prefix);
            let mut hi = [0xFFu8; 32];
            hi[..LAZY_PREFIX_BYTES].copy_from_slice(prefix);
            let canopy = reader
                .get_leaves_in_range(lo, hi, CANOPY_RECOMPUTE_CAP + 1)
                .await?;

            if canopy.len() > CANOPY_RECOMPUTE_CAP {
                // "Hot" canopy (`LAZY_DEPTH`-bit prefix collisions or non-hashed keys):
                // recomputing would be an unbounded fold, so read the persisted
                // deep sibling nodes directly instead — bounding latency to the
                // proof-path size. The write path keeps these deep nodes durable
                // for over-cap canopies (ADR-0022), so the fallback is satisfiable.
                over_cap_canopies.insert(key_to_path_bits(&canopy_keys[0])[..LAZY_DEPTH].to_vec());
                let mut deep_sibs: HashSet<NodePath> = HashSet::new();
                for key in canopy_keys {
                    let path = key_to_path_bits(key);
                    for level in 0..SMT_DEPTH {
                        let bit_pos = SMT_DEPTH - 1 - level;
                        let sib = sibling_path(&path[..=bit_pos]);
                        if sib.len() > LAZY_DEPTH && sib.len() < SMT_DEPTH {
                            deep_sibs.insert(sib);
                        }
                    }
                }
                let deep_query: Vec<NodePath> = deep_sibs.into_iter().collect();
                for (p, h) in reader.get_nodes(&deep_query).await? {
                    nodes.insert(p, h);
                }
                continue;
            }

            let mut frontier: HashSet<NodePath> = HashSet::with_capacity(canopy.len());
            for (k, rec) in &canopy {
                let leaf_path = key_to_path_bits(k);
                nodes.insert(leaf_path.clone(), leaf_hash_of(k, rec));
                frontier.insert(leaf_path);
                // Canopy leaves are also leaf-level siblings; make them resolvable.
                leaves.entry(*k).or_insert_with(|| rec.clone());
            }
            recompute_up(&mut nodes, frontier, SMT_DEPTH, LAZY_DEPTH);
        }

        Ok(WorkingSet {
            nodes,
            leaves,
            over_cap_canopies,
        })
    }
}

/// Read-only introspection for the in-memory backend, used by benchmarks and
/// tests. Deliberately scoped to `PersistentSmt<MemBackend>` and limited to
/// count accessors so callers can size the tree without a handle to the raw
/// backend transaction, whose staged write methods are deliberately not
/// reachable from this handle. `update_batch` remains the only path that can
/// publish nodes/leaves and the hot cache together (audit H-4 / ADR-0039).
impl PersistentSmt<super::backend::MemBackend> {
    /// Number of materialised internal nodes currently held by the backend.
    pub fn mem_node_count(&self) -> usize {
        self.backend.node_count()
    }

    /// Number of leaf records currently held by the backend.
    pub fn mem_leaf_count(&self) -> usize {
        self.backend.leaf_count()
    }

    /// Number of materialised internal nodes strictly deeper than `LAZY_DEPTH`
    /// (ADR-0022). For uniform-hash workloads this is `0` once lazy flushing is
    /// in effect; it is non-zero only for persisted over-cap canopies.
    pub fn mem_deep_node_count(&self) -> usize {
        self.backend.node_count_deeper_than(LAZY_DEPTH)
    }

    /// Consume the handle and return its backend, preserving all persisted rows.
    /// Lets a test reopen (`PersistentSmt::open`) against the same store with a
    /// cold cache, exercising the load-from-storage path.
    pub fn into_backend(self) -> super::backend::MemBackend {
        self.backend
    }
}

// ── pure helpers (no I/O — safe to run on the blocking pool) ────────────────

fn leaf_hash_of(key: &[u8; 32], rec: &LeafRecord) -> [u8; 32] {
    leaf_hash(
        rec.shard_id.as_bytes(),
        key,
        &rec.value_hash,
        rec.parser_id.as_bytes(),
        rec.canonical_parser_version.as_bytes(),
        rec.model_hash.as_bytes(),
    )
}

/// Expand bytes into a bit-path (one byte per bit, MSB first).
fn bytes_to_bits(bytes: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for i in 0..8u8 {
            bits.push((byte >> (7 - i)) & 1);
        }
    }
    bits
}

/// Resolve the hash at `sibling_path` against a working set, mirroring the
/// reference tree's `resolve_sibling`: stored internal node first, then a
/// leaf sibling hashed on demand, else the empty-subtree hash at `level`.
fn resolve_sibling(ws: &WorkingSet, sibling_path: &[u8], level: usize) -> [u8; 32] {
    if let Some(h) = ws.nodes.get(sibling_path) {
        return *h;
    }
    if sibling_path.len() == SMT_DEPTH {
        let key = path_to_key(sibling_path);
        if let Some(rec) = ws.leaves.get(&key) {
            return leaf_hash_of(&key, rec);
        }
    }
    empty_subtree_hash(level)
}

/// Recompute every ancestor of the paths in `frontier`, from `start_depth`
/// (the depth of the frontier nodes — already correct in `nodes`) up to and
/// including `stop_depth`, writing results into `nodes`. Returns the set of
/// node paths written (depths `stop_depth..start_depth`).
///
/// Each parent reads its two children from `nodes`; an absent child is the
/// empty-subtree hash for its depth — identical to the in-memory tree.
fn recompute_up(
    nodes: &mut HashMap<NodePath, [u8; 32]>,
    frontier: HashSet<NodePath>,
    start_depth: usize,
    stop_depth: usize,
) -> HashSet<NodePath> {
    let mut written: HashSet<NodePath> = HashSet::new();
    let mut frontier = frontier;
    for child_depth in (stop_depth + 1..=start_depth).rev() {
        let empty_child = empty_subtree_hash(SMT_DEPTH - child_depth);
        let mut next: HashSet<NodePath> = HashSet::new();
        for child in &frontier {
            let parent = child[..child_depth - 1].to_vec();
            if next.contains(&parent) {
                continue;
            }
            let mut left = parent.clone();
            left.push(0);
            let mut right = parent.clone();
            right.push(1);
            let l = nodes.get(&left).copied().unwrap_or(empty_child);
            let r = nodes.get(&right).copied().unwrap_or(empty_child);
            let h = node_hash(&l, &r);
            nodes.insert(parent.clone(), h);
            written.insert(parent.clone());
            next.insert(parent);
        }
        frontier = next;
    }
    written
}

/// Recompute one shard's subtree (`start_depth`→`stop_depth`) on a slice of the
/// working set and return its dirty `(path, hash)` nodes. Runs on the blocking
/// pool, so it owns its inputs.
fn compute_subtree(
    mut slice: HashMap<NodePath, [u8; 32]>,
    frontier: HashSet<NodePath>,
    start_depth: usize,
    stop_depth: usize,
) -> Vec<(NodePath, [u8; 32])> {
    let written = recompute_up(&mut slice, frontier, start_depth, stop_depth);
    written
        .into_iter()
        .map(|p| (p.clone(), slice[&p]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smt::backend::{MemBackend, MemReadTransaction, MemWriteTransaction};
    use olympus_crypto::smt::{
        shard_record_key, verify_proof, SparseMerkleTree, SHARD_PREFIX_BYTES,
    };

    /// Record-key bytes inside a canopy prefix: a tree key is the 8-byte shard
    /// prefix then the record key, so leaves of one shard that agree on these
    /// leading record bytes share a canopy.
    const CANOPY_RECORD_BYTES: usize = LAZY_PREFIX_BYTES - SHARD_PREFIX_BYTES;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// `MemBackend` that counts every storage entry point, so a test can assert
    /// a rejected request never reached storage at all.
    ///
    /// Counting `begin_read` alone would only prove no *snapshot* was opened;
    /// the counter also covers the direct `NodeRead` methods, so a regression
    /// that queries `self.backend` outside a snapshot is caught too.
    #[derive(Clone, Default)]
    struct CountingBackend {
        inner: MemBackend,
        touches: Arc<AtomicUsize>,
    }

    impl CountingBackend {
        fn touches(&self) -> usize {
            self.touches.load(Ordering::SeqCst)
        }

        fn touch(&self) {
            self.touches.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl NodeRead for CountingBackend {
        async fn get_nodes(
            &self,
            paths: &[NodePath],
        ) -> anyhow::Result<HashMap<NodePath, [u8; 32]>> {
            self.touch();
            self.inner.get_nodes(paths).await
        }

        async fn get_leaves(
            &self,
            keys: &[[u8; 32]],
        ) -> anyhow::Result<HashMap<[u8; 32], LeafRecord>> {
            self.touch();
            self.inner.get_leaves(keys).await
        }

        async fn get_leaves_in_range(
            &self,
            lo: [u8; 32],
            hi: [u8; 32],
            limit: usize,
        ) -> anyhow::Result<HashMap<[u8; 32], LeafRecord>> {
            self.touch();
            self.inner.get_leaves_in_range(lo, hi, limit).await
        }

        async fn load_hot(&self, max_depth: usize) -> anyhow::Result<HashMap<NodePath, [u8; 32]>> {
            self.touch();
            self.inner.load_hot(max_depth).await
        }
    }

    impl NodeBackend for CountingBackend {
        type ReadTransaction = MemReadTransaction;
        type WriteTransaction = MemWriteTransaction;

        async fn begin_read(&self) -> anyhow::Result<Self::ReadTransaction> {
            self.touch();
            self.inner.begin_read().await
        }

        async fn begin_write(&self) -> anyhow::Result<Self::WriteTransaction> {
            self.touch();
            self.inner.begin_write().await
        }
    }

    /// Tiny deterministic LCG so tests are reproducible without a `rand` dep.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
        fn rk(&mut self) -> [u8; 32] {
            let mut k = [0u8; 32];
            for b in &mut k {
                *b = (self.next() >> 33) as u8;
            }
            k
        }
    }

    /// Build a `LeafUpdate` whose key is `shard_record_key(shard, rec)`, so the
    /// `shard_id` is consistent with the key prefix (ADR-0005 authority).
    fn upd(shard: &str, rec: [u8; 32], v: u8) -> LeafUpdate {
        LeafUpdate {
            key: shard_record_key(shard, &rec),
            value_hash: [v; 32],
            shard_id: shard.to_string(),
            parser_id: "docling@2.3.1".into(),
            canonical_parser_version: "v1".into(),
            model_hash: "blake3:docling@2.3.1".into(),
        }
    }

    /// Fold the persisted **leaf table alone** into the reference in-memory tree
    /// and return its root, ignoring `smt_nodes` entirely.
    ///
    /// This is the independent direction the reopen-and-call-`root()` assertion
    /// can't give you: `root()` is a primary-key probe of the stored root row, so
    /// it proves the row survived, not that the tree still reconstructs from its
    /// leaves. Under lazy flushing the persisted tree is deliberately incomplete
    /// (no internal node deeper than `LAZY_DEPTH`), so a corrupt or missing deep
    /// subtree would leave a stale-but-valid-looking root row behind. Rebuilding
    /// from leaves recomputes every level with the crypto crate's own tree and
    /// catches exactly that drift.
    async fn root_from_leaves_only(backend: &MemBackend) -> [u8; 32] {
        let leaves = backend
            .get_leaves_in_range([0u8; 32], [0xFFu8; 32], usize::MAX)
            .await
            .unwrap();
        let mut sorted: Vec<([u8; 32], LeafRecord)> = leaves.into_iter().collect();
        sorted.sort_unstable_by_key(|(key, _)| *key);
        let mut tree = SparseMerkleTree::new();
        for (key, rec) in sorted {
            tree.update(
                key,
                rec.value_hash,
                &rec.shard_id,
                &rec.parser_id,
                &rec.canonical_parser_version,
                &rec.model_hash,
            );
        }
        tree.root()
    }

    /// Build a reference in-memory tree from the same updates (last-wins).
    fn reference(updates: &[LeafUpdate]) -> SparseMerkleTree {
        let mut t = SparseMerkleTree::new();
        for u in updates {
            t.update(
                u.key,
                u.value_hash,
                &u.shard_id,
                &u.parser_id,
                &u.canonical_parser_version,
                &u.model_hash,
            );
        }
        t
    }

    #[tokio::test]
    async fn empty_tree_root_matches_reference() {
        let smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        assert_eq!(smt.root().await.unwrap(), reference(&[]).root());
    }

    #[tokio::test]
    async fn single_insert_matches_reference() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let updates = vec![upd("shard-a", [1u8; 32], 0xAA)];
        let root = smt.update_batch(&updates).await.unwrap();
        assert_eq!(root, reference(&updates).root());
    }

    #[tokio::test]
    async fn multi_shard_batch_matches_reference_and_proofs_verify() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let mut rng = Lcg(0x1234_5678);
        let shards = ["alpha", "beta", "gamma", "delta"];
        let mut updates = Vec::new();
        for i in 0..200u32 {
            let shard = shards[(i as usize) % shards.len()];
            updates.push(upd(shard, rng.rk(), (i % 251) as u8));
        }

        let root = smt.update_batch(&updates).await.unwrap();
        let reference_root = reference(&updates).root();
        assert_eq!(root, reference_root, "batched root must match reference");

        // Every inserted key proves existence and verifies against the root.
        let keys: Vec<[u8; 32]> = updates.iter().map(|u| u.key).collect();
        let proofs = smt.prove_batch(&keys).await.unwrap();
        assert_eq!(proofs.len(), keys.len());
        for p in &proofs {
            assert!(matches!(p, Proof::Existence(_)));
            assert!(verify_proof(p, &root));
        }

        // Batched proofs equal the reference tree's per-key proofs byte-for-byte.
        let reference_tree = reference(&updates);
        for (key, got) in keys.iter().zip(&proofs) {
            assert_eq!(
                *got,
                reference_tree.prove(key),
                "proof mismatch vs reference"
            );
        }
    }

    #[tokio::test]
    async fn incremental_batches_match_one_shot() {
        // Splitting the same updates across several persisted batches must land
        // on the same root as applying them all at once — proves the prefetch /
        // flush / cache cycle reads back its own writes correctly.
        let mut rng = Lcg(0xDEAD_BEEF);
        let mut all = Vec::new();
        for i in 0..120u32 {
            let shard = if i % 2 == 0 { "s0" } else { "s1" };
            all.push(upd(shard, rng.rk(), (i % 250) as u8));
        }

        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        for chunk in all.chunks(17) {
            smt.update_batch(chunk).await.unwrap();
        }
        assert_eq!(smt.root().await.unwrap(), reference(&all).root());
    }

    /// Randomised parity fuzz: across several seeds, drive the persistent tree
    /// through a random stream of multi-shard batches mixing fresh inserts and
    /// identical recommits of earlier leaves. After every batch the root must equal the
    /// in-memory reference oracle's, and at the end every live key's existence
    /// proof — plus random absent-key proofs — must match the reference
    /// byte-for-byte. Broadens the fixed-input parity tests across insert/
    /// recommit/batch-boundary/multi-shard permutations. Deterministic (LCG +
    /// index-tracked keys), so any failure reproduces from its seed.
    #[tokio::test]
    async fn fuzz_random_batches_match_reference() {
        let shards = ["s0", "s1", "s2", "s3"];
        for seed in [0xA11CEu64, 0xB0B, 0xC0FFEE, 0xD15EA5E] {
            let mut rng = Lcg(seed);
            let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
            // Every distinct update made so far — drives deterministic
            // identical-recommit selection without HashMap order.
            let mut made: Vec<LeafUpdate> = Vec::new();
            let mut made_keys = HashSet::new();
            let mut all_ops: Vec<LeafUpdate> = Vec::new();

            let n_batches = 6 + (rng.next() % 6) as usize; // 6..=11
            for _ in 0..n_batches {
                let batch_len = 1 + (rng.next() % 40) as usize; // 1..=40
                let mut batch = Vec::with_capacity(batch_len);
                for _ in 0..batch_len {
                    // ~30% identically recommit an existing leaf; otherwise
                    // generate a genuinely fresh key.
                    let u = if !made.is_empty() && rng.next() % 10 < 3 {
                        made[(rng.next() as usize) % made.len()].clone()
                    } else {
                        loop {
                            let si = (rng.next() as usize) % shards.len();
                            let candidate = upd(shards[si], rng.rk(), (rng.next() >> 20) as u8);
                            if made_keys.insert(candidate.key) {
                                made.push(candidate.clone());
                                break candidate;
                            }
                        }
                    };
                    all_ops.push(u.clone());
                    batch.push(u);
                }
                let root = smt.update_batch(&batch).await.unwrap();
                assert_eq!(
                    root,
                    reference(&all_ops).root(),
                    "seed {seed:#x}: mid-stream root must match reference"
                );
            }

            let reference = reference(&all_ops);
            // Every distinct live key proves existence and matches the oracle.
            for update in &made {
                let key = update.key;
                let proof = smt.prove(&key).await.unwrap();
                assert!(
                    matches!(proof, Proof::Existence(_)),
                    "seed {seed:#x}: live key must exist"
                );
                assert!(verify_proof(&proof, &reference.root()));
                assert_eq!(
                    proof,
                    reference.prove(&key),
                    "seed {seed:#x}: existence proof must match reference"
                );
            }
            // Random keys (overwhelmingly absent) match the oracle either way.
            for _ in 0..8 {
                let k = shard_record_key(shards[(rng.next() as usize) % shards.len()], &rng.rk());
                let proof = smt.prove(&k).await.unwrap();
                assert!(verify_proof(&proof, &reference.root()));
                assert_eq!(
                    proof,
                    reference.prove(&k),
                    "seed {seed:#x}: random-key proof must match reference"
                );
            }
        }
    }

    #[tokio::test]
    async fn nonexistence_proof_matches_reference() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let updates = vec![upd("shard-a", [1u8; 32], 0xAA)];
        let root = smt.update_batch(&updates).await.unwrap();

        let absent = shard_record_key("shard-a", &[9u8; 32]);
        let proof = smt.prove(&absent).await.unwrap();
        assert!(matches!(proof, Proof::NonExistence(_)));
        assert!(verify_proof(&proof, &root));
        assert_eq!(proof, reference(&updates).prove(&absent));
    }

    /// Force many leaves into a *single* `LAZY_DEPTH` canopy so the deep
    /// recompute (ADR-0022) folds a real multi-leaf subtree at `depth >
    /// LAZY_DEPTH`, not just empty siblings. The key is
    /// `shard_prefix(8) ‖ record(24)`, so leaves sharing a shard *and* the
    /// first `CANOPY_RECORD_BYTES` record bytes share the canopy prefix and
    /// branch only below it.
    #[tokio::test]
    async fn deep_recompute_multi_leaf_canopy_matches_reference() {
        let canopy_key = |i: u8| {
            let mut rec = [0u8; 32];
            rec[..CANOPY_RECORD_BYTES].fill(0xAB); // shared → same canopy
            rec[CANOPY_RECORD_BYTES] = i; // differ at depth > LAZY_DEPTH
            rec[CANOPY_RECORD_BYTES + 6] = i.wrapping_mul(31);
            rec
        };
        let mut updates: Vec<LeafUpdate> = (0..12u8)
            .map(|i| upd("canopy-shard", canopy_key(i), i))
            .collect();
        // A second canopy (different leading record bytes) + another shard, so the proof
        // path also crosses persisted shard-prefix siblings, not only this canopy.
        updates.push(upd("canopy-shard", [0x07; 32], 99));
        updates.push(upd("other-shard", [2u8; 32], 0xCD));

        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let root = smt.update_batch(&updates).await.unwrap();
        let reference = reference(&updates);
        assert_eq!(
            root,
            reference.root(),
            "multi-leaf canopy root must match reference"
        );

        // Existence proof for a key deep inside the busy canopy.
        let key = updates[5].key;
        let proof = smt.prove(&key).await.unwrap();
        assert!(matches!(proof, Proof::Existence(_)));
        assert!(verify_proof(&proof, &root));
        assert_eq!(
            proof,
            reference.prove(&key),
            "existence proof must match reference"
        );

        // Non-existence for a key in the same canopy (absent deep bits).
        let absent = shard_record_key("canopy-shard", &canopy_key(200));
        let nproof = smt.prove(&absent).await.unwrap();
        assert!(matches!(nproof, Proof::NonExistence(_)));
        assert!(verify_proof(&nproof, &root));
        assert_eq!(
            nproof,
            reference.prove(&absent),
            "non-existence proof must match reference"
        );
    }

    /// Real record keys of one shard land in singleton canopies (audit
    /// A5-P2-4). With the shard prefix taking 64 of the canopy bits, the old
    /// 72-bit depth left 8 record bits: 20,000 records gave canopies of about
    /// 78 leaves, each folded on every proof and update. The control below
    /// shows that shape is real, so the bound on the current depth means
    /// something.
    #[test]
    fn one_shards_records_get_singleton_canopies() {
        let mut lcg = Lcg(0x5eed_a5f2);
        let keys: Vec<[u8; 32]> = (0..20_000)
            .map(|_| shard_record_key("busy-shard", &lcg.rk()))
            .collect();
        let largest_canopy = |prefix_bytes: usize| {
            let mut sizes: HashMap<&[u8], usize> = HashMap::new();
            for key in &keys {
                *sizes.entry(&key[..prefix_bytes]).or_default() += 1;
            }
            sizes.into_values().max().unwrap()
        };
        assert!(largest_canopy(LAZY_PREFIX_BYTES) <= 2);
        // Control: one record byte (the old 72-bit depth) piles them up.
        assert!(largest_canopy(SHARD_PREFIX_BYTES + 1) > 50);
    }

    /// Drive a single canopy past `CANOPY_RECOMPUTE_CAP` so `build_working_set`
    /// takes the over-cap fallback (read persisted deep nodes instead of folding
    /// the canopy). Proofs must still match the reference exactly — the fallback
    /// is a latency guard, not a behaviour change. Keys here share a fixed canopy
    /// prefix (same shard + leading record bytes), the pathological shape
    /// uniform-hash keys never produce.
    #[tokio::test]
    async fn over_cap_canopy_falls_back_and_matches_reference() {
        // Spread the counter across record bytes that all sit below LAZY_DEPTH,
        // keeping the leading record bytes fixed so every key lands in the one
        // canopy.
        let hot_key = |i: u32| {
            let mut rec = [0u8; 32];
            rec[..CANOPY_RECORD_BYTES].fill(0x5C); // shared → one canopy for all i
            rec[CANOPY_RECORD_BYTES..CANOPY_RECORD_BYTES + 4].copy_from_slice(&i.to_be_bytes());
            rec
        };
        let n = (CANOPY_RECOMPUTE_CAP as u32) + 50; // strictly over the cap
        let mut updates: Vec<LeafUpdate> = (0..n)
            .map(|i| upd("hot-shard", hot_key(i), i as u8))
            .collect();
        // A leaf in a different shard so the proof path also crosses a normal
        // (single-leaf) canopy and persisted shard-prefix siblings.
        updates.push(upd("cool-shard", [0x11; 32], 0x22));

        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let root = smt.update_batch(&updates).await.unwrap();
        let reference = reference(&updates);
        assert_eq!(
            root,
            reference.root(),
            "over-cap canopy root must match reference"
        );

        // Existence proof for a key inside the over-cap canopy → fallback path.
        let key = updates[(n / 2) as usize].key;
        let proof = smt.prove(&key).await.unwrap();
        assert!(matches!(proof, Proof::Existence(_)));
        assert!(verify_proof(&proof, &root));
        assert_eq!(
            proof,
            reference.prove(&key),
            "over-cap existence proof must match reference"
        );

        // Non-existence inside the same over-cap canopy.
        let absent = shard_record_key("hot-shard", &hot_key(n + 12345));
        let nproof = smt.prove(&absent).await.unwrap();
        assert!(matches!(nproof, Proof::NonExistence(_)));
        assert!(verify_proof(&nproof, &root));
        assert_eq!(
            nproof,
            reference.prove(&absent),
            "over-cap non-existence proof must match reference"
        );

        // The cool-shard leaf (a normal canopy) still verifies in the same batch.
        let cool = updates.last().unwrap().key;
        let cproof = smt.prove(&cool).await.unwrap();
        assert!(verify_proof(&cproof, &root));
        assert_eq!(
            cproof,
            reference.prove(&cool),
            "normal-canopy proof must match reference"
        );
    }

    /// Write-path lazy flush (ADR-0022 PR 2/2): for uniform-hash keys every
    /// canopy is a singleton, so the flush filter must persist **no** internal
    /// node deeper than `LAZY_DEPTH` — yet proofs (which recompute the deep
    /// region on read) must still match the reference exactly, and a reopened
    /// handle must rebuild the same root from only the shallow rows.
    #[tokio::test]
    async fn lazy_flush_drops_deep_nodes_but_proofs_still_match() {
        let mut rng = Lcg(0x1A2B_3C4D);
        let updates: Vec<LeafUpdate> = (0..200u32)
            .map(|i| upd(if i % 3 == 0 { "s0" } else { "s1" }, rng.rk(), i as u8))
            .collect();

        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let root = smt.update_batch(&updates).await.unwrap();
        let reference = reference(&updates);
        assert_eq!(root, reference.root(), "root must match reference");

        // The storage win: nothing persisted below LAZY_DEPTH.
        assert_eq!(
            smt.mem_deep_node_count(),
            0,
            "no internal node deeper than LAZY_DEPTH may be persisted for \
             singleton (uniform-hash) canopies"
        );

        // Proofs still verify and match the reference (deep region recomputed).
        for u in &updates {
            let proof = smt.prove(&u.key).await.unwrap();
            assert!(verify_proof(&proof, &root));
            assert_eq!(proof, reference.prove(&u.key), "proof must match reference");
        }

        // A reopened handle (cold cache) rebuilds the same root from the shallow
        // rows alone — the deep region is gone yet the root is unchanged.
        let reopened = PersistentSmt::open(smt.into_backend()).await.unwrap();
        assert_eq!(
            reopened.root().await.unwrap(),
            reference.root(),
            "reopened root must match reference"
        );

        // …but `root()` only probes the stored root row, so on its own it proves
        // persistence, not reconstruction. Prove reconstruction two ways.
        //
        // (a) From a *cold* handle, whose cache holds nothing below CACHE_DEPTH
        //     and whose storage holds nothing below LAZY_DEPTH: every deep
        //     sibling in these proofs had to be refolded from the leaf canopy.
        for u in &updates {
            let proof = reopened.prove(&u.key).await.unwrap();
            assert!(matches!(proof, Proof::Existence(_)));
            assert!(verify_proof(&proof, &reference.root()));
            assert_eq!(
                proof,
                reference.prove(&u.key),
                "cold-handle proof must match reference — deep region refolded from leaves"
            );
        }

        // (b) Independently of the tree's own code path: fold the persisted leaf
        //     table into the crypto crate's tree and confirm it lands on the
        //     same root. A stale or corrupt stored root row cannot pass this.
        let backend = reopened.into_backend();
        assert_eq!(
            root_from_leaves_only(&backend).await,
            reference.root(),
            "persisted leaves alone must reconstruct the stored root"
        );
    }

    /// Over-cap canopies are the one case where the flush MUST keep deep nodes
    /// durable (the read path falls back to reading them). Crossing the cap is a
    /// *flush-time, whole-canopy* event: a canopy under-cap at an earlier flush
    /// that later grows past the cap must have its **entire** deep subtree
    /// materialised, not just the tipping leaf's path — otherwise the fallback
    /// reads empty-subtree hashes (silent wrong proof). Drive that exact two-
    /// flush boundary crossing.
    #[tokio::test]
    async fn lazy_flush_materialises_whole_canopy_on_cap_crossing() {
        let hot_key = |i: u32| {
            let mut rec = [0u8; 32];
            rec[..CANOPY_RECORD_BYTES].fill(0x5C); // shared → one canopy
            rec[CANOPY_RECORD_BYTES..CANOPY_RECORD_BYTES + 4].copy_from_slice(&i.to_be_bytes());
            rec
        };
        let cap = CANOPY_RECOMPUTE_CAP as u32;
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();

        // Flush 1: fill the canopy to exactly the cap (still under-cap → deep
        // nodes dropped).
        let under: Vec<LeafUpdate> = (0..cap).map(|i| upd("hot", hot_key(i), i as u8)).collect();
        smt.update_batch(&under).await.unwrap();
        assert_eq!(
            smt.mem_deep_node_count(),
            0,
            "at exactly the cap the canopy is still under-cap; deep nodes dropped"
        );

        // Flush 2: add leaves that push the canopy strictly over the cap. This
        // crossing must persist the whole canopy's deep subtree.
        let over: Vec<LeafUpdate> = (cap..cap + 25)
            .map(|i| upd("hot", hot_key(i), i as u8))
            .collect();
        let root = smt.update_batch(&over).await.unwrap();

        let mut all = under.clone();
        all.extend(over.clone());
        let reference = reference(&all);
        assert_eq!(
            root,
            reference.root(),
            "post-crossing root must match reference"
        );
        assert!(
            smt.mem_deep_node_count() > 0,
            "crossing the cap must persist the canopy's deep nodes"
        );

        // The fallback now fires on read; proofs for leaves committed in the
        // *first* (pre-crossing) flush must verify — they would read empty
        // hashes if only the tipping leaf's path had been materialised.
        for i in [0u32, 1, cap / 2, cap - 1, cap, cap + 24] {
            let key = shard_record_key("hot", &hot_key(i));
            let proof = smt.prove(&key).await.unwrap();
            assert!(matches!(proof, Proof::Existence(_)));
            assert!(verify_proof(&proof, &root));
            assert_eq!(
                proof,
                reference.prove(&key),
                "proof must match reference for i={i}"
            );
        }

        // Reopened from the persisted rows alone, the over-cap canopy still
        // proves correctly (deep nodes came from storage, not recompute).
        let reopened = PersistentSmt::open(smt.into_backend()).await.unwrap();
        let key = shard_record_key("hot", &hot_key(3));
        let proof = reopened.prove(&key).await.unwrap();
        assert!(verify_proof(&proof, &reference.root()));
        assert_eq!(
            proof,
            reference.prove(&key),
            "reopened over-cap proof must match"
        );

        // The over-cap canopy is the one shape where the stored deep nodes are
        // authoritative rather than recomputable, so an incomplete materialise
        // would leave the root row correct while the leaves no longer fold to
        // it. Rebuild from the leaf table alone to rule that out.
        let backend = reopened.into_backend();
        assert_eq!(
            root_from_leaves_only(&backend).await,
            reference.root(),
            "persisted leaves alone must reconstruct the stored root across the crossing"
        );
    }

    #[tokio::test]
    async fn shard_subtree_root_matches_reference() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let updates = vec![
            upd("shard-a", [1u8; 32], 0xAA),
            upd("shard-b", [2u8; 32], 0xBB),
        ];
        smt.update_batch(&updates).await.unwrap();
        let reference_tree = reference(&updates);
        for shard in ["shard-a", "shard-b", "empty-shard"] {
            assert_eq!(
                smt.shard_subtree_root(shard).await.unwrap(),
                reference_tree.shard_subtree_root(shard),
                "shard subtree root mismatch for {shard}"
            );
        }
    }

    #[tokio::test]
    async fn regular_update_rejects_conflicting_record() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let k = shard_record_key("s", &[7u8; 32]);
        smt.update_batch(&[upd("s", [7u8; 32], 0x11)])
            .await
            .unwrap();
        let root = smt.root().await.unwrap();
        let error = smt
            .update_batch(&[upd("s", [7u8; 32], 0x22)])
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<WriteOnceViolation>().is_some());
        assert_eq!(smt.root().await.unwrap(), root);
        assert_eq!(smt.get(&k).await.unwrap(), Some([0x11u8; 32]));
    }

    #[tokio::test]
    async fn write_once_rejects_conflicting_value() {
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let k = shard_record_key("s", &[7u8; 32]);

        // First write-once commit succeeds.
        smt.update_batch_write_once(&[upd("s", [7u8; 32], 0x11)])
            .await
            .unwrap();
        let root_after_first = smt.root().await.unwrap();

        // An identical re-commit is a harmless no-op and still succeeds.
        smt.update_batch_write_once(&[upd("s", [7u8; 32], 0x11)])
            .await
            .unwrap();
        assert_eq!(smt.root().await.unwrap(), root_after_first);

        // A different value at the same key is rejected, and nothing is
        // persisted — the original leaf and root are untouched.
        let err = smt
            .update_batch_write_once(&[upd("s", [7u8; 32], 0x22)])
            .await
            .unwrap_err();
        // The error MUST be the typed `WriteOnceViolation` so callers can
        // classify a genuine client conflict by downcast (ADR-0031 §2) rather
        // than string-matching the message — and it must name the offending key.
        let violation = err
            .downcast_ref::<WriteOnceViolation>()
            .expect("expected a typed WriteOnceViolation");
        assert_eq!(violation.key, k, "violation must carry the conflicting key");
        assert_eq!(smt.get(&k).await.unwrap(), Some([0x11u8; 32]));
        assert_eq!(smt.root().await.unwrap(), root_after_first);

        // Provenance is part of the immutable record and leaf hash too.
        let mut provenance_conflict = upd("s", [7u8; 32], 0x11);
        provenance_conflict.parser_id = "different-parser".into();
        let err = smt.update_batch(&[provenance_conflict]).await.unwrap_err();
        assert!(err.downcast_ref::<WriteOnceViolation>().is_some());
        assert_eq!(smt.get(&k).await.unwrap(), Some([0x11u8; 32]));
        assert_eq!(smt.root().await.unwrap(), root_after_first);
    }

    /// `prove_batch` cost is linear in the key count — 8 KiB of siblings per
    /// proof, and one canopy range-scan per distinct key prefix — so the key
    /// count is capped. Pin the boundary exactly, and pin that the refusal
    /// happens *before* any I/O rather than truncating the result.
    #[tokio::test]
    async fn prove_batch_rejects_more_than_the_key_cap() {
        let mut rng = Lcg(0x9E37_79B9);
        let updates: Vec<LeafUpdate> = (0..4u32).map(|i| upd("s0", rng.rk(), i as u8)).collect();
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let root = smt.update_batch(&updates).await.unwrap();

        // Build a key list by repeating live keys — content is irrelevant here,
        // only the length is, and reusing live keys keeps the under-cap call
        // doing real proof work rather than all-absent lookups.
        let key_at = |i: usize| updates[i % updates.len()].key;

        // Exactly at the cap: accepted, and every proof is real.
        let at_cap: Vec<[u8; 32]> = (0..MAX_PROOF_BATCH_KEYS).map(key_at).collect();
        let proofs = smt.prove_batch(&at_cap).await.unwrap();
        assert_eq!(
            proofs.len(),
            MAX_PROOF_BATCH_KEYS,
            "one proof per key, positionally aligned"
        );
        assert!(proofs.iter().all(|p| verify_proof(p, &root)));

        // One over: refused, with the typed error carrying both counts.
        let over_cap: Vec<[u8; 32]> = (0..MAX_PROOF_BATCH_KEYS + 1).map(key_at).collect();
        let err = smt.prove_batch(&over_cap).await.unwrap_err();
        let too_large = err
            .downcast_ref::<ProofBatchTooLarge>()
            .expect("expected a typed ProofBatchTooLarge, not a generic error");
        assert_eq!(too_large.requested, MAX_PROOF_BATCH_KEYS + 1);
        assert_eq!(too_large.max, MAX_PROOF_BATCH_KEYS);

        // Refusal, not truncation — a short list would be indistinguishable
        // from keys that legitimately produced no proof.
        assert!(smt.prove_batch(&over_cap).await.is_err());

        // The cap is only a guard if it fires *before* the work it is guarding
        // against. Asserting the error type alone would still pass if the check
        // moved after `begin_read`, so count storage entry points and require
        // the rejected request to have touched none. Uses a handle whose cache
        // is already primed, so a legitimate call would have to reach storage.
        let counting = CountingBackend::default();
        let mut counted = PersistentSmt::open(counting.clone()).await.unwrap();
        counted.update_batch(&updates).await.unwrap();
        let baseline = counting.touches();
        assert!(baseline > 0, "the counter must actually observe storage");

        let err = counted.prove_batch(&over_cap).await.unwrap_err();
        assert!(err.downcast_ref::<ProofBatchTooLarge>().is_some());
        assert_eq!(
            counting.touches(),
            baseline,
            "an oversized request must be refused before any snapshot or query — \
             the validation has moved after the first storage touch"
        );

        // Sanity: an accepted request on the same handle *does* touch storage,
        // so the assertion above is measuring something real.
        counted.prove(&updates[0].key).await.unwrap();
        assert!(counting.touches() > baseline);

        // The cap must not touch the single-key path that every caller uses.
        let single = smt.prove(&updates[0].key).await.unwrap();
        assert!(matches!(single, Proof::Existence(_)));
        assert!(verify_proof(&single, &root));

        // Empty stays a no-op rather than an error.
        assert!(smt.prove_batch(&[]).await.unwrap().is_empty());
    }

    /// A batch carrying two *different* records for one key has no single
    /// insert-only outcome, so it must be rejected outright — not silently
    /// collapsed to whichever record came last.
    ///
    /// The regression this pins: with last-wins dedup, `[A=1, A=2]` succeeded
    /// (committing `A=2`) on a fresh key but failed once `A=1` was already
    /// durable, so an identical request's outcome depended on commit history.
    /// The discarded record also never reached the storage boundary's own guard,
    /// which does check for in-batch conflicts — dedup had already dropped it.
    #[tokio::test]
    async fn conflicting_duplicate_keys_within_one_batch_are_rejected() {
        let k = shard_record_key("s", &[7u8; 32]);

        // Fresh key: the conflict is entirely inside the batch, with nothing
        // committed for it — the case last-wins dedup used to let through.
        let mut smt = PersistentSmt::open(MemBackend::new()).await.unwrap();
        let empty_root = smt.root().await.unwrap();
        let err = smt
            .update_batch(&[upd("s", [7u8; 32], 0x11), upd("s", [7u8; 32], 0x22)])
            .await
            .unwrap_err();
        let violation = err
            .downcast_ref::<WriteOnceViolation>()
            .expect("expected a typed WriteOnceViolation");
        assert_eq!(violation.key, k, "violation must carry the conflicting key");
        assert_eq!(
            violation.scope,
            ConflictScope::Batch,
            "the conflict is between two records in the batch, not with committed state"
        );

        // Nothing was persisted: not the rejected record, and not the *earlier*
        // record that preceded it in the same batch.
        assert_eq!(smt.get(&k).await.unwrap(), None);
        assert_eq!(smt.root().await.unwrap(), empty_root);

        // Provenance is part of the record, so it conflicts the same way even
        // when the value hash agrees.
        let mut divergent_provenance = upd("s", [7u8; 32], 0x11);
        divergent_provenance.model_hash = "blake3:other".into();
        let err = smt
            .update_batch(&[upd("s", [7u8; 32], 0x11), divergent_provenance])
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<WriteOnceViolation>()
                .expect("typed violation")
                .scope,
            ConflictScope::Batch,
        );
        assert_eq!(smt.get(&k).await.unwrap(), None);

        // An *identical* repeat inside one batch stays a harmless no-op, and the
        // batch's other leaves still commit.
        let root = smt
            .update_batch(&[
                upd("s", [7u8; 32], 0x11),
                upd("s", [7u8; 32], 0x11),
                upd("s", [8u8; 32], 0x33),
            ])
            .await
            .unwrap();
        assert_eq!(smt.get(&k).await.unwrap(), Some([0x11u8; 32]));
        assert_eq!(
            root,
            reference(&[upd("s", [7u8; 32], 0x11), upd("s", [8u8; 32], 0x33)]).root(),
            "an identical in-batch repeat must not perturb the root"
        );

        // The rejection is independent of commit history: the same batch that
        // failed against an empty tree fails identically now that `A=0x11` is
        // durable, and still leaves the committed record untouched.
        let err = smt
            .update_batch(&[upd("s", [7u8; 32], 0x11), upd("s", [7u8; 32], 0x22)])
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<WriteOnceViolation>()
                .expect("typed violation")
                .scope,
            ConflictScope::Batch,
        );
        assert_eq!(smt.get(&k).await.unwrap(), Some([0x11u8; 32]));
        assert_eq!(smt.root().await.unwrap(), root);
    }

    // ── H-4: concurrent-writer regression ──────────────────────────────────
    //
    // Drives two `update_batch` calls in parallel against a *shared*
    // backend (mirroring the federation gossip + ingest race). With the
    // H-4/ADR-0039 fix in place, the backend transaction serialises them
    // and the final root equals the reference tree built from the
    // union of both update sets. Without the fix, one writer's leaves
    // are silently dropped from the root and the assertion fires.
    //
    // We construct one `PersistentSmt` per task but share the SAME
    // `Arc<MemBackend>` between them — same model as two desktop
    // processes pointing at the same Postgres.
    #[tokio::test]
    async fn concurrent_update_batches_dont_lose_leaves() {
        use std::sync::Arc;

        let shared = Arc::new(MemBackend::new());

        // Two writers, disjoint shards so the leaf sets don't conflict —
        // the race is purely on the internal-node merge at the top.
        let mut writer_a = PersistentSmt::open(shared.clone()).await.unwrap();
        let mut writer_b = PersistentSmt::open(shared.clone()).await.unwrap();

        let mut rng_a = Lcg(0xA1_A1A1A1);
        let mut rng_b = Lcg(0xB2_B2B2B2);
        let updates_a: Vec<LeafUpdate> =
            (0..40).map(|i| upd("alpha", rng_a.rk(), i as u8)).collect();
        let updates_b: Vec<LeafUpdate> =
            (0..40).map(|i| upd("beta", rng_b.rk(), i as u8)).collect();

        // Fire concurrently. The H-4 lock should fully serialise these,
        // so one observes the other's committed leaves on the second
        // pass.
        let ua = updates_a.clone();
        let ub = updates_b.clone();
        let (ra, rb) = tokio::join!(
            async move { writer_a.update_batch(&ua).await },
            async move { writer_b.update_batch(&ub).await },
        );
        ra.expect("writer A update_batch");
        rb.expect("writer B update_batch");

        // Reopen against the shared backend so we read the post-merge
        // root from durable state, not from either writer's hot cache.
        let final_smt = PersistentSmt::open(shared.clone())
            .await
            .expect("reopen final view");
        let final_root = final_smt.root().await.expect("final root");

        // The reference root is computed by applying BOTH batches to a
        // fresh in-memory tree, in either order — last-wins on a key is
        // irrelevant here because the two batches touch disjoint keys.
        let mut all = updates_a.clone();
        all.extend(updates_b.clone());
        let reference_root = reference(&all).root();

        assert_eq!(
            final_root, reference_root,
            "audit H-4: concurrent update_batch calls lost some leaves — \
             the backend writer lock is not serialising correctly"
        );

        // Every leaf from BOTH writers must be readable from the shared
        // backend. If H-4 regressed, the second writer's `put_nodes`
        // would silently strand the first writer's leaves under stale
        // internal paths and they wouldn't reconstruct under the root.
        for u in &all {
            let got = final_smt.get(&u.key).await.expect("get");
            assert_eq!(
                got,
                Some(u.value_hash),
                "leaf {:?} missing after concurrent update_batch — H-4 regression",
                u.key
            );
        }
    }
}
