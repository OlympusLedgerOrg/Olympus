// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Consistency Phase 3 PR-2: proof generation + serving (serving only —
//! acceptance does not yet require proofs; that is PR-3).
//!
//! One generation path and one budget behind two doors:
//! `POST /federation/consistency-proof` and the monitor
//! `GET /monitor/checkpoints/latest?anchor_size=…` parameter. Plan §5.3:
//! one budget, two doors, or the cheaper door becomes the attack.
//!
//! Generation reads the persisted frontier of the prior checkpoint
//! (decision D2, PR-1) plus the suffix leaves `[prior_size, size)` as an
//! indexed range scan, then self-verifies the assembled proof against
//! both checkpoint roots before serving or caching it. A proof that does
//! not fold is an error, never a served artifact.
//!
//! Serving scope in PR-2 is this node's **own** checkpoints only: peer
//! frontiers are stored only when a peer checkpoint is anchored-accepted
//! (PR-3 promotion), so there is nothing sound to serve for a peer size
//! yet. `size` must be a stored own-checkpoint size for the shard and
//! `prior_size` must be anchor-plausible — `0` (genesis) or a stored
//! own-checkpoint size (§10 decision: checkpoint-sizes-only serving).
//! Arbitrary sizes are refused, so this is not a general tree oracle.
//!
//! The wire envelope is `{prior_size, nodes, digest}` with `prior_root`
//! deliberately absent (plan §1): the verifier supplies its own pinned
//! anchor root, and the digest — recomputed by the verifier, never
//! trusted as supplied — binds shard, sizes, both roots and nodes. The
//! format is not frozen until PR-7 (decision D1).
//!
//! Limits (Slice 10): a separate per-origin rate bucket layered under
//! the shared 60/min ceiling (proof fetch gets its own allowance within
//! it, like the persistence-challenge budget), a
//! generation semaphore (2 concurrent, queue with timeout → 503), and a
//! size-bounded cache keyed by `(shard, prior_size, size, root)` —
//! proofs are immutable once both checkpoints exist. Cache hits still
//! charge the rate bucket; they skip only generation.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use olympus_crypto::snapshot_tree::{
    consistency_digest, empty_hashes, frontier_cover, verify_consistency, Hash32,
    SNAPSHOT_CAPACITY, SNAPSHOT_DEPTH,
};
use serde::Serialize;
use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::anchor_store::decode_frontier;
use super::own_checkpoint::{ShardLeaf, FORMAT_VERSION};
use super::CHECKPOINT_SCOPE_SHARD;
use crate::api::ingest::sanitize_shard;
use crate::state::RateLimitOrigin;
use crate::zk::snapshot::{record_leaf, SNAPSHOT_SUITE_BLAKE3};

/// Route body cap for `POST /federation/consistency-proof`: the request
/// is three small fields, so 4 KiB is generous headroom (plan §5.3).
pub const MAX_CONSISTENCY_PROOF_REQUEST_BYTES: usize = 4 * 1024;

/// Concurrent proof generations. Suffix hashing is CPU work on
/// `spawn_blocking`; two at a time bounds it without serialising gossip.
const MAX_CONCURRENT_GENERATIONS: usize = 2;
/// How long a generation request queues for a permit before 503.
const GENERATION_QUEUE_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-origin proof-serving allowance, separate from the shared bucket.
const PROOF_REQUESTS_PER_MINUTE: u32 = 20;
/// Cache bound. Entries are ≤64 hashes plus hex; 256 is ample for the
/// gossip pattern (many peers, same anchor sizes).
const MAX_CACHED_PROOFS: usize = 256;

/// The served envelope. `prior_root` is absent by design (plan §1).
#[derive(Debug, Clone, Serialize)]
pub struct ConsistencyEnvelope {
    pub prior_size: u64,
    /// Ordered proof nodes, 64-char lowercase hex each: frontier cover
    /// of `[0, prior_size)` then suffix cover of `[prior_size, size)`.
    pub nodes: Vec<String>,
    /// `OLY:SNAP:CONSISTENCY:V1` envelope digest, hex. Binds; does not
    /// authenticate — verifiers recompute it from their own anchor.
    pub digest: String,
}

/// Why a proof request was refused. Each variant maps to one status at
/// both doors; messages do not leak which checkpoint sizes exist beyond
/// what the monitor list already publishes.
#[derive(Debug)]
pub enum ProofServingError {
    /// Malformed request (bad shard, sizes out of order or capacity).
    Invalid(String),
    /// No servable proof for these sizes (unknown checkpoint size, or
    /// prior size is not anchor-plausible).
    NotAvailable,
    /// Per-origin rate bucket exhausted.
    RateLimited,
    /// Generation semaphore queue timed out.
    Busy,
    /// Stored data does not fold, or a database failure. Fail closed:
    /// no proof is served.
    Internal(String),
}

impl ProofServingError {
    /// HTTP status at both serving doors.
    pub fn status_code(&self) -> axum::http::StatusCode {
        match self {
            Self::Invalid(_) => axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            Self::NotAvailable => axum::http::StatusCode::NOT_FOUND,
            Self::RateLimited => axum::http::StatusCode::TOO_MANY_REQUESTS,
            Self::Busy => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl std::fmt::Display for ProofServingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "{m}"),
            Self::NotAvailable => {
                write!(f, "no consistency proof available for the requested sizes")
            }
            Self::RateLimited => write!(f, "consistency proof rate limit exceeded"),
            Self::Busy => write!(f, "consistency proof generation busy; retry"),
            Self::Internal(m) => write!(f, "{m}"),
        }
    }
}

type CacheKey = (String, u64, u64, String);

struct Budget {
    generations: Arc<Semaphore>,
    limiter: DefaultKeyedRateLimiter<RateLimitOrigin>,
    cache: Mutex<HashMap<CacheKey, ConsistencyEnvelope>>,
}

fn budget() -> &'static Budget {
    static BUDGET: OnceLock<Budget> = OnceLock::new();
    BUDGET.get_or_init(|| Budget {
        generations: Arc::new(Semaphore::new(MAX_CONCURRENT_GENERATIONS)),
        limiter: RateLimiter::keyed(Quota::per_minute(
            NonZeroU32::new(PROOF_REQUESTS_PER_MINUTE).expect("nonzero"),
        )),
        cache: Mutex::new(HashMap::new()),
    })
}

fn parse_root(hex_root: &str, what: &str) -> Result<Hash32, ProofServingError> {
    let bytes = hex::decode(hex_root)
        .map_err(|e| ProofServingError::Internal(format!("stored {what} root: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| ProofServingError::Internal(format!("stored {what} root is not 32 bytes")))
}

/// Suffix cover of `[prior_size, size)` from exactly the leaves in that
/// range, as aligned-subtree hashes in cover order. Each aligned block
/// of `2^h` leaves hashes to the single frontier node of that block, so
/// this reuses the Phase 2 `frontier_cover` primitive instead of
/// re-deriving subtree hashing here; equivalence with
/// `consistency_nodes` over the full leaf list is unit-tested below.
fn suffix_cover(
    suffix_leaves: &[Hash32],
    prior_size: u64,
    size: u64,
) -> Result<Vec<Hash32>, ProofServingError> {
    if suffix_leaves.len() as u64 != size - prior_size {
        return Err(ProofServingError::Internal(format!(
            "suffix generation got {} leaves for [{prior_size}, {size})",
            suffix_leaves.len()
        )));
    }
    let mut nodes = Vec::new();
    let mut start = prior_size;
    while start < size {
        // Largest aligned block at `start` that fits before `size`.
        let remaining = size - start;
        let align = if start == 0 {
            SNAPSHOT_CAPACITY
        } else {
            start & start.wrapping_neg()
        };
        // Largest power of two <= remaining; alignment may shrink it.
        let fits = 1u64 << (63 - remaining.leading_zeros());
        let block = align.min(fits);
        let offset = (start - prior_size) as usize;
        let cover = frontier_cover(&suffix_leaves[offset..offset + block as usize])
            .map_err(|e| ProofServingError::Internal(format!("suffix cover: {e}")))?;
        if cover.len() != 1 {
            return Err(ProofServingError::Internal(format!(
                "aligned block [{start}, {}) produced {} frontier nodes, expected 1",
                start + block,
                cover.len()
            )));
        }
        nodes.push(cover[0]);
        start += block;
    }
    Ok(nodes)
}

/// Assemble and self-verify a proof from a persisted frontier and the
/// suffix leaves. Pure: the DB reads happen in [`serve_consistency_proof`].
fn assemble_proof(
    shard_id: &str,
    prior_size: u64,
    prior_root: &Hash32,
    frontier: &[Hash32],
    suffix_leaves: &[Hash32],
    size: u64,
    root: &Hash32,
) -> Result<ConsistencyEnvelope, ProofServingError> {
    let nodes: Vec<Hash32> = if prior_size == size {
        if prior_root != root {
            return Err(ProofServingError::Internal(
                "equal-size checkpoints disagree on root; refusing to serve".to_owned(),
            ));
        }
        Vec::new()
    } else if prior_size == 0 {
        // Proof 0 -> n is frontier(n), persisted with checkpoint n; the
        // caller passes it as `frontier` and no suffix leaves.
        frontier.to_vec()
    } else {
        let mut nodes = frontier.to_vec();
        nodes.extend(suffix_cover(suffix_leaves, prior_size, size)?);
        nodes
    };
    let digest = consistency_digest(shard_id, prior_size, prior_root, size, root, &nodes);
    verify_consistency(
        shard_id, prior_size, prior_root, size, root, &nodes, &digest,
    )
    .map_err(|e| {
        ProofServingError::Internal(format!(
            "generated consistency proof does not fold ({e}); refusing to serve"
        ))
    })?;
    Ok(ConsistencyEnvelope {
        prior_size,
        nodes: nodes.iter().map(hex::encode).collect(),
        digest: hex::encode(digest),
    })
}

#[derive(sqlx::FromRow)]
struct CheckpointAtSize {
    id: Uuid,
    ledger_root: String,
}

/// The own checkpoint at exactly `size` for `shard_id`, if one is
/// stored. Distinct roots at one size are own-checkpoint equivocation:
/// fail closed rather than pick one to serve proofs from.
async fn own_checkpoint_at_size(
    pool: &PgPool,
    shard_id: &str,
    size: u64,
) -> Result<Option<CheckpointAtSize>, ProofServingError> {
    let rows: Vec<CheckpointAtSize> = sqlx::query_as(
        "SELECT id, ledger_root FROM own_checkpoints \
          WHERE format_version = $1 AND checkpoint_scope = $2 \
            AND shard_id = $3 AND tree_size = $4 \
          ORDER BY checkpoint_timestamp DESC, id DESC",
    )
    .bind(FORMAT_VERSION)
    .bind(CHECKPOINT_SCOPE_SHARD)
    .bind(shard_id)
    .bind(size as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| ProofServingError::Internal(format!("query own checkpoint at size: {e}")))?;
    let mut roots = rows.iter().map(|r| &r.ledger_root);
    if let Some(first) = roots.next() {
        if roots.any(|r| r != first) {
            return Err(ProofServingError::Internal(format!(
                "multiple own checkpoint roots at shard {shard_id} size {size}; \
                 refusing to serve proofs from an equivocated size"
            )));
        }
    }
    Ok(rows.into_iter().next())
}

async fn stored_frontier(
    pool: &PgPool,
    checkpoint_id: Uuid,
    shard_id: &str,
    size: u64,
) -> Result<Vec<Hash32>, ProofServingError> {
    let row: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT frontier FROM checkpoint_frontiers \
          WHERE checkpoint_kind = 'own' AND checkpoint_id = $1 \
            AND shard_id = $2 AND tree_size = $3",
    )
    .bind(checkpoint_id)
    .bind(shard_id)
    .bind(size as i64)
    .fetch_optional(pool)
    .await
    .map_err(|e| ProofServingError::Internal(format!("query checkpoint frontier: {e}")))?;
    let (bytes,) = row.ok_or_else(|| {
        ProofServingError::Internal(format!(
            "no persisted frontier for own checkpoint at shard {shard_id} size {size}; \
             backfill has not covered it"
        ))
    })?;
    decode_frontier(&bytes).map_err(ProofServingError::Internal)
}

/// Rows `[prior_size, size)` in snapshot order, as an indexed range
/// scan. The predicate matches `load_shard_leaves` (the ingest index
/// assignment predicate); contiguity and suite are checked per row by
/// [`suffix_leaf_hashes`], off the async runtime.
async fn load_suffix_rows(
    pool: &PgPool,
    shard_id: &str,
    prior_size: u64,
    size: u64,
) -> Result<Vec<ShardLeaf>, ProofServingError> {
    let rows: Vec<ShardLeaf> = sqlx::query_as(
        "SELECT snapshot_index, snapshot_suite, content_hash, original_root, \
                record_type, record_id, version \
           FROM ingest_records \
          WHERE shard_id = $1 \
            AND snapshot_committed = TRUE \
            AND snapshot_index >= $2 AND snapshot_index < $3 \
            AND original_root IS NOT NULL \
          ORDER BY snapshot_index ASC",
    )
    .bind(shard_id)
    .bind(prior_size as i64)
    .bind(size as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| ProofServingError::Internal(format!("load suffix leaves: {e}")))?;
    if rows.len() as u64 != size - prior_size {
        return Err(ProofServingError::Internal(format!(
            "suffix [{prior_size}, {size}) of shard {shard_id} has {} committed leaves",
            rows.len()
        )));
    }
    Ok(rows)
}

/// Validate suffix rows (contiguous indices from `prior_size`, BLAKE3
/// suite) and convert each to its snapshot leaf. CPU work over every
/// suffix row (bounded by the shard's ingested records, at most
/// `SNAPSHOT_CAPACITY` = 2^32), so the caller runs it inside the blocking
/// proof task.
fn suffix_leaf_hashes(
    rows: &[ShardLeaf],
    prior_size: u64,
) -> Result<Vec<Hash32>, ProofServingError> {
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            let expected = prior_size as i64 + i as i64;
            if row.snapshot_index != expected {
                return Err(ProofServingError::Internal(format!(
                    "snapshot indices are not contiguous at {expected} (stored {})",
                    row.snapshot_index
                )));
            }
            if row.snapshot_suite != Some(SNAPSHOT_SUITE_BLAKE3) {
                return Err(ProofServingError::Internal(format!(
                    "record at snapshot index {expected} belongs to the retired \
                     Poseidon snapshot tree"
                )));
            }
            record_leaf(&row.content_hash, &row.original_root)
                .map_err(|e| ProofServingError::Internal(e.to_string()))
        })
        .collect()
}

/// The root a bundle export carries as `anchor_root` for `anchor_size`:
/// the empty-tree root for genesis, else the own checkpoint root at that
/// size (`None` when no own checkpoint exists there — the size is not
/// anchor-plausible). Unlike the wire envelope, a bundle carries the
/// anchor root as evidence; verifiers compare it against their own pin
/// and never trust it (Phase 3 PR-5).
pub async fn bundle_anchor_root(
    pool: &PgPool,
    shard_id: &str,
    anchor_size: u64,
) -> Result<Option<String>, ProofServingError> {
    if anchor_size == 0 {
        return Ok(Some(hex::encode(empty_hashes()[SNAPSHOT_DEPTH])));
    }
    Ok(own_checkpoint_at_size(pool, shard_id, anchor_size)
        .await?
        .map(|c| c.ledger_root))
}

/// Serve the consistency proof `prior_size -> size` for `shard_id` from
/// this node's own checkpoints, charging the shared proof budget.
/// `origin` separates the local and Tor buckets (Slice 7 pattern): the
/// local door is charged explicitly too, so the extractor-less local
/// rate-limit bypass (Slice 10 M7) does not apply here.
pub async fn serve_consistency_proof(
    pool: &PgPool,
    origin: RateLimitOrigin,
    shard_id: &str,
    prior_size: u64,
    size: u64,
) -> Result<ConsistencyEnvelope, ProofServingError> {
    if !sanitize_shard(shard_id) {
        return Err(ProofServingError::Invalid(
            "shard_id must be 1-128 chars of [A-Za-z0-9:._-]".to_owned(),
        ));
    }
    if size > SNAPSHOT_CAPACITY || prior_size > size {
        return Err(ProofServingError::Invalid(format!(
            "sizes must satisfy 0 <= prior_size <= size <= {SNAPSHOT_CAPACITY}"
        )));
    }
    let budget = budget();
    budget
        .limiter
        .check_key(&origin)
        .map_err(|_| ProofServingError::RateLimited)?;

    // `size` must be a checkpoint this node signed; anything else would
    // make this a general tree oracle.
    let target = own_checkpoint_at_size(pool, shard_id, size)
        .await?
        .ok_or(ProofServingError::NotAvailable)?;
    let root = parse_root(&target.ledger_root, "checkpoint")?;

    let cache_key: CacheKey = (
        shard_id.to_owned(),
        prior_size,
        size,
        target.ledger_root.clone(),
    );
    if let Some(cached) = budget
        .cache
        .lock()
        .expect("proof cache mutex poisoned")
        .get(&cache_key)
    {
        return Ok(cached.clone());
    }

    // Resolve the prior checkpoint (anchor-plausibility) before taking a
    // generation permit: a refused size must not queue behind real work.
    let (prior_root, frontier_checkpoint) = if prior_size == 0 {
        (empty_hashes()[SNAPSHOT_DEPTH], Some(target.id))
    } else if prior_size == size {
        (root, None)
    } else {
        let prior = own_checkpoint_at_size(pool, shard_id, prior_size)
            .await?
            .ok_or(ProofServingError::NotAvailable)?;
        (
            parse_root(&prior.ledger_root, "prior checkpoint")?,
            Some(prior.id),
        )
    };

    let permit = tokio::time::timeout(
        GENERATION_QUEUE_TIMEOUT,
        budget.generations.clone().acquire_owned(),
    )
    .await
    .map_err(|_| ProofServingError::Busy)?
    .map_err(|_| ProofServingError::Internal("generation semaphore closed".to_owned()))?;

    let frontier = match frontier_checkpoint {
        Some(id) => {
            // Genesis proof serves frontier(size); otherwise frontier(prior).
            let frontier_size = if prior_size == 0 { size } else { prior_size };
            stored_frontier(pool, id, shard_id, frontier_size).await?
        }
        None => Vec::new(),
    };
    let suffix_rows = if prior_size == 0 || prior_size == size {
        Vec::new()
    } else {
        load_suffix_rows(pool, shard_id, prior_size, size).await?
    };

    let shard_owned = shard_id.to_owned();
    // Permit moves into the blocking worker: a cancelled request must
    // not release it while suffix hashing continues.
    let envelope = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let suffix_leaves = suffix_leaf_hashes(&suffix_rows, prior_size)?;
        assemble_proof(
            &shard_owned,
            prior_size,
            &prior_root,
            &frontier,
            &suffix_leaves,
            size,
            &root,
        )
    })
    .await
    .map_err(|e| ProofServingError::Internal(format!("proof generation task: {e}")))??;

    let mut cache = budget.cache.lock().expect("proof cache mutex poisoned");
    if cache.len() >= MAX_CACHED_PROOFS {
        // Bounded and immutable: wholesale clear beats LRU bookkeeping
        // for a cache whose working set is anchor sizes.
        cache.clear();
    }
    cache.insert(cache_key, envelope.clone());
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use olympus_crypto::snapshot_tree::{compute_root, consistency_nodes};

    fn compute_root_unwrap(leaves: &[Hash32]) -> Hash32 {
        compute_root(leaves).unwrap()
    }

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|i| *blake3::hash(format!("leaf-{i}").as_bytes()).as_bytes())
            .collect()
    }

    /// Suffix decomposition + persisted-frontier assembly must produce
    /// exactly the Phase 2 producer's nodes for every small pair — this
    /// is the equivalence the serving path rests on.
    #[test]
    fn assembly_matches_phase2_producer_exhaustively() {
        for n in 0..=64usize {
            let all = leaves(n);
            let root = compute_root_unwrap(&all);
            for m in 0..=n {
                let prior_root = compute_root_unwrap(&all[..m]);
                let frontier = if m == 0 {
                    frontier_cover(&all).unwrap()
                } else {
                    frontier_cover(&all[..m]).unwrap()
                };
                let suffix = if m == 0 || m == n {
                    Vec::new()
                } else {
                    all[m..].to_vec()
                };
                let env = assemble_proof(
                    "shard-a",
                    m as u64,
                    &prior_root,
                    &frontier,
                    &suffix,
                    n as u64,
                    &root,
                )
                .unwrap_or_else(|e| panic!("m={m} n={n}: {e}"));
                let expected: Vec<String> = consistency_nodes(&all, m as u64)
                    .unwrap()
                    .iter()
                    .map(hex::encode)
                    .collect();
                assert_eq!(env.nodes, expected, "m={m} n={n}");
                assert_eq!(env.prior_size, m as u64);
            }
        }
    }

    #[test]
    fn assembly_refuses_tampered_frontier_and_wrong_suffix() {
        let all = leaves(16);
        let root = compute_root_unwrap(&all);
        let prior_root = compute_root_unwrap(&all[..8]);
        let mut frontier = frontier_cover(&all[..8]).unwrap();
        frontier[0][0] ^= 1;
        assert!(matches!(
            assemble_proof("s", 8, &prior_root, &frontier, &all[8..], 16, &root),
            Err(ProofServingError::Internal(_))
        ));
        let frontier = frontier_cover(&all[..8]).unwrap();
        assert!(matches!(
            assemble_proof("s", 8, &prior_root, &frontier, &all[8..12], 16, &root),
            Err(ProofServingError::Internal(_))
        ));
        // Equal size, different roots: refuse, never serve empty proof.
        assert!(matches!(
            assemble_proof("s", 16, &prior_root, &[], &[], 16, &root),
            Err(ProofServingError::Internal(_))
        ));
    }

    #[test]
    fn suffix_cover_rejects_wrong_leaf_count() {
        // Rejected for the leaf count, not some other internal failure.
        assert!(matches!(
            suffix_cover(&leaves(3), 4, 8),
            Err(ProofServingError::Internal(m)) if m.contains("got 3 leaves for [4, 8)")
        ));
        assert_eq!(suffix_cover(&[], 8, 8).unwrap().len(), 0);
    }
}
