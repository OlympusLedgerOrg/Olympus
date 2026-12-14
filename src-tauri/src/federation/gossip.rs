//! Background gossip loop — periodically exchange checkpoints with trusted peers.
//!
//! Outbound requests are routed through this node's embedded Tor client
//! (see [`super::tor`]). A plain `reqwest`/`hyper` client cannot resolve a
//! `.onion` host — the [`TorHttpClient`] connects via `arti` instead, so the
//! URI authority (`<peer>.onion`) drives Tor routing.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request};
use sqlx::PgPool;

use super::checkpoint::{self, PeerCheckpoint};
use super::peer::{self, PeerNode};
use super::tor::{TorHandle, TorHttpClient};
use super::FederationConfig;

/// Per-request wall-clock budget for an outbound gossip call. Tor adds
/// several round-trips of latency, so this is deliberately generous.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on a peer's checkpoint body, inbound push and outbound
/// pull alike. A wire-v7 `PeerCheckpoint` without a witness envelope is
/// about 62 KB of JSON; a full 16-approval quorum adds ~955 KB, so the
/// cap is 1.25 MiB on exactly the routes that carry a full quorum
/// (push and pull-latest). Other federation caps are unchanged. Cap
/// the read so a hostile peer can't stream an unbounded body into
/// our heap.
pub(crate) const MAX_CHECKPOINT_BYTES: usize = 5 * 1024 * 1024 / 4;

/// `Host` header sent on every outbound gossip request.
///
/// The peer is reached through its Tor hidden service, which proxies the
/// accepted stream to a loopback port guarded by `server::validate_loopback_host`.
/// That guard rejects any `Host` that isn't loopback, so federation requests
/// must present a loopback `Host` even though the URI authority is the peer's
/// `.onion` (the authority drives Tor routing; the header satisfies the guard).
const LOOPBACK_HOST: &str = "127.0.0.1";

/// Bounds on one gossip round's fan-out (Phase 3 PR-4 rate limits; the
/// serving side already has its own bucket/semaphore from PR-2).
/// Sequential requests, each under [`REQUEST_TIMEOUT`], plus these caps
/// keep a many-shard / many-quarantine round finite.
const MAX_OWN_SHARDS_PER_ROUND: i64 = 16;
const MAX_KNOWN_SHARDS_PER_PEER: i64 = 16;
const MAX_PENDING_ROWS_PER_ROUND: i64 = 64;
const MAX_PROOF_FETCHES_PER_ROUND: usize = 16;
const MAX_PROOF_FETCHES_PER_PEER: usize = 4;

/// Retry backoff for one `(signer, shard)` quarantine group. In-memory
/// only: a restart retries promptly once, which is bounded by the
/// per-round fetch caps; the quarantined row itself is durable and
/// never expires into acceptance.
#[derive(Debug, Clone, Copy)]
struct RetryState {
    attempts: u32,
    next_due: Instant,
}

type RetryMap = HashMap<(String, String), RetryState>;

/// Exponential backoff on the gossip cadence: base, 2x, 4x, ... capped
/// at 32x. `attempts` is the failure count so far (>= 1 after the
/// first failure).
fn backoff_delay(base: Duration, attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(5);
    base * (1u32 << shift)
}

/// Pick this round's retry targets from pending rows (ordered per
/// `(signer, shard)` by size): the smallest quarantined size per group
/// only — promoting it advances the anchor for the rest — skipping
/// groups still in backoff, capped per round. One shard's quarantine
/// cannot starve another's: groups are independent.
fn select_retry_groups(
    rows: &[super::verify::PendingProofRow],
    retry: &RetryMap,
    now: Instant,
    cap: usize,
) -> Vec<super::verify::PendingProofRow> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let key = (row.signer_key_id_hex.clone(), row.shard_id.clone());
        if !seen.insert(key.clone()) {
            continue;
        }
        if retry.get(&key).is_some_and(|state| state.next_due > now) {
            continue;
        }
        out.push(row.clone());
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// Update a group's backoff after one retry pass over it: a promotion
/// clears it, and a pass that sent at least one request without
/// promoting backs off further. A pass that sent nothing, because the
/// round or per-peer fetch caps were spent, leaves the state as it was,
/// so the group stays due for the next round instead of being
/// penalised for requests it never made.
fn record_retry_outcome(
    retry: &mut RetryMap,
    key: (String, String),
    promoted: bool,
    attempted: bool,
    base_interval: Duration,
    now: Instant,
) {
    if promoted {
        retry.remove(&key);
    } else if attempted {
        let attempts = retry.get(&key).map(|state| state.attempts + 1).unwrap_or(1);
        retry.insert(
            key,
            RetryState {
                attempts,
                next_due: now + backoff_delay(base_interval, attempts),
            },
        );
    }
}

/// Drop backoff state for groups that are no longer pending. `live`
/// must be the full set of pending groups, never a sample.
fn prune_retry_state(retry: &mut RetryMap, live: &HashSet<(String, String)>) {
    retry.retain(|key, _| live.contains(key));
}

/// Pick this round's pending-witness retry targets: smallest
/// quarantined size per `(signer, shard)` group, skipping groups in
/// backoff, capped per round — the pending-proof selection shape.
fn select_witness_retry_groups(
    rows: &[super::verify::PendingWitnessRow],
    retry: &RetryMap,
    now: Instant,
    cap: usize,
) -> Vec<super::verify::PendingWitnessRow> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let key = (row.signer_key_id_hex.clone(), row.shard_id.clone());
        if !seen.insert(key.clone()) {
            continue;
        }
        if retry.get(&key).is_some_and(|state| state.next_due > now) {
            continue;
        }
        out.push(row.clone());
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// Spawn the background gossip task. Returns a `JoinHandle` for shutdown.
///
/// `tor` is held for the task's lifetime so the hidden service stays up and
/// the Tor-routed HTTP client keeps working.
pub fn spawn(
    pool: PgPool,
    config: FederationConfig,
    tor: Arc<TorHandle>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = tor.checkpoint_http_client();
        let interval = Duration::from_secs(config.sync_interval_secs);
        tracing::info!(
            "federation: gossip loop started (interval={}s)",
            config.sync_interval_secs
        );

        let mut retry: RetryMap = HashMap::new();
        let mut witness_retry: RetryMap = HashMap::new();
        loop {
            tokio::time::sleep(interval).await;

            if let Err(e) =
                sync_round(&pool, &config, &client, &mut retry, &mut witness_retry).await
            {
                tracing::warn!("federation: gossip round failed: {}", e);
            }
        }
    })
}

/// One gossip round: push our checkpoint to all trusted peers, pull theirs.
async fn sync_round(
    pool: &PgPool,
    config: &FederationConfig,
    client: &TorHttpClient,
    retry: &mut RetryMap,
    witness_retry: &mut RetryMap,
) -> Result<(), String> {
    let peers = peer::list_trusted_peers(pool)
        .await
        .map_err(|e| format!("list peers: {e}"))?;

    if peers.is_empty() {
        return Ok(());
    }

    // Build our own wire-v7 checkpoints, newest per shard (PR-4: a
    // single latest-by-timestamp selection starves every other shard's
    // announcement). A failure must NOT abort the whole round — that
    // would turn a local producer-side problem into full federation
    // blindness (we'd skip every peer pull too). Fall back to empty and
    // skip only the push leg this round; the pull loop below still
    // runs. Falling back never emits an unverifiable envelope: each
    // shard's row is re-verified before emission.
    let own_checkpoints =
        match checkpoint::build_own_checkpoints_per_shard(pool, MAX_OWN_SHARDS_PER_ROUND).await {
            Ok(cps) => cps,
            Err(e) => {
                tracing::warn!("federation: skipping outbound checkpoint emission this round: {e}");
                Vec::new()
            }
        };

    for p in &peers {
        // Push our checkpoint for each shard to the peer.
        for (cp, _) in &own_checkpoints {
            if let Err(e) = push_checkpoint(client, &p.onion_address, cp).await {
                tracing::debug!("federation: push to {} failed: {e}", p.onion_address);
            }
        }

        // Pull the peer's latest checkpoint per shard this node tracks
        // for that signer (pinned anchors + quarantined rows), so one
        // shard's newer checkpoint cannot starve another shard's pull.
        // No tracked shard yet: pull the single latest as discovery.
        // Audit L-F2: persist pull failures to peer_nodes so admin
        // tooling can show "this peer has been failing for N rounds"
        // without operators having to tail logs. On success,
        // touch_last_seen clears the error fields so a recovered peer
        // shows healthy immediately.
        let known_shards = known_shards_for_peer(pool, p).await.unwrap_or_default();
        let pull_shards: Vec<Option<String>> = if known_shards.is_empty() {
            vec![None]
        } else {
            known_shards.into_iter().map(Some).collect()
        };
        for shard in &pull_shards {
            match pull_checkpoint(client, &p.onion_address, shard.as_deref()).await {
                Ok(Some(remote_cp)) => {
                    match process_received_checkpoint(pool, config, client, p, &remote_cp).await {
                        Ok(()) => {
                            let _ = peer::touch_last_seen(pool, p.id).await;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "federation: process checkpoint from {} failed: {e}",
                                p.onion_address
                            );
                            let _ =
                                peer::record_pull_error(pool, p.id, &format!("process: {e}")).await;
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!("federation: pull from {} failed: {e}", p.onion_address);
                    let _ = peer::record_pull_error(pool, p.id, &format!("pull: {e}")).await;
                }
            }
        }
    }

    // Phase 3 PR-4: retry quarantined-pending-proof rows. Push
    // announces, pull anchors, and a proof that was withheld (or a
    // peer that was down) is retried on the gossip cadence with
    // backoff, per (signer, shard), from the signer first and then
    // other trusted peers — any server of nodes will do, they fold or
    // they do not. A row that cannot fetch a proof stays quarantined
    // and visible; it never expires into acceptance. Equivocation
    // evidence gossip is explicitly not this (decision D7, later).
    if let Err(e) = retry_pending_proofs(
        pool,
        client,
        &peers,
        retry,
        Duration::from_secs(config.sync_interval_secs),
    )
    .await
    {
        tracing::warn!("federation: quarantined proof retry failed: {e}");
    }

    // Checkpoint-quorum PR-5: retry quarantined-pending-witness
    // rows by re-pulling the shard's latest envelope, which may now
    // carry satisfying approvals; re-presenting it promotes in place
    // under the same acceptance checks. Withheld or invalid approvals
    // leave the row quarantined with backoff, never equivocation.
    if let Err(e) = retry_pending_witness(
        pool,
        config,
        client,
        &peers,
        witness_retry,
        Duration::from_secs(config.sync_interval_secs),
    )
    .await
    {
        tracing::warn!("federation: quarantined witness retry failed: {e}");
    }

    // ADR-0033 "Remaining producer work": now that the push loop above has
    // attempted delivery to every trusted peer (see `checkpoint_cosign`'s
    // module doc for why that ordering matters — a peer the push reached has
    // already verified-and-stored it; a peer it didn't just rejects this
    // round's request and the next round retries), try to collect
    // checkpoint-quorum co-signatures for it. A failure here is logged, not
    // propagated — quorum collection is opportunistic and must not make an
    // otherwise-successful gossip round look failed. `warn!`, not `debug!`:
    // unlike a single peer's push/pull failure (routine, expected), a
    // whole-function collection failure (DB error, corrupt pinned state) is
    // not something the retry-next-round loop self-heals on its own.
    //
    // Issue #1633: pass the exact row `id`s the push loop just attempted
    // delivery for, rather than letting the collector independently re-query
    // "latest gossipable". The anchor cron is an independent producer — if it
    // inserts a newer row in the window between the push loop above and this
    // call, an identity-less re-query would target a checkpoint no peer has
    // actually received yet. Collecting by this exact id is unaffected by
    // that race: it always targets what was just pushed.
    for (_, checkpoint_id) in &own_checkpoints {
        if let Err(e) = super::checkpoint_cosign::collect_and_store_checkpoint_quorum(
            pool,
            client,
            *checkpoint_id,
        )
        .await
        {
            tracing::warn!("federation: checkpoint quorum collection failed: {e}");
        }
    }

    Ok(())
}

/// Push our checkpoint to a peer's federation endpoint over Tor.
async fn push_checkpoint(
    client: &TorHttpClient,
    onion_address: &str,
    cp: &PeerCheckpoint,
) -> Result<(), String> {
    // AGENTS.md Canonical JSON invariant: federation wire bytes are Olympus
    // canonical JSON — JCS/RFC 8785 structure plus NFC and exact decimals —
    // not stock JCS.
    // Routed through the shared `canonical_checkpoint_bytes` helper so
    // push (here) and the GET-latest emission in `api.rs` produce
    // byte-identical encodings for the same logical checkpoint.
    let body = checkpoint::canonical_checkpoint_bytes(cp)?;
    let uri = format!("http://{onion_address}/federation/checkpoint");
    let req = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(hyper::header::HOST, LOOPBACK_HOST)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("build request: {e}"))?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| format!("HTTP: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("peer returned {}", resp.status()));
    }
    Ok(())
}

/// Pull the latest checkpoint from a peer over Tor.
async fn pull_checkpoint(
    client: &TorHttpClient,
    onion_address: &str,
    shard_id: Option<&str>,
) -> Result<Option<PeerCheckpoint>, String> {
    // Shard IDs reaching here come from this node's own anchor /
    // quarantine records (sanitised on acceptance), so the query value
    // needs no escaping beyond that invariant.
    let uri = match shard_id {
        Some(shard_id) => {
            format!("http://{onion_address}/federation/checkpoint/latest?shard_id={shard_id}")
        }
        None => format!("http://{onion_address}/federation/checkpoint/latest"),
    };
    let req = Request::builder()
        .method(Method::GET)
        .uri(&uri)
        .header(hyper::header::HOST, LOOPBACK_HOST)
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("build request: {e}"))?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| format!("HTTP: {e}"))?;

    let status = resp.status();
    if status.as_u16() == 404 {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("peer returned {}", status));
    }

    // CodeRabbit follow-up: the outer `tokio::time::timeout` only bounds
    // header receipt via `client.request`; without wrapping the body
    // collect, a peer that sends headers fast but stalls mid-body would
    // hang the gossip pull worker until the underlying TCP stack gives
    // up. Bound the body read against the same REQUEST_TIMEOUT so slow
    // peers cannot stall the pull loop.
    let bytes = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_CHECKPOINT_BYTES).collect(),
    )
    .await
    .map_err(|_| "request timed out while reading body".to_string())?
    .map_err(|e| format!("read body: {e}"))?
    .to_bytes();

    // Strict canonical-on-receive: reject any envelope whose bytes are not
    // byte-exact Olympus canonical JSON (JCS structure, NFC-normalised, exact
    // decimals). Pairs with `canonical_checkpoint_bytes` on the emit side so
    // the wire is canonical end-to-end (the `AGENTS.md` invariant).
    let cp = checkpoint::parse_canonical_checkpoint(&bytes)?;
    Ok(Some(cp))
}

/// Cap on a peer's consistency-proof response body: at most 64 hex
/// hashes (`2 * SNAPSHOT_DEPTH`) plus framing, about 4.4 KiB, so 16 KiB is
/// generous headroom.
const MAX_CONSISTENCY_PROOF_BYTES: usize = 16 * 1024;

/// Fetch the consistency proof `prior_size -> size` for `shard_id` from
/// a peer. The response is untrusted nodes plus a digest the receiver
/// recomputes against its own anchor; a forged proof simply fails to
/// promote the quarantined row.
async fn fetch_consistency_proof(
    client: &TorHttpClient,
    onion_address: &str,
    shard_id: &str,
    prior_size: i64,
    size: u64,
) -> Result<checkpoint::ConsistencyWire, String> {
    let body = serde_json::to_vec(&serde_json::json!({
        "shard_id": shard_id,
        "prior_size": prior_size,
        "size": size,
    }))
    .map_err(|e| format!("serialize proof request: {e}"))?;
    let uri = format!("http://{onion_address}/federation/consistency-proof");
    let req = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(hyper::header::HOST, LOOPBACK_HOST)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("build request: {e}"))?;
    let resp = tokio::time::timeout(REQUEST_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| format!("HTTP: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("peer returned {}", resp.status()));
    }
    let bytes = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_CONSISTENCY_PROOF_BYTES).collect(),
    )
    .await
    .map_err(|_| "request timed out while reading body".to_string())?
    .map_err(|e| format!("read body: {e}"))?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|e| format!("parse consistency proof: {e}"))
}

/// Verify and store a checkpoint received from a peer.
///
/// Audit H-11 / H-5 / H-12: delegates the entire verify-then-store
/// pipeline (append witness and SLH-DSA signature → replay →
/// equivocation → acceptance → conditional auto-block → store) to the
/// shared `super::verify::verify_and_store`. The push handler in
/// `api.rs` uses the same call, so push and pull can never drift.
///
/// Push announces, pull anchors (Phase 3 PR-3): when the pulled
/// checkpoint quarantines pending proof against this node's anchor,
/// fetch exactly that proof from the peer and re-present the
/// checkpoint with it, promoting the stored row in place. A fetch
/// failure leaves the row quarantined and visible — withholding is
/// delay, not rejection, and never equivocation. The row is then
/// retried across rounds by [`retry_pending_proofs`] (PR-4).
async fn process_received_checkpoint(
    pool: &PgPool,
    config: &FederationConfig,
    client: &TorHttpClient,
    peer: &PeerNode,
    cp: &PeerCheckpoint,
) -> Result<(), String> {
    let outcome = super::verify::verify_and_store(pool, config, peer, cp).await?;
    if outcome.acceptance_status == "quarantined_pending_proof" {
        if let Some(anchor_size) = outcome.anchor_size {
            match fetch_consistency_proof(
                client,
                &peer.onion_address,
                &cp.shard_id,
                anchor_size,
                cp.tree_size,
            )
            .await
            {
                Ok(proof) => {
                    let mut with_proof = cp.clone();
                    with_proof.consistency = Some(proof);
                    let promoted =
                        super::verify::verify_and_store(pool, config, peer, &with_proof).await?;
                    tracing::debug!(
                        peer = %peer.onion_address,
                        status = %promoted.acceptance_status,
                        "federation: proof fetch re-presentation"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        peer = %peer.onion_address,
                        "federation: consistency proof fetch failed, row stays quarantined: {e}"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Shards this node tracks for `peer`'s signer: pinned anchors plus
/// quarantined rows. Bounded; empty means discovery pull only.
async fn known_shards_for_peer(pool: &PgPool, peer: &PeerNode) -> Result<Vec<String>, String> {
    let Some(key_id) = peer.pq_key_id_hex.as_deref() else {
        return Ok(Vec::new());
    };
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT shard_id FROM checkpoint_anchors WHERE signer_key_id_hex = $1
          UNION
         SELECT shard_id FROM peer_checkpoints
          WHERE signer_key_id_hex = $1
            AND acceptance_status LIKE 'quarantined%'
          ORDER BY 1
          LIMIT $2",
    )
    .bind(key_id)
    .bind(MAX_KNOWN_SHARDS_PER_PEER)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("known shards lookup: {e}"))?;
    Ok(rows.into_iter().map(|(shard_id,)| shard_id).collect())
}

/// One retry pass over quarantined-pending-proof rows (PR-4). Sources
/// are tried signer-first, then other trusted peers; every fetched
/// proof is judged by [`super::verify::promote_with_fetched_proof`]
/// against this node's anchor, so a hostile or withholding source can
/// only delay promotion. Fetch caps bound the round; failures back
/// off per `(signer, shard)` and the row stays quarantined.
async fn retry_pending_proofs(
    pool: &PgPool,
    client: &TorHttpClient,
    peers: &[PeerNode],
    retry: &mut RetryMap,
    base_interval: Duration,
) -> Result<(), String> {
    let rows = super::verify::quarantined_pending_proof(pool, MAX_PENDING_ROWS_PER_ROUND).await?;
    // Prune backoff state for groups no longer quarantined.
    let live: HashSet<(String, String)> = rows
        .iter()
        .map(|r| (r.signer_key_id_hex.clone(), r.shard_id.clone()))
        .collect();
    retry.retain(|key, _| live.contains(key));

    let now = Instant::now();
    let targets = select_retry_groups(&rows, retry, now, MAX_PROOF_FETCHES_PER_ROUND);
    let mut fetches_per_peer: HashMap<uuid::Uuid, usize> = HashMap::new();
    let mut fetches = 0usize;
    for row in targets {
        // Signer first (the delivering peer, or any peer pinned to the
        // signer key), then the remaining trusted peers.
        let mut sources: Vec<&PeerNode> = peers
            .iter()
            .filter(|p| {
                p.id == row.peer_id
                    || p.pq_key_id_hex.as_deref() == Some(row.signer_key_id_hex.as_str())
            })
            .collect();
        sources.extend(peers.iter().filter(|p| {
            p.id != row.peer_id
                && p.pq_key_id_hex.as_deref() != Some(row.signer_key_id_hex.as_str())
        }));
        let mut promoted = false;
        let mut attempted = false;
        for source in sources {
            if fetches >= MAX_PROOF_FETCHES_PER_ROUND
                || fetches_per_peer.get(&source.id).copied().unwrap_or(0)
                    >= MAX_PROOF_FETCHES_PER_PEER
            {
                continue;
            }
            attempted = true;
            fetches += 1;
            *fetches_per_peer.entry(source.id).or_insert(0) += 1;
            let proof = match fetch_consistency_proof(
                client,
                &source.onion_address,
                &row.shard_id,
                row.anchor_size,
                row.tree_size as u64,
            )
            .await
            {
                Ok(proof) => proof,
                Err(e) => {
                    tracing::debug!(
                        peer = %source.onion_address,
                        shard = %row.shard_id,
                        "federation: proof retry fetch failed, row stays quarantined: {e}"
                    );
                    continue;
                }
            };
            match super::verify::promote_with_fetched_proof(pool, row.checkpoint_id, &proof).await {
                Ok(status) if status == "anchored_accepted" => {
                    tracing::info!(
                        shard = %row.shard_id,
                        size = row.tree_size,
                        "federation: quarantined checkpoint anchored by fetched proof"
                    );
                    promoted = true;
                    break;
                }
                Ok(status) => {
                    tracing::debug!(
                        peer = %source.onion_address,
                        shard = %row.shard_id,
                        status = %status,
                        "federation: fetched proof did not promote; row stays quarantined"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        shard = %row.shard_id,
                        "federation: fetched-proof promotion errored, row stays quarantined: {e}"
                    );
                }
            }
        }
        let key = (row.signer_key_id_hex.clone(), row.shard_id.clone());
        record_retry_outcome(
            retry,
            key,
            promoted,
            attempted,
            base_interval,
            Instant::now(),
        );
    }
    Ok(())
}

/// One retry pass over quarantined-pending-witness rows (PR-5).
/// Sources are tried signer-first, then other trusted peers; each
/// source's latest envelope for the shard is re-presented through
/// the shared acceptance pipeline, so a satisfying witness envelope
/// promotes the stored row in place and anything else — withheld,
/// invalid, or a newer checkpoint that does not witness this row —
/// leaves it quarantined. Fetch caps and per-`(signer, shard)`
/// backoff mirror the pending-proof retry.
async fn retry_pending_witness(
    pool: &PgPool,
    config: &FederationConfig,
    client: &TorHttpClient,
    peers: &[PeerNode],
    retry: &mut RetryMap,
    base_interval: Duration,
) -> Result<(), String> {
    let rows = super::verify::quarantined_pending_witness(pool, MAX_PENDING_ROWS_PER_ROUND).await?;
    // The rows are a random sample of groups, so prune backoff state
    // against every still-pending group, not just this round's sample:
    // a group the sample omitted keeps its backoff for a later round.
    let live = super::verify::pending_witness_groups(pool).await?;
    prune_retry_state(retry, &live);

    let now = Instant::now();
    let targets = select_witness_retry_groups(&rows, retry, now, MAX_PROOF_FETCHES_PER_ROUND);
    let mut fetches_per_peer: HashMap<uuid::Uuid, usize> = HashMap::new();
    let mut fetches = 0usize;
    for row in targets {
        let mut sources: Vec<&PeerNode> = peers
            .iter()
            .filter(|p| {
                p.id == row.peer_id
                    || p.pq_key_id_hex.as_deref() == Some(row.signer_key_id_hex.as_str())
            })
            .collect();
        sources.extend(peers.iter().filter(|p| {
            p.id != row.peer_id
                && p.pq_key_id_hex.as_deref() != Some(row.signer_key_id_hex.as_str())
        }));
        let mut promoted = false;
        let mut attempted = false;
        for source in sources {
            if fetches >= MAX_PROOF_FETCHES_PER_ROUND
                || fetches_per_peer.get(&source.id).copied().unwrap_or(0)
                    >= MAX_PROOF_FETCHES_PER_PEER
            {
                continue;
            }
            attempted = true;
            fetches += 1;
            *fetches_per_peer.entry(source.id).or_insert(0) += 1;
            let pulled =
                match pull_checkpoint(client, &source.onion_address, Some(&row.shard_id)).await {
                    Ok(Some(cp)) => cp,
                    Ok(None) => continue,
                    Err(e) => {
                        tracing::debug!(
                            peer = %source.onion_address,
                            shard = %row.shard_id,
                            "federation: witness retry pull failed, row stays quarantined: {e}"
                        );
                        continue;
                    }
                };
            // Only the signer's own envelope can witness this row; a
            // different signer's latest is ordinary gossip, already
            // handled by the pull loop.
            if pulled.pq_signature.key_id_hex != row.signer_key_id_hex {
                continue;
            }
            if let Err(e) = process_received_checkpoint(pool, config, client, source, &pulled).await
            {
                tracing::warn!(
                    shard = %row.shard_id,
                    "federation: witness retry re-presentation failed, row stays quarantined: {e}"
                );
                continue;
            }
            let status: Option<(String,)> =
                sqlx::query_as("SELECT acceptance_status FROM peer_checkpoints WHERE id = $1")
                    .bind(row.checkpoint_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| format!("pending-witness status lookup: {e}"))?;
            if status.as_ref().map(|(s,)| s.as_str()) == Some("anchored_accepted") {
                tracing::info!(
                    shard = %row.shard_id,
                    size = row.tree_size,
                    "federation: quarantined checkpoint anchored by witness envelope"
                );
                promoted = true;
                break;
            }
        }
        let key = (row.signer_key_id_hex.clone(), row.shard_id.clone());
        record_retry_outcome(
            retry,
            key,
            promoted,
            attempted,
            base_interval,
            Instant::now(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::verify::PendingProofRow;
    use super::*;

    fn row(signer: &str, shard: &str, size: i64) -> PendingProofRow {
        PendingProofRow {
            checkpoint_id: uuid::Uuid::new_v4(),
            signer_key_id_hex: signer.to_owned(),
            shard_id: shard.to_owned(),
            tree_size: size,
            anchor_size: 1,
            peer_id: uuid::Uuid::new_v4(),
        }
    }

    #[test]
    fn witness_retry_selection_is_per_signer_shard_and_respects_backoff() {
        let witness_row =
            |signer: &str, shard: &str, size: i64| super::super::verify::PendingWitnessRow {
                checkpoint_id: uuid::Uuid::new_v4(),
                signer_key_id_hex: signer.to_owned(),
                shard_id: shard.to_owned(),
                tree_size: size,
                peer_id: uuid::Uuid::new_v4(),
            };
        let rows = vec![
            witness_row("aa", "files", 10),
            witness_row("aa", "files", 12),
            witness_row("aa", "other", 7),
        ];
        let selected = select_witness_retry_groups(&rows, &HashMap::new(), Instant::now(), 16);
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].tree_size, 10);
        let mut retry = HashMap::new();
        retry.insert(
            ("aa".to_owned(), "files".to_owned()),
            RetryState {
                attempts: 1,
                next_due: Instant::now() + Duration::from_secs(60),
            },
        );
        let selected = select_witness_retry_groups(&rows, &retry, Instant::now(), 16);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].shard_id, "other");
        assert_eq!(MAX_CHECKPOINT_BYTES, 1_310_720, "1.25 MiB quorum cap");
    }

    #[test]
    fn witness_backoff_survives_a_round_whose_sample_omits_the_group() {
        let witness_row = |shard: &str| super::super::verify::PendingWitnessRow {
            checkpoint_id: uuid::Uuid::new_v4(),
            signer_key_id_hex: "aa".to_owned(),
            shard_id: shard.to_owned(),
            tree_size: 10,
            peer_id: uuid::Uuid::new_v4(),
        };
        let key = |shard: &str| ("aa".to_owned(), shard.to_owned());
        let now = Instant::now();
        let mut retry = HashMap::new();
        retry.insert(
            key("b"),
            RetryState {
                attempts: 3,
                next_due: now + Duration::from_secs(600),
            },
        );
        let live: HashSet<_> = [key("a"), key("b")].into_iter().collect();

        // Round 1: the sample holds only "a"; "b" is still pending, so
        // its backoff is kept, not reset.
        prune_retry_state(&mut retry, &live);
        let selected = select_witness_retry_groups(&[witness_row("a")], &retry, now, 16);
        assert_eq!(selected.len(), 1);
        assert_eq!(
            retry.get(&key("b")).map(|s| s.attempts),
            Some(3),
            "an omitted but still-pending group keeps its backoff"
        );

        // Round 2: "b" is sampled again before its backoff expires and
        // is skipped rather than retried early.
        prune_retry_state(&mut retry, &live);
        let selected =
            select_witness_retry_groups(&[witness_row("a"), witness_row("b")], &retry, now, 16);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].shard_id, "a", "b is still backing off");

        // Once "b" leaves the pending set its state is dropped.
        let live: HashSet<_> = [key("a")].into_iter().collect();
        prune_retry_state(&mut retry, &live);
        assert!(!retry.contains_key(&key("b")), "gone groups are pruned");
    }

    #[test]
    fn retry_backs_off_only_after_a_request_was_sent() {
        let base = Duration::from_secs(10);
        let now = Instant::now();
        let key = ("signer".to_owned(), "shard".to_owned());
        let mut retry = RetryMap::new();

        // Every source was over a fetch cap: nothing was sent, so the
        // group gets no backoff and stays due next round.
        record_retry_outcome(&mut retry, key.clone(), false, false, base, now);
        assert!(!retry.contains_key(&key));

        record_retry_outcome(&mut retry, key.clone(), false, true, base, now);
        let state = retry[&key];
        assert_eq!(state.attempts, 1);
        assert_eq!(state.next_due, now + base);

        // A later capped-out pass leaves the existing backoff untouched.
        let later = now + Duration::from_secs(60);
        record_retry_outcome(&mut retry, key.clone(), false, false, base, later);
        let state = retry[&key];
        assert_eq!(state.attempts, 1);
        assert_eq!(state.next_due, now + base);

        record_retry_outcome(&mut retry, key.clone(), false, true, base, later);
        assert_eq!(retry[&key].attempts, 2);
        assert_eq!(retry[&key].next_due, later + base * 2);

        record_retry_outcome(&mut retry, key.clone(), true, true, base, later);
        assert!(!retry.contains_key(&key));
    }

    #[test]
    fn backoff_grows_exponentially_and_caps() {
        let base = Duration::from_secs(300);
        assert_eq!(backoff_delay(base, 1), base);
        assert_eq!(backoff_delay(base, 2), base * 2);
        assert_eq!(backoff_delay(base, 3), base * 4);
        assert_eq!(backoff_delay(base, 6), base * 32);
        assert_eq!(backoff_delay(base, 100), base * 32);
    }

    #[test]
    fn retry_selection_is_per_signer_shard_and_respects_backoff() {
        let now = Instant::now();
        // Ordered per (signer, shard) by size, as the query returns.
        let rows = vec![
            row("aa", "files", 10),
            row("aa", "files", 12),
            row("aa", "other", 7),
            row("bb", "files", 9),
        ];
        let selected = select_retry_groups(&rows, &HashMap::new(), now, 16);
        // Smallest per group; the second "files" row waits for the
        // anchor to advance, other shard/signer are not starved.
        assert_eq!(
            selected
                .iter()
                .map(|r| (
                    r.signer_key_id_hex.as_str(),
                    r.shard_id.as_str(),
                    r.tree_size
                ))
                .collect::<Vec<_>>(),
            vec![("aa", "files", 10), ("aa", "other", 7), ("bb", "files", 9)]
        );
        // A group in backoff is skipped; the others still retry.
        let mut retry = HashMap::new();
        retry.insert(
            ("aa".to_owned(), "files".to_owned()),
            RetryState {
                attempts: 2,
                next_due: now + Duration::from_secs(60),
            },
        );
        let selected = select_retry_groups(&rows, &retry, now, 16);
        assert_eq!(selected.len(), 2);
        assert!(selected
            .iter()
            .all(|r| r.shard_id != "files" || r.signer_key_id_hex == "bb"));
        // Round cap bounds the fan-out.
        assert_eq!(select_retry_groups(&rows, &HashMap::new(), now, 2).len(), 2);
    }
}
