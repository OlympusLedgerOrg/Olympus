//! Background gossip loop — periodically exchange checkpoints with trusted peers.
//!
//! Outbound requests are routed through this node's embedded Tor client
//! (see [`super::tor`]). A plain `reqwest`/`hyper` client cannot resolve a
//! `.onion` host — the [`TorHttpClient`] connects via `arti` instead, so the
//! URI authority (`<peer>.onion`) drives Tor routing.

use std::sync::Arc;
use std::time::Duration;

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

/// Upper bound on a peer's checkpoint response body. A wire-v6
/// `PeerCheckpoint` is about 62 KB of JSON, almost all of it the 29,792-byte
/// SLH-DSA signature in hex; cap the read so a hostile peer can't stream an
/// unbounded body into our heap.
pub(crate) const MAX_CHECKPOINT_BYTES: usize = 1024 * 1024;

/// `Host` header sent on every outbound gossip request.
///
/// The peer is reached through its Tor hidden service, which proxies the
/// accepted stream to a loopback port guarded by `server::validate_loopback_host`.
/// That guard rejects any `Host` that isn't loopback, so federation requests
/// must present a loopback `Host` even though the URI authority is the peer's
/// `.onion` (the authority drives Tor routing; the header satisfies the guard).
const LOOPBACK_HOST: &str = "127.0.0.1";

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

        loop {
            tokio::time::sleep(interval).await;

            if let Err(e) = sync_round(&pool, &config, &client).await {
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
) -> Result<(), String> {
    let peers = peer::list_trusted_peers(pool)
        .await
        .map_err(|e| format!("list peers: {e}"))?;

    if peers.is_empty() {
        return Ok(());
    }

    // Build our own wire-v6 checkpoint from the newest format-3 local row. A
    // failure here (a row that no longer verifies, a transient DB error) must
    // NOT abort the whole round — that would turn a
    // local producer-side problem into full federation blindness (we'd skip
    // every peer pull too). Fall back to None and skip only the push leg this
    // round; the pull loop below still runs. Falling back to None never emits
    // an unverifiable envelope.
    let own_checkpoint = match checkpoint::build_own_checkpoint(pool).await {
        Ok(cp) => cp,
        Err(e) => {
            tracing::warn!("federation: skipping outbound checkpoint emission this round: {e}");
            None
        }
    };

    for p in &peers {
        // Push our checkpoint to the peer.
        if let Some((ref cp, _)) = own_checkpoint {
            if let Err(e) = push_checkpoint(client, &p.onion_address, cp).await {
                tracing::debug!("federation: push to {} failed: {e}", p.onion_address);
            }
        }

        // Pull the peer's latest checkpoint.
        // Audit L-F2: persist pull failures to peer_nodes so admin tooling
        // can show "this peer has been failing for N rounds" without
        // operators having to tail logs. On success, touch_last_seen
        // clears the error fields so a recovered peer shows healthy
        // immediately.
        match pull_checkpoint(client, &p.onion_address).await {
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
                        let _ = peer::record_pull_error(pool, p.id, &format!("process: {e}")).await;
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
    // Issue #1633: pass the exact row `id` the push loop just attempted
    // delivery for, rather than letting the collector independently re-query
    // "latest gossipable". The anchor cron is an independent producer — if it
    // inserts a newer row in the window between the push loop above and this
    // call, an identity-less re-query would target a checkpoint no peer has
    // actually received yet. Collecting by this exact id is unaffected by
    // that race: it always targets what was just pushed.
    if let Some((_, checkpoint_id)) = own_checkpoint {
        if let Err(e) = super::checkpoint_cosign::collect_and_store_checkpoint_quorum(
            pool,
            client,
            checkpoint_id,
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
) -> Result<Option<PeerCheckpoint>, String> {
    let uri = format!("http://{onion_address}/federation/checkpoint/latest");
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

/// Cap on a peer's consistency-proof response body: at most 40 hex
/// hashes plus framing, so 16 KiB is generous headroom.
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
/// delay, not rejection, and never equivocation. Retry/backoff across
/// rounds is PR-4.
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
