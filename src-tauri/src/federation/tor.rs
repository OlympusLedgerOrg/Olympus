//! Tor hidden service management via arti-client.
//!
//! Bootstraps an embedded Tor client, creates a persistent v3 onion hidden
//! service for inbound peer connections, and proxies accepted streams to the
//! local Axum HTTP server. Provides a Tor-routed HTTP client for outbound
//! .onion requests.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use futures::StreamExt;
use hyper::Uri;
use hyper_util::client::legacy::connect::Connection;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tor_cell::relaycell::msg::Connected as TorConnected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{HsNickname, RendRequest, RunningOnionService, StreamRequest};

const MAX_ACTIVE_RENDEZVOUS: usize = 16;
const MAX_ACTIVE_STREAMS: usize = 64;
const RENDEZVOUS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const RENDEZVOUS_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RENDEZVOUS_MAX_LIFETIME: Duration = Duration::from_secs(10 * 60);
const STREAM_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PROXY_BUFFER_BYTES: usize = 16 * 1024;

/// Nickname arti files this node's onion service under. The keystore
/// directory [`wipe_hidden_service_keys`] walks is named after it, so the
/// two cannot drift apart.
const HS_NICKNAME: &str = "olympus-federation";

/// Handle to the running Tor instance and hidden service.
pub struct TorHandle {
    pub onion_address: String,
    connector: ArtiConnector,
    _service: Arc<RunningOnionService>,
}

/// Concrete hyper client that routes every request through this node's
/// bootstrapped Tor client. The gossip loop uses it to push/pull checkpoints
/// over peer `.onion` endpoints; a plain client can't reach `.onion` hosts.
pub type TorHttpClient =
    hyper_util::client::legacy::Client<ArtiConnector, http_body_util::Full<hyper::body::Bytes>>;

impl TorHandle {
    /// Build a [`TorHttpClient`] for outbound checkpoint exchange. Cheap to
    /// call — the underlying [`ArtiConnector`] just clones the shared Tor
    /// client, so the connection pool is established lazily on first use.
    pub fn checkpoint_http_client(&self) -> TorHttpClient {
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(self.connector.clone())
    }
}

/// Wipe the persisted hidden-service identity material from `state_dir`
/// so the next bootstrap mints a fresh `.onion` address (audit M-F2).
///
/// Returns the number of filesystem entries removed; `0` means the node has
/// never bootstrapped a hidden service (or was already rotated).
///
/// # Layout this targets
///
/// [`start_hidden_service`] hands arti `<state_dir>/state` as its state
/// directory, and `arti_client` derives the keystore root from that as
/// `state_dir.join("keystore")`. Inside the keystore arti mirrors each key's
/// arti path as nested directories, and `tor-hsservice` names this service's
/// keys `hss/<nickname>/…` — `ks_hs_id`, `kp_hs_id`, `ks_hs_blind_id…`,
/// `ks_hs_desc_sign…` and `ipts/…`. Verified against `tor-hsservice` 0.48
/// and 0.49 `src/keys.rs` and `tor-keymgr` 0.49 `src/keystore/arti.rs`
/// (path separator `/`, directories skipped when a key path is parsed).
///
/// So the wipe removes:
///
/// * `<state_dir>/state/keystore/hss/<nickname>/` — the service's whole key
///   directory, which is what actually forces a new identity;
/// * `<state_dir>/state/keystore/ks_hs_*` — a defensive sweep for flat key
///   files in the keystore root, which 0.48/0.49 do not write;
/// * `<state_dir>/state/hs_service/` — the legacy layout the previous
///   implementation targeted; 0.48/0.49 never create it.
///
/// Everything else under `state/` (consensus and netdir caches, other
/// keystore entries, other services sharing the keystore) is left alone.
///
/// **The caller is responsible for restarting the hidden service** (or
/// the whole process) afterwards; arti caches the HS keypair in memory
/// for the lifetime of the running service, so the new onion address
/// only appears after a re-bootstrap. Peers that pinned the old onion
/// must be re-registered with the new address — see
/// `docs/guides/federation.md` for the full procedure.
pub fn wipe_hidden_service_keys(state_dir: &Path) -> Result<usize, std::io::Error> {
    let state = state_dir.join("state");
    let keystore = state.join("keystore");
    let mut removed = 0;

    // arti 0.48/0.49: every key of this service lives under one directory
    // named after the nickname.
    let service_keys = keystore.join("hss").join(HS_NICKNAME);
    if service_keys.is_dir() {
        removed += count_entries(&service_keys)?;
        std::fs::remove_dir_all(&service_keys)?;
    }

    // Defensive sweep: a flat `ks_hs_*` key file directly in the keystore
    // root. arti 0.48/0.49 keep everything under `hss/<nickname>/` instead.
    if let Ok(entries) = std::fs::read_dir(&keystore) {
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            if file_name.starts_with("ks_hs_") {
                std::fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
    }

    // Legacy layout the previous implementation targeted; 0.48/0.49 do not
    // create `hs_service`, so this is a no-op there.
    removed += remove_children(&state.join("hs_service"))?;

    Ok(removed)
}

/// Recursively count the entries below `dir` (files, directories, symlinks).
fn count_entries(dir: &Path) -> std::io::Result<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        count += 1;
        if entry.file_type()?.is_dir() {
            count += count_entries(&entry.path())?;
        }
    }
    Ok(count)
}

/// Remove every child of `dir`. A missing directory is not an error.
fn remove_children(dir: &Path) -> std::io::Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
        removed += 1;
    }
    Ok(removed)
}

/// Bootstrap Tor and create a hidden service pointing at `local_port`.
///
/// `state_dir` — persistent directory for Tor state/keys (e.g. app_data_dir/tor/).
/// The onion address is deterministic across restarts because arti persists
/// hidden service keys in `state_dir`. Use [`wipe_hidden_service_keys`]
/// + restart to rotate the address.
pub async fn start_hidden_service(
    state_dir: PathBuf,
    local_port: u16,
) -> Result<TorHandle, Box<dyn std::error::Error + Send + Sync>> {
    std::fs::create_dir_all(&state_dir)?;

    tracing::info!(
        "federation: bootstrapping Tor (state_dir={})",
        state_dir.display()
    );

    let config =
        TorClientConfigBuilder::from_directories(state_dir.join("state"), state_dir.join("cache"))
            .build()?;

    let client = TorClient::create_bootstrapped(config).await?;

    tracing::info!("federation: Tor bootstrapped, launching hidden service");

    let nickname: HsNickname = HS_NICKNAME.parse()?;
    let svc_config = OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()?;

    // arti returns `None` only when the service is disabled in its config;
    // this config never disables it, so treat `None` as a hard failure.
    let (service, rend_requests) = client
        .launch_onion_service(svc_config)?
        .ok_or("onion service config is disabled; refusing to start federation")?;

    let onion_address = service
        .onion_address()
        // Full (unredacted) address: peers need it to dial us. arti
        // exposes `HsId` only through safelog's redaction-aware trait.
        .map(|id| safelog::DisplayRedacted::display_unredacted(&id).to_string())
        .ok_or("hidden service launched but onion identity is unavailable")?;

    tracing::info!("federation: hidden service live at {onion_address}");

    tokio::spawn(accept_loop(
        rend_requests,
        local_port,
        Arc::new(Semaphore::new(MAX_ACTIVE_RENDEZVOUS)),
        Arc::new(Semaphore::new(MAX_ACTIVE_STREAMS)),
    ));

    let connector = ArtiConnector { client };

    Ok(TorHandle {
        onion_address,
        connector,
        _service: service,
    })
}

// ── Outbound .onion HTTP client ─────────────────────────────────────────────

/// Wrapper around `DataStream` that implements hyper's I/O + Connection traits.
pub struct TorStream(TokioIo<DataStream>);

impl hyper::rt::Read for TorStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for TorStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connection for TorStream {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        hyper_util::client::legacy::connect::Connected::new()
    }
}

impl Unpin for TorStream {}

/// hyper-compatible connector that routes TCP via `TorClient::connect()`.
#[derive(Clone)]
pub struct ArtiConnector {
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
}

impl tower_service::Service<Uri> for ArtiConnector {
    type Response = TorStream;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let client = self.client.clone();
        Box::pin(async move {
            let host = uri.host().ok_or("URI missing host")?;
            let port = uri.port_u16().unwrap_or(80);
            let stream = client.connect((host, port)).await?;
            Ok(TorStream(TokioIo::new(stream)))
        })
    }
}

// ── Inbound hidden service proxy ────────────────────────────────────────────

/// Accept inbound rendezvous requests and proxy each stream to the local
/// Axum server at 127.0.0.1:`local_port`.
async fn accept_loop(
    mut rend_requests: impl futures::Stream<Item = RendRequest> + Unpin + Send + 'static,
    local_port: u16,
    rendezvous_limit: Arc<Semaphore>,
    stream_limit: Arc<Semaphore>,
) {
    while let Some(rend_req) = rend_requests.next().await {
        let rendezvous_permit = match rendezvous_limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::debug!(
                    "federation: dropping rendezvous above {MAX_ACTIVE_RENDEZVOUS}-circuit limit"
                );
                continue;
            }
        };
        let stream_requests = match timeout(RENDEZVOUS_ACCEPT_TIMEOUT, rend_req.accept()).await {
            Ok(Ok(sr)) => sr,
            Ok(Err(e)) => {
                tracing::warn!("federation: rendezvous accept failed: {e}");
                continue;
            }
            Err(_) => {
                tracing::warn!("federation: rendezvous accept timed out");
                continue;
            }
        };

        let stream_limit = stream_limit.clone();
        tokio::spawn(async move {
            let _rendezvous_permit = rendezvous_permit;
            handle_streams(stream_requests, local_port, stream_limit).await;
        });
    }
    tracing::warn!("federation: rendezvous request stream ended");
}

/// Handle stream requests from a single rendezvous circuit.
async fn handle_streams(
    mut stream_requests: impl futures::Stream<Item = StreamRequest> + Unpin + Send + 'static,
    local_port: u16,
    stream_limit: Arc<Semaphore>,
) {
    let deadline = tokio::time::Instant::now() + RENDEZVOUS_MAX_LIFETIME;
    loop {
        let wait = RENDEZVOUS_STREAM_IDLE_TIMEOUT
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if wait.is_zero() {
            tracing::debug!("federation: rendezvous stream reached maximum lifetime");
            return;
        }
        let stream_req = match timeout(wait, stream_requests.next()).await {
            Ok(Some(stream_req)) => stream_req,
            Ok(None) => return,
            Err(_) if tokio::time::Instant::now() >= deadline => {
                tracing::debug!("federation: rendezvous stream reached maximum lifetime");
                return;
            }
            Err(_) => {
                tracing::debug!("federation: rendezvous stream request timed out from inactivity");
                return;
            }
        };
        let stream_permit = match stream_limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::debug!(
                    "federation: dropping stream above {MAX_ACTIVE_STREAMS}-stream limit"
                );
                continue;
            }
        };
        let data_stream: DataStream = match timeout(
            STREAM_ACCEPT_TIMEOUT,
            stream_req.accept(TorConnected::new_empty()),
        )
        .await
        {
            Ok(Ok(ds)) => ds,
            Ok(Err(e)) => {
                tracing::warn!("federation: stream accept failed: {e}");
                continue;
            }
            Err(_) => {
                tracing::warn!("federation: stream accept timed out");
                continue;
            }
        };
        tokio::spawn(proxy_to_local(data_stream, local_port, stream_permit));
    }
}

/// Bidirectional copy between an inbound Tor DataStream and a TCP connection
/// to the local Axum HTTP server.
async fn proxy_to_local(
    mut tor_stream: DataStream,
    local_port: u16,
    _stream_permit: OwnedSemaphorePermit,
) {
    let mut tcp = match timeout(
        LOCAL_CONNECT_TIMEOUT,
        TcpStream::connect(("127.0.0.1", local_port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::warn!("federation: failed to connect to local port {local_port}: {e}");
            return;
        }
        Err(_) => {
            tracing::warn!("federation: local port {local_port} connection timed out");
            return;
        }
    };
    if let Err(e) = proxy_with_idle_timeout(&mut tor_stream, &mut tcp).await {
        tracing::debug!("federation: proxy stream closed: {e}");
    }
}

enum ProxyRead {
    Tor(std::io::Result<usize>),
    Local(std::io::Result<usize>),
}

/// Copy in both directions while bounding inactivity. Each successful read
/// resets the idle window; writes have their own budget so a peer that stops
/// receiving cannot hold a semaphore permit forever.
async fn proxy_with_idle_timeout<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    tor_stream: &mut T,
    tcp: &mut TcpStream,
) -> std::io::Result<()> {
    let mut from_tor = [0u8; PROXY_BUFFER_BYTES];
    let mut from_local = [0u8; PROXY_BUFFER_BYTES];
    let mut tor_eof = false;
    let mut local_eof = false;
    loop {
        if tor_eof && local_eof {
            return Ok(());
        }
        let next = timeout(STREAM_IDLE_TIMEOUT, async {
            tokio::select! {
                read = tor_stream.read(&mut from_tor), if !tor_eof => ProxyRead::Tor(read),
                read = tcp.read(&mut from_local), if !local_eof => ProxyRead::Local(read),
            }
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Tor proxy stream idle timeout",
            )
        })?;

        match next {
            ProxyRead::Tor(Ok(0)) => {
                tor_eof = true;
                timeout(STREAM_WRITE_TIMEOUT, tcp.shutdown())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "local proxy shutdown timeout",
                        )
                    })??;
            }
            ProxyRead::Local(Ok(0)) => {
                local_eof = true;
                timeout(STREAM_WRITE_TIMEOUT, tor_stream.shutdown())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "Tor proxy shutdown timeout",
                        )
                    })??;
            }
            ProxyRead::Tor(Ok(n)) => {
                timeout(STREAM_WRITE_TIMEOUT, tcp.write_all(&from_tor[..n]))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "local proxy write timeout",
                        )
                    })??;
            }
            ProxyRead::Local(Ok(n)) => {
                // Arti DataStream buffers partial relay cells until flush.
                // A keep-alive HTTP connection may never shut down to flush
                // the final response bytes. Bound both operations together.
                timeout(STREAM_WRITE_TIMEOUT, async {
                    tor_stream.write_all(&from_local[..n]).await?;
                    tor_stream.flush().await
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "Tor proxy write timeout")
                })??;
            }
            ProxyRead::Tor(Err(e)) | ProxyRead::Local(Err(e)) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Pin the wipe against the keystore layout arti 0.48/0.49 writes:
    //! keys under `<state>/keystore/hss/<nickname>/`, named after the arti
    //! path plus an item-type extension. Booting arti to mint a real key
    //! needs the Tor network, so this pins the layout by construction; the
    //! paths themselves were read from `tor-hsservice` 0.48/0.49
    //! `src/keys.rs` and `tor-keymgr` 0.49 `src/keystore/arti.rs`.
    use super::{wipe_hidden_service_keys, HS_NICKNAME};

    #[tokio::test]
    async fn proxy_flushes_buffered_response_before_local_eof() {
        use super::proxy_with_idle_timeout;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufStream};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::time::{timeout, Duration};

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();
        let (mut peer, bridge) = tokio::io::duplex(128 * 1024);
        // Like Arti DataStream, this stream buffers short writes. Its write
        // buffer exceeds the proxy's read chunk size, so the last fragment
        // cannot bypass buffering.
        let mut buffered = BufStream::with_capacity(4096, 32768, bridge);
        let proxy = tokio::spawn(async move {
            let mut tcp = tcp;
            proxy_with_idle_timeout(&mut buffered, &mut tcp).await
        });

        let mut response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 60001\r\nConnection: keep-alive\r\n\r\n".to_vec();
        response.extend((0..60001).map(|i| (i % 251) as u8));
        local.write_all(&response).await.unwrap();
        // Do not close the local connection: the body must arrive while the
        // HTTP connection stays alive, not only when shutdown flushes it.
        let mut received = vec![0; response.len()];
        let result = timeout(Duration::from_secs(2), peer.read_exact(&mut received)).await;
        proxy.abort();
        let _ = proxy.await;
        result
            .expect("buffered response must arrive before EOF")
            .unwrap();
        assert_eq!(received, response);
    }

    #[test]
    fn wipe_returns_zero_when_never_bootstrapped() {
        // Operators who call rotate before federation has ever bootstrapped
        // should get a graceful zero, not a "directory not found" surfaced
        // as 500.
        let base = tempfile::tempdir().unwrap();
        let missing = base.path().join("not-created");
        let removed = wipe_hidden_service_keys(&missing).unwrap();
        assert_eq!(removed, 0);
    }

    #[test]
    fn wipe_removes_the_service_keystore_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let keystore = tmp.path().join("state").join("keystore");
        let service = keystore.join("hss").join(HS_NICKNAME);
        let ipts = service.join("ipts");
        std::fs::create_dir_all(&ipts).unwrap();
        // The three long-term keys plus one introduction-point key.
        std::fs::write(
            service.join("ks_hs_id.expanded_ed25519_private"),
            b"identity",
        )
        .unwrap();
        std::fs::write(service.join("kp_hs_id.ed25519_public"), b"public").unwrap();
        std::fs::write(
            service.join("ks_hs_desc_sign+3_1_2.expanded_ed25519_private"),
            b"descriptor",
        )
        .unwrap();
        std::fs::write(
            ipts.join("k_hss_ntor+00ff.expanded_ed25519_private"),
            b"intro",
        )
        .unwrap();
        // A different service in the same keystore, and an unrelated key,
        // must survive: rotation is scoped to this nickname.
        let other = keystore.join("hss").join("another-node");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("ks_hs_id.expanded_ed25519_private"), b"keep").unwrap();
        std::fs::write(keystore.join("ks_hs_id.legacy-node"), b"legacy").unwrap();

        let removed = wipe_hidden_service_keys(tmp.path()).unwrap();
        // 4 files + the `ipts` directory = 5, plus the flat legacy key.
        assert_eq!(removed, 6);
        assert!(!service.exists(), "the service key directory must be gone");
        assert!(
            other.join("ks_hs_id.expanded_ed25519_private").exists(),
            "another service in the same keystore must be untouched"
        );
        assert!(!keystore.join("ks_hs_id.legacy-node").exists());
    }

    #[test]
    fn wipe_still_clears_the_pre_keymgr_hs_service_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let hs = tmp.path().join("state").join("hs_service");
        let sibling = tmp.path().join("state").join("netdir_cache");
        std::fs::create_dir_all(&hs).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(hs.join("secret_key"), b"fake-key").unwrap();
        std::fs::write(sibling.join("untouched"), b"keep me").unwrap();

        let removed = wipe_hidden_service_keys(tmp.path()).unwrap();
        assert_eq!(removed, 1);
        assert!(!hs.join("secret_key").exists());
        assert!(sibling.join("untouched").exists());
    }
}
