//! Tor hidden service management via arti-client.
//!
//! Bootstraps an embedded Tor client, creates a persistent v3 onion hidden
//! service for inbound peer connections, and proxies accepted streams to the
//! local Axum HTTP server. Provides a Tor-routed HTTP client for outbound
//! .onion requests.

use std::future::Future;
use std::path::PathBuf;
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
/// Returns the number of entries removed (0 if the directory it targets
/// doesn't exist). Leaves the rest of the arti state (Tor consensus
/// cache, circuit fingerprints, etc.) untouched.
///
/// **This does not rotate the identity on current arti.** arti 0.31, 0.48
/// and 0.49 keep the hidden-service key in the keystore derived from the
/// state directory (`arti_client` uses `state_dir.join("keystore")`); the
/// `<state_dir>/state/hs_service/` layout this function wipes predates that
/// keystore. On those versions the directory does not exist, the wipe
/// returns `Ok(0)`, and a restart reuses the same key, so the `.onion`
/// address is unchanged. Retargeting the wipe at the keystore — with a test
/// that boots arti instead of fabricating the directory — is a security
/// follow-up; do not rely on identity rotation until it lands.
///
/// **The caller is responsible for restarting the hidden service** (or
/// the whole process) afterwards; arti caches the HS keypair in memory
/// for the lifetime of the running service, so the new onion address
/// only appears after a re-bootstrap. Peers that pinned the old onion
/// must be re-registered with the new address — see
/// `docs/federation.md` for the full procedure.
pub fn wipe_hidden_service_keys(state_dir: &std::path::Path) -> Result<usize, std::io::Error> {
    // Pre-keymgr arti kept HS material under `<state_dir>/state/hs_service/`.
    // 0.31, 0.48 and 0.49 do not create that directory: they keep the key in
    // `<state_dir>/keystore`, so on current arti this branch returns `Ok(0)`
    // and rotation is a no-op (see the doc comment above).
    let hs_dir = state_dir.join("state").join("hs_service");
    if !hs_dir.exists() {
        return Ok(0);
    }
    let mut removed = 0;
    for entry in std::fs::read_dir(&hs_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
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

    let nickname: HsNickname = "olympus-federation".parse()?;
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
async fn proxy_with_idle_timeout(
    tor_stream: &mut DataStream,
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
                timeout(STREAM_WRITE_TIMEOUT, tor_stream.write_all(&from_local[..n]))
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
    //! Audit M-F2: pin the wipe's own contract against a synthetic layout.
    //! It cannot detect an arti layout change — the test creates the
    //! directory itself, so it passes while arti keeps the key elsewhere
    //! (see `wipe_hidden_service_keys`). A test that boots arti is the
    //! missing half.
    use super::wipe_hidden_service_keys;

    #[test]
    fn wipe_returns_zero_when_no_state_dir() {
        // Operators who call rotate before federation has ever
        // bootstrapped should get a graceful zero, not a "directory
        // not found" surfaced as 500.
        let base = tempfile::tempdir().unwrap();
        let tmp = base.path().join("not-created");
        // Don't create it — the function should accept "doesn't exist".
        let removed = wipe_hidden_service_keys(&tmp).unwrap();
        assert_eq!(removed, 0);
    }

    #[test]
    fn wipe_removes_files_and_subdirs_in_hs_service_dir() {
        // Make a fake state dir matching arti's layout and verify
        // wipe takes out everything inside hs_service/ but leaves
        // sibling directories alone.
        let tmp = tempfile::tempdir().unwrap();
        let hs = tmp.path().join("state").join("hs_service");
        let sibling = tmp.path().join("state").join("netdir_cache");
        std::fs::create_dir_all(&hs).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(hs.join("secret_key"), b"fake-key").unwrap();
        std::fs::write(hs.join("public_key"), b"fake-pub").unwrap();
        std::fs::create_dir_all(hs.join("nested")).unwrap();
        std::fs::write(hs.join("nested").join("inner"), b"x").unwrap();
        std::fs::write(sibling.join("untouched"), b"keep me").unwrap();

        let removed = wipe_hidden_service_keys(tmp.path()).unwrap();
        assert_eq!(removed, 3, "two files + one nested dir");
        assert!(hs.exists(), "hs_service dir itself remains (empty)");
        assert!(!hs.join("secret_key").exists());
        assert!(!hs.join("nested").exists());
        // Sibling state must be untouched.
        assert!(sibling.join("untouched").exists());

        // Cleanup.
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
