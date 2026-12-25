//! Shared test harness for the `api_*_db.rs` integration tests.
//!
//! Boots **one** `pg_embed` instance + Axum server per test binary and
//! shares them across every `#[tokio::test]` in the file.
//!
//! ## Why a dedicated runtime thread
//!
//! `#[tokio::test]` gives **each** test its own (current-thread) runtime,
//! created and then *destroyed* when that test returns. A `PgPool` — and
//! the Axum server task — pin their background work to the runtime they
//! were created on. If we created the pool inside the first test's
//! runtime and stored it in a shared cell, every *later* test (running on
//! a fresh runtime) would block forever the moment it touched that pool or
//! the server, because the original runtime is gone. (That bug manifests
//! as a hang with the process idle — not a panic.)
//!
//! The fix: PG, the pool, and the Axum server all live on **one dedicated
//! OS thread** running a multi-thread runtime that stays alive for the
//! whole process. Per-test runtimes only ever talk to the server over
//! HTTP (`reqwest`), which is runtime-agnostic for outbound calls. Tests
//! therefore never touch the pool directly — that's deliberate.
//!
//! Each binary picks an ephemeral PG port and a unique temp data dir, so
//! binaries run in parallel without colliding with each other or with a
//! running production instance on the canonical port 5433.
//!
//! Pattern:
//! ```ignore
//! mod common;
//!
//! #[tokio::test]
//! async fn it_works() {
//!     let h = common::boot().await;
//!     let resp = common::get_with_key(&h.client, &common::url(h, "/admin/users"), &h.api_key).await;
//!     assert_eq!(resp.status(), 200);
//! }
//! ```
//!
//! Cold-cache cost: `pg-embed` downloads the pinned PG 15 binaries into the OS
//! cache dir (`%LOCALAPPDATA%/pg-embed/...` on Windows) when they are
//! missing; warm test runs reuse the cached binaries but still pay process
//! startup and migration checks.

// Different test binaries pull in different subsets of these helpers.
// Suppressing dead_code at the module level keeps the noise out of
// `cargo check --tests` without having to litter individual fns with
// `#[allow(dead_code)]`.
#![allow(dead_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::Duration;

use pg_embed::pg_enums::PgAuthMethod;
// Tests use the exact source-pinned package shipped by the desktop app so
// they exercise the same verified acquisition path and share one warm cache.
use pg_embed::pg_fetch::{PgFetchSettings, PG_V15};
use pg_embed::postgres::{PgEmbed, PgSettings};
use sqlx::PgPool;

use olympus_tauri_lib::bootstrap;
use olympus_tauri_lib::server;
use olympus_tauri_lib::state::{self, AppState};

// `common` and `checkpoint_pq_key` both load this file, because some test
// binaries include only one of them.
#[cfg(windows)]
#[path = "owner_only_acl.rs"]
#[allow(clippy::duplicate_mod)]
mod owner_only_acl;

/// Everything a test needs to reach the shared server. Plain, `Send +
/// Sync` data only — the pool and the `PgEmbed` handle deliberately live
/// on the dedicated server thread (see module docs), never here.
pub struct TestHarness {
    pub addr: SocketAddr,
    /// Test-only superuser URL for opening a fresh connection from a per-test
    /// runtime. The long-lived shared pool remains on the dedicated runtime.
    pub database_url: String,
    /// Test administrator's API key, provisioned through the operator route.
    pub api_key: String,
    /// Operator-only key, sent in the `x-admin-key` header.
    pub admin_key: String,
    /// Async client. Built without a runtime (reqwest only needs one when
    /// a request is actually awaited), so each test's own runtime drives
    /// its outbound calls.
    pub client: reqwest::Client,
}

static HARNESS: OnceLock<Result<TestHarness, String>> = OnceLock::new();

/// The harness administrator's password, random per test process so no
/// password is written into the tests. Tests that sign in as that
/// administrator read it from here.
static HARNESS_ADMIN_PASSWORD: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hex::encode(rand::random::<[u8; 16]>()));

/// Email address of the administrator [`boot`] provisions.
pub const HARNESS_ADMIN_EMAIL: &str = "harness-operator@example.test";

/// Password of the administrator [`boot`] provisions.
pub fn harness_admin_password() -> &'static str {
    &HARNESS_ADMIN_PASSWORD
}
static HARNESS_POSTGRES_PROCESS: OnceLock<pg_embed::process::PostgresProcess> = OnceLock::new();
static HARNESS_DATA_ROOT: OnceLock<PathBuf> = OnceLock::new();

const HARNESS_ROOT_MARKER: &str = ".olympus-test-root-v1";
const HARNESS_ROOT_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_STALE_ROOTS_PER_RUN: usize = 32;

/// `atexit` is reached through `libc`, which this crate declares only under
/// `[target.'cfg(unix)'.dependencies]`. Windows does not need it: the
/// kill-on-close Job Object that `pg_embed` assigns the child is already the
/// abrupt-exit fallback, so the hook is unix-only rather than cross-platform.
#[cfg(unix)]
extern "C" fn terminate_harness_postgres_at_exit() {
    if let Some(process) = HARNESS_POSTGRES_PROCESS.get() {
        let _ = process.terminate_force();
    }
    if let Some(data_root) = HARNESS_DATA_ROOT.get() {
        let _ = remove_marked_test_root(data_root);
    }
}

fn arm_harness_process_exit_guard(pg: &PgEmbed) {
    let process = pg
        .process_capability()
        .expect("started test PostgreSQL must expose an exact-process capability");
    HARNESS_POSTGRES_PROCESS
        .set(process)
        .expect("test harness may retain only one PostgreSQL process");
    // The process capability remains the only termination authority. The
    // atexit hook also removes the current marker-authenticated test root;
    // Windows retains its kill-on-close Job as an abrupt-exit fallback.
    #[cfg(unix)]
    if unsafe { libc::atexit(terminate_harness_postgres_at_exit) } != 0 {
        panic!("register exact PostgreSQL process-exit guard");
    }
}

/// Boot — or return the already-booted — shared server for this binary.
///
/// `async` only so existing `common::boot().await` call sites read
/// naturally; the body does no real awaiting. The first call blocks
/// (briefly) on the dedicated server thread's readiness signal; later
/// calls return the cached handle immediately.
///
/// Init is attempted **exactly once** per process, success or failure.
/// `OnceLock::get_or_init` does not poison on a panicking initializer, so
/// wrapping `boot_blocking` directly here would let every subsequent test
/// thread retry it after a first-time failure — each retry re-running
/// `make_data_root()`, which panics on the already-set `HARNESS_DATA_ROOT`
/// static and buries the one real error under ~87 identical, misleading
/// "test harness may create only one data root" panics. Catching the panic
/// and caching it as `Err` makes every call after the first return the
/// original failure message instead.
pub async fn boot() -> &'static TestHarness {
    let result = HARNESS.get_or_init(|| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(boot_blocking)).map_err(|payload| {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "test harness init panicked (non-string payload)".to_string());
            msg
        })
    });
    match result {
        Ok(harness) => harness,
        Err(msg) => panic!("test harness init failed on first attempt: {msg}"),
    }
}

fn boot_blocking() -> TestHarness {
    let (ready_tx, ready_rx) = mpsc::channel::<(SocketAddr, String, String, String)>();

    std::thread::Builder::new()
        .name("olympus-test-server".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("build dedicated test runtime");
            rt.block_on(async move {
                // `_pg` MUST stay bound here so the harness retains its
                // exact-process lifecycle owner alongside the pool and Axum
                // server task. A process-exit guard below terminates that same
                // retained child when this intentionally parked thread does
                // not unwind during normal test-binary shutdown.
                let Booted {
                    _pg,
                    addr,
                    database_url,
                    api_key,
                    admin_key,
                } = init().await;
                ready_tx
                    .send((addr, database_url, api_key, admin_key))
                    .expect("send server-ready signal");
                // Park this runtime forever. The per-test `#[tokio::test]`
                // runtimes come and go; this one — and everything it owns —
                // must outlive all of them.
                std::future::pending::<()>().await;
            });
        })
        .expect("spawn dedicated test-server thread");

    let (addr, database_url, api_key, admin_key) = ready_rx
        .recv()
        .expect("dedicated server thread failed during init");

    TestHarness {
        addr,
        database_url,
        api_key,
        admin_key,
        // `pool_max_idle_per_host(0)` is load-bearing: this one client is
        // shared across every `#[tokio::test]`, and each test runs on its
        // OWN current-thread runtime that is dropped when the test returns.
        // A pooled keep-alive connection binds its hyper dispatch task to
        // whichever runtime first opened it; if a later test reuses that
        // idle connection after the original runtime is gone, the request
        // fails with `hyper::Error(User(DispatchGone))` ("runtime dropped
        // the dispatch task"). Only shows up under parallel `cargo test`
        // (the pre-push `--workspace` gate), not under `--test-threads=1`.
        // Keeping zero idle connections forces a fresh connection per
        // request on the current runtime, so nothing outlives its runtime.
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(0)
            .build()
            .expect("reqwest client"),
    }
}

/// What [`init`] hands back to the dedicated thread. `_pg` is kept alive
/// by the caller; the rest is forwarded to the test side.
struct Booted {
    _pg: PgEmbed,
    addr: SocketAddr,
    database_url: String,
    api_key: String,
    admin_key: String,
}

async fn init() -> Booted {
    // Never infer termination or recursive-deletion authority from a stale
    // test `postmaster.pid`. Test-process cleanup must be explicit; an old
    // mutable PID or pathname is not safe authority.

    // Tests must not interact with the production-mode startup checks
    // (required secrets, placeholder-credential refusal). Force
    // dev mode regardless of what the operator may have set in their shell.
    std::env::set_var("OLYMPUS_ENV", "test");
    // Force an ephemeral Axum port. CLAUDE.md notes tests historically
    // pinned `OLYMPUS_API_PORT=3737`; if that's set in the shell, every
    // parallel test binary would fight over the one port. Unsetting it
    // makes `server::start` bind `127.0.0.1:0`.
    std::env::remove_var("OLYMPUS_API_PORT");
    // Plant an `OLYMPUS_ADMIN_KEY` so `/admin/*` tests can authenticate
    // via the operator path (the bootstrap system user has role 'system',
    // not 'admin', so its API key fails the role check on admin routes).
    let admin_key = "test-admin-key-do-not-use-outside-tests";
    std::env::set_var("OLYMPUS_ADMIN_KEY", admin_key);
    // Keep public registration in its production-like self-service mode. A
    // developer's shell setting must not make privileged-registration tests
    // order- or machine-dependent.
    std::env::remove_var("OLYMPUS_ALLOW_PUBLIC_WRITE_REGISTRATION");
    // Raise the per-IP rate limits out of the way. All ~55 DB tests now run
    // against ONE shared server (one loopback bucket), so the production
    // 60/min general + 30/min registration limits would 429 the suite under
    // parallel load. Read by `AppState::new` below.
    std::env::set_var("OLYMPUS_RATE_LIMIT_PER_MIN", "1000000");
    std::env::set_var("OLYMPUS_REG_RATE_LIMIT_PER_MIN", "1000000");

    let data_root = make_data_root();
    // Each binary owns a different database/log and therefore needs its
    // own retained epoch pin, never an operator pin or shared cwd default.
    let pin_dir = data_root.join("revocation-keys");
    // On Windows the server would create this directory with whatever ACL
    // `%TEMP%` passes down, then refuse it if others may write there.
    #[cfg(windows)]
    {
        std::fs::create_dir(&pin_dir).expect("create revocation pin directory");
        owner_only_acl::restrict_to_current_user(&pin_dir);
    }
    std::env::set_var("OLYMPUS_REVOCATION_PIN_FILE", pin_dir.join("epoch.pin"));
    std::env::set_var("OLYMPUS_CHECKPOINT_PIN_DIR", &pin_dir);
    let pg_port = pick_free_port();
    let pg = start_embedded_pg(&data_root, pg_port).await;
    let database_url = pg.full_db_uri("olympus");
    let pool = open_pool_and_migrate(&pg).await;

    let bootstrap_result = bootstrap::run(&pool)
        .await
        .expect("bootstrap should succeed against a fresh DB");

    let mut state = AppState::new(Some(pool));
    state.dev_seed = bootstrap_result
        .dev_seed
        .map(|seed| std::sync::Arc::new(zeroize::Zeroizing::new(seed)));
    state.credential_pq_key = bootstrap_result.credential_pq_key.clone();
    // Mirrors `startup/` / bin/olympus-server.rs: without this, every
    // redactable upload (any valid-UTF-8 text, PDF, or OOXML body —
    // `zk::segment::detect_format`) 503s under `requires_redaction_blind_secret`
    // because `AppState::new` defaults `redaction_blind_secret` to `None`, and
    // `OLYMPUS_ENV=test` above never gets a chance to fall back to the
    // seed-derived dev secret unless this is wired up explicitly.
    state.redaction_blind_secret =
        state::resolve_redaction_blind_secret(state::secret_bytes(&state.dev_seed));

    state.redaction_pq_key = Some(std::sync::Arc::clone(redaction_test_key()));

    let addr = server::start(state)
        .await
        .expect("axum server should start");

    // Wait for the server to actually accept connections before any test
    // fires — uses a dedicated client so the probe doesn't depend on the
    // per-test client that doesn't exist yet.
    let probe = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("probe client");
    wait_for_ready(&probe, addr).await;

    // The bootstrap system key has no administrative authority. Use the
    // configured operator credential to provision an independent test admin.
    let response = post_admin_json(
        &probe,
        &format!("http://{addr}/auth/admin/users"),
        admin_key,
        &serde_json::json!({
            "email": HARNESS_ADMIN_EMAIL,
            "password": harness_admin_password(),
            "name": "integration test operator",
            "role": "admin",
            "scopes": ["admin", "read", "write", "verify", "prove", "ingest", "commit"],
        }),
    )
    .await;
    assert_eq!(response.status(), 201, "provision integration test admin");
    let api_key = response
        .json::<serde_json::Value>()
        .await
        .expect("admin response")["api_key"]
        .as_str()
        .expect("test admin API key")
        .to_owned();

    Booted {
        _pg: pg,
        addr,
        database_url,
        api_key,
        admin_key: admin_key.to_owned(),
    }
}

fn make_data_root() -> PathBuf {
    let parent = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join("olympus-tests");
    std::fs::create_dir_all(&parent).expect("create test data parent");
    cleanup_stale_test_roots(&parent);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let dir = parent.join(format!("{pid}-{nanos}"));
    std::fs::create_dir_all(&dir).expect("create test data root");
    let marker = format!(
        "Olympus test root v1\n{}\n",
        dir.file_name()
            .and_then(|name| name.to_str())
            .expect("test root name")
    );
    std::fs::write(dir.join(HARNESS_ROOT_MARKER), marker).expect("mark test data root");
    HARNESS_DATA_ROOT
        .set(dir.clone())
        .expect("test harness may create only one data root");
    dir
}

fn cleanup_stale_test_roots(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten().take(MAX_STALE_ROOTS_PER_RUN) {
        let Ok(metadata) = entry.file_type() else {
            continue;
        };
        if !metadata.is_dir() || metadata.is_symlink() {
            continue;
        }
        let marker = entry.path().join(HARNESS_ROOT_MARKER);
        let old_enough = std::fs::symlink_metadata(&marker)
            .ok()
            .filter(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= HARNESS_ROOT_RETENTION);
        if old_enough {
            let _ = remove_marked_test_root(&entry.path());
        }
    }
}

fn remove_marked_test_root(data_root: &Path) -> std::io::Result<()> {
    let name = data_root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| std::io::Error::other("test root has no UTF-8 basename"))?;
    let marker = data_root.join(HARNESS_ROOT_MARKER);
    let marker_metadata = std::fs::symlink_metadata(&marker)?;
    if !marker_metadata.is_file() || marker_metadata.file_type().is_symlink() {
        return Err(std::io::Error::other(
            "test root marker is not a regular file",
        ));
    }
    let expected = format!("Olympus test root v1\n{name}\n");
    if std::fs::read_to_string(marker)? != expected {
        return Err(std::io::Error::other(
            "test root marker does not match its directory",
        ));
    }
    std::fs::remove_dir_all(data_root)
}

/// Bind-and-release trick: ask the kernel for any free port, grab it, drop
/// the listener so pg_embed can claim it. Tiny TOCTOU window between drop
/// and PG bind, but the alternative (port-scanning a fixed range) is much
/// more fragile under parallel `cargo test`.
fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    l.local_addr().expect("local addr").port()
}

/// Per-run record that pg_embed already failed to download PostgreSQL.
///
/// nextest runs every test in its own process, so the in-process `HARNESS`
/// cache cannot carry a failed boot to the next test. Without this, every
/// embedded-PG test repeats pg_embed's full download retry (~2 min), and the
/// `embedded-postgres` test group runs them one at a time: one Maven Central
/// `429` burst kept a CI job in `cargo nextest` for over four hours before it
/// was cancelled.
///
/// Keyed on `NEXTEST_RUN_ID`, so the record never outlives the run that wrote
/// it, and inert without it: under plain `cargo test` a binary is one process
/// and `HARNESS` already replays its first failure.
fn download_failure_record() -> Option<PathBuf> {
    let run_id = std::env::var("NEXTEST_RUN_ID").ok()?;
    if run_id.is_empty()
        || !run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    Some(
        std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
            .join("olympus-tests")
            .join(format!("pg-download-failed-{run_id}")),
    )
}

fn earlier_download_failure() -> Option<String> {
    let path = download_failure_record()?;
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn record_download_failure(error: &str) {
    use std::io::Write;
    let Some(path) = download_failure_record() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // `create_new` is O_CREAT|O_EXCL: it never follows a pre-planted symlink,
    // and when several tests fail at once the first one's error is kept.
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        let _ = file.write_all(error.as_bytes());
    }
}

async fn start_embedded_pg(data_root: &std::path::Path, port: u16) -> PgEmbed {
    if let Some(first) = earlier_download_failure() {
        panic!(
            "PG setup (initdb): not retrying the PostgreSQL download, because an \
             earlier test in this nextest run already failed it: {first}"
        );
    }
    let data_dir = data_root.join("olympus-pg");
    let settings = PgSettings {
        database_dir: data_dir.clone(),
        port,
        user: "olympus".into(),
        password: "olympus".into(),
        auth_method: PgAuthMethod::Plain,
        // Keep the fresh cluster for post-failure inspection. Test teardown
        // must not infer delete or termination authority from a mutable path.
        persistent: true,
        timeout: Some(Duration::from_secs(60)),
        migration_dir: None,
    };
    let fetch = PgFetchSettings {
        version: PG_V15,
        ..Default::default()
    };
    let mut pg = PgEmbed::new(settings, fetch).await.expect("PgEmbed::new");
    if let Err(error) = pg.setup().await {
        if matches!(error, pg_embed::pg_errors::Error::DownloadFailure(_)) {
            record_download_failure(&format!("{error:?}"));
        }
        panic!("PG setup (initdb): {error:?}");
    }
    // MUST mirror `src-tauri/src/db/embedded.rs::patch_pg_conf` and run BEFORE
    // `start_db()`. On Windows with Hyper-V/WSL, postgres resolving
    // "localhost" tries ::1 first, hits "Permission denied", and
    // `start_db()` HANGS instead of falling through to 127.0.0.1.
    // Forcing `listen_addresses = '127.0.0.1'` skips the IPv6 attempt.
    // (Skipping this patch is what made the first harness draft hang
    // indefinitely on PG startup.)
    patch_pg_conf(&data_dir, port).expect("patch postgresql.conf");
    pg.start_db().await.expect("PG start_db");
    arm_harness_process_exit_guard(&pg);
    if !pg
        .database_exists("olympus")
        .await
        .expect("database_exists")
    {
        pg.create_database("olympus")
            .await
            .expect("create_database");
    }
    pg
}

/// Append loopback-only `listen_addresses` + the chosen `port` to the
/// freshly-`initdb`'d cluster's `postgresql.conf`. Idempotent — guards on
/// the marker line so a re-run doesn't duplicate it. Mirrors
/// `src-tauri/src/db/embedded.rs::patch_pg_conf` (kept as a private copy here so the
/// test harness doesn't force that fn to become `pub`).
fn patch_pg_conf(data_dir: &std::path::Path, port: u16) -> std::io::Result<()> {
    use std::io::Write;
    let conf = data_dir.join("postgresql.conf");
    let existing = std::fs::read_to_string(&conf).unwrap_or_default();
    if !existing.contains("listen_addresses = '127.0.0.1'") {
        let patch = format!(
            "\n# Olympus tests: use only the ephemeral IPv4 listener\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = ''\n"
        );
        let mut f = std::fs::OpenOptions::new().append(true).open(&conf)?;
        f.write_all(patch.as_bytes())?;
    }
    Ok(())
}

async fn open_pool_and_migrate(pg: &PgEmbed) -> PgPool {
    let url = pg.full_db_uri("olympus");
    let pool = PgPool::connect(&url).await.expect("pool connect");
    sqlx::migrate!("../migrations")
        .run(&pool)
        .await
        .expect("migrations");
    pool
}

async fn wait_for_ready(client: &reqwest::Client, addr: SocketAddr) {
    let url = format!("http://{addr}/health");
    let mut last = None;
    for attempt in 0..10u64 {
        tokio::time::sleep(Duration::from_millis(10 * (1 << attempt))).await;
        match client.get(&url).send().await {
            // Only a 2xx means the server is actually ready. A non-2xx
            // (e.g. 503 while the DB pool is still warming) means it
            // answered but isn't serving yet — keep retrying instead of
            // handing tests a half-ready server.
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => last = Some(format!("/health returned {}", resp.status())),
            Err(e) => last = Some(e.to_string()),
        }
    }
    panic!("server never became ready: {last:?}");
}

// ── Per-test helpers ─────────────────────────────────────────────────────────

/// Build a `http://addr<path>` URL for a known-good route.
pub fn url(h: &TestHarness, path: &str) -> String {
    format!("http://{}{}", h.addr, path)
}

/// GET with an API key.
pub async fn get_with_key(client: &reqwest::Client, url: &str, api_key: &str) -> reqwest::Response {
    client
        .get(url)
        .header("x-api-key", api_key)
        .send()
        .await
        .expect("GET")
}

/// POST JSON with an API key.
pub async fn post_json_with_key(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    client
        .post(url)
        .header("x-api-key", api_key)
        .json(body)
        .send()
        .await
        .expect("POST")
}

/// POST JSON without auth — for unauth/401 assertions.
pub async fn post_json_no_auth(
    client: &reqwest::Client,
    url: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    client.post(url).json(body).send().await.expect("POST")
}

/// DELETE with an API key.
pub async fn delete_with_key(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
) -> reqwest::Response {
    client
        .delete(url)
        .header("x-api-key", api_key)
        .send()
        .await
        .expect("DELETE")
}

/// PATCH JSON with an API key.
pub async fn patch_json_with_key(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    client
        .patch(url)
        .header("x-api-key", api_key)
        .json(body)
        .send()
        .await
        .expect("PATCH")
}

/// Register a fresh user via `POST /auth/register` and return
/// `(user_id, api_key)`.
///
/// The shared harness always configures `OLYMPUS_ADMIN_KEY`, so public
/// registration is deterministically self-service: every returned account has
/// `role = 'user'` and read/verify scopes regardless of test ordering.
pub async fn register_user(h: &TestHarness, slug: &str) -> (String, String) {
    let email = format!("{}@example.com", unique_id(slug));
    let resp = post_json_no_auth(
        &h.client,
        &url(h, "/auth/register"),
        &serde_json::json!({
            "email": email,
            "password": "correct-horse-battery-staple",
            "name": "default",
            "scopes": ["read", "verify"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 201, "register_user({slug}) expected 201");
    let body: serde_json::Value = resp.json().await.expect("register JSON");
    let user_id = body["user_id"].as_str().expect("user_id").to_owned();
    let api_key = body["api_key"].as_str().expect("api_key").to_owned();
    (user_id, api_key)
}

// ── Admin-key variants ───────────────────────────────────────────────────────
// `/admin/*` routes go through `require_admin_auth`, which accepts the
// operator-only `x-admin-key` header as the env-gated bypass of the
// role/scope check. Tests for admin routes use these instead of the
// `_with_key` family above.

pub async fn get_admin(client: &reqwest::Client, url: &str, admin_key: &str) -> reqwest::Response {
    client
        .get(url)
        .header("x-admin-key", admin_key)
        .send()
        .await
        .expect("GET")
}

pub async fn post_admin_json(
    client: &reqwest::Client,
    url: &str,
    admin_key: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    client
        .post(url)
        .header("x-admin-key", admin_key)
        .json(body)
        .send()
        .await
        .expect("POST")
}

pub async fn patch_admin_json(
    client: &reqwest::Client,
    url: &str,
    admin_key: &str,
    body: &serde_json::Value,
) -> reqwest::Response {
    client
        .patch(url)
        .header("x-admin-key", admin_key)
        .json(body)
        .send()
        .await
        .expect("PATCH")
}

pub async fn delete_admin(
    client: &reqwest::Client,
    url: &str,
    admin_key: &str,
) -> reqwest::Response {
    client
        .delete(url)
        .header("x-admin-key", admin_key)
        .send()
        .await
        .expect("DELETE")
}

/// Generate a unique-per-test holder key suffix so tests inside the same
/// binary don't collide on UNIQUE constraints when running in parallel.
pub fn unique_id(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

/// Stable synthetic redaction signer for the HTTP harness and its relying-party pins.
pub fn redaction_test_key(
) -> &'static std::sync::Arc<olympus_crypto::signature_envelope::SlhDsaSigningKey> {
    use olympus_crypto::signature_envelope::SlhDsaSigningKey;
    static KEY: std::sync::LazyLock<std::sync::Arc<SlhDsaSigningKey>> =
        std::sync::LazyLock::new(|| {
            std::sync::Arc::new(SlhDsaSigningKey::from_seeds(
                &[41; 32], &[42; 32], &[43; 32],
            ))
        });
    &KEY
}
