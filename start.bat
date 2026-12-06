@echo off
:: Olympus Ledger launcher (Windows).
::
:: Mirrors start.sh: loads .env, pins the API port, builds the release
:: binary if missing, then runs it.
::
:: Usage: start.bat
::
:: To skip the build (e.g. you're iterating with `cargo tauri dev` and
:: only want to launch a pre-built binary): set NO_BUILD=1 before running.
::
:: Stale-postgres recovery (a postmaster.pid left by an unclean exit) is
:: handled inside the app itself (src-tauri/src/db.rs::try_init_embedded),
:: so the launcher doesn't need to clean it up.
setlocal
cd /d "%~dp0"

set "EXE=target\release\olympus-desktop.exe"

:: ── Load ./.env if the user has one (env-var overrides for keys, port, etc.) ──
:: Plain KEY=VALUE lines only (comments starting with # are skipped) — same
:: contract as start.sh. Values are taken verbatim; don't quote them in .env.
::
:: OLYMPUS_ENV is the one deliberate exception to ".env wins". It selects the
:: fail-closed production gates, so a caller who asks for production explicitly
:: must not be downgraded by a development .env sitting in the working tree.
:: Remember what the caller passed and restore it after loading.
set "OLYMPUS_ENV_FROM_CALLER=%OLYMPUS_ENV%"
if exist ".env" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in (".env") do (
        if not "%%A"=="" if not "%%B"=="" set "%%A=%%B"
    )
)
if defined OLYMPUS_ENV_FROM_CALLER set "OLYMPUS_ENV=%OLYMPUS_ENV_FROM_CALLER%"
set "OLYMPUS_ENV_FROM_CALLER="

:: ── Pin the API port so curl/scripts can find it without inspecting Tauri IPC ─
:: Users can override in .env or in their shell.
if not defined OLYMPUS_API_PORT set "OLYMPUS_API_PORT=3737"

:: ── Default to development mode ───────────────────────────────────────────────
:: An unset OLYMPUS_ENV means *production* (src-tauri\src\env.rs::is_production
:: fails closed on Unset). That is the right default for a deployment and the
:: wrong one for a fresh clone: build.rs writes PLACEHOLDER stubs into
:: proofs\keys\, so a production start exits 2 with "refuses to start with
:: placeholder ZK artifacts" before the window ever opens. This launcher is the
:: demo and development path, so it defaults to development - and leaves any
:: defined value alone, so setting OLYMPUS_ENV=production before running
:: start.bat still gets every fail-closed gate (the caller's value survives
:: .env; see the restore above). (cmd cannot hold an empty variable:
:: `set "OLYMPUS_ENV="` undefines it, so there is no empty case.)
if not defined OLYMPUS_ENV set "OLYMPUS_ENV=development"
if /i "%OLYMPUS_ENV%"=="development" goto :devnotice
if /i "%OLYMPUS_ENV%"=="dev" goto :devnotice
goto :afterdevnotice
:devnotice
echo [Olympus] OLYMPUS_ENV=%OLYMPUS_ENV% - production startup gates are off.
echo [Olympus] A production run needs a real Groth16 ceremony bundle.
echo [Olympus] That ceremony is retired (ADR-0045) and its PTAU is no
echo [Olympus] longer published, so a fresh clone cannot satisfy those
echo [Olympus] gates - see docs/quickstart.md.
:afterdevnotice

:: ── Build if binary is missing ────────────────────────────────────────────────
if exist "%EXE%" goto :launch
if defined NO_BUILD goto :missing

where cargo >nul 2>nul
if errorlevel 1 (
    echo [Olympus] ERROR: cargo not found in PATH. Install Rust via https://rustup.rs/
    pause
    exit /b 1
)
cargo tauri --help >nul 2>nul
if errorlevel 1 (
    echo [Olympus] Installing tauri-cli ^(cargo install tauri-cli^)...
    cargo install tauri-cli --version "^2" --locked
)
echo [Olympus] Building production release (cargo tauri build --no-bundle)...
cargo tauri build --no-bundle
if errorlevel 1 (
    echo [Olympus] Build failed. See output above.
    pause
    exit /b 1
)

:missing
if not exist "%EXE%" (
    echo [Olympus] ERROR: binary not at %EXE%. Unset NO_BUILD or run cargo tauri build manually.
    pause
    exit /b 1
)

:launch
echo [Olympus] Starting Olympus Ledger (API on port %OLYMPUS_API_PORT%)...
start "" "%EXE%"
