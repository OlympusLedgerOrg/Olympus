// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Tool for ADR-0041 trust-list transition files. `init-genesis`,
//! `status`, `stage`, `accept` and `reconstruct` open a node's database; every
//! other command works on files alone.
//!
//! ```text
//! olympus-trust inspect --file <transition.json>
//! olympus-trust sign    --file <transition.json> --key <trust key file> --out <signed.json>
//! olympus-trust verify  --file <transition.json> [--previous <predecessor.json>] [--allow-local-only]
//! olympus-trust init-genesis --file <genesis.json> --data-dir <node data dir>
//!     --confirm-snapshot-digest <hex> --confirm-approval-message <hex>
//! olympus-trust import-pins --template <genesis.json> --out <genesis.json>
//!     [--credential-pins <file>] [--checkpoint-pins <file>] --compatibility-import
//! olympus-trust status [--data-dir <node data dir>] [--development-rules]
//! olympus-trust stage  --file <signed.json> [--data-dir <node data dir>] [--development-rules]
//! olympus-trust accept --candidate <id> [--data-dir <node data dir>] [--development-rules]
//! olympus-trust reconstruct --out-dir <new dir> [--data-dir <node data dir>] [--development-rules]
//! ```
//!
//! * `inspect` prints the snapshot digest and the exact 32-byte message an
//!   approval signs, for the operator to compare before anyone signs. For a
//!   genesis file it also prints the genesis approval policy (profile,
//!   threshold and every signer key), so the operator can review the
//!   authorization set itself. There is no separate policy digest: the
//!   genesis `approval_message` binds the snapshot digest, the full snapshot
//!   body and this policy (ADR-0041 §8), so confirming it confirms all three.
//! * `sign` adds one approval with a `trust` key file from
//!   `olympus-pq-keygen --purpose trust`. It never overwrites a file, and
//!   refuses (creating nothing) when the signed file would exceed the
//!   4 MiB every command here reads.
//! * `verify` runs the node's staging checks against the predecessor
//!   snapshot you supply (another transition file). It proves the file is a
//!   valid successor of that snapshot, not that the snapshot is a node's
//!   accepted tip. Production rules apply unless `--allow-local-only`.
//!   Freshness limits come from `OLYMPUS_TRUST_LIST_MAX_AGE_SECS` and
//!   `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS`, as on the node.
//! * `init-genesis` installs a signed genesis file as the node's first
//!   accepted snapshot (ADR-0041 §8). Stop the node first: it opens the
//!   node's embedded database, whose instance lock refuses while the node
//!   runs. The two `--confirm-*` values are the ones `inspect` prints, and
//!   both must match. It refuses an external `DATABASE_URL`, where it cannot
//!   prove exclusive access, a data directory holding no initialised
//!   cluster (checked again under the instance lock; it never runs
//!   `initdb`), and any node that already has an accepted chain. The node activates the genesis at its next start once the
//!   signed `activation_at` has passed. Production rules follow the node's
//!   `OLYMPUS_ENV`.
//! * `import-pins` turns the legacy `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` /
//!   `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` pins (each file holds one
//!   variable's JSON value) into issuer entries of an unsigned genesis
//!   template, writing a new unsigned genesis file to sign. Windows are
//!   clamped to the snapshot's lifetime; `trust::import` documents every
//!   rule. ADR-0041 §8 makes this compatibility import opt-in, loud and
//!   non-production: it needs `--compatibility-import`, warns on stderr, and
//!   refuses when the node's production gates are on. That refusal is this
//!   process's own check, not cryptographic provenance: the file it writes is
//!   an ordinary V2 genesis file, indistinguishable from one written by hand,
//!   so `init-genesis` cannot refuse it for its origin. Keeping imported
//!   files out of the production ceremony is the signers' procedure. The
//!   warning also says that accepting the genesis does not yet narrow the
//!   pin variables (ADR-0041 step 6).
//!
//! * `status` shows a node's accepted trust list: the Active snapshot with
//!   every role's policy and issuers, any accepted successor still pending,
//!   and which snapshot a node started now would serve, predicted with
//!   startup's own checks. It writes no trust state and works whether or not the node is
//!   running. `--data-dir` names a node with the embedded database: a running
//!   node's is read over a second local connection, and a stopped node's is
//!   started and stopped again, which applies pending migrations as a node
//!   start would. Without it, `DATABASE_URL` names the external database.
//!   Production rules always apply unless `--development-rules` is given, so
//!   neither an unset nor a development `OLYMPUS_ENV` relaxes them; the flag
//!   is refused where `OLYMPUS_ENV` asks for production. The freshness limits
//!   come from the same variables as on the node: set them to its values.
//! * `stage` validates a signed rotation file against the node's accepted
//!   list and stores it as a candidate, printing the ID `accept` needs. It
//!   changes no trust decision and reserves no sequence number.
//! * `accept` commits the node to a staged candidate. It prints the current
//!   list, the new sequence number and what changes for each role, then waits
//!   for the snapshot digest to be typed at a terminal: use the one the
//!   signers compared with `inspect`, not one read from this node. An
//!   accepted sequence number can never be given to another snapshot, and one
//!   that never activates blocks every later rotation, so a snapshot that
//!   would be stale by the time the node activates it is refused. The
//!   node activates the snapshot itself, never before the signed
//!   `activation_at`: within a minute while running, otherwise at its next
//!   start. There is no command to activate one early.
//!
//! * `reconstruct` rebuilds the accepted list from the database, checking
//!   every digest, link and approval again, and writes each accepted
//!   transition back out as its signed file, `<sequence>-<kind>.json`, in a
//!   directory it creates. The directory appears under its name only when
//!   every file is complete. Keep them off the host: they are the predecessor
//!   for `verify --previous`, the starting point for the next rotation, and
//!   the record of what a restored older database has lost.
//!
//! `stage` and `accept` find the node and choose the rules as `status` does,
//! require both freshness limits under production rules, and refuse genesis
//! (`init-genesis` installs it) and recovery files (not supported yet).
//!
//! Exit status: 0 success, 1 the file does not verify or cannot be signed,
//! or the node refuses it, or (`status`) the node would not serve its trust
//! list as it stands, 2 usage or input error.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use olympus_crypto::trust_list::{snapshot_digest_v2, TrustTransitionKind};
use olympus_crypto::trust_wire::{TrustTransitionFileV2, TrustTransitionFileWireV2};
use olympus_tauri_lib::db::EmbeddedAccess;
use olympus_tauri_lib::trust::offline::{add_approval, approval_message};
use olympus_tauri_lib::trust::report::{chain_report, successor_changes, timestamp, TrustRules};
use olympus_tauri_lib::trust::{
    accept_candidate, check_successor, load_accepted_chain, load_accepted_files, load_candidate,
    open_candidates, stage_candidate, validate_transition_offline, AcceptedChain, AcceptedLink,
    TrustFreshnessConfig, TrustTransitionError,
};
use rand::RngCore;
use sqlx::PgPool;

/// Approvals are ~60 KB of hex each; 4 MiB holds a full 16-signer file.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

const USAGE: &str = "usage:
  olympus-trust inspect --file <transition.json>
  olympus-trust sign    --file <transition.json> --key <trust key file> --out <signed.json>
  olympus-trust verify  --file <transition.json> [--previous <predecessor.json>] [--allow-local-only]
  olympus-trust init-genesis --file <genesis.json> --data-dir <node data dir>
      --confirm-snapshot-digest <hex> --confirm-approval-message <hex>
  olympus-trust import-pins --template <genesis.json> --out <genesis.json>
      [--credential-pins <file>] [--checkpoint-pins <file>] --compatibility-import
  olympus-trust status [--data-dir <node data dir>] [--development-rules]
  olympus-trust stage  --file <signed.json> [--data-dir <node data dir>] [--development-rules]
  olympus-trust accept --candidate <id> [--data-dir <node data dir>] [--development-rules]
  olympus-trust reconstruct --out-dir <new dir> [--data-dir <node data dir>] [--development-rules]";

struct Args {
    file: Option<PathBuf>,
    key: Option<PathBuf>,
    out: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    previous: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    confirm_snapshot_digest: Option<PathBuf>,
    confirm_approval_message: Option<PathBuf>,
    template: Option<PathBuf>,
    credential_pins: Option<PathBuf>,
    checkpoint_pins: Option<PathBuf>,
    candidate: Option<PathBuf>,
    allow_local_only: bool,
    compatibility_import: bool,
    development_rules: bool,
}

fn parse(args: &[std::ffi::OsString]) -> Result<Args, String> {
    let mut parsed = Args {
        file: None,
        key: None,
        out: None,
        out_dir: None,
        previous: None,
        data_dir: None,
        confirm_snapshot_digest: None,
        confirm_approval_message: None,
        template: None,
        credential_pins: None,
        checkpoint_pins: None,
        candidate: None,
        allow_local_only: false,
        compatibility_import: false,
        development_rules: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let slot = match arg.to_str() {
            Some("--file") => &mut parsed.file,
            Some("--key") => &mut parsed.key,
            Some("--out") => &mut parsed.out,
            Some("--out-dir") => &mut parsed.out_dir,
            Some("--previous") => &mut parsed.previous,
            Some("--data-dir") => &mut parsed.data_dir,
            Some("--confirm-snapshot-digest") => &mut parsed.confirm_snapshot_digest,
            Some("--confirm-approval-message") => &mut parsed.confirm_approval_message,
            Some("--template") => &mut parsed.template,
            Some("--credential-pins") => &mut parsed.credential_pins,
            Some("--checkpoint-pins") => &mut parsed.checkpoint_pins,
            Some("--candidate") => &mut parsed.candidate,
            Some("--allow-local-only") if !parsed.allow_local_only => {
                parsed.allow_local_only = true;
                continue;
            }
            Some("--compatibility-import") if !parsed.compatibility_import => {
                parsed.compatibility_import = true;
                continue;
            }
            Some("--development-rules") if !parsed.development_rules => {
                parsed.development_rules = true;
                continue;
            }
            other => return Err(format!("unknown or repeated argument {other:?}")),
        };
        if slot.is_some() {
            return Err(format!("{} may only be given once", arg.to_string_lossy()));
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("{} requires a value", arg.to_string_lossy()))?;
        *slot = Some(PathBuf::from(value));
    }
    Ok(parsed)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "{} is larger than {MAX_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

fn read_file(path: &Path) -> Result<TrustTransitionFileV2, String> {
    let bytes = read_bytes(path)?;
    let wire: TrustTransitionFileWireV2 =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    wire.try_into_file()
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn inspect(args: &Args) -> Result<ExitCode, String> {
    let path = args.file.as_deref().ok_or("inspect needs --file")?;
    let file = read_file(path)?;
    let (kind, message) = approval_message(&file).map_err(|e| e.to_string())?;
    let snapshot = &file.snapshot;
    println!("kind: {}", file.kind.wire_tag());
    println!("sequence: {}", snapshot.sequence);
    println!(
        "previous_snapshot_digest: {}",
        snapshot
            .previous_snapshot_digest
            .map(hex::encode)
            .unwrap_or_else(|| "none".to_owned())
    );
    println!(
        "snapshot_digest: {}",
        hex::encode(snapshot_digest_v2(snapshot))
    );
    println!("issued_at: {}", snapshot.issued_at);
    println!("activation_at: {}", snapshot.activation_at);
    println!("expires_at: {}", snapshot.expires_at);
    println!(
        "active_roles: {}",
        snapshot
            .active_roles
            .iter()
            .map(|r| r.wire_tag())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if let Some((role, reason)) = file.recovery {
        println!(
            "recovery: role {} reason {}",
            role.wire_tag(),
            reason.wire_tag()
        );
    }
    println!(
        "approval_context: {}",
        String::from_utf8_lossy(kind.context())
    );
    println!("approval_message: {}", hex::encode(message));
    if let Some(policy) = &file.genesis_approval_policy {
        println!("genesis_approval_policy:");
        println!("  profile: {}", policy.profile.wire_tag());
        println!("  threshold: {}", policy.threshold);
        println!("  signers: {}", policy.signers.len());
        for signer in &policy.signers {
            println!("    {} {}", signer.suite, hex::encode(&signer.public_key));
        }
        println!(
            "note: approval_message binds snapshot_digest, the snapshot body and \
             this policy; there is no separate policy digest"
        );
    }
    println!("approvals_present: {}", file.approvals.len());
    Ok(ExitCode::SUCCESS)
}

fn sign(args: &Args) -> Result<ExitCode, String> {
    let (Some(path), Some(key_path), Some(out)) = (
        args.file.as_deref(),
        args.key.as_deref(),
        args.out.as_deref(),
    ) else {
        return Err("sign needs --file, --key and --out".to_owned());
    };
    let file = read_file(path)?;
    let key = olympus_tauri_lib::anchoring::checkpoint_pq::load_trust_signing_key(key_path)?;
    let mut randomizer = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("signing randomness: {e}"))?;
    let signed = match add_approval(&file, &key, &randomizer) {
        Ok(signed) => signed,
        Err(e) => {
            eprintln!("error: {e}");
            return Ok(ExitCode::from(1));
        }
    };
    // Never replaces an existing file, signed or not, and never writes one
    // that the next `sign`, `verify` or `init-genesis` could not read.
    write_new(out, &signed)?;
    let (_, message) = approval_message(&signed).map_err(|e| e.to_string())?;
    println!("approved message {}", hex::encode(message));
    println!("approvals_present: {}", signed.approvals.len());
    println!("wrote {}", out.display());
    Ok(ExitCode::SUCCESS)
}

fn verify(args: &Args) -> Result<ExitCode, String> {
    let path = args.file.as_deref().ok_or("verify needs --file")?;
    let file = read_file(path)?;
    let previous = args.previous.as_deref().map(read_file).transpose()?;
    let config = TrustFreshnessConfig::from_env();
    match validate_transition_offline(
        previous.as_ref().map(|p| &p.snapshot),
        &file,
        now(),
        &config,
        !args.allow_local_only,
    ) {
        Ok(ok) => {
            println!(
                "VALID {} sequence {}",
                file.kind.wire_tag(),
                file.snapshot.sequence
            );
            println!("snapshot_digest: {}", hex::encode(ok.digest));
            println!("authorization: {}", ok.authorization);
            println!("verification: {}", ok.verification);
            if previous.is_some() {
                println!(
                    "note: checked against the predecessor you supplied, not a node's accepted chain"
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("INVALID: {e}");
            Ok(ExitCode::from(1))
        }
    }
}

fn hex32(value: Option<&Path>, flag: &str) -> Result<[u8; 32], String> {
    let text = value
        .and_then(Path::to_str)
        .ok_or_else(|| format!("{flag} is required"))?;
    let mut out = [0u8; 32];
    if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{flag} must be 64 lowercase hex characters"));
    }
    hex::decode_to_slice(text, &mut out)
        .map_err(|_| format!("{flag} must be 64 lowercase hex characters"))?;
    Ok(out)
}

fn init_genesis(args: &Args) -> Result<ExitCode, String> {
    use olympus_tauri_lib::trust::genesis::{install_genesis, GenesisConfirmation};
    let path = args.file.as_deref().ok_or("init-genesis needs --file")?;
    let data_dir = args
        .data_dir
        .as_deref()
        .ok_or("init-genesis needs --data-dir (the node's OLYMPUS_DATA_DIR)")?;
    if args.allow_local_only {
        return Err(
            "--allow-local-only applies to verify only; init-genesis follows \
                    the node's OLYMPUS_ENV"
                .to_owned(),
        );
    }
    if std::env::var_os("DATABASE_URL").is_some() {
        return Err(
            "DATABASE_URL is set: init-genesis runs only against the embedded \
                    database, whose instance lock proves no node is using it"
                .to_owned(),
        );
    }
    let confirmed = GenesisConfirmation {
        snapshot_digest: hex32(
            args.confirm_snapshot_digest.as_deref(),
            "--confirm-snapshot-digest",
        )?,
        approval_message: hex32(
            args.confirm_approval_message.as_deref(),
            "--confirm-approval-message",
        )?,
    };
    let file = read_file(path)?;
    // Refuse a wrong confirmation before starting the database.
    if let Err(e) = olympus_tauri_lib::trust::genesis::check_confirmation(&file, &confirmed) {
        println!("REFUSED: {e}");
        return Ok(ExitCode::from(1));
    }
    // Never initialise a fresh cluster: a mistyped path must not end with a
    // genesis installed in a database no node uses. This early check gives a
    // clear message; `open_existing_embedded` repeats it under the instance
    // lock, which is the check that counts.
    let cluster = data_dir.join("olympus-pg");
    if !std::fs::symlink_metadata(cluster.join("PG_VERSION")).is_ok_and(|m| m.is_file()) {
        return Err(format!(
            "{} holds no initialised node database (no olympus-pg/PG_VERSION); \
             start the node once to create it, stop it, then run init-genesis",
            data_dir.display()
        ));
    }
    let is_prod = olympus_tauri_lib::state::enforces_production_gates();
    let config = TrustFreshnessConfig::from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    runtime.block_on(async {
        let mut db = olympus_tauri_lib::db::open_existing_embedded(data_dir)
            .await
            .map_err(|e| format!("embedded database: {e}"))?;
        let result = install_genesis(&db.pool, &file, &confirmed, now(), &config, is_prod).await;
        db.pool.close().await;
        if let Err(e) = db.pg.stop_db().await {
            eprintln!("warning: embedded postgres did not stop cleanly: {e}");
        }
        match result {
            Ok(link) => {
                println!("ACCEPTED genesis sequence {}", link.sequence);
                println!("snapshot_digest: {}", hex::encode(link.digest));
                println!("activation_at: {}", link.activation_at);
                println!("The node activates it at its next start once activation_at has passed.");
                Ok(ExitCode::SUCCESS)
            }
            Err(e) => {
                println!("REFUSED: {e}");
                Ok(ExitCode::from(1))
            }
        }
    })
}

/// The rules a node command applies: production, unless the operator asks for
/// development rules by flag. `OLYMPUS_ENV` alone never relaxes them.
fn node_rules(args: &Args) -> Result<TrustRules, String> {
    if args.development_rules
        && std::env::var_os("OLYMPUS_ENV").is_some()
        && olympus_tauri_lib::state::enforces_production_gates()
    {
        return Err(
            "--development-rules is refused: OLYMPUS_ENV asks for production rules".to_owned(),
        );
    }
    let rules = TrustRules {
        production: !args.development_rules,
        freshness: TrustFreshnessConfig::from_env(),
    };
    let name = if rules.production {
        "production"
    } else {
        "development (--development-rules)"
    };
    println!("rules: {name}");
    Ok(rules)
}

/// A node's database, opened whether or not the node is running.
enum NodeDb {
    Embedded(EmbeddedAccess),
    External(PgPool),
}

impl NodeDb {
    async fn open(data_dir: Option<&Path>, production: bool) -> Result<Self, String> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) => Some(url),
            Err(std::env::VarError::NotPresent) => None,
            Err(e) => return Err(format!("DATABASE_URL: {e}")),
        };
        match (data_dir, url) {
            (Some(_), Some(_)) => Err("--data-dir names an embedded database but DATABASE_URL is \
                 set; unset it, or omit --data-dir to use the external database"
                .to_owned()),
            (None, None) => Err("name the node: --data-dir (its OLYMPUS_DATA_DIR), or \
                 DATABASE_URL for an external database"
                .to_owned()),
            (Some(dir), None) => olympus_tauri_lib::db::open_or_attach_embedded(dir)
                .await
                .map(Self::Embedded)
                .map_err(|e| e.to_string()),
            (None, Some(url)) => olympus_tauri_lib::db::attach_external(&url, production)
                .await
                .map(Self::External)
                .map_err(|e| e.to_string()),
        }
    }

    fn describe(&self) -> &'static str {
        match self {
            Self::Embedded(EmbeddedAccess::Stopped(_)) => "embedded, node stopped",
            Self::Embedded(EmbeddedAccess::Running(_)) => "embedded, node running",
            Self::External(_) => "external (DATABASE_URL)",
        }
    }

    fn pool(&self) -> &PgPool {
        match self {
            Self::Embedded(EmbeddedAccess::Stopped(db)) => &db.pool,
            Self::Embedded(EmbeddedAccess::Running(pool)) | Self::External(pool) => pool,
        }
    }

    /// Disconnect, and stop the cluster only if this process started it.
    async fn close(self) {
        self.pool().close().await;
        if let Self::Embedded(EmbeddedAccess::Stopped(mut db)) = self {
            if let Err(e) = db.pg.stop_db().await {
                eprintln!("warning: embedded postgres did not stop cleanly: {e}");
            }
        }
    }
}

/// Open the node's database, run `command` on it, and close it whatever the
/// outcome. `None` means the trust store refused, and the reason is printed
/// (exit 1); an error is a usage or database error (exit 2).
fn with_node<T>(
    args: &Args,
    rules: &TrustRules,
    command: impl AsyncFnOnce(&PgPool) -> Result<T, NodeError>,
) -> Result<Option<T>, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    runtime.block_on(async {
        let db = NodeDb::open(args.data_dir.as_deref(), rules.production).await?;
        println!("database: {}", db.describe());
        let result = command(db.pool()).await;
        db.close().await;
        match result {
            Ok(done) => Ok(Some(done)),
            Err(NodeError::Input(e)) => Err(e),
            Err(NodeError::Trust(TrustTransitionError::Db(e))) => Err(format!("database: {e}")),
            Err(NodeError::Trust(e)) => {
                println!("REFUSED: {e}");
                Ok(None)
            }
        }
    })
}

const REFUSED: u8 = 1;

/// Why a command on a node's database stopped.
enum NodeError {
    Input(String),
    Trust(TrustTransitionError),
}

impl From<TrustTransitionError> for NodeError {
    fn from(e: TrustTransitionError) -> Self {
        Self::Trust(e)
    }
}

fn print_report(chain: &AcceptedChain, rules: &TrustRules) -> bool {
    let report = chain_report(chain, now(), rules);
    for line in &report.lines {
        println!("{line}");
    }
    for problem in &report.problems {
        println!("PROBLEM: {problem}");
    }
    report.problems.is_empty()
}

fn status(args: &Args) -> Result<ExitCode, String> {
    let rules = node_rules(args)?;
    let healthy = with_node(args, &rules, async |pool| {
        let chain = match load_accepted_chain(pool).await {
            Err(e) if !matches!(e, TrustTransitionError::Db(_)) => {
                println!("PROBLEM: the accepted chain does not verify: {e}");
                return Ok(false);
            }
            chain => chain?,
        };
        let healthy = print_report(&chain, &rules);
        for staged in open_candidates(pool).await? {
            println!(
                "staged: candidate {} sequence {} snapshot_digest {}",
                staged.candidate_id, staged.next_sequence, staged.next_snapshot_digest
            );
        }
        Ok(healthy)
    })?;
    Ok(match healthy {
        Some(true) => ExitCode::SUCCESS,
        _ => ExitCode::from(REFUSED),
    })
}

/// [`node_rules`] for a command that writes. Under production rules the node
/// needs both freshness limits: without them here, a snapshot the node will
/// never activate could take a sequence number for good.
fn write_rules(args: &Args) -> Result<TrustRules, String> {
    let rules = node_rules(args)?;
    let missing = rules.freshness.production_errors();
    if rules.production && !missing.is_empty() {
        return Err(missing.join("; "));
    }
    Ok(rules)
}

/// The freshness limits in force. They come from this shell, so the operator
/// has to compare them with the node's.
fn print_limits(rules: &TrustRules) {
    use olympus_tauri_lib::trust::config::{TRUST_LIST_MAX_AGE_ENV, TRUST_LIST_MAX_LIFETIME_ENV};
    for (name, limit) in [
        (TRUST_LIST_MAX_AGE_ENV, &rules.freshness.max_age),
        (TRUST_LIST_MAX_LIFETIME_ENV, &rules.freshness.max_lifetime),
    ] {
        match limit.seconds() {
            Some(seconds) => println!("limit {name}={seconds}"),
            None => println!("limit {name}: none"),
        }
    }
}

/// Only routine rotations are staged and accepted here.
fn require_rotation(file: &TrustTransitionFileV2) -> Result<(), String> {
    match file.kind {
        TrustTransitionKind::Rotation => Ok(()),
        TrustTransitionKind::Genesis => {
            Err("this is a genesis file; install it with init-genesis".to_owned())
        }
        TrustTransitionKind::Recovery => Err(
            "this is a recovery file; recovery is not supported yet (ADR-0041 step 9)".to_owned(),
        ),
    }
}

fn stage(args: &Args) -> Result<ExitCode, String> {
    let file = read_file(args.file.as_deref().ok_or("stage needs --file")?)?;
    require_rotation(&file)?;
    let rules = write_rules(args)?;
    print_limits(&rules);
    let staged = with_node(args, &rules, async |pool| {
        Ok(stage_candidate(pool, &file, now(), &rules.freshness, rules.production).await?)
    })?;
    let Some(staged) = staged else {
        return Ok(ExitCode::from(REFUSED));
    };
    println!("STAGED candidate {}", staged.candidate_id);
    println!("sequence: {}", staged.next_sequence);
    println!(
        "snapshot_digest: {}",
        hex::encode(staged.next_snapshot_digest)
    );
    println!("Nothing has changed yet. Next: olympus-trust accept --candidate <id>");
    Ok(ExitCode::SUCCESS)
}

/// Read the snapshot digest the operator types. A terminal is required, so
/// that a script cannot confirm on the operator's behalf.
fn typed_digest() -> Result<[u8; 32], String> {
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "accept reads the confirmation from a terminal; nothing was accepted".to_owned(),
        );
    }
    print!("Type the snapshot digest the signers approved, to accept: ");
    let mut line = String::new();
    std::io::stdout()
        .flush()
        .and_then(|()| stdin.lock().take(256).read_line(&mut line))
        .map_err(|e| format!("confirmation: {e}"))?;
    hex32(Some(Path::new(line.trim())), "the typed digest")
        .map_err(|e| format!("{e}; nothing was accepted"))
}

fn accept(args: &Args) -> Result<ExitCode, String> {
    let candidate_id = args
        .candidate
        .as_deref()
        .and_then(Path::to_str)
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .ok_or("accept needs --candidate, the ID stage printed")?;
    let rules = write_rules(args)?;
    let commit = async |pool: &PgPool| -> Result<AcceptedLink, NodeError> {
        let (freshness, production) = (&rules.freshness, rules.production);
        Ok(accept_candidate(pool, candidate_id, now(), freshness, production).await?)
    };
    // Review and accept use separate connections: holding one while the
    // operator reads and types would keep a node from starting.
    let digest = with_node(args, &rules, async |pool| {
        let (file, digest) = load_candidate(pool, candidate_id).await?;
        require_rotation(&file).map_err(NodeError::Input)?;
        let chain = load_accepted_chain(pool).await?;
        let tip = chain.tip().ok_or(TrustTransitionError::NoAcceptedGenesis)?;
        if file.snapshot.sequence <= tip.sequence {
            // The slot is taken, so this can only fail; the store records
            // which candidate won.
            commit(pool).await?;
        }
        // Checked before asking, with the checks acceptance itself applies,
        // so nobody confirms a file the node would refuse and nothing the
        // node would take is refused here. Acceptance checks again under the
        // lock.
        check_successor(&chain, &file, now(), &rules.freshness, rules.production)?;
        println!("\nCURRENT LIST");
        print_report(&chain, &rules);
        println!(
            "\nCHANGES by candidate {candidate_id}, over accepted sequence {}",
            tip.sequence
        );
        for line in successor_changes(&tip.snapshot, &file.snapshot) {
            println!("{line}");
        }
        println!("\nThese limits come from this shell and must be the node's own:");
        print_limits(&rules);
        println!(
            "\nAccepting cannot be undone. Sequence {} can never name another snapshot, and if \
             the node never activates this one, no later rotation can activate either.",
            file.snapshot.sequence
        );
        Ok(digest)
    })?;
    let Some(digest) = digest else {
        return Ok(ExitCode::from(REFUSED));
    };
    if typed_digest()? != digest {
        println!("REFUSED: the typed digest is not this candidate's; nothing was accepted");
        return Ok(ExitCode::from(REFUSED));
    }
    let Some(link) = with_node(args, &rules, commit)? else {
        return Ok(ExitCode::from(REFUSED));
    };
    println!("ACCEPTED sequence {}", link.sequence);
    println!("snapshot_digest: {}", hex::encode(link.digest));
    println!("activation_at: {}", timestamp(link.activation_at));
    println!(
        "The node activates it once activation_at has passed. Check with olympus-trust status."
    );
    Ok(ExitCode::SUCCESS)
}

fn reconstruct(args: &Args) -> Result<ExitCode, String> {
    let dir = args
        .out_dir
        .as_deref()
        .ok_or("reconstruct needs --out-dir")?;
    let rules = node_rules(args)?;
    let files = with_node(args, &rules, async |pool| {
        Ok(load_accepted_files(pool).await?)
    })?;
    let Some(files) = files else {
        return Ok(ExitCode::from(REFUSED));
    };
    if files.is_empty() {
        println!("no accepted genesis: there is nothing to reconstruct");
        return Ok(ExitCode::SUCCESS);
    }
    // Never replace or mix with an earlier export, and never leave a partial
    // one under the requested name: a file that fails to write leaves only
    // the `.partial` directory.
    if std::fs::symlink_metadata(dir).is_ok() {
        return Err(format!("{} already exists", dir.display()));
    }
    let partial = partial_dir(dir)?;
    std::fs::create_dir(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
    let mut written = Vec::with_capacity(files.len());
    for file in &files {
        let name = format!(
            "{:04}-{}.json",
            file.snapshot.sequence,
            file.kind.wire_tag()
        );
        write_bytes_new(&partial.join(&name), export_json(file)?)?;
        written.push((name, hex::encode(snapshot_digest_v2(&file.snapshot))));
    }
    std::fs::rename(&partial, dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, digest) in written {
        println!(
            "wrote {} snapshot_digest {digest}",
            dir.join(name).display()
        );
    }
    println!("reconstructed {} accepted transition(s)", files.len());
    Ok(ExitCode::SUCCESS)
}

/// `dir` with `.partial` added to its last component, so that `accepted`
/// and `accepted/` both stage in `accepted.partial`.
fn partial_dir(dir: &Path) -> Result<PathBuf, String> {
    let mut name = dir
        .file_name()
        .ok_or_else(|| format!("{} does not name a new directory", dir.display()))?
        .to_owned();
    name.push(".partial");
    Ok(dir.with_file_name(name))
}

/// The bytes `write_new` writes for `file`.
fn to_json(file: &TrustTransitionFileV2) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(&TrustTransitionFileWireV2::from_file(file))
        .map_err(|e| e.to_string())
}

/// The bytes `reconstruct` writes for an accepted `file`: indented like
/// every other file this tool writes, or compact when indenting would take
/// it past [`MAX_FILE_BYTES`]. `stage` read the file under that cap, so the
/// compact form normally fits; `write_bytes_new` still refuses one that
/// does not, and writes nothing for it.
fn export_json(file: &TrustTransitionFileV2) -> Result<Vec<u8>, String> {
    export_json_within(file, MAX_FILE_BYTES)
}

fn export_json_within(file: &TrustTransitionFileV2, cap: u64) -> Result<Vec<u8>, String> {
    let pretty = to_json(file)?;
    if pretty.len() as u64 <= cap {
        return Ok(pretty);
    }
    serde_json::to_vec(&TrustTransitionFileWireV2::from_file(file)).map_err(|e| e.to_string())
}

/// The size `file` would have once it carries its genesis policy's
/// threshold of approvals, or `None` without a genesis policy. Each stand-in
/// approval is a policy signer with a zero signature of the real length.
/// Signers and signatures have fixed lengths and are hex-encoded, so the
/// size does not depend on which signers approve or on the signature bytes.
fn size_at_threshold(file: &TrustTransitionFileV2) -> Result<Option<(u16, usize)>, String> {
    use olympus_crypto::trust_list::{TrustApprovalV2, TRUST_PQ_SIGNATURE_LEN};
    let Some(policy) = &file.genesis_approval_policy else {
        return Ok(None);
    };
    let mut full = file.clone();
    full.approvals = policy
        .signers
        .iter()
        .take(usize::from(policy.threshold))
        .map(|signer| TrustApprovalV2 {
            signer: signer.clone(),
            signature: vec![0; TRUST_PQ_SIGNATURE_LEN],
        })
        .collect();
    Ok(Some((policy.threshold, to_json(&full)?.len())))
}

/// Write `file` to `out`, never replacing an existing file. Used by `sign`
/// and `import-pins`.
///
/// * A file larger than [`MAX_FILE_BYTES`] is refused before anything is
///   created, because `inspect`, `sign`, `verify` and `init-genesis` could
///   not read it back. Each approval adds about 60 KB, so a file near the
///   cap may refuse a later `sign`; that refusal also creates nothing.
///   `import-pins` refuses earlier, before writing, if the genesis could not
///   hold its policy's threshold of approvals under the cap.
/// * The complete file is written and synced inside a private staging
///   directory, `.olympus-trust.<16 hex>/` next to `out` (mode `0700`, file
///   `0600` on Unix), then published with `hard_link`, which fails if `out`
///   exists. So `out` only ever appears whole, and an existing file (even
///   one created concurrently) is never touched.
/// * Ownership is tracked: only a directory and file this call created are
///   removed. If the staging directory's name is already taken, the call
///   fails and removes nothing.
/// * Where the directory takes the staging file but not the link (a
///   filesystem without hard links), it falls back to `create_new` on
///   `out` itself (mode `0600` on Unix, as on the hard-link path): still
///   never a replacement, but the file is visible while
///   it is written, and a failed write leaves it in place and names it:
///   std has no atomic check-and-unlink, so removing it could delete a file
///   another process put there.
///
/// **Trust boundary: `out`'s directory must be writable only by the
/// operator.** std works on paths, not directory handles, so a process
/// that can write that directory can rename the staging directory or swap
/// `out` between steps; the private modes and random name stop other
/// users reaching the staging file, not a writer of the parent. On Unix,
/// a published `out` that is not the file this call wrote (device and
/// inode) is reported as an error and left in place, never removed.
fn write_new(out: &Path, file: &TrustTransitionFileV2) -> Result<(), String> {
    write_bytes_new(out, to_json(file)?)
}

/// [`write_new`] for bytes already serialised.
fn write_bytes_new(out: &Path, json: Vec<u8>) -> Result<(), String> {
    if json.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "the output would be {} bytes, more than the {MAX_FILE_BYTES} bytes \
             olympus-trust reads; nothing was written",
            json.len()
        ));
    }
    // Random directory-name suffix, not key material: it only keeps
    // concurrent runs from picking the same staging directory.
    let mut suffix = [0u8; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|e| format!("staging name randomness: {e}"))?;
    publish(out, &json, suffix, |from, to| std::fs::hard_link(from, to))
}

/// The publication half of [`write_new`]. The name suffix and `link` are
/// parameters so tests can force a staging-name collision and a filesystem
/// without hard links.
fn publish(
    out: &Path,
    json: &[u8],
    suffix: [u8; 8],
    link: fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let exists = || format!("{} already exists; refusing to replace it", out.display());
    if out.symlink_metadata().is_ok() {
        return Err(exists());
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // A fixed short name, so an output name near the filesystem's limit
    // still leaves room for it.
    let staging_dir = parent.join(format!(".olympus-trust.{}", hex::encode(suffix)));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut dir_builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    // Ownership starts here: a name already taken is someone else's and is
    // never removed.
    dir_builder.create(&staging_dir).map_err(|e| {
        format!(
            "staging directory {}: {e}; nothing was written or removed",
            staging_dir.display()
        )
    })?;
    let staging = staging_dir.join("output.tmp");
    let result = stage_and_link(out, json, &staging, link, &exists);
    // Only this call's own staging file and directory are removed: the
    // directory was created above, and the file inside it by this call.
    let _ = std::fs::remove_file(&staging);
    if let Err(e) = std::fs::remove_dir(&staging_dir) {
        eprintln!(
            "warning: staging directory {} was not removed: {e}",
            staging_dir.display()
        );
    }
    result
}

fn stage_and_link(
    out: &Path,
    json: &[u8],
    staging: &Path,
    link: fn(&Path, &Path) -> std::io::Result<()>,
    exists: &dyn Fn() -> String,
) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options
        .open(staging)
        .map_err(|e| format!("{}: {e}; nothing was written", staging.display()))?;
    std::io::Write::write_all(&mut handle, json)
        .and_then(|()| handle.sync_all())
        .map_err(|e| format!("{}: {e}; nothing was written", out.display()))?;
    match link(staging, out) {
        Ok(()) => {
            if !same_file(&handle, out) {
                return Err(format!(
                    "{} is not the file this call wrote: its directory changed during \
                     the write; it was left in place, check it and the directory's \
                     permissions",
                    out.display()
                ));
            }
            sync_parent(out);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(exists()),
        // The directory took the staging file but not the link: a
        // filesystem without hard links (FAT, exFAT, some network mounts).
        Err(_) => write_new_direct(out, json, exists),
    }
}

/// Whether `out` is the file behind `handle` (device and inode). Only a
/// check after the fact: a mismatch is reported, never acted on.
#[cfg(unix)]
fn same_file(handle: &std::fs::File, out: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (handle.metadata(), out.symlink_metadata()) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(_handle: &std::fs::File, _out: &Path) -> bool {
    true
}

/// Fallback for a filesystem without hard links. `create_new` still
/// refuses an existing `out`, but the file is visible while it is written,
/// so a failed write leaves a partial file, which is reported, not removed.
fn write_new_direct(out: &Path, json: &[u8], exists: &dyn Fn() -> String) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Same mode as the staged file the hard-link path publishes.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut handle = match options.open(out) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(exists()),
        Err(e) => return Err(format!("{}: {e}; nothing was written", out.display())),
    };
    let Err(e) = std::io::Write::write_all(&mut handle, json).and_then(|()| handle.sync_all())
    else {
        sync_parent(out);
        return Ok(());
    };
    // Never removed: between any identity check and the unlink, another
    // process could put its own file at `out`, and std has no atomic
    // check-and-unlink. Leaving a partial file and naming it is the safe side.
    Err(format!(
        "{}: {e}; a partial file was left there and must be deleted by hand",
        out.display()
    ))
}

/// Persist the new directory entry, so a crash after success cannot lose
/// the output's name. Best effort: a failure is reported, not fatal, since
/// the file itself is already synced.
fn sync_parent(out: &Path) {
    #[cfg(unix)]
    {
        let dir = match out.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
            eprintln!("warning: could not sync directory {}: {e}", dir.display());
        }
    }
    #[cfg(not(unix))]
    let _ = out;
}

fn import_pins(args: &Args) -> Result<ExitCode, String> {
    use olympus_tauri_lib::trust::import::{import_pins, PinOutcome};
    let (Some(template), Some(out)) = (args.template.as_deref(), args.out.as_deref()) else {
        return Err("import-pins needs --template and --out".to_owned());
    };
    if !args.compatibility_import {
        return Err(
            "import-pins is ADR-0041 compatibility import and must be enabled \
             explicitly with --compatibility-import"
                .to_owned(),
        );
    }
    if olympus_tauri_lib::state::enforces_production_gates() {
        return Err(
            "compatibility import is prohibited in production (ADR-0041 §8); \
             write the production genesis issuer entries directly"
                .to_owned(),
        );
    }
    if args.credential_pins.is_none() && args.checkpoint_pins.is_none() {
        return Err("import-pins needs --credential-pins and/or --checkpoint-pins".to_owned());
    }
    let pins = |path: Option<&Path>| -> Result<Option<String>, String> {
        path.map(|p| {
            String::from_utf8(read_bytes(p)?).map_err(|_| format!("{}: not UTF-8", p.display()))
        })
        .transpose()
    };
    let credential = pins(args.credential_pins.as_deref())?;
    let checkpoint = pins(args.checkpoint_pins.as_deref())?;
    let template = read_file(template)?;

    eprintln!(
        "WARNING: ADR-0041 compatibility import. Legacy pins become genesis issuers;\n\
         review every entry below. Trust before the snapshot's issued_at is NOT\n\
         carried over. Accepting this genesis governs trust-list reconciliation and\n\
         activation only; it does NOT yet narrow the pin variables. Until ADR-0041\n\
         step 6 switches verification to the snapshot, credentials and checkpoints\n\
         still verify against OLYMPUS_*_PQ_TRUSTED_KEYS (and this node's own keys):\n\
         a role or window left out here is still granted by its pin, and removing\n\
         the pins before then can make existing credentials and checkpoints fail\n\
         to verify. cosign_credential_types is separate local co-signing policy and\n\
         stays in the environment.\n\
         The production refusal is enforced by this command only: the file it\n\
         writes carries no proof of its origin, so signers must know where a\n\
         genesis file came from before approving it."
    );
    let imported = match import_pins(&template, credential.as_deref(), checkpoint.as_deref()) {
        Ok(imported) => imported,
        Err(e) => {
            println!("REFUSED: {e}");
            return Ok(ExitCode::from(1));
        }
    };
    for pin in &imported.report {
        let roles = |set: &std::collections::BTreeSet<_>| {
            set.iter()
                .map(|r: &olympus_crypto::trust_list::TrustRole| r.wire_tag())
                .collect::<Vec<_>>()
                .join(",")
        };
        let what = match &pin.outcome {
            PinOutcome::Imported {
                valid_from,
                valid_until,
                clamped_start,
                clamped_end,
            } => format!(
                "imported roles {} valid [{valid_from}, {valid_until}){}{}",
                roles(&pin.roles),
                if *clamped_start { " start-clamped" } else { "" },
                if *clamped_end { " end-clamped" } else { "" },
            ),
            PinOutcome::DroppedOutsideLifetime => {
                "DROPPED: window outside the snapshot lifetime".to_owned()
            }
            PinOutcome::DroppedNoActiveRole => {
                "DROPPED: none of its roles is active in the template".to_owned()
            }
        };
        println!("{} {}: {what}", pin.source.variable(), pin.key_id);
        if !pin.inactive_roles.is_empty() {
            println!(
                "  not imported (role inactive): {}",
                roles(&pin.inactive_roles)
            );
        }
        if !pin.cosign_credential_types.is_empty() {
            println!(
                "  cosign_credential_types {} stay in {} (local co-signing policy)",
                pin.cosign_credential_types.join(","),
                pin.source.variable()
            );
        }
    }
    // Refuse here, not at the last signer: a file that is readable now but
    // cannot hold its threshold of approvals under the cap could never
    // reach `init-genesis`.
    if let Some((threshold, size)) = size_at_threshold(&imported.file)? {
        if size as u64 > MAX_FILE_BYTES {
            println!(
                "REFUSED: with its {threshold} required approvals the genesis file \
                 would be {size} bytes, more than the {MAX_FILE_BYTES} bytes \
                 olympus-trust reads; nothing was written"
            );
            return Ok(ExitCode::from(1));
        }
    }
    write_new(out, &imported.file)?;
    println!(
        "snapshot_digest: {}",
        hex::encode(snapshot_digest_v2(&imported.file.snapshot))
    );
    println!(
        "wrote {} (unsigned; next: olympus-trust inspect)",
        out.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let Some((command, rest)) = argv.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if matches!(command.to_str(), Some("-h" | "--help")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse(rest) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("error: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match command.to_str() {
        Some("inspect") => inspect(&args),
        Some("sign") => sign(&args),
        Some("verify") => verify(&args),
        Some("init-genesis") => init_genesis(&args),
        Some("import-pins") => import_pins(&args),
        Some("status") => status(&args),
        Some("stage") => stage(&args),
        Some("accept") => accept(&args),
        Some("reconstruct") => reconstruct(&args),
        other => Err(format!("unknown command {other:?}")),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{export_json_within, partial_dir, publish, to_json};
    use olympus_crypto::trust_list::{
        PqPubKey, TrustApprovalV2, TrustListSnapshotV2, TrustTransitionKind,
        TRUST_PQ_PUBLIC_KEY_LEN, TRUST_PQ_SIGNATURE_LEN, TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };
    use olympus_crypto::trust_wire::TrustTransitionFileV2;
    use std::path::Path;

    const SUFFIX: [u8; 8] = [0x5a; 8];

    fn hard_link(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::hard_link(from, to)
    }

    fn no_links(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this filesystem has no hard links",
        ))
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn without_hard_links_the_output_is_written_directly_and_never_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("genesis.json");
        publish(&out, b"first", SUFFIX, no_links).expect("fallback publishes");
        assert_eq!(std::fs::read(&out).expect("read"), b"first");
        // Only the output: the staging file was removed.
        assert_eq!(entries(dir.path()), ["genesis.json"]);

        let err = publish(&out, b"second", SUFFIX, no_links).expect_err("existing output");
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&out).expect("read"), b"first");
        assert_eq!(entries(dir.path()), ["genesis.json"]);
    }

    /// Another process creates `out` after the up-front check and before
    /// the fallback: the fallback's own `create_new` must refuse it.
    fn others_file_appears_then_no_links(_: &Path, out: &Path) -> std::io::Result<()> {
        std::fs::write(out, b"someone else's")?;
        no_links(out, out)
    }

    #[test]
    fn the_fallback_never_replaces_a_file_created_during_the_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("genesis.json");
        let err = publish(&out, b"ours", SUFFIX, others_file_appears_then_no_links)
            .expect_err("a concurrently created output is refused");
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&out).expect("read"), b"someone else's");
        assert_eq!(entries(dir.path()), ["genesis.json"]);
    }

    #[test]
    fn a_taken_staging_name_fails_and_leaves_its_contents_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("genesis.json");
        // Someone else's directory already holds this call's staging name,
        // with a file where the staging file would go.
        let taken = dir
            .path()
            .join(format!(".olympus-trust.{}", hex::encode(SUFFIX)));
        std::fs::create_dir(&taken).expect("mkdir");
        std::fs::write(taken.join("output.tmp"), b"not ours").expect("write");

        let err = publish(&out, b"ours", SUFFIX, hard_link).expect_err("name taken");
        assert!(err.contains("nothing was written or removed"), "{err}");
        assert_eq!(
            std::fs::read(taken.join("output.tmp")).expect("still there"),
            b"not ours"
        );
        assert!(!out.exists(), "no output on a refused call");

        // Control: a free name publishes, and leaves only the output.
        std::fs::remove_dir_all(&taken).expect("clean");
        publish(&out, b"ours", SUFFIX, hard_link).expect("publishes");
        assert_eq!(std::fs::read(&out).expect("read"), b"ours");
        assert_eq!(entries(dir.path()), ["genesis.json"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_staging_directory_and_file_are_private() {
        use std::os::unix::fs::PermissionsExt;
        fn inspect(from: &Path, to: &Path) -> std::io::Result<()> {
            let dir = from.parent().expect("staging dir");
            assert_eq!(std::fs::metadata(dir)?.permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(from)?.permissions().mode() & 0o777, 0o600);
            std::fs::hard_link(from, to)
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("genesis.json");
        publish(&out, b"ours", SUFFIX, inspect).expect("publishes");
        assert_eq!(entries(dir.path()), ["genesis.json"]);
        // The fallback creates `out` itself, with the same mode.
        let direct = dir.path().join("direct.json");
        publish(&direct, b"ours", SUFFIX, no_links).expect("fallback publishes");
        let mode = std::fs::metadata(&direct)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_trailing_separator_stages_beside_the_export_not_inside_it() {
        for dir in ["accepted", "accepted/", "./accepted/", "out/accepted//"] {
            let expected = Path::new(dir).parent().unwrap_or(Path::new(""));
            assert_eq!(
                partial_dir(Path::new(dir)).expect("names a directory"),
                expected.join("accepted.partial"),
                "{dir}"
            );
        }
        let err = partial_dir(Path::new("..")).expect_err("no last component");
        assert!(err.contains("does not name a new directory"), "{err}");
    }

    /// A file with `approvals` stand-in approvals; nothing here is validated.
    fn file_with(approvals: usize) -> TrustTransitionFileV2 {
        let key = PqPubKey::slh_dsa_sha2_256s([7; TRUST_PQ_PUBLIC_KEY_LEN]);
        TrustTransitionFileV2 {
            kind: TrustTransitionKind::Rotation,
            snapshot: TrustListSnapshotV2 {
                format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
                sequence: 2,
                issued_at: 1,
                expires_at: 3,
                activation_at: 2,
                previous_snapshot_digest: Some([9; 32]),
                active_roles: Default::default(),
                entries: Vec::new(),
                rotation_policies: Default::default(),
                recovery_keys: Default::default(),
            },
            approvals: (0..approvals)
                .map(|_| TrustApprovalV2 {
                    signer: key.clone(),
                    signature: vec![0; TRUST_PQ_SIGNATURE_LEN],
                })
                .collect(),
            recovery: None,
            genesis_approval_policy: None,
        }
    }

    #[test]
    fn an_export_that_indenting_would_push_past_the_cap_is_written_compact() {
        let file = file_with(3);
        let pretty = to_json(&file).expect("pretty");
        let compact = serde_json::to_vec(
            &olympus_crypto::trust_wire::TrustTransitionFileWireV2::from_file(&file),
        )
        .expect("compact");
        assert!(compact.len() < pretty.len());
        let cap = |len: usize| u64::try_from(len).expect("small");
        // Within the cap, the export is indented like every other file.
        assert_eq!(
            export_json_within(&file, cap(pretty.len())).expect("fits"),
            pretty
        );
        // One byte over, it falls back to the compact form, which still fits.
        assert_eq!(
            export_json_within(&file, cap(pretty.len() - 1)).expect("compact"),
            compact
        );
        assert_eq!(
            export_json_within(&file, cap(compact.len())).expect("compact at the cap"),
            compact
        );
    }

    #[test]
    fn with_hard_links_the_output_is_published_whole() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("genesis.json");
        publish(&out, b"whole", SUFFIX, hard_link).expect("publishes");
        assert_eq!(std::fs::read(&out).expect("read"), b"whole");
        assert_eq!(entries(dir.path()), ["genesis.json"]);
    }
}
