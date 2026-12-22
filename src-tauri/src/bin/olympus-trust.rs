// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline tool for ADR-0041 trust-list transition files. It needs no
//! database and no running server.
//!
//! ```text
//! olympus-trust inspect --file <transition.json>
//! olympus-trust sign    --file <transition.json> --key <trust key file> --out <signed.json>
//! olympus-trust verify  --file <transition.json> [--previous <predecessor.json>] [--allow-local-only]
//! ```
//!
//! * `inspect` prints the snapshot digest and the exact 32-byte message an
//!   approval signs, for the operator to compare before anyone signs.
//! * `sign` adds one approval with a `trust` key file from
//!   `olympus-pq-keygen --purpose trust`. It never overwrites a file.
//! * `verify` runs the node's staging checks against the predecessor
//!   snapshot you supply (another transition file). It proves the file is a
//!   valid successor of that snapshot, not that the snapshot is a node's
//!   accepted tip. Production rules apply unless `--allow-local-only`.
//!   Freshness limits come from `OLYMPUS_TRUST_LIST_MAX_AGE_SECS` and
//!   `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS`, as on the node.
//!
//! Exit status: 0 success, 1 the file does not verify or cannot be signed,
//! 2 usage or input error.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use olympus_crypto::trust_list::snapshot_digest_v2;
use olympus_crypto::trust_wire_v2::{TrustTransitionFileV2, TrustTransitionFileWireV2};
use olympus_tauri_lib::trust::offline::{add_approval, approval_message};
use olympus_tauri_lib::trust::{validate_transition_offline, TrustFreshnessConfig};
use rand::RngCore;

/// Approvals are ~60 KB of hex each; 4 MiB holds a full 16-signer file.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

const USAGE: &str = "usage:
  olympus-trust inspect --file <transition.json>
  olympus-trust sign    --file <transition.json> --key <trust key file> --out <signed.json>
  olympus-trust verify  --file <transition.json> [--previous <predecessor.json>] [--allow-local-only]";

struct Args {
    file: Option<PathBuf>,
    key: Option<PathBuf>,
    out: Option<PathBuf>,
    previous: Option<PathBuf>,
    allow_local_only: bool,
}

fn parse(args: &[std::ffi::OsString]) -> Result<Args, String> {
    let mut parsed = Args {
        file: None,
        key: None,
        out: None,
        previous: None,
        allow_local_only: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let slot = match arg.to_str() {
            Some("--file") => &mut parsed.file,
            Some("--key") => &mut parsed.key,
            Some("--out") => &mut parsed.out,
            Some("--previous") => &mut parsed.previous,
            Some("--allow-local-only") if !parsed.allow_local_only => {
                parsed.allow_local_only = true;
                continue;
            }
            other => return Err(format!("unknown or repeated argument {other:?}")),
        };
        if slot.is_some() {
            return Err(format!("{} may only be given once", arg.to_string_lossy()));
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("{} requires a path", arg.to_string_lossy()))?;
        *slot = Some(PathBuf::from(value));
    }
    Ok(parsed)
}

fn read_file(path: &Path) -> Result<TrustTransitionFileV2, String> {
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
    let json = serde_json::to_vec_pretty(&TrustTransitionFileWireV2::from_file(&signed))
        .map_err(|e| e.to_string())?;
    // create_new: never replace an existing file, signed or not.
    let mut handle = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    std::io::Write::write_all(&mut handle, &json).map_err(|e| format!("{}: {e}", out.display()))?;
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
