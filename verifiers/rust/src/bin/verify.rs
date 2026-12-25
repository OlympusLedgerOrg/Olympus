//! `olympus-verifier` — independent offline verifier CLI.
//!
//! `docs/reference/court-evidence.md` §3 documents this binary so a court or opposing
//! counsel can verify Olympus evidence without trusting Olympus's runtime.
//! The Groth16 `verify` subcommand was removed with the Groth16 stack
//! (ADR-0045 step 6).
//!
//! The canonicalization composite (ADR-0045 step 5):
//!
//! ```text
//! cargo run --release -- verify-canonicalization \
//!     --canonicalization-receipt-file <receipt.b64> \
//!     --source-commitment <64 lowercase hex> \
//!     --smt-evidence <monitor-proof-blake3.json> \
//!     --pq-public-key <128 lowercase hex>
//! ```
//!
//! Exits 0 on accept, 1 on clean reject, 2 on malformed inputs / parse error.
//!
//! Checkpoint bundles (schema v9 only; superseded v8/v7/v6 refused by name as UNANCHORED):
//!
//! ```text
//! cargo run --release -- verify-checkpoint \
//!     --bundle <bundle.json> --pq-public-key <128 lowercase hex> \
//!     [--anchor <size>:<64 lowercase hex>] \
//!     [--witness-pin <witnesses.json>] [--require-witness]
//! ```
//!
//! Exits 0 only for VALID / VALID_WITNESSED (anchored against the
//! caller's pinned anchor; witnessed additionally against the caller's
//! witness pin), 3 for UNANCHORED (anchoring absent, or a superseded
//! v8/v7/v6 schema refused by name) and WITNESS_UNSATISFIED
//! (`--require-witness` unmet), 1 for INVALID, 2 for malformed —
//! including a malformed `--witness-pin` file, which fails closed.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use olympus_verifier::bitcoin_time::{TimeVerdict, TrustedHeaders, MAX_HEADERS_BYTES};
use olympus_verifier::canonicalization::{self, CanonicalizationError};
use olympus_verifier::checkpoint_bundle::{self, BundleError, BundleVerdict, WitnessOptions};
use olympus_verifier::checkpoint_history::{self, Entry, Lookup, Position};
use olympus_verifier::monitor_checkpoint::{monitor_hex, verify_monitor_checkpoint};
use olympus_verifier::terminal::escape;
use olympus_verifier::{record_evidence, revocation_epoch, slh_dsa};

#[derive(Parser)]
#[command(
    name = "olympus-verifier",
    about = "Independent offline Olympus verifier",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify that a private JSON document canonicalizes to a record committed
    /// in a shard root Olympus signed (ADR-0045 step 5): a RISC Zero
    /// canonicalization receipt plus BLAKE3 SMT membership evidence.
    VerifyCanonicalization(VerifyCanonicalizationArgs),

    /// Verify a checkpoint bundle (schema v9 only) under a
    /// pinned SLH-DSA key and, for a VALID verdict, a pinned anchor.
    /// Without an anchor pin — or with a superseded v8/v7/v6 bundle —
    /// the verdict is UNANCHORED (exit 3), never VALID.
    /// VALID_WITNESSED additionally requires the caller's witness pin
    /// to satisfy the v9 witness
    /// block; `--require-witness` makes an unsatisfied witness exit 3
    /// (WITNESS_UNSATISFIED) instead of plain VALID.
    VerifyCheckpoint(VerifyCheckpointArgs),

    /// Authenticate one published revocation-epoch archive entry
    /// (ADR-0052) and print its recomputed head epoch digest.
    #[command(name = "verify-revocation-epoch")]
    RevocationEpoch {
        #[arg(long)]
        entry: PathBuf,
        #[arg(long)]
        pq_public_key: String,
        /// Independently trusted previous epoch, as <epoch>:<digest>.
        /// Ancestry must be exactly the epochs strictly between it and
        /// the entry head; without it the entry chains internally only
        /// and the printed digest still needs an external comparison.
        #[arg(long)]
        anchor: Option<String>,
    },

    /// Check one record's existence evidence (the body of
    /// GET /monitor/proof/{content_hash}): optionally that a document is
    /// the committed bytes, then the record leaf, its path to the
    /// checkpoint's signed root, the checkpoint's SLH-DSA signature under the
    /// pinned key, and optionally that the checkpoint is one the caller
    /// already trusts. Exit 0: INCLUDED_AS_OF; 1: INVALID; 2: malformed.
    #[command(name = "verify-record")]
    Record {
        /// Path to the evidence JSON.
        #[arg(long)]
        evidence: PathBuf,
        /// Pinned SLH-DSA-SHA2-256s checkpoint public key, 128 lowercase hex,
        /// obtained out of band.
        #[arg(long)]
        pq_public_key: String,
        /// The document whose BLAKE3 must equal the evidence's contentHash.
        #[arg(long)]
        document: Option<PathBuf>,
        /// A checkpoint you already trust, as <size>:<64 lowercase hex root>
        /// (for example one a VALID checkpoint bundle established).
        #[arg(long)]
        checkpoint: Option<String>,
    },

    /// Authenticate one /monitor/checkpoints item and print its anchor digest.
    #[command(name = "verify-monitor-checkpoint")]
    MonitorCheckpoint {
        #[arg(long)]
        entry: PathBuf,
        #[arg(long)]
        pq_public_key: String,
        /// Independently trusted previous checkpoint, as <size>:<root>.
        #[arg(long, requires = "consistency_proof")]
        anchor: Option<String>,
        /// Monitor consistency envelope from the pinned size to this entry.
        #[arg(long, requires = "anchor")]
        consistency_proof: Option<PathBuf>,
    },

    /// Verify a local copy of the published checkpoint archive offline
    /// (docs/reference/checkpoint-history.md), and look one checkpoint up in it.
    #[command(name = "verify-checkpoint-history")]
    CheckpointHistory(CheckpointHistoryArgs),
}

#[derive(Parser)]
struct CheckpointHistoryArgs {
    /// The archive copy: the directory that holds `checkpoints/`.
    #[arg(long)]
    history: PathBuf,
    /// The signer's SLH-DSA key, 128 lowercase hex, not from the archive.
    #[arg(long)]
    pq_public_key: String,
    /// The checkpoint a shard's first entry must extend, as
    /// <shard>:<size>:<root>. Without it, the shard's history starts there.
    #[arg(long, value_parser = parse_position)]
    start: Vec<Position>,
    /// The checkpoint to look up, as <shard>:<size>:<root>.
    #[arg(long, value_parser = parse_position)]
    checkpoint: Option<Position>,
    /// Bitcoin headers from a source you trust, never from the archive.
    #[arg(long)]
    btc_headers: Option<PathBuf>,
}

fn parse_position(text: &str) -> Result<Position, String> {
    Position::parse(text).map_err(str::to_owned)
}

#[derive(Parser)]
struct VerifyCheckpointArgs {
    /// Path to the checkpoint bundle JSON.
    #[arg(long = "bundle")]
    bundle: PathBuf,

    /// Pinned SLH-DSA-SHA2-256s checkpoint public key (64 bytes) as 128
    /// lowercase hexadecimal characters, obtained out of band.
    #[arg(long = "pq-public-key")]
    pq_public_key: String,

    /// Pinned anchor as `<size>:<64 lowercase hex root>`, obtained out of
    /// band. VALID requires the bundle's carried anchor to match it
    /// exactly and the consistency proof to fold from it.
    #[arg(long = "anchor")]
    anchor: Option<String>,

    /// Path to the caller's witness pin: JSON
    /// `{"witnesses": ["<128 lowercase hex>", ...]}` naming the trusted
    /// SLH-DSA witness keys obtained out of band. Fail-closed: any
    /// deviation (unreadable, wrong shape, empty, or
    /// non-lowercase-hex entries) exits 2 without a verdict.
    #[arg(long = "witness-pin")]
    witness_pin: Option<PathBuf>,

    /// Require a satisfied witness for acceptance: an anchored bundle
    /// whose witness is absent/off/legacy/unsatisfied (or for which no
    /// `--witness-pin` was supplied) is WITNESS_UNSATISFIED, exit 3.
    #[arg(long = "require-witness")]
    require_witness: bool,
}

#[derive(Parser)]
struct VerifyCanonicalizationArgs {
    /// Path containing canonical base64(JSON(RISC Zero Receipt)) with no whitespace.
    #[arg(long = "canonicalization-receipt-file")]
    canonicalization_receipt_file: PathBuf,

    /// Expected source commitment as exactly 64 lowercase hexadecimal characters.
    #[arg(long = "source-commitment")]
    source_commitment: String,

    /// Path to the JSON body of `GET /monitor/proof/blake3/{content_hash}`
    /// for the canonical record: the existence proof, the shard root and the
    /// format-3 checkpoint whose SLH-DSA signature covers it.
    #[arg(long = "smt-evidence")]
    smt_evidence: PathBuf,

    /// Pinned SLH-DSA-SHA2-256s checkpoint public key (64 bytes) as 128
    /// lowercase hexadecimal characters. Obtain it out of band; the evidence
    /// file names its signer only by key ID and is never trusted for the key.
    #[arg(long = "pq-public-key")]
    pq_public_key: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::VerifyCanonicalization(args) => run_verify_canonicalization(args),
        Cmd::VerifyCheckpoint(args) => run_verify_checkpoint(args),
        Cmd::RevocationEpoch {
            entry,
            pq_public_key,
            anchor,
        } => {
            let verified = (|| {
                let anchor = match &anchor {
                    Some(pin) => {
                        Some(revocation_epoch::parse_anchor_pin(pin).ok_or_else(|| {
                            "--anchor must be <epoch>:<64 lowercase hex>".to_owned()
                        })?)
                    }
                    None => None,
                };
                let key = monitor_hex::<{ slh_dsa::PUBLIC_KEY_LEN }>(
                    &pq_public_key,
                    "pinned public key",
                )?;
                let json = read_bounded_utf8(&entry, MAX_REVOCATION_ENTRY_BYTES)?;
                revocation_epoch::verify_archive_entry(&json, &key, anchor)
            })();
            match verified {
                Ok(digest) => {
                    println!("{}", hex::encode(digest));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {}", escape(&e));
                    ExitCode::from(1)
                }
            }
        }
        Cmd::Record {
            evidence,
            pq_public_key,
            document,
            checkpoint,
        } => run_verify_record(
            &evidence,
            &pq_public_key,
            document.as_deref(),
            checkpoint.as_deref(),
        ),
        Cmd::CheckpointHistory(args) => run_checkpoint_history(&args),
        Cmd::MonitorCheckpoint {
            entry,
            pq_public_key,
            anchor,
            consistency_proof,
        } => {
            let verified = (|| {
                let gap = match (anchor, consistency_proof) {
                    (Some(pin), Some(path)) => Some((
                        checkpoint_bundle::parse_anchor_pin(&pin).ok_or_else(|| {
                            "--anchor must be <size>:<64 lowercase hex>".to_owned()
                        })?,
                        read_bounded_utf8(&path, 8 * 1024)?,
                    )),
                    (None, None) => None,
                    _ => return Err("provide both --anchor and --consistency-proof".into()),
                };
                let json = read_bounded_utf8(&entry, MAX_EVIDENCE_BYTES)?;
                verify_monitor_checkpoint(
                    &json,
                    &pq_public_key,
                    gap.as_ref().map(|(pin, proof)| (*pin, proof.as_str())),
                )
            })();
            match verified {
                Ok(digest) => {
                    println!("{}", hex::encode(digest));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {}", escape(&e));
                    ExitCode::from(1)
                }
            }
        }
    }
}

/// Exit codes: 0 the history holds and every question asked was answered yes,
/// 1 something in it is wrong, 2 bad arguments, 3 the history holds but the
/// checkpoint is not in it or its time could not be checked.
fn run_checkpoint_history(args: &CheckpointHistoryArgs) -> ExitCode {
    if monitor_hex::<{ slh_dsa::PUBLIC_KEY_LEN }>(&args.pq_public_key, "--pq-public-key").is_err() {
        eprintln!("--pq-public-key must be 128 lowercase hexadecimal characters");
        return ExitCode::from(2);
    }
    let headers = args.btc_headers.as_deref().map(|path| {
        read_bounded_utf8(path, MAX_HEADERS_BYTES).and_then(|json| TrustedHeaders::parse(&json))
    });
    let headers = match headers.transpose() {
        Ok(headers) => headers,
        Err(reason) => {
            eprintln!("--btc-headers: {}", escape(&reason));
            return ExitCode::from(2);
        }
    };
    let entries =
        match checkpoint_history::read_history(&args.history, &args.pq_public_key, &args.start) {
            Ok(entries) => entries,
            Err(reason) => {
                println!("INVALID: {}", escape(&reason));
                return ExitCode::from(1);
            }
        };
    let mut mismatch = false;
    for entry in &entries {
        println!("{}", describe(entry));
        if let Some(headers) = &headers {
            let verdict = headers.check(&entry.bitcoin);
            println!("  time: {}", describe_time(&verdict));
            mismatch |= matches!(verdict, TimeVerdict::Mismatch(_));
        }
    }
    if mismatch {
        println!("INVALID: a receipt does not match the Bitcoin headers you gave");
        return ExitCode::from(1);
    }
    println!("HISTORY VALID: {} entries", entries.len());
    let Some(wanted) = &args.checkpoint else {
        return ExitCode::SUCCESS;
    };
    match checkpoint_history::find(&entries, wanted) {
        Lookup::Conflict(entry) => {
            println!(
                "CONFLICT: entry {} has another root at this size",
                entry.sequence
            );
            ExitCode::from(1)
        }
        Lookup::NotPublished => {
            println!("NOT PUBLISHED: this history does not hold the checkpoint");
            ExitCode::from(3)
        }
        Lookup::Published(entry) => {
            println!("PUBLISHED: entry {}", entry.sequence);
            match headers.map(|headers| headers.check(&entry.bitcoin)) {
                None => ExitCode::SUCCESS,
                Some(TimeVerdict::Verified(block)) => {
                    println!(
                        "TIME VERIFIED: {}",
                        describe_time(&TimeVerdict::Verified(block))
                    );
                    ExitCode::SUCCESS
                }
                Some(verdict) => {
                    println!("TIME UNCHECKED: {}", describe_time(&verdict));
                    ExitCode::from(3)
                }
            }
        }
    }
}

fn describe(entry: &Entry) -> String {
    format!(
        "entry {}: shard {} size {} root {} (signed at Unix time {}, by the signer's own clock)",
        entry.sequence,
        escape(&entry.position.shard),
        entry.position.size,
        hex::encode(entry.position.root),
        entry.signed_at_unix
    )
}

fn describe_time(verdict: &TimeVerdict) -> String {
    match verdict {
        TimeVerdict::Verified(block) => format!(
            "existed when Bitcoin block {} was mined, about Unix time {}",
            block.height, block.time
        ),
        TimeVerdict::NotCovered(heights) => {
            format!("your headers hold none of the blocks it names: {heights:?}")
        }
        TimeVerdict::Mismatch(height) => {
            format!("does not match your header for Bitcoin block {height}")
        }
    }
}

fn run_verify_record(
    evidence: &Path,
    pq_public_key: &str,
    document: Option<&Path>,
    checkpoint: Option<&str>,
) -> ExitCode {
    let usage = |m: &str| {
        eprintln!("{}", escape(m));
        ExitCode::from(2)
    };
    let key = match monitor_hex::<{ slh_dsa::PUBLIC_KEY_LEN }>(pq_public_key, "--pq-public-key") {
        Ok(key) => key,
        Err(_) => return usage("--pq-public-key must be 128 lowercase hexadecimal characters"),
    };
    let pin = match checkpoint {
        None => None,
        Some(value) => match checkpoint_bundle::parse_anchor_pin(value) {
            Some(pin) => Some(pin),
            None => return usage("--checkpoint must be <size>:<64 lowercase hex>"),
        },
    };
    let json = match read_bounded_utf8(evidence, MAX_EVIDENCE_BYTES) {
        Ok(json) => json,
        Err(e) => return usage(&format!("MALFORMED: cannot read evidence: {e}")),
    };
    let doc = match document.map(std::fs::read).transpose() {
        Ok(doc) => doc,
        Err(e) => return usage(&format!("cannot read document: {e}")),
    };
    match record_evidence::verify_record_evidence(&json, &key, doc.as_deref(), pin) {
        Ok(included) => {
            for line in included.lines {
                println!("{}", escape(&line));
            }
            ExitCode::SUCCESS
        }
        Err(e @ record_evidence::RecordError::Malformed(_)) => {
            eprintln!("{}", escape(&e.to_string()));
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("{}", escape(&e.to_string()));
            ExitCode::from(1)
        }
    }
}

fn run_verify_canonicalization(args: VerifyCanonicalizationArgs) -> ExitCode {
    let pinned = &args.pq_public_key;
    if pinned.len() != 2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
        || !pinned
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        eprintln!(
            "ERROR: --pq-public-key must be exactly {} lowercase hexadecimal characters",
            2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
        );
        return ExitCode::from(2);
    }
    let public_key = hex::decode(pinned).expect("validated lowercase hex");
    let encoded_receipt = match read_bounded_utf8(
        &args.canonicalization_receipt_file,
        canonicalization::MAX_RECEIPT_BASE64_BYTES,
    ) {
        Ok(receipt) => receipt,
        Err(error) => {
            eprintln!(
                "ERROR: failed to load canonicalization receipt from {}: {}",
                args.canonicalization_receipt_file.display(),
                escape(&error)
            );
            return ExitCode::from(2);
        }
    };
    let evidence_json = match read_bounded_utf8(&args.smt_evidence, MAX_EVIDENCE_BYTES) {
        Ok(json) => json,
        Err(error) => {
            eprintln!(
                "ERROR: failed to load SMT evidence from {}: {}",
                args.smt_evidence.display(),
                escape(&error)
            );
            return ExitCode::from(2);
        }
    };
    let (proof, root) = match canonicalization::parse_monitor_evidence(&evidence_json) {
        Ok(parsed) => parsed,
        Err(error) => return fail_canonicalization(error),
    };

    match canonicalization::verify_receipt_inclusion(
        &encoded_receipt,
        &args.source_commitment,
        &proof,
        &root,
        &public_key,
    ) {
        Ok(verified) => {
            println!(
                "OK: canonical JSON is committed under a shard root the pinned checkpoint key signed\n     \
                 guest image id:    {}\n     source commitment: {}\n     canonical digest:  {}\n     \
                 shard:             {}\n     shard root:        {}\n     snapshot root:     {}\n     \
                 size:              {}\n     signer key id:     {}",
                verified.image_id,
                hex::encode(verified.source_commitment),
                hex::encode(verified.canonical_digest),
                escape(&root.checkpoint.shard_id),
                hex::encode(root.checkpoint.blake3_smt_root),
                hex::encode(root.checkpoint.snapshot_root),
                root.checkpoint.size,
                hex::encode(root.key_id),
            );
            ExitCode::SUCCESS
        }
        Err(error) if error.is_rejection() => {
            eprintln!("REJECT: {}", escape(&error.to_string()));
            ExitCode::from(1)
        }
        Err(error) => fail_canonicalization(error),
    }
}

/// Bound on the evidence file: 256 siblings as JSON byte arrays (~40 KiB) plus
/// a hex SLH-DSA-SHA2-256s signature (~58 KiB).
const MAX_EVIDENCE_BYTES: usize = 1024 * 1024;

/// Bound on a revocation-epoch archive entry: head plus the capped
/// ancestry, each carrying a hex SLH-DSA signature (~58 KiB).
const MAX_REVOCATION_ENTRY_BYTES: usize = 4 * 1024 * 1024;

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > max_bytes {
        return Err(format!("file exceeds the {max_bytes}-byte encoded limit"));
    }
    String::from_utf8(bytes).map_err(|error| format!("file is not UTF-8: {error}"))
}

fn fail_canonicalization(error: CanonicalizationError) -> ExitCode {
    eprintln!(
        "ERROR: canonicalization evidence is malformed or unavailable: {}",
        escape(&error.to_string())
    );
    ExitCode::from(2)
}

/// Parse a `--witness-pin` file fail-closed: exactly
/// `{"witnesses": [...]}` with the key appearing once and at least one
/// entry, each 128 lowercase hex characters. `Err` is the exit-2 message.
fn load_witness_pin(path: &Path) -> Result<Vec<[u8; 64]>, String> {
    parse_witness_pin(&read_bounded_utf8(path, MAX_WITNESS_PIN_BYTES)?)
}

fn parse_witness_pin(text: &str) -> Result<Vec<[u8; 64]>, String> {
    /// Rejects a repeated `"witnesses"` key, which `serde_json::Value`
    /// would silently collapse to its last occurrence.
    #[derive(serde::Deserialize)]
    struct PinKeysOnce {
        #[serde(rename = "witnesses")]
        _witnesses: serde::de::IgnoredAny,
    }
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("witness pin JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "witness pin must be a JSON object".to_owned())?;
    if object.len() != 1 || !object.contains_key("witnesses") {
        return Err("witness pin must have exactly the key \"witnesses\"".to_owned());
    }
    serde_json::from_str::<PinKeysOnce>(text).map_err(|e| format!("witness pin JSON: {e}"))?;
    let entries = object["witnesses"]
        .as_array()
        .ok_or_else(|| "witness pin \"witnesses\" must be an array".to_owned())?;
    if entries.is_empty() {
        return Err("witness pin \"witnesses\" must not be empty".to_owned());
    }
    let mut keys: Vec<[u8; 64]> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let hex_key = entry
            .as_str()
            .filter(|key| {
                key.len() == 2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
                    && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .ok_or_else(|| {
                format!(
                    "witness pin witnesses[{i}] must be {} lowercase hexadecimal characters",
                    2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
                )
            })?;
        let key: [u8; 64] = hex::decode(hex_key)
            .expect("validated lowercase hex")
            .try_into()
            .expect("128 hex chars decode to 64 bytes");
        keys.push(key);
    }
    Ok(keys)
}

/// Bound on a witness pin file: 128 hex chars per key plus JSON framing;
/// a trusted set beyond a few hundred keys is a configuration error.
const MAX_WITNESS_PIN_BYTES: usize = 64 * 1024;

fn run_verify_checkpoint(args: VerifyCheckpointArgs) -> ExitCode {
    let pinned = &args.pq_public_key;
    if pinned.len() != 2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
        || !pinned
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        eprintln!(
            "ERROR: --pq-public-key must be exactly {} lowercase hexadecimal characters",
            2 * olympus_verifier::slh_dsa::PUBLIC_KEY_LEN
        );
        return ExitCode::from(2);
    }
    let public_key = hex::decode(pinned).expect("validated lowercase hex");
    let anchor_pin = match &args.anchor {
        None => None,
        Some(value) => match checkpoint_bundle::parse_anchor_pin(value) {
            Some(pin) => Some(pin),
            None => {
                eprintln!("ERROR: --anchor must be <size>:<64 lowercase hex>");
                return ExitCode::from(2);
            }
        },
    };
    let witness_pin = match &args.witness_pin {
        None => None,
        Some(path) => match load_witness_pin(path) {
            Ok(keys) => Some(keys),
            Err(error) => {
                eprintln!(
                    "ERROR: failed to load witness pin from {}: {}",
                    path.display(),
                    escape(&error)
                );
                return ExitCode::from(2);
            }
        },
    };
    let text = match read_bounded_utf8(&args.bundle, MAX_BUNDLE_BYTES) {
        Ok(text) => text,
        Err(error) => {
            eprintln!(
                "ERROR: failed to load bundle from {}: {}",
                args.bundle.display(),
                escape(&error)
            );
            return ExitCode::from(2);
        }
    };
    let witness_options = WitnessOptions {
        pin: witness_pin,
        require: args.require_witness,
    };
    match checkpoint_bundle::verify_bundle_json(&text, &public_key, anchor_pin, witness_options) {
        Ok((verdict, lines, _witness_status)) => {
            for line in lines {
                println!("{}", escape(&line));
            }
            match verdict {
                BundleVerdict::Valid { .. } | BundleVerdict::ValidWitnessed { .. } => {
                    ExitCode::SUCCESS
                }
                BundleVerdict::Unanchored { .. } | BundleVerdict::WitnessUnsatisfied { .. } => {
                    ExitCode::from(3)
                }
            }
        }
        Err(BundleError::Invalid(message)) => {
            eprintln!("INVALID {}", escape(&message));
            ExitCode::from(1)
        }
        Err(BundleError::Malformed(message)) => {
            eprintln!("MALFORMED: {}", escape(&message));
            ExitCode::from(2)
        }
    }
}

/// Bound on a checkpoint bundle: the hex SLH-DSA signature (~58 KiB) plus
/// paths and the consistency proof, and in v8 up to 16 hex witness
/// approvals (~59 KiB each).
const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::parse_witness_pin;

    #[test]
    fn witness_pin_with_a_repeated_key_is_refused() {
        let key = "ab".repeat(64);
        let single = format!(r#"{{"witnesses": ["{key}"]}}"#);
        assert_eq!(parse_witness_pin(&single).expect("one key").len(), 1);
        let repeated = format!(r#"{{"witnesses": [], "witnesses": ["{key}"]}}"#);
        let error = parse_witness_pin(&repeated).expect_err("repeated key");
        assert!(error.contains("duplicate field"), "{error}");
    }
}
