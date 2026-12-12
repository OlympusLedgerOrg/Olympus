//! `olympus-verifier` — independent offline verifier CLI.
//!
//! `docs/court-evidence.md` §3 documents this binary so a court or opposing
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
//! Checkpoint bundles (schema v7, legacy v6):
//!
//! ```text
//! cargo run --release -- verify-checkpoint \
//!     --bundle <bundle.json> --pq-public-key <128 lowercase hex> \
//!     [--anchor <size>:<64 lowercase hex>]
//! ```
//!
//! Exits 0 only for VALID (anchored against the caller's pinned anchor),
//! 3 for UNANCHORED (cryptography verifies, anchoring absent — including
//! every legacy v6 bundle), 1 for INVALID, 2 for malformed.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use olympus_verifier::canonicalization::{self, CanonicalizationError};
use olympus_verifier::checkpoint_bundle::{self, BundleError, BundleVerdict};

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

    /// Verify a checkpoint bundle (schema v7, legacy v6) under a pinned
    /// SLH-DSA key and, for a VALID verdict, a pinned anchor. Without an
    /// anchor pin — or with a legacy v6 bundle — the verdict is
    /// UNANCHORED (exit 3), never VALID.
    VerifyCheckpoint(VerifyCheckpointArgs),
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
                "ERROR: failed to load canonicalization receipt from {}: {error}",
                args.canonicalization_receipt_file.display()
            );
            return ExitCode::from(2);
        }
    };
    let evidence_json = match read_bounded_utf8(&args.smt_evidence, MAX_EVIDENCE_BYTES) {
        Ok(json) => json,
        Err(error) => {
            eprintln!(
                "ERROR: failed to load SMT evidence from {}: {error}",
                args.smt_evidence.display()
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
                root.checkpoint.shard_id,
                hex::encode(root.checkpoint.blake3_smt_root),
                hex::encode(root.checkpoint.snapshot_root),
                root.checkpoint.size,
                hex::encode(root.key_id),
            );
            ExitCode::SUCCESS
        }
        Err(error) if error.is_rejection() => {
            eprintln!("REJECT: {error}");
            ExitCode::from(1)
        }
        Err(error) => fail_canonicalization(error),
    }
}

/// Bound on the evidence file: 256 siblings as JSON byte arrays (~40 KiB) plus
/// a hex SLH-DSA-SHA2-256s signature (~58 KiB).
const MAX_EVIDENCE_BYTES: usize = 1024 * 1024;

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
    eprintln!("ERROR: canonicalization evidence is malformed or unavailable: {error}");
    ExitCode::from(2)
}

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
    let text = match read_bounded_utf8(&args.bundle, MAX_BUNDLE_BYTES) {
        Ok(text) => text,
        Err(error) => {
            eprintln!(
                "ERROR: failed to load bundle from {}: {error}",
                args.bundle.display()
            );
            return ExitCode::from(2);
        }
    };
    match checkpoint_bundle::verify_bundle_json(&text, &public_key, anchor_pin) {
        Ok((verdict, lines)) => {
            for line in lines {
                println!("{line}");
            }
            match verdict {
                BundleVerdict::Valid { .. } => ExitCode::SUCCESS,
                BundleVerdict::Unanchored { .. } => ExitCode::from(3),
            }
        }
        Err(BundleError::Invalid(message)) => {
            eprintln!("INVALID {message}");
            ExitCode::from(1)
        }
        Err(BundleError::Malformed(message)) => {
            eprintln!("MALFORMED: {message}");
            ExitCode::from(2)
        }
    }
}

/// Bound on a checkpoint bundle: the hex SLH-DSA signature (~58 KiB) plus
/// paths and the consistency proof.
const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
