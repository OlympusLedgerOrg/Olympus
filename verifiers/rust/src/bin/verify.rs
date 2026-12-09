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
//!     --authority-x <decimal> --authority-y <decimal>
//! ```
//!
//! Exits 0 on accept, 1 on clean reject, 2 on malformed inputs / parse error.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use olympus_verifier::canonicalization::{self, CanonicalizationError};
use olympus_verifier::pedersen::{parse_dec, Curve, Point};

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
    /// for the canonical record: the existence proof, the shard root and its
    /// `SmtRootAttestation` signature.
    #[arg(long = "smt-evidence")]
    smt_evidence: PathBuf,

    /// Pinned checkpoint-authority Baby Jubjub public key, x coordinate (decimal).
    /// Obtain it out of band; the evidence file is never trusted for it.
    #[arg(long = "authority-x")]
    authority_x: String,

    /// Pinned checkpoint-authority Baby Jubjub public key, y coordinate (decimal).
    #[arg(long = "authority-y")]
    authority_y: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::VerifyCanonicalization(args) => run_verify_canonicalization(args),
    }
}

fn run_verify_canonicalization(args: VerifyCanonicalizationArgs) -> ExitCode {
    let (Some(x), Some(y)) = (parse_dec(&args.authority_x), parse_dec(&args.authority_y)) else {
        eprintln!("ERROR: --authority-x and --authority-y must be decimal integers");
        return ExitCode::from(2);
    };
    let authority = Point { x, y };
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

    let curve = Curve::baby_jubjub();
    match canonicalization::verify_receipt_inclusion(
        &encoded_receipt,
        &args.source_commitment,
        &proof,
        &root,
        &curve,
        &authority,
    ) {
        Ok(verified) => {
            println!(
                "OK: canonical JSON is committed under a shard root the pinned authority signed\n     \
                 guest image id:    {}\n     source commitment: {}\n     canonical digest:  {}\n     \
                 shard:             {}\n     shard root:        {}\n     ledger root:       {}\n     \
                 tree size:         {}",
                verified.image_id,
                hex::encode(verified.source_commitment),
                hex::encode(verified.canonical_digest),
                root.shard_id,
                hex::encode(root.blake3_smt_root),
                hex::encode(root.ledger_root),
                root.tree_size,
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

/// Bound on the evidence file: 256 siblings as JSON byte arrays are ~40 KiB.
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
