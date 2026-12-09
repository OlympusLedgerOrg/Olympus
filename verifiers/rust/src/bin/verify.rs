//! `olympus-verifier verify` — independent Groth16 verifier CLI.
//!
//! Red-team C1: `docs/court-evidence.md` §2 documents this binary so a court
//! / opposing counsel can independently verify a snarkjs proof against the
//! published `*_vkey.json` without trusting Olympus's runtime.
//!
//! Invocation (matches court-evidence.md):
//!
//! ```text
//! cargo run --release -- verify \
//!     --circuit document_existence \
//!     --vkey ../../proofs/keys/verification_keys/document_existence_vkey.json \
//!     --proof <proof.json> \
//!     --public-signals <signals.json>
//! ```
//!
//! The canonicalization composite (ADR-0045 step 5) needs no Groth16 proof:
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

use clap::{Parser, Subcommand, ValueEnum};

use olympus_verifier::canonicalization::{self, CanonicalizationError};
use olympus_verifier::empty_root;
use olympus_verifier::groth16::{self, VerifyError};
use olympus_verifier::pedersen::{parse_dec, Curve, Point};

#[derive(Parser)]
#[command(
    name = "olympus-verifier",
    about = "Independent Olympus verifier (Groth16 + offline SMT)",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a Groth16 proof against a snarkjs verification key + public signals.
    Verify(VerifyArgs),
    /// Verify that a private JSON document canonicalizes to a record committed
    /// in a shard root Olympus signed (ADR-0045 step 5): a RISC Zero
    /// canonicalization receipt plus BLAKE3 SMT membership evidence.
    VerifyCanonicalization(VerifyCanonicalizationArgs),
}

#[derive(Parser)]
struct VerifyArgs {
    /// Logical circuit name — used only for human-readable output. The vkey is
    /// the actual authority; pass the matching `*_vkey.json` via `--vkey`.
    #[arg(long, value_enum)]
    circuit: Circuit,

    /// Path to the snarkjs verification-key JSON.
    #[arg(long)]
    vkey: PathBuf,

    /// Path to the snarkjs proof JSON (pi_a / pi_b / pi_c).
    #[arg(long)]
    proof: PathBuf,

    /// Path to the public-signals JSON (array of decimal strings).
    #[arg(long = "public-signals")]
    public_signals: PathBuf,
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

// `rename_all = "snake_case"` pins the accepted CLI spellings to the
// snake_case names documented in court-evidence.md §3 (e.g.
// `--circuit document_existence`). Without this clap defaults to
// kebab-case and `--circuit document_existence` would reject.
#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Circuit {
    DocumentExistence,
    NonExistence,
    // `redaction_validity` was removed by ADR-0030 §4 (the Groth16 redaction
    // circuit was replaced by the signed-Merkle fold; see
    // `verifiers/rust/src/redaction.rs`), so there is no arm for it here.
    // The honest logical name describes the live R1CS. The misleading
    // historical public identifier is retired rather than accepted as an
    // alias: raw Groth16 verification proves neither canonicalization nor a
    // signature.
    #[value(name = "unified_section_commitment_inclusion_root")]
    UnifiedSectionCommitment,
}

impl Circuit {
    fn as_str(self) -> &'static str {
        match self {
            Circuit::DocumentExistence => "document_existence",
            Circuit::NonExistence => "non_existence",
            Circuit::UnifiedSectionCommitment => "unified_section_commitment_inclusion_root",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Verify(args) => run_verify(args),
        Cmd::VerifyCanonicalization(args) => run_verify_canonicalization(args),
    }
}

fn run_verify(args: VerifyArgs) -> ExitCode {
    // Read the vkey bytes ourselves so we can publish a BLAKE3 digest
    // alongside the human-readable accept/reject line. `--circuit` is
    // a cosmetic label; the cryptographic authority is the vkey file,
    // and surfacing its identifying hash lets a court / opposing
    // counsel pin "verified with THIS vkey" without trusting the
    // operator's choice of circuit name.
    let vkey_bytes = match std::fs::read(&args.vkey) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "ERROR: failed to load vkey from {}: {e}",
                args.vkey.display()
            );
            return ExitCode::from(2);
        }
    };
    let vkey_blake3 = blake3::hash(&vkey_bytes).to_hex().to_string();
    let vkey_str = match std::str::from_utf8(&vkey_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "ERROR: vkey {} is not valid UTF-8: {e}",
                args.vkey.display()
            );
            return ExitCode::from(2);
        }
    };
    let vk = match groth16::parse_vkey_json(vkey_str) {
        Ok(v) => v,
        Err(e) => return fail_parse("vkey", &args.vkey, &e),
    };
    let proof = match groth16::load_proof(&args.proof) {
        Ok(p) => p,
        Err(e) => return fail_parse("proof", &args.proof, &e),
    };
    let signals = match groth16::load_public_signals(&args.public_signals) {
        Ok(s) => s,
        Err(e) => return fail_parse("public-signals", &args.public_signals, &e),
    };

    match groth16::verify(&vk, &proof, &signals) {
        Ok(()) => {
            // A valid pairing is NOT sufficient. Both the document-existence
            // and unified circuits switch off their `leafIndex < treeSize`
            // bounds check when `treeSize == 0`, delegating it to the
            // verifier: an honest proof over a privately built tree can
            // otherwise be replayed as `[arbitrary_root, leafIndex, 0]`
            // (audit H-2 / OLY-H3). The signal layout is derived from the
            // vkey's public-input count — `verify` above has already required
            // it to equal `signals.len()` — and `--circuit`, a label that is
            // cosmetic everywhere else in this binary, is then required to
            // agree with it. A mismatched label is a hard error, so it cannot
            // select a layout without `treeSize` and skip the check.
            if let Err(error) =
                empty_root::enforce_empty_tree_invariant(args.circuit.as_str(), &signals)
            {
                eprintln!(
                    "REJECT: {error}\n     circuit:     {}\n     vkey:        {}\n     vkey blake3: {}",
                    args.circuit.as_str(),
                    args.vkey.display(),
                    vkey_blake3,
                );
                return ExitCode::from(1);
            }
            println!(
                "OK: Groth16 proof accepted for circuit `{}` ({} public signals)\n     vkey:        {}\n     vkey blake3: {}",
                args.circuit.as_str(),
                signals.len(),
                args.vkey.display(),
                vkey_blake3,
            );
            ExitCode::SUCCESS
        }
        Err(VerifyError::Rejected) => {
            eprintln!(
                "REJECT: Groth16 pairing check failed for circuit `{}`\n     vkey:        {}\n     vkey blake3: {}",
                args.circuit.as_str(),
                args.vkey.display(),
                vkey_blake3,
            );
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("ERROR: verify failed: {e}");
            ExitCode::from(2)
        }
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

fn fail_parse(label: &str, path: &Path, e: &VerifyError) -> ExitCode {
    eprintln!("ERROR: failed to load {label} from {}: {e}", path.display());
    ExitCode::from(2)
}
