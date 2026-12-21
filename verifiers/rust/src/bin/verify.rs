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

use olympus_verifier::canonicalization::{self, CanonicalizationError};
use olympus_verifier::checkpoint_bundle::{self, BundleError, BundleVerdict, WitnessOptions};
use olympus_verifier::{checkpoint_v6, record_evidence, revocation_epoch, slh_dsa, snapshot_tree};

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
                    eprintln!("ERROR: {e}");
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
                    eprintln!("ERROR: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MonitorEntry {
    format_version: String,
    shard_id: String,
    snapshot_root: String,
    size: String,
    signed_at_unix: String,
    prior_root: String,
    blake3_smt_root: String,
    pq_suite: String,
    key_id_hex: String,
    signature_hex: String,
    append_leaf: String,
    append_path: MonitorPath,
    anchor_hash: String,
}

#[derive(serde::Deserialize)]
struct MonitorPath {
    path_elements: Vec<String>,
    path_indices: Vec<u8>,
}

fn monitor_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("{field}: expected {} lowercase hex digits", N * 2));
    }
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("{field}: {e}"))?;
    Ok(out)
}

fn monitor_decimal(s: &str, field: &str) -> Result<u64, String> {
    let n = s.parse::<u64>().map_err(|_| format!("invalid {field}"))?;
    if n.to_string() != s {
        return Err(format!("noncanonical {field}"));
    }
    Ok(n)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MonitorConsistency {
    prior_size: u64,
    nodes: Vec<String>,
    digest: String,
}

// Always authenticate the signed statement and append witness. When supplied,
// also verify consistency from the caller's own anchor; OTS remains separate.
fn verify_monitor_checkpoint(
    json: &str,
    pin: &str,
    gap: Option<(checkpoint_bundle::AnchorPin, &str)>,
) -> Result<[u8; 32], String> {
    let key = monitor_hex::<{ slh_dsa::PUBLIC_KEY_LEN }>(pin, "pinned public key")?;
    let wire: MonitorEntry = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if wire.format_version != "3" || wire.pq_suite != checkpoint_v6::PQ_SUITE {
        return Err("unsupported monitor checkpoint format or signature suite".into());
    }
    if wire.shard_id.is_empty()
        || wire.shard_id.len() > 128
        || !wire
            .shard_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
    {
        return Err("invalid shardId".into());
    }
    if wire.append_path.path_elements.len() != snapshot_tree::SNAPSHOT_DEPTH
        || wire.append_path.path_indices.len() != snapshot_tree::SNAPSHOT_DEPTH
        || wire.append_path.path_indices.iter().any(|&b| b > 1)
    {
        return Err("invalid appendPath".into());
    }
    let cp = checkpoint_v6::CheckpointV6 {
        shard_id: wire.shard_id,
        snapshot_root: monitor_hex(&wire.snapshot_root, "snapshotRoot")?,
        size: monitor_decimal(&wire.size, "size")?,
        signed_at_unix: monitor_decimal(&wire.signed_at_unix, "signedAtUnix")?,
        prior_root: monitor_hex(&wire.prior_root, "priorRoot")?,
        blake3_smt_root: monitor_hex(&wire.blake3_smt_root, "blake3SmtRoot")?,
    };
    let key_id = monitor_hex(&wire.key_id_hex, "keyIdHex")?;
    let sig = monitor_hex::<{ slh_dsa::SIGNATURE_LEN }>(&wire.signature_hex, "signatureHex")?;
    let siblings = wire
        .append_path
        .path_elements
        .iter()
        .map(|s| monitor_hex(s, "appendPath element"))
        .collect::<Result<Vec<_>, _>>()?;
    let digest = checkpoint_v6::anchor_hash(&cp, &key_id, &sig);
    if digest != monitor_hex::<32>(&wire.anchor_hash, "anchorHash")? {
        return Err("anchorHash does not match signed checkpoint".into());
    }
    checkpoint_v6::verify_checkpoint(
        &cp,
        &monitor_hex(&wire.append_leaf, "appendLeaf")?,
        &siblings,
        &wire.append_path.path_indices,
        &key,
        &key_id,
        &sig,
    )
    .map_err(|e| e.to_string())?;
    if let Some((anchor, proof)) = gap {
        let envelope: MonitorConsistency = serde_json::from_str(proof)
            .map_err(|e| format!("invalid consistency envelope: {e}"))?;
        if envelope.prior_size != anchor.size || anchor.size >= cp.size {
            return Err("consistency proof must extend the pinned anchor size".into());
        }
        if envelope.nodes.len() > 2 * snapshot_tree::SNAPSHOT_DEPTH {
            return Err("consistency proof contains too many nodes".into());
        }
        let nodes = envelope
            .nodes
            .iter()
            .map(|s| monitor_hex(s, "consistency node"))
            .collect::<Result<Vec<_>, _>>()?;
        snapshot_tree::verify_consistency(
            &cp.shard_id,
            anchor.size,
            &anchor.root,
            cp.size,
            &cp.snapshot_root,
            &nodes,
            &monitor_hex(&envelope.digest, "consistency digest")?,
        )
        .map_err(|e| format!("consistency verification failed: {}: {e}", e.code()))?;
    }
    Ok(digest)
}

fn run_verify_record(
    evidence: &Path,
    pq_public_key: &str,
    document: Option<&Path>,
    checkpoint: Option<&str>,
) -> ExitCode {
    let usage = |m: &str| {
        eprintln!("{m}");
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
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(e @ record_evidence::RecordError::Malformed(_)) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("{e}");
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
    eprintln!("ERROR: canonicalization evidence is malformed or unavailable: {error}");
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
                    "ERROR: failed to load witness pin from {}: {error}",
                    path.display()
                );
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
    let witness_options = WitnessOptions {
        pin: witness_pin,
        require: args.require_witness,
    };
    match checkpoint_bundle::verify_bundle_json(&text, &public_key, anchor_pin, witness_options) {
        Ok((verdict, lines, _witness_status)) => {
            for line in lines {
                println!("{line}");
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

#[cfg(test)]
mod monitor_checkpoint_tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../test_vectors/checkpoint_v6_vectors.json"
        ))
        .unwrap()
    }

    fn monitor_entry(vectors: &serde_json::Value) -> serde_json::Value {
        let base = &vectors["base"];
        let digest = vectors["digests"]["anchor_hash"].as_str().unwrap();
        serde_json::json!({
            "formatVersion": "3",
            "shardId": base["shard_id"],
            "snapshotRoot": base["snapshot_root"],
            "size": base["size"].as_u64().unwrap().to_string(),
            "signedAtUnix": base["signed_at_unix"].as_u64().unwrap().to_string(),
            "priorRoot": base["prior_root"],
            "blake3SmtRoot": base["blake3_smt_root"],
            "pqSuite": checkpoint_v6::PQ_SUITE,
            "keyIdHex": base["key_id"],
            "signatureHex": base["signature"],
            "appendLeaf": base["append_leaf"],
            "appendPath": {
                "path_elements": base["append_siblings"],
                "path_indices": base["append_bits"],
            },
            "anchorHash": digest,
            "anchoring": "unanchored",
        })
    }

    #[test]
    fn authenticates_exact_monitor_shape_and_refuses_wrong_evidence() {
        let vectors = fixture();
        let pin = vectors["base"]["trusted_public_key"].as_str().unwrap();
        let digest = vectors["digests"]["anchor_hash"].as_str().unwrap();
        let valid = monitor_entry(&vectors);
        assert_eq!(
            hex::encode(verify_monitor_checkpoint(&valid.to_string(), pin, None).unwrap()),
            digest
        );
        assert_eq!(
            verify_monitor_checkpoint(&valid.to_string(), &"11".repeat(64), None).unwrap_err(),
            "the signature names a key other than the pinned one"
        );
        for (field, value, expected) in [
            (
                "anchorHash",
                serde_json::json!("00".repeat(32)),
                "anchorHash does not match signed checkpoint",
            ),
            (
                "appendLeaf",
                serde_json::json!("00".repeat(32)),
                "append path: path folds to a root that differs from the signed root",
            ),
            ("size", serde_json::json!("05"), "noncanonical size"),
        ] {
            let mut changed = valid.clone();
            changed[field] = value;
            assert_eq!(
                verify_monitor_checkpoint(&changed.to_string(), pin, None).unwrap_err(),
                expected,
                "{field}"
            );
        }
    }

    #[test]
    fn checks_gap_from_independent_anchor_to_signed_target() {
        let vectors = fixture();
        let cp = &vectors["base"];
        let pin = cp["trusted_public_key"].as_str().unwrap();
        assert_eq!(cp["size"].as_u64(), Some(5));
        let entry = monitor_entry(&vectors).to_string();

        // Size five is covered by [0,4) at depth two and the final leaf.
        let nodes = [
            monitor_hex(cp["append_siblings"][2].as_str().unwrap(), "frontier").unwrap(),
            monitor_hex(cp["append_leaf"].as_str().unwrap(), "leaf").unwrap(),
        ];
        let anchor = checkpoint_bundle::AnchorPin {
            size: 0,
            root: snapshot_tree::empty_hashes()[snapshot_tree::SNAPSHOT_DEPTH],
        };
        let digest = snapshot_tree::consistency_digest(
            cp["shard_id"].as_str().unwrap(),
            anchor.size,
            &anchor.root,
            5,
            &monitor_hex(cp["snapshot_root"].as_str().unwrap(), "root").unwrap(),
            &nodes,
        );
        let mut proof = serde_json::json!({"prior_size": 0, "nodes": nodes.map(hex::encode), "digest": hex::encode(digest)});
        assert_eq!(
            hex::encode(
                verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string()))).unwrap()
            ),
            vectors["digests"]["anchor_hash"].as_str().unwrap(),
        );
        let wrong = checkpoint_bundle::AnchorPin {
            root: [1; 32],
            ..anchor
        };
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((wrong, &proof.to_string())))
                .unwrap_err()
                .contains("consistency_digest_mismatch")
        );
        proof["prior_size"] = 1.into();
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string())))
                .unwrap_err()
                .contains("pinned anchor size")
        );
        proof["prior_size"] = 0.into();
        proof["nodes"][0] = "00".repeat(32).into();
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string())))
                .unwrap_err()
                .contains("consistency_digest_mismatch")
        );
    }
}
