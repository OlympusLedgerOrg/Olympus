//! `olympus` — the Olympus dataset-manifest client.
//!
//! Hash shards locally, build a dataset manifest, commit its root to an Olympus
//! node, and produce / verify record-level inclusion and exclusion proofs — all
//! without the desktop app or any GUI, so it drops into a data pipeline.
//!
//! Run `olympus help` for the command list.

mod args;
mod dataset;
mod ledger_evidence;
mod scan;
#[cfg(feature = "server")]
mod server;
mod terminal;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use args::Args;
use olympus_manifest::commit::{seal, SealedManifest};
use olympus_manifest::diff::{seal_incremental, verify_link, LinkVerdict};
use olympus_manifest::proof::{verify_against_manifest, ProofKind, RecordProofBundle, Verdict};
use olympus_manifest::{DatasetManifest, DatasetMetadata, ManifestError, RecordIndex};
use scan::ShardMode;
use terminal::escape;

const USAGE: &str = "\
olympus — Olympus dataset-manifest client

USAGE:
    olympus <command> [options]

COMMANDS:
    build    Hash a local directory into a dataset manifest + record index
    prove    Produce an inclusion/exclusion proof for a record
    verify   Verify a record proof against a pinned --expected-root, or `verify <bundle.json>`
    diff     Seal an incremental version on top of a parent (v2 = v1 − + )
    link     Structural version-link check (never VALID; exit 3 when consistent)
    hash     BLAKE3-hash a file
    dataset-build   Commit a JSONL file or directory (RFC-0000), sign the header
    dataset-verify  Verify a dataset header's signature (and its private sidecar)
    commit   POST a manifest to an Olympus node            [requires: --features server]
    fetch    Pull a record's ledger evidence from a node   [requires: --features server]
    help     Show this help

Run `olympus <command>` with no options to see that command's flags.
";

fn main() -> ExitCode {
    let argv = match std::env::args_os() // nosemgrep: rust.lang.security.args-os.args-os
        .skip(1)
        .map(|arg| {
            arg.into_string().map_err(|arg| {
                format!(
                    "non-UTF-8 command-line argument is not supported: {}",
                    std::path::PathBuf::from(arg).display()
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(argv) => argv,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let mut argv = argv.into_iter();
    let Some(command) = argv.next() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let args = Args::parse(argv);

    let result: Result<u8, String> = match command.as_str() {
        "build" => cmd_build(&args),
        "prove" => cmd_prove(&args),
        "verify" => cmd_verify(&args),
        "diff" => cmd_diff(&args),
        "link" => cmd_link(&args),
        "hash" => cmd_hash(&args),
        "dataset-build" => dataset::cmd_build(&args).map(|_| EXIT_OK),
        "dataset-verify" => dataset::cmd_verify(&args).map(|_| EXIT_OK),
        "commit" => cmd_commit(&args),
        "fetch" => cmd_fetch(&args),
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(EXIT_OK)
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };

    match result {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// Exit codes for verification verdicts, shared with the Python CLI and the
/// checkpoint-bundle verifier: 0 only for an anchored `VALID`, 1 for
/// `INVALID`/errors, 3 for a structurally consistent but unanchored result
/// (`UNANCHORED` record proof, `STRUCTURAL LINK OK`) that must not gate a
/// pipeline as success.
const EXIT_OK: u8 = 0;
const EXIT_UNANCHORED: u8 = 3;

/// Map a manifest-layer error to a CLI message.
/// A manifest error as printable text: its message can quote ids and
/// labels from the input files.
fn me(e: ManifestError) -> String {
    escape(&e.to_string()).into_owned()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("parsing {path}: {}", escape(&e.to_string())))
}

fn write_bytes(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("writing {path}: {e}"))
}

fn metadata_from_args(a: &Args) -> DatasetMetadata {
    let mut m = DatasetMetadata {
        name: a.opt("name").map(str::to_string),
        description: a.opt("description").map(str::to_string),
        license: a.opt("license").map(str::to_string),
        source: a.opt("source").map(str::to_string),
        ..DatasetMetadata::default()
    };
    if let Some(p) = a.opt("parser-id") {
        m.parser_id = p.to_string();
    }
    if let Some(v) = a.opt("parser-version") {
        m.canonical_parser_version = v.to_string();
    }
    if let Some(h) = a.opt("model-hash") {
        m.model_hash = h.to_string();
    }
    m
}

/// Re-seal a sealed manifest from its document + record index, checking the
/// recomputed root matches the document (so proofs are answered against the
/// committed root, or we fail loudly).
fn reseal(manifest: &DatasetManifest, index: &RecordIndex) -> Result<SealedManifest, String> {
    let sealed = seal(
        &manifest.dataset_id,
        manifest.version,
        manifest.created_at,
        manifest.metadata.clone(),
        index,
    )
    .map_err(me)?;
    if sealed.manifest.manifest_root != manifest.manifest_root {
        return Err(format!(
            "index does not reproduce the manifest root\n  manifest: {}\n  index:    {}",
            manifest.manifest_root, sealed.manifest.manifest_root
        ));
    }
    Ok(sealed)
}

/// Ensure every flag in `required` is present; otherwise print `usage` and
/// return an error naming the first missing one. Used so a command shows its
/// banner whenever *any* required flag is absent, not just the first checked.
fn require(a: &Args, required: &[&str], usage: &str) -> Result<(), String> {
    for key in required {
        if a.opt(key).is_none() {
            print!("{usage}");
            return Err(format!("missing required --{key}"));
        }
    }
    Ok(())
}

// ── build ────────────────────────────────────────────────────────────────────

const BUILD_USAGE: &str = "\
olympus build --data <dir> --dataset-id <id> [options]

    --data <dir>            Directory of records to hash (required)
    --dataset-id <id>       Logical dataset id (required)
    --version <n>           Dataset version (default 1)
    --shard <id>            Put all records in this shard (default 'files')
    --shard-from-subdir     Use each top-level subdirectory as a shard id
    --out <path>            Manifest output path (default manifest.json)
    --index <path>          Record-index output path (default index.json)
    --created-at <unix>     Creation timestamp (default now)
    --name/--description/--license/--source <text>   Dataset metadata
    --parser-id/--parser-version/--model-hash <text> Provenance bound into leaves
";

fn cmd_build(a: &Args) -> Result<u8, String> {
    require(a, &["data", "dataset-id"], BUILD_USAGE)?;
    let data = a.req("data")?;
    let dataset_id = a.req("dataset-id")?;
    let version: u64 = a
        .get_or("version", "1")
        .parse()
        .map_err(|_| "bad --version")?;
    let created_at: i64 = match a.opt("created-at") {
        Some(s) => s.parse().map_err(|_| "bad --created-at")?,
        None => now_unix(),
    };
    let mode = if a.has("shard-from-subdir") {
        ShardMode::BySubdir {
            fallback: "_root".into(),
        }
    } else {
        ShardMode::Single(a.get_or("shard", "files").to_string())
    };

    let (index, total_bytes) = scan::scan(std::path::Path::new(data), &mode)
        .map_err(|e| format!("scanning {data}: {e}"))?;
    let record_count = index.record_count();
    let metadata = metadata_from_args(a);
    let sealed = seal(dataset_id, version, created_at, metadata, &index).map_err(me)?;

    let manifest_path = a.get_or("out", "manifest.json");
    let index_path = a.get_or("index", "index.json");
    write_bytes(
        manifest_path,
        &sealed.manifest.to_canonical_bytes().map_err(me)?,
    )?;
    write_bytes(
        index_path,
        &serde_json::to_vec_pretty(&index).map_err(|e| e.to_string())?,
    )?;

    let content_hash = sealed.manifest.content_hash().map_err(me)?;
    println!("built dataset '{dataset_id}' v{version}");
    println!("  records:       {record_count}");
    println!("  shards:        {}", sealed.manifest.shards.len());
    println!("  bytes hashed:  {total_bytes}");
    println!("  manifest_root: {}", sealed.manifest.manifest_root);
    println!(
        "  manifest blob: {manifest_path}  (sha = blake3:{})",
        hex::encode(content_hash)
    );
    println!("  record index:  {index_path}");
    Ok(EXIT_OK)
}

// ── prove ────────────────────────────────────────────────────────────────────

const PROVE_USAGE: &str = "\
olympus prove --manifest <path> --index <path> --shard <id> --record <id> [options]

    --manifest <path>   Manifest document (required)
    --index <path>      Record index that reproduces it (required)
    --shard <id>        Shard the record lives in (required)
    --record <id>       Record id to prove (required)
    --version <n>       Record version (default 1)
    --kind <k>          'inclusion' | 'exclusion' | 'auto' (default auto)
    --out <path>        Write proof JSON here (default stdout)
";

/// Render a record as `<shard>/<record_id>`, without repeating the shard when
/// the id already starts with it. Ids produced by `--shard-from-subdir` are
/// paths relative to `--data`, so they carry the shard prefix themselves.
fn display_record(shard_id: &str, record_id: &str) -> String {
    let shard_prefix = record_id.strip_prefix(shard_id);
    // Both ids come from the proof file, so the result is escaped.
    if matches!(shard_prefix, Some(rest) if rest.starts_with('/')) {
        escape(record_id).into_owned()
    } else {
        format!("{}/{}", escape(shard_id), escape(record_id))
    }
}

/// Records the caller probably meant when `record` is not in `shard_id`: the
/// same basename in that shard, or that exact id in another shard (a wrong
/// `--shard`).
///
/// `--kind auto` uses this so a typo does not become a valid-looking exclusion
/// proof: proving `doc-1.txt` absent when the index holds `train/doc-1.txt`
/// answers a question nobody asked. The entries are rendered for the refusal
/// message.
fn near_misses(index: &RecordIndex, shard_id: &str, record: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for shard in &index.shards {
        for r in &shard.records {
            let hit = if shard.shard_id == shard_id {
                r.record_id != record && r.record_id.rsplit('/').next() == Some(record)
            } else {
                r.record_id == record
            };
            if hit {
                out.push(format!("{:?} in shard {:?}", r.record_id, shard.shard_id));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn cmd_prove(a: &Args) -> Result<u8, String> {
    require(a, &["manifest", "index", "shard", "record"], PROVE_USAGE)?;
    let manifest: DatasetManifest = read_json(a.req("manifest")?)?;
    let index: RecordIndex = read_json(a.req("index")?)?;
    let sealed = reseal(&manifest, &index)?;

    let shard = a.req("shard")?;
    let record = a.req("record")?;
    let version: u64 = a
        .get_or("version", "1")
        .parse()
        .map_err(|_| "bad --version")?;
    let kind = a.get_or("kind", "auto");

    // An unknown shard has no records at all, so both proof kinds would answer a
    // vacuous question in it. Fail instead of emitting that proof.
    if !index.shards.iter().any(|s| s.shard_id == shard) {
        let known = index
            .shards
            .iter()
            .map(|s| format!("{:?}", s.shard_id))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "shard {shard:?} is not in the index (index shards: {known})"
        ));
    }

    let bundle = match kind {
        "inclusion" => sealed.prove_inclusion(shard, record, version).map_err(me)?,
        "exclusion" => sealed.prove_exclusion(shard, record, version).map_err(me)?,
        "auto" => match sealed.prove_inclusion(shard, record, version) {
            Ok(b) => b,
            Err(ManifestError::RecordNotFound { .. }) => {
                let candidates = near_misses(&index, shard, record);
                if !candidates.is_empty() {
                    return Err(format!(
                        "record {record:?} is not an id in shard {shard:?}; the index has {} \
                         (ids must match the index exactly; --kind exclusion proves absence anyway)",
                        candidates.join(", ")
                    ));
                }
                sealed.prove_exclusion(shard, record, version).map_err(me)?
            }
            Err(e) => return Err(me(e)),
        },
        other => return Err(format!("bad --kind {other:?} (inclusion|exclusion|auto)")),
    };

    let json = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
    match a.opt("out") {
        Some(path) => {
            write_bytes(path, &json)?;
            eprintln!(
                "{:?} proof for {} -> {path}",
                bundle.kind,
                display_record(&bundle.shard_id, &bundle.record_id)
            );
        }
        None => println!("{}", String::from_utf8_lossy(&json)),
    }
    Ok(EXIT_OK)
}

// ── verify ───────────────────────────────────────────────────────────────────

const VERIFY_USAGE: &str = "\
olympus verify --proof <path> --manifest <path> [--expected-root <64hex>]
olympus verify <evidence.json> --pq-public-key <hex> [--manifest <path>]

    --proof <path>      Record proof bundle to verify (record-proof mode)
    --manifest <path>   Manifest document the proof is checked against; with
                        a positional ledger evidence file, binds that blob to
                        the evidence's contentHash. The document itself is
                        unauthenticated in record-proof mode.
    --expected-root <64hex>
                        Pinned manifest_root (64 lowercase hex), obtained out
                        of band from the anchored manifest. Required for a
                        VALID verdict (exit 0, naming the full root). Without
                        it a structurally consistent proof is UNANCHORED
                        (exit 3); a pin that differs from the manifest root
                        is INVALID RootMismatch (exit 1).
    --pq-public-key <hex>
                        Pinned SLH-DSA-SHA2-256s checkpoint public key (64
                        bytes, lowercase hex) for positional ledger evidence
                        (`olympus fetch` output), obtained out of band from
                        the ledger operator. Required: the evidence names its
                        signer only by key ID, which must be this key's.
";

fn cmd_verify(a: &Args) -> Result<u8, String> {
    // Fail closed on unknown flags: a misspelled trust flag must not be
    // silently ignored while the verdict prints VALID (audit Slice 3, C1).
    if a.opt("authority-key").is_some() {
        return Err(
            "--authority-key (a Baby Jubjub key) is retired: ledger evidence is \
                    signed by an SLH-DSA checkpoint key, so pin it with --pq-public-key <hex>"
                .into(),
        );
    }
    let unknown = a.unknown_keys(&["proof", "manifest", "pq-public-key", "expected-root"]);
    if !unknown.is_empty() {
        return Err(format!(
            "unknown flag(s) for verify: {}\n\n{VERIFY_USAGE}",
            unknown
                .iter()
                .map(|k| format!("--{k}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if a.positional().len() > 1 {
        return Err(format!(
            "verify takes at most one bundle path\n\n{VERIFY_USAGE}"
        ));
    }
    if a.positional().len() == 1 && a.opt("proof").is_none() {
        if a.opt("expected-root").is_some() {
            return Err(
                "--expected-root applies only to record-proof mode (--proof/--manifest); \
                 ledger evidence is anchored by --pq-public-key"
                    .into(),
            );
        }
        return cmd_verify_ledger_evidence(
            &a.positional()[0],
            a.opt("manifest"),
            a.opt("pq-public-key"),
        );
    }
    if a.opt("pq-public-key").is_some() {
        return Err("--pq-public-key applies only to a positional ledger evidence file".into());
    }
    require(a, &["proof", "manifest"], VERIFY_USAGE)?;
    // A malformed pin fails closed before any verdict is printed: it must
    // never degrade into "no pin" (UNANCHORED) or be silently ignored.
    let expected_root = match a.opt("expected-root") {
        Some(pin) => Some(parse_expected_root(pin)?),
        None => None,
    };
    let bundle: RecordProofBundle = read_json(a.req("proof")?)?;
    let manifest: DatasetManifest = read_json(a.req("manifest")?)?;

    // Labels fail closed: schema/dataset/version/metadata-provenance
    // mismatches are LabelMismatch, never a warning followed by VALID. A
    // structurally invalid proof is INVALID (exit 1) with or without a pin.
    let verdict = verify_against_manifest(&bundle, &manifest).map_err(me)?;

    let label = match bundle.kind {
        ProofKind::Inclusion => "INCLUSION",
        ProofKind::Exclusion => "EXCLUSION",
    };
    if verdict != Verdict::Valid {
        println!("INVALID {label}: {verdict:?}");
        return Err(format!("proof did not verify: {verdict:?}"));
    }
    // Structurally consistent with the supplied manifest. That manifest is
    // unauthenticated, so VALID additionally requires the caller's pinned
    // root to match it exactly (audit M9/L13: no VALID without a named
    // anchor, and the full root is named). The pin authenticates the root and
    // nothing else in that file, so the dataset name and version are printed
    // as what the file claims.
    let relation = match bundle.kind {
        ProofKind::Inclusion => "is committed in",
        ProofKind::Exclusion => "is absent from",
    };
    let record = display_record(&bundle.shard_id, &bundle.record_id);
    // Escaped: the name is the file's own text and must not be able to print a
    // verdict line of its own.
    let dataset_id = manifest.dataset_id.escape_debug();
    match expected_root {
        None => {
            println!(
                "UNANCHORED {label}: {record} {relation} dataset '{}' v{} \
                 (manifest_root {} is unauthenticated; pass --expected-root \
                 <64hex> pinned out of band to anchor it)",
                dataset_id, manifest.version, manifest.manifest_root,
            );
            Ok(EXIT_UNANCHORED)
        }
        Some(pin) if pin != manifest.manifest_root => {
            println!(
                "INVALID {label}: RootMismatch (expected-root {pin} != \
                 manifest_root {} for dataset '{}' v{})",
                manifest.manifest_root, dataset_id, manifest.version,
            );
            Err("proof did not verify: RootMismatch".into())
        }
        Some(pin) => {
            println!(
                "VALID {label}: {record} {relation} anchored root {pin} \
                 (manifest file claims dataset '{}' v{}, not authenticated)",
                dataset_id, manifest.version,
            );
            Ok(EXIT_OK)
        }
    }
}

/// Validate a `--expected-root` pin: exactly 64 lowercase hex characters.
/// Uppercase or truncated pins are refused, not normalised, so the value the
/// operator pinned is the value compared and printed.
fn parse_expected_root(pin: &str) -> Result<String, String> {
    if pin.len() == 64
        && pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(pin.to_string())
    } else {
        Err(format!(
            "--expected-root must be 64 lowercase hex characters, got {pin:?}"
        ))
    }
}

/// Check that the bytes at `path` are the blob the ledger evidence commits, and
/// return the manifest they contain.
///
/// The evidence's `contentHash` is an input to the record's snapshot leaf, which
/// the signed checkpoint root covers, so this equality is what makes the
/// manifest's `manifest_root` trustworthy.
fn bind_manifest(path: &str, content_hash: &str) -> Result<DatasetManifest, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let actual = blake3::hash(&bytes).to_hex().to_string();
    if !actual.eq_ignore_ascii_case(content_hash) {
        return Err(format!(
            "manifest {path} is not the committed blob: blake3 {actual}, \
             evidence contentHash {}",
            escape(content_hash)
        ));
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        let e = escape(&e.to_string()).into_owned();
        format!("{path} is not an Olympus dataset manifest: {e}")
    })
}

/// Verify ledger evidence (`olympus fetch` output) without contacting a node.
///
/// `pq_public_key` is the ledger operator's checkpoint key, obtained out of
/// band. It is required: the evidence names its signer only by key ID, so a
/// key taken from anywhere the evidence points would prove only internal
/// consistency. The retired `olympus-proof-v1` bundle (Baby Jubjub over the
/// Poseidon snapshot tree) is refused by name.
///
/// With `manifest`, the evidence is also bound to that blob: the file's BLAKE3
/// must equal the evidence's `contentHash` before the manifest root is
/// reported.
fn cmd_verify_ledger_evidence(
    path: &str,
    manifest: Option<&str>,
    pq_public_key: Option<&str>,
) -> Result<u8, String> {
    let pinned = match pq_public_key {
        Some(key) => ledger_evidence::parse_pinned_key(key)?,
        None => {
            return Err(
                "refusing to verify ledger evidence without a pinned checkpoint key: \
                 pass --pq-public-key <hex> with the ledger operator's SLH-DSA \
                 checkpoint public key obtained out of band"
                    .into(),
            )
        }
    };
    let raw: serde_json::Value = read_json(path)?;
    if raw.pointer("/protocol/schema").and_then(|v| v.as_str()) == Some("olympus-proof-v1") {
        return Err(
            "olympus-proof-v1 bundles are retired (a Baby Jubjub signature over the \
             Poseidon snapshot tree, ADR-0048 step 4); fetch the record's format-3 \
             evidence with `olympus fetch` and verify that"
                .into(),
        );
    }
    let content_hash = raw
        .get("contentHash")
        .and_then(|v| v.as_str())
        .ok_or("evidence field contentHash is missing")?;
    // Refuse before the signature check: a blob that is not the committed one
    // cannot supply a trustworthy manifest_root whatever the evidence says.
    let bound = match manifest {
        Some(path) => Some(bind_manifest(path, content_hash)?),
        None => None,
    };
    let record = ledger_evidence::verify_evidence(&raw, &pinned)?;
    println!(
        "Result: VALID\nContent Hash: {}\nShard: {}\nRecord: index {} of {}\n\
         Checkpoint: signed at {} (unix) by key {}",
        record.content_hash,
        escape(&record.shard_id),
        record.index,
        record.size,
        record.signed_at_unix,
        record.key_id_hex,
    );
    if let Some(m) = &bound {
        println!(
            "Manifest: BOUND to content_hash {} (manifest_root {})",
            record.content_hash, m.manifest_root
        );
    }
    Ok(EXIT_OK)
}

// ── diff (incremental version) ────────────────────────────────────────────────

const DIFF_USAGE: &str = "\
olympus diff --parent-manifest <p> --parent-index <p> --child-manifest <c> --child-index <c> [options]

    --parent-manifest <path>  Parent manifest document (required)
    --parent-index <path>     Parent record index (required)
    --child-manifest <path>   Child manifest document (required)
    --child-index <path>      Child record index (required)
    --out-child <path>        Write the child manifest with parent+diff filled
                              (default: overwrite --child-manifest)
    --out-diff <path>         Write the diff artifact (default diff.json)
";

fn cmd_diff(a: &Args) -> Result<u8, String> {
    require(
        a,
        &[
            "parent-manifest",
            "parent-index",
            "child-manifest",
            "child-index",
        ],
        DIFF_USAGE,
    )?;
    let parent_doc: DatasetManifest = read_json(a.req("parent-manifest")?)?;
    let parent_index: RecordIndex = read_json(a.req("parent-index")?)?;
    let child_doc: DatasetManifest = read_json(a.req("child-manifest")?)?;
    let child_index: RecordIndex = read_json(a.req("child-index")?)?;

    let parent = reseal(&parent_doc, &parent_index)?;
    let mut child = reseal(&child_doc, &child_index)?;
    let diff = seal_incremental(&parent, &mut child, &parent_index, &child_index).map_err(me)?;

    let child_out = a
        .opt("out-child")
        .unwrap_or_else(|| a.req("child-manifest").unwrap());
    write_bytes(child_out, &child.manifest.to_canonical_bytes().map_err(me)?)?;
    let diff_out = a.get_or("out-diff", "diff.json");
    write_bytes(
        diff_out,
        &serde_json::to_vec_pretty(&diff).map_err(|e| e.to_string())?,
    )?;

    let summary = child.manifest.diff.as_ref().unwrap();
    println!(
        "sealed incremental v{} on parent v{}",
        child.manifest.version, parent.manifest.version
    );
    println!("  added:     {}", summary.added);
    println!("  removed:   {}", summary.removed);
    println!("  diff_root: {}", summary.diff_root);
    println!("  child manifest -> {child_out}");
    println!("  diff artifact  -> {diff_out}");
    Ok(EXIT_OK)
}

// ── link ─────────────────────────────────────────────────────────────────────

const LINK_USAGE: &str = "\
olympus link --child <path> --parent-manifest <path> --diff <path>

    --child <path>           Child manifest document (required)
    --parent-manifest <path> Parent manifest document (required); the diff
                             endpoints and child labels are bound to it
    --diff <path>            Diff artifact (required)

Structural check only: neither manifest is authenticated and diff
completeness (no unlisted changes) is unproven, so a consistent link is
STRUCTURAL LINK OK with exit 3, never VALID. An inconsistent link is
INVALID LINK with exit 1.
";

fn cmd_link(a: &Args) -> Result<u8, String> {
    // Fail closed on unknown flags/positionals, as in `verify`: a misspelled
    // trust flag must not be silently ignored beside a passing verdict.
    let unknown = a.unknown_keys(&["child", "parent-manifest", "diff"]);
    if !unknown.is_empty() || !a.positional().is_empty() {
        return Err(format!(
            "unknown flag(s) for link: {}\n\n{LINK_USAGE}",
            unknown
                .iter()
                .map(|k| format!("--{k}"))
                .chain(a.positional().iter().cloned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    require(a, &["child", "parent-manifest", "diff"], LINK_USAGE)?;
    let child: DatasetManifest = read_json(a.req("child")?)?;
    let parent: DatasetManifest = read_json(a.req("parent-manifest")?)?;
    let diff: olympus_manifest::diff::ManifestDiff = read_json(a.req("diff")?)?;

    // Structural only (audit M4): the manifests are unauthenticated and an
    // unlisted change — even an empty diff over a changed root — reconciles.
    // A consistent link therefore exits 3 as STRUCTURAL LINK OK, never VALID.
    match verify_link(&parent, &child, &diff) {
        Ok(LinkVerdict::StructuralOk) => {
            println!(
                "STRUCTURAL LINK OK: dataset '{}' v{} names parent v{} − {} + {} \
                 (parent_root {}, child_root {}, diff_root {}); manifests are \
                 unauthenticated and diff completeness is unproven",
                child.dataset_id.escape_debug(),
                child.version,
                parent.version,
                diff.removed.len(),
                diff.added.len(),
                parent.manifest_root,
                child.manifest_root,
                hex::encode(diff.diff_root().map_err(me)?),
            );
            Ok(EXIT_UNANCHORED)
        }
        Ok(verdict) => {
            println!("INVALID LINK: {verdict:?}");
            Err(format!("version link did not verify: {verdict:?}"))
        }
        Err(e) => {
            let e = me(e);
            println!("INVALID LINK: {e}");
            Err(format!("version link did not verify: {e}"))
        }
    }
}

// ── hash ─────────────────────────────────────────────────────────────────────

fn cmd_hash(a: &Args) -> Result<u8, String> {
    let Some(path) = a.positional().first() else {
        return Err("usage: olympus hash <file>".into());
    };
    let (hex, len) =
        scan::hash_file(std::path::Path::new(path)).map_err(|e| format!("hashing {path}: {e}"))?;
    println!("{hex}  {len}  {path}");
    Ok(EXIT_OK)
}

// ── server commands (feature-gated) ───────────────────────────────────────────

#[cfg(feature = "server")]
fn cmd_commit(a: &Args) -> Result<u8, String> {
    server::commit(a).map(|_| EXIT_OK)
}
#[cfg(feature = "server")]
fn cmd_fetch(a: &Args) -> Result<u8, String> {
    server::fetch(a).map(|_| EXIT_OK)
}

#[cfg(not(feature = "server"))]
fn cmd_commit(_a: &Args) -> Result<u8, String> {
    Err("`commit` requires building with --features server".into())
}
#[cfg(not(feature = "server"))]
fn cmd_fetch(_a: &Args) -> Result<u8, String> {
    Err("`fetch` requires building with --features server".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_root_pin_must_be_64_lowercase_hex() {
        assert_eq!(
            parse_expected_root(&"ab".repeat(32)).unwrap(),
            "ab".repeat(32)
        );
        for bad in [
            "",
            "ab",
            &"AB".repeat(32),
            &"zz".repeat(32),
            &"a".repeat(63),
        ] {
            let err = parse_expected_root(bad).unwrap_err();
            assert!(err.contains("64 lowercase hex"), "{err}");
        }
    }

    #[test]
    fn bind_manifest_accepts_only_the_committed_manifest() {
        let sealed = seal(
            "ds",
            1,
            0,
            DatasetMetadata::default(),
            &RecordIndex::default(),
        )
        .unwrap();
        let bytes = sealed.manifest.to_canonical_bytes().unwrap();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.json");
        std::fs::write(&path, &bytes).unwrap();
        let path = path.to_str().unwrap();

        let bound = bind_manifest(path, &hash).unwrap();
        assert_eq!(bound.manifest_root, sealed.manifest.manifest_root);

        let wrong = bind_manifest(path, &"00".repeat(32)).unwrap_err();
        assert!(wrong.contains("is not the committed blob"), "{wrong}");

        // A matching hash over bytes that are not a manifest is still refused.
        let not_a_manifest = b"{}".to_vec();
        let other_hash = blake3::hash(&not_a_manifest).to_hex().to_string();
        std::fs::write(path, &not_a_manifest).unwrap();
        let wrong = bind_manifest(path, &other_hash).unwrap_err();
        assert!(
            wrong.contains("is not an Olympus dataset manifest"),
            "{wrong}"
        );
    }
}
