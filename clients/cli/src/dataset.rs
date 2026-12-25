// SPDX-License-Identifier: Apache-2.0

//! `dataset-build` / `dataset-verify`: RFC-0000 content-addressed dataset
//! commitments with a signed header.
//!
//! These sit beside the ADR-0027 `build` / `verify` commands, which commit a
//! manifest keyed by committer-chosen record ids. Here every item is keyed by a
//! hash of its canonical content. The signature suite is Ed25519 only; the
//! hybrid SLH-DSA suite needs pinned post-quantum keys, which this command
//! does not manage.
//!
//! Item metadata (source URI, license, per-occurrence blinders) is not
//! recorded: every occurrence is committed with `meta = None`.

use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{SignatureEnvelopeV3, SignatureSuite};
use olympus_manifest::content::canon::CanonProfile;
use olympus_manifest::content::dataset::DatasetBuilder;
use olympus_manifest::content::extract::{extract_jsonl, extract_whole, JsonlFields};
use olympus_manifest::content::header::DatasetHeader;
use olympus_manifest::content::sidecar::{Sidecar, SourceFile};
use olympus_manifest::content::version::ExtractionEntry;

use crate::args::Args;
use crate::scan::{collect_files, rel_record_id};
use crate::terminal::escape;

const IMPLEMENTATION_ID: &str = concat!("olympus-cli=", env!("CARGO_PKG_VERSION"));

const BUILD_USAGE: &str = "\
olympus dataset-build — commit a dataset (RFC-0000) and sign its header

    --data <path>            a .jsonl file (needs --field), or a directory of files
    --out <dir>              output directory (header.bin, header.sig.json, sidecar.json)
    --dataset-id <id>
    --version <n>
    --key-file <path>        Ed25519 seed (hex); created with mode 0600 if absent
  optional:
    --field <ptr>            JSON pointer to the content string (jsonl only)
    --uri-field <ptr>  --license-field <ptr>   (jsonl only; recorded in the profile)
    --key-id <id>            key-directory id (default: the public key, hex)
    --ledger-shard <id>      default: files
    --parser-id <id>         default: fallback@1.0.0
    --parser-version <v>     default: v1
    --model-hash <h>         default: none
    --partition-bits <p>     0..=16, default 8
    --parent-header <file>   header.bin of the previous version
";

const VERIFY_USAGE: &str = "\
olympus dataset-verify — check a signed dataset header

    --header <file>          header.bin
    --signature <file>       header.sig.json
    --public-key <hex>       trusted Ed25519 public key (32 bytes, hex)
  optional:
    --key-id <id>            default: the key id recorded in the header
    --sidecar <file>         also load the private sidecar and bind it to the header
";

fn io_err(what: &str, path: &Path, e: impl std::fmt::Display) -> String {
    // A parse error can quote the file's own bytes.
    format!("{what} {}: {}", path.display(), escape(&e.to_string()))
}

fn parse_hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("{what}: invalid hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("{what}: expected 32 bytes, got {}", bytes.len()))
}

#[cfg(unix)]
fn random_seed() -> Result<[u8; 32], String> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    Ok(seed)
}

#[cfg(not(unix))]
fn random_seed() -> Result<[u8; 32], String> {
    Err("generating a key is only supported on Unix; create the --key-file yourself".into())
}

/// Create a private file that must not already exist.
fn create_new(path: &Path, mode: u32) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

/// Load the persisted signing key, creating it on first use. An ephemeral key
/// would make every signed header unverifiable later, so the key is always
/// written before it is used.
fn load_or_create_key(path: &Path) -> Result<SigningKey, String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(path)
                    .map_err(|e| io_err("stat", path, e))?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "{} is accessible by other users (mode {:o}); chmod 600 it",
                        path.display(),
                        mode & 0o777
                    ));
                }
            }
            Ok(SigningKey::from_bytes(&parse_hex32(&text, "key file")?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = random_seed()?;
            let mut file = create_new(path, 0o600).map_err(|e| io_err("creating", path, e))?;
            writeln!(file, "{}", hex::encode(seed)).map_err(|e| io_err("writing", path, e))?;
            file.sync_all().map_err(|e| io_err("syncing", path, e))?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) => Err(io_err("reading", path, e)),
    }
}

/// Everything extracted from `--data`, ready to seal.
struct Collected {
    builder: DatasetBuilder,
    extraction: Vec<ExtractionEntry>,
    sources: Vec<SourceFile>,
}

fn collect(a: &Args, data: &Path) -> Result<Collected, String> {
    let meta = fs::metadata(data).map_err(|e| io_err("reading", data, e))?;
    if meta.is_dir() {
        if a.opt("field").is_some()
            || a.opt("uri-field").is_some()
            || a.opt("license-field").is_some()
        {
            return Err(
                "--field / --uri-field / --license-field only apply to a .jsonl file".into(),
            );
        }
        let mut builder =
            DatasetBuilder::new(vec![CanonProfile::BytesRaw]).map_err(|e| e.to_string())?;
        let mut sources = Vec::new();
        for path in collect_files(data).map_err(|e| io_err("scanning", data, e))? {
            let rel = rel_record_id(data, &path).map_err(|e| e.to_string())?;
            let bytes = fs::read(&path).map_err(|e| io_err("reading", &path, e))?;
            builder
                .add_extracted(0, extract_whole(rel.as_bytes(), &bytes), None)
                .map_err(|e| e.to_string())?;
            sources.push(SourceFile {
                path: rel,
                extraction_index: 0,
            });
        }
        let extraction = vec![ExtractionEntry {
            id: "file/whole".into(),
            version: 1,
            implementation_id: IMPLEMENTATION_ID.into(),
            params: vec![],
        }];
        return Ok(Collected {
            builder,
            extraction,
            sources,
        });
    }

    let field = a
        .opt("field")
        .ok_or("a .jsonl --data needs --field <json-pointer>")?;
    let fields = JsonlFields {
        field: field.into(),
        uri_field: a.opt("uri-field").map(str::to_string),
        license_field: a.opt("license-field").map(str::to_string),
    };
    let bytes = fs::read(data).map_err(|e| io_err("reading", data, e))?;
    let lines = extract_jsonl(&bytes, &fields).map_err(|e| format!("bad jsonl profile: {e:?}"))?;
    let mut builder =
        DatasetBuilder::new(vec![CanonProfile::TextUtf8Nfc]).map_err(|e| e.to_string())?;
    for line in lines {
        builder
            .add_extracted(0, line, None)
            .map_err(|e| e.to_string())?;
    }
    let mut params = vec![("field".to_string(), fields.field)];
    params.extend(fields.uri_field.map(|v| ("uri_field".to_string(), v)));
    params.extend(
        fields
            .license_field
            .map(|v| ("license_field".to_string(), v)),
    );
    let path = data
        .to_str()
        .ok_or("--data is not valid UTF-8")?
        .to_string();
    Ok(Collected {
        builder,
        extraction: vec![ExtractionEntry {
            id: "jsonl/field".into(),
            version: 1,
            implementation_id: IMPLEMENTATION_ID.into(),
            params,
        }],
        sources: vec![SourceFile {
            path,
            extraction_index: 0,
        }],
    })
}

pub fn cmd_build(a: &Args) -> Result<bool, String> {
    for key in ["data", "out", "dataset-id", "version", "key-file"] {
        if a.opt(key).is_none() {
            print!("{BUILD_USAGE}");
            return Err(format!("missing required --{key}"));
        }
    }
    let version: u64 = a
        .req("version")?
        .parse()
        .map_err(|_| "--version must be an integer")?;
    let p: u8 = a
        .get_or("partition-bits", "8")
        .parse()
        .map_err(|_| "--partition-bits must be 0..=16")?;
    let out = Path::new(a.req("out")?);

    let parent_digest = a
        .opt("parent-header")
        .map(|f| {
            let bytes = fs::read(f).map_err(|e| io_err("reading", Path::new(f), e))?;
            DatasetHeader::decode(&bytes)
                .and_then(|h| h.digest())
                .map_err(|e| format!("parent header {f}: {}", escape(&e.to_string())))
        })
        .transpose()?;

    let key = load_or_create_key(Path::new(a.req("key-file")?))?;
    let public_key = hex::encode(key.verifying_key().to_bytes());

    let Collected {
        builder,
        extraction,
        sources,
    } = collect(a, Path::new(a.req("data")?))?;
    let built = builder
        .finish(a.req("dataset-id")?, version, p, &extraction)
        .map_err(|e| e.to_string())?;
    let sidecar = Sidecar::capture(&built, extraction, sources).map_err(|e| e.to_string())?;

    let header = DatasetHeader {
        ledger_shard_id: a.get_or("ledger-shard", "files").into(),
        parent_header_digest: parent_digest,
        created_at_unix_s: crate::now_unix().max(0) as u64,
        parser_id: a.get_or("parser-id", "fallback@1.0.0").into(),
        canonical_parser_version: a.get_or("parser-version", "v1").into(),
        model_hash: a.get_or("model-hash", "none").into(),
        extraction: built.extraction_table.clone(),
        profiles: built.profile_table.clone(),
        fingerprint_profiles: built.fp_table.clone(),
        root: built.root_input.clone(),
        global_root: built.global_root,
        rejected_count: built.rejected_count,
        unfingerprinted_count: built.unfingerprinted_count,
        suite: SignatureSuite::Ed25519,
        ed25519_key_id: a.get_or("key-id", &public_key).into(),
        pq_key_id: String::new(),
    };
    sidecar.matches_header(&header).map_err(|e| e.to_string())?;
    let envelope = header.sign_ed25519(&key).map_err(|e| e.to_string())?;
    let header_bytes = header.encode().map_err(|e| e.to_string())?;
    let envelope_json = serde_json::to_vec_pretty(&envelope).map_err(|e| e.to_string())?;

    // Nothing is overwritten: each output is created exclusively.
    fs::create_dir_all(out).map_err(|e| io_err("creating", out, e))?;
    let mut created = Vec::new();
    let result = (|| {
        for (name, bytes) in [
            ("header.bin", &header_bytes),
            ("header.sig.json", &envelope_json),
        ] {
            let path = out.join(name);
            let mut file = create_new(&path, 0o644).map_err(|e| io_err("writing", &path, e))?;
            // Record ownership before write/sync, which can fail after creation.
            created.push(name);
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| io_err("writing", &path, e))?;
        }
        sidecar
            .save_new(&out.join("sidecar.json"))
            .map_err(|e| e.to_string())
    })();
    if let Err(mut err) = result {
        for name in created.into_iter().rev() {
            let path = out.join(name);
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    err.push_str(&format!(
                        "; {}",
                        io_err("removing incomplete output", &path, e)
                    ));
                }
            }
        }
        return Err(err);
    }

    println!("dataset '{}' v{version}", built.root_input.dataset_id);
    println!("  items:       {}", built.root_input.item_count);
    println!("  occurrences: {}", built.root_input.occurrence_total);
    println!("  rejected:    {}", built.rejected_count);
    println!("  global_root: {}", hex::encode(built.global_root));
    println!("  public key:  {public_key}");
    println!(
        "  wrote {}/{{header.bin,header.sig.json,sidecar.json}}",
        out.display()
    );
    println!("  sidecar.json is private witness material: do not publish it");
    Ok(true)
}

pub fn cmd_verify(a: &Args) -> Result<bool, String> {
    for key in ["header", "signature", "public-key"] {
        if a.opt(key).is_none() {
            print!("{VERIFY_USAGE}");
            return Err(format!("missing required --{key}"));
        }
    }
    let header_path = Path::new(a.req("header")?);
    let header = DatasetHeader::decode(
        &fs::read(header_path).map_err(|e| io_err("reading", header_path, e))?,
    )
    .map_err(|e| format!("header: {}", escape(&e.to_string())))?;
    let sig_path = Path::new(a.req("signature")?);
    let envelope: SignatureEnvelopeV3 =
        serde_json::from_slice(&fs::read(sig_path).map_err(|e| io_err("reading", sig_path, e))?)
            .map_err(|e| io_err("parsing", sig_path, e))?;
    let trusted = parse_hex32(a.req("public-key")?, "--public-key")?;
    let key_id = a.opt("key-id").unwrap_or(&header.ed25519_key_id);

    match a.opt("sidecar") {
        Some(sc) => {
            Sidecar::load_authenticated(Path::new(sc), &header, &envelope, key_id, &trusted)
                .map_err(|e| format!("INVALID: {}", escape(&e.to_string())))?;
        }
        None => header
            .verify(&envelope, key_id, &trusted)
            .map_err(|e| format!("INVALID: {}", escape(&e.to_string())))?,
    }
    println!(
        "VALID: dataset '{}' v{} global_root {}{}",
        header.root.dataset_id.escape_debug(),
        header.root.version,
        hex::encode(header.global_root),
        if a.opt("sidecar").is_some() {
            " (sidecar bound)"
        } else {
            ""
        }
    );
    Ok(true)
}
