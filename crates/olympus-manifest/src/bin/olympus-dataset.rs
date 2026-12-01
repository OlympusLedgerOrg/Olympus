// SPDX-License-Identifier: Apache-2.0

//! `olympus-dataset`: command line for content-addressed dataset commitments
//! (RFC-0000 draft). Exact layer only: no fingerprints, per-item metadata,
//! M1/N1 proofs, or the hybrid ML-DSA-65 suite (an opt-in feature of
//! `olympus-crypto`, not wired into dataset headers here: Ed25519 only).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use olympus_crypto::signature_envelope::{SignatureEnvelopeV3, SignatureSuite};
use olympus_manifest::content::extract::{extract_jsonl, extract_whole, JsonlFields};
use olympus_manifest::content::header::DatasetHeader;
use olympus_manifest::content::sidecar::{Sidecar, SourceFile};
use olympus_manifest::content::version::ExtractionEntry;
use olympus_manifest::content::{CanonProfile, DatasetBuilder};

const USAGE: &str = "\
olympus-dataset — content-addressed dataset commitments (exact layer)

USAGE:
  olympus-dataset keygen --out KEYFILE
  olympus-dataset build --key KEYFILE --key-id ID --dataset-id ID --version N
        --extraction file/whole|jsonl/field [--field /POINTER] [--canon bytes/raw|text/utf8-nfc]
        [--shard ID] [--partition-exp P] [--parent-header HEADER.bin]
        [--parser-id S] [--parser-version S] [--model-hash S]
        --out-dir DIR INPUT...
  olympus-dataset inspect HEADER.bin
  olympus-dataset verify-header --header HEADER.bin --sig SIG.json
        --key-id ID --pubkey HEX [--sidecar SIDECAR.json]

`build` writes header.bin, header.sig.json and sidecar.json into DIR (which
must not already hold them). The sidecar is secret witness material.
KEYFILE holds the 32-byte Ed25519 seed as 64 hex characters.";

type Res<T> = Result<T, String>;

fn e<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> String + '_ {
    move |err| format!("{ctx}: {err}")
}

struct Args {
    flags: Vec<(String, String)>,
    positional: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> Res<Self> {
        let mut flags = Vec::new();
        let mut positional = Vec::new();
        let mut it = raw.iter();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                let v = it.next().ok_or(format!("--{name} needs a value"))?;
                if flags.iter().any(|(n, _)| n == name) {
                    return Err(format!("--{name} given twice"));
                }
                flags.push((name.to_owned(), v.clone()));
            } else {
                positional.push(a.clone());
            }
        }
        Ok(Self { flags, positional })
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    fn need(&self, name: &str) -> Res<&str> {
        self.get(name).ok_or(format!("missing --{name}"))
    }
    fn only(&self, allowed: &[&str]) -> Res<()> {
        match self
            .flags
            .iter()
            .find(|(n, _)| !allowed.contains(&n.as_str()))
        {
            Some((n, _)) => Err(format!("unknown flag --{n}")),
            None => Ok(()),
        }
    }
}

fn read_hex32(s: &str, what: &str) -> Res<[u8; 32]> {
    let v = hex::decode(s.trim()).map_err(e(what))?;
    v.try_into()
        .map_err(|_| format!("{what}: expected 32 bytes of hex"))
}

fn load_key(path: &str) -> Res<SigningKey> {
    let s = fs::read_to_string(path).map_err(e("reading key file"))?;
    Ok(SigningKey::from_bytes(&read_hex32(&s, "key file")?))
}

fn write_new(path: &Path, bytes: &[u8]) -> Res<()> {
    write_new_with(path, |f| f.write_all(bytes).and_then(|()| f.sync_all()))
}

/// Create `path` exclusively and fill it with `fill`; if filling fails, remove
/// the file again. Removal is safe because `create_new` succeeded, so the file
/// is ours and never a pre-existing one.
fn write_new_with(path: &Path, fill: impl FnOnce(&mut fs::File) -> std::io::Result<()>) -> Res<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| format!("creating {}: {err}", path.display()))?;
    if let Err(err) = fill(&mut f) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(format!("writing {}: {err}", path.display()));
    }
    Ok(())
}

fn keygen(a: &Args) -> Res<()> {
    a.only(&["out"])?;
    let out = Path::new(a.need("out")?);
    // Unix-only entropy source, to avoid a new dependency; elsewhere the key
    // file must be created by hand (64 hex characters).
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|err| {
            format!(
                "reading /dev/urandom: {err} (on non-Unix platforms create the key file by hand)"
            )
        })?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(out)
        .map_err(|err| format!("creating {}: {err}", out.display()))?;
    f.write_all(hex::encode(seed).as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(e("writing key"))?;
    println!(
        "{}",
        hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
    );
    Ok(())
}

fn build(a: &Args) -> Res<()> {
    a.only(&[
        "key",
        "key-id",
        "dataset-id",
        "version",
        "extraction",
        "field",
        "canon",
        "shard",
        "partition-exp",
        "parent-header",
        "parser-id",
        "parser-version",
        "model-hash",
        "out-dir",
    ])?;
    if a.positional.is_empty() {
        return Err("no input files".into());
    }
    let key = load_key(a.need("key")?)?;
    let version: u64 = a.need("version")?.parse().map_err(e("--version"))?;
    let p: u8 = a
        .get("partition-exp")
        .unwrap_or("8")
        .parse()
        .map_err(e("--partition-exp"))?;
    let impl_id = concat!("olympus-manifest=", env!("CARGO_PKG_VERSION")).to_owned();

    let (extraction_id, params, default_canon) = match a.need("extraction")? {
        "file/whole" => {
            if a.get("field").is_some() {
                return Err("--field applies only to jsonl/field".into());
            }
            ("file/whole", vec![], CanonProfile::BytesRaw)
        }
        "jsonl/field" => (
            "jsonl/field",
            vec![("field".to_owned(), a.need("field")?.to_owned())],
            CanonProfile::TextUtf8Nfc,
        ),
        other => return Err(format!("unknown extraction profile {other}")),
    };
    let canon = match a.get("canon") {
        None => default_canon,
        Some("bytes/raw") => CanonProfile::BytesRaw,
        Some("text/utf8-nfc") => CanonProfile::TextUtf8Nfc,
        Some(o) => return Err(format!("unknown canonicalization profile {o}")),
    };
    let extraction = vec![ExtractionEntry {
        id: extraction_id.into(),
        version: 1,
        implementation_id: impl_id,
        params,
    }];

    let parent = match a.get("parent-header") {
        None => None,
        Some(path) => {
            let bytes = fs::read(path).map_err(e("reading parent header"))?;
            let parent = DatasetHeader::decode(&bytes).map_err(e("parent header"))?;
            if parent.root.dataset_id != a.need("dataset-id")?
                || parent.root.version.checked_add(1) != Some(version)
            {
                return Err("parent header must be version N-1 of the same dataset".into());
            }
            Some(parent.digest().map_err(e("parent header"))?)
        }
    };

    let mut builder = DatasetBuilder::new(vec![canon]).map_err(e("builder"))?;
    let mut sources = Vec::new();
    for input in &a.positional {
        let bytes = fs::read(input).map_err(|err| format!("reading {input}: {err}"))?;
        if extraction_id == "file/whole" {
            let item = extract_whole(input.as_bytes(), &bytes);
            builder.add_extracted(0, item, None).map_err(e(input))?;
        } else {
            let fields = JsonlFields {
                field: a.need("field")?.to_owned(),
                uri_field: None,
                license_field: None,
            };
            let lines = extract_jsonl(&bytes, &fields)
                .map_err(|r| format!("{input}: extraction rejected: {r:?}"))?;
            for item in lines {
                builder.add_extracted(0, item, None).map_err(e(input))?;
            }
        }
        sources.push(SourceFile {
            path: input.clone(),
            extraction_index: 0,
        });
    }
    let built = builder
        .finish(a.need("dataset-id")?, version, p, &extraction)
        .map_err(e("sealing version"))?;

    let header = DatasetHeader {
        ledger_shard_id: a.get("shard").unwrap_or("files").into(),
        parent_header_digest: parent,
        created_at_unix_s: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(e("clock"))?
            .as_secs(),
        parser_id: a.get("parser-id").unwrap_or("fallback@1.0.0").into(),
        canonical_parser_version: a.get("parser-version").unwrap_or("v1").into(),
        model_hash: a.get("model-hash").unwrap_or("none").into(),
        extraction: built.extraction_table.clone(),
        profiles: built.profile_table.clone(),
        fingerprint_profiles: built.fp_table.clone(),
        root: built.root_input.clone(),
        global_root: built.global_root,
        rejected_count: built.rejected_count,
        unfingerprinted_count: built.root_input.item_count,
        suite: SignatureSuite::Ed25519,
        ed25519_key_id: a.need("key-id")?.into(),
        ml_dsa_65_key_id: String::new(),
    };
    let header_bytes = header.encode().map_err(e("header"))?;
    let envelope = header.sign_ed25519(&key).map_err(e("signing"))?;
    let sidecar = Sidecar::capture(&built, extraction, sources).map_err(e("sidecar"))?;

    let dir = PathBuf::from(a.need("out-dir")?);
    fs::create_dir_all(&dir).map_err(e("creating out-dir"))?;
    // Secret sidecar first; `save_new` refuses to overwrite and is 0600. If a
    // later write fails, remove only the files this attempt created so the
    // command can be re-run once the fault clears.
    let sidecar_path = dir.join("sidecar.json");
    sidecar
        .save_new(&sidecar_path)
        .map_err(e("writing sidecar"))?;
    let header_path = dir.join("header.bin");
    let sig_path = dir.join("header.sig.json");
    let mut created = vec![sidecar_path];
    let written = write_new(&header_path, &header_bytes)
        .map(|()| created.push(header_path))
        .and_then(|()| serde_json::to_vec_pretty(&envelope).map_err(e("encoding envelope")))
        .and_then(|sig| write_new(&sig_path, &sig));
    if let Err(err) = written {
        for path in &created {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }
    println!("global_root    {}", hex::encode(built.global_root));
    println!(
        "header_digest  {}",
        hex::encode(header.digest().map_err(e("header"))?)
    );
    println!("items          {}", built.root_input.item_count);
    println!("occurrences    {}", built.root_input.occurrence_total);
    println!("rejected       {}", built.rejected_count);
    Ok(())
}

fn load_header(path: &str) -> Res<DatasetHeader> {
    let bytes = fs::read(path).map_err(e("reading header"))?;
    DatasetHeader::decode(&bytes).map_err(e("header"))
}

fn inspect(a: &Args) -> Res<()> {
    a.only(&[])?;
    let [path] = a.positional.as_slice() else {
        return Err("inspect takes exactly one header file".into());
    };
    let h = load_header(path)?;
    println!("NOTE: contents are unauthenticated until `verify-header` succeeds");
    println!("dataset_id     {}", h.root.dataset_id);
    println!("version        {}", h.root.version);
    println!("ledger_shard   {}", h.ledger_shard_id);
    println!(
        "parent_digest  {}",
        h.parent_header_digest.map_or("none".into(), hex::encode)
    );
    println!("created_at     {}", h.created_at_unix_s);
    println!("key_id         {}", h.ed25519_key_id);
    println!("items          {}", h.root.item_count);
    println!("occurrences    {}", h.root.occurrence_total);
    println!("rejected       {}", h.rejected_count);
    println!("global_root    {}", hex::encode(h.global_root));
    println!(
        "header_digest  {}",
        hex::encode(h.digest().map_err(e("header"))?)
    );
    Ok(())
}

fn verify_header(a: &Args) -> Res<()> {
    a.only(&["header", "sig", "key-id", "pubkey", "sidecar"])?;
    let header = load_header(a.need("header")?)?;
    let envelope: SignatureEnvelopeV3 =
        serde_json::from_slice(&fs::read(a.need("sig")?).map_err(e("reading signature"))?)
            .map_err(e("signature file"))?;
    let key_id = a.need("key-id")?;
    let pubkey = read_hex32(a.need("pubkey")?, "--pubkey")?;
    match a.get("sidecar") {
        Some(path) => {
            Sidecar::load_authenticated(Path::new(path), &header, &envelope, key_id, &pubkey)
                .map_err(e("verification failed"))?;
            println!(
                "OK: header signature and sidecar match (global_root {})",
                hex::encode(header.global_root)
            );
        }
        None => {
            header
                .verify(&envelope, key_id, &pubkey)
                .map_err(e("verification failed"))?;
            println!(
                "OK: header signature valid (global_root {})",
                hex::encode(header.global_root)
            );
        }
    }
    Ok(())
}

fn run() -> Res<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = raw.split_first() else {
        return Err(USAGE.into());
    };
    if matches!(cmd.as_str(), "-h" | "--help" | "help") {
        println!("{USAGE}");
        return Ok(());
    }
    let args = Args::parse(rest)?;
    match cmd.as_str() {
        "keygen" => keygen(&args),
        "build" => build(&args),
        "inspect" => inspect(&args),
        "verify-header" => verify_header(&args),
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_fill_removes_the_file_this_call_created() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("out");
        let err = write_new_with(&p, |f| {
            f.write_all(b"partial")?;
            Err(std::io::Error::other("injected sync failure"))
        })
        .unwrap_err();
        assert!(err.contains("injected sync failure"), "{err}");
        assert!(!p.exists(), "partial file left behind");
        write_new(&p, b"retry").unwrap(); // a retry is not blocked
    }

    #[test]
    fn failed_creation_leaves_a_preexisting_file_alone() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("out");
        fs::write(&p, b"precious").unwrap();
        let err = write_new_with(&p, |_| unreachable!("create_new must fail first")).unwrap_err();
        assert!(err.contains("creating"), "{err}");
        assert_eq!(fs::read(&p).unwrap(), b"precious");
    }
}
