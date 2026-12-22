//! Network commands: commit a manifest to an Olympus node and pull record
//! proofs. Compiled only with `--features server` (pulls a blocking reqwest).
//!
//! These map onto the desktop node's existing HTTP surface:
//! * `commit` → `POST /ingest/files` (multipart) — the node hashes the manifest
//!   blob, commits it to the ledger, and returns a `proof_id` + `content_hash`.
//!   The manifest's own `manifest_root` (inside the blob) is thereby anchored.
//! * `fetch`  → `GET /ingest/records/hash/{hash}/inclusion` — pulls a committed
//!   blob's ledger evidence by its BLAKE3 content hash: the record's snapshot
//!   path under the newest checkpoint covering it, with that checkpoint's
//!   SLH-DSA signature. `olympus verify <file> --pq-public-key <hex>` checks it.

use std::time::Duration;

use crate::args::Args;
use olympus_manifest::DatasetManifest;

fn base_url(a: &Args) -> Result<String, String> {
    Ok(a.req("server")?.trim_end_matches('/').to_string())
}

/// True when `server` is this machine.
fn is_loopback(server: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(server) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn client(server: &str) -> Result<reqwest::blocking::Client, String> {
    // Bounded timeouts so a stalled node can't hang a pipeline indefinitely.
    let mut builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120));
    // reqwest sends loopback requests to a configured system proxy, which would
    // hand the API key and the manifest for a local node to that proxy.
    if is_loopback(server) {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("building HTTP client: {e}"))
}

/// `olympus commit --manifest <path> --server <url> [--shard <id>] [--api-key <k>]`
pub fn commit(a: &Args) -> Result<bool, String> {
    let manifest_path = a.req("manifest")?;
    let server = base_url(a)?;
    let shard = a.get_or("shard", "files").to_string();

    let bytes =
        std::fs::read(manifest_path).map_err(|e| format!("reading {manifest_path}: {e}"))?;
    // Parse so we can label the commit with the dataset id/version and confirm
    // the bytes are a real canonical manifest before shipping them.
    let manifest = DatasetManifest::from_json(&bytes).map_err(|e| e.to_string())?;
    let canonical = manifest.to_canonical_bytes().map_err(|e| e.to_string())?;
    let record_id = format!("{}:v{}", manifest.dataset_id, manifest.version);

    let part = reqwest::blocking::multipart::Part::bytes(canonical)
        .file_name(format!("{}.manifest.json", manifest.dataset_id))
        .mime_str("application/json")
        .map_err(|e| e.to_string())?;
    let form = reqwest::blocking::multipart::Form::new()
        .part("file", part)
        .text("shard_id", shard.clone())
        .text("record_id", record_id.clone());

    let mut req = client(&server)?
        .post(format!("{server}/ingest/files"))
        .multipart(form);
    if let Some(key) = a.opt("api-key") {
        req = req.header("x-api-key", key);
    }
    let resp = req.send().map_err(|e| format!("POST /ingest/files: {e}"))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(format!("node returned {status}: {body}"));
    }
    println!(
        "committed dataset '{}' v{} to {server}",
        manifest.dataset_id, manifest.version
    );
    println!("  shard:         {shard}");
    println!("  record_id:     {record_id}");
    println!("  manifest_root: {}", manifest.manifest_root);
    println!("  node response: {body}");
    Ok(true)
}

/// `olympus fetch --hash <content_hash> --server <url>`
pub fn fetch(a: &Args) -> Result<bool, String> {
    let server = base_url(a)?;
    let hash = a.req("hash")?;
    let resp = client(&server)?
        .get(format!("{server}/ingest/records/hash/{hash}/inclusion"))
        .send()
        .map_err(|e| format!("GET evidence: {e}"))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(format!("node returned {status}: {body}"));
    }
    if let Some(out) = a.opt("out") {
        std::fs::write(out, &body).map_err(|e| format!("writing {out}: {e}"))?;
        eprintln!("ledger evidence for {hash} -> {out}");
    } else {
        println!("{body}");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn only_this_machine_is_loopback() {
        for local in [
            "http://localhost:3000",
            "http://LOCALHOST",
            "http://node.localhost",
            "http://127.0.0.1:3000",
            "http://127.9.9.9",
            "http://[::1]:3000",
        ] {
            assert!(is_loopback(local), "{local}");
        }
        for remote in [
            "https://node.example",
            "http://localhost.example",
            "http://notlocalhost",
            "http://127.0.0.1.example",
            "http://user@10.0.0.1",
            "http://localhost@node.example",
            "not a url",
        ] {
            assert!(!is_loopback(remote), "{remote}");
        }
    }
}
