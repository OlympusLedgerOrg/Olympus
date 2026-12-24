// SPDX-License-Identifier: Apache-2.0

use super::approved_paths::ApprovedPaths;
use super::server_state::ApiState;

/// Cap any single IPC-supplied `Vec<u8>` to match the Axum-side body limit
/// (128 MiB). The Tauri IPC channel itself has no built-in upper bound; a
/// compromised webview could otherwise allocate ~3× this in Rust heap via
/// serialize → IPC → Vec<u8> → reqwest multipart copies. Audit finding F-2.
const IPC_BYTES_LIMIT: usize = 128 * 1024 * 1024;

/// Cap for the display-only render read (ADR-0029 A.5-4, `read_file_for_render`).
///
/// Deliberately well below [`IPC_BYTES_LIMIT`]. Those 128 MiB bound what the app
/// will *commit or redact*, where refusing a file fails the operator's actual
/// task. This bounds what it copies into the webview purely so pdf.js can draw a
/// page, and refusing that costs only the drag-box affordance — the object
/// checklist still works on the same document. The asymmetry is the point: the
/// renderer holds this buffer *and* the canvas backing store at once, so the
/// cheap failure is the one worth having.
const RENDER_BYTES_LIMIT: usize = 64 * 1024 * 1024;

// Enforced at compile time rather than by a test: if the two caps ever converge,
// a file the app can still redact is one it also copies wholesale into the
// webview — the exact trade `RENDER_BYTES_LIMIT` exists to refuse. Making that
// unbuildable beats catching it in CI.
const _: () = assert!(
    RENDER_BYTES_LIMIT < IPC_BYTES_LIMIT,
    "the display-only render cap must stay strictly below the commit/redact IPC cap"
);

/// Start a POST to this app's own embedded server.
///
/// Every command that calls the server goes through here. `no_proxy()` is
/// load-bearing: reqwest otherwise applies `HTTP_PROXY` and the operating
/// system's proxy settings to `127.0.0.1` too, which hands the document and the
/// API key to the proxy in clear text.
fn loopback_post(port: u16, path: &str) -> Result<reqwest::RequestBuilder, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP client setup failed: {e}"))?;
    Ok(client.post(format!("http://127.0.0.1:{port}{path}")))
}

/// Proxy a file commit through Tauri IPC so the webview avoids cross-origin /
/// mixed-content restrictions.  The frontend sends the file bytes + metadata;
/// we POST them to the local Axum server from the native side.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_file(
    api_state: tauri::State<'_, ApiState>,
    api_key: String,
    file_bytes: Vec<u8>,
    file_name: String,
    shard_id: String,
    record_id: String,
    version: u32,
    original_hash: Option<String>,
) -> Result<serde_json::Value, String> {
    // F-2: refuse oversize uploads at the IPC boundary, before any further
    // allocation (reqwest::multipart::Part::bytes would clone, etc.).
    if file_bytes.len() > IPC_BYTES_LIMIT {
        return Err(format!(
            "file exceeds {} byte IPC cap (got {}, audit F-2)",
            IPC_BYTES_LIMIT,
            file_bytes.len()
        ));
    }
    // M-IPC-1: cap the multipart filename at 256 bytes. The downstream Axum
    // ingest endpoint validates `shard_id`/`record_id` but never inspects the
    // multipart filename; refusing pathologically long values here keeps log
    // lines, error responses, and the multipart header itself bounded.
    if file_name.len() > 256 {
        return Err(format!(
            "file_name exceeds 256 byte IPC cap (got {}, audit M-IPC-1)",
            file_name.len()
        ));
    }
    let port = api_state.ready_port()?;

    let file_part = reqwest::multipart::Part::bytes(file_bytes)
        .file_name(file_name)
        .mime_str("application/octet-stream")
        .map_err(|e| e.to_string())?;

    let mut form = reqwest::multipart::Form::new()
        .part("file", file_part)
        .text("shard_id", shard_id)
        .text("record_id", record_id)
        .text("version", version.to_string());

    if let Some(oh) = original_hash {
        if !oh.is_empty() {
            form = form.text("original_hash", oh);
        }
    }

    let resp = loopback_post(port, "/ingest/files")?
        .header("X-API-Key", &api_key)
        .multipart(form)
        .send()
        .await
        .map_err(|e| format!("Request failed: {e}"))?;

    let status = resp.status().as_u16();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Response parse error: {e}"))?;

    if status >= 400 {
        let detail = body
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error");
        return Err(format!("HTTP {status}: {detail}"));
    }

    Ok(body)
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct PickedFile {
    /// The basename, so the frontend can build a `File` with the original
    /// filename without re-parsing the path.
    name: String,
    /// Full path the user picked (informational; the bytes are already
    /// in `bytes`, so the frontend doesn't need to round-trip through FS).
    path: String,
    /// The raw file contents. Serde maps Vec<u8> → JSON array of numbers,
    /// which Tauri's invoke wraps efficiently for the webview side.
    bytes: Vec<u8>,
}

/// Lightweight file-picker that returns only the path and name — no bytes.
/// Use instead of `open_file_dialog` when the byte contents are not needed in
/// JS (e.g. the path-based redaction flow that reads the file in Rust).
#[derive(Clone, serde::Serialize)]
pub(crate) struct FileMeta {
    name: String,
    path: String,
}

#[tauri::command]
pub(crate) async fn pick_file_path(
    app: tauri::AppHandle,
    approved: tauri::State<'_, ApprovedPaths>,
) -> Result<Option<FileMeta>, String> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::path::PathBuf>>();
    app.dialog()
        .file()
        .set_title("Select a document to redact")
        .pick_file(move |path| {
            let _ = tx.send(path.and_then(|p| p.into_path().ok()));
        });
    let path = match rx.await.ok().flatten() {
        Some(p) => p,
        None => return Ok(None),
    };
    approved.approve(&path);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("document")
        .to_owned();
    Ok(Some(FileMeta {
        name,
        path: path.to_string_lossy().into_owned(),
    }))
}

/// BLAKE3-hash a file on disk without loading the bytes into JS memory.
/// Returns the hex-encoded digest, identical to the server's `content_hash`.
/// Streams the file in 64 KiB blocks so it never allocates the full contents.
#[tauri::command]
pub(crate) async fn hash_file_for_manifest(
    path: String,
    approved: tauri::State<'_, ApprovedPaths>,
) -> Result<String, String> {
    use std::io::{BufReader, Read as _};
    let path = approved.require(&path)?.to_string_lossy().into_owned();
    let file = std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > IPC_BYTES_LIMIT as u64 {
        return Err(format!(
            "file {path} exceeds {} byte cap ({} bytes on disk)",
            IPC_BYTES_LIMIT,
            meta.len(),
        ));
    }
    let mut hasher = blake3::Hasher::new();
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; 65536];
    // Enforce the cap during the whole stream, not just at the initial stat:
    // a file that grows after the metadata check (TOCTOU) must not be hashed
    // unbounded. Mirrors the `.take(IPC_BYTES_LIMIT + 1)` guard in
    // `redact_by_path`.
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > IPC_BYTES_LIMIT as u64 {
            return Err(format!(
                "file {path} grew past {IPC_BYTES_LIMIT} byte cap during read (TOCTOU)"
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize().as_bytes()))
}

/// Read a regular file into memory under `limit` bytes.
///
/// The cap is enforced twice on purpose: once against the `stat` size to reject
/// an oversize file before allocating anything, and again across the read itself
/// so a file that *grows* after the metadata check (TOCTOU) still cannot push
/// past the limit. `hash_file_for_manifest` applies the same discipline while
/// streaming, and it is the reason this is one helper rather than a copy per
/// caller.
///
/// `limit` is a parameter rather than always [`IPC_BYTES_LIMIT`] because the two
/// kinds of read answer different questions — see [`RENDER_BYTES_LIMIT`].
fn read_file_capped(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > limit as u64 {
        return Err(format!(
            "file {path} exceeds {} byte cap ({} bytes on disk)",
            limit,
            meta.len(),
        ));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {path}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!(
            "file {path} grew past {limit} byte cap during read (TOCTOU)"
        ));
    }
    Ok(bytes)
}

/// Read a picked file's bytes for **display only** (ADR-0029 A.5-4, desktop path).
///
/// The desktop path deliberately keeps document bytes out of JS: `onFilePath`
/// hands Rust a path and gets back a hash, and `describe_by_path` /
/// `redact_by_path` do their own reads natively. That is a copy-and-memory
/// discipline rather than a trust boundary — the webview is the same trust
/// domain as the app — and it cost nothing while nothing in JS needed the bytes.
///
/// A.5-4 gave it a consumer. pdf.js draws the page the operator drags a box
/// over, and it runs in the webview. Rendering natively instead would mean a
/// second renderer *and* a second copy of the PDF-user-space → canvas
/// coordinate flip — the one piece of this feature that fails silently when it
/// is wrong, selecting the object mirrored about the page's horizontal axis. One
/// renderer, one flip, one set of tests is worth more than one avoided copy.
///
/// So this is the narrowest thing that unblocks it: raw bytes, capped at
/// [`RENDER_BYTES_LIMIT`], over binary IPC rather than serde's `Vec<u8>` →
/// JSON-array-of-numbers (roughly a 4× blowup on a multi-MB file).
///
/// Presentation-only, exactly like `describe_by_path`: the response never
/// touches a hiding leaf, manifest, or root, the box it enables only *proposes*
/// object ids, and the server re-validates every one against the committed
/// manifest before cutting anything (ADR-0029 §5). Callers treat a failure as
/// non-fatal — the object checklist works on the same document without it.
#[tauri::command]
pub(crate) async fn read_file_for_render(
    path: String,
    approved: tauri::State<'_, ApprovedPaths>,
) -> Result<tauri::ipc::Response, String> {
    let path = approved.require(&path)?.to_string_lossy().into_owned();
    let bytes = read_file_capped(&path, RENDER_BYTES_LIMIT)?;
    Ok(tauri::ipc::Response::new(bytes))
}

/// Path-based object description (ADR-0029 A.5-3): the `describe` counterpart of
/// [`redact_by_path`].
///
/// On the desktop path a picked file never enters JS memory — `onFilePath` hands
/// Rust a path and gets back a hash. That left the producer checklist with no
/// labels at all there, because `POST /redaction/describe` needs the document
/// bytes and the browser-only flow was the one that had them. This reads the
/// file, hashes and base64-encodes it in Rust, and calls the endpoint from the
/// native side, so the desktop path gets the same labels, previews, and
/// placements the browser path already had.
///
/// Presentation-only, exactly like the endpoint it proxies (ADR-0029 §A): the
/// response never touches a hiding leaf, manifest, or root, and callers treat a
/// failure as non-fatal — the plain id/size listing remains.
#[tauri::command]
pub(crate) async fn describe_by_path(
    api_state: tauri::State<'_, ApiState>,
    approved: tauri::State<'_, ApprovedPaths>,
    path: String,
    original_root: Option<String>,
    shard_id: Option<String>,
    api_key: Option<String>,
) -> Result<serde_json::Value, String> {
    use base64::Engine as _;

    let path = approved.require(&path)?.to_string_lossy().into_owned();
    let bytes = read_file_capped(&path, IPC_BYTES_LIMIT)?;
    // The endpoint requires `content_hash` to equal BLAKE3 of the uploaded bytes
    // — hash the same buffer we send, so the two cannot disagree.
    let content_hash = hex::encode(blake3::hash(&bytes).as_bytes());
    let original_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    drop(bytes); // free before the round-trip; the base64 copy is what we send

    let port = api_state.ready_port()?;
    let mut req = loopback_post(port, "/redaction/describe")?;
    if let Some(key) = api_key.as_deref().filter(|k| !k.is_empty()) {
        req = req.header("X-API-Key", key);
    }
    let resp = req
        .json(&serde_json::json!({
            "content_hash": content_hash,
            "original_base64": original_base64,
            "original_root": original_root,
            "shard_id": shard_id,
        }))
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    // Read the body as text first, then branch on status — parsing as success
    // JSON up front masks every server error (a non-2xx body has a `{detail}`
    // shape, or is empty on a request timeout). Same ordering as
    // `redact_by_path`, for the same reason.
    let status = resp.status().as_u16();
    let body_text = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?;

    if status >= 400 {
        let detail = serde_json::from_str::<serde_json::Value>(&body_text)
            .ok()
            .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
            .unwrap_or_else(|| {
                let trimmed = body_text.trim();
                if trimmed.is_empty() {
                    "the server returned an empty response body.".to_string()
                } else {
                    trimmed.to_string()
                }
            });
        return Err(format!("HTTP {status}: {detail}"));
    }

    serde_json::from_str(&body_text).map_err(|e| format!("response parse error: {e}"))
}

/// Progress payload emitted by `redact_by_path` via its IPC channel.
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProgressEvent {
    pub percent: u8,
    pub label: &'static str,
}

/// Path-based redaction: reads the original document directly in Rust (no
/// JS base64 encoding), calls `/redaction/redact`, decodes the redacted bytes
/// in Rust, and saves them via a native save dialog. Emits real-percent
/// progress via `on_progress`. Returns only the bundle JSON (not the redacted
/// bytes) — the redacted artifact is already on disk at `savedPath`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn redact_by_path(
    app: tauri::AppHandle,
    api_state: tauri::State<'_, ApiState>,
    approved: tauri::State<'_, ApprovedPaths>,
    path: String,
    redacted_obj_ids: Vec<u32>,
    recipient_id: String,
    original_root: Option<String>,
    api_key: Option<String>,
    on_progress: tauri::ipc::Channel<ProgressEvent>,
) -> Result<serde_json::Value, String> {
    use base64::Engine as _;
    use std::io::Read as _;

    let path = approved.require(&path)?.to_string_lossy().into_owned();

    // 10% — read file from disk
    let _ = on_progress.send(ProgressEvent {
        percent: 10,
        label: "reading",
    });

    let bytes = read_file_capped(&path, IPC_BYTES_LIMIT)?;

    // 30% — base64-encode in Rust (never touches JS memory) and POST to Axum
    let _ = on_progress.send(ProgressEvent {
        percent: 30,
        label: "sending",
    });

    let original_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    drop(bytes); // free before the network round-trip

    let port = api_state.ready_port()?;
    let mut req = loopback_post(port, "/redaction/redact")?;
    if let Some(key) = api_key.as_deref().filter(|k| !k.is_empty()) {
        req = req.header("X-API-Key", key);
    }
    let resp = req
        .json(&serde_json::json!({
            "original_base64": original_base64,
            "original_root": original_root,
            "redacted_obj_ids": redacted_obj_ids,
            "recipient_id": recipient_id,
            "embed_proof": true,
        }))
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    // 70% — parse response
    let _ = on_progress.send(ProgressEvent {
        percent: 70,
        label: "processing",
    });

    // Read the body as text FIRST, then branch on status. Parsing it as the
    // success JSON before checking the status masks every server error: a
    // non-2xx body has a different shape (an `{detail}` error) or is EMPTY (a
    // server-side request-timeout returns `408` with no body), so `.json()`
    // failed with the opaque "response parse error: error decoding response body"
    // instead of surfacing the real status. Read text → branch → parse on success.
    let status = resp.status().as_u16();
    let body_text = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?;

    if status >= 400 {
        // Prefer a JSON `detail`; fall back to the raw body, or a human hint when
        // the body is empty (the timeout case the frontend used to mis-report).
        let detail = serde_json::from_str::<serde_json::Value>(&body_text)
            .ok()
            .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
            .unwrap_or_else(|| {
                let trimmed = body_text.trim();
                if trimmed.is_empty() {
                    match status {
                        408 => "the server timed out processing this redaction \
                                (it exceeded the request limit). The document may be \
                                too large, or the server is overloaded."
                            .to_string(),
                        _ => "the server returned an empty response body.".to_string(),
                    }
                } else {
                    trimmed.to_string()
                }
            });
        return Err(format!("HTTP {status}: {detail}"));
    }

    let json_resp: serde_json::Value =
        serde_json::from_str(&body_text).map_err(|e| format!("response parse error: {e}"))?;

    // Decode the redacted artifact in Rust and open a native save dialog
    let redacted_b64 = json_resp
        .get("redactedBase64")
        .and_then(|v| v.as_str())
        .ok_or("missing redactedBase64 in response")?;
    let redacted_bytes = base64::engine::general_purpose::STANDARD
        .decode(redacted_b64)
        .map_err(|e| format!("decode redactedBase64: {e}"))?;

    // 85% — open native save dialog
    let _ = on_progress.send(ProgressEvent {
        percent: 85,
        label: "saving",
    });

    let original_stem = std::path::Path::new(&path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document");
    let original_ext = std::path::Path::new(&path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("bin");
    let hint = format!("redacted-{original_stem}.{original_ext}");

    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::path::PathBuf>>();
    app.dialog()
        .file()
        .set_file_name(&hint)
        .set_title("Save redacted document")
        .save_file(move |path| {
            let _ = tx.send(path.and_then(|p| p.into_path().ok()));
        });

    let saved_path = match rx.await.ok().flatten() {
        Some(p) => {
            std::fs::write(&p, &redacted_bytes)
                .map_err(|e| format!("write {}: {e}", p.display()))?;
            Some(p.to_string_lossy().into_owned())
        }
        None => None, // user cancelled the save dialog
    };

    // 100% — done
    let _ = on_progress.send(ProgressEvent {
        percent: 100,
        label: "done",
    });

    let bundle = json_resp
        .get("bundle")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let proof_embedded = json_resp
        .get("proofEmbedded")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Ok(serde_json::json!({
        "bundle": bundle,
        "savedPath": saved_path,
        "proofEmbedded": proof_embedded,
        "warnings": json_resp.get("warnings").cloned().unwrap_or(serde_json::json!([])),
    }))
}

/// Open a native save dialog and write `content` (UTF-8 text) to the chosen
/// path. Returns the saved path, or `None` if the user cancelled.
#[tauri::command]
pub(crate) async fn save_text_to_disk(
    app: tauri::AppHandle,
    content: String,
    filename_hint: String,
    new_file_only: Option<bool>,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::path::PathBuf>>();
    app.dialog()
        .file()
        .set_file_name(&filename_hint)
        .set_title("Save file")
        .save_file(move |path| {
            let _ = tx.send(path.and_then(|p| p.into_path().ok()));
        });
    match rx.await.ok().flatten() {
        Some(p) => {
            if new_file_only.unwrap_or(false) {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&p)
                    .map_err(|e| format!("create {}: {e}", p.display()))?;
                file.write_all(content.as_bytes())
                    .map_err(|e| format!("write {}: {e}", p.display()))?;
            } else {
                std::fs::write(&p, content.as_bytes())
                    .map_err(|e| format!("write {}: {e}", p.display()))?;
            }
            Ok(Some(p.to_string_lossy().into_owned()))
        }
        None => Ok(None),
    }
}

/// Native file picker + read. Tauri dialog plugin opens the GTK chooser
/// (which under WSLg can navigate to /mnt/c/Users/...) or the Win32
/// picker, and we slurp the bytes in Rust so the frontend doesn't need
/// an extra `@tauri-apps/plugin-fs` JS dep.
///
/// Returns `None` on user cancel. Returns an error on read failure
/// (e.g. permission denied, file vanished between pick and read).
#[tauri::command]
pub(crate) async fn open_file_dialog(
    app: tauri::AppHandle,
    approved: tauri::State<'_, ApprovedPaths>,
) -> Result<Option<PickedFile>, String> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::path::PathBuf>>();
    app.dialog()
        .file()
        .set_title("Select a file to commit to the ledger")
        .pick_file(move |path| {
            let _ = tx.send(path.and_then(|p| p.into_path().ok()));
        });
    let path = match rx.await.ok().flatten() {
        Some(p) => p,
        None => return Ok(None),
    };

    approved.approve(&path);

    // F-2: refuse oversize files BEFORE allocating a Vec<u8> for the entire
    // contents, and read through a SINGLE file handle so the size check and
    // the read can't be split by a concurrent grow/replace.
    //
    // Previous revision called `std::fs::metadata(&path)` then `std::fs::read(
    // &path)` — two independent path resolutions. Between them an attacker
    // could replace the file with a larger one and bypass the cap (CodeRabbit
    // review on PR #1055). Open once; stat via the file handle; cap the
    // actual read at IPC_BYTES_LIMIT + 1 via `Read::take` so even a sparse-
    // file lie about metadata length cannot blow past the limit at read time.
    use std::io::Read as _;
    let file = std::fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    // Explicit regular-file guard: the dialog plugin restricts to files but
    // a malicious caller bypassing the picker (or a symlink whose target
    // changed) could hand us a directory, device, FIFO, or socket. Reject
    // those up front with a clear error rather than letting `read_to_end`
    // fail later with an opaque OS message. CodeRabbit nit.
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > IPC_BYTES_LIMIT as u64 {
        return Err(format!(
            "file {} exceeds {} byte IPC cap ({} bytes on disk, audit F-2)",
            path.display(),
            IPC_BYTES_LIMIT,
            meta.len(),
        ));
    }
    let mut bytes = Vec::new();
    // `IPC_BYTES_LIMIT + 1`: the sentinel byte lets us *detect* a TOCTOU
    // grow past the limit (bytes.len() > IPC_BYTES_LIMIT below) while still
    // bounding the worst-case allocation. Without the +1, a file that
    // grows to exactly the limit + 1 byte would read to exactly the
    // limit, and we'd be unable to tell the difference from a clean
    // limit-sized read.
    (&file)
        .take(IPC_BYTES_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() > IPC_BYTES_LIMIT {
        return Err(format!(
            "file {} grew past {} byte IPC cap during read (TOCTOU, audit F-2)",
            path.display(),
            IPC_BYTES_LIMIT,
        ));
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("selected-file")
        .to_owned();
    Ok(Some(PickedFile {
        name,
        path: path.to_string_lossy().into_owned(),
        bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY_CHILD_PORT: &str = "OLYMPUS_TEST_LOOPBACK_PORT";

    /// With a system proxy configured, a command's request must still go
    /// straight to the embedded server: it carries the document and the API key
    /// in clear text.
    ///
    /// The proxy is set only in a child process running this same test, because
    /// `HTTP_PROXY` is process-wide and would redirect other tests' requests.
    #[tokio::test]
    async fn loopback_requests_bypass_a_configured_proxy() {
        if let Ok(port) = std::env::var(PROXY_CHILD_PORT) {
            let port: u16 = port.parse().expect("child port");
            loopback_post(port, "/ingest/files")
                .expect("client")
                .header("X-API-Key", "test-key")
                .body("document")
                .send()
                .await
                .expect("loopback request");
            // Control: the proxy settings really apply in this process, so the
            // request above avoided the proxy rather than never having one.
            reqwest::Client::new()
                .post(format!("http://127.0.0.1:{port}/control"))
                .send()
                .await
                .expect("control request");
            return;
        }

        let server = wiremock::MockServer::start().await;
        let proxy = wiremock::MockServer::start().await;
        let exe = std::env::current_exe().expect("test binary");
        let port = server.address().port().to_string();
        let proxy_uri = proxy.uri();
        let child = tokio::task::spawn_blocking(move || {
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    "commands::files::tests::loopback_requests_bypass_a_configured_proxy",
                    "--nocapture",
                ])
                .env(PROXY_CHILD_PORT, port)
                .env("HTTP_PROXY", &proxy_uri)
                .env("http_proxy", &proxy_uri)
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .output()
                .expect("run child test")
        })
        .await
        .expect("child task");
        assert!(
            child.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );

        let paths = |requests: Option<Vec<wiremock::Request>>| -> Vec<String> {
            requests
                .expect("request recording")
                .iter()
                .map(|r| r.url.path().to_owned())
                .collect()
        };
        assert_eq!(
            paths(proxy.received_requests().await),
            ["/control"],
            "only the control request may reach the proxy"
        );
        assert_eq!(paths(server.received_requests().await), ["/ingest/files"]);
    }

    /// A command that built its own client would skip the proxy bypass, and the
    /// test above could not see it.
    #[test]
    fn commands_build_no_http_client_of_their_own() {
        let (production, _) = include_str!("files.rs")
            .split_once("mod tests {")
            .expect("tests module marker");
        assert_eq!(
            production.matches("reqwest::Client").count(),
            1,
            "use `loopback_post` for requests to the embedded server"
        );
    }

    #[test]
    fn read_file_capped_honours_the_caller_supplied_limit() {
        // The limit became a parameter so the display-only render read can be
        // bounded independently of the commit/redact read. Prove it is actually
        // the parameter that decides, not a constant that ignores it: the SAME
        // file passes under a generous limit and is refused under a tight one.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("doc.bin");
        std::fs::write(&path, vec![0xABu8; 4096]).expect("write");
        let path = path.to_str().expect("utf-8 path");

        let ok = read_file_capped(path, 8192).expect("4096 bytes under an 8192 cap");
        assert_eq!(ok.len(), 4096);

        // Exactly at the limit is allowed — the cap is a maximum, not a strict
        // upper bound, and an off-by-one here would reject legitimate files.
        assert_eq!(
            read_file_capped(path, 4096)
                .expect("4096 bytes under a 4096 cap")
                .len(),
            4096
        );

        let err = read_file_capped(path, 4095).expect_err("4096 bytes over a 4095 cap");
        assert!(err.contains("exceeds"), "unexpected error: {err}");
        assert!(err.contains("4095"), "error should name the cap: {err}");
    }

    #[test]
    fn read_file_capped_rejects_a_directory() {
        // A path that is not a regular file must fail with a clear message
        // rather than an opaque read error — same guard the picker relies on.
        //
        // Which message is platform-dependent, and asserting only the Unix one
        // made this fail on Windows. `read_file_capped` opens first and checks
        // `is_file()` second: on Unix, opening a directory succeeds and the
        // guard produces "is not a regular file"; on Windows, `File::open`
        // refuses a directory outright with ERROR_ACCESS_DENIED unless
        // FILE_FLAG_BACKUP_SEMANTICS is set, so the guard is never reached.
        // Both reject — the assertion names the reason each platform actually
        // rejects for, rather than weakening to a bare `is_err()`.
        let dir = tempfile::tempdir().expect("tempdir");
        let err = read_file_capped(dir.path().to_str().expect("utf-8 path"), 4096)
            .expect_err("a directory is not a regular file");

        // `(os error 5)` rather than "Access is denied": the numeric tail is
        // locale-independent, the message text is not.
        #[cfg(windows)]
        let (expected, why) = (
            "os error 5",
            "Windows refusing to open a directory (ERROR_ACCESS_DENIED)",
        );
        #[cfg(not(windows))]
        let (expected, why) = ("not a regular file", "the is_file() guard");

        assert!(
            err.contains(expected),
            "expected the rejection to come from {why}, got: {err}"
        );
    }
}
