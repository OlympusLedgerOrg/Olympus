// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Explicitly configured local-only, advisory text ranking. No database/API
//! credentials, arbitrary file paths, or shell access from the webview.

use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const MAX_REQUEST: usize = 32_768;
const MAX_RESPONSE: usize = 16_384;
const MAX_LINES: usize = 24;
const MAX_QUERY: usize = 256;
const MAX_LINE: usize = 512;
static BUSY: AtomicBool = AtomicBool::new(false);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalAiRequest {
    device: String,
    query: String,
    lines: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Match {
    index: usize,
    similarity: f64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalAiResult {
    device: String,
    actual_devices: Vec<String>,
    device_name: String,
    compile_ms: f64,
    median_ms: f64,
    matches: Vec<Match>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerReply {
    ok: bool,
    result: Option<LocalAiResult>,
    error: Option<String>,
}

fn valid_device(device: &str) -> bool {
    matches!(device, "NPU" | "CPU")
        || device
            .strip_prefix("GPU.")
            .is_some_and(|n| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

fn validate(req: &LocalAiRequest) -> Result<(), String> {
    if !valid_device(&req.device) {
        return Err("Invalid accelerator.".into());
    }
    if req.query.trim().is_empty() || req.query.len() > MAX_QUERY {
        return Err("Enter a query of at most 256 UTF-8 bytes.".into());
    }
    if !(1..=MAX_LINES).contains(&req.lines.len())
        || req
            .lines
            .iter()
            .any(|line| line.trim().is_empty() || line.len() > MAX_LINE)
    {
        return Err("Enter 1–24 nonblank lines, each at most 512 UTF-8 bytes.".into());
    }
    Ok(())
}

fn validate_result(result: &LocalAiResult, req: &LocalAiRequest) -> Result<(), String> {
    let valid_ms = |n: f64| n.is_finite() && (0.0..=60_000.0).contains(&n);
    if result.device != req.device
        || result.actual_devices.len() != 1
        || result.actual_devices[0] != req.device
        || result.device_name.is_empty()
        || result.device_name.len() > 256
        || result.device_name.chars().any(char::is_control)
        || !valid_ms(result.compile_ms)
        || !valid_ms(result.median_ms)
        || result.matches.len() != req.lines.len()
    {
        return Err("Local AI returned an unexpected device or invalid result.".into());
    }
    let mut seen = vec![false; req.lines.len()];
    let mut last = 1.0;
    for item in &result.matches {
        if item.index >= seen.len()
            || seen[item.index]
            || !item.similarity.is_finite()
            || !(-1.0..=1.0).contains(&item.similarity)
            || item.similarity > last
        {
            return Err("Local AI returned an invalid ranking.".into());
        }
        seen[item.index] = true;
        last = item.similarity;
    }
    Ok(())
}

struct BusyGuard;
impl BusyGuard {
    fn enter() -> Result<Self, String> {
        BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| "A local AI request is already running.".into())
    }
}
impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

fn worker_home() -> Result<PathBuf, String> {
    if !cfg!(windows) {
        return Err("Local AI assistant currently supports Windows only.".into());
    }
    let home = std::env::var_os("OLYMPUS_LOCAL_AI_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            "Local AI is not configured. See tools/local-ai-assistant/README.md.".to_owned()
        })?;
    home.canonicalize()
        .map_err(|_| "Local AI installation not found.".into())
}

async fn run_worker(home: PathBuf, input: Vec<u8>) -> Result<Vec<u8>, String> {
    let python = home.join("venv").join("Scripts").join("python.exe");
    let worker = home.join("worker.py");
    if !python.is_file() || !worker.is_file() {
        return Err("Local AI installation is incomplete. Run its explicit setup first.".into());
    }
    // This path is set by the local operator at launch, not by an IPC caller.
    // Never inherit Olympus API/DB/signer secrets into the optional runtime.
    let mut command = Command::new(python);
    command
        .arg("-I")
        .arg(worker)
        .current_dir(&home)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for name in [
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "PATH",
        "USERPROFILE",
        "LOCALAPPDATA",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let mut child = command
        .spawn()
        .map_err(|_| "Could not start local AI runtime.")?;
    let mut stdin = child.stdin.take().ok_or("Local AI stdin unavailable.")?;
    let stdout = child.stdout.take().ok_or("Local AI stdout unavailable.")?;
    let operation = async {
        let write = async move {
            stdin
                .write_all(&input)
                .await
                .map_err(|_| "Local AI input failed.")?;
            stdin
                .shutdown()
                .await
                .map_err(|_| "Local AI input failed.")?;
            Ok::<(), &str>(())
        };
        let read = async move {
            let mut bytes = Vec::new();
            stdout
                .take((MAX_RESPONSE + 1) as u64)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| "Local AI output failed.")?;
            if bytes.len() > MAX_RESPONSE {
                return Err("Local AI response too large.");
            }
            Ok::<Vec<u8>, &str>(bytes)
        };
        let (_, bytes) = tokio::try_join!(write, read)?;
        if !child
            .wait()
            .await
            .map_err(|_| "Local AI process wait failed.")?
            .success()
        {
            return Err("Local AI worker failed.");
        }
        Ok::<Vec<u8>, &str>(bytes)
    };
    tokio::time::timeout(Duration::from_secs(45), operation)
        .await
        .map_err(|_| "Local AI request timed out.")?
        .map_err(str::to_owned)
}

#[tauri::command]
pub(crate) async fn local_ai_rank(request: LocalAiRequest) -> Result<LocalAiResult, String> {
    validate(&request)?;
    let input = serde_json::to_vec(&request).map_err(|_| "Invalid local AI request.")?;
    if input.len() > MAX_REQUEST {
        return Err("Local AI request too large.".into());
    }
    let home = worker_home()?;
    let _guard = BusyGuard::enter()?;
    let bytes = run_worker(home, input).await?;
    let reply: WorkerReply =
        serde_json::from_slice(&bytes).map_err(|_| "Local AI returned an invalid response.")?;
    match (reply.ok, reply.result, reply.error.as_deref()) {
        (true, Some(result), None) => {
            validate_result(&result, &request)?;
            Ok(result)
        }
        (false, None, Some("device_unavailable" | "unexpected_execution_device")) => {
            Err("Requested accelerator unavailable; no automatic fallback was used.".into())
        }
        (false, None, Some("text_exceeds_token_limit")) => {
            Err("A query or line exceeds 64 model tokens. Split it into shorter lines.".into())
        }
        (false, None, Some("model_asset_mismatch")) => {
            Err("Local AI model assets did not match the pinned revision.".into())
        }
        _ => Err("Local AI inference failed; no result was produced.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> LocalAiRequest {
        LocalAiRequest {
            device: "NPU".into(),
            query: "address".into(),
            lines: vec!["one".into(), "two".into()],
        }
    }
    fn result() -> LocalAiResult {
        LocalAiResult {
            device: "NPU".into(),
            actual_devices: vec!["NPU".into()],
            device_name: "Intel AI Boost".into(),
            compile_ms: 100.0,
            median_ms: 2.0,
            matches: vec![
                Match {
                    index: 0,
                    similarity: 0.5,
                },
                Match {
                    index: 1,
                    similarity: 0.1,
                },
            ],
        }
    }

    #[test]
    fn rejects_unbounded_or_composite_device_input() {
        let mut req = request();
        assert!(validate(&req).is_ok());
        req.device = "AUTO:NPU,CPU".into();
        assert!(validate(&req).is_err());
        req.device = "NPU".into();
        req.lines = vec!["x".into(); 25];
        assert!(validate(&req).is_err());
    }

    #[test]
    fn rejects_silent_fallback_and_bad_rankings() {
        let req = request();
        let mut response = result();
        assert!(validate_result(&response, &req).is_ok());
        response.actual_devices = vec!["CPU".into()];
        assert!(validate_result(&response, &req).is_err());
        response.actual_devices = vec!["NPU".into()];
        response.matches[1].index = 0;
        assert!(validate_result(&response, &req).is_err());
    }
}
