# Local AI accelerator (experimental, Windows desktop only)

An **opt-in**, data-only helper for ranking explicitly pasted, short text lines by
semantic relevance. It is independent of the ledger, keys, verification,
redaction proof generation, and the existing Ollama coding-model workflow.
The default target is the Intel NPU; CPU and numbered GPU devices are explicit
alternatives. It never silently falls back to another device.

## Prepare and enable

From a trusted Olympus checkout with Python 3.12, run:

```powershell
python tools/local-ai-assistant/setup.py
$env:OLYMPUS_LOCAL_AI_HOME = Join-Path $env:LOCALAPPDATA "OlympusLocalAI"
# Launch the updated desktop from this same terminal.
cargo tauri dev
```

The explicit setup downloads a pinned 23 MB MiniLM int8 OpenVINO export and
tokenizer from the upstream model publication (revision
`962c8cb905fce1ec0dc137846db4772f59a3c810`, Apache-2.0) and installs the tested
OpenVINO 2026.2.0 runtime into a private Python venv, using exact wheel
hashes for all 20 packages. Each asset is checked for
size and pinned SHA-256 digest again before inference. No model Python code is fetched
or executed. Use a trusted local directory for the worker installation: the
bootstrap does not register a service, install system-wide drivers, or alter
existing Ollama settings. Do not configure a directory controlled by others.

In GODMODE, select **Intel NPU** and click **Test accelerator**. The probe uses
synthetic text, not the ledger. The panel reports the actual device, model
compile time, and median inference time. If the requested accelerator is
unavailable or actual execution does not match, the request fails. Select
another device explicitly if desired.

For advisory document search, paste 1–24 nonblank text lines and enter a
short query. The ranking is a similarity score, not a PII classifier or an
instruction to redact. Review the text manually and use the existing
cryptographically verifiable redaction workflow for any actual redaction.
Long lines/query are refused rather than silently truncated at 64 model
tokens. Clear the panel when finished.

## Privacy and boundaries

- Desktop IPC only, not a network endpoint. It accepts text and a constrained
  device ID, never a file path, URL, model ID, shell command, or key.
- The worker is invoked only after a button press. Requests/results are
  bounded, a single request runs at once, and a timed-out worker is terminated.
  No Olympus credentials are inherited and no input text is logged or saved.
- Model data and runtime are downloaded only during explicit setup. Inference
  code makes no network requests; the process sets offline flags, uses a private
  declined telemetry consent file, and blocks Python socket operations other
  than local hostname lookup. This is not an OS-level sandbox against malicious
  native drivers or dependencies; trust the installed runtime and model.
- Scores are advisory and can miss sensitive material, including paraphrases and
  indirect identifiers. Similarity is not proof of anything about a document.
  This is not a redaction/sanitization or compliance claim.
- It does not change the node or signer. No AI output can commit, redact,
  authorize or modify any ledger state.

## Validation

```powershell
python -m unittest discover -s tools/local-ai-assistant
```

The pure tests require no ML dependencies or accelerator. The synthetic UI probe
on the actual device is the runtime qualification; Task Manager's NPU graph
may show activity briefly during inference.
