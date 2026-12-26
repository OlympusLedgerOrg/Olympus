import { useCallback, useEffect, useRef, useState } from "react";
import LockedPdfNotice from "../components/LockedPdfNotice";
import { hashFileForLedger } from "../lib/ledgerHash";
import {
  apiKeyProblem,
  clearStoredApiKey,
  getStoredApiKey,
  normalizeApiKey,
  setStoredApiKey,
} from "../lib/storage";

import { apiFetch, isTauri, tauriInvoke } from "../lib/api";
import { ApiKeyPanel } from "./ingest/ApiKeyPanel";
import { CommitDetails } from "./ingest/CommitDetails";
import { CommitResultPanel } from "./ingest/CommitResultPanel";
import { FileDropZone } from "./ingest/FileDropZone";
import { PageHeader } from "./ingest/PageHeader";
import { lbl } from "./ingest/styles";
import type { CommitResult, Granularity, Stage } from "./ingest/types";

function sanitizeId(s: string) {
  return (
    s
      .replace(/[^a-zA-Z0-9_.:-]/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 200) || "record"
  );
}

export default function IngestPage() {
  const [stage, setStage] = useState<Stage>("idle");
  const [file, setFile] = useState<File | null>(null);
  const [hash, setHash] = useState("");
  // True when `hash` is over the file's canonical JSON form (ADR-0045 step 5).
  const [hashIsCanonicalJson, setHashIsCanonicalJson] = useState(false);
  const [apiKey, setApiKey] = useState(() => getStoredApiKey());
  const [shardId, setShardId] = useState("files");
  const [recordType, setRecordType] = useState("file");
  const [recordId, setRecordId] = useState("");
  const [granularity, setGranularity] = useState<Granularity>("word");
  const [result, setResult] = useState<CommitResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [keySaved, setKeySaved] = useState(false);
  const [dragDropHint, setDragDropHint] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  // One picker at a time across both entry points (drop-zone HTML input
  // and the native OPEN FILE dialog): a second click while a chooser is
  // open queues another behind it (QA7 stray-chooser friction). Set
  // synchronously on open; cleared on every exit path: selection,
  // native-dialog completion, the input's cancel event (QA9: GTK
  // cancel never returned window focus), and focus return fallback.
  const pickerOpenRef = useRef(false);
  useEffect(() => {
    const clear = () => {
      pickerOpenRef.current = false;
    };
    window.addEventListener("focus", clear);
    // React's onCancel does not fire for file inputs; listen natively.
    const input = inputRef.current;
    input?.addEventListener("cancel", clear);
    return () => {
      window.removeEventListener("focus", clear);
      input?.removeEventListener("cancel", clear);
    };
  }, []);
  const browseFiles = useCallback(() => {
    if (pickerOpenRef.current) return;
    pickerOpenRef.current = true;
    try {
      inputRef.current?.click();
    } catch {
      pickerOpenRef.current = false;
    }
    if (!inputRef.current) pickerOpenRef.current = false;
  }, []);
  const keySavedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Validate the *normalized* key so a pasted key with leading/trailing
  // whitespace isn't falsely flagged as invalid by the UI gating — save/commit
  // already normalize before sending.
  const currentKeyProblem = apiKey.trim() ? apiKeyProblem(normalizeApiKey(apiKey)) : null;

  // Clear the pending "SAVED ✓" reset when the page unmounts. A timer that
  // fires after unmount updates state on a gone component — and under jsdom
  // it touches `window` after the test environment has been torn down.
  useEffect(
    () => () => {
      if (keySavedTimerRef.current !== null) clearTimeout(keySavedTimerRef.current);
    },
    [],
  );

  function saveKey() {
    const normalized = normalizeApiKey(apiKey);
    const problem = apiKeyProblem(normalized);
    if (problem) {
      setError(problem);
      // Don't transition the ingest workflow stage on Save-Key validation —
      // it's a key-form problem, not a commit failure.
      return;
    }
    setApiKey(normalized);
    setStoredApiKey(normalized);
    // Repeated saves must not stack timers: the newest save owns the only one.
    if (keySavedTimerRef.current !== null) clearTimeout(keySavedTimerRef.current);
    setKeySaved(true);
    keySavedTimerRef.current = setTimeout(() => {
      keySavedTimerRef.current = null;
      setKeySaved(false);
    }, 2000);
  }

  const processFile = useCallback(async (f: File) => {
    setFile(f);
    setStage("hashing");
    setHash("");
    setHashIsCanonicalJson(false);
    setResult(null);
    setError(null);
    setRecordId(sanitizeId(f.name.replace(/\.[^.]+$/, "")));
    try {
      const h = await hashFileForLedger(f);
      // This page never sends original_hash, so JSON ingest won't
      // canonicalize is refused (422/413) here before upload.
      if (h.refusal) {
        setError(`Not canonicalizable JSON (${h.refusal}), so ingest refuses it.`);
        setStage("error");
        return;
      }
      setHash(h.hash);
      setHashIsCanonicalJson(h.canonicalized);
      setStage("ready");
    } catch (e) {
      setError(String(e));
      setStage("error");
    }
  }, []);

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragging(false);
      const f = e.dataTransfer.files[0];
      // WSLg's RDP drag bridge between Windows Explorer and webkit2gtk
      // frequently delivers either no file or a zero-byte / unreadable
      // File object. Surface a clear error pointing at the picker instead
      // of silently doing nothing — that's the single most-reported papercut.
      if (!f || f.size === 0) {
        setDragDropHint(
          "Drag-drop from Windows Explorer can't reach the WSL window — " +
            "click the drop zone instead and use Ctrl+L in the picker to type " +
            "a path like /mnt/c/Users/<your-windows-name>/Documents/.",
        );
        return;
      }
      setDragDropHint(null);
      void processFile(f);
    },
    [processFile],
  );

  const onPick = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      pickerOpenRef.current = false;
      const f = e.target.files?.[0];
      if (f) void processFile(f);
    },
    [processFile],
  );

  /// Tauri native file dialog — preferred over the HTML <input> because
  /// the GTK chooser (and Win32 picker) navigate outside the webview
  /// sandbox by default, e.g. straight to /mnt/c/Users/... under WSLg.
  /// The Rust side reads the bytes too so we don't need a separate FS
  /// plugin on the JS side. Falls back silently when not under Tauri
  /// (browser dev mode).
  const pickViaNativeDialog = useCallback(async () => {
    if (!isTauri()) {
      browseFiles();
      return;
    }
    if (pickerOpenRef.current) return;
    pickerOpenRef.current = true;
    try {
      const picked = await tauriInvoke<{
        name: string;
        path: string;
        bytes: number[];
      } | null>("open_file_dialog");
      if (!picked) return;
      const file = new File([new Uint8Array(picked.bytes)], picked.name);
      void processFile(file);
    } catch (e) {
      setError(`open file failed: ${String(e)}`);
      setStage("error");
    } finally {
      pickerOpenRef.current = false;
    }
  }, [browseFiles, processFile]);

  async function commit() {
    if (!file || !hash || !apiKey.trim()) return;
    const normalizedApiKey = normalizeApiKey(apiKey);
    const keyProblem = apiKeyProblem(normalizedApiKey);
    if (keyProblem) {
      setError(keyProblem);
      setStage("error");
      return;
    }

    setStage("committing");
    setError(null);
    setStoredApiKey(normalizedApiKey);

    // Audit H-5: the JSON `POST /ingest/records` endpoint was removed —
    // it accepted a client-supplied blake3 attestation, which broke the
    // ledger's headline integrity claim (the server never saw the
    // preimage of the hash it was committing to). All commits now go
    // through `POST /ingest/files`, which uploads the bytes so the
    // server can hash them itself. The local `hash` computed above is
    // kept only as a UI sanity check — the canonical hash is whatever
    // the server returns.
    try {
      // The `/ingest/files` multipart contract: file + optional
      // shard_id/record_id/version/original_hash. record_type is
      // server-derived (file vs redaction). Unknown fields are silently
      // discarded — the locally-computed `hash` above is shown to the
      // user as a UI sanity check but the server's own BLAKE3 of the
      // uploaded bytes is canonical, so we don't send it on the wire.
      const form = new FormData();
      form.append("file", file, file.name);
      form.append("shard_id", shardId.trim() || "files");
      form.append("record_id", recordId.trim() || sanitizeId(file.name));
      form.append("version", "1");
      form.append("granularity", granularity);

      const data = await apiFetch<CommitResult>("/ingest/files", {
        method: "POST",
        headers: { "X-API-Key": normalizedApiKey },
        body: form,
      });

      setResult(data);
      setStage("done");
    } catch (e) {
      setError(String(e));
      setStage("error");
    }
  }

  return (
    <div style={{ maxWidth: "600px", margin: "0 auto" }}>
      <PageHeader />

      {/* API Key — always visible */}
      <ApiKeyPanel
        apiKey={apiKey}
        onApiKeyChange={setApiKey}
        onSave={saveKey}
        onClear={() => {
          clearStoredApiKey();
          setApiKey("");
        }}
        keySaved={keySaved}
        currentKeyProblem={currentKeyProblem}
      />

      {/* Drop zone */}
      <FileDropZone
        file={file}
        dragging={dragging}
        setDragging={setDragging}
        setDragDropHint={setDragDropHint}
        onDrop={onDrop}
        inputRef={inputRef}
        onPick={onPick}
        onBrowse={browseFiles}
        onOpenNative={pickViaNativeDialog}
        dragDropHint={dragDropHint}
      />

      <LockedPdfNotice file={file} />

      {stage === "hashing" && (
        <div
          style={{
            fontSize: "0.7rem",
            color: "rgba(0,255,65,0.6)",
            marginBottom: "1.5rem",
            letterSpacing: "0.08em",
          }}
        >
          COMPUTING BLAKE3...
        </div>
      )}

      {hash && (
        <div style={{ marginBottom: "1.5rem" }}>
          <label style={lbl}>BLAKE3 DIGEST{hashIsCanonicalJson ? " (CANONICAL JSON)" : ""}</label>
          <code
            style={{
              display: "block",
              background: "rgba(0,255,65,0.05)",
              border: "1px solid rgba(0,255,65,0.18)",
              padding: "0.6rem 0.85rem",
              fontSize: "0.72rem",
              wordBreak: "break-all",
              color: "#00ff41",
              lineHeight: 1.5,
            }}
          >
            {hash}
          </code>
        </div>
      )}

      {(stage === "ready" || stage === "committing" || stage === "error") && (
        <CommitDetails
          stage={stage}
          shardId={shardId}
          setShardId={setShardId}
          recordType={recordType}
          setRecordType={setRecordType}
          granularity={granularity}
          setGranularity={setGranularity}
          recordId={recordId}
          setRecordId={setRecordId}
          apiKey={apiKey}
          currentKeyProblem={currentKeyProblem}
          error={error}
          onCommit={() => void commit()}
        />
      )}

      {stage === "done" && result && (
        <CommitResultPanel
          result={result}
          granularity={granularity}
          onReset={() => {
            setStage("idle");
            setFile(null);
            setHash("");
            setHashIsCanonicalJson(false);
            setResult(null);
            setError(null);
          }}
        />
      )}
    </div>
  );
}
