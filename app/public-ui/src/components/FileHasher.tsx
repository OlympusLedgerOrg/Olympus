import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type KeyboardEvent,
} from "react";
import { hashFileForLedger, type LedgerFileHash } from "../lib/ledgerHash";

interface FileHasherProps {
  /**
   * `hex` is the hash ingest commits the file under without `original_hash`;
   * `detail` adds the raw-bytes hash, which a redaction upload is recorded under.
   */
  onHash: (hex: string, detail: LedgerFileHash) => void;
  onProgress: (pct: number) => void;
  onFile?: (file: File) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024)).toLocaleString()} KB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export default function FileHasher({ onHash, onProgress, onFile }: FileHasherProps) {
  const [dragging, setDragging] = useState(false);
  const [fileName, setFileName] = useState<string | null>(null);
  const [fileSize, setFileSize] = useState<number | null>(null);
  const [progress, setProgress] = useState(0);
  const [hashing, setHashing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Set when the dropped file was declared JSON and hashed in canonical form:
  // the raw-bytes hash, shown so a redacted JSON (recorded raw) is findable.
  const [rawHash, setRawHash] = useState<string | null>(null);
  // Set when the file declares JSON that ingest would refuse to canonicalize.
  const [refusal, setRefusal] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  // One chooser at a time: the hidden input lives inside the clickable
  // drop zone, so its synthetic click bubbles back into the zone's
  // onClick, and a second zone click while the native chooser is open
  // queues another one behind it (QA7: stray chooser swallowed typing).
  // The guard is set synchronously on open and cleared on every exit
  // path: change on selection, the input's cancel event on cancel
  // (QA9: GTK cancel never returned window focus, leaving the guard
  // stuck until reload), and window focus returning as a fallback.
  const chooserOpenRef = useRef(false);
  const openChooser = useCallback(() => {
    if (chooserOpenRef.current) return;
    chooserOpenRef.current = true;
    try {
      inputRef.current?.click();
    } catch {
      chooserOpenRef.current = false;
    }
    if (!inputRef.current) chooserOpenRef.current = false;
  }, []);
  useEffect(() => {
    const clear = () => {
      chooserOpenRef.current = false;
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

  const processFile = useCallback(
    async (file: File) => {
      setFileName(file.name);
      setFileSize(file.size);
      setHashing(true);
      setError(null);
      setRawHash(null);
      setRefusal(null);
      setProgress(0);
      onProgress(0);
      onFile?.(file);
      try {
        const result = await hashFileForLedger(file, (pct) => {
          setProgress(pct);
          onProgress(pct);
        });
        setProgress(100);
        setRawHash(result.canonicalized ? (result.rawHash ?? null) : null);
        setRefusal(result.refusal ?? null);
        onHash(result.hash, result);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Hashing failed");
      } finally {
        setHashing(false);
      }
    },
    [onHash, onProgress, onFile],
  );

  const handleDrop = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault();
      setDragging(false);
      const file = event.dataTransfer.files[0];
      if (file) void processFile(file);
    },
    [processFile],
  );

  const handleChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      chooserOpenRef.current = false;
      const file = event.target.files?.[0];
      if (file) void processFile(file);
    },
    [processFile],
  );

  return (
    <div
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      onClick={openChooser}
      role="button"
      tabIndex={0}
      onKeyDown={(event: KeyboardEvent<HTMLDivElement>) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openChooser();
        }
      }}
      className="drop-zone"
      data-dragging={dragging || undefined}
    >
      <input
        ref={inputRef}
        type="file"
        style={{ display: "none" }}
        onChange={handleChange}
        onClick={(event) => event.stopPropagation()}
        aria-label="Select file for BLAKE3 WASM hashing"
      />
      {hashing ? (
        <>
          <p className="drop-title">
            HASHING: <code>{fileName}</code>
          </p>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${progress}%` }} />
          </div>
        </>
      ) : fileName ? (
        <>
          <p className="drop-title">
            <code>{fileName}</code>
          </p>
          <p className="drop-note">
            {fileSize !== null ? `${formatBytes(fileSize)} · ` : ""}drop another file or click to
            change
          </p>
        </>
      ) : (
        <>
          <svg className="drop-icon" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M14 3H7a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V7zM14 3v4h4M12 17v-6m-2.5 2.5L12 11l2.5 2.5" />
          </svg>
          <p className="drop-title">
            Drop a file here <span>to prove it</span>
          </p>
          <p className="drop-note">
            It is hashed on this device with BLAKE3, and only the hash is sent to check it. The file
            itself stays here unless you commit it.
          </p>
          <p className="drop-browse">or browse files</p>
        </>
      )}
      {rawHash && !hashing && (
        <p className="drop-note" data-testid="canonical-json-note">
          JSON: hashed in Olympus canonical form, as ingest commits it. Raw-bytes BLAKE3:{" "}
          <span style={{ fontFamily: "var(--font-terminal)", wordBreak: "break-all" }}>
            {rawHash}
          </span>
        </p>
      )}
      {refusal && !hashing && (
        <p className="drop-note" data-testid="json-refusal-note">
          JSON that ingest will not canonicalize ({refusal}), so a plain commit is refused. The hash
          shown is over the raw bytes, which is how a redaction upload of it is recorded.
        </p>
      )}
      {error && <p className="ods-error">{error}</p>}
    </div>
  );
}
