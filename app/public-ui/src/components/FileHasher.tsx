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
  // The guard is set synchronously on open and cleared when the chooser
  // closes — change on selection, window focus returning on cancel.
  const chooserOpenRef = useRef(false);
  const openChooser = useCallback(() => {
    if (chooserOpenRef.current) return;
    chooserOpenRef.current = true;
    inputRef.current?.click();
  }, []);
  useEffect(() => {
    const onFocus = () => {
      chooserOpenRef.current = false;
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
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
      style={{
        border: `1px solid ${dragging ? "#00FF41" : "rgba(0,255,65,0.25)"}`,
        borderRadius: 6,
        padding: "1.75rem",
        textAlign: "center",
        cursor: "pointer",
        background: dragging ? "rgba(0,255,65,0.08)" : "rgba(0,20,0,0.4)",
        transition: "all 0.15s",
        clipPath: "polygon(0 0, 97% 0, 100% 3%, 100% 100%, 3% 100%, 0 97%)",
      }}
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
          <p style={{ color: "#00FF41", fontSize: "0.85rem", margin: 0 }}>
            HASHING: <span style={{ fontFamily: "var(--font-terminal)" }}>{fileName}</span>
          </p>
          <div className="progress-track" style={{ marginTop: "0.85rem" }}>
            <div className="progress-fill" style={{ width: `${progress}%` }} />
          </div>
        </>
      ) : fileName ? (
        <>
          <p
            style={{
              color: "rgba(0,255,65,0.72)",
              fontSize: "0.85rem",
              margin: "0 0 0.25rem",
            }}
          >
            <span style={{ fontFamily: "var(--font-terminal)" }}>{fileName}</span>
          </p>
          <p
            style={{
              color: "rgba(0,255,65,0.38)",
              fontSize: "0.68rem",
              margin: 0,
            }}
          >
            {fileSize !== null ? formatBytes(fileSize) : "FILE"} // drop another file or click to
            change
          </p>
        </>
      ) : (
        <>
          <p
            style={{
              color: "rgba(0,255,65,0.7)",
              fontSize: "0.85rem",
              margin: "0 0 0.3rem",
            }}
          >
            DROP_FILE_HERE or click to browse
          </p>
          <p style={{ color: "rgba(0,255,65,0.35)", fontSize: "0.7rem", margin: 0 }}>
            Hashed locally with BLAKE3 WASM. File bytes stay in this browser.
          </p>
        </>
      )}
      {rawHash && !hashing && (
        <p
          style={{ color: "rgba(0,255,65,0.45)", fontSize: "0.65rem", margin: "0.5rem 0 0" }}
          data-testid="canonical-json-note"
        >
          JSON: hashed in Olympus canonical form, as ingest commits it. Raw-bytes BLAKE3:{" "}
          <span style={{ fontFamily: "var(--font-terminal)", wordBreak: "break-all" }}>
            {rawHash}
          </span>
        </p>
      )}
      {refusal && !hashing && (
        <p
          style={{ color: "rgba(255,200,0,0.75)", fontSize: "0.65rem", margin: "0.5rem 0 0" }}
          data-testid="json-refusal-note"
        >
          JSON that ingest will not canonicalize ({refusal}), so a plain commit is refused. The hash
          shown is over the raw bytes, which is how a redaction upload of it is recorded.
        </p>
      )}
      {error && (
        <p style={{ color: "#ff0055", fontSize: "0.85rem", margin: "0.5rem 0 0" }}>{error}</p>
      )}
    </div>
  );
}
