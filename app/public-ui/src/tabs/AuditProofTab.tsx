/**
 * AuditProofTab — existence-evidence audit.
 *
 * Drop (or paste) path evidence — the existence witness that
 * DOWNLOAD_PATH_EVIDENCE saves — which is verified entirely in the browser
 * (ADR-0045 step 4). ADR-0045 retired every Groth16 circuit, so a legacy
 * `document_existence` bundle is refused with a pointer to that record's path
 * evidence, and the server answers the retired identifiers `410 Gone`.
 *
 * Redaction (ADR-0048 V5) is signed-Merkle, not a Groth16 circuit — it is
 * verified in-app from the delivered artifact + bundle in the Redaction tab.
 */
import { useCallback, useRef, useState } from "react";
import type { AuditStage } from "../hooks/useAuditProof";
import type { MonitorProofResponse, RecordExistenceResult } from "../lib/api";
import { historyProofCopy } from "../lib/verdictCopy";

interface AuditProofTabProps {
  stage: AuditStage;
  bundleName: string | null;
  witness: MonitorProofResponse | null;
  existence: RecordExistenceResult | null;
  error: string | null;
  checkpointPin: string;
  onCheckpointPinChange: (value: string) => void;
  onBundleFile: (file: File) => void;
  onBundleText: (text: string) => void;
  onAudit: () => void;
  onReset: () => void;
}

function shortSignal(s: string): string {
  if (s.length <= 18) return s;
  return `${s.slice(0, 9)}…${s.slice(-6)}`;
}

export default function AuditProofTab({
  stage,
  bundleName,
  witness,
  existence,
  error,
  checkpointPin,
  onCheckpointPinChange,
  onBundleFile,
  onBundleText,
  onAudit,
  onReset,
}: AuditProofTabProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const onDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragging(true);
  }, []);
  const onDragLeave = useCallback((e: React.DragEvent) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      setDragging(false);
    }
  }, []);
  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragging(false);
      const file = e.dataTransfer.files[0];
      if (file) onBundleFile(file);
    },
    [onBundleFile],
  );

  const onInputChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (file) onBundleFile(file);
      e.target.value = "";
    },
    [onBundleFile],
  );

  const isVerifying = stage === "verifying";
  const canAudit = stage === "ready" || stage === "done";

  return (
    <div>
      <div
        role="region"
        aria-label="Drop proof evidence here"
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
        style={{
          border: `2px dashed ${dragging ? "rgba(0,255,128,0.8)" : "rgba(0,255,128,0.3)"}`,
          borderRadius: "8px",
          padding: "1.25rem 1rem",
          background: dragging ? "rgba(0,255,128,0.05)" : "transparent",
          transition: "border-color 0.15s, background 0.15s",
          fontFamily: "var(--font-terminal)",
          fontSize: "0.75rem",
        }}
      >
        <p
          style={{
            margin: "0 0 0.75rem",
            color: "rgba(0,255,128,0.5)",
            textAlign: "center",
            letterSpacing: "0.06em",
          }}
        >
          {dragging ? "RELEASE_TO_LOAD" : "DROP_PATH_EVIDENCE.json HERE  —  or click to browse"}
        </p>

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          disabled={isVerifying}
          style={{
            display: "block",
            width: "100%",
            border: "1px dashed rgba(0,255,128,0.25)",
            background: bundleName ? "rgba(0,255,128,0.04)" : "transparent",
            borderColor: bundleName ? "rgba(0,255,128,0.55)" : "rgba(0,255,128,0.2)",
            borderRadius: "6px",
            padding: "1rem 0.75rem",
            textAlign: "center",
            cursor: isVerifying ? "default" : "pointer",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.75rem",
            color: bundleName ? "#00ff80" : "rgba(0,255,128,0.35)",
            wordBreak: "break-all",
          }}
        >
          <span
            aria-hidden
            style={{ fontSize: "1.5rem", display: "block", marginBottom: "0.3rem", opacity: 0.7 }}
          >
            🔐
          </span>
          <span style={{ display: "block", color: "rgba(0,255,128,0.6)", marginBottom: "0.25rem" }}>
            PROOF EVIDENCE
          </span>
          {bundleName ?? "click or drop .json"}
        </button>

        {witness && (
          <div
            style={{
              marginTop: "0.75rem",
              fontSize: "0.7rem",
              color: "rgba(0,255,128,0.7)",
              textAlign: "center",
            }}
          >
            PATH_EVIDENCE · RECORD_INDEX {witness.recordIndex} OF {witness.checkpoint.size}
          </div>
        )}
      </div>

      <details style={{ marginTop: "0.75rem" }}>
        <summary
          style={{
            cursor: "pointer",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.7rem",
            color: "rgba(0,255,128,0.5)",
            letterSpacing: "0.06em",
          }}
        >
          PASTE_RAW_JSON
        </summary>
        <textarea
          placeholder='{"contentHash":"…","recordSiblings":["…"],"recordBits":[0],"checkpoint":{…}}'
          onChange={(e) => onBundleText(e.target.value)}
          rows={6}
          style={{
            marginTop: "0.5rem",
            width: "100%",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.72rem",
            background: "rgba(0,0,0,0.4)",
            color: "#00ff80",
            border: "1px solid rgba(0,255,128,0.25)",
            borderRadius: "4px",
            padding: "0.5rem 0.6rem",
          }}
        />
      </details>

      <div style={{ marginTop: "0.75rem", fontSize: "0.75rem" }}>
        <label htmlFor="audit-checkpoint-pin">Checkpoint public key (optional)</label>
        <input
          id="audit-checkpoint-pin"
          type="text"
          className="ods-input"
          value={checkpointPin}
          onChange={(e) => onCheckpointPinChange(e.target.value)}
          aria-describedby="audit-checkpoint-pin-help"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          style={{ width: "100%", marginTop: "0.3rem" }}
        />
        <p id="audit-checkpoint-pin-help" style={{ marginTop: "0.3rem" }}>
          Paste the 128-character hex public key you obtained independently. If left blank, the node
          supplies the key and the result is marked self-reported.
        </p>
      </div>

      {error && (
        <p className="ods-error" style={{ marginTop: "0.5rem" }}>
          {error}
        </p>
      )}

      {existence && (
        <div
          className="ods-panel"
          style={{
            marginTop: "0.75rem",
            padding: "0.8rem 1rem",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.78rem",
            borderColor: existence.valid ? "rgba(0,255,128,0.55)" : "rgba(255,80,80,0.45)",
            background: existence.valid ? "rgba(0,255,128,0.04)" : "rgba(255,80,80,0.04)",
          }}
        >
          <div
            style={{
              fontSize: "0.85rem",
              letterSpacing: "0.1em",
              color: existence.valid ? "#00ff80" : "#ff5050",
              marginBottom: "0.5rem",
            }}
            title={
              existence.valid
                ? "This browser recomputed the record's leaf, folded its BLAKE3 path to the checkpoint's signed root and checked the checkpoint's SLH-DSA signature under a trusted checkpoint key. No Groth16 proof and no server verdict was used. A self-reported signing key is only as trustworthy as the node that served it: pin the key out-of-band for evidence about an untrusted node."
                : `Path verification failed: ${existence.detail}`
            }
          >
            {existence.valid
              ? existence.anchorWasSelfReported
                ? "✓ Included in signed checkpoint — key self-reported by this node"
                : "✓ Included in signed checkpoint — key pinned out-of-band"
              : `✗ PATH_UNVERIFIED  —  ${existence.reason ?? "see details"}`}
          </div>
          <p>{historyProofCopy(null)}</p>
          <p>External timestamp not checked by this export.</p>
          {witness && (
            <div style={{ color: "rgba(0,255,128,0.7)", wordBreak: "break-all" }}>
              CONTENT_HASH:{" "}
              <code title={witness.contentHash}>{shortSignal(witness.contentHash)}</code>
            </div>
          )}
        </div>
      )}

      <input
        ref={fileInputRef}
        type="file"
        accept="application/json,.json"
        style={{ display: "none" }}
        onChange={onInputChange}
      />

      <div style={{ display: "flex", gap: "0.6rem", marginTop: "0.9rem" }}>
        <button
          type="button"
          className="ods-btn"
          onClick={onAudit}
          disabled={isVerifying || !canAudit}
          style={{ flex: 1 }}
        >
          {isVerifying ? "VERIFYING..." : "AUDIT_PATH"}
        </button>
        <button
          type="button"
          className="ods-btn-ghost"
          onClick={onReset}
          disabled={isVerifying || (stage === "idle" && !checkpointPin)}
          style={{ flex: "0 0 8rem" }}
        >
          RESET
        </button>
      </div>
    </div>
  );
}
