/**
 * AuditProofTab — existence-evidence audit.
 *
 * Drop (or paste) either path evidence — the existence witness that
 * DOWNLOAD_PATH_EVIDENCE saves — which is verified entirely in the browser
 * (ADR-0045 step 4), or a legacy Groth16 `document_existence` bundle, whose
 * proof math is still checked server-side via /zk/verify. ADR-0045 removed `non_existence` (its root was caller-supplied and
 * unbound to a signed checkpoint); the server answers it `410 Gone`.
 *
 * Redaction (ADR-0030 V3) is signed-Merkle, not a Groth16 circuit — it is
 * verified in-app from the delivered artifact + bundle in the Redaction tab.
 */
import { useCallback, useRef, useState } from "react";
import type { AuditStage } from "../hooks/useAuditProof";
import type {
  AnchoredVerifyResult,
  MonitorProofResponse,
  RecordExistenceResult,
  ZkCircuit,
  ZkVerifyResponse,
} from "../lib/api";

interface AuditProofTabProps {
  stage: AuditStage;
  bundleName: string | null;
  parsed: {
    circuit: ZkCircuit;
    proofJson: string;
    publicSignals: string[];
    contentHash?: string;
  } | null;
  witness: MonitorProofResponse | null;
  result: ZkVerifyResponse | null;
  anchor: AnchoredVerifyResult | null;
  existence: RecordExistenceResult | null;
  error: string | null;
  onBundleFile: (file: File) => void;
  onBundleText: (text: string) => void;
  onAudit: () => void;
  onReset: () => void;
}

const SIGNAL_LABELS: Record<ZkCircuit, string[]> = {
  document_existence: ["root", "leaf", "leafIndex", "treeSize"],
};

function shortSignal(s: string): string {
  if (s.length <= 18) return s;
  return `${s.slice(0, 9)}…${s.slice(-6)}`;
}

export default function AuditProofTab({
  stage,
  bundleName,
  parsed,
  witness,
  result,
  anchor,
  existence,
  error,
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

  const labels = parsed ? SIGNAL_LABELS[parsed.circuit] : [];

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

        {parsed && (
          <div
            style={{
              marginTop: "0.75rem",
              fontSize: "0.7rem",
              color: "rgba(0,255,128,0.7)",
              textAlign: "center",
            }}
          >
            CIRCUIT_<strong>{parsed.circuit.toUpperCase()}</strong>
            {" · "}
            {parsed.publicSignals.length} PUBLIC_SIGNALS
          </div>
        )}
        {witness && (
          <div
            style={{
              marginTop: "0.75rem",
              fontSize: "0.7rem",
              color: "rgba(0,255,128,0.7)",
              textAlign: "center",
            }}
          >
            PATH_EVIDENCE · SNAPSHOT_INDEX {witness.snapshotIndex} OF {witness.snapshotSize}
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
          placeholder='{"contentHash":"…","pathElementsHex":["…"],"pathIndices":[0],"signatureS":"…"}'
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

      {error && (
        <p className="ods-error" style={{ marginTop: "0.5rem" }}>
          {error}
        </p>
      )}

      {result && (
        <div
          className="ods-panel"
          style={{
            marginTop: "0.75rem",
            padding: "0.8rem 1rem",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.78rem",
            borderColor: result.valid ? "rgba(0,255,128,0.55)" : "rgba(255,80,80,0.45)",
            background: result.valid ? "rgba(0,255,128,0.04)" : "rgba(255,80,80,0.04)",
          }}
        >
          <div
            style={{
              fontSize: "0.85rem",
              letterSpacing: "0.1em",
              color: result.valid ? "#00ff80" : "#ff5050",
              marginBottom: "0.5rem",
            }}
          >
            {result.valid ? "✓ PROOF_MATH_VALID" : "✗ PROOF_MATH_INVALID"}
          </div>
          {result.valid && parsed?.circuit === "document_existence" && (
            <div
              style={{
                fontSize: "0.75rem",
                letterSpacing: "0.08em",
                marginBottom: "0.5rem",
                color:
                  anchor === null ? "rgba(0,255,128,0.55)" : anchor.valid ? "#00ff80" : "#ff5050",
              }}
              title={
                anchor === null
                  ? "Bundle does not include a content_hash — cannot anchor the proof to a signed snapshot. Proof math alone says nothing about whether the root is one the operator ever committed to."
                  : anchor.valid
                    ? "Proof's public signals (root, leafIndex, treeSize) bind to the signed witness, and this browser folded the depth-20 path and checked the Baby Jubjub signature itself under a checkpoint-authority anchor. No server path verdict was trusted. The Groth16 proof math is still verified server-side via /zk/verify."
                    : `Anchored verify failed: ${anchor.detail}`
              }
            >
              {anchor === null
                ? "⊘ ANCHOR_UNCHECKED  —  bundle has no content_hash"
                : anchor.valid
                  ? anchor.anchorWasSelfReported
                    ? "✓ PATH_VERIFIED_OFFLINE  —  anchor self-reported by this node"
                    : "✓ PATH_VERIFIED_OFFLINE  —  anchor pinned out-of-band"
                  : `✗ ANCHOR_FAILED  —  ${
                      [
                        !anchor.signalsBindToSnapshot && "signals don't bind",
                        !anchor.pathVerifiedOffline &&
                          (anchor.reason ? `path unverified: ${anchor.reason}` : "path unverified"),
                      ]
                        .filter(Boolean)
                        .join(" + ") || "see details"
                    }`}
            </div>
          )}
          <div style={{ color: "rgba(0,255,128,0.7)", marginBottom: "0.5rem" }}>
            CIRCUIT: {result.circuit}
          </div>
          {parsed && parsed.publicSignals.length > 0 && (
            <div style={{ marginTop: "0.5rem" }}>
              <div
                style={{
                  fontSize: "0.65rem",
                  color: "rgba(0,255,128,0.5)",
                  letterSpacing: "0.08em",
                  marginBottom: "0.3rem",
                }}
              >
                PUBLIC_SIGNALS
              </div>
              {parsed.publicSignals.map((sig, i) => (
                <div
                  key={i}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "9rem 1fr",
                    gap: "0.5rem",
                    fontSize: "0.7rem",
                    padding: "0.15rem 0",
                  }}
                >
                  <code style={{ color: "rgba(0,255,128,0.55)" }}>
                    [{i}] {labels[i] ?? "signal"}
                  </code>
                  <code style={{ color: "#00ff80", wordBreak: "break-all" }} title={sig}>
                    {shortSignal(sig)}
                  </code>
                </div>
              ))}
            </div>
          )}
        </div>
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
                ? "This browser folded the depth-20 path to the snapshot root and checked the Baby Jubjub snapshot signature under a checkpoint-authority anchor. No Groth16 proof and no server verdict was used. A self-reported anchor is only as trustworthy as the node that served it: pin the key out-of-band for evidence about an untrusted node."
                : `Path verification failed: ${existence.detail}`
            }
          >
            {existence.valid
              ? existence.anchorWasSelfReported
                ? "✓ PATH_VERIFIED_OFFLINE  —  anchor self-reported by this node"
                : "✓ PATH_VERIFIED_OFFLINE  —  anchor pinned out-of-band"
              : `✗ PATH_UNVERIFIED  —  ${existence.reason ?? "see details"}`}
          </div>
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
          {isVerifying ? "VERIFYING..." : witness ? "AUDIT_PATH" : "AUDIT_BUNDLE"}
        </button>
        <button
          type="button"
          className="ods-btn-ghost"
          onClick={onReset}
          disabled={isVerifying || stage === "idle"}
          style={{ flex: "0 0 8rem" }}
        >
          RESET
        </button>
      </div>
    </div>
  );
}
