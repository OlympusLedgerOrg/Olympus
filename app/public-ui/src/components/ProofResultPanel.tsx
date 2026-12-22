import { useState } from "react";
import type { Verdict, VerdictState } from "../lib/types";
import CopyButton from "./CopyButton";
import { ApiError, getCheckpointBundle, getMonitorProof, isTauri, tauriInvoke } from "../lib/api";
import { downloadBlob } from "../lib/download";

type VerificationResult = {
  content_hash?: string;
  original_root?: string | null;
  proof_id?: string;
  record_id?: string;
  shard_id?: string;
  ledger_entry_hash?: string;
  committed_at?: string;
  timestamp?: string;
  snapshot_root?: string;
  snapshot_index?: number | null;
  snapshot_size?: number | null;
  original_hash?: string;
  record_type?: string;
  checkpoint_interval_secs?: number;
  checkpoint_production_enabled?: boolean;
  checkpoint_disabled_reason?: string | null;
};

type ResultRow = {
  label: string;
  value?: string;
  copyable?: boolean;
};

/** The uploader named the original; nobody compared the two files. */
const CLAIMED_ORIGINAL_LABEL = "CLAIMED_ORIGINAL_HASH (NOT VERIFIED)";

const COPYABLE_FIELDS = new Set([
  "CONTENT_HASH_BLAKE3",
  "PROOF_ID",
  "RECORD_ID",
  "SNAPSHOT_ROOT_AT_INGEST",
  "LEDGER_ENTRY_HASH",
  CLAIMED_ORIGINAL_LABEL,
]);

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asString(value: unknown): string | undefined {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

function detailValue(verdict: VerdictState, keyPattern: RegExp): string | undefined {
  return verdict.details.find((detail) => keyPattern.test(detail.key))?.value;
}

function normalizeResult(verdict: VerdictState): VerificationResult {
  const raw = asObject(verdict.raw);

  return {
    content_hash:
      asString(raw.content_hash) ??
      asString(raw.contentHash) ??
      detailValue(verdict, /content\s*hash/i) ??
      verdict.displayHash,
    original_root: asString(raw.original_root),
    proof_id:
      asString(raw.proof_id) ?? asString(raw.proofId) ?? detailValue(verdict, /proof\s*id/i),
    record_id:
      asString(raw.record_id) ?? asString(raw.recordId) ?? detailValue(verdict, /record\s*id/i),
    shard_id: asString(raw.shard_id) ?? asString(raw.shardId) ?? detailValue(verdict, /shard/i),
    ledger_entry_hash:
      asString(raw.ledger_entry_hash) ??
      asString(raw.ledgerEntryHash) ??
      detailValue(verdict, /ledger\s*entry/i),
    committed_at:
      asString(raw.committed_at) ??
      asString(raw.timestamp) ??
      asString(raw.committedAt) ??
      detailValue(verdict, /committed|timestamp/i),
    timestamp: asString(raw.timestamp),
    snapshot_root: asString(raw.snapshot_root),
    snapshot_index: typeof raw.snapshot_index === "number" ? raw.snapshot_index : null,
    snapshot_size: typeof raw.snapshot_size === "number" ? raw.snapshot_size : null,
    original_hash: asString(raw.original_hash),
    record_type: asString(raw.record_type),
    checkpoint_interval_secs:
      typeof raw.checkpoint_interval_secs === "number" ? raw.checkpoint_interval_secs : undefined,
    checkpoint_production_enabled:
      typeof raw.checkpoint_production_enabled === "boolean"
        ? raw.checkpoint_production_enabled
        : undefined,
    checkpoint_disabled_reason: asString(raw.checkpoint_disabled_reason) ?? null,
  };
}

function statusConfig(verdict: Verdict) {
  if (verdict === "verified") {
    return {
      mode: "granted",
      icon: "✓",
      title: ">>> ACCESS_GRANTED",
      subtitle:
        "The server verified this record's path under its covering checkpoint and that checkpoint's SLH-DSA signature. Download the path evidence to check it yourself.",
      badge: "CRYPTOGRAPHICALLY_VALID",
    } as const;
  }
  if (verdict === "failed") {
    return {
      mode: "denied",
      icon: "✗",
      title: ">>> ACCESS_DENIED",
      subtitle:
        "Record was found, but its stored evidence contradicts its checkpoint or the checkpoint signature failed.",
      badge: "PROOF_FAILED",
    } as const;
  }
  if (verdict === "pending") {
    return {
      mode: "pending",
      icon: "◷",
      title: ">>> COMMITTED_PENDING_CHECKPOINT",
      subtitle:
        "This record is committed in the ledger. No signed checkpoint covers it yet, so there is no checkpoint-signed proof to verify — check again after the next checkpoint.",
      badge: "COMMITTED_AWAITING_CHECKPOINT",
    } as const;
  }
  return {
    mode: "pending",
    icon: "?",
    title: ">>> NOT_IN_LEDGER",
    subtitle:
      "No record with this hash exists in the ledger. If you just committed it, check the hash; a committed record reports COMMITTED_PENDING_CHECKPOINT instead.",
    badge: "UNKNOWN_HASH",
  } as const;
}

function copyText(value?: string) {
  if (!value) return;
  void navigator.clipboard?.writeText(value);
}

/** Save JSON with explicit feedback: native save dialog under Tauri
 * (returns the exact saved path, or null on cancel), browser download
 * otherwise (feedback names the file). Never a silent cwd write. */
async function saveJson(filename: string, payload: string): Promise<string | null> {
  if (isTauri()) {
    return tauriInvoke<string | null>("save_text_to_disk", {
      content: payload,
      filenameHint: filename,
    });
  }
  downloadBlob(new Blob([payload], { type: "application/json" }), filename);
  return filename;
}

export default function ProofResultPanel({ verdict }: { verdict: VerdictState }) {
  const result = normalizeResult(verdict);
  const baseCfg = statusConfig(verdict.verdict);
  const checkpointDisabled =
    verdict.verdict === "pending" && result.checkpoint_production_enabled === false;
  const cfg = checkpointDisabled
    ? {
        ...baseCfg,
        subtitle: `CHECKPOINT PRODUCTION DISABLED — this record is committed but will stay pending until checkpoint production is provisioned. ${result.checkpoint_disabled_reason ?? ""}`,
        badge: "CHECKPOINTING_DISABLED",
      }
    : verdict.verdict === "pending" && result.checkpoint_interval_secs
      ? {
          ...baseCfg,
          subtitle: `${baseCfg.subtitle} Next checkpoint attempt within ~${Math.max(1, Math.round(result.checkpoint_interval_secs / 60))} min; publication can take longer.`,
        }
      : baseCfg;
  const committedAt = result.committed_at ?? result.timestamp;
  const [evidenceStage, setEvidenceStage] = useState<"idle" | "loading" | "error">("idle");
  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const [savedTo, setSavedTo] = useState<string | null>(null);
  const [bundleStage, setBundleStage] = useState<"idle" | "loading" | "error">("idle");
  const [bundleError, setBundleError] = useState<string | null>(null);

  // ADR-0045 step 4 / ADR-0048 step 4: the downloadable proof is the raw existence witness
  // `GET /monitor/proof/{contentHash}` serves, saved verbatim. The Audit Proof
  // tab verifies it offline (BLAKE3 path fold + SLH-DSA checkpoint signature),
  // so no Groth16 proof and no server verdict is involved.
  async function onDownloadPathEvidence() {
    if (!result.content_hash) {
      setEvidenceStage("error");
      setEvidenceError("Record has no content_hash to fetch path evidence for.");
      return;
    }
    setEvidenceStage("loading");
    setEvidenceError(null);
    try {
      const witness = await getMonitorProof(result.content_hash);
      // The covering checkpoint's size makes each export's name distinct per
      // checkpoint, so a re-download under a newer checkpoint is never
      // silently saved as "...(1).json" beside a stale file under the
      // expected name.
      const saved = await saveJson(
        `olympus-path-evidence-${result.record_id ?? witness.contentHash}-${witness.checkpoint.size}.json`,
        JSON.stringify(witness, null, 2),
      );
      setSavedTo(saved);
      setEvidenceStage("idle");
    } catch (e) {
      // 404 = no committed snapshot for this hash; surface the server's detail.
      const msg =
        e instanceof ApiError ? e.detail || e.message : e instanceof Error ? e.message : String(e);
      setEvidenceStage("error");
      setEvidenceError(msg);
    }
  }

  // Checkpoint bundle export (QA3 gate 8): reachable click-only from the
  // anchored/VALID state. The covering checkpoint's ID comes from the
  // monitor witness; the bundle itself is admin-gated and carries the
  // session credential (see getCheckpointBundle). Errors — including
  // 409 classes — surface by name; nothing downloads silently.
  async function onDownloadCheckpointBundle() {
    if (!result.content_hash) {
      setBundleStage("error");
      setBundleError("Record has no content_hash to locate its covering checkpoint.");
      return;
    }
    setBundleStage("loading");
    setBundleError(null);
    try {
      const witness = await getMonitorProof(result.content_hash);
      const bundle = await getCheckpointBundle(witness.checkpoint.checkpointId);
      if (bundle.schema !== "olympus-checkpoint-bundle/v9" || "ed25519" in bundle) {
        throw new Error(
          `refusing to save unexpected bundle schema ${String(bundle.schema)} (expected olympus-checkpoint-bundle/v9 with no ed25519 block)`,
        );
      }
      const saved = await saveJson(
        `olympus-checkpoint-bundle-${witness.checkpoint.shardId}-${witness.checkpoint.size}.json`,
        JSON.stringify(bundle, null, 2),
      );
      setSavedTo(saved);
      setBundleStage("idle");
    } catch (e) {
      const msg =
        e instanceof ApiError
          ? `HTTP ${e.status}: ${e.detail || e.message}`
          : e instanceof Error
            ? e.message
            : String(e);
      setBundleStage("error");
      setBundleError(msg);
    }
  }

  // The server's verdict, not a client check: DOWNLOAD_PATH_EVIDENCE plus the
  // Audit Proof tab is the independent check.
  const serverStatus =
    verdict.verdict === "verified"
      ? "VERIFIED"
      : verdict.verdict === "failed"
        ? "INVALID"
        : verdict.verdict === "pending"
          ? "PENDING"
          : "UNKNOWN";
  // What COPY_RECEIPT_JSON copies: the server's response, verbatim.
  let receiptJson: string;
  try {
    receiptJson = JSON.stringify(verdict.raw ?? {}, null, 2);
  } catch {
    receiptJson = JSON.stringify({ error: "receipt not serializable" }, null, 2);
  }

  const rows: ResultRow[] = [
    { label: "CONTENT_HASH_BLAKE3", value: result.content_hash, copyable: true },
    { label: "PROOF_ID", value: result.proof_id, copyable: true },
    { label: "RECORD_ID", value: result.record_id, copyable: true },
    {
      label: "RECORD_TYPE",
      value:
        result.record_type === "redaction" ? "redaction (claimed)" : (result.record_type ?? "file"),
    },
    { label: "SHARD_ID", value: result.shard_id ?? "files" },
    { label: "SNAPSHOT_ROOT_AT_INGEST", value: result.snapshot_root, copyable: true },
    ...(result.snapshot_index != null && result.snapshot_size != null
      ? [
          {
            label: "SNAPSHOT_POSITION",
            value: `${result.snapshot_index} of ${result.snapshot_size}`,
          },
        ]
      : []),
    { label: "LEDGER_ENTRY_HASH", value: result.ledger_entry_hash, copyable: true },
    { label: "COMMITTED", value: committedAt },
    ...(result.original_hash
      ? [{ label: CLAIMED_ORIGINAL_LABEL, value: result.original_hash, copyable: true }]
      : []),
  ];

  return (
    <section className="proof-result-panel" data-verdict={cfg.mode}>
      <div className="proof-result-scanlines" aria-hidden="true" />
      <div className="proof-result-grid">
        <div className="proof-result-main">
          <p className="proof-kicker">BOOT_ART // GODMODE_BUILD</p>
          <h2>
            <span>{cfg.icon}</span> {cfg.title}
          </h2>
          <p className="proof-subtitle">{cfg.subtitle}</p>

          <div className="proof-valid-badge">
            <span />
            {cfg.badge}
          </div>

          {result.original_hash && (
            <div
              className="proof-valid-badge"
              style={{
                marginTop: "0.5rem",
                borderColor: "rgba(168,85,247,0.5)",
                color: "#a855f7",
                background: "rgba(168,85,247,0.06)",
              }}
            >
              <span style={{ background: "#a855f7" }} />
              REDACTION_CLAIMED // NOT_VERIFIED
            </div>
          )}

          <div className="proof-fields">
            {rows.map((row) => (
              <div className="proof-field" key={row.label}>
                <div className="proof-field-label">{row.label}</div>
                <div className="proof-field-value">
                  <code>{row.value ?? "-"}</code>
                  {row.copyable && row.value && COPYABLE_FIELDS.has(row.label) ? (
                    <CopyButton text={row.value} />
                  ) : null}
                </div>
              </div>
            ))}

            <div className="proof-field proof-field-inline">
              <div className="proof-field-label">SERVER_STATUS</div>
              <span className="proof-merkle-badge">{serverStatus}</span>
            </div>
          </div>

          <div className="proof-result-actions">
            <button type="button" onClick={() => copyText(receiptJson)}>
              COPY_RECEIPT_JSON
            </button>
            <button
              type="button"
              disabled={!result.content_hash || evidenceStage === "loading"}
              onClick={onDownloadPathEvidence}
              title="Download this record's signed snapshot path (the existence witness). Drop it into the Audit Proof tab to verify it offline: the path is folded and the signature checked in the browser."
            >
              {evidenceStage === "loading" ? "FETCHING_PATH..." : "DOWNLOAD_PATH_EVIDENCE"}
            </button>
            {verdict.verdict === "verified" && (
              <button
                type="button"
                disabled={!result.content_hash || bundleStage === "loading"}
                onClick={onDownloadCheckpointBundle}
                title="Export the covering checkpoint's v9 bundle (anchored at genesis) for offline verification. Uses your admin session; no key pasting."
              >
                {bundleStage === "loading" ? "EXPORTING_BUNDLE..." : "DOWNLOAD_CHECKPOINT_BUNDLE"}
              </button>
            )}
          </div>
          {savedTo && (
            <p style={{ marginTop: "0.5rem", fontSize: "0.65rem" }}>Saved to {savedTo}</p>
          )}
          {bundleStage === "error" && bundleError && (
            <p className="ods-error" style={{ marginTop: "0.5rem" }}>
              Checkpoint bundle export failed: {bundleError}
            </p>
          )}
          {evidenceStage === "error" && evidenceError && (
            <p className="ods-error" style={{ marginTop: "0.5rem" }}>
              Path evidence unavailable: {evidenceError}
            </p>
          )}
        </div>
      </div>
    </section>
  );
}
