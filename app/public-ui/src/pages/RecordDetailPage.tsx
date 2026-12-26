import { useState } from "react";
import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ApiError, getMonitorProof, getRecordProof, verifyProofBundle } from "../lib/api";
import { parseUtc } from "../lib/nodeConsole";
import { describeVerdict } from "../lib/verdictCopy";
import { proofVerificationToVerdict } from "../lib/verdictHelpers";
import { downloadBlob } from "../lib/download";
import { playGlitchSound } from "../lib/audio";
import BackLink from "../components/BackLink";
import VerdictCard from "../components/VerdictCard";
import HashDisplay from "../components/HashDisplay";
import type { VerdictDetail } from "../lib/types";

export default function RecordDetailPage() {
  const { proof_id } = useParams<{ proof_id: string }>();

  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const { data, isLoading, error } = useQuery({
    queryKey: ["record-proof", proof_id],
    queryFn: () => getRecordProof(proof_id!),
    enabled: !!proof_id,
  });
  // The receipt above is unsigned, so it alone never earns a verdict. Ask the
  // server for its checkpoint status, as the hash flow does; until it answers
  // (or if it cannot), the card says the checkpoint is unchecked, never VALID.
  const serverCheck = useQuery({
    queryKey: ["record-verdict", data?.proof_id, data?.content_hash],
    queryFn: () =>
      verifyProofBundle({ proof_id: data!.proof_id, content_hash: data!.content_hash }),
    enabled: !!data,
  });

  if (isLoading) {
    return (
      <div className="home page-message" role="status">
        <p>Loading record…</p>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="home page-message">
        <h1>This record could not be loaded</h1>
        <p>{error instanceof Error ? error.message : "The node returned no record."}</p>
        <BackLink />
      </div>
    );
  }

  const serverVerdict = serverCheck.data ? proofVerificationToVerdict(serverCheck.data) : null;
  // Merged like the hash flow: `status` and the checkpoint root exist only once the server answers.
  const copy = describeVerdict({
    verdict: serverVerdict?.verdict ?? "pending",
    source: "hash",
    raw: { ...data, ...serverCheck.data },
  });
  const serverRows: VerdictDetail[] = serverVerdict
    ? serverVerdict.details.filter((d) => d.key !== "Content Hash")
    : [
        {
          key: "Server Verdict",
          value: serverCheck.isError
            ? `Unavailable: ${
                serverCheck.error instanceof ApiError
                  ? serverCheck.error.detail || serverCheck.error.message
                  : serverCheck.error instanceof Error
                    ? serverCheck.error.message
                    : String(serverCheck.error)
              }`
            : "Checking…",
          status: serverCheck.isError ? "err" : "warn",
        },
      ];

  const details: VerdictDetail[] = [
    ...serverRows,
    { key: "Proof ID", value: data.proof_id, status: "neutral", copyable: true },
    {
      key: "Record ID",
      value: data.record_id,
      status: "neutral",
      copyable: true,
    },
    { key: "Shard ID", value: data.shard_id, status: "neutral" },
    {
      key: "Content Hash",
      value: data.content_hash,
      status: "ok",
      copyable: true,
    },
    ...(data.snapshot_root
      ? [
          {
            key: "Snapshot Root at Ingest",
            value: data.snapshot_root,
            status: "neutral" as const,
            copyable: true,
          },
        ]
      : []),
    ...(data.snapshot_index !== null && data.snapshot_size !== null
      ? [
          {
            key: "Snapshot Position",
            value: `${data.snapshot_index} of ${data.snapshot_size}`,
            status: "neutral" as const,
          },
        ]
      : []),
    {
      key: "Ledger Entry Hash",
      value: data.ledger_entry_hash,
      status: "neutral",
      copyable: true,
    },
    {
      key: "Committed",
      // UTC, like the date in the headline, so the two cannot name different days.
      value: `${new Date(parseUtc(data.timestamp)).toLocaleString("en-US", { timeZone: "UTC" })} UTC`,
      status: "neutral",
    },
    ...(data.batch_id
      ? [
          {
            key: "Batch ID",
            value: data.batch_id,
            status: "neutral" as const,
            copyable: true,
          },
        ]
      : []),
  ];

  // The receipt is not evidence (nothing in it is signed). The download is
  // the record's checkpoint-signed path evidence, saved verbatim; the Audit
  // Proof tab verifies it in the browser.
  const downloadEvidence = async () => {
    setEvidenceError(null);
    try {
      const witness = await getMonitorProof(data.content_hash);
      const blob = new Blob([JSON.stringify(witness, null, 2)], { type: "application/json" });
      downloadBlob(blob, `olympus-path-evidence-${data.proof_id}-${witness.checkpoint.size}.json`);
    } catch (e) {
      setEvidenceError(
        e instanceof ApiError ? e.detail || e.message : e instanceof Error ? e.message : String(e),
      );
    }
  };

  return (
    <div className="home">
      <BackLink contentHash={data.content_hash} />

      <header className="page-head">
        <h1>Record</h1>
        <HashDisplay hash={data.content_hash} />
      </header>

      <VerdictCard copy={copy} details={details} />

      <div className="page-actions">
        <button
          type="button"
          className="ods-btn"
          onClick={() => {
            void downloadEvidence();
            playGlitchSound("blip");
          }}
        >
          Download path evidence
        </button>
        <p>No history consistency proof in this export. External timestamp is a separate check.</p>
      </div>
      {evidenceError && (
        <p className="ods-error" style={{ marginTop: "0.5rem" }}>
          Path evidence unavailable: {evidenceError}
        </p>
      )}

      {/* Raw receipt */}
      <details className="page-raw">
        <summary>Receipt JSON</summary>
        <pre>{JSON.stringify(data, null, 2)}</pre>
      </details>
    </div>
  );
}
