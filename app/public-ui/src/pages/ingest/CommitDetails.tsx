// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { Granularity, Stage } from "./types";
import { inp, lbl } from "./styles";

interface CommitDetailsProps {
  stage: Stage;
  shardId: string;
  setShardId: (value: string) => void;
  recordType: string;
  setRecordType: (value: string) => void;
  granularity: Granularity;
  setGranularity: (granularity: Granularity) => void;
  recordId: string;
  setRecordId: (value: string) => void;
  apiKey: string;
  currentKeyProblem: string | null;
  error: string | null;
  onCommit: () => void;
}

/** Commit form: shard, type, granularity, record id, commit button, error. */
export function CommitDetails({
  stage,
  shardId,
  setShardId,
  recordType,
  setRecordType,
  granularity,
  setGranularity,
  recordId,
  setRecordId,
  apiKey,
  currentKeyProblem,
  error,
  onCommit,
}: CommitDetailsProps) {
  return (
    <div
      style={{
        padding: "1.5rem",
        border: "1px solid rgba(0,255,65,0.14)",
        background: "rgba(0,255,65,0.02)",
        marginBottom: "1.5rem",
      }}
    >
      <div
        style={{
          fontSize: "0.58rem",
          letterSpacing: "0.12em",
          color: "rgba(0,255,65,0.45)",
          marginBottom: "1.2rem",
        }}
      >
        COMMIT DETAILS
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "1rem",
          marginBottom: "1rem",
        }}
      >
        <div>
          <label style={lbl}>SHARD</label>
          <input
            type="text"
            value={shardId}
            onChange={(e) => setShardId(e.target.value)}
            style={inp}
          />
        </div>
        <div>
          <label style={lbl}>TYPE</label>
          <input
            type="text"
            value={recordType}
            onChange={(e) => setRecordType(e.target.value)}
            style={inp}
          />
        </div>
        <div>
          <label style={lbl}>REDACTION GRANULARITY</label>
          <select
            value={granularity}
            onChange={(e) => {
              setGranularity(e.target.value as Granularity);
            }}
            style={inp}
            aria-label="Redaction granularity"
          >
            <option value="word">word — individual words or verify only</option>
            <option value="object">legacy — whole objects or lines</option>
          </select>
        </div>
      </div>

      <div style={{ marginBottom: "1.5rem" }}>
        <label style={lbl}>RECORD ID</label>
        <input
          type="text"
          value={recordId}
          onChange={(e) => setRecordId(e.target.value)}
          style={inp}
        />
      </div>

      <button
        type="button"
        onClick={onCommit}
        disabled={stage === "committing" || !apiKey.trim() || Boolean(currentKeyProblem)}
        style={{
          width: "100%",
          padding: "0.8rem",
          background: stage === "committing" ? "rgba(0,255,65,0.06)" : "rgba(0,255,65,0.13)",
          border: "1px solid rgba(0,255,65,0.55)",
          color: "#00ff41",
          fontFamily: "var(--font-terminal)",
          fontSize: "0.72rem",
          letterSpacing: "0.14em",
          cursor:
            stage === "committing" || !apiKey.trim() || Boolean(currentKeyProblem)
              ? "not-allowed"
              : "pointer",
        }}
      >
        {stage === "committing"
          ? "COMMITTING..."
          : !apiKey.trim()
            ? "ENTER API KEY ABOVE TO COMMIT"
            : "COMMIT TO LEDGER"}
      </button>

      {error && (
        <div
          style={{
            marginTop: "1rem",
            padding: "0.75rem 1rem",
            border: "1px solid rgba(255,0,85,0.4)",
            color: "#ff0055",
            fontSize: "0.7rem",
            background: "rgba(255,0,85,0.05)",
          }}
        >
          {error}
        </div>
      )}
    </div>
  );
}
