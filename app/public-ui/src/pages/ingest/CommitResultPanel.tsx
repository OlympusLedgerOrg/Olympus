// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import type { CommitResult, Granularity } from "./types";
import { lbl, notice } from "./styles";

interface CommitResultPanelProps {
  result: CommitResult;
  granularity: Granularity;
  onReset: () => void;
}

/** Success screen: committed/deduplicated status, format notices, ids, actions. */
export function CommitResultPanel({ result, granularity, onReset }: CommitResultPanelProps) {
  return (
    <div
      style={{
        padding: "1.5rem",
        border: "1px solid rgba(0,255,65,0.35)",
        background: "rgba(0,255,65,0.03)",
      }}
    >
      <div
        style={{
          fontSize: "0.58rem",
          letterSpacing: "0.12em",
          color: "rgba(0,255,65,0.5)",
          marginBottom: "1.2rem",
        }}
      >
        {result.deduplicated ? "ALREADY ON LEDGER" : "COMMITTED TO LEDGER ✓"}
      </div>

      {/* The server may decline word granularity and commit at object
          granularity instead — a scanned PDF with no extractable text, a
          document past the segment cap, an unparsable structure. The
          document may also never have been a candidate: `granularity`
          steers only the PDF branch of segmentation, so a text or OOXML
          upload commits at its own format regardless. Either way the
          operator asked for something they did not get, so say so rather
          than let them find out in the redaction tab — and NAME the
          committed format rather than describing what it offers, because
          `text-line` and `ooxml-part` are not object redaction.
          A null `redaction_format` means nothing was segmented on this
          request; the two situations it covers get their own notices
          below, because neither is a demotion and claiming one would be
          wrong. */}
      {granularity === "word" &&
        !!result.redaction_format &&
        result.redaction_format !== "pdf-textrun" &&
        result.redaction_format !== "xml-word" &&
        result.redaction_format !== "ooxml-word" && (
          <div style={notice}>
            Word granularity was requested but could not be applied to this document; it was
            committed at <code>{result.redaction_format}</code> instead, so redaction will not offer
            individual words.
          </div>
        )}

      {/* Nothing segmented, content already on the ledger. The record keeps
          whatever its FIRST ingest committed, and no re-upload can change
          that: the ledger is insert-only (ADR-0031 §2), so re-segmenting at
          a new granularity would have to rewrite a committed root. Silence
          here sent the operator to the redaction tab to discover for
          themselves that their word request did nothing. We do not name the
          committed format because this response does not carry it — the
          redaction tab reads it from the manifest.

          Name the way out, or this reads as a dead end: the ingest row is
          keyed `ON CONFLICT (content_hash, shard_id)`, so a distinct record
          means different content OR this same file under a different shard
          — and the shard is a field on this very page. */}
      {granularity === "word" && !result.redaction_format && result.deduplicated && (
        <div style={notice}>
          This content was already on the ledger, so nothing was segmented on this upload and the
          word request had no effect. Granularity is fixed by a record&apos;s first ingest — the
          ledger is insert-only, so re-uploading the same file cannot re-segment it. Reaching word
          granularity needs a distinct record: this file under a different shard, or different
          content. Open the existing record in the redaction tab to see what it offers.
        </div>
      )}

      {/* Nothing segmented, and this WAS a fresh commit — no segmenter took
          the document, so the chunk root stands and it has no redactable
          segments at all: not words, not objects. Worth saying
          whatever granularity was asked for, because "COMMITTED TO LEDGER
          ✓" otherwise implies a redaction affordance that does not exist.
          The record is still committed and still provable; only redaction
          is unavailable. */}
      {!result.redaction_format && !result.deduplicated && (
        <div style={notice}>
          This document could not be segmented for redaction. Its format may be unsupported or its
          structure may be malformed. No redaction manifest was created. It is on the ledger and
          provable, but the redaction tab will not offer words or objects for it.
        </div>
      )}

      <div style={{ marginBottom: "0.8rem" }}>
        <label style={lbl}>CONTENT HASH</label>
        <code
          style={{
            fontSize: "0.7rem",
            color: "#00ff41",
            wordBreak: "break-all",
            lineHeight: 1.5,
            display: "block",
          }}
        >
          {result.content_hash}
        </code>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "1rem",
          marginBottom: "1.5rem",
          fontSize: "0.65rem",
          color: "rgba(0,255,65,0.6)",
        }}
      >
        <div>
          <label style={lbl}>PROOF ID</label>
          <code
            style={{ fontSize: "0.65rem", color: "rgba(0,255,65,0.8)", wordBreak: "break-all" }}
          >
            {result.proof_id}
          </code>
        </div>
        <div>
          <label style={lbl}>SHARD</label>
          <code style={{ fontSize: "0.65rem", color: "rgba(0,255,65,0.8)" }}>
            {result.shard_id}
          </code>
        </div>
      </div>

      <div style={{ display: "flex", gap: "0.75rem" }}>
        <Link
          to="/verify"
          state={{ contentHash: result.content_hash }}
          style={{
            flex: 1,
            display: "block",
            padding: "0.75rem",
            border: "1px solid rgba(0,255,65,0.4)",
            color: "#00ff41",
            textDecoration: "none",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.7rem",
            letterSpacing: "0.1em",
            textAlign: "center",
            background: "rgba(0,255,65,0.08)",
          }}
        >
          VERIFY THIS RECORD
        </Link>
        <button
          type="button"
          onClick={onReset}
          style={{
            flex: 1,
            padding: "0.75rem",
            background: "transparent",
            border: "1px solid rgba(0,255,65,0.2)",
            color: "rgba(0,255,65,0.5)",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.7rem",
            letterSpacing: "0.1em",
            cursor: "pointer",
          }}
        >
          COMMIT ANOTHER
        </button>
      </div>
    </div>
  );
}
