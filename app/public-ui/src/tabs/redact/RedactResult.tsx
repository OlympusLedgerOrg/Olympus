// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { RedactDocumentResponse } from "../../lib/api";
import { isTauri } from "../../lib/api";
import { short } from "./format";
import { accent, purple } from "./theme";

interface RedactResultProps {
  result: RedactDocumentResponse;
  objectCount: number;
  savedRedactedPath: string | null;
  onDownloadRedacted: () => void;
  onDownloadBundle: () => void;
}

/** Success panel: bundle summary, revealed segments, download/save actions. */
export function RedactResult({
  result,
  objectCount,
  savedRedactedPath,
  onDownloadRedacted,
  onDownloadBundle,
}: RedactResultProps) {
  return (
    <div
      className="ods-panel"
      style={{
        marginTop: "0.85rem",
        padding: "0.8rem 1rem",
        borderColor: `${purple}0.55)`,
        background: `${purple}0.04)`,
      }}
    >
      <div
        style={{
          color: accent,
          letterSpacing: "0.1em",
          marginBottom: "0.5rem",
          fontSize: "0.82rem",
        }}
      >
        ✓ REDACTED — bundle issued
      </div>
      {isTauri() && !savedRedactedPath && (
        <p role="alert" className="ods-error" style={{ margin: "0 0 0.6rem" }}>
          The redacted file was not saved. Redact again to choose where to save it. If Windows said
          &quot;File not found&quot;, it may be blocking Olympus from that folder: try a folder
          outside Documents, Desktop and Pictures, or allow Olympus under Controlled folder access
          in Windows Security.
        </p>
      )}
      <div
        style={{
          fontSize: "0.66rem",
          color: `${purple}0.7)`,
          display: "grid",
          gridTemplateColumns: "9rem 1fr",
          gap: "0.3rem 0.5rem",
        }}
      >
        <span>original_root</span>
        <code style={{ color: accent }} title={result.bundle.original_root}>
          {short(result.bundle.original_root)}
        </code>
        <span>recipient_id</span>
        <code style={{ color: accent }} title={result.bundle.recipient_id}>
          {short(result.bundle.recipient_id)}
        </code>
        <span>objects_hidden</span>
        <code style={{ color: accent }}>
          {result.bundle.segments.filter((s) => s.redacted).length}/{objectCount}
        </code>
        {savedRedactedPath && (
          <>
            <span>saved_to</span>
            <code style={{ color: accent, wordBreak: "break-all", fontSize: "0.58rem" }}>
              {savedRedactedPath.split(/[\\/]/).pop()}
            </code>
          </>
        )}
      </div>

      {result.warnings?.map((warning) => (
        <p key={warning.code} role="alert" className="ods-error mt-2">
          {warning.message}
        </p>
      ))}

      <p className="mt-2 text-xs">
        This proof-bound export removes selected committed units. Other visible copies, metadata, or
        embedded content may remain. Use a separate sharing copy for additional sanitization.
      </p>

      {/* Revealed segments + their published blindings */}
      {(() => {
        const revealed = result.bundle.segments.filter((s) => !s.redacted);
        if (revealed.length === 0) return null;
        return (
          <div style={{ marginTop: "0.6rem" }}>
            <div
              style={{
                fontSize: "0.6rem",
                color: `${purple}0.55)`,
                letterSpacing: "0.06em",
                marginBottom: "0.25rem",
              }}
            >
              REVEALED_SEGMENTS ({revealed.length}) — id · blinding
            </div>
            <div
              style={{
                maxHeight: "9rem",
                overflowY: "auto",
                border: `1px solid ${purple}0.2)`,
                borderRadius: "4px",
              }}
            >
              {revealed.map((s) => (
                <div
                  key={s.segment_id}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "4rem 1fr",
                    gap: "0.5rem",
                    fontSize: "0.62rem",
                    padding: "0.2rem 0.5rem",
                  }}
                >
                  <code style={{ color: `${purple}0.7)` }}>#{s.segment_id}</code>
                  <code style={{ color: accent, wordBreak: "break-all" }} title={s.blinding_hex}>
                    {short(s.blinding_hex ?? "")}
                  </code>
                </div>
              ))}
            </div>
          </div>
        );
      })()}

      <p
        style={{
          margin: "0.6rem 0 0",
          fontSize: "0.58rem",
          color: `${purple}0.5)`,
          lineHeight: 1.5,
        }}
      >
        {result.proofEmbedded
          ? "The proof is inside the redacted PDF, so it can be shared and checked on its own: drop it on Verify. Saving the bundle is optional here; the standalone verifiers need it, and the PDF without its proof."
          : "Share the redacted file together with its bundle, and check them together under Audit a redaction. Verify alone will not find this copy."}{" "}
        Give the recipient the SLH-DSA issuer public key through a separate trusted channel, so they
        can check it against a key they trust.
      </p>

      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.7rem", flexWrap: "wrap" }}>
        {/* In Tauri, Rust writes the file from its own save dialog, so the bytes
            are never here — only show the download button on the browser path. */}
        {!isTauri() && (
          <button
            type="button"
            className="ods-btn"
            onClick={onDownloadRedacted}
            style={{ flex: 1 }}
          >
            DOWNLOAD_REDACTED_FILE
          </button>
        )}
        <button type="button" className="ods-btn" onClick={onDownloadBundle} style={{ flex: 1 }}>
          {isTauri() ? "SAVE_BUNDLE.json" : "DOWNLOAD_BUNDLE.json"}
        </button>
      </div>
    </div>
  );
}
