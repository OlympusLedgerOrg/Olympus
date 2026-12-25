// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { RedactionFormat } from "../../lib/api";
import { redactionHelp, SUPPORTED_SHORT } from "./redactionHelp";
import { accent, purple } from "./theme";

interface OriginalDropZoneProps {
  fileName: string | null;
  /** Commitment format of the loaded file, once its manifest is in. */
  format?: RedactionFormat | null;
  fileSize: number;
  busy: boolean;
  dragging: boolean;
  setDragging: (dragging: boolean) => void;
  onDrop: (event: React.DragEvent) => void;
  onPick: () => void;
}

/** Original file drop zone: the click-or-drop target for the committed document. */
export function OriginalDropZone({
  fileName,
  format,
  fileSize,
  busy,
  dragging,
  setDragging,
  onDrop,
  onPick,
}: OriginalDropZoneProps) {
  return (
    <div
      role="region"
      aria-label="Drop the original document here"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={onDrop}
      style={{
        border: `2px dashed ${dragging ? `${purple}0.7)` : `${purple}0.35)`}`,
        borderRadius: "8px",
        padding: "1rem",
        background: dragging ? `${purple}0.06)` : "transparent",
        transition: "border-color 0.15s, background 0.15s",
      }}
    >
      <button
        type="button"
        disabled={busy}
        onClick={onPick}
        style={{
          width: "100%",
          border: `1px dashed ${purple}${fileName ? "0.55)" : "0.25)"}`,
          borderRadius: "6px",
          padding: "0.9rem",
          textAlign: "center",
          cursor: busy ? "default" : "pointer",
          background: fileName ? `${purple}0.04)` : "transparent",
          fontFamily: "var(--font-terminal)",
          fontSize: "0.75rem",
        }}
      >
        <span aria-hidden style={{ fontSize: "1.4rem", display: "block", opacity: 0.7 }}>
          📄
        </span>
        <span style={{ display: "block", color: `${purple}0.75)`, margin: "0.25rem 0" }}>
          ORIGINAL_DOCUMENT
        </span>
        {fileName ? (
          <span style={{ color: accent, wordBreak: "break-all" }}>
            {fileName}
            {fileSize > 0 ? ` · ${fileSize} bytes` : ""}
          </span>
        ) : (
          <span style={{ color: `${purple}0.45)` }}>
            click or drop the committed {SUPPORTED_SHORT}
          </span>
        )}
      </button>
      <p
        style={{
          margin: "0.6rem 0 0",
          fontSize: "0.6rem",
          color: `${purple}0.45)`,
          textAlign: "center",
        }}
      >
        {redactionHelp(format)}
      </p>
    </div>
  );
}
