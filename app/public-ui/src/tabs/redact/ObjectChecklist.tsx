// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { RedactObject } from "./hook";
import { accent, purple } from "./theme";

interface ObjectChecklistProps {
  objects: RedactObject[];
  selectedIds: number[];
  selectedCount: number;
  objectCount: number;
  maxByteLength: number;
  busy: boolean;
  onToggle: (id: number) => void;
  onClear: () => void;
}

/** Plain id/size object listing, used when `/redaction/describe` is unavailable. */
export function ObjectChecklist({
  objects,
  selectedIds,
  selectedCount,
  objectCount,
  maxByteLength,
  busy,
  onToggle,
  onClear,
}: ObjectChecklistProps) {
  return (
    <div style={{ marginTop: "0.85rem" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "0.35rem",
        }}
      >
        <span style={{ fontSize: "0.62rem", color: `${purple}0.6)`, letterSpacing: "0.08em" }}>
          OBJECTS — check to hide ({selectedCount}/{objectCount} hidden)
        </span>
        {selectedCount > 0 && (
          <button
            type="button"
            onClick={onClear}
            disabled={busy}
            style={{
              background: "none",
              border: "none",
              color: `${purple}0.6)`,
              cursor: "pointer",
              fontSize: "0.62rem",
            }}
          >
            clear all
          </button>
        )}
      </div>
      <div
        style={{
          maxHeight: "16rem",
          overflowY: "auto",
          border: `1px solid ${purple}0.25)`,
          borderRadius: "6px",
          background: "rgba(0,0,0,0.25)",
        }}
      >
        {objects.map((o) => {
          const checked = selectedIds.includes(o.segmentId);
          const widthPct =
            maxByteLength > 0 ? Math.max(4, (o.byteLength / maxByteLength) * 100) : 0;
          return (
            <label
              key={o.segmentId}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
                padding: "0.4rem 0.6rem",
                fontSize: "0.68rem",
                color: checked ? "#ff8a8a" : accent,
                borderBottom: `1px solid ${purple}0.12)`,
                cursor: busy ? "default" : "pointer",
              }}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={busy}
                onChange={() => onToggle(o.segmentId)}
                aria-label={`Hide object ${o.segmentId}`}
              />
              <span style={{ flex: "0 0 5rem" }}>#{o.segmentId}</span>
              {/* Proportional size bar */}
              <span
                style={{
                  flex: 1,
                  height: "0.55rem",
                  borderRadius: "2px",
                  background: `${purple}0.12)`,
                  overflow: "hidden",
                }}
              >
                <span
                  style={{
                    display: "block",
                    height: "100%",
                    width: `${widthPct}%`,
                    background: checked
                      ? "repeating-linear-gradient(45deg,#ff5050,#ff5050 3px,rgba(255,80,80,0.35) 3px,rgba(255,80,80,0.35) 6px)"
                      : `${purple}0.5)`,
                  }}
                />
              </span>
              <span
                style={{
                  flex: "0 0 6rem",
                  textAlign: "right",
                  color: checked ? "#ff8a8a" : `${purple}0.7)`,
                }}
              >
                {o.byteLength} bytes
              </span>
            </label>
          );
        })}
      </div>
    </div>
  );
}
