// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { RedactDescription, RedactObject } from "./hook";
import { accent, purple } from "./theme";

/** Per-kind glyph for the ADR-0029 A2 grouped object listing (display only). */
const KIND_ICON: Record<string, string> = {
  page: "📄",
  content_stream: "📝",
  image: "🖼",
  font: "🔤",
  metadata: "ℹ️",
  annotation: "📌",
  catalog: "🗂",
  pages: "🗂",
  xobject_form: "▦",
  other: "•",
};

interface GroupedObjectListProps {
  pageGroups: [number | null, RedactObject[]][];
  descById: Map<number, RedactDescription>;
  selectedIds: number[];
  selectedCount: number;
  objectCount: number;
  busy: boolean;
  onToggle: (id: number) => void;
  onClear: () => void;
}

/** Page/type-grouped, labelled object checklist (browser path with describe). */
export function GroupedObjectList({
  pageGroups,
  descById,
  selectedIds,
  selectedCount,
  objectCount,
  busy,
  onToggle,
  onClear,
}: GroupedObjectListProps) {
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
          maxHeight: "20rem",
          overflowY: "auto",
          border: `1px solid ${purple}0.25)`,
          borderRadius: "6px",
          background: "rgba(0,0,0,0.25)",
        }}
      >
        {pageGroups.map(([page, groupObjs]) => (
          <div key={page ?? "doc"}>
            <div
              style={{
                position: "sticky",
                top: 0,
                padding: "0.3rem 0.6rem",
                fontSize: "0.56rem",
                letterSpacing: "0.12em",
                color: `${purple}0.8)`,
                background: "rgba(12,2,22,0.94)",
                borderBottom: `1px solid ${purple}0.2)`,
              }}
            >
              {page === null ? "DOCUMENT-LEVEL" : `PAGE ${page}`}
            </div>
            {groupObjs.map((o) => {
              const checked = selectedIds.includes(o.segmentId);
              const d = descById.get(o.segmentId);
              const icon = KIND_ICON[d?.kind ?? "other"] ?? "•";
              const label = d?.label ?? `#${o.segmentId}`;
              return (
                <label
                  key={o.segmentId}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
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
                    style={{ marginTop: "0.15rem" }}
                  />
                  <span aria-hidden style={{ flex: "0 0 1.1rem", opacity: 0.8 }}>
                    {icon}
                  </span>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <span style={{ display: "block" }}>
                      <span style={{ color: `${purple}0.5)`, marginRight: "0.4rem" }}>
                        #{o.segmentId}
                      </span>
                      {label}
                    </span>
                    {d?.preview && (
                      <span
                        style={{
                          display: "block",
                          marginTop: "0.15rem",
                          fontSize: "0.6rem",
                          color: `${purple}0.55)`,
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                        title={d.preview}
                      >
                        “{d.preview}”
                      </span>
                    )}
                  </span>
                  <span
                    style={{
                      flex: "0 0 auto",
                      textAlign: "right",
                      color: checked ? "#ff8a8a" : `${purple}0.6)`,
                      fontSize: "0.6rem",
                    }}
                  >
                    {o.byteLength} B
                  </span>
                </label>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}
