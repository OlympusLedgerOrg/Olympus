// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { BoxHit } from "../../lib/redactionHitTest";

interface BoxHitsNoticeProps {
  hits: BoxHit[];
  /** False when the server could not place every object in this document. */
  geometryComplete: boolean;
  selectedIds: number[];
  busy: boolean;
  onToggle: (id: number) => void;
}

/** What the last dragged box resolved to, with a checkbox per hit. */
export function BoxHitsNotice({
  hits,
  geometryComplete,
  selectedIds,
  busy,
  onToggle,
}: BoxHitsNoticeProps) {
  // An incomplete placement walk turns an empty or short hit list into
  // "unknown": say so instead of implying the box is clear.
  const partial = !geometryComplete && (
    <div style={{ marginTop: "0.35rem", color: "#b45309" }}>
      Olympus could not place every object in this document, so this box may miss some. Check the
      list below.
    </div>
  );
  return (
    <div role="status" style={{ marginTop: "0.5rem", fontSize: "0.8rem" }}>
      {hits.length === 0 && geometryComplete ? (
        <span style={{ opacity: 0.7 }}>Nothing committed lies under that box.</span>
      ) : hits.length === 0 ? (
        partial
      ) : (
        <>
          <div style={{ marginBottom: "0.35rem" }}>That box covers:</div>
          <ul style={{ margin: 0, paddingLeft: "1.1rem" }}>
            {hits.map((h) => (
              <li key={h.objId}>
                <label>
                  <input
                    type="checkbox"
                    checked={selectedIds.includes(h.objId)}
                    disabled={busy}
                    onChange={() => onToggle(h.objId)}
                  />{" "}
                  <code>#{h.objId}</code> {h.label}
                  {/* Redacting a content stream blanks the WHOLE page —
                    say so before the operator commits (ADR-0029 §5). */}
                  {h.wholePage && (
                    <strong style={{ color: "#b45309" }}> — hides the entire page</strong>
                  )}
                </label>
              </li>
            ))}
          </ul>
          {partial}
        </>
      )}
    </div>
  );
}
