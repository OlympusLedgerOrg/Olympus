// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { purple } from "./theme";

interface RedactProgressProps {
  /** Real percent from Rust's Channel<ProgressEvent>, or null on the browser path. */
  progress: number | null;
}

/** Determinate bar (Tauri path) or indeterminate notice (browser path). */
export function RedactProgress({ progress }: RedactProgressProps) {
  if (progress === null) {
    return (
      <p style={{ marginTop: "0.7rem", fontSize: "0.7rem", color: `${purple}0.6)` }}>Redacting…</p>
    );
  }

  return (
    <div style={{ marginTop: "0.7rem" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          fontSize: "0.6rem",
          color: `${purple}0.6)`,
          marginBottom: "0.2rem",
        }}
      >
        <span>REDACTING…</span>
        <span>{progress}%</span>
      </div>
      <div
        style={{
          height: "4px",
          borderRadius: "2px",
          background: `${purple}0.15)`,
          overflow: "hidden",
        }}
      >
        <div
          style={{
            height: "100%",
            width: `${progress}%`,
            background: `linear-gradient(90deg, ${purple}0.6), ${purple}0.9))`,
            transition: "width 0.25s ease",
          }}
        />
      </div>
    </div>
  );
}
