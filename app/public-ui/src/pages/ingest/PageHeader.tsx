// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** Page title block for the commit-to-ledger flow. */
export function PageHeader() {
  return (
    <div style={{ marginBottom: "2rem" }}>
      <div
        style={{
          fontSize: "0.6rem",
          color: "rgba(0,255,65,0.4)",
          letterSpacing: "0.15em",
          marginBottom: "0.5rem",
        }}
      >
        OLYMPUS_PROTOCØL // LEDGER
      </div>
      <h1
        style={{
          fontSize: "1.4rem",
          fontWeight: 400,
          margin: "0 0 0.5rem",
          letterSpacing: "0.04em",
        }}
      >
        COMMIT TO LEDGER
      </h1>
      <p style={{ fontSize: "0.7rem", color: "rgba(0,255,65,0.45)", margin: 0, lineHeight: 1.65 }}>
        Drop a file — it gets BLAKE3-hashed locally, then committed to the append-only ledger. Once
        sealed, permanently verifiable.
      </p>
    </div>
  );
}
