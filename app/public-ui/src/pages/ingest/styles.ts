// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

export const inp: React.CSSProperties = {
  width: "100%",
  background: "rgba(0,0,0,0.65)",
  border: "1px solid rgba(0,255,65,0.22)",
  color: "#00ff41",
  fontFamily: "var(--font-terminal)",
  fontSize: "0.78rem",
  padding: "0.6rem 0.75rem",
  outline: "none",
  boxSizing: "border-box",
};

export const lbl: React.CSSProperties = {
  display: "block",
  fontSize: "0.58rem",
  letterSpacing: "0.1em",
  color: "rgba(0,255,65,0.5)",
  marginBottom: "0.35rem",
};

/** Amber panel for "committed, but not the way you asked" outcomes on the
 *  result screen. Shared so the three redaction-format notices cannot drift
 *  into looking like different severities of the same thing. */
export const notice: React.CSSProperties = {
  marginBottom: "1.2rem",
  padding: "0.6rem",
  fontSize: "0.68rem",
  color: "rgba(255,196,0,0.9)",
  border: "1px solid rgba(255,196,0,0.35)",
  background: "rgba(255,196,0,0.05)",
};
