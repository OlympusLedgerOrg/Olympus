// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The answer for a PDF that carries its own redaction proof. It rests on the
 * issuer's signature and names no checkpoint, so it never says VALID (ADR-0052).
 */
import type { EmbeddedRedaction } from "../hooks/useEmbeddedRedaction";

function words(r: EmbeddedRedaction): { headline: string; meaning: string } {
  switch (r.status) {
    case "checking":
      return { headline: "Checking the redaction proof inside this PDF…", meaning: "" };
    case "genuine": {
      const hidden = r.bundle.segments.filter((s) => s.redacted).length;
      return {
        headline: "✓ Genuine redacted copy",
        meaning:
          "This PDF was made by redacting a recorded document, and is signed with a redaction key this node trusts. " +
          `${hidden} of its ${r.bundle.segment_count} parts ${hidden === 1 ? "is" : "are"} hidden, and the rest match the original. ` +
          "It is not the original itself, and the original's checkpoint is not checked here.",
      };
    }
    case "unknown-issuer":
      return {
        headline: "? This redacted copy was issued by someone else",
        meaning:
          "This node does not know the key that signed it, so nothing here shows whether it is genuine. " +
          "Get the issuer's public key from them directly, then check the PDF with it under Audit a redaction. " +
          `Key ID: ${r.keyId}`,
      };
    case "unchecked":
      return {
        headline: "? This redacted copy could not be checked",
        meaning: `Its proof was not decided either way: ${r.reason}`,
      };
    case "rejected":
      return {
        headline: "✗ The redaction proof in this PDF failed. Do not rely on it",
        meaning: `The PDF was changed after it was redacted, or its proof is wrong: ${r.reason}`,
      };
  }
}

export default function EmbeddedRedactionPanel({ result }: { result: EmbeddedRedaction }) {
  const { headline, meaning } = words(result);
  const color =
    result.status === "genuine" ? "#c084fc" : result.status === "rejected" ? "#ff5050" : undefined;
  return (
    <section
      className="ods-panel"
      aria-label="Redaction proof"
      aria-live="polite"
      style={{ marginTop: "1rem", padding: "1rem 1.25rem", borderColor: color }}
    >
      <h2 style={{ margin: 0, fontSize: "1rem", color }}>{headline}</h2>
      {meaning && (
        <p className="ods-muted" style={{ margin: "0.5rem 0 0", overflowWrap: "anywhere" }}>
          {meaning}
        </p>
      )}
    </section>
  );
}
