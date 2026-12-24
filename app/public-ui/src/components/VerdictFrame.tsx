// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The one way a verdict is drawn: seal, sentence, then the word beside what it rests on. */
import type { ReactNode } from "react";
import type { VerdictCopy, VerdictWord } from "../lib/verdictCopy";
import "../styles/home.css";
import "../styles/motion.css";

const ICON: Record<VerdictWord, string> = {
  VALID: "✓",
  UNANCHORED: "◷",
  INVALID: "✗",
  "NOT FOUND": "?",
  "NOT CHECKED": "?",
};

export default function VerdictFrame({
  copy,
  children,
}: {
  copy: VerdictCopy;
  children?: ReactNode;
}) {
  // Only an anchored VALID is drawn as a pass, whatever the raw verdict says.
  const mode = copy.word === "VALID" ? "granted" : copy.word === "INVALID" ? "denied" : "pending";
  return (
    <section
      className="proof-result-panel"
      data-verdict={mode}
      data-word={copy.word}
      aria-label="Verdict"
    >
      <div className="proof-result-scanlines" aria-hidden="true" />
      <div className="proof-result-grid">
        <div className="proof-result-main">
          <div className="proof-headline">
            <h2>
              <span className="verdict-seal" aria-hidden="true">
                {ICON[copy.word]}
              </span>
              <span>{copy.headline}</span>
            </h2>
            <p className="proof-valid-badge">
              <strong>{copy.word}</strong> {copy.basis}
            </p>
          </div>
          <p className="proof-subtitle">{copy.meaning}</p>
          {children}
        </div>
      </div>
    </section>
  );
}
