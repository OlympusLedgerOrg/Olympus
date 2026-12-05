// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { accent, purple } from "./theme";

interface RecipientFieldProps {
  recipientId: string;
  onChange: (value: string) => void;
}

/** Recipient public-key (field element, decimal) input. */
export function RecipientField({ recipientId, onChange }: RecipientFieldProps) {
  return (
    <div style={{ marginTop: "0.85rem" }}>
      <label style={{ display: "block" }}>
        <span
          style={{
            display: "block",
            fontSize: "0.62rem",
            color: `${purple}0.6)`,
            marginBottom: "0.2rem",
          }}
        >
          RECIPIENT_ID (field element, decimal)
        </span>
        <input
          type="text"
          value={recipientId}
          onChange={(e) => onChange(e.target.value)}
          placeholder="recipient BJJ pubkey X"
          aria-label="Recipient ID"
          style={{ ...textInput(purple, accent), width: "100%" }}
        />
      </label>
    </div>
  );
}

/** Shared inline style for the recipient text input. */
function textInput(purple: string, accent: string): React.CSSProperties {
  return {
    fontFamily: "var(--font-terminal)",
    fontSize: "0.7rem",
    color: accent,
    background: "rgba(0,0,0,0.25)",
    border: `1px solid ${purple}0.3)`,
    borderRadius: "4px",
    padding: "0.3rem 0.4rem",
    boxSizing: "border-box",
  };
}
