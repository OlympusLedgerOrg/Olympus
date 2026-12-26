// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { inp, lbl } from "./styles";

interface ApiKeyPanelProps {
  apiKey: string;
  onApiKeyChange: (value: string) => void;
  onSave: () => void;
  onClear: () => void;
  keySaved: boolean;
  currentKeyProblem: string | null;
}

/** API-key entry, always visible above the drop zone. */
export function ApiKeyPanel({
  apiKey,
  onApiKeyChange,
  onSave,
  onClear,
  keySaved,
  currentKeyProblem,
}: ApiKeyPanelProps) {
  return (
    <div
      style={{
        marginBottom: "1.5rem",
        padding: "1rem 1.25rem",
        border: "1px solid rgba(0,255,65,0.18)",
        background: "rgba(0,255,65,0.02)",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "0.5rem",
        }}
      >
        <label style={lbl}>API KEY</label>
        <button
          type="button"
          onClick={onSave}
          style={{
            background: keySaved ? "rgba(0,255,65,0.18)" : "transparent",
            border: "1px solid rgba(0,255,65,0.3)",
            color: "rgba(0,255,65,0.7)",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.55rem",
            letterSpacing: "0.08em",
            padding: "0.2rem 0.6rem",
            cursor: "pointer",
          }}
        >
          {keySaved ? "SAVED" : "SAVE KEY"}
        </button>
        <button
          type="button"
          onClick={onClear}
          style={{
            background: "transparent",
            border: "1px solid rgba(0,255,65,0.2)",
            color: "rgba(0,255,65,0.55)",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.55rem",
            letterSpacing: "0.08em",
            padding: "0.2rem 0.6rem",
            cursor: "pointer",
            marginLeft: "0.5rem",
          }}
        >
          CLEAR KEY
        </button>
      </div>
      <input
        type="password"
        value={apiKey}
        onChange={(e) => onApiKeyChange(e.target.value.slice(0, 68))}
        placeholder="paste your API key (64-hex, with or without `oly_` prefix)"
        style={inp}
        maxLength={68}
        spellCheck={false}
        autoComplete="off"
      />
      {!apiKey.trim() && (
        <div style={{ fontSize: "0.6rem", color: "rgba(255,165,0,0.65)", marginTop: "0.4rem" }}>
          No key found — paste your API key above. Ask your administrator for a key or sign in
          again.
        </div>
      )}
      {currentKeyProblem && (
        <div style={{ fontSize: "0.6rem", color: "#ff0055", marginTop: "0.4rem", lineHeight: 1.4 }}>
          {currentKeyProblem}
        </div>
      )}
    </div>
  );
}
