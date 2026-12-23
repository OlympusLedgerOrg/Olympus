// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { tauriInvoke } from "../../lib/api";
import { Panel } from "./Panel";

type Result = {
  device: string;
  actual_devices: string[];
  device_name: string;
  compile_ms: number;
  median_ms: number;
  matches: { index: number; similarity: number }[];
};
const TEST_LINES = [
  "The personnel record contains a home address and Social Security number.",
  "A signed Merkle checkpoint verifies cryptographic evidence.",
  "Tomorrow's forecast is partly cloudy.",
];
const DEFAULT_QUERY = "Sensitive personal identifying information";
const LIMIT = 24;
const BYTES = new TextEncoder();

export default function LocalAiPanel() {
  const [device, setDevice] = useState("NPU");
  const [query, setQuery] = useState(DEFAULT_QUERY);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [result, setResult] = useState<{
    reply: Result;
    lines: string[];
    numbers: number[];
    test: boolean;
  } | null>(null);
  function reset() {
    setResult(null);
    setMessage("");
  }

  async function run(test: boolean) {
    reset();
    const requested = device;
    const entries = (test ? TEST_LINES : text.split(/\r?\n/))
      .map((line, index) => ({ line, number: index + 1 }))
      .filter((entry) => entry.line.trim());
    const lines = entries.map((entry) => entry.line);
    const requestedQuery = test ? DEFAULT_QUERY : query;
    if (
      !requestedQuery.trim() ||
      BYTES.encode(requestedQuery).length > 256 ||
      lines.length < 1 ||
      lines.length > LIMIT ||
      lines.some((line) => BYTES.encode(line).length > 512)
    ) {
      setMessage("Enter a short query and 1–24 nonblank lines, at most 512 UTF-8 bytes per line.");
      return;
    }
    setBusy(true);
    try {
      const reply = await tauriInvoke<Result>("local_ai_rank", {
        request: { device: requested, query: requestedQuery, lines },
      });
      if (
        !reply ||
        reply.device !== requested ||
        reply.actual_devices.length !== 1 ||
        reply.actual_devices[0] !== requested
      ) {
        setMessage("Requested device was not confirmed. No result is shown.");
        return;
      }
      setResult({ reply, lines, numbers: entries.map((entry) => entry.number), test });
    } catch (error) {
      setMessage(
        typeof error === "string" && error.length <= 200
          ? error
          : "Local AI failed. Check the optional installation and selected accelerator.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title="Local AI accelerator" wide>
      <p className="gm-note">
        Optional, Windows desktop only. Uses the separately installed OpenVINO model on the
        accelerator you select. It does not read ledger files, alter records, or perform redactions.
        No automatic fallback.
      </p>
      <fieldset className="gm-local-ai" disabled={busy}>
        <label htmlFor="local-ai-device">Accelerator</label>{" "}
        <select
          id="local-ai-device"
          value={device}
          onChange={(event) => {
            setDevice(event.target.value);
            reset();
          }}
        >
          <option value="NPU">Intel NPU</option>
          <option value="GPU.0">GPU 0 (verify device name)</option>
          <option value="GPU.1">GPU 1 (verify device name)</option>
          <option value="CPU">CPU</option>
        </select>{" "}
        <button type="button" className="ods-btn-ghost" onClick={() => void run(true)}>
          Test accelerator
        </button>
        <p className="gm-note">
          Test uses synthetic text only. To search your own text, explicitly paste short lines
          below. The model ranks relevance; it does not establish whether text is sensitive.
        </p>
        <label htmlFor="local-ai-query">Find text about</label>
        <input
          id="local-ai-query"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            reset();
          }}
          maxLength={256}
        />
        <label htmlFor="local-ai-text">Text lines (not saved)</label>
        <textarea
          id="local-ai-text"
          rows={5}
          value={text}
          maxLength={12_288}
          onChange={(event) => {
            setText(event.target.value);
            reset();
          }}
        />
        <button type="button" className="ods-btn-ghost" onClick={() => void run(false)}>
          Rank pasted text locally
        </button>{" "}
        <button
          type="button"
          className="ods-btn-ghost"
          onClick={() => {
            setText("");
            setQuery(DEFAULT_QUERY);
            reset();
          }}
        >
          Clear local AI text
        </button>
      </fieldset>
      {busy && <p role="status">Running local inference. Please wait.</p>}
      {message && <p role="alert">{message}</p>}
      {result && (
        <div role="status">
          <p>
            <strong>Actual execution device:</strong> {result.reply.device_name} (
            {result.reply.actual_devices.join(", ")})
          </p>
          <p>
            Median inference {result.reply.median_ms.toFixed(2)} ms; model compile{" "}
            {result.reply.compile_ms.toFixed(2)} ms.
          </p>
          <p className="gm-note">
            {result.test ? "Synthetic test" : "Pasted text"} — candidate relevance, not a redaction
            or proof.
          </p>
          <ol className="gm-list">
            {result.reply.matches.map((item) => (
              <li key={item.index}>
                <strong>Line {result.numbers[item.index]}:</strong> {result.lines[item.index]} (
                {item.similarity.toFixed(3)})
              </li>
            ))}
          </ol>
        </div>
      )}
    </Panel>
  );
}
