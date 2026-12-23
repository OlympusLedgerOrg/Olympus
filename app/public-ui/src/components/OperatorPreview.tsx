// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The operator console over invented data, for design work without a node. */
import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import GodmodeConsole from "./godmode/GodmodeConsole";
import { buildScenario, type Scenario } from "./godmode/fixtures";

const CHOICES: readonly [Scenario, string][] = [
  ["healthy", "Healthy"],
  ["pending", "New node"],
  ["slow", "Slow timestamps"],
  ["attention", "Problems"],
  ["offline", "Offline"],
];

export default function OperatorPreview() {
  const [now] = useState(Date.now);
  const [scenario, setScenario] = useState<Scenario>("healthy");
  return (
    <MemoryRouter>
      <aside className="gm-demo" aria-label="Preview controls">
        <p>
          <strong>DEMO DATA</strong> No live node connection. Every value below is invented.
        </p>
        <div role="group" aria-label="Sample scenario">
          {CHOICES.map(([value, label]) => (
            <button
              key={value}
              type="button"
              className="ods-btn-ghost"
              aria-pressed={value === scenario}
              onClick={() => setScenario(value)}
            >
              {label}
            </button>
          ))}
        </div>
      </aside>
      <GodmodeConsole snapshot={buildScenario(scenario, now)} now={now} />
    </MemoryRouter>
  );
}
