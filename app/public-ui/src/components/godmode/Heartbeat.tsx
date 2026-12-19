// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { Pulse } from "../../lib/api";
import { PULSE_LIMIT } from "../../lib/nodeConsole";
import { clockTime, count, millis } from "./format";

const RESULT: Record<Pulse["status"], string> = {
  up: "answered",
  degraded: "answered without its database",
  down: "no answer",
};
/** Below this the chart would magnify noise into drama. */
const MIN_SCALE_MS = 20;

const describe = (p: Pulse) =>
  p.latencyMs === null ? RESULT[p.status] : `${RESULT[p.status]} in ${millis(p.latencyMs)}`;

/** One column per probe: height is response time, a full red column is a missed one. */
export default function Heartbeat({ pulses }: { pulses: Pulse[] }) {
  const [picked, setPicked] = useState<number | null>(null);
  const times = pulses.flatMap((p) => p.latencyMs ?? []).sort((a, b) => a - b);
  const slowest = times.at(-1) ?? 0;
  const scale = Math.max(slowest, MIN_SCALE_MS);
  const good = pulses.filter((p) => p.status === "up").length;
  const summary =
    pulses.length === 0
      ? "Waiting for the first probe."
      : `${count(good)} of ${count(pulses.length)} probes healthy` +
        (times.length > 0
          ? `, median ${millis(times[Math.floor(times.length / 2)])}, slowest ${millis(slowest)}`
          : "");
  const hovered = picked === null ? undefined : pulses[picked];

  return (
    <div className="gm-heartbeat">
      <h3>Response time, last {PULSE_LIMIT} probes</h3>
      <div
        className="gm-columns"
        role="img"
        aria-label={`Heartbeat. ${summary}.`}
        onPointerLeave={() => setPicked(null)}
      >
        {Array.from({ length: PULSE_LIMIT - pulses.length }, (_, i) => (
          <span key={`empty-${i.toString()}`} className="gm-slot" />
        ))}
        {pulses.map((p, i) => (
          <span
            key={p.at}
            className="gm-slot"
            data-status={p.status}
            onPointerEnter={() => setPicked(i)}
          >
            <span
              style={{
                height:
                  p.latencyMs === null
                    ? "100%"
                    : `${Math.max(4, (p.latencyMs / scale) * 100).toFixed(1)}%`,
              }}
            />
          </span>
        ))}
      </div>
      <p className="gm-readout">
        {hovered ? (
          <>
            <strong>{describe(hovered)}</strong> at {clockTime(hovered.at)}
          </>
        ) : (
          summary
        )}
      </p>
      {pulses.length > 0 && (
        <details>
          <summary>Probe log</summary>
          <div className="gm-scroll" tabIndex={0} role="region" aria-label="Probe log">
            <table>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody>
                {pulses.toReversed().map((p) => (
                  <tr key={p.at}>
                    <td>{clockTime(p.at)}</td>
                    <td>{describe(p)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}
