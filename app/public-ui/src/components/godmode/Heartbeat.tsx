// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { Pulse } from "../../lib/api";
import { PULSE_LIMIT } from "../../lib/nodeConsole";
import { clockTime, count, millis } from "./format";
import { axisTicks, probeStats } from "./probes";

const RESULT: Record<Pulse["status"], string> = {
  up: "answered",
  degraded: "answered without its database",
  down: "no answer",
};
const describe = (p: Pulse) =>
  p.latencyMs === null ? RESULT[p.status] : `${RESULT[p.status]} in ${millis(p.latencyMs)}`;

/** One column per probe: height is response time, a full red column is a missed one. */
export default function Heartbeat({ pulses }: { pulses: Pulse[] }) {
  const [picked, setPicked] = useState<number | null>(null);
  const { healthy, times } = probeStats(pulses);
  const ticks = axisTicks(times?.slowest ?? 0);
  const scale = ticks[ticks.length - 1];
  const up = (ms: number) => `${((ms / scale) * 100).toFixed(1)}%`;
  const summary =
    pulses.length === 0
      ? "Waiting for the first probe."
      : `${count(healthy)} of ${count(pulses.length)} probes healthy`;
  const spoken = times
    ? `${summary}, median ${millis(times.median)}, 95th percentile ${millis(times.p95)}, slowest ${millis(times.slowest)}`
    : summary;
  const hovered = picked === null ? undefined : pulses[picked];

  return (
    <div className="gm-heartbeat">
      <div className="gm-chart">
        <span className="gm-unit" aria-hidden="true">
          ms
        </span>
        <div className="gm-axis" aria-hidden="true">
          {ticks.map((t) => (
            <span key={t} style={{ bottom: up(t) }}>
              {count(t)}
            </span>
          ))}
        </div>
        <div
          className="gm-columns"
          role="img"
          aria-label={`Heartbeat. ${spoken}.`}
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
          {times && (
            <span className="gm-p95" style={{ bottom: up(times.p95) }}>
              <span>p95</span>
            </span>
          )}
        </div>
        <p className="gm-probe-axis" aria-hidden="true">
          <span>oldest</span>
          <span>newest</span>
        </p>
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
      {times && (
        <dl className="gm-quantiles">
          {(
            [
              ["Median", times.median],
              ["p95", times.p95],
              ["Slowest", times.slowest],
            ] as const
          ).map(([label, ms]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{millis(ms)}</dd>
            </div>
          ))}
        </dl>
      )}
      {pulses.length > 0 && (
        <details className="gm-more-details">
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
