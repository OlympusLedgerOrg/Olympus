// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { Pulse } from "../../lib/api";

export interface ProbeStats {
  healthy: number;
  /** `null` until a probe has been answered. */
  times: { median: number; p95: number; slowest: number } | null;
}

/** Response times of answered probes only; a missed probe has none to count. */
export function probeStats(pulses: Pulse[]): ProbeStats {
  const times = pulses.flatMap((p) => p.latencyMs ?? []).sort((a, b) => a - b);
  return {
    healthy: pulses.filter((p) => p.status === "up").length,
    times:
      times.length > 0
        ? {
            median: times[Math.floor(times.length / 2)],
            p95: times[Math.ceil(times.length * 0.95) - 1],
            slowest: times[times.length - 1],
          }
        : null,
  };
}

const STEPS = [5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];

/** Axis labels from zero to a round number at or above the slowest probe. Never under 20 ms. */
export function axisTicks(slowest: number): number[] {
  const step = STEPS.find((s) => s * 4 >= slowest) ?? Math.ceil(slowest / 4000) * 1000;
  return [0, 1, 2, 3, 4].map((i) => i * step);
}
