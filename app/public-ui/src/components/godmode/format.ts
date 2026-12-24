// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

export const count = (n: number) => n.toLocaleString("en-US");

export const plural = (n: number, one: string) => `${count(n)} ${n === 1 ? one : `${one}s`}`;

export const hostOf = (target: string) => (URL.canParse(target) ? new URL(target).host : target);

const two = (n: number) => n.toString().padStart(2, "0");

/** `12d 04:31:07`; days only once there is one. */
export function duration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const clock = [Math.floor(s / 3600) % 24, Math.floor(s / 60) % 60, s % 60].map(two).join(":");
  const days = Math.floor(s / 86_400);
  return days > 0 ? `${days.toString()}d ${clock}` : clock;
}

export function age(thenMs: number, nowMs: number): string {
  const s = Math.max(0, Math.floor((nowMs - thenMs) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60).toString()} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600).toString()} h ago`;
  return `${Math.floor(s / 86_400).toString()} d ago`;
}

/** An elapsed time with its second unit, as `1 d 04 h`: one age, not a date. */
export function elapsed(ms: number): string {
  const minutes = Math.max(0, Math.floor(ms / 60_000));
  const hours = Math.floor(minutes / 60);
  if (minutes < 1) return "under 1 min";
  if (hours < 1) return `${minutes.toString()} min`;
  if (hours < 24) return `${hours.toString()} h ${two(minutes % 60)} min`;
  return `${Math.floor(hours / 24).toString()} d ${two(hours % 24)} h`;
}

export function bytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${n.toFixed(i === 0 || n >= 100 ? 0 : 1)} ${units[i]}`;
}

export const millis = (n: number) => (n < 1 ? "under 1 ms" : `${Math.round(n).toString()} ms`);

export const shortHash = (hex: string) =>
  hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-6)}` : hex;

export const clockTime = (ms: number) =>
  new Date(ms).toLocaleTimeString("en-GB", { hour12: false });

export const dateTime = (ms: number) =>
  new Date(ms).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
