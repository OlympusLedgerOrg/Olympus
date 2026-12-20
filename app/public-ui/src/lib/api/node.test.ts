// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  getAccountCounts,
  getActivePeers,
  getLatestCheckpoint,
  getSmtStats,
  probeNode,
} from "./node";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

/** Serves the first route the URL contains; anything else refuses the connection. */
function serve(routes: Record<string, () => Response>) {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const path = Object.keys(routes).find((p) => url.includes(p));
    return path ? Promise.resolve(routes[path]()) : Promise.reject(new TypeError("refused"));
  });
  return calls;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("probeNode", () => {
  it("reports uptime from a healthy node without sending a credential", async () => {
    const calls = serve({
      "/health": () => json({ status: "ok", db: "ok" }),
      "/v1/public/stats": () => json({ uptime_seconds: 42, sbts_issued: 3 }),
    });
    const pulse = await probeNode(() => 1000);
    expect(pulse).toMatchObject({ at: 1000, status: "up", uptimeSeconds: 42, sbtsIssued: 3 });
    expect(pulse.latencyMs).toBeGreaterThanOrEqual(0);
    expect(calls).toHaveLength(2);
    for (const { init } of calls) expect(init?.headers).toBeUndefined();
  });

  it("reads the 503 body of a failed database as degraded, not down", async () => {
    serve({ "/health": () => json({ status: "error", db: "failed" }, 503) });
    expect(await probeNode()).toMatchObject({
      status: "degraded",
      uptimeSeconds: null,
      note: "The database failed to start.",
    });
  });

  it("is degraded when health is ok but the counters fail", async () => {
    serve({
      "/health": () => json({ status: "ok", db: "ok" }),
      "/v1/public/stats": () => new Response("", { status: 503 }),
    });
    expect(await probeNode()).toMatchObject({
      status: "degraded",
      uptimeSeconds: null,
      note: "The server answered, but the database did not.",
    });
  });

  it("is down, and does not throw, when nothing answers", async () => {
    serve({});
    expect(await probeNode()).toMatchObject({
      status: "down",
      latencyMs: null,
      note: "The server did not answer /health.",
    });
  });
});

describe("admin reads", () => {
  it("sends the session key as x-api-key", async () => {
    const calls = serve({ "/admin/smt/stats": () => json({ leaf_count: 1 }) });
    await getSmtStats("k");
    expect(calls[0].init?.headers).toEqual({ "X-API-Key": "k" });
  });

  it("reduces accounts to counts, once per user", async () => {
    const rows = [
      { user_id: "a", role: "admin", email: "a@example.com" },
      { user_id: "a", role: "admin", email: "a@example.com" },
      { user_id: "b", role: "user", email: "b@example.com" },
    ];
    serve({ "/admin/users": () => json({ rows }) });
    expect(await getAccountCounts("k")).toEqual({ accounts: 2, admins: 1 });
  });

  it("drops soft-removed peers", async () => {
    const peers = [
      { id: "kept", removed_at: null },
      { id: "gone", removed_at: "2026-12-01T00:00:00Z" },
    ];
    serve({ "/federation/peers": () => json(peers) });
    expect((await getActivePeers("k")).map((p) => p.id)).toEqual(["kept"]);
  });
});

describe("getLatestCheckpoint", () => {
  it("separates 'none signed yet' from a failed read", async () => {
    serve({ "/monitor/checkpoints/latest": () => json({ detail: "none" }, 404) });
    expect(await getLatestCheckpoint("files")).toBeNull();
    serve({ "/monitor/checkpoints/latest": () => json({ detail: "boom" }, 500) });
    await expect(getLatestCheckpoint("files")).rejects.toThrow("HTTP 500");
  });
});
