// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useNodeConsole } from "./useNodeConsole";

const ROUTES: Record<string, unknown> = {
  "/health": { status: "ok", db: "ok" },
  "/v1/public/stats": { uptime_seconds: 42, sbts_issued: 0 },
  "/admin/smt/stats": { leaf_count: 1 },
  "/admin/shards": [{ shard_id: "files" }],
  "/admin/users": { rows: [] },
  "/anchors": { anchors: [] },
  "/monitor/checkpoint-authorities": { entries: [] },
  "/monitor/checkpoints/latest": { size: "1" },
  "/redaction/issuer-key": { slhDsa: null },
};

/** Serves ROUTES; anything else gets the server's 501 fallback. */
function setup() {
  const urls: string[] = [];
  vi.stubGlobal("fetch", (url: string) => {
    urls.push(url);
    const path = Object.keys(ROUTES).find((p) => url.includes(p));
    return Promise.resolve(
      path
        ? new Response(JSON.stringify(ROUTES[path]))
        : new Response(JSON.stringify({ error: "not_implemented" }), { status: 501 }),
    );
  });
  const client = new QueryClient();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return { urls, client, wrapper, ...renderHook(() => useNodeConsole("k"), { wrapper }) };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("useNodeConsole", () => {
  it("reads each source, follows shards to checkpoints, and marks federation absent", async () => {
    const { result, urls } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ data: { size: "1" } });
      expect(result.current.snapshot.pulses).toHaveLength(1);
      expect(result.current.snapshot.federation).toMatchObject({ kind: "absent" });
    });
    expect(result.current.snapshot.peers).toMatchObject({ kind: "absent" });
    expect(urls.some((url) => url.includes("/federation/peers"))).toBe(false);
  });

  it("appends to the heartbeat history on refresh", async () => {
    const { result } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.pulses).toHaveLength(1);
    });
    act(() => {
      result.current.refresh();
    });
    await waitFor(() => {
      expect(result.current.snapshot.pulses).toHaveLength(2);
    });
  });

  it("shows a later session nothing an earlier one read", async () => {
    const { result, client, wrapper, unmount } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.accounts).toMatchObject({ state: "ready" });
      expect(result.current.snapshot.checkpoints).toHaveProperty("files");
    });
    unmount();

    // Still unanswered, so anything on screen could only come from the cache.
    vi.stubGlobal("fetch", () => new Promise(() => {}));
    const next = renderHook(() => useNodeConsole("other"), { wrapper });
    const { smt, shards, anchors, accounts, checkpoints } = next.result.current.snapshot;
    for (const feed of [smt, shards, anchors, accounts]) expect(feed).toEqual({ state: "loading" });
    expect(checkpoints).toEqual({});
    expect(
      JSON.stringify(
        client
          .getQueryCache()
          .getAll()
          .map((q) => q.queryKey),
      ),
    ).not.toContain("other");
  });

  it("withdraws admin readings and shard names once the node refuses the key", async () => {
    const { result } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints).toHaveProperty("files");
    });
    for (const status of [401, 403]) {
      vi.stubGlobal("fetch", () =>
        Promise.resolve(new Response(JSON.stringify({ detail: "refused" }), { status })),
      );
      act(() => {
        result.current.refresh();
      });
      await waitFor(() => {
        const { smt, shards, anchors, accounts, federation, peers } = result.current.snapshot;
        for (const feed of [smt, shards, anchors, accounts, federation, peers]) {
          expect(feed).toMatchObject({ state: "missing", kind: "forbidden", status });
          expect(feed).not.toHaveProperty("data");
        }
      });
      expect(result.current.snapshot.checkpoints).toEqual({});
    }
  });
});
