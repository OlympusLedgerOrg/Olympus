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

/** Delays one route until the returned function is called. */
function hold(path: string): () => void {
  const answer = globalThis.fetch;
  let release = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  vi.stubGlobal("fetch", async (url: string) => {
    if (url.includes(path)) await held;
    return answer(url);
  });
  return release;
}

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
  vi.useRealTimers();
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

    // A later failure must not bring back what the refusal withdrew.
    const failing = vi.fn(() => Promise.resolve(new Response("{}", { status: 500 })));
    vi.stubGlobal("fetch", failing);
    act(() => {
      result.current.refresh();
    });
    await waitFor(() => {
      expect(failing).toHaveBeenCalled();
      expect(result.current.snapshot.authorities).toMatchObject({ state: "stale" });
      expect(result.current.refreshing).toBe(false);
    });
    const { smt, shards, anchors, accounts, checkpoints } = result.current.snapshot;
    for (const feed of [smt, shards, anchors, accounts]) {
      expect(feed).toMatchObject({ state: "missing", kind: "forbidden" });
    }
    expect(checkpoints).toEqual({});
  });

  it("holds a manual refresh until the quota has had time to recover", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["Date", "setInterval", "clearInterval"] });
    const { result } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ state: "ready" });
      expect(result.current.refreshing).toBe(false);
    });
    expect(result.current.canRefresh).toBe(false);
    act(() => {
      vi.advanceTimersByTime(31_000);
    });
    await waitFor(() => {
      expect(result.current.canRefresh).toBe(true);
    });
  });

  it("starts the wait when a requested round ends, not when its first read does", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["Date", "setInterval", "clearInterval"] });
    const { result } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ state: "ready" });
      expect(result.current.refreshing).toBe(false);
    });
    const release = hold("/checkpoints/latest");
    const before = result.current.snapshot.smt;
    act(() => {
      result.current.refresh();
    });
    await waitFor(() => {
      expect(result.current.snapshot.smt).not.toEqual(before);
    });
    act(() => {
      vi.advanceTimersByTime(35_000);
    });
    release();
    await waitFor(() => {
      expect(result.current.refreshing).toBe(false);
    });
    expect(result.current.canRefresh).toBe(false);
  });

  it("counts the checkpoint of a shard found during the round as part of it", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["Date", "setInterval", "clearInterval"] });
    const { result, client } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ state: "ready" });
      expect(result.current.refreshing).toBe(false);
    });
    const answer = globalThis.fetch;
    vi.stubGlobal("fetch", (url: string) =>
      url.includes("/admin/shards")
        ? Promise.resolve(
            new Response(JSON.stringify([{ shard_id: "files" }, { shard_id: "new" }])),
          )
        : answer(url),
    );
    const releaseCheckpoint = hold("shard_id=new");
    const releaseShards = hold("/admin/shards");
    act(() => {
      result.current.refresh();
    });
    // The shard list answers last, when every other read has settled.
    await waitFor(() => {
      expect(client.isFetching()).toBe(1);
    });
    releaseShards();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.new).toEqual({ state: "loading" });
    });
    act(() => {
      vi.advanceTimersByTime(35_000);
    });
    expect(result.current.refreshing).toBe(true);
    releaseCheckpoint();
    await waitFor(() => {
      expect(result.current.refreshing).toBe(false);
    });
    expect(result.current.snapshot.checkpoints.new).toMatchObject({ state: "ready" });
    expect(result.current.canRefresh).toBe(false);
  });

  it("waits for the heartbeat it asked for, but not for a routine one", async () => {
    const { result, client } = setup();
    await waitFor(() => {
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ state: "ready" });
      expect(result.current.snapshot.pulses).toHaveLength(1);
      expect(result.current.refreshing).toBe(false);
    });
    const pulse = { queryKey: ["node-pulse"] };
    let release = hold("/health");
    act(() => {
      void client.refetchQueries(pulse);
    });
    expect(client.isFetching(pulse)).toBe(1);
    expect(result.current.refreshing).toBe(false);
    release();
    await waitFor(() => {
      expect(result.current.snapshot.pulses).toHaveLength(2);
    });

    release = hold("/health");
    act(() => {
      result.current.refresh();
    });
    await waitFor(() => {
      expect(client.isFetching()).toBe(1);
    });
    expect(client.isFetching(pulse)).toBe(1);
    expect(result.current.refreshing).toBe(true);
    release();
    await waitFor(() => {
      expect(result.current.refreshing).toBe(false);
    });
  });

  it("reports refreshing until the last checkpoint has answered", async () => {
    const { result } = setup();
    await waitFor(() => {
      expect(result.current.refreshing).toBe(false);
      expect(result.current.snapshot.checkpoints.files).toMatchObject({ state: "ready" });
    });
    const release = hold("/checkpoints/latest");
    const before = result.current.snapshot.smt;
    act(() => {
      result.current.refresh();
    });
    await waitFor(() => {
      expect(result.current.snapshot.smt).not.toEqual(before);
    });
    expect(result.current.refreshing).toBe(true);
    release();
    await waitFor(() => {
      expect(result.current.refreshing).toBe(false);
    });
  });
});
