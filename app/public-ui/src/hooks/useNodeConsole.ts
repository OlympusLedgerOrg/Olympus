// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Polls the node for the operator console.
 *
 * Budget: the server allows 60 credentialed requests a minute, shared with the
 * rest of the app. The heartbeat carries no credential and is free; everything
 * else refreshes once a minute, with at most `MAX_SHARDS` checkpoint reads,
 * and a manual refresh waits `REFRESH_GAP_MS` after the last one.
 */
import { useEffect, useState } from "react";
import { useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getAccountCounts,
  getActivePeers,
  getAnchorReceipts,
  getCheckpointAuthorities,
  getFederationStatus,
  getLatestCheckpoint,
  getRedactionIssuer,
  getShards,
  getSmtStats,
  probeNode,
  type ApiError,
  type Pulse,
} from "../lib/api";
import {
  MAX_SHARDS,
  PULSE_INTERVAL_MS,
  PULSE_LIMIT,
  isRefusal,
  toFeed,
  type ConsoleSnapshot,
  type Feed,
} from "../lib/nodeConsole";

const REFRESH_MS = 60_000;
const REFRESH_GAP_MS = 30_000;
const ROOT = "node-console";
const PULSE_KEY = ["node-pulse"];

/** Loopback works with no internet, so never let React Query pause for it. */
const polled = {
  refetchInterval: REFRESH_MS,
  staleTime: REFRESH_MS / 2,
  networkMode: "always",
  refetchOnWindowFocus: false,
  retry: false,
  // Drop readings on leaving the page: the next visitor may be another session.
  gcTime: 0,
} as const;

/** Returns a refusal as the result, so it replaces the reading it withdraws. */
const read =
  <T>(source: () => Promise<T>) =>
  (): Promise<T | ApiError> =>
    source().catch((e: unknown) => {
      if (isRefusal(e)) return e;
      throw e;
    });

function useNow(stepMs: number): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), stepMs);
    return () => clearInterval(id);
  }, [stepMs]);
  return now;
}

export interface NodeConsole {
  snapshot: ConsoleSnapshot;
  now: number;
  refreshing: boolean;
  /** False while reading and for a while after: other admin actions share the quota. */
  canRefresh: boolean;
  refresh: () => void;
}

/**
 * `apiKey` is the signed-in session key; the server decides what it may read.
 * Remount to change it: readings belong to one mount, so no session sees
 * another's, and the key itself never enters the query cache.
 */
export function useNodeConsole(apiKey: string): NodeConsole {
  const client = useQueryClient();
  const tick = useNow(1_000);
  const [visit] = useState(() => crypto.randomUUID());
  // The refresh the operator asked for, heartbeat included.
  const [asked, setAsked] = useState<"idle" | "reading" | "settling">("idle");
  const [askedEnd, setAskedEnd] = useState(0);

  const pulse = useQuery({
    queryKey: PULSE_KEY,
    // The cache entry is the history, so it survives leaving the page.
    queryFn: async () => {
      const next = await probeNode();
      return [...(client.getQueryData<Pulse[]>(PULSE_KEY) ?? []), next].slice(-PULSE_LIMIT);
    },
    refetchInterval: PULSE_INTERVAL_MS,
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: false,
    networkMode: "always",
    staleTime: 0,
    gcTime: Infinity,
  });

  const smt = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "smt"],
    queryFn: read(() => getSmtStats(apiKey)),
  });
  const shards = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "shards"],
    queryFn: read(() => getShards(apiKey)),
  });
  const anchors = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "anchors"],
    queryFn: read(() => getAnchorReceipts(apiKey)),
  });
  const accounts = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "accounts"],
    queryFn: read(() => getAccountCounts(apiKey)),
  });
  const authorities = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "authorities"],
    queryFn: getCheckpointAuthorities,
  });
  const redaction = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "redaction"],
    queryFn: getRedactionIssuer,
  });
  const federation = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "federation"],
    queryFn: read(() => getFederationStatus(apiKey)),
  });
  // A reading can land between clock ticks; never let it look like the future.
  const now = Math.max(tick, pulse.data?.at(-1)?.at ?? 0);
  const feed = <T>(q: {
    data: T | ApiError | undefined;
    error: unknown;
    dataUpdatedAt: number;
  }): Feed<T> => toFeed(q, now, REFRESH_MS);

  const federationFeed = feed(federation);
  const peers = useQuery({
    ...polled,
    queryKey: [ROOT, visit, "peers"],
    queryFn: read(() => getActivePeers(apiKey)),
    // Both routes ship together, so ask only once the first has answered.
    enabled: federationFeed.state === "ready",
  });

  // From the feed, not the query: a refused read must withdraw shard names too.
  const shardFeed = feed(shards);
  const shardIds = ("data" in shardFeed ? shardFeed.data : [])
    .slice(0, MAX_SHARDS)
    .map((s) => s.shard_id);
  const checkpoints = useQueries({
    queries: shardIds.map((id) => ({
      ...polled,
      queryKey: [ROOT, visit, "checkpoint", id],
      queryFn: () => getLatestCheckpoint(id),
    })),
  });

  const round = [
    smt,
    shards,
    anchors,
    accounts,
    authorities,
    redaction,
    federation,
    peers,
    ...checkpoints,
  ];
  // A routine heartbeat is left out: it would flash the button every few seconds.
  const reading = round.some((q) => q.isFetching);
  const refreshing = asked !== "idle" || reading;
  // A round can start further reads, such as the checkpoint of a shard it just
  // found, so it ends only when nothing is being read.
  if (asked === "settling" && !reading) {
    setAsked("idle");
    setAskedEnd(Math.max(now, ...round.flatMap((q) => [q.dataUpdatedAt, q.errorUpdatedAt])));
  }
  // A scheduled round is dated by one source. The sources' timers drift apart, so
  // dating it by whichever read last could leave no gap to refresh in.
  const lastRound = Math.max(askedEnd, smt.dataUpdatedAt, smt.errorUpdatedAt);

  return {
    snapshot: {
      pulses: pulse.data ?? [],
      smt: feed(smt),
      shards: shardFeed,
      checkpoints: Object.fromEntries(shardIds.map((id, i) => [id, feed(checkpoints[i])])),
      anchors: feed(anchors),
      authorities: feed(authorities),
      redaction: feed(redaction),
      accounts: feed(accounts),
      federation: federationFeed,
      // With no federation answer there was no peer request: same reason.
      peers: federationFeed.state === "missing" ? federationFeed : feed(peers),
    },
    now,
    refreshing,
    canRefresh: !refreshing && now - lastRound >= REFRESH_GAP_MS,
    refresh: () => {
      setAsked("reading");
      // Each settles once its reads have, whether they succeeded or not.
      void Promise.all([
        client.invalidateQueries({ queryKey: [ROOT] }),
        client.invalidateQueries({ queryKey: PULSE_KEY }),
      ]).then(() => {
        setAsked("settling");
      });
    },
  };
}
