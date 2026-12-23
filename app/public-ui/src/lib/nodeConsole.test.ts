// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  ApiError,
  TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
  type AnchorReceipt,
  type LatestCheckpoint,
  type Pulse,
} from "./api";
import {
  PULSE_STALE_MS,
  currentReceipts,
  deriveAttention,
  deriveCoverage,
  deriveOverall,
  deriveUptime,
  parseUtc,
  peerFailing,
  receiptStage,
  restartsSeen,
  toFeed,
  type ConsoleSnapshot,
  type Feed,
} from "./nodeConsole";

const NOW = Date.UTC(2026, 11, 19, 20, 0, 0);
const DAY = 86_400_000;
const ready = <T>(data: T): Feed<T> => ({ state: "ready", data, at: NOW });
const missing = (status: number, kind: "absent" | "failed" | "forbidden" = "failed") =>
  ({ state: "missing", kind, status, reason: `HTTP ${status.toString()}: x` }) as const;

const pulse = (over: Partial<Pulse> = {}): Pulse => ({
  at: NOW,
  status: "up",
  latencyMs: 4,
  uptimeSeconds: 3600,
  sbtsIssued: 0,
  note: "",
  ...over,
});
const checkpoint = (size: string) => ({ size }) as LatestCheckpoint;
const receipt = (over: Partial<AnchorReceipt> = {}): AnchorReceipt => ({
  id: "r",
  anchor_kind: "ots",
  anchored_hash: "aa",
  checkpoint_id: "c",
  target: "https://calendar.example",
  submitted_at: new Date(NOW - 1000).toISOString(),
  verified_at: null,
  metadata: { phase: "pending" },
  receipt_bytes: 1,
  ...over,
});
const shard = (shard_id: string) => ({
  shard_id,
  owner_user_id: null,
  label: null,
  created_by: "migration",
  active: true,
  checkpoint_quorum_threshold_override: null,
  checkpoint_quorum_mode_override: null,
});
const smt = (leaf_count: number, deep_nodes = 0) => ({
  node_count: 1,
  leaf_count,
  deep_nodes,
  max_depth: 1,
  nodes_bytes: 1,
  leaves_bytes: 1,
  total_bytes: 2,
  root_hex: "ab",
});
const authorities = (source: string) =>
  ready({
    suite: "slh-dsa-sha2-256s",
    windowBounds: "inclusive",
    selfReported: true,
    entries: [{ keyIdHex: "aa", publicKeyHex: "bb", source, validFrom: null, validUntil: null }],
  });
const trustListStale = {
  ...missing(503),
  code: TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
} as const;
const peer = {
  id: "p",
  name: "relay",
  onion_address: "x.onion",
  trust_status: "trusted",
  last_seen_at: "2026-12-19T10:00:00",
  removed_at: null,
  last_pull_error_at: "2026-12-19T11:00:00",
  last_pull_error_msg: "timeout",
};

function snapshot(over: Partial<ConsoleSnapshot> = {}): ConsoleSnapshot {
  return {
    pulses: [pulse()],
    smt: ready(smt(5)),
    shards: ready([shard("files")]),
    checkpoints: { files: ready(checkpoint("5")) },
    anchors: ready([]),
    authorities: authorities("pinned"),
    redaction: ready({ slhDsa: { keyIdHex: "cc" } }),
    accounts: ready({ accounts: 1, admins: 1 }),
    federation: missing(501, "absent"),
    peers: missing(501, "absent"),
    ...over,
  };
}
const ids = (over: Partial<ConsoleSnapshot>) =>
  deriveAttention(snapshot(over), NOW).map((a) => a.id);

describe("toFeed", () => {
  const q = { data: 7, error: null as unknown, dataUpdatedAt: NOW };

  it("keeps loading, current, and old readings apart", () => {
    expect(toFeed({ ...q, data: undefined }, NOW, 1000).state).toBe("loading");
    expect(toFeed(q, NOW + 3000, 1000).state).toBe("ready");
    expect(toFeed(q, NOW + 3001, 1000).state).toBe("stale");
  });

  it("carries the server's error code, with or without an old reading", () => {
    const error = Object.assign(new ApiError(503, "x"), {
      code: TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
    });
    for (const data of [7, undefined]) {
      expect(toFeed({ ...q, data, error }, NOW, 1000)).toMatchObject({
        code: TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
      });
    }
  });

  it("keeps old data as stale after a failed refresh, but withdraws it on refusal", () => {
    expect(toFeed({ ...q, error: new ApiError(500, "x") }, NOW, 1000)).toMatchObject({
      state: "stale",
      data: 7,
    });
    for (const status of [401, 403]) {
      const feed = toFeed({ ...q, error: new ApiError(status, "x") }, NOW, 1000);
      expect(feed).toMatchObject({ state: "missing", kind: "forbidden" });
      expect(feed).not.toHaveProperty("data");
    }
  });

  it("keeps a stored refusal in force through a later failure", () => {
    const data = new ApiError(403, "refused");
    for (const error of [null, new ApiError(500, "x"), new TypeError("fetch failed")]) {
      const feed = toFeed<number>({ ...q, data, error }, NOW, 1000);
      expect(feed).toMatchObject({ state: "missing", kind: "forbidden", status: 403 });
    }
  });

  it("names why a source has no reading", () => {
    const kind = (error: unknown) => {
      const feed = toFeed({ data: undefined, error, dataUpdatedAt: 0 }, NOW, 1000);
      return feed.state === "missing" ? feed.kind : feed.state;
    };
    expect(kind(new ApiError(501, "not_implemented"))).toBe("absent");
    expect(kind(new ApiError(429, "x"))).toBe("limited");
    expect(kind(new TypeError("fetch failed"))).toBe("failed");
  });
});

describe("uptime", () => {
  const down = pulse({ at: NOW + 10_000, status: "down", uptimeSeconds: null });

  it("counts on from the last probe and stops when the node stops answering", () => {
    expect(deriveUptime([], NOW)).toEqual({ state: "unknown" });
    expect(deriveUptime([pulse()], NOW + 5000)).toMatchObject({ state: "live", seconds: 3605 });
    expect(deriveUptime([pulse(), down], NOW + 10_000)).toMatchObject({
      state: "lost",
      lastSeenAt: NOW,
    });
    expect(deriveUptime([pulse()], NOW + PULSE_STALE_MS + 1).state).toBe("lost");
  });

  it("sees a restart across an outage, and none in a cached repeat", () => {
    const back = pulse({ at: NOW + 20_000, uptimeSeconds: 3 });
    expect(restartsSeen([pulse(), down, back])).toEqual([NOW + 20_000]);
    expect(restartsSeen([pulse(), pulse()])).toEqual([]);
  });
});

describe("coverage", () => {
  const shards = ready([shard("a"), shard("b")]);
  const a = ready(checkpoint("3"));

  it("compares records with checkpoint sizes across every shard", () => {
    expect(deriveCoverage(snapshot({ shards, checkpoints: { a, b: ready(null) } }))).toEqual({
      records: 5,
      covered: 3,
      waiting: 2,
    });
  });

  it("claims nothing when any shard is unread or stale", () => {
    expect(deriveCoverage(snapshot({ shards, checkpoints: { a } }))).toBeNull();
    const b: Feed<LatestCheckpoint> = { state: "stale", data: checkpoint("2"), at: 0, reason: "" };
    expect(deriveCoverage(snapshot({ shards, checkpoints: { a, b } }))).toBeNull();
  });
});

describe("receipts", () => {
  it("calls only a header-checked receipt verified", () => {
    expect(receiptStage(receipt())).toBe("pending");
    expect(receiptStage(receipt({ metadata: { phase: "upgraded" } }))).toBe("attested");
    expect(receiptStage(receipt({ verified_at: "2026-12-19T00:00:00Z" }))).toBe("verified");
    expect(receiptStage(receipt({ anchor_kind: "rekor", metadata: null }))).toBe("stored");
  });

  it("lets an upgraded row replace its retained pending row", () => {
    const upgraded = receipt({ id: "new", metadata: { phase: "upgraded" } });
    const other = receipt({ id: "other", target: "https://second.example" });
    expect(currentReceipts([upgraded, receipt(), other]).map((r) => r.id)).toEqual([
      "new",
      "other",
    ]);
  });
});

describe("peers", () => {
  it("reads offset-less server times as UTC", () => {
    expect(parseUtc("2026-12-19T20:00:00")).toBe(NOW);
    expect(parseUtc("2026-12-19T20:00:00Z")).toBe(NOW);
    expect(parseUtc("2026-12-19T21:00:00+01:00")).toBe(NOW);
  });

  it("fails only while the last error is newer than the last success", () => {
    expect(peerFailing(peer)).toBe(true);
    expect(peerFailing({ ...peer, last_seen_at: "2026-12-19T12:00:00" })).toBe(false);
    expect(peerFailing({ ...peer, last_seen_at: null })).toBe(true);
    expect(peerFailing({ ...peer, last_pull_error_at: null })).toBe(false);
  });
});

describe("attention", () => {
  it("is empty and nominal for a healthy node without the federation feature", () => {
    expect(ids({})).toEqual([]);
    expect(deriveOverall(snapshot(), NOW)).toBe("nominal");
  });

  it("raises each condition it claims to watch", () => {
    const old = new Date(NOW - 2 * DAY).toISOString();
    const cases: [string, Partial<ConsoleSnapshot>][] = [
      ["node-down", { pulses: [pulse({ status: "down", uptimeSeconds: null })] }],
      ["node-degraded", { pulses: [pulse({ status: "degraded", uptimeSeconds: null })] }],
      ["restart", { pulses: [pulse(), pulse({ uptimeSeconds: 1 })] }],
      ["no-checkpoint-key", { authorities: missing(503) }],
      ["trust-list-stale", { authorities: trustListStale }],
      ["unread", { authorities: missing(500) }],
      ["unread", { smt: missing(501, "absent") }],
      ["not-admin", { smt: missing(401, "forbidden"), accounts: missing(403, "forbidden") }],
      ["unpinned-key", { authorities: authorities("local") }],
      ["no-redaction-key", { redaction: ready({ slhDsa: null }) }],
      ["uncovered", { smt: ready(smt(7)) }],
      ["deep-nodes", { smt: ready(smt(5, 2)) }],
      ["ots-slow", { anchors: ready([receipt({ submitted_at: old })]) }],
      ["peers-failing", { peers: ready([peer]) }],
    ];
    for (const [id, over] of cases) expect(ids(over), id).toEqual([id]);
  });

  it("expects no pin for a key the trust list authorizes", () => {
    expect(ids({ authorities: authorities("trust_list") })).toEqual([]);
  });

  it("says what to do about every critical finding and warning", () => {
    const old = new Date(NOW - 2 * DAY).toISOString();
    const federation = ready({
      enabled: true,
      onion_address: null,
      trusted_peers: 1,
      total_checkpoints: 1,
      equivocation_events: 1,
      pending_witness_checkpoints: 2,
    });
    const overs: Partial<ConsoleSnapshot>[] = [
      { pulses: [pulse({ status: "down", uptimeSeconds: null })] },
      { pulses: [pulse({ status: "degraded", uptimeSeconds: null })] },
      { pulses: [pulse({ at: NOW - PULSE_STALE_MS - 1 })] },
      { federation, peers: ready([peer]) },
      { authorities: missing(503), redaction: ready({ slhDsa: null }) },
      { authorities: trustListStale },
      { authorities: authorities("local"), smt: ready(smt(5, 2)) },
      { anchors: ready([receipt({ submitted_at: old })]), accounts: missing(500) },
      { smt: missing(401, "forbidden") },
    ];
    const findings = overs.flatMap((over) => deriveAttention(snapshot(over), NOW));
    const serious = findings.filter((a) => a.severity !== "info");
    expect(new Set(serious.map((a) => a.id))).toEqual(
      new Set([
        "node-down",
        "node-degraded",
        "pulse-stale",
        "equivocation",
        "pending-witness",
        "peers-failing",
        "no-checkpoint-key",
        "trust-list-stale",
        "no-redaction-key",
        "unpinned-key",
        "deep-nodes",
        "ots-slow",
        "unread",
        "not-admin",
      ]),
    );
    for (const a of serious) expect(a.action, a.id).toMatch(/\w/);
  });

  it("puts equivocation first", () => {
    const federation = ready({
      enabled: true,
      onion_address: null,
      trusted_peers: 1,
      total_checkpoints: 1,
      equivocation_events: 1,
      pending_witness_checkpoints: 2,
    });
    expect(ids({ federation, smt: ready(smt(7)) })).toEqual([
      "equivocation",
      "pending-witness",
      "uncovered",
    ]);
    expect(deriveOverall(snapshot({ federation }), NOW)).toBe("critical");
  });

  it("never reports nominal on missing, old, or unfinished readings", () => {
    expect(deriveOverall(snapshot({ pulses: [] }), NOW)).toBe("unknown");
    expect(deriveOverall(snapshot(), NOW + PULSE_STALE_MS + 1)).toBe("unknown");
    expect(deriveOverall(snapshot({ shards: { state: "loading" } }), NOW)).toBe("unknown");
    expect(deriveOverall(snapshot({ smt: missing(500) }), NOW)).toBe("attention");
  });
});
