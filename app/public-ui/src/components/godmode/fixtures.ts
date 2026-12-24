// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** Invented snapshots for the preview page and tests. Never shown by the live console. */
import type { AnchorReceipt, LatestCheckpoint, Pulse, ShardRecord } from "../../lib/api";
import {
  PULSE_INTERVAL_MS,
  PULSE_LIMIT,
  type ConsoleSnapshot,
  type Feed,
} from "../../lib/nodeConsole";

export type Scenario = "healthy" | "pending" | "slow" | "attention" | "offline";

const HOUR = 3_600_000;
const hex = (seed: string) => seed.repeat(64).slice(0, 64);

function pulses(now: number, uptimeSeconds: number): Pulse[] {
  return Array.from({ length: PULSE_LIMIT }, (_, i) => {
    const back = (PULSE_LIMIT - 1 - i) * PULSE_INTERVAL_MS;
    return {
      at: now - back,
      status: "up",
      latencyMs: 3 + ((i * 7) % 5) + (i % 23 === 11 ? 19 : 0),
      uptimeSeconds: uptimeSeconds - back / 1000,
      sbtsIssued: 4,
      note: "Server and database answered.",
    };
  });
}

const shard = (shard_id: string, label: string | null, active = true): ShardRecord => ({
  shard_id,
  label,
  active,
  owner_user_id: null,
  created_by: "sample",
  checkpoint_quorum_threshold_override: null,
  checkpoint_quorum_mode_override: null,
});

const checkpoint = (shardId: string, size: number, signedAt: number): LatestCheckpoint => ({
  checkpointId: `sample-${shardId}`,
  formatVersion: "3",
  shardId,
  size: size.toString(),
  signedAtUnix: Math.floor(signedAt / 1000).toString(),
  snapshotRoot: hex(`5a${size.toString(16)}`),
  priorRoot: hex("00"),
  blake3SmtRoot: hex("7b3"),
  pqSuite: "slh-dsa-sha2-256s",
  keyIdHex: hex("c4e1"),
  signatureHex: "",
  anchorHash: hex("a9"),
  witness: { witnessStatus: "off", counted: 0, threshold: null },
});

const receipt = (
  id: string,
  shardId: string,
  anchor_kind: string,
  target: string,
  submittedAt: number,
  phase?: "pending" | "verified",
): AnchorReceipt => ({
  id,
  anchor_kind,
  anchored_hash: hex(id),
  checkpoint_id: `sample-${shardId}`,
  target,
  submitted_at: new Date(submittedAt).toISOString(),
  verified_at: phase === "verified" ? new Date(submittedAt).toISOString() : null,
  metadata: phase ? { phase } : null,
  receipt_bytes: 900,
});

export function buildScenario(scenario: Scenario, now: number): ConsoleSnapshot {
  const ready = <T>(data: T): Feed<T> => ({ state: "ready", data, at: now });
  const absent = {
    state: "missing",
    kind: "absent",
    status: 501,
    reason: "HTTP 501: not_implemented",
  } as const;
  const key = (source: string) =>
    ready({
      suite: "slh-dsa-sha2-256s",
      windowBounds: "inclusive",
      selfReported: true,
      entries: [
        {
          keyIdHex: hex("c4e1"),
          publicKeyHex: hex("d2") + hex("d2"),
          source,
          validFrom: null,
          validUntil: null,
        },
      ],
    });
  const smt = (leaf_count: number, deep_nodes = 0) =>
    ready({
      node_count: 88_214,
      leaf_count,
      deep_nodes,
      max_depth: deep_nodes > 0 ? 91 : 72,
      nodes_bytes: 21_400_000,
      leaves_bytes: 1_900_000,
      total_bytes: 23_300_000,
      root_hex: hex("8f20c"),
    });
  const peer = (id: string, name: string, seenAt: number, errorAt?: number) => ({
    id,
    name,
    onion_address: `${hex(id).slice(0, 56)}.onion`,
    trust_status: "trusted",
    last_seen_at: new Date(seenAt).toISOString(),
    removed_at: null,
    last_pull_error_at: errorAt ? new Date(errorAt).toISOString() : null,
    last_pull_error_msg: errorAt ? "connection timed out" : null,
  });
  const federation = (pending: number, equivocations: number) =>
    ready({
      enabled: true,
      onion_address: null,
      trusted_peers: 2,
      total_checkpoints: 318,
      equivocation_events: equivocations,
      pending_witness_checkpoints: pending,
    });

  const healthy: ConsoleSnapshot = {
    pulses: pulses(now, 12 * 86_400 + 16_267),
    smt: smt(1_284),
    shards: ready([shard("files", "Default shard"), shard("county-records", "Public meetings")]),
    checkpoints: {
      files: ready(checkpoint("files", 1_030, now - 0.7 * HOUR)),
      "county-records": ready(checkpoint("county-records", 254, now - 5 * HOUR)),
    },
    anchors: ready([
      receipt("1a", "files", "ots", "https://calendar-one.example", now - 0.6 * HOUR, "verified"),
      receipt("2b", "files", "rfc3161", "https://tsa.example/tsr", now - 0.6 * HOUR),
      receipt(
        "3c",
        "county-records",
        "ots",
        "https://calendar-one.example",
        now - 5 * HOUR,
        "verified",
      ),
      receipt("4d", "county-records", "rekor", "https://rekor.example", now - 5 * HOUR),
    ]),
    authorities: key("pinned"),
    redaction: ready({ slhDsa: { keyIdHex: hex("91d") } }),
    accounts: ready({ accounts: 6, admins: 1 }),
    federation: federation(0, 0),
    peers: ready([peer("7", "north-relay", now - 60_000), peer("9", "archive-node", now - 90_000)]),
  };

  switch (scenario) {
    case "healthy":
      return healthy;
    case "pending":
      return {
        ...healthy,
        pulses: pulses(now, 2_220),
        smt: smt(3),
        shards: ready([shard("files", "Default shard")]),
        checkpoints: { files: ready(null) },
        anchors: ready([]),
        authorities: key("local"),
        accounts: ready({ accounts: 1, admins: 1 }),
        federation: absent,
        peers: absent,
      };
    case "slow":
      return {
        ...healthy,
        pulses: pulses(now, 150_018),
        smt: ready({
          node_count: 73,
          leaf_count: 1,
          deep_nodes: 0,
          max_depth: 72,
          nodes_bytes: 49_152,
          leaves_bytes: 16_384,
          total_bytes: 65_536,
          root_hex: hex("1ba6b5c4"),
        }),
        shards: ready([shard("files", "Default shard")]),
        checkpoints: { files: ready(checkpoint("files", 1, now - 50 * HOUR)) },
        anchors: ready([
          ...["one", "two", "three"].map((n, i) =>
            receipt(
              `${(i + 1).toString()}a`,
              "files",
              "ots",
              `https://calendar-${n}.example`,
              now - 28 * HOUR,
              "pending",
            ),
          ),
          receipt("4d", "files", "rfc3161", "https://tsa.example/tsr", now - 28 * HOUR),
        ]),
        federation: absent,
        peers: absent,
      };
    case "attention":
      return {
        ...healthy,
        pulses: pulses(now, 1_500).map((p, i) =>
          i > 30 && i < 36
            ? { ...p, status: "down", latencyMs: null, uptimeSeconds: null }
            : i < 31
              ? { ...p, uptimeSeconds: 900_000 + i * 10 }
              : p,
        ),
        smt: smt(1_291, 12),
        anchors: ready([
          receipt("1a", "files", "ots", "https://calendar-one.example", now - 31 * HOUR, "pending"),
        ]),
        redaction: ready({ slhDsa: null }),
        federation: federation(3, 1),
        peers: ready([
          peer("7", "north-relay", now - 60_000),
          peer("9", "archive-node", now - 9 * HOUR, now - 60_000),
        ]),
      };
    case "offline": {
      const lost = <T>(feed: Feed<T>): Feed<T> =>
        feed.state === "ready"
          ? { state: "stale", data: feed.data, at: now - 4 * 60_000, reason: "Failed to fetch" }
          : feed;
      return {
        pulses: healthy.pulses.map((p, i) =>
          i < PULSE_LIMIT - 24
            ? p
            : {
                ...p,
                status: "down",
                latencyMs: null,
                uptimeSeconds: null,
                sbtsIssued: null,
                note: "The server did not answer /health.",
              },
        ),
        smt: lost(healthy.smt),
        shards: lost(healthy.shards),
        checkpoints: Object.fromEntries(
          Object.entries(healthy.checkpoints).map(([id, f]) => [id, lost(f)]),
        ),
        anchors: lost(healthy.anchors),
        authorities: lost(healthy.authorities),
        redaction: lost(healthy.redaction),
        accounts: lost(healthy.accounts),
        federation: lost(healthy.federation),
        peers: lost(healthy.peers),
      };
    }
  }
}
