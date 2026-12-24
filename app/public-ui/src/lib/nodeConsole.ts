// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Pure derivations behind the operator console.
 *
 * The rule throughout: an observation that is missing or old is reported as
 * missing or old. It never reads as zero, and never as healthy.
 */
import {
  ApiError,
  type AccountCounts,
  type AnchorReceipt,
  TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
  type CheckpointAuthoritiesResponse,
  type FederationStatus,
  type LatestCheckpoint,
  type PeerNode,
  type Pulse,
  type RedactionIssuer,
  type ShardRecord,
  type SmtStats,
} from "./api";

export type Missing = "forbidden" | "absent" | "limited" | "failed";

/** What is known about one source right now. */
export type Feed<T> =
  | { state: "loading" }
  | { state: "ready"; data: T; at: number }
  | { state: "stale"; data: T; at: number; reason: string; code?: string }
  | { state: "missing"; kind: Missing; status: number | null; reason: string; code?: string };

export interface ConsoleSnapshot {
  pulses: Pulse[];
  smt: Feed<SmtStats>;
  shards: Feed<ShardRecord[]>;
  /** Newest checkpoint per inspected shard; `null` data = none signed yet. */
  checkpoints: Record<string, Feed<LatestCheckpoint | null>>;
  anchors: Feed<AnchorReceipt[]>;
  authorities: Feed<CheckpointAuthoritiesResponse>;
  redaction: Feed<RedactionIssuer>;
  accounts: Feed<AccountCounts>;
  federation: Feed<FederationStatus>;
  peers: Feed<PeerNode[]>;
}

/** Checkpoints are read for this many shards, to stay inside the request limit. */
export const MAX_SHARDS = 12;
export const PULSE_INTERVAL_MS = 10_000;
/** Probes kept: about 15 minutes while the app runs without a break. */
export const PULSE_LIMIT = 90;
/** A heartbeat older than this no longer describes the node. */
export const PULSE_STALE_MS = 3 * PULSE_INTERVAL_MS;
/** An OpenTimestamps receipt still pending after this raises a warning. */
export const OTS_SLOW_MS = 24 * 3_600_000;

export const isRefusal = (e: unknown): e is ApiError =>
  e instanceof ApiError && (e.status === 401 || e.status === 403);

/**
 * `data` may itself be a refusal: the poller stores one in place of the reading
 * it withdraws, so a later failure cannot bring that reading back.
 */
export function toFeed<T>(
  query: { data: T | ApiError | undefined; error: unknown; dataUpdatedAt: number },
  now: number,
  intervalMs: number,
): Feed<T> {
  const { data, error, dataUpdatedAt: at } = query;
  const refusal = [error, data].find(isRefusal);
  if (refusal) {
    return { state: "missing", kind: "forbidden", status: refusal.status, reason: refusal.message };
  }
  const reading = data as T | undefined;
  if (error) {
    const status = error instanceof ApiError ? error.status : null;
    const reason = error instanceof Error ? error.message : String(error);
    // The server's machine-readable reason, when it sent one.
    const code = error instanceof ApiError ? error.code : undefined;
    // The server's fallback for a route this build does not contain.
    if (status === 501) return { state: "missing", kind: "absent", status, reason, code };
    if (reading !== undefined) return { state: "stale", data: reading, at, reason, code };
    return { state: "missing", kind: status === 429 ? "limited" : "failed", status, reason, code };
  }
  if (reading === undefined) return { state: "loading" };
  if (now - at > 3 * intervalMs) {
    return { state: "stale", data: reading, at, reason: "No refresh has completed since then." };
  }
  return { state: "ready", data: reading, at };
}

/** The value only when it is current. */
export const current = <T>(feed: Feed<T> | undefined): T | undefined =>
  feed?.state === "ready" ? feed.data : undefined;

/** Server timestamps are UTC; some carry no offset, which `Date` would read as local. */
export function parseUtc(iso: string): number {
  return Date.parse(/(Z|[+-]\d{2}:\d{2})$/.test(iso) ? iso : `${iso}Z`);
}

// ── Heartbeat ────────────────────────────────────────────────────────────────

export type Uptime =
  | { state: "unknown" }
  | { state: "live"; seconds: number; startedAt: number }
  /** `startedAt` is from the last probe that reported it, not from now. */
  | { state: "lost"; startedAt: number; lastSeenAt: number };

const reported = (p: Pulse): p is Pulse & { uptimeSeconds: number } => p.uptimeSeconds !== null;

export function deriveUptime(pulses: Pulse[], now: number): Uptime {
  const last = pulses.findLast(reported);
  if (!last) return { state: "unknown" };
  const startedAt = last.at - last.uptimeSeconds * 1000;
  if (last !== pulses.at(-1) || now - last.at > PULSE_STALE_MS) {
    return { state: "lost", startedAt, lastSeenAt: last.at };
  }
  return { state: "live", seconds: Math.max(0, Math.floor((now - startedAt) / 1000)), startedAt };
}

/** Times of the probes that first saw a new server process (uptime went backwards). */
export function restartsSeen(pulses: Pulse[]): number[] {
  const known = pulses.filter(reported);
  return known
    .filter((p, i) => i > 0 && p.uptimeSeconds < known[i - 1].uptimeSeconds)
    .map((p) => p.at);
}

// ── Ledger coverage ──────────────────────────────────────────────────────────

/**
 * Records under a signed checkpoint. Ingest writes one SMT leaf per record and
 * a checkpoint's size is its shard's record count, so the two are comparable,
 * but only when every registered shard was read; otherwise `null`. The two come
 * from separate requests while ingest goes on, so this is an estimate: a newer
 * checkpoint on one shard can hide an uncovered record on another.
 */
export function deriveCoverage(
  s: Pick<ConsoleSnapshot, "smt" | "shards" | "checkpoints">,
): { records: number; covered: number; waiting: number } | null {
  const smt = current(s.smt);
  const shards = current(s.shards);
  if (!smt || !shards) return null;
  let covered = 0;
  for (const { shard_id } of shards) {
    const checkpoint = current(s.checkpoints[shard_id]);
    if (checkpoint === undefined) return null;
    covered += checkpoint ? Number(checkpoint.size) : 0;
  }
  return { records: smt.leaf_count, covered, waiting: Math.max(0, smt.leaf_count - covered) };
}

export type ReceiptStage = "pending" | "attested" | "verified" | "stored";

/** Only an OpenTimestamps receipt checked against a pinned header is `verified`. */
export function receiptStage(r: AnchorReceipt): ReceiptStage {
  if (r.verified_at) return "verified";
  if (r.anchor_kind !== "ots") return "stored";
  return r.metadata?.phase === "upgraded" ? "attested" : "pending";
}

/**
 * The newest receipt per submission. Receipts are append-only: an upgraded
 * OpenTimestamps proof is a new row beside the pending one, so counting raw
 * rows would report finished proofs as still pending. Input is newest first.
 */
export function currentReceipts(rows: AnchorReceipt[]): AnchorReceipt[] {
  const seen = new Set<string>();
  return rows.filter((r) => {
    const id = [r.anchor_kind, r.anchored_hash, r.target].join("\n");
    return seen.size !== seen.add(id).size;
  });
}

/** The peer's last pull failed more recently than it succeeded. */
export function peerFailing(p: PeerNode): boolean {
  if (!p.last_pull_error_at) return false;
  return !p.last_seen_at || parseUtc(p.last_pull_error_at) > parseUtc(p.last_seen_at);
}

// ── Attention ────────────────────────────────────────────────────────────────

export type Severity = "critical" | "warning" | "info";
export interface Attention {
  id: string;
  severity: Severity;
  title: string;
  /** What it means: why it matters. */
  detail: string;
  /** What the operator can do about it, when there is something to do. */
  action?: string;
}

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** Everything an operator should look at, most severe first. */
export function deriveAttention(s: ConsoleSnapshot, now: number): Attention[] {
  const out: Attention[] = [];
  const add = (severity: Severity, id: string, title: string, detail: string, action?: string) =>
    out.push({ severity, id, title, detail, ...(action === undefined ? {} : { action }) });

  const pulse = s.pulses.at(-1);
  if (pulse && now - pulse.at > PULSE_STALE_MS) {
    add(
      "warning",
      "pulse-stale",
      "Heartbeat stopped",
      "No recent probe, so node status is unknown.",
      "Keep this page open or reload it. If it stays stopped, check that the Olympus app is running.",
    );
  } else if (pulse?.status === "down") {
    add(
      "critical",
      "node-down",
      "Node is not answering",
      `${pulse.note} Nothing can be ingested or verified until it answers.`,
      "Check that the Olympus app is running, then read its log for the cause.",
    );
  } else if (pulse?.status === "degraded") {
    add(
      "critical",
      "node-degraded",
      "Database is not answering",
      `${pulse.note} Reads and ingest that need the database fail until it is back.`,
      "Read the server log for the embedded database error, then restart the app if it does not recover.",
    );
  }
  if (restartsSeen(s.pulses).length > 0) {
    add("info", "restart", "Server restarted", "Its uptime went backwards while this was open.");
  }

  const federation = current(s.federation);
  if (federation && federation.equivocation_events > 0) {
    add(
      "critical",
      "equivocation",
      `Conflicting checkpoints: ${plural(federation.equivocation_events, "equivocation event")} recorded`,
      "A signer published two checkpoints that cannot both be true, so its ledger history can no longer be taken on its word.",
      "Do not rely on that signer's checkpoints. Review the recorded evidence and contact its operator before trusting it again.",
    );
  }
  if (federation && federation.pending_witness_checkpoints > 0) {
    add(
      "warning",
      "pending-witness",
      `${plural(federation.pending_witness_checkpoints, "peer checkpoint")} waiting for witnesses`,
      "Held in quarantine until enough listed witnesses approve. They are not trusted until then.",
      "Usually clears on its own. If it persists, check that the listed witnesses are online.",
    );
  }
  const failing = current(s.peers)?.filter(peerFailing) ?? [];
  if (failing.length > 0) {
    add(
      "warning",
      "peers-failing",
      `${plural(failing.length, "peer")} failing to sync`,
      `${failing.map((p) => p.name ?? p.onion_address).join(", ")}. Their newest checkpoints are not reaching this node.`,
      "Check that each peer is online and reachable over Tor.",
    );
  }

  if (trustListGrantsNoKey(s.authorities)) {
    add(
      "critical",
      "trust-list-stale",
      "Checkpoint trust list is stale",
      "This node's trust list is stale or grants no checkpoint key, so it can verify no checkpoint, even with its signing key loaded.",
      "Accept a current trust-list snapshot that lists this node's checkpoint key. Loading or pinning a key does not fix this.",
    );
  } else if (hasNoCheckpointKey(s)) {
    add(
      "critical",
      "no-checkpoint-key",
      "No checkpoint key",
      "Records still ingest, but this node cannot sign or verify checkpoints.",
      "Set OLYMPUS_CHECKPOINT_PQ_KEY_FILE and restart the node.",
    );
  } else if (current(s.authorities)?.entries.some((e) => e.source === "local")) {
    add(
      "warning",
      "unpinned-key",
      "Checkpoint key is not pinned",
      "Nobody else can check this node's checkpoints against a key they trust.",
      "Add it to OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS and publish it out of band.",
    );
  }
  if (current(s.redaction)?.slhDsa === null) {
    add(
      "warning",
      "no-redaction-key",
      "No redaction key",
      "This node refuses to issue redactions.",
      "Set OLYMPUS_REDACTION_PQ_KEY_FILE and restart the node.",
    );
  }

  const coverage = deriveCoverage(s);
  if (coverage && coverage.waiting > 0) {
    add(
      "info",
      "uncovered",
      `About ${plural(coverage.waiting, "record")} waiting for a checkpoint`,
      "Normal between ticks. If it persists past the anchor interval, check the server log for a deferred shard.",
    );
  }
  const smt = current(s.smt);
  if (smt && smt.deep_nodes > 0) {
    add(
      "warning",
      "deep-nodes",
      `${plural(smt.deep_nodes, "deep tree node")} stored`,
      "Expected to be zero. Record keys may be colliding (ADR-0022).",
      "Look for recent ingests whose record keys are not hashes.",
    );
  }
  const slow = currentReceipts(current(s.anchors) ?? []).filter(
    (r) => receiptStage(r) === "pending" && now - parseUtc(r.submitted_at) > OTS_SLOW_MS,
  );
  if (slow.length > 0) {
    add(
      "warning",
      "ots-slow",
      `${plural(slow.length, "Bitcoin timestamp")} pending for over a day`,
      "Calendars usually confirm within hours.",
      "Check that this node can reach its OpenTimestamps calendars.",
    );
  }

  if (sources(s).some(([, f]) => f.state === "missing" && f.kind === "forbidden")) {
    add(
      "warning",
      "not-admin",
      "This session is not an admin session",
      "Admin-only readings on this page are refused.",
      "Sign in with an admin account.",
    );
  }
  const unread = unreadSources(s);
  if (unread.length > 0) {
    add(
      "warning",
      "unread",
      "Some sources could not be read",
      `${unread.join(", ")}. What they show is old or missing.`,
      "Refresh. If it keeps failing, check the server log.",
    );
  }
  const rank: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

/**
 * The route's 503 when the node's trust list decides checkpoint trust and
 * grants no key (ADR-0041 step 6): usually a stale Active snapshot. Old
 * entries no longer describe what the node accepts, so a stale reading
 * carrying this code counts too.
 */
export const trustListGrantsNoKey = (a: Feed<CheckpointAuthoritiesResponse>): boolean =>
  (a.state === "missing" || a.state === "stale") && a.code === TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY;

/** The route's other 503: no checkpoint key is pinned or loaded on this node. */
const hasNoCheckpointKey = ({ authorities: a }: ConsoleSnapshot) =>
  a.state === "missing" && a.status === 503 && !trustListGrantsNoKey(a);

/** Federation is a build feature. Every other route ships in every build. */
const OPTIONAL = ["federation", "peers"];

/** Failed or old readings. Refusals, and features this build lacks, are reported elsewhere. */
function unreadSources(s: ConsoleSnapshot): string[] {
  return sources(s)
    .filter(
      ([name]) =>
        name !== "checkpoint keys" ||
        !(hasNoCheckpointKey(s) || trustListGrantsNoKey(s.authorities)),
    )
    .filter(
      ([name, f]) =>
        f.state === "stale" ||
        (f.state === "missing" &&
          f.kind !== "forbidden" &&
          !(f.kind === "absent" && OPTIONAL.includes(name))),
    )
    .map(([name]) => name);
}

function sources(s: ConsoleSnapshot): [string, Feed<unknown>][] {
  return [
    ["state tree", s.smt],
    ["shards", s.shards],
    ["timestamps", s.anchors],
    ["checkpoint keys", s.authorities],
    ["redaction key", s.redaction],
    ["accounts", s.accounts],
    ["federation", s.federation],
    ["peers", s.peers],
    ...Object.entries(s.checkpoints).map(([id, feed]): [string, Feed<unknown>] => [
      `checkpoint for ${id}`,
      feed,
    ]),
  ];
}

export type Overall = "critical" | "attention" | "nominal" | "unknown";

/** `nominal` needs a fresh good heartbeat and every source read, not just no alarms. */
export function deriveOverall(s: ConsoleSnapshot, now: number): Overall {
  const items = deriveAttention(s, now);
  if (items.some((a) => a.severity === "critical")) return "critical";
  const pulse = s.pulses.at(-1);
  if (!pulse || now - pulse.at > PULSE_STALE_MS) return "unknown";
  if (items.some((a) => a.severity === "warning")) return "attention";
  return sources(s).some(([, f]) => f.state === "loading") ? "unknown" : "nominal";
}
