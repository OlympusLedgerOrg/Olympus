// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Read-only node observations for the operator console.
 *
 * Every call here is a GET on a route of the embedded server; the
 * admin gate is the server's (`require_admin_auth` / `require_admin`), never
 * this module's. Types mirror the Rust response structs named beside them.
 */
import { apiFetch, getApiBase } from "./core";
import type { CheckpointEvidence } from "./monitor";
import type { PublicStatsResponse } from "./verification";

const PROBE_TIMEOUT_MS = 5_000;

/** One health probe. A failed probe is an observation, so it is data, not an error. */
export interface Pulse {
  /** When the probe was sent, Unix ms on this machine's clock. */
  at: number;
  /** `degraded`: the server answered but the database (or its counters) did not. */
  status: "up" | "degraded" | "down";
  /** `/health` round trip; `null` when nothing answered. */
  latencyMs: number | null;
  /** Server process uptime in seconds (the server caches it for up to 10 s). */
  uptimeSeconds: number | null;
  sbtsIssued: number | null;
  note: string;
}

/**
 * Probe `/health`, then `/v1/public/stats` when the database is up. Never
 * rejects. Sends no credential: the local listener only rate-limits requests
 * that carry one, so a steady heartbeat does not eat the operator's quota.
 */
export async function probeNode(now: () => number = Date.now): Promise<Pulse> {
  const at = now();
  const down = (note: string): Pulse => ({
    at,
    status: "down",
    latencyMs: null,
    uptimeSeconds: null,
    sbtsIssued: null,
    note,
  });

  let db: string | undefined;
  let latencyMs: number;
  try {
    const base = await getApiBase();
    const sent = performance.now();
    const res = await fetch(`${base}/health`, {
      cache: "no-store",
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    // `/health` answers 503 with a JSON body when the database failed, so the
    // body is read whatever the status.
    const body = (await res.json()) as { db?: string };
    latencyMs = performance.now() - sent;
    db = body.db;
  } catch {
    return down("The server did not answer /health.");
  }

  const degraded = (note: string): Pulse => ({ ...down(note), status: "degraded", latencyMs });
  if (db !== "ok") {
    return degraded(
      db === "failed" ? "The database failed to start." : "The database is unavailable.",
    );
  }
  try {
    const stats = await apiFetch<PublicStatsResponse>("/v1/public/stats", {
      cache: "no-store",
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    return {
      at,
      status: "up",
      latencyMs,
      uptimeSeconds: stats.uptime_seconds,
      sbtsIssued: stats.sbts_issued,
      note: "Server and database answered.",
    };
  } catch {
    return degraded("The server answered, but the database did not.");
  }
}

/** `api::smt_stats::SmtStats` */
export interface SmtStats {
  node_count: number;
  leaf_count: number;
  deep_nodes: number;
  max_depth: number;
  nodes_bytes: number;
  leaves_bytes: number;
  total_bytes: number;
  root_hex: string | null;
}

/** `api::shards::ShardRecord` */
export interface ShardRecord {
  shard_id: string;
  owner_user_id: string | null;
  label: string | null;
  created_by: string;
  active: boolean;
  checkpoint_quorum_threshold_override: number | null;
  checkpoint_quorum_mode_override: string | null;
}

/** `api::monitor::LatestCheckpointResponse`, the fields the console reads. */
export type LatestCheckpoint = CheckpointEvidence & {
  anchorHash: string;
  witness: { witnessStatus: string; counted: number; threshold: number | null };
};

/** One row of `GET /anchors`. */
export interface AnchorReceipt {
  id: string;
  anchor_kind: string;
  anchored_hash: string;
  checkpoint_id: string | null;
  target: string;
  submitted_at: string;
  verified_at: string | null;
  metadata: {
    phase?: string;
    bitcoin_attestation_verified?: boolean;
    bitcoin_header_source?: string;
    bitcoin_provider_observation_digest?: string | null;
    bitcoin_provider_observed_at_utc?: string | null;
  } | null;
  receipt_bytes: number;
}

/** `GET /federation/status` */
export interface FederationStatus {
  enabled: boolean;
  onion_address: string | null;
  trusted_peers: number;
  total_checkpoints: number;
  equivocation_events: number;
  pending_witness_checkpoints: number;
}

/** `federation::peer::PeerNode`. Its timestamps are UTC with no offset suffix. */
export interface PeerNode {
  id: string;
  name: string | null;
  onion_address: string;
  trust_status: string;
  last_seen_at: string | null;
  removed_at: string | null;
  last_pull_error_at: string | null;
  last_pull_error_msg: string | null;
}

/** `GET /redaction/issuer-key`, the field the console reads. */
export interface RedactionIssuer {
  slhDsa: { keyIdHex: string } | null;
}

export interface AccountCounts {
  accounts: number;
  admins: number;
}

function adminGet<T>(path: string, apiKey: string): Promise<T> {
  return apiFetch<T>(path, { headers: { "X-API-Key": apiKey }, cache: "no-store" });
}

export const getSmtStats = (key: string) => adminGet<SmtStats>("/admin/smt/stats", key);
export const getShards = (key: string) => adminGet<ShardRecord[]>("/admin/shards", key);
export const getFederationStatus = (key: string) =>
  adminGet<FederationStatus>("/federation/status", key);

/** Only the newest receipts are read, so an older one can exist unseen. */
export const RECEIPTS_READ = 100;

export async function getAnchorReceipts(key: string): Promise<AnchorReceipt[]> {
  const path = `/anchors?limit=${RECEIPTS_READ.toString()}`;
  return (await adminGet<{ anchors: AnchorReceipt[] }>(path, key)).anchors;
}

export interface CalendarReachability {
  target: string;
  /** Status of its answer; `null` when nothing answered. */
  http_status: number | null;
  no_answer: "timeout" | "connect" | "other" | null;
  elapsed_ms: number;
}

/** `GET /anchors/calendars/reachability` */
export interface ReachabilityReport {
  /** The server reuses a recent result, so this can be earlier than the request. */
  checked_at: string;
  calendars: CalendarReachability[];
}

/** Asks the node to contact its configured calendars. It submits nothing to them. */
export const checkCalendars = (key: string) =>
  adminGet<ReachabilityReport>("/anchors/calendars/reachability", key);

/** Peers still registered; soft-removed rows are history, not peers. */
export async function getActivePeers(key: string): Promise<PeerNode[]> {
  return (await adminGet<PeerNode[]>("/federation/peers", key)).filter((p) => !p.removed_at);
}

/** Counts only: the rows carry emails, which the console has no use for. */
export async function getAccountCounts(key: string): Promise<AccountCounts> {
  const { rows } = await adminGet<{ rows: { user_id: string; role: string }[] }>(
    "/admin/users",
    key,
  );
  const roles = new Map(rows.map((r) => [r.user_id, r.role]));
  return {
    accounts: roles.size,
    admins: [...roles.values()].filter((role) => role === "admin").length,
  };
}

/** The shard's newest checkpoint this node could verify; `null` when it has none (404). */
export async function getLatestCheckpoint(shardId: string): Promise<LatestCheckpoint | null> {
  try {
    return await apiFetch<LatestCheckpoint>(
      `/monitor/checkpoints/latest?shard_id=${encodeURIComponent(shardId)}`,
      { cache: "no-store" },
    );
  } catch (e) {
    if (e instanceof Error && "status" in e && e.status === 404) return null;
    throw e;
  }
}

export const getRedactionIssuer = () =>
  apiFetch<RedactionIssuer>("/redaction/issuer-key", { cache: "no-store" });
