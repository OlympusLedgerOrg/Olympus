// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * useWhoAmI — the server's answer to "who is this key?" (`GET /auth/whoami`).
 *
 * One React Query entry per key slot and key generation, so the header chip
 * and the GODMODE nav entry read the same answer instead of fetching twice.
 * The query key carries the storage generation counter, never the secret:
 * setting, replacing or clearing a key starts a fresh query, and an answer
 * about the old key is never shown for the new one.
 *
 * The key is read when the request runs rather than captured in a render
 * closure, so the query cache does not keep the secret alive after sign-out.
 */
import { useSyncExternalStore } from "react";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { apiFetch } from "../lib/api";
import {
  getSessionKeysVersion,
  getStoredAdminKey,
  getStoredApiKey,
  subscribeSessionKeys,
} from "../lib/storage";

export type WhoAmI = {
  user_id?: string;
  email?: string;
  role?: string;
  scopes?: string[];
  key_fingerprint?: string; // first 12 hex chars of BLAKE3(key)
};

/** `session` is the signed-in API key; `admin` is the operator-key slot. */
export type WhoAmISlot = "session" | "admin";

function keyFor(slot: WhoAmISlot): string {
  return slot === "admin" ? getStoredAdminKey() : getStoredApiKey();
}

/** HTTP status of a failed request, or `null` when no server answered. */
export function errStatus(e: unknown): number | null {
  if (typeof e === "object" && e !== null && "status" in e) {
    const s = (e as { status: unknown }).status;
    return typeof s === "number" ? s : null;
  }
  // Legacy string-based errors like "HTTP 404: …" — parse the status.
  if (e instanceof Error) {
    const m = /^HTTP (\d{3}):/.exec(e.message);
    if (m) return Number(m[1]);
  }
  return null;
}

export function useWhoAmI(slot: WhoAmISlot = "session"): UseQueryResult<WhoAmI> {
  const version = useSyncExternalStore(subscribeSessionKeys, getSessionKeysVersion);
  return useQuery({
    queryKey: ["auth", "whoami", slot, version],
    queryFn: ({ signal }) => {
      const key = keyFor(slot);
      // The key changed between keying this query and running it: refuse
      // rather than file the new key's answer under the old generation.
      if (!key || getSessionKeysVersion() !== version) {
        throw new Error("session key changed");
      }
      // The signal lets React Query cancel this request once the key changes
      // and no one reads this generation, so a late 401 for the old key never
      // reaches the cache (where ScopeBanner would show it).
      return apiFetch<WhoAmI>("/auth/whoami", { headers: { "X-API-Key": key }, signal });
    },
    enabled: Boolean(keyFor(slot)),
    // The API is on loopback, so the webview's online flag says nothing about
    // whether it can be reached; never let React Query pause for it.
    networkMode: "always",
    // A server answer (401 revoked, 403, 404 missing endpoint) is final;
    // retry once only when no server answered at all.
    retry: (failures, error) => errStatus(error) === null && failures < 1,
  });
}

/**
 * True only once the server has confirmed this key is an admin: the `admin`
 * scope plus the `admin` role, because the backend binds that scope to the
 * role at authorization time. Unknown (loading), refused and refetch-failed
 * answers are all false. UX gating only; the backend enforces every route.
 */
export function isConfirmedAdmin(query: UseQueryResult<WhoAmI>): boolean {
  return (
    query.status === "success" &&
    query.data.role === "admin" &&
    (query.data.scopes ?? []).includes("admin")
  );
}
