/**
 * Persistent storage for recent hash verifications and OS-keychain helpers.
 *
 * Uses `localStorage` to keep a bounded list of the last 20 verifications so
 * users can review recent lookups without re-submitting.  Falls back silently
 * in environments where `localStorage` is unavailable (private browsing, SSR).
 */

import type { RecentVerificationEntry } from "./types";

const STORAGE_KEY = "olympus_recent_verifications";
const MAX_ENTRIES = 20;

function readRaw(): RecentVerificationEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    return JSON.parse(raw) as RecentVerificationEntry[];
  } catch {
    return [];
  }
}

/**
 * Retrieve the list of recent verifications, newest first.
 */
export function getRecentVerifications(): RecentVerificationEntry[] {
  return readRaw();
}

/**
 * Prepend a new verification entry and trim the list to `MAX_ENTRIES`.
 * Emits a `storage` event so that other tabs can react.
 */
export function addRecentVerification(entry: RecentVerificationEntry): void {
  try {
    const existing = readRaw();
    // Deduplicate: remove any prior entry for the same hash
    const deduped = existing.filter((e) => e.hash !== entry.hash);
    const updated = [entry, ...deduped].slice(0, MAX_ENTRIES);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    // Notify same-tab listeners (storage event only fires for other tabs)
    window.dispatchEvent(new Event("storage"));
  } catch {
    // localStorage may be unavailable (quota exceeded, private mode, SSR)
  }
}

/**
 * Remove all stored recent verification entries.
 */
export function clearRecentVerifications(): void {
  try {
    localStorage.removeItem(STORAGE_KEY);
    window.dispatchEvent(new Event("storage"));
  } catch {
    // ignore
  }
}

// ─── API key + admin-key storage ────────────────────────────────────────────
//
// SECURITY MODEL
// --------------
// API keys and the admin key are held in **module-level JavaScript
// variables only** (`inMemoryApiKey`, `inMemoryAdminKey` below). They are
// never written to `localStorage`, `sessionStorage`, `IndexedDB`,
// cookies, or any other persistent surface. Reloading the page
// (Ctrl+R), closing the webview, or hot-reloading Vite in dev all
// discard them — the operator has to paste the key back in, or the
// first-launch `InitialSecretsModal` re-injects it from the one-shot
// `take_initial_secrets` Tauri command (audit F-4).
//
// This is intentionally stricter than the earlier design documented
// here, which described persisting the keys to `localStorage` with a
// CodeQL `js/clear-text-storage-of-sensitive-information` suppression.
// That suppression no longer applies and has been removed from
// `.github/codeql/codeql-config.yml` — direct `localStorage.setItem` of
// any secret in this tree is a genuine bug, not a documented trade-off.
//
// Why in-memory only:
//
//   1. The browser same-origin / Tauri webview model still treats
//      anyone able to execute JS on this origin as having access to
//      whatever is in JS memory. So in-memory *vs* localStorage is not
//      a strong adversary-model boundary on its own.
//   2. But: in-memory is strictly weaker as an *exfiltration surface*.
//      `localStorage` survives a page reload and is readable by any
//      future script that lands on the same origin (including a
//      malicious extension page); module-level variables die with the
//      JS realm. An attacker has to win the race within a single page
//      lifetime, not "any time in the future".
//   3. Reloads are the common case — an XSS or a malicious extension
//      that needs the user to revisit Olympus to harvest the key from
//      memory is meaningfully harder to land than one that reads
//      `localStorage["olympus_api_key"]` opportunistically.
//
// All access to these two secrets MUST go through the helpers below.
// `InitialSecretsModal.tsx` only writes to `localStorage` for the
// `olympus_initial_secrets_seen` *acknowledgement timestamp*, which
// contains no secret material.

const API_KEY_RE = /^[0-9a-f]{64}$/i;
const OLY_PREFIX = /^oly_/i;

export function normalizeApiKey(key: string): string {
  // Bootstrap + `/admin/users/{id}/keys` both emit keys with the
  // canonical `oly_<64-hex>` prefix. The wire format strips the prefix
  // (the server hashes only the 64 hex chars via blake3_key_hash).
  // Accept either form here so operators can paste straight from the
  // bootstrap log, the InitialSecretsModal, or the admin-mint response
  // without having to manually slice off `oly_`.
  return key.trim().replace(/\s+/g, "").replace(OLY_PREFIX, "");
}

export function apiKeyProblem(key: string): string | null {
  const normalized = normalizeApiKey(key);
  if (!normalized) return "Paste a real API key first.";
  if (!API_KEY_RE.test(normalized)) {
    return "API key must be the 64-character hex key shown at signup. Clear this field and paste the real key, not password bullets.";
  }
  return null;
}

let inMemoryApiKey = "";
let inMemoryAdminKey = "";

// ─── Session-key change notifications ───────────────────────────────────────
// A counter, never the keys, so subscribers (the `/auth/whoami` query behind
// the header chip and the GODMODE nav entry) learn that a key was set,
// replaced or cleared and drop any answer the server gave about the old one.

let sessionKeysVersion = 0;
const sessionKeyListeners = new Set<() => void>();

export function getSessionKeysVersion(): number {
  return sessionKeysVersion;
}

export function subscribeSessionKeys(listener: () => void): () => void {
  sessionKeyListeners.add(listener);
  return () => {
    sessionKeyListeners.delete(listener);
  };
}

function writeApiKey(next: string): void {
  if (next === inMemoryApiKey) return;
  inMemoryApiKey = next;
  sessionKeysVersion += 1;
  for (const listener of sessionKeyListeners) listener();
}

function writeAdminKey(next: string): void {
  if (next === inMemoryAdminKey) return;
  inMemoryAdminKey = next;
  sessionKeysVersion += 1;
  for (const listener of sessionKeyListeners) listener();
}

export function clearStoredApiKey(): void {
  writeApiKey("");
}

export function getStoredApiKey(): string {
  const raw = inMemoryApiKey;
  if (!raw) return "";
  // Validate the *normalized* form (same shape as save/commit use) so that
  // a stored key with stray whitespace is either repaired or evicted —
  // returning the raw value would otherwise pass validation here but be
  // sent unsanitized in `X-API-Key` headers.
  const normalized = normalizeApiKey(raw);
  if (apiKeyProblem(normalized)) {
    inMemoryApiKey = "";
    return "";
  }
  if (normalized !== raw) {
    inMemoryApiKey = normalized;
  }
  return normalized;
}

export function setStoredApiKey(key: string): void {
  const normalized = normalizeApiKey(key);
  if (apiKeyProblem(normalized)) {
    writeApiKey("");
    return;
  }
  writeApiKey(normalized);
}

// ─── Admin key (operator's OLYMPUS_ADMIN_KEY) ───────────────────────────────
// Separate secret from the regular API key. Used by AdminUsersPage and
// related views to reach `/admin/*` routes that require the `x-admin-key`
// header. Same security model as the API key above.

export function getStoredAdminKey(): string {
  return inMemoryAdminKey;
}

export function setStoredAdminKey(key: string): void {
  const trimmed = key.trim();
  writeAdminKey(trimmed);
}

export function clearStoredAdminKey(): void {
  writeAdminKey("");
}

/// "Is the operator authenticated" — true/false without exposing the
/// secret itself. Nav gating in Layout reads this instead of touching
/// the value.
export function hasStoredAdminKey(): boolean {
  return Boolean(inMemoryAdminKey);
}

// ─── OS keychain (Tauri only) ────────────────────────────────────────────────
//
// API keys are held in-memory only (see the SECURITY MODEL comment above).
// On a Tauri desktop, the OS keychain provides a *more* secure alternative to
// localStorage: Windows Credential Manager / macOS Keychain / Linux libsecret
// keep credentials out of web storage and survive restarts. Olympus's own
// webview can still retrieve the API key through its native IPC bridge.
//
// These helpers are opt-in and never touch localStorage.  Callers that need
// startup pre-population should call `initApiKeyFromKeychain()` once in a
// mount effect; `setStoredApiKey` continues to work synchronously in memory
// for callers that don't need the persistence side-effect.

const _isTauriEnv =
  typeof window !== "undefined" &&
  typeof (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ !== "undefined";

async function keychainInvoke(cmd: string, args: Record<string, unknown>): Promise<unknown> {
  if (!_isTauriEnv) return null;
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke(cmd, args);
}

/**
 * On app start (Tauri only): try to load a previously-persisted API key from
 * the OS keychain into the in-memory store. No-op in the browser.
 */
export async function initApiKeyFromKeychain(): Promise<void> {
  if (!_isTauriEnv) return;
  try {
    const val = (await keychainInvoke("keychain_get", {})) as string | null;
    if (val) {
      const normalized = normalizeApiKey(val);
      if (!apiKeyProblem(normalized)) {
        writeApiKey(normalized);
      }
    }
  } catch {
    // Keychain unavailable (e.g. headless CI) — silently ignore.
  }
}

let pendingKeychainMutation: Promise<unknown> = Promise.resolve();

function queueKeychainMutation(cmd: string, args: Record<string, unknown>): Promise<unknown> {
  const mutation = pendingKeychainMutation.then(() => keychainInvoke(cmd, args));
  // A failed operation must not prevent a later write or reset from retrying.
  pendingKeychainMutation = mutation.catch(() => {});
  return mutation;
}

/**
 * Persist the current in-memory API key to the OS keychain (Tauri only).
 * Call after `setStoredApiKey` when durable persistence is wanted.
 * Fire-and-forget: failures are swallowed because the in-memory key is
 * always the authoritative copy within this session.
 */
export function persistApiKeyToKeychain(): void {
  if (!_isTauriEnv || !inMemoryApiKey) return;
  void queueKeychainMutation("keychain_set", { value: inMemoryApiKey });
}

/**
 * Clear memory immediately, then wait for removal from the OS keychain.
 * Queue deletion behind earlier writes so they cannot restore the old key.
 */
export async function clearStoredApiKeyAndKeychain(): Promise<void> {
  writeApiKey("");
  if (_isTauriEnv) await queueKeychainMutation("keychain_delete", {});
}
