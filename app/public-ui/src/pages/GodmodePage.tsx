// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * `/admin/godmode`: the live operator console.
 *
 * Showing or hiding this page is convenience, not security. Every admin
 * reading is gated by the server, and a refused one renders as refused.
 */
import GodmodeConsole from "../components/godmode/GodmodeConsole";
import { useNodeConsole } from "../hooks/useNodeConsole";
import { getStoredAdminKey, getStoredApiKey } from "../lib/storage";

function LiveConsole({ apiKey }: { apiKey: string }) {
  const { snapshot, now, refreshing, refresh } = useNodeConsole(apiKey);
  return (
    <GodmodeConsole
      snapshot={snapshot}
      now={now}
      actions={
        <button type="button" className="ods-btn-ghost" onClick={refresh} disabled={refreshing}>
          {refreshing ? "Refreshing" : "Refresh"}
        </button>
      }
    />
  );
}

export default function GodmodePage() {
  // The session key, as AdminUsersPage does: first-operator setup stores the
  // same key in both slots, and it authenticates as `x-api-key`.
  const apiKey = getStoredApiKey() || getStoredAdminKey();
  if (!apiKey) {
    return (
      <section>
        <h1>GODMODE</h1>
        <p>No admin session. Sign in as the first operator to see this node.</p>
      </section>
    );
  }
  return <LiveConsole key={apiKey} apiKey={apiKey} />;
}
