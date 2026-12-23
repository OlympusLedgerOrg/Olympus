// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * `/admin/godmode`: the live operator console.
 *
 * Showing or hiding this page is convenience, not security. Every admin
 * reading is gated by the server, and a refused one renders as refused.
 */
import GodmodeConsole from "../components/godmode/GodmodeConsole";
import LocalAiPanel from "../components/godmode/LocalAiPanel";
import { isTauri } from "../lib/api";
import { useNodeConsole } from "../hooks/useNodeConsole";
import { getStoredApiKey } from "../lib/storage";

function LiveConsole({ apiKey }: { apiKey: string }) {
  const { snapshot, now, refreshing, canRefresh, refresh } = useNodeConsole(apiKey);
  return (
    <GodmodeConsole
      snapshot={snapshot}
      now={now}
      localTools={isTauri() ? <LocalAiPanel /> : undefined}
      actions={
        <button type="button" className="ods-btn-ghost" onClick={refresh} disabled={!canRefresh}>
          {refreshing ? "Refreshing" : "Refresh"}
        </button>
      }
    />
  );
}

export default function GodmodePage() {
  // Only the session key. The operator recovery key is a different credential
  // that these routes do not accept, so it is never sent to them.
  const apiKey = getStoredApiKey();
  if (!apiKey) {
    return (
      <section>
        <h1>GODMODE</h1>
        <p>
          No admin session. Sign in with an admin account to see this node. The operator recovery
          key does not open this page.
        </p>
      </section>
    );
  }
  return <LiveConsole key={apiKey} apiKey={apiKey} />;
}
