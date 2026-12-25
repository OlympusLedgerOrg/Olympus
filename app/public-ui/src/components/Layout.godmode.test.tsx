// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * GODMODE nav entry against the real key store and the real /auth/whoami
 * query: only the HTTP call is faked. The desktop restart case is modelled
 * by the Tauri keychain restoring the session key with no operator key in
 * memory, which is what hid GODMODE while the chip said admin.
 */
import { act, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SkinProvider } from "../skins/SkinProvider";

const SESSION_KEY = "a".repeat(64);
const REPLACEMENT_KEY = "b".repeat(64);

// `storage.ts` decides at import time whether it runs inside Tauri.
vi.hoisted(() => {
  (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
});
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn((cmd: string) => Promise.resolve(cmd === "keychain_get" ? SESSION_KEY : null)),
}));
vi.mock("../lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/api")>()),
  apiFetch: vi.fn(),
}));
vi.mock("./GlyphRain", () => ({ default: () => null }));
vi.mock("./CrtOverlay", () => ({ default: () => null }));
vi.mock("./GlitchMentorPopups", () => ({ default: () => null }));
vi.mock("./SkylineBackdrop", () => ({ default: () => null }));
vi.mock("./SkinSelector", () => ({ default: () => null }));
vi.mock("../hooks/useReleaseChannel", () => ({
  useReleaseChannel: () => ({ info: null, isPreview: false }),
}));

import { ApiError, apiFetch } from "../lib/api";
import {
  clearStoredAdminKey,
  clearStoredApiKey,
  initApiKeyFromKeychain,
  setStoredAdminKey,
  setStoredApiKey,
} from "../lib/storage";
import Layout from "./Layout";

const mockedApiFetch = vi.mocked(apiFetch);

const ADMIN = {
  user_id: "u-1",
  role: "admin",
  scopes: ["read", "verify", "ingest", "commit", "write", "prove", "admin"],
};
const READER = { user_id: "u-2", role: "user", scopes: ["read", "verify"] };

/** Answer /auth/whoami per key, the way the server would. */
function serveWhoami(byKey: Record<string, () => Promise<unknown>>) {
  mockedApiFetch.mockImplementation((_url, init) => {
    const key = (init?.headers as Record<string, string>)["X-API-Key"];
    const answer = byKey[key];
    return (answer ? answer() : Promise.reject(new ApiError(401, "Unknown key."))) as never;
  });
}

function renderLayout() {
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/verify"]}>
        <SkinProvider>
          <Layout>
            <div>page</div>
          </Layout>
        </SkinProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return client;
}

const godmode = () => screen.queryByRole("link", { name: /^GODMODE$/ });
const keyLinks = () =>
  screen.queryAllByRole("link", { name: /^(KEYS|USERS|SBTs)$/ }).map((a) => a.textContent);

beforeEach(() => {
  mockedApiFetch.mockReset();
  clearStoredApiKey();
  clearStoredAdminKey();
});

describe("<Layout> GODMODE entry", () => {
  it("shows for a restored admin session with no in-memory operator key", async () => {
    let answer!: (v: unknown) => void;
    serveWhoami({ [SESSION_KEY]: () => new Promise((r) => (answer = r)) });
    await initApiKeyFromKeychain();
    renderLayout();

    // Unknown until the server answers.
    expect(godmode()).not.toBeInTheDocument();
    act(() => answer(ADMIN));

    const link = await screen.findByRole("link", { name: /^GODMODE$/ });
    expect(link).toHaveAttribute("href", "/admin/godmode");
    // One /auth/whoami request serves both the chip and the nav entry.
    expect(screen.getByText(/admin · read/)).toBeInTheDocument();
    expect(mockedApiFetch).toHaveBeenCalledTimes(1);
    expect(mockedApiFetch).toHaveBeenCalledWith(
      "/auth/whoami",
      expect.objectContaining({ headers: { "X-API-Key": SESSION_KEY } }),
    );
  });

  it("leaves KEYS, USERS and SBTs to GODMODE for an admin, including while whoami loads", async () => {
    let answer!: (v: unknown) => void;
    serveWhoami({ [SESSION_KEY]: () => new Promise((r) => (answer = r)) });
    // First-operator setup and sign-up put the same key in both slots.
    setStoredApiKey(SESSION_KEY);
    setStoredAdminKey(SESSION_KEY);
    renderLayout();

    expect(keyLinks()).toEqual([]);
    act(() => answer(ADMIN));
    expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();
    expect(keyLinks()).toEqual([]);
  });

  it("keeps KEYS in the header when the server refuses the key", async () => {
    serveWhoami({});
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    expect(await screen.findByRole("link", { name: /^KEYS$/ })).toBeInTheDocument();
    expect(godmode()).not.toBeInTheDocument();
  });

  it("stays hidden for a non-admin session", async () => {
    serveWhoami({ [SESSION_KEY]: () => Promise.resolve(READER) });
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    expect(await screen.findByText(/user · read verify/)).toBeInTheDocument();
    expect(godmode()).not.toBeInTheDocument();
    // No GODMODE, so the page showing their own key stays in the header.
    expect(keyLinks()).toEqual(["KEYS"]);
  });

  it("stays hidden when the admin scope is held without the admin role", async () => {
    serveWhoami({ [SESSION_KEY]: () => Promise.resolve({ ...ADMIN, role: "user" }) });
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    expect(await screen.findByText(/user · read/)).toBeInTheDocument();
    expect(godmode()).not.toBeInTheDocument();
  });

  it("stays hidden when the server refuses the key", async () => {
    serveWhoami({});
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    await waitFor(() => expect(mockedApiFetch).toHaveBeenCalled());
    expect(godmode()).not.toBeInTheDocument();
  });

  it("disappears when the key is revoked server-side", async () => {
    const keys: Record<string, () => Promise<unknown>> = {
      [SESSION_KEY]: () => Promise.resolve(ADMIN),
    };
    serveWhoami(keys);
    setStoredApiKey(SESSION_KEY);
    const client = renderLayout();
    expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();

    delete keys[SESSION_KEY]; // now answers 401
    await act(() => client.refetchQueries());
    await waitFor(() => expect(godmode()).not.toBeInTheDocument());
  });

  it("disappears at once when the session key is replaced, until the new key is confirmed", async () => {
    let answer!: (v: unknown) => void;
    serveWhoami({
      [SESSION_KEY]: () => Promise.resolve(ADMIN),
      [REPLACEMENT_KEY]: () => new Promise((r) => (answer = r)),
    });
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();

    act(() => setStoredApiKey(REPLACEMENT_KEY));
    // The old key's answer is never shown for the new key.
    expect(godmode()).not.toBeInTheDocument();
    act(() => answer(READER));
    expect(await screen.findByText(/user · read verify/)).toBeInTheDocument();
    expect(godmode()).not.toBeInTheDocument();
  });

  it("drops a late refusal for a replaced key instead of publishing it", async () => {
    let refuseOld!: (e: unknown) => void;
    serveWhoami({
      [SESSION_KEY]: () => new Promise((_, reject) => (refuseOld = reject)),
      [REPLACEMENT_KEY]: () => Promise.resolve(ADMIN),
    });
    setStoredApiKey(SESSION_KEY);
    const client = renderLayout();
    await waitFor(() => expect(mockedApiFetch).toHaveBeenCalledTimes(1));
    const published: unknown[] = [];
    client.getQueryCache().subscribe((ev) => {
      if (ev.type === "updated" && ev.action.type === "error") published.push(ev.action.error);
    });

    act(() => setStoredApiKey(REPLACEMENT_KEY));
    expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();
    // The old key's request was handed an abort signal and is now cancelled.
    const oldInit = mockedApiFetch.mock.calls[0][1];
    expect(oldInit?.signal?.aborted).toBe(true);
    await act(async () => {
      refuseOld(new ApiError(401, "Unknown key."));
      await Promise.resolve();
    });
    // ScopeBanner listens for exactly this; a 401 here would flash NOT AUTHENTICATED.
    expect(published.filter((e) => e instanceof ApiError)).toHaveLength(0);
    expect(godmode()).toBeInTheDocument();
  });

  it("still asks the loopback server when the webview reports offline", async () => {
    onlineManager.setOnline(false);
    try {
      serveWhoami({ [SESSION_KEY]: () => Promise.resolve(ADMIN) });
      setStoredApiKey(SESSION_KEY);
      renderLayout();
      expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();
    } finally {
      onlineManager.setOnline(true);
    }
  });

  it("disappears on sign-out", async () => {
    serveWhoami({ [SESSION_KEY]: () => Promise.resolve(ADMIN) });
    setStoredApiKey(SESSION_KEY);
    renderLayout();
    expect(await screen.findByRole("link", { name: /^GODMODE$/ })).toBeInTheDocument();

    act(() => clearStoredApiKey());
    expect(godmode()).not.toBeInTheDocument();
  });

  it("is not opened by the operator recovery key alone", async () => {
    serveWhoami({ ["c".repeat(64)]: () => Promise.resolve(ADMIN) });
    setStoredAdminKey("c".repeat(64));
    renderLayout();
    // USERS still follows the operator key; GODMODE never sends it.
    expect(screen.getByRole("link", { name: /^USERS$/ })).toBeInTheDocument();
    expect(await screen.findByText(/admin · read/)).toBeInTheDocument();
    expect(godmode()).not.toBeInTheDocument();
  });
});
