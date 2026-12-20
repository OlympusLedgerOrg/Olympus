import { render as rtlRender, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  apiFetch: vi.fn(),
}));
vi.mock("../lib/storage", () => ({
  getStoredAdminKey: vi.fn(),
  getStoredApiKey: vi.fn(),
  getSessionKeysVersion: () => 0,
  subscribeSessionKeys: () => () => {},
}));

import { apiFetch } from "../lib/api";
import { getStoredAdminKey, getStoredApiKey } from "../lib/storage";
import WhoAmIChip from "./WhoAmIChip";

const mockedApiFetch = vi.mocked(apiFetch);

// The chip reads the shared /auth/whoami query, so it needs a client.
function render(ui: React.ReactElement) {
  return rtlRender(<QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>);
}
const mockedGetStoredAdminKey = vi.mocked(getStoredAdminKey);
const mockedGetStoredApiKey = vi.mocked(getStoredApiKey);

beforeEach(() => {
  mockedApiFetch.mockReset();
  mockedGetStoredAdminKey.mockReset();
  mockedGetStoredApiKey.mockReset();
  mockedGetStoredApiKey.mockReturnValue("");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<WhoAmIChip>", () => {
  it("renders nothing when no session key is stored", () => {
    mockedGetStoredAdminKey.mockReturnValue("");
    const { container } = render(<WhoAmIChip />);
    expect(container).toBeEmptyDOMElement();
    expect(mockedApiFetch).not.toHaveBeenCalled();
  });

  it("shows 'loading…' while the whoami request is in flight", () => {
    mockedGetStoredAdminKey.mockReturnValue("admin-key");
    mockedApiFetch.mockReturnValue(new Promise(() => {})); // never resolves
    render(<WhoAmIChip />);
    expect(screen.getByText(/loading…/)).toBeInTheDocument();
    expect(mockedApiFetch).toHaveBeenCalledWith(
      "/auth/whoami",
      expect.objectContaining({ headers: { "X-API-Key": "admin-key" } }),
    );
  });

  it("renders the scope list once whoami resolves", async () => {
    mockedGetStoredAdminKey.mockReturnValue("admin-key");
    mockedApiFetch.mockResolvedValue({
      user_id: "u-1",
      email: "user@example.com",
      scopes: ["read", "verify", "ingest"],
      key_fingerprint: "abcdef123456",
    });
    render(<WhoAmIChip />);
    await waitFor(() => expect(screen.getByText(/read verify ingest/i)).toBeInTheDocument());
    // Short fingerprint prefix renders in the OP•… chip
    expect(screen.getByText(/OP•abcdef/)).toBeInTheDocument();
  });

  it("renders 'scopes unknown' on 404 (endpoint not implemented)", async () => {
    mockedGetStoredAdminKey.mockReturnValue("admin-key");
    mockedApiFetch.mockRejectedValue(new Error("HTTP 404: not found"));
    render(<WhoAmIChip />);
    expect(await screen.findByText(/scopes unknown/)).toBeInTheDocument();
  });

  it("renders 'scopes unknown' on 501 (not implemented)", async () => {
    mockedGetStoredAdminKey.mockReturnValue("admin-key");
    mockedApiFetch.mockRejectedValue(Object.assign(new Error("server error"), { status: 501 }));
    render(<WhoAmIChip />);
    expect(await screen.findByText(/scopes unknown/)).toBeInTheDocument();
  });

  it("colours the chip green-tinted ccffcc when the admin scope is present", async () => {
    mockedGetStoredAdminKey.mockReturnValue("admin-key");
    mockedApiFetch.mockResolvedValue({
      user_id: "u-1",
      scopes: ["admin", "write"],
      key_fingerprint: "ffffff000000",
    });
    render(<WhoAmIChip />);
    const chip = await screen.findByText(/admin write/i);
    // Walk up to the outer chip div and inspect its colour style.
    const chipRoot = chip.closest("div");
    expect(chipRoot?.style.color).toMatch(/#ccffcc|204,\s*255,\s*204/);
  });
});
