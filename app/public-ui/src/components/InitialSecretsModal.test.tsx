import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/storage", () => ({
  getStoredApiKey: vi.fn(),
  setStoredAdminKey: vi.fn(),
  setStoredApiKey: vi.fn(),
}));

// Mock the supported Tauri 2 IPC path (api.ts gates on __TAURI_INTERNALS__ +
// dynamic import). The old tests shimmed window.__TAURI__, a global never
// injected at runtime (withGlobalTauri unset), so they masked a real defect:
// the modal read __TAURI__ directly and never surfaced the bootstrap secrets.
vi.mock("../lib/api", () => ({
  tauriInvoke: vi.fn(),
}));

import { getStoredApiKey, setStoredAdminKey, setStoredApiKey } from "../lib/storage";
import { tauriInvoke } from "../lib/api";
import InitialSecretsModal from "./InitialSecretsModal";

const mockedGetStoredApiKey = vi.mocked(getStoredApiKey);
const mockedSetStoredAdminKey = vi.mocked(setStoredAdminKey);
const mockedSetStoredApiKey = vi.mocked(setStoredApiKey);
const mockedInvoke = vi.mocked(tauriInvoke);

const VALID_KEY = "oly_" + "a".repeat(64);
const OPERATOR_KEY = "b".repeat(64);

let sessionKey = "";

beforeEach(() => {
  localStorage.clear();
  mockedSetStoredAdminKey.mockReset();
  // A working session slot: what is set is what is read back.
  sessionKey = "";
  mockedGetStoredApiKey.mockReset().mockImplementation(() => sessionKey);
  mockedSetStoredApiKey.mockReset().mockImplementation((key) => {
    sessionKey = key;
  });
  mockedInvoke.mockReset();
  // Default: not under Tauri (tauriInvoke resolves null).
  mockedInvoke.mockResolvedValue(null);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<InitialSecretsModal>", () => {
  it("renders nothing when the Tauri runtime is absent (plain browser / vite dev)", async () => {
    mockedInvoke.mockResolvedValue(null);
    const { container } = render(<InitialSecretsModal />);
    // Component does a microtask-async probe, so wait a tick before asserting.
    await new Promise((r) => setTimeout(r, 0));
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing when the acknowledgement flag is already in localStorage", async () => {
    localStorage.setItem("olympus_initial_secrets_seen", new Date().toISOString());
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    const { container } = render(<InitialSecretsModal />);
    await new Promise((r) => setTimeout(r, 0));
    expect(mockedInvoke).not.toHaveBeenCalled();
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing when take_initial_secrets returns null (already taken)", async () => {
    mockedInvoke.mockResolvedValue(null);
    const { container } = render(<InitialSecretsModal />);
    await waitFor(() => expect(mockedInvoke).toHaveBeenCalledWith("take_initial_secrets"));
    expect(container).toBeEmptyDOMElement();
  });

  it("renders the system API key when take_initial_secrets returns a payload", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    expect(await screen.findByText(/FIRST LAUNCH/i)).toBeInTheDocument();
    expect(screen.getByText(VALID_KEY)).toBeInTheDocument();
    expect(screen.getByText("SYSTEM API KEY (NON-ADMIN)")).toBeInTheDocument();
    // No retired BJJ authority-key section (audit M2): the backend emits
    // only system_api_key and OLYMPUS_BJJ_AUTHORITY_KEY is ignored.
    expect(screen.queryByText(/BJJ|OLYMPUS_BJJ_AUTHORITY_KEY/i)).not.toBeInTheDocument();
    expect(mockedSetStoredAdminKey).not.toHaveBeenCalled();
    expect(mockedSetStoredApiKey).toHaveBeenCalledWith(VALID_KEY);
    expect(screen.getByText(/^Loaded into this session/)).toBeInTheDocument();
  });

  it("shows the system key without replacing the key the operator is signed in with", async () => {
    sessionKey = OPERATOR_KEY;
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    expect(await screen.findByText(VALID_KEY)).toBeInTheDocument();
    expect(screen.getByText(/^Not loaded into this session/)).toBeInTheDocument();
    expect(mockedSetStoredApiKey).not.toHaveBeenCalled();
    expect(sessionKey).toBe(OPERATOR_KEY);
  });

  it("says so when the system key is rejected as malformed", async () => {
    mockedSetStoredApiKey.mockImplementation(() => {});
    mockedInvoke.mockResolvedValue({
      system_api_key: "not-a-key",
    });
    render(<InitialSecretsModal />);
    expect(await screen.findByText(/rejected as malformed/)).toBeInTheDocument();
  });

  it("renders nothing when the API key is null", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: null,
    });
    const { container } = render(<InitialSecretsModal />);
    await waitFor(() => expect(mockedInvoke).toHaveBeenCalledWith("take_initial_secrets"));
    expect(container).toBeEmptyDOMElement();
  });

  it("dismiss button is disabled until the key is copied or manualAck is checked", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    await screen.findByText(/FIRST LAUNCH/i);
    expect(screen.getByRole("button", { name: /COPY KEY TO ENABLE/i })).toBeDisabled();
  });

  it("ticking the manual-ack checkbox unblocks the dismiss button", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    await screen.findByText(/FIRST LAUNCH/i);
    await userEvent.click(screen.getByRole("checkbox"));
    expect(screen.getByRole("button", { name: /I'VE SAVED THE KEY/i })).toBeEnabled();
  });

  it("dismiss writes the acknowledgement timestamp and unmounts the dialog", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    await screen.findByText(/FIRST LAUNCH/i);
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(screen.getByRole("button", { name: /I'VE SAVED THE KEY/i }));

    expect(localStorage.getItem("olympus_initial_secrets_seen")).not.toBeNull();
    // unmount is timeout-driven (200ms in source); wait for it.
    await waitFor(() => expect(screen.queryByText(/FIRST LAUNCH/i)).not.toBeInTheDocument(), {
      timeout: 1000,
    });
  });

  it("the COPY API-key button writes to clipboard and enables the dismiss path", async () => {
    mockedInvoke.mockResolvedValue({
      system_api_key: VALID_KEY,
    });
    render(<InitialSecretsModal />);
    await screen.findByText(/FIRST LAUNCH/i);

    const copyButtons = screen.getAllByRole("button", { name: /^COPY$/i });
    expect(copyButtons).toHaveLength(1);
    await userEvent.click(copyButtons[0]);
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(VALID_KEY);

    expect(await screen.findByRole("button", { name: /I'VE SAVED THE KEY/i })).toBeEnabled();
  });
});
