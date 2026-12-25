import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  verifyHash: vi.fn(),
  verifyProofBundle: vi.fn(),
}));
vi.mock("../lib/storage", () => ({
  addRecentVerification: vi.fn(),
  getStoredApiKey: vi.fn(() => ""),
  setStoredApiKey: vi.fn(),
}));

import { verifyHash, verifyProofBundle } from "../lib/api";
import { addRecentVerification, setStoredApiKey } from "../lib/storage";
import { useHashVerification } from "./useHashVerification";

const mockedVerifyHash = vi.mocked(verifyHash);
const mockedVerifyProofBundle = vi.mocked(verifyProofBundle);
const mockedAddRecent = vi.mocked(addRecentVerification);
const mockedSetStoredApiKey = vi.mocked(setStoredApiKey);

function wrapper({ children }: { children: React.ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

const VALID_HASH = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const HASH_RESP = {
  proof_id: "pid",
  record_id: "rid",
  shard_id: "shard-0",
  record_type: "file",
  content_hash: VALID_HASH,
  ledger_entry_hash: "leh",
  timestamp: "2026-05-28T00:00:00Z",
  issuer: "Olympus",
  snapshot_root: "sr",
  snapshot_index: 0,
  snapshot_size: 1,
  evidence: `/ingest/records/hash/${VALID_HASH}/inclusion`,
  is_redacted: false,
};

const PROOF_RESP_VERIFIED = {
  content_hash: VALID_HASH,
  status: "verified" as const,
  detail: "ok",
  known_to_server: true,
  snapshot_root: "sr",
  snapshot_index: 0,
  snapshot_size: 1,
};

const PROOF_RESP_PENDING = {
  content_hash: VALID_HASH,
  status: "pending" as const,
  detail: "awaiting checkpoint",
  known_to_server: true,
  snapshot_root: null,
  snapshot_index: null,
  snapshot_size: null,
  checkpoint_interval_secs: 300,
  checkpoint_production_enabled: true,
  checkpoint_disabled_reason: null,
};

beforeEach(() => {
  mockedVerifyHash.mockReset();
  mockedVerifyProofBundle.mockReset();
  mockedAddRecent.mockReset();
  mockedSetStoredApiKey.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("useHashVerification", () => {
  it("hashStatus moves through WAITING → length → BAD_HEX → READY", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    expect(result.current.hashStatus).toMatchObject({ label: "WAITING", tone: "neutral" });

    act(() => result.current.setHashInput("abc"));
    expect(result.current.hashStatus).toMatchObject({ label: "3/64", tone: "warn" });

    act(() => result.current.setHashInput("z".repeat(64)));
    expect(result.current.hashStatus).toMatchObject({ label: "BAD_HEX", tone: "err" });

    act(() => result.current.setHashInput(VALID_HASH));
    expect(result.current.hashStatus).toMatchObject({ label: "READY", tone: "ok" });
  });

  it("setApiKey writes through to storage", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.setApiKey("oly_abc"));
    expect(result.current.apiKey).toBe("oly_abc");
    expect(mockedSetStoredApiKey).toHaveBeenCalledWith("oly_abc");
  });

  it("submitHash rejects an invalid hash format with the canonical error", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash("not-a-hash"));
    expect(result.current.hashError).toMatch(/valid 64-character hexadecimal/);
    expect(mockedVerifyHash).not.toHaveBeenCalled();
  });

  it("submitHash runs both calls, sets the upgraded snapshot verdict, and logs a recent entry", async () => {
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle.mockResolvedValue(PROOF_RESP_VERIFIED);

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));

    await waitFor(() => expect(mockedVerifyHash).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1));
    // Only the hash and proof ID go to the server: it decides from its own rows.
    expect(mockedVerifyProofBundle).toHaveBeenCalledWith({
      proof_id: "pid",
      content_hash: VALID_HASH,
    });
    await waitFor(() =>
      expect(setVerdict).toHaveBeenCalledWith(
        expect.objectContaining({ verdict: "verified", displayHash: VALID_HASH }),
      ),
    );
    expect(mockedAddRecent).toHaveBeenCalledWith(
      expect.objectContaining({
        hash: VALID_HASH,
        type: "hash",
        verdict: "verified",
        anchor: PROOF_RESP_VERIFIED.snapshot_root,
      }),
    );
  });

  it("404 from verifyHash maps to verdict='unknown' + recent-entry 'unknown'", async () => {
    const setVerdict = vi.fn();
    mockedVerifyHash.mockRejectedValue(new Error("HTTP 404: not found"));

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));

    await waitFor(() =>
      expect(setVerdict).toHaveBeenCalledWith(expect.objectContaining({ verdict: "unknown" })),
    );
    expect(mockedAddRecent).toHaveBeenCalledWith(expect.objectContaining({ verdict: "unknown" }));
  });

  it("non-404 error from verifyHash sets hashError", async () => {
    const setVerdict = vi.fn();
    mockedVerifyHash.mockRejectedValue(new Error("server down"));

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));

    await waitFor(() => expect(result.current.hashError).toBe("server down"));
  });

  it("proof endpoint failure keeps the receipt pending in the card and recent list", async () => {
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle.mockRejectedValue(new Error("snapshot endpoint down"));

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));

    // A receipt means the record exists, not that a checkpoint verified it.
    await waitFor(() => expect(mockedAddRecent).toHaveBeenCalled());
    expect(setVerdict).toHaveBeenLastCalledWith(
      expect.objectContaining({ displayHash: VALID_HASH, verdict: "pending" }),
    );
    expect(mockedAddRecent.mock.calls.at(-1)![0]).toMatchObject({
      hash: VALID_HASH,
      verdict: "pending",
    });
  });

  it("pasteHash reads from navigator.clipboard and trims the value into the hash input", async () => {
    const readText = vi.fn().mockResolvedValue(`  ${VALID_HASH}  `);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { readText },
    });
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });

    await act(async () => {
      await result.current.pasteHash();
    });
    expect(result.current.hashInput).toBe(VALID_HASH);
  });

  it("pasteHash surfaces a hashError when the browser blocks clipboard reads", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { readText: vi.fn().mockRejectedValue(new Error("blocked")) },
    });
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });

    await act(async () => {
      await result.current.pasteHash();
    });
    expect(result.current.hashError).toMatch(/Clipboard read was blocked/);
  });

  it("reset clears the input and the error", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => {
      result.current.setHashInput("anything");
      result.current.setHashError("oops");
    });
    act(() => result.current.reset());
    expect(result.current.hashInput).toBe("");
    expect(result.current.hashError).toBeNull();
  });

  it("pending upgrade keeps checkpoint interval fields in raw for the bound", async () => {
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle.mockResolvedValue({
      content_hash: VALID_HASH,
      status: "pending" as const,
      detail: "awaiting checkpoint",
      known_to_server: true,
      snapshot_root: null,
      snapshot_index: null,
      snapshot_size: null,
      checkpoint_interval_secs: 300,
      checkpoint_production_enabled: true,
      checkpoint_disabled_reason: null,
    });
    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await waitFor(() =>
      expect(setVerdict).toHaveBeenLastCalledWith(
        expect.objectContaining({
          verdict: "pending",
          raw: expect.objectContaining({
            proof_id: "pid",
            checkpoint_interval_secs: 300,
            checkpoint_production_enabled: true,
          }),
        }),
      ),
    );
  });

  // QA9: the checkpoint persisted ~13s after commit and the backend verdict
  // flipped immediately, but the pending panel never re-checked, so a first
  // user who only waited kept seeing UNANCHORED past signing.
  it("pending verdict polls until verified, then stops", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle
      .mockResolvedValueOnce(PROOF_RESP_PENDING)
      .mockResolvedValueOnce(PROOF_RESP_PENDING)
      .mockResolvedValue(PROOF_RESP_VERIFIED);

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "pending" }));
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1);

    // No click: the panel must re-check on its own.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(2);
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "pending" }));

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(3);
    expect(setVerdict).toHaveBeenLastCalledWith(
      expect.objectContaining({ verdict: "verified", displayHash: VALID_HASH }),
    );

    // Polling stops once the verdict leaves pending.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(3);
  });

  it("a slow poll never overlaps the next one", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    let release: (v: typeof PROOF_RESP_VERIFIED) => void = () => {};
    mockedVerifyProofBundle.mockResolvedValueOnce(PROOF_RESP_PENDING).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    );

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(2);

    // Far past several intervals, still only the one in-flight poll.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(120000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(2);

    await act(async () => {
      release(PROOF_RESP_VERIFIED);
    });
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "verified" }));
  });

  it("unknown hash does not poll", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    mockedVerifyHash.mockRejectedValue(new Error("HTTP 404: not found"));

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "unknown" }));

    await act(async () => {
      await vi.advanceTimersByTimeAsync(120000);
    });
    expect(mockedVerifyHash).toHaveBeenCalledTimes(1);
    expect(mockedVerifyProofBundle).not.toHaveBeenCalled();
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "unknown" }));
  });

  it("pending with checkpoint production disabled does not poll", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle.mockResolvedValue({
      ...PROOF_RESP_PENDING,
      checkpoint_production_enabled: false,
      checkpoint_disabled_reason: "no checkpoint key",
    });

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "pending" }));

    await act(async () => {
      await vi.advanceTimersByTimeAsync(120000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1);
  });

  it("unmount stops pending polling", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    mockedVerifyHash.mockResolvedValue(HASH_RESP);
    mockedVerifyProofBundle.mockResolvedValue(PROOF_RESP_PENDING);

    const { result, unmount } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1);

    unmount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(120000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1);
  });

  it("a new submission supersedes pending polling for the old hash", async () => {
    vi.useFakeTimers();
    const setVerdict = vi.fn();
    const otherHash = "f".repeat(64);
    mockedVerifyHash
      .mockResolvedValueOnce(HASH_RESP)
      .mockResolvedValueOnce({ ...HASH_RESP, content_hash: otherHash });
    mockedVerifyProofBundle
      .mockResolvedValueOnce(PROOF_RESP_PENDING)
      .mockResolvedValue({ ...PROOF_RESP_VERIFIED, content_hash: otherHash });

    const { result } = renderHook(() => useHashVerification(setVerdict), { wrapper });
    act(() => result.current.submitHash(VALID_HASH));
    await act(async () => {});
    expect(setVerdict).toHaveBeenLastCalledWith(expect.objectContaining({ verdict: "pending" }));

    act(() => result.current.submitHash(otherHash));
    await act(async () => {});
    expect(setVerdict).toHaveBeenLastCalledWith(
      expect.objectContaining({ verdict: "verified", displayHash: otherHash }),
    );
    const callsAfterSubmit = mockedVerifyProofBundle.mock.calls.length;

    await act(async () => {
      await vi.advanceTimersByTimeAsync(120000);
    });
    expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(callsAfterSubmit);
    expect(setVerdict).toHaveBeenLastCalledWith(
      expect.objectContaining({ verdict: "verified", displayHash: otherHash }),
    );
  });
});
