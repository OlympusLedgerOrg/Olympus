import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  verifyProofBundle: vi.fn(),
}));
vi.mock("../lib/storage", () => ({
  addRecentVerification: vi.fn(),
}));

import { verifyProofBundle } from "../lib/api";
import { addRecentVerification } from "../lib/storage";
import { useProofVerification } from "./useProofVerification";

const mockedVerifyProofBundle = vi.mocked(verifyProofBundle);
const mockedAddRecentVerification = vi.mocked(addRecentVerification);

function wrapper({ children }: { children: React.ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

const HASH = "ab".repeat(32);
const VALID_BUNDLE_JSON = JSON.stringify({ proof_id: "pid", content_hash: HASH });

beforeEach(() => {
  mockedVerifyProofBundle.mockReset();
  mockedAddRecentVerification.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("useProofVerification", () => {
  it("starts with empty input and no error", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    expect(result.current.proofInput).toBe("");
    expect(result.current.proofError).toBeNull();
  });

  it("sets a parse error for invalid JSON without firing the mutation", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    act(() => result.current.setProofInput("not-json"));
    act(() => result.current.submitProof());
    expect(result.current.proofError).toMatch(/Invalid JSON/);
    expect(mockedVerifyProofBundle).not.toHaveBeenCalled();
  });

  it("rejects JSON without a well-formed content hash", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    for (const body of [{}, { content_hash: "ch" }, { contentHash: 7 }]) {
      act(() => result.current.setProofInput(JSON.stringify(body)));
      act(() => result.current.submitProof());
      expect(result.current.proofError).toMatch(/must include a 64-character hex content_hash/);
    }
    expect(mockedVerifyProofBundle).not.toHaveBeenCalled();
  });

  it("accepts downloaded path evidence and sends only the hash and proof ID", async () => {
    const setVerdict = vi.fn();
    mockedVerifyProofBundle.mockResolvedValue({
      content_hash: HASH,
      status: "pending",
      detail: "not yet",
      known_to_server: true,
      snapshot_root: null,
      snapshot_index: null,
      snapshot_size: null,
    });
    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    act(() =>
      result.current.setProofInput(
        JSON.stringify({ contentHash: HASH.toUpperCase(), proofId: "p2", recordSiblings: [] }),
      ),
    );
    act(() => result.current.submitProof());
    await waitFor(() => expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1));
    expect(mockedVerifyProofBundle.mock.calls[0][0]).toEqual({
      content_hash: HASH,
      proof_id: "p2",
    });
  });

  it("submits a valid bundle, sets the verdict, and adds a recent-verification entry", async () => {
    const setVerdict = vi.fn();
    mockedVerifyProofBundle.mockResolvedValue({
      content_hash: HASH,
      status: "verified",
      detail: "ok",
      known_to_server: true,
      snapshot_root: "sr",
      snapshot_index: 0,
      snapshot_size: 1,
    });

    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    act(() => result.current.setProofInput(VALID_BUNDLE_JSON));
    act(() => result.current.submitProof());

    await waitFor(() => expect(mockedVerifyProofBundle).toHaveBeenCalledTimes(1));
    expect(mockedVerifyProofBundle.mock.calls[0][0]).toEqual({
      proof_id: "pid",
      content_hash: HASH,
    });

    await waitFor(() => expect(setVerdict).toHaveBeenCalled());
    const verdictArg = setVerdict.mock.calls.at(-1)![0];
    expect(verdictArg.verdict).toBe("verified");
    expect(verdictArg.displayHash).toBe(HASH);

    expect(mockedAddRecentVerification).toHaveBeenCalledWith(
      expect.objectContaining({ hash: HASH, type: "proof", verdict: "verified" }),
    );
  });

  it("sets proofError when the mutation rejects", async () => {
    const setVerdict = vi.fn();
    mockedVerifyProofBundle.mockRejectedValue(new Error("backend down"));

    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    act(() => result.current.setProofInput(VALID_BUNDLE_JSON));
    act(() => result.current.submitProof());

    await waitFor(() => expect(result.current.proofError).toBe("backend down"));
  });

  it("reset clears the input and error", () => {
    const setVerdict = vi.fn();
    const { result } = renderHook(() => useProofVerification(setVerdict), { wrapper });
    act(() => {
      result.current.setProofInput("blah");
      result.current.setProofError("oops");
    });
    act(() => result.current.reset());
    expect(result.current.proofInput).toBe("");
    expect(result.current.proofError).toBeNull();
  });
});
