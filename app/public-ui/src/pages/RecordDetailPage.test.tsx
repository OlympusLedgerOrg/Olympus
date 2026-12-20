import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  getRecordProof: vi.fn(),
  getMonitorProof: vi.fn(),
  verifyProofBundle: vi.fn(),
  ApiError: class ApiError extends Error {
    detail = "";
  },
}));
vi.mock("../lib/audio", () => ({
  playGlitchSound: vi.fn(),
}));

import { getMonitorProof, getRecordProof, verifyProofBundle } from "../lib/api";
import RecordDetailPage from "./RecordDetailPage";

const mockedGetRecordProof = vi.mocked(getRecordProof);
const mockedGetMonitorProof = vi.mocked(getMonitorProof);
const mockedVerifyProofBundle = vi.mocked(verifyProofBundle);

function serverAnswer(status: "verified" | "pending" | "invalid" | "unknown") {
  return {
    proof_id: "pid-1",
    content_hash: "ch-aaa",
    status,
    detail: `server says ${status}`,
    known_to_server: status !== "unknown",
    snapshot_root: null,
    snapshot_index: null,
    snapshot_size: null,
    checkpoint_interval_secs: 3600,
    checkpoint_production_enabled: true,
    checkpoint_disabled_reason: null,
  };
}

function newQueryClient() {
  // Disable retries + caching across tests so each test starts clean.
  return new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } },
  });
}

function renderAt(path: string) {
  const client = newQueryClient();
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/record/:proof_id" element={<RecordDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const FULL_RECORD = {
  proof_id: "pid-1",
  record_id: "rec-1",
  shard_id: "shard-7",
  record_type: "file",
  content_hash: "ch-aaa",
  ledger_entry_hash: "leh-ccc",
  timestamp: "2026-05-28T00:00:00Z",
  issuer: "Olympus",
  snapshot_root: "root-bbb",
  snapshot_index: 4,
  snapshot_size: 5,
  evidence: "/ingest/records/hash/ch-aaa/inclusion",
  is_redacted: false,
};

beforeEach(() => {
  mockedGetRecordProof.mockReset();
  mockedGetMonitorProof.mockReset();
  mockedVerifyProofBundle.mockReset();
  mockedVerifyProofBundle.mockResolvedValue(serverAnswer("pending") as never);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<RecordDetailPage>", () => {
  it("shows the LOADING_RECORD splash while the query is in flight", () => {
    // queryFn never resolves → query stays in loading state
    mockedGetRecordProof.mockReturnValue(new Promise(() => {}));
    renderAt("/record/pid-1");
    expect(screen.getByText(/LOADING_RECORD/i)).toBeInTheDocument();
  });

  it("shows RECORD_NOT_FOUND with the error message on query failure", async () => {
    mockedGetRecordProof.mockRejectedValue(new Error("404: no such record"));
    renderAt("/record/pid-1");
    expect(await screen.findByText(/RECORD_NOT_FOUND/i)).toBeInTheDocument();
    expect(screen.getByText(/404: no such record/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /BACK_TO_VERIFY/i })).toHaveAttribute("href", "/");
  });

  it("renders the record detail view on success", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    renderAt("/record/pid-1");
    expect(await screen.findByText(/RECORD_DETAIL/i)).toBeInTheDocument();
    expect(screen.getByText("pid-1")).toBeInTheDocument();
    expect(screen.getByText("rec-1")).toBeInTheDocument();
    expect(screen.getByText("shard-7")).toBeInTheDocument();
    expect(screen.getByText("root-bbb")).toBeInTheDocument();
    // Calls the API with the URL-param proof_id
    expect(mockedGetRecordProof).toHaveBeenCalledWith("pid-1");
  });

  it("omits Batch ID and the snapshot rows when absent, and never shows Poseidon or Merkle rows", async () => {
    mockedGetRecordProof.mockResolvedValue({
      ...FULL_RECORD,
      snapshot_root: null,
      snapshot_index: null,
      snapshot_size: null,
    });
    renderAt("/record/pid-1");
    await screen.findByText(/RECORD_DETAIL/i);
    // VerdictCard renders keys as `KEY.toUpperCase().replace(/ /g, "_")`.
    expect(screen.queryByText(/BATCH_ID/)).not.toBeInTheDocument();
    expect(screen.queryByText(/SNAPSHOT_ROOT_AT_INGEST/)).not.toBeInTheDocument();
    expect(screen.queryByText(/SNAPSHOT_POSITION/)).not.toBeInTheDocument();
    expect(screen.queryByText(/POSEIDON|MERKLE/)).not.toBeInTheDocument();
  });

  it("renders Batch ID and the snapshot position when present", async () => {
    mockedGetRecordProof.mockResolvedValue({ ...FULL_RECORD, batch_id: "batch-xyz" });
    renderAt("/record/pid-1");
    expect(await screen.findByText(/BATCH_ID/)).toBeInTheDocument();
    expect(screen.getByText("batch-xyz")).toBeInTheDocument();
    expect(screen.getByText(/SNAPSHOT_ROOT_AT_INGEST/)).toBeInTheDocument();
    expect(screen.getByText("4 of 5")).toBeInTheDocument();
  });

  it("renders the RECEIPT_JSON expander with the receipt", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    renderAt("/record/pid-1");
    await screen.findByText(/RECEIPT_JSON/);
    const pre = document.querySelector("pre");
    expect(pre?.textContent).toContain('"evidence"');
    expect(pre?.textContent).toContain("/ingest/records/hash/ch-aaa/inclusion");
  });

  it("DOWNLOAD_PATH_EVIDENCE saves the record's checkpoint evidence verbatim", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    const witness = { contentHash: "ch-aaa", checkpoint: { size: "9" } };
    mockedGetMonitorProof.mockResolvedValue(witness as never);
    const createObjectURL = vi.fn<(blob: Blob) => string>(() => "blob:fake");
    const revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      expect(document.body.contains(this)).toBe(true);
      expect(this.download).toBe("olympus-path-evidence-pid-1-9.json");
    });
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURL });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectURL });

    renderAt("/record/pid-1");
    const btn = await screen.findByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i });
    btn.click();
    await waitFor(() => expect(click).toHaveBeenCalledOnce());
    expect(mockedGetMonitorProof).toHaveBeenCalledWith("ch-aaa");
    const blob = createObjectURL.mock.calls[0][0];
    expect(JSON.parse(await blob.text())).toEqual(witness);
    await waitFor(() => expect(revokeObjectURL).toHaveBeenCalledWith("blob:fake"));
  });

  it("DOWNLOAD_PATH_EVIDENCE shows why evidence is unavailable", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    mockedGetMonitorProof.mockRejectedValue(new Error("no checkpoint covers it yet"));
    renderAt("/record/pid-1");
    const btn = await screen.findByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i });
    btn.click();
    expect(
      await screen.findByText(/Path evidence unavailable: no checkpoint covers it yet/),
    ).toBeInTheDocument();
  });
  it("asks the server and shows verified only when the server says so", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    mockedVerifyProofBundle.mockResolvedValue(serverAnswer("verified") as never);
    renderAt("/record/pid-1");
    expect(await screen.findByText(/ACCESS_GRANTED/)).toBeInTheDocument();
    expect(mockedVerifyProofBundle).toHaveBeenCalledWith({
      proof_id: "pid-1",
      content_hash: "ch-aaa",
    });
    expect(screen.getByText("server says verified")).toBeInTheDocument();
  });

  it("does not show verified for a record the server reports pending", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    renderAt("/record/pid-1");
    expect(await screen.findByText(/COMMITTED_PENDING_CHECKPOINT/)).toBeInTheDocument();
    expect(await screen.findByText("server says pending")).toBeInTheDocument();
    expect(screen.queryByText(/ACCESS_GRANTED/)).not.toBeInTheDocument();
  });

  it("shows the failure card when the server reports invalid", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    mockedVerifyProofBundle.mockResolvedValue(serverAnswer("invalid") as never);
    renderAt("/record/pid-1");
    expect(await screen.findByText(/SECURITY_BREACH_DETECTED/)).toBeInTheDocument();
    expect(screen.queryByText(/ACCESS_GRANTED/)).not.toBeInTheDocument();
  });

  it("stays pending and says why when the server check fails", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    mockedVerifyProofBundle.mockRejectedValue(new Error("502 bad gateway"));
    renderAt("/record/pid-1");
    expect(await screen.findByText(/Unavailable: 502 bad gateway/)).toBeInTheDocument();
    expect(screen.getByText(/COMMITTED_PENDING_CHECKPOINT/)).toBeInTheDocument();
    expect(screen.queryByText(/ACCESS_GRANTED/)).not.toBeInTheDocument();
  });

  it("never shows verified while the server check is in flight", async () => {
    mockedGetRecordProof.mockResolvedValue(FULL_RECORD);
    mockedVerifyProofBundle.mockReturnValue(new Promise(() => {}));
    renderAt("/record/pid-1");
    expect(await screen.findByText("Checking…")).toBeInTheDocument();
    expect(screen.queryByText(/ACCESS_GRANTED/)).not.toBeInTheDocument();
  });
});
