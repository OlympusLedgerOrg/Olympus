import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  getDataset: vi.fn(),
  verifyDataset: vi.fn(),
  ApiError: class ApiError extends Error {
    status: number;
    constructor(status: number, detail: string) {
      super(`HTTP ${status}: ${detail}`);
      this.status = status;
    }
  },
}));
vi.mock("../lib/audio", () => ({
  playGlitchSound: vi.fn(),
}));

import { ApiError, getDataset, verifyDataset } from "../lib/api";
import DatasetPage from "./DatasetPage";

const mockedGetDataset = vi.mocked(getDataset);
const mockedVerifyDataset = vi.mocked(verifyDataset);

function newClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } },
  });
}

function renderAt(path: string) {
  return render(
    <QueryClientProvider client={newClient()}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/dataset/:dataset_id" element={<DatasetPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const FULL_DATASET = {
  dataset_id: "ds-1",
  dataset_name: "test-dataset",
  dataset_version: "1.0.0",
  license_spdx: "MIT",
  source_uri: "https://example.org/ds-1",
  epoch: "0",
  commit_id: "commit-abc",
  committer_pubkey: "pub-xyz",
  parent_commit_id: "commit-parent",
  files: [],
};

const VERIFIED_RESULT = {
  verified: true,
  checks: { commit: true, signature: true, chain: true },
  commit_id_valid: true,
  signature_valid: true,
  chain_valid: true,
  rfc3161_valid: true,
  key_revoked: false,
};

beforeEach(() => {
  mockedGetDataset.mockReset();
  mockedVerifyDataset.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<DatasetPage>", () => {
  it("shows a loading message while queries are in flight", () => {
    mockedGetDataset.mockReturnValue(new Promise(() => {}));
    mockedVerifyDataset.mockReturnValue(new Promise(() => {}));
    renderAt("/dataset/ds-1");
    expect(screen.getByText(/Loading dataset/)).toBeInTheDocument();
  });

  it("says the dataset could not be loaded when getDataset rejects", async () => {
    mockedGetDataset.mockRejectedValue(new Error("404: dataset missing"));
    mockedVerifyDataset.mockResolvedValue(VERIFIED_RESULT);
    renderAt("/dataset/ds-1");
    expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument();
    expect(screen.getByText(/404: dataset missing/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Back to verify/ })).toHaveAttribute("href", "/");
  });

  it("renders the dataset detail view on success", async () => {
    mockedGetDataset.mockResolvedValue(FULL_DATASET);
    mockedVerifyDataset.mockResolvedValue(VERIFIED_RESULT);
    renderAt("/dataset/ds-1");
    expect(await screen.findByRole("heading", { name: /TEST-DATASET/i })).toBeInTheDocument();
    expect(screen.getByText(/Version 1.0.0/)).toBeInTheDocument();
    expect(screen.getByText("commit-abc")).toBeInTheDocument();
    expect(mockedGetDataset).toHaveBeenCalledWith("ds-1");
    expect(mockedVerifyDataset).toHaveBeenCalledWith("ds-1");
  });

  it("shows a passing dataset as unanchored, because the answer names no checkpoint", async () => {
    mockedGetDataset.mockResolvedValue(FULL_DATASET);
    mockedVerifyDataset.mockResolvedValue(VERIFIED_RESULT);
    renderAt("/dataset/ds-1");
    await screen.findByRole("heading", { name: /TEST-DATASET/i });
    expect(screen.queryByText("VALID")).not.toBeInTheDocument();
    expect(screen.getByText("UNANCHORED").parentElement).toHaveTextContent("no checkpoint named");
    // Multiple "Yes" rows when commit_id_valid / signature_valid / chain_valid
    // / rfc3161_valid all pass — assert at least one is present.
    expect(screen.getAllByText("Yes").length).toBeGreaterThan(0);
  });

  it("shows INVALID and 'No' rows for failing checks", async () => {
    mockedGetDataset.mockResolvedValue(FULL_DATASET);
    mockedVerifyDataset.mockResolvedValue({
      ...VERIFIED_RESULT,
      verified: false,
      commit_id_valid: false,
      signature_valid: false,
    });
    renderAt("/dataset/ds-1");
    await screen.findByRole("heading", { name: /TEST-DATASET/i });
    expect(screen.getByText("INVALID").parentElement).toHaveTextContent("failed the node's checks");
    // Multiple "No" rows when checks fail
    expect(screen.getAllByText("No").length).toBeGreaterThan(0);
  });

  it("says datasets are not in this build when the server has no such route", async () => {
    mockedGetDataset.mockRejectedValue(new ApiError(501, "not_implemented"));
    mockedVerifyDataset.mockRejectedValue(new ApiError(501, "not_implemented"));
    renderAt("/dataset/ds-1");
    expect(await screen.findByText("Datasets are not in this build")).toBeInTheDocument();
    expect(screen.queryByText(/could not be loaded/)).not.toBeInTheDocument();
  });

  it("says not checked, rather than not found or invalid, when the check gives no answer", async () => {
    mockedGetDataset.mockResolvedValue(FULL_DATASET);
    mockedVerifyDataset.mockRejectedValue(new Error("502"));
    renderAt("/dataset/ds-1");
    expect((await screen.findByText("NOT CHECKED")).parentElement).toHaveTextContent(
      "the node gave no answer",
    );
  });

  it("links only to a web source, never to another scheme", async () => {
    mockedVerifyDataset.mockResolvedValue(VERIFIED_RESULT);
    mockedGetDataset.mockResolvedValue({ ...FULL_DATASET, source_uri: "javascript:alert(1)" });
    renderAt("/dataset/ds-1");
    const source = await screen.findByText("javascript:alert(1)");
    expect(source.closest("a")).toBeNull();
  });
});
