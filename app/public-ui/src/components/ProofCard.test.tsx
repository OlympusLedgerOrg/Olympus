// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { screen, waitFor } from "@testing-library/react";
import { render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", async (original) => ({
  ...(await original<typeof import("../lib/api")>()),
  getMonitorProof: vi.fn(),
  getAnchorReceipts: vi.fn(),
}));
vi.mock("../lib/storage", async (original) => ({
  ...(await original<typeof import("../lib/storage")>()),
  getStoredApiKey: vi.fn(() => "key"),
}));

import { ApiError, getAnchorReceipts, getMonitorProof } from "../lib/api";
import type { VerdictState } from "../lib/types";
import ProofCard from "./ProofCard";

const ROOT = "ab".repeat(32);
const verified: VerdictState = {
  verdict: "verified",
  details: [],
  displayHash: "9f".repeat(32),
  raw: { status: "verified", timestamp: "2026-12-21T00:00:00Z", snapshot_root: ROOT },
};
const show = (verdict: VerdictState) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ProofCard verdict={verdict} fileName="a.txt" />
    </QueryClientProvider>,
  );

beforeEach(() => {
  vi.mocked(getMonitorProof).mockReset();
  vi.mocked(getAnchorReceipts).mockReset();
});

describe("<ProofCard>", () => {
  it("says the timestamp was not checked when receipts are refused", async () => {
    vi.mocked(getMonitorProof).mockResolvedValue({
      checkpoint: { checkpointId: "cp", snapshotRoot: ROOT, signedAtUnix: "1798000000" },
    } as Awaited<ReturnType<typeof getMonitorProof>>);
    vi.mocked(getAnchorReceipts).mockRejectedValue(new ApiError(403, "admin only"));
    show(verified);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Export proof image" })).toBeEnabled(),
    );
    expect(screen.getByRole("img")).toHaveAccessibleName(
      /External timestamp \(Bitcoin\): Not checked/,
    );
    expect(screen.getByRole("img")).toHaveAccessibleName(
      /VALID, Included in signed checkpoint abababab/,
    );
  });

  it("offers no link, and no card at all for a failed check", () => {
    const { container, unmount } = show({
      ...verified,
      verdict: "pending",
      raw: { status: "pending" },
    });
    expect(screen.getByRole("img")).toHaveAccessibleName(/UNANCHORED/);
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(getMonitorProof).not.toHaveBeenCalled();
    unmount();
    show({ ...verified, verdict: "failed" });
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
  });
});
