import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SkinProvider } from "../skins/SkinProvider";
import { MemoryRouter } from "react-router-dom";
import type { EmbeddedRedaction } from "../hooks/useEmbeddedRedaction";
import type { VerdictState } from "../lib/types";

vi.mock("../lib/api", () => ({
  getPublicStats: vi.fn(),
}));
vi.mock("../lib/audio", () => ({
  playGlitchSound: vi.fn(),
}));

// Mock every hook the page composes so the integration surface is the
// page's own glue (tabs, query state, command deck, reset button) rather
// than the hook implementations (each of which has its own dedicated
// test suite in phase 1b).
const hashHook = {
  hashInput: "",
  hashError: null,
  hashStatus: { label: "READY", tone: "ok" as const },
  hashMutation: { isPending: false },
  apiKey: "",
  setApiKey: vi.fn(),
  setHashInput: vi.fn(),
  setHashError: vi.fn(),
  submitHash: vi.fn(),
  pasteHash: vi.fn().mockResolvedValue(undefined),
  reset: vi.fn(),
};
const proofHook = {
  proofError: null,
  proofMutation: { isPending: false },
  setProofError: vi.fn(),
  reset: vi.fn(),
};
const fileHook = {
  apiKey: "",
  setApiKey: vi.fn(),
  commitStage: "idle" as const,
  commitError: null,
  droppedFile: null as File | null,
  originalHash: "",
  setOriginalHash: vi.fn(),
  fileProgress: 0,
  commitFile: vi.fn(),
  resetCommit: vi.fn(),
  reset: vi.fn(),
  onFile: vi.fn(),
  onHash: vi.fn(),
  onProgress: vi.fn(),
};
const auditHook = {
  stage: "idle" as const,
  bundleName: null,
  witness: null,
  existence: null,
  error: null,
  onBundleFile: vi.fn(),
  onBundleText: vi.fn(),
  audit: vi.fn().mockResolvedValue(undefined),
  reset: vi.fn(),
};
const redactionHook = {
  stage: "idle" as const,
  fileName: null,
  fileHash: null,
  fileProgress: 0,
  bundleName: null,
  parsed: null,
  issuerPubkeyHex: "",
  verified: null,
  verifyReason: null,
  error: null,
  onFile: vi.fn(),
  onBundleFile: vi.fn(),
  setIssuerPubkey: vi.fn(),
  audit: vi.fn().mockResolvedValue(undefined),
  reset: vi.fn(),
};
const redactCreateHook = {
  stage: "idle" as const,
  fileName: null,
  fileSize: 0,
  contentHash: null,
  manifest: null,
  selectedIds: [] as number[],
  recipientId: "",
  result: null,
  error: null,
  onFile: vi.fn(),
  toggleId: vi.fn(),
  toggleIds: vi.fn(),
  clearSelection: vi.fn(),
  setRecipientId: vi.fn(),
  redact: vi.fn().mockResolvedValue(undefined),
  downloadRedacted: vi.fn(),
  downloadBundle: vi.fn(),
  reset: vi.fn(),
};

let setVerdict: (v: VerdictState | null) => void = () => {};
vi.mock("../hooks/useHashVerification", () => ({
  useHashVerification: (set: typeof setVerdict) => {
    setVerdict = set;
    return hashHook;
  },
}));
vi.mock("../hooks/useProofVerification", () => ({
  useProofVerification: () => proofHook,
}));
vi.mock("../hooks/useFileCommit", () => ({
  useFileCommit: () => fileHook,
}));
vi.mock("../hooks/useAuditProof", () => ({
  useAuditProof: () => auditHook,
}));
vi.mock("../hooks/useRedactionAudit", () => ({
  useRedactionAudit: () => redactionHook,
}));
let embedded: EmbeddedRedaction | null = null;
vi.mock("../hooks/useEmbeddedRedaction", () => ({
  useEmbeddedRedaction: () => embedded,
}));
vi.mock("../hooks/useRedactionCreate", () => ({
  useRedactionCreate: () => redactCreateHook,
}));
vi.mock("../hooks/useWasmStatus", () => ({
  useWasmStatus: () => ({ wasmStatus: "ready", wasmError: null }),
}));

// Mock heavy / animated children so the test isolates the page itself.
vi.mock("../components/FileHasher", () => ({
  default: () => <div data-testid="file-hasher-mock" />,
}));
vi.mock("../components/RecentVerifications", () => ({
  default: () => <div data-testid="recent-verifications-mock" />,
}));

import { getPublicStats } from "../lib/api";
import { playGlitchSound } from "../lib/audio";
import HomePage from "./HomePage";

const mockedGetPublicStats = vi.mocked(getPublicStats);
const mockedPlayGlitchSound = vi.mocked(playGlitchSound);

function newClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } },
  });
}

function renderHome(
  initialEntries: React.ComponentProps<typeof MemoryRouter>["initialEntries"] = ["/verify"],
) {
  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <QueryClientProvider client={newClient()}>
        <SkinProvider>
          <HomePage />
        </SkinProvider>
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mockedGetPublicStats.mockReset();
  mockedPlayGlitchSound.mockReset();
});

afterEach(() => {
  vi.clearAllMocks();
});

describe("<HomePage>", () => {
  it("opens on the plain-words headline and the verify workspace", async () => {
    mockedGetPublicStats.mockResolvedValue({
      nodes: 3,
      shards: 4,
      proofs: 10,
      sbts_issued: 2,
      uptime: "1h",
      uptime_seconds: 3600,
    });
    renderHome();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Drop a file. Prove it existed. Prove it was not changed.",
    );
    expect(screen.getByRole("region", { name: "Verify a file or hash" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create a redaction/ })).toBeInTheDocument();
    expect(screen.getByLabelText(/BLAKE3 content hash/i)).toBeInTheDocument();
    await waitFor(() => expect(mockedGetPublicStats).toHaveBeenCalled());
  });

  it("prefills the hash from SPA navigation state without a reload", async () => {
    mockedGetPublicStats.mockResolvedValue({
      nodes: 1,
      shards: 1,
      proofs: 1,
      sbts_issued: 1,
      uptime: "1m",
      uptime_seconds: 60,
    });
    const hash = "ab".repeat(32);
    renderHome([{ pathname: "/verify", state: { contentHash: hash } }]);
    await waitFor(() => expect(hashHook.setHashInput).toHaveBeenCalledWith(hash));
  });

  it("API_OFFLINE pill shows when the stats query errors", async () => {
    mockedGetPublicStats.mockRejectedValue(new Error("server down"));
    renderHome();
    await waitFor(() => expect(screen.getByText(/API_OFFLINE/)).toBeInTheDocument());
  });

  it("clicking the path evidence card swaps the panel content + plays a blip", async () => {
    mockedGetPublicStats.mockResolvedValue({
      nodes: 0,
      shards: 0,
      proofs: 0,
      sbts_issued: 0,
      uptime: "0s",
      uptime_seconds: 0,
    });
    renderHome();
    await userEvent.click(screen.getByRole("button", { name: /Audit path evidence/ }));
    // AuditProofTab's drop region renders
    expect(screen.getByRole("region", { name: /Drop proof evidence/i })).toBeInTheDocument();
    expect(mockedPlayGlitchSound).toHaveBeenCalledWith("blip");
    expect(auditHook.reset).toHaveBeenCalled();
  });

  it("clicking the redaction audit card swaps to the redaction panel", async () => {
    mockedGetPublicStats.mockResolvedValue({
      nodes: 0,
      shards: 0,
      proofs: 0,
      sbts_issued: 0,
      uptime: "0s",
      uptime_seconds: 0,
    });
    renderHome();
    await userEvent.click(screen.getByRole("button", { name: /Audit a redaction/ }));
    // The audit drop region disappears, replaced by RedactionTab's content
    expect(screen.queryByRole("region", { name: /Drop proof evidence/i })).not.toBeInTheDocument();
  });

  it("carries a file that was not found over to the redaction audit", async () => {
    mockedGetPublicStats.mockRejectedValue(new Error("server down"));
    const file = new File(["x"], "redacted-2.pdf");
    fileHook.droppedFile = file;
    try {
      renderHome();
      const notFound = { verdict: "unknown", title: "", details: [], displayHash: "ab".repeat(32) };
      act(() => setVerdict({ ...notFound, source: "hash" } as unknown as VerdictState));
      expect(screen.queryByText("CHECK_AS_REDACTED_COPY")).toBeNull();
      act(() => setVerdict({ ...notFound, source: "file" } as unknown as VerdictState));
      await userEvent.click(screen.getByText("CHECK_AS_REDACTED_COPY"));
      expect(redactionHook.onFile).toHaveBeenCalledExactlyOnceWith(file);
      // The tab switch clears the audit first, so it must not drop the file.
      expect(redactionHook.reset.mock.invocationCallOrder[0]).toBeLessThan(
        redactionHook.onFile.mock.invocationCallOrder[0],
      );
      expect(screen.getByRole("region", { name: /Drop redacted file/i })).toBeInTheDocument();
    } finally {
      fileHook.droppedFile = null;
    }
  });

  it("answers from the proof inside a PDF instead of NOT FOUND", async () => {
    mockedGetPublicStats.mockRejectedValue(new Error("server down"));
    embedded = {
      status: "genuine",
      bundle: {
        segment_count: 3,
        segments: [{ redacted: true }, { redacted: false }, { redacted: false }],
      } as never,
    };
    try {
      renderHome();
      const notFound = { verdict: "unknown" as const, details: [], displayHash: "ab".repeat(32) };
      act(() => setVerdict({ ...notFound, source: "file" }));
      expect(screen.getByRole("heading", { name: /Genuine redacted copy/ })).toBeInTheDocument();
      expect(screen.getByText(/1 of its 3 parts is hidden/)).toBeInTheDocument();
      expect(screen.queryByText("NOT FOUND")).toBeNull();
      // A hash typed afterwards is a different question.
      act(() => setVerdict({ ...notFound, source: "hash" }));
      expect(screen.queryByText(/Genuine redacted copy/)).toBeNull();
      expect(screen.getByText("NOT FOUND")).toBeInTheDocument();
    } finally {
      embedded = null;
    }
  });

  it("links to /commit so the ingest page is reachable by clicking", () => {
    renderHome();
    // QA7: /commit had no inbound link anywhere; the top bar deliberately
    // has no COMMIT tab, so the SESSION panel carries the link instead.
    const link = screen.getByRole("link", { name: /COMMIT_A_FILE/i });
    expect(link).toHaveAttribute("href", "/commit");
  });

  it("RESET_CONSOLE clears all hooks", async () => {
    mockedGetPublicStats.mockResolvedValue({
      nodes: 0,
      shards: 0,
      proofs: 0,
      sbts_issued: 0,
      uptime: "0s",
      uptime_seconds: 0,
    });
    renderHome();
    await userEvent.click(screen.getByRole("button", { name: /RESET_CONSOLE/i }));
    expect(hashHook.reset).toHaveBeenCalled();
    expect(proofHook.reset).toHaveBeenCalled();
    expect(fileHook.reset).toHaveBeenCalled();
    expect(auditHook.reset).toHaveBeenCalled();
    expect(redactionHook.reset).toHaveBeenCalled();
    expect(redactCreateHook.reset).toHaveBeenCalled();
  });
});
