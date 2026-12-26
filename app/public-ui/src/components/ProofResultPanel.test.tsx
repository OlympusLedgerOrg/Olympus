import { render as renderBare, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", async () => {
  const actual = await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    getMonitorProof: vi.fn(),
    getCheckpointBundle: vi.fn(),
  };
});
// Spy on the real download so the DOWNLOAD_PATH_EVIDENCE tests still exercise it.
vi.mock("../lib/download", async () => {
  const actual = await vi.importActual<typeof import("../lib/download")>("../lib/download");
  return { downloadBlob: vi.fn(actual.downloadBlob) };
});

import {
  ApiError,
  getCheckpointBundle,
  getMonitorProof,
  type MonitorProofResponse,
} from "../lib/api";
import { downloadBlob } from "../lib/download";
import ProofResultPanel from "./ProofResultPanel";
import type { VerdictState } from "../lib/types";

const mockedGetMonitorProof = vi.mocked(getMonitorProof);
const mockedGetCheckpointBundle = vi.mocked(getCheckpointBundle);
const mockedDownloadBlob = vi.mocked(downloadBlob);

const render = (ui: React.ReactElement) => renderBare(ui, { wrapper: MemoryRouter });

const VALID_HASH = "ff".repeat(32);

// VerdictState.raw is typed `unknown`, so spreading `makeVerdict().raw` in
// per-test overrides errors out under strict TS. Expose the base raw object
// as a strongly-typed constant tests can extend without casts.
const BASE_RAW: Record<string, unknown> = {
  content_hash: VALID_HASH,
  proof_id: "pid-1",
  record_id: "rec-1",
  shard_id: "shard-7",
  record_type: "file",
  ledger_entry_hash: "leh-cc",
  timestamp: "2026-05-28T00:00:00Z",
  issuer: "Olympus",
  snapshot_root: "root-bb",
  snapshot_index: 4,
  snapshot_size: 5,
  evidence: `/ingest/records/hash/${VALID_HASH}/inclusion`,
  is_redacted: false,
};

function makeVerdict(overrides: Partial<VerdictState> = {}): VerdictState {
  return {
    verdict: "verified",
    displayHash: VALID_HASH,
    details: [],
    raw: BASE_RAW,
    ...overrides,
  };
}

beforeEach(() => {
  mockedGetMonitorProof.mockReset();
  mockedGetCheckpointBundle.mockReset();
  mockedDownloadBlob.mockClear();
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<ProofResultPanel>", () => {
  it("renders the verified verdict with the server's VERIFIED status", () => {
    render(<ProofResultPanel verdict={makeVerdict()} />);
    expect(
      screen.getByRole("heading", { name: /matches the record committed May 28, 2026/ }),
    ).toBeInTheDocument();
    // VALID is never shown without the checkpoint it rests on.
    expect(screen.getByText("VALID").parentElement).toHaveTextContent(
      "VALID Included in signed checkpoint root-bb",
    );
    expect(screen.getByText("SERVER_STATUS")).toBeInTheDocument();
    expect(screen.getByText("VERIFIED")).toBeInTheDocument();
  });

  it("links to the record's own page, escaping its ID", () => {
    const { unmount } = render(<ProofResultPanel verdict={makeVerdict()} />);
    expect(screen.getByRole("link", { name: "View record" })).toHaveAttribute(
      "href",
      "/record/pid-1",
    );
    unmount();
    render(<ProofResultPanel verdict={makeVerdict({ raw: { ...BASE_RAW, proof_id: "a/b" } })} />);
    expect(screen.getByRole("link", { name: "View record" })).toHaveAttribute(
      "href",
      "/record/a%2Fb",
    );
  });

  it("offers no record link for a hash that is not in the ledger", () => {
    render(
      <ProofResultPanel verdict={{ verdict: "unknown", details: [], displayHash: VALID_HASH }} />,
    );
    expect(screen.getByText("NOT FOUND")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("draws a match with no named checkpoint as unanchored, not as a pass", () => {
    const { container } = render(
      <ProofResultPanel verdict={makeVerdict({ raw: { ...BASE_RAW, snapshot_root: null } })} />,
    );
    expect(screen.queryByText("VALID")).not.toBeInTheDocument();
    expect(screen.getByText("UNANCHORED").parentElement).toHaveTextContent("no checkpoint named");
    expect(container.querySelector('[data-verdict="granted"]')).toBeNull();
  });

  it("renders the unknown verdict as NOT FOUND, distinct from pending", () => {
    render(<ProofResultPanel verdict={makeVerdict({ verdict: "unknown" })} />);
    expect(screen.getByText("NOT FOUND")).toBeInTheDocument();
  });

  it("keys the stamp to the word shown, with the words in place from the first frame", () => {
    const { container } = render(
      <ProofResultPanel verdict={makeVerdict({ raw: { ...BASE_RAW, snapshot_root: null } })} />,
    );
    // An unanchored match must not get the VALID stamp.
    expect(container.querySelector('[data-word="UNANCHORED"] .verdict-seal')).not.toBeNull();
    expect(container.querySelector('[data-word="VALID"]')).toBeNull();
    expect(screen.getByRole("heading")).toBeVisible();
  });

  it("renders the failed verdict path as INVALID with its reason", () => {
    render(<ProofResultPanel verdict={makeVerdict({ verdict: "failed" })} />);
    expect(screen.getByText("INVALID", { selector: "strong" }).parentElement).toHaveTextContent(
      "evidence contradicts its checkpoint",
    );
  });

  it("renders the core proof fields from verdict.raw", () => {
    render(<ProofResultPanel verdict={makeVerdict()} />);
    expect(screen.getByText("pid-1")).toBeInTheDocument();
    expect(screen.getByText("rec-1")).toBeInTheDocument();
    expect(screen.getByText("shard-7")).toBeInTheDocument();
    expect(screen.getByText("root-bb")).toBeInTheDocument();
    expect(screen.getByText("4 of 5")).toBeInTheDocument();
    expect(screen.getByText("leh-cc")).toBeInTheDocument();
    expect(screen.queryByText(/POSEIDON|MERKLE_ROOT/)).not.toBeInTheDocument();
    expect(screen.getByText(VALID_HASH)).toBeInTheDocument();
  });

  it("presents a claimed original as a claim, not as a verified redaction", () => {
    render(
      <ProofResultPanel
        verdict={makeVerdict({
          raw: {
            ...BASE_RAW,
            record_type: "redaction",
            original_hash: "aa".repeat(32),
            original_hash_verified: false,
          },
        })}
      />,
    );
    expect(screen.getByText(/REDACTION_CLAIMED.*NOT_VERIFIED/)).toBeInTheDocument();
    expect(screen.getByText("CLAIMED_ORIGINAL_HASH (NOT VERIFIED)")).toBeInTheDocument();
    expect(screen.getByText("redaction (claimed)")).toBeInTheDocument();
    expect(screen.queryByText(/REDACTED_DOCUMENT/)).not.toBeInTheDocument();
  });

  it("shows INVALID for a failed verdict and UNKNOWN otherwise", () => {
    const { unmount } = render(<ProofResultPanel verdict={makeVerdict({ verdict: "failed" })} />);
    expect(screen.getByText("INVALID", { selector: ".proof-merkle-badge" })).toBeInTheDocument();
    unmount();
    render(<ProofResultPanel verdict={makeVerdict({ verdict: "unknown" })} />);
    expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
  });

  it("omits the snapshot position for a Poseidon-era receipt", () => {
    render(
      <ProofResultPanel
        verdict={makeVerdict({
          raw: { ...BASE_RAW, snapshot_root: null, snapshot_index: null, snapshot_size: null },
        })}
      />,
    );
    expect(screen.queryByText("SNAPSHOT_POSITION")).not.toBeInTheDocument();
  });

  it("COPY_RECEIPT_JSON copies the server's receipt verbatim, with no self-made bundle", async () => {
    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /COPY_RECEIPT_JSON/i }));
    expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1);
    const written = vi.mocked(navigator.clipboard.writeText).mock.calls[0][0];
    expect(JSON.parse(written)).toEqual(BASE_RAW);
    // The retired olympus-proof-v1 bundle and its buttons are gone.
    expect(screen.getByRole("button", { name: /DOWNLOAD_CHECKPOINT_BUNDLE/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /VIEW_MERKLE_PATH/i })).not.toBeInTheDocument();
  });

  it("DOWNLOAD_PATH_EVIDENCE is disabled when content_hash is absent", () => {
    render(
      <ProofResultPanel
        verdict={{
          verdict: "unknown",
          details: [],
          raw: {},
        }}
      />,
    );
    expect(screen.getByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i })).toBeDisabled();
  });

  it("DOWNLOAD_PATH_EVIDENCE saves the served witness verbatim, with no Groth16 proof", async () => {
    const witness: MonitorProofResponse = {
      contentHash: VALID_HASH,
      proofId: "pid-1",
      shardId: "shard-7",
      originalRoot: "or",
      recordLeaf: "rl",
      recordIndex: "3",
      recordSiblings: Array.from({ length: 32 }, () => "00"),
      recordBits: Array.from({ length: 32 }, () => 0),
      checkpoint: {
        checkpointId: "9",
        formatVersion: "3",
        shardId: "shard-7",
        snapshotRoot: "sr",
        size: "7",
        signedAtUnix: "1700000000",
        priorRoot: "pr",
        blake3SmtRoot: "smt",
        pqSuite: "slh-dsa-sha2-256s",
        keyIdHex: "kid",
        signatureHex: "sig",
      },
      serverReportsValid: true,
    };
    mockedGetMonitorProof.mockResolvedValue(witness);
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      value: vi.fn(() => "blob:evidence"),
    });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });

    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i }));
    await waitFor(() => expect(mockedDownloadBlob).toHaveBeenCalledTimes(1));
    expect(mockedGetMonitorProof).toHaveBeenCalledWith(VALID_HASH);

    const [blob, filename] = mockedDownloadBlob.mock.calls[0];
    expect(filename).toBe("olympus-path-evidence-rec-1-7.json");
    const saved = JSON.parse(await (blob as Blob).text()) as Record<string, unknown>;
    // Exactly the witness: the auditor recognises it by `recordSiblings`,
    // and nothing Groth16-shaped rides along.
    expect(saved).toEqual(witness);
    expect(saved).not.toHaveProperty("proof_json");
    expect(saved).not.toHaveProperty("circuit");
    expect(
      await screen.findByText("No history consistency proof in this export."),
    ).toBeInTheDocument();
    expect(screen.queryByText(/History consistency.*satisfied/)).not.toBeInTheDocument();
    expect(screen.getByText("External timestamp not checked by this export.")).toBeInTheDocument();
  });

  it("DOWNLOAD_PATH_EVIDENCE surfaces the ApiError detail on failure", async () => {
    mockedGetMonitorProof.mockRejectedValue(new ApiError(404, "no committed snapshot"));

    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i }));
    expect(await screen.findByText(/no committed snapshot/)).toBeInTheDocument();
    expect(mockedDownloadBlob).not.toHaveBeenCalled();
  });

  it("DOWNLOAD_PATH_EVIDENCE surfaces plain-Error message on non-ApiError failure", async () => {
    mockedGetMonitorProof.mockRejectedValue(new Error("network timeout"));
    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /DOWNLOAD_PATH_EVIDENCE/i }));
    expect(await screen.findByText(/network timeout/)).toBeInTheDocument();
  });

  it("renders the pending verdict as unsigned, never as valid", () => {
    render(
      <ProofResultPanel
        verdict={makeVerdict({ verdict: "pending", raw: { ...BASE_RAW, status: "pending" } })}
      />,
    );
    expect(screen.getByRole("heading", { name: /recorded, but not signed yet/ })).toBeVisible();
    expect(screen.getByText(/no signed checkpoint covers it yet/)).toBeInTheDocument();
    expect(screen.queryByText("VALID")).not.toBeInTheDocument();
  });

  it("renders checkpointing-disabled pending loudly with no cadence promise", () => {
    render(
      <ProofResultPanel
        verdict={makeVerdict({
          verdict: "pending",
          raw: {
            ...BASE_RAW,
            checkpoint_interval_secs: 300,
            checkpoint_production_enabled: false,
            checkpoint_disabled_reason: "checkpoint production is disabled: no key provisioned",
          },
        })}
      />,
    );
    expect(screen.getByText(/This node is not producing checkpoints/)).toHaveTextContent(
      "no key provisioned",
    );
    expect(screen.queryByText(/Next checkpoint attempt/)).not.toBeInTheDocument();
  });

  it("renders the next-checkpoint bound when production is enabled", () => {
    render(
      <ProofResultPanel
        verdict={makeVerdict({
          verdict: "pending",
          raw: {
            ...BASE_RAW,
            checkpoint_interval_secs: 300,
            checkpoint_production_enabled: true,
            checkpoint_disabled_reason: null,
          },
        })}
      />,
    );
    expect(screen.getByText(/Next checkpoint attempt within ~5 min/)).toBeInTheDocument();
  });

  it("DOWNLOAD_CHECKPOINT_BUNDLE exports v9 and names the saved file", async () => {
    mockedGetMonitorProof.mockResolvedValue({
      contentHash: VALID_HASH,
      proofId: "pid-1",
      shardId: "shard-7",
      originalRoot: "or",
      recordLeaf: "rl",
      recordIndex: "3",
      recordSiblings: Array.from({ length: 32 }, () => "00"),
      recordBits: Array.from({ length: 32 }, () => 0),
      checkpoint: {
        checkpointId: "cp-1",
        formatVersion: "3",
        shardId: "shard-7",
        snapshotRoot: "sr",
        size: "7",
        signedAtUnix: "1700000000",
        priorRoot: "pr",
        blake3SmtRoot: "smt",
        pqSuite: "slh-dsa-sha2-256s",
        keyIdHex: "kid",
        signatureHex: "sig",
      },
      serverReportsValid: true,
    });
    mockedGetCheckpointBundle.mockResolvedValue({
      schema: "olympus-checkpoint-bundle/v9",
      anchoring: "anchored",
      consistency: { anchor_size: "0", anchor_root: "genesis", nodes: [] },
      checkpoint: { id: "cp-1", shard_id: "shard-7", size: "7" },
    });
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      value: vi.fn(() => "blob:bundle"),
    });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });

    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /DOWNLOAD_CHECKPOINT_BUNDLE/i }));
    expect(
      await screen.findByText(/Saved to olympus-checkpoint-bundle-shard-7-7\.json/),
    ).toBeInTheDocument();
    expect(mockedGetCheckpointBundle).toHaveBeenCalledWith("cp-1");
    const [blob, filename] = mockedDownloadBlob.mock.calls[0];
    expect(filename).toBe("olympus-checkpoint-bundle-shard-7-7.json");
    const saved = JSON.parse(await (blob as Blob).text()) as Record<string, unknown>;
    expect(saved.schema).toBe("olympus-checkpoint-bundle/v9");
    expect(saved.anchoring).toBe("anchored");
    expect(saved.consistency).toEqual({ anchor_size: "0", anchor_root: "genesis", nodes: [] });
    expect(
      screen.getByText(
        "History consistency proof included. Verify against your trusted checkpoint pin.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("External timestamp not checked by this export.")).toBeInTheDocument();
    expect(saved).not.toHaveProperty("ed25519");
  });

  it("DOWNLOAD_CHECKPOINT_BUNDLE surfaces a 409 by name and saves nothing", async () => {
    mockedGetMonitorProof.mockResolvedValue({
      contentHash: VALID_HASH,
      proofId: "pid-1",
      shardId: "shard-7",
      originalRoot: "or",
      recordLeaf: "rl",
      recordIndex: "3",
      recordSiblings: [],
      recordBits: [],
      checkpoint: {
        checkpointId: "cp-1",
        formatVersion: "3",
        shardId: "shard-7",
        snapshotRoot: "sr",
        size: "7",
        signedAtUnix: "1700000000",
        priorRoot: "pr",
        blake3SmtRoot: "smt",
        pqSuite: "slh-dsa-sha2-256s",
        keyIdHex: "kid",
        signatureHex: "sig",
      },
      serverReportsValid: true,
    });
    mockedGetCheckpointBundle.mockRejectedValue(
      new ApiError(409, "pre-BLAKE3 checkpoint is not bundleable"),
    );
    render(<ProofResultPanel verdict={makeVerdict()} />);
    await userEvent.click(screen.getByRole("button", { name: /DOWNLOAD_CHECKPOINT_BUNDLE/i }));
    expect(await screen.findByText(/HTTP 409: pre-BLAKE3/)).toBeInTheDocument();
    expect(mockedDownloadBlob).not.toHaveBeenCalled();
  });
});
