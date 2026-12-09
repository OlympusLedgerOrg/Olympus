import { fireEvent, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import AuditProofTab from "./AuditProofTab";
import { renderWithSkin } from "../__tests__/render";

type AuditProofTabProps = ComponentProps<typeof AuditProofTab>;

const baseProps: AuditProofTabProps = {
  stage: "idle",
  bundleName: null,
  parsed: null,
  witness: null,
  result: null,
  anchor: null,
  existence: null,
  error: null,
  onBundleFile: vi.fn(),
  onBundleText: vi.fn(),
  onAudit: vi.fn(),
  onReset: vi.fn(),
};

function setup(overrides: Partial<AuditProofTabProps> = {}) {
  const props: AuditProofTabProps = { ...baseProps, ...overrides };
  return { props, ...renderWithSkin(<AuditProofTab {...props} />) };
}

describe("<AuditProofTab>", () => {
  it("renders the drop zone with the empty-state prompt", () => {
    setup();
    expect(screen.getByRole("region", { name: /Drop proof evidence/i })).toBeInTheDocument();
    expect(screen.getByText(/DROP_PATH_EVIDENCE\.json HERE/i)).toBeInTheDocument();
  });

  it("shows the bundleName once a file is loaded", () => {
    setup({ stage: "ready", bundleName: "proof-existence.json" });
    expect(screen.getByText("proof-existence.json")).toBeInTheDocument();
  });

  it("shows CIRCUIT_<name> and public-signal count once parsed", () => {
    setup({
      stage: "ready",
      bundleName: "p.json",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["r", "l", "i", "t"],
      },
    });
    expect(screen.getByText(/CIRCUIT_/)).toBeInTheDocument();
    expect(screen.getByText(/DOCUMENT_EXISTENCE/)).toBeInTheDocument();
    expect(screen.getByText(/4 PUBLIC_SIGNALS/)).toBeInTheDocument();
  });

  it("calls onBundleText when the textarea changes", () => {
    const { props } = setup();
    // userEvent.type treats `{` as a keyboard descriptor opener — use
    // fireEvent.change for the textarea-paste path instead.
    fireEvent.change(screen.getByPlaceholderText(/pathElementsHex/), {
      target: { value: '{"circuit":"document_existence"}' },
    });
    expect(props.onBundleText).toHaveBeenCalledWith('{"circuit":"document_existence"}');
  });

  it("calls onBundleFile when a file is dropped on the region", () => {
    const { props } = setup();
    const region = screen.getByRole("region", { name: /Drop proof evidence/i });
    const file = new File(["{}"], "p.json", { type: "application/json" });
    fireEvent.dragOver(region);
    fireEvent.drop(region, { dataTransfer: { files: [file] } });
    expect(props.onBundleFile).toHaveBeenCalledWith(file);
  });

  it("clicking the bundle button opens the hidden file input (no crash)", async () => {
    setup();
    // Just verify the button is rendered + clickable; jsdom can't simulate
    // the OS file picker, but the click handler must not throw.
    const btn = screen.getByRole("button", { name: /PROOF EVIDENCE/i });
    await userEvent.click(btn);
    expect(btn).toBeInTheDocument();
  });

  it("renders the error banner when error is set", () => {
    setup({ error: "Malformed proof bundle" });
    expect(screen.getByText(/Malformed proof bundle/)).toBeInTheDocument();
  });

  it("renders PROOF_MATH_VALID when result.valid is true", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["a", "b", "c", "d"],
      },
      result: { valid: true, circuit: "document_existence" },
      anchor: null,
    });
    expect(screen.getByText(/PROOF_MATH_VALID/)).toBeInTheDocument();
    // No content_hash → anchor is null → ANCHOR_UNCHECKED branch
    expect(screen.getByText(/ANCHOR_UNCHECKED/)).toBeInTheDocument();
  });

  it("renders PROOF_MATH_INVALID when result.valid is false", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["r", "l", "i", "s"],
      },
      result: { valid: false, circuit: "document_existence" },
      anchor: null,
    });
    expect(screen.getByText(/PROOF_MATH_INVALID/)).toBeInTheDocument();
  });

  it("renders PATH_VERIFIED_OFFLINE, and says the anchor was self-reported", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["a", "b", "c", "d"],
        contentHash: "ch",
      },
      result: { valid: true, circuit: "document_existence" },
      anchor: {
        valid: true,
        proofMathValid: true,
        detail: "ok",
        signalsBindToSnapshot: true,
        pathVerifiedOffline: true,
        anchorWasSelfReported: true,
        reason: null,
      },
    });
    // The verdict must say the anchor came from the audited node: a node that
    // forged a snapshot would serve the key it forged under, so a bare "✓"
    // would overstate what was proved.
    expect(screen.getByText(/PATH_VERIFIED_OFFLINE/)).toBeInTheDocument();
    expect(screen.getByText(/anchor self-reported by this node/)).toBeInTheDocument();
  });

  it("says the anchor was pinned out-of-band when it was", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["a", "b", "c", "d"],
        contentHash: "ch",
      },
      result: { valid: true, circuit: "document_existence" },
      anchor: {
        valid: true,
        proofMathValid: true,
        detail: "ok",
        signalsBindToSnapshot: true,
        pathVerifiedOffline: true,
        anchorWasSelfReported: false,
        reason: null,
      },
    });
    expect(screen.getByText(/anchor pinned out-of-band/)).toBeInTheDocument();
  });

  it("names the typed reason when the offline path verification failed", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["a", "b", "c", "d"],
        contentHash: "ch",
      },
      result: { valid: true, circuit: "document_existence" },
      anchor: {
        valid: false,
        proofMathValid: true,
        detail: "path not verified offline: folded root does not equal the signed snapshotRoot",
        signalsBindToSnapshot: true,
        pathVerifiedOffline: false,
        anchorWasSelfReported: true,
        reason: "root-mismatch",
      },
    });
    expect(screen.getByText(/ANCHOR_FAILED/)).toBeInTheDocument();
    expect(screen.getByText(/path unverified: root-mismatch/)).toBeInTheDocument();
  });

  it("renders ANCHOR_FAILED with the failure reason chips when anchor.valid is false", () => {
    setup({
      stage: "done",
      parsed: {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: ["a", "b", "c", "d"],
        contentHash: "ch",
      },
      result: { valid: true, circuit: "document_existence" },
      anchor: {
        valid: false,
        proofMathValid: true,
        detail: "signals don't bind to any stored snapshot",
        signalsBindToSnapshot: false,
        pathVerifiedOffline: true,
        anchorWasSelfReported: true,
        reason: null,
      },
    });
    expect(screen.getByText(/ANCHOR_FAILED/)).toBeInTheDocument();
    expect(screen.getByText(/signals don't bind/)).toBeInTheDocument();
  });

  const WITNESS = {
    contentHash: "ab".repeat(32),
    proofId: "p1",
    shardId: "files",
    originalRoot: "or",
    snapshotRoot: "sr",
    snapshotIndex: 3,
    snapshotSize: 8,
    pathElementsHex: [],
    pathIndices: [],
    signatureR8x: "x",
    signatureR8y: "y",
    signatureS: "s",
    signedAtUnix: 1,
    serverReportsValid: true,
  };

  it("labels loaded path evidence and offers AUDIT_PATH", () => {
    setup({ stage: "ready", witness: WITNESS });
    expect(screen.getByText(/PATH_EVIDENCE · SNAPSHOT_INDEX 3 OF 8/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AUDIT_PATH" })).toBeEnabled();
    // Path evidence is not a Groth16 proof: no proof-math verdict is shown.
    expect(screen.queryByText(/PROOF_MATH/)).not.toBeInTheDocument();
  });

  it("renders PATH_VERIFIED_OFFLINE for verified path evidence, naming a self-reported anchor", () => {
    setup({
      stage: "done",
      witness: WITNESS,
      existence: {
        valid: true,
        reason: null,
        detail: "ok",
        verifiedUnder: { x: "1", y: "2" },
        anchorWasSelfReported: true,
        serverReportsValid: true,
      },
    });
    expect(
      screen.getByText("✓ PATH_VERIFIED_OFFLINE — anchor self-reported by this node"),
    ).toBeInTheDocument();
  });

  it("renders PATH_UNVERIFIED with the typed reason, whatever the server reported", () => {
    setup({
      stage: "done",
      witness: WITNESS,
      existence: {
        valid: false,
        reason: "root-mismatch",
        detail: "path does not fold to the signed root",
        verifiedUnder: null,
        anchorWasSelfReported: true,
        serverReportsValid: true,
      },
    });
    expect(screen.getByText(/PATH_UNVERIFIED — root-mismatch/)).toBeInTheDocument();
    expect(screen.queryByText(/PATH_VERIFIED_OFFLINE/)).not.toBeInTheDocument();
  });
});
