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
  witness: null,
  existence: null,
  error: null,
  checkpointPin: "",
  onCheckpointPinChange: vi.fn(),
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

  it("offers an optional independent pin and keeps it editable during verification", () => {
    const { props } = setup({ stage: "verifying" });
    const pin = screen.getByRole("textbox", { name: "Checkpoint public key (optional)" });
    expect(pin).toHaveAccessibleDescription(/marked self-reported/i);
    expect(pin).toBeEnabled();
    const value = "ab".repeat(64);
    fireEvent.change(pin, { target: { value } });
    expect(props.onCheckpointPinChange).toHaveBeenCalledWith(value);
  });

  it("calls onBundleText when the textarea changes", () => {
    const { props } = setup();
    // userEvent.type treats `{` as a keyboard descriptor opener — use
    // fireEvent.change for the textarea-paste path instead.
    fireEvent.change(screen.getByPlaceholderText(/recordSiblings/), {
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

  const WITNESS = {
    contentHash: "ab".repeat(32),
    proofId: "p1",
    shardId: "files",
    originalRoot: "or",
    recordLeaf: "rl",
    recordIndex: "3",
    recordSiblings: [],
    recordBits: [],
    checkpoint: {
      checkpointId: "1",
      formatVersion: "3",
      shardId: "files",
      snapshotRoot: "sr",
      size: "8",
      signedAtUnix: "1",
      priorRoot: "pr",
      blake3SmtRoot: "smt",
      pqSuite: "slh-dsa-sha2-256s",
      keyIdHex: "kid",
      signatureHex: "sig",
    },
    serverReportsValid: true,
  };

  it("labels loaded path evidence and offers AUDIT_PATH", () => {
    setup({ stage: "ready", witness: WITNESS });
    expect(screen.getByText(/PATH_EVIDENCE · RECORD_INDEX 3 OF 8/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AUDIT_PATH" })).toBeEnabled();
    // Path evidence is not a Groth16 proof: no circuit or proof-math UI is shown.
    expect(screen.queryByText(/PROOF_MATH|CIRCUIT_/)).not.toBeInTheDocument();
  });

  it.each([
    [true, "self-reported by this node"],
    [false, "pinned out-of-band"],
  ])("labels a valid audit with self-reported=%s as %s", (anchorWasSelfReported, label) => {
    setup({
      stage: "done",
      witness: WITNESS,
      existence: {
        valid: true,
        reason: null,
        detail: "ok",
        verifiedUnder: { keyIdHex: "kid", publicKeyHex: "pk" },
        anchorWasSelfReported,
        serverReportsValid: true,
      },
    });
    expect(screen.getByText(`✓ Included in signed checkpoint — key ${label}`)).toBeInTheDocument();
    expect(screen.getByText("No history consistency proof in this export.")).toBeInTheDocument();
    expect(screen.getByText("External timestamp not checked by this export.")).toBeInTheDocument();
    expect(screen.queryByText(/History consistency.*satisfied/)).not.toBeInTheDocument();
  });

  it("renders PATH_UNVERIFIED with the typed reason, whatever the server reported", () => {
    setup({
      stage: "done",
      witness: WITNESS,
      existence: {
        valid: false,
        reason: "record:root_mismatch",
        detail: "path does not fold to the signed root",
        verifiedUnder: null,
        anchorWasSelfReported: true,
        serverReportsValid: true,
      },
    });
    expect(screen.getByText(/PATH_UNVERIFIED — record:root_mismatch/)).toBeInTheDocument();
    expect(screen.queryByText(/Included in signed checkpoint/)).not.toBeInTheDocument();
  });
});
