import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// `verifyRecordExistence` stays real: path-evidence audits run the actual
// offline verifier over a Rust-generated vector, with only `fetch` stubbed.
vi.mock("../lib/api", async () => {
  const actual = await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    verifyZkProof: vi.fn(),
    verifyAnchoredExistence: vi.fn(),
  };
});
vi.mock("../lib/storage", () => ({
  getStoredApiKey: vi.fn(() => ""),
}));

import { verifyAnchoredExistence, verifyZkProof, type ZkVerifyResponse } from "../lib/api";
import { getStoredApiKey } from "../lib/storage";
import { useAuditProof } from "./useAuditProof";
import snapshotVectorsRaw from "../../../../verifiers/test_vectors/snapshot_vectors.json?raw";

const mockedVerifyZkProof = vi.mocked(verifyZkProof);
const mockedVerifyAnchored = vi.mocked(verifyAnchoredExistence);
const mockedGetStoredApiKey = vi.mocked(getStoredApiKey);

const PROOF_JSON_OBJ = { pi_a: ["1"], pi_b: [["2"]], pi_c: ["3"] };

beforeEach(() => {
  mockedVerifyZkProof.mockReset();
  mockedVerifyAnchored.mockReset();
  mockedGetStoredApiKey.mockReturnValue("");
});

afterEach(() => {
  vi.restoreAllMocks();
});

function asFile(obj: unknown, name = "bundle.json"): File {
  return new File([JSON.stringify(obj)], name, { type: "application/json" });
}

describe("useAuditProof", () => {
  it("starts in idle state with everything null", () => {
    const { result } = renderHook(() => useAuditProof());
    expect(result.current.stage).toBe("idle");
    expect(result.current.parsed).toBeNull();
    expect(result.current.result).toBeNull();
    expect(result.current.anchor).toBeNull();
    expect(result.current.error).toBeNull();
  });

  it("onBundleFile parses snake_case keys and transitions to 'ready'", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({
          circuit: "document_existence",
          proof_json: PROOF_JSON_OBJ,
          public_signals: ["1", "2", "3", "4"],
        }),
      );
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.bundleName).toBe("bundle.json");
    expect(result.current.parsed?.circuit).toBe("document_existence");
    expect(result.current.parsed?.publicSignals).toEqual(["1", "2", "3", "4"]);
    // proof object is re-serialised
    expect(JSON.parse(result.current.parsed!.proofJson)).toEqual(PROOF_JSON_OBJ);
  });

  it("onBundleFile parses camelCase keys (snarkjs raw output)", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({
          circuit: "document_existence",
          proofJson: '{"pi_a":["1"]}',
          publicSignals: ["a", "b"],
        }),
      );
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.parsed?.circuit).toBe("document_existence");
  });

  it("captures anchoring metadata fields when present", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({
          circuit: "document_existence",
          proof_json: PROOF_JSON_OBJ,
          public_signals: ["1", "2", "3", "4"],
          content_hash: "ch-aaa",
          snapshot_root: "sr-bbb",
          snapshot_index: 7,
          snapshot_size: 16,
        }),
      );
    });
    expect(result.current.parsed?.contentHash).toBe("ch-aaa");
    expect(result.current.parsed?.snapshotRoot).toBe("sr-bbb");
    expect(result.current.parsed?.snapshotIndex).toBe(7);
    expect(result.current.parsed?.snapshotSize).toBe(16);
  });

  it("rejects an unknown circuit name with a clear error", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({ circuit: "made_up_circuit", proof_json: "{}", public_signals: [] }),
      );
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/unknown circuit/i);
  });

  it("rejects a bundle missing proof_json with a clear error", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({ circuit: "document_existence", public_signals: [] }),
      );
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/proof_json/);
  });

  it("rejects a bundle whose public_signals is not an array", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(
        asFile({ circuit: "document_existence", proof_json: "{}", public_signals: "nope" }),
      );
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/public_signals/);
  });

  it("onBundleText empty input resets state to INITIAL", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText("   "));
    expect(result.current.stage).toBe("idle");
    expect(result.current.parsed).toBeNull();
  });

  it("onBundleText parses a JSON string paste", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["1", "2"],
        }),
      ),
    );
    expect(result.current.stage).toBe("ready");
    expect(result.current.parsed?.circuit).toBe("document_existence");
  });

  it("rejects a bundle for the retired non_existence circuit", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "non_existence",
          proof_json: "{}",
          public_signals: ["1", "2"],
        }),
      ),
    );
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/unknown circuit/);
    expect(result.current.parsed).toBeNull();
  });

  it("a rejected replacement paste clears the previous bundle's verdict", async () => {
    mockedVerifyZkProof.mockResolvedValue({ valid: true, circuit: "document_existence" });
    mockedVerifyAnchored.mockResolvedValue({
      valid: true,
      proofMathValid: true,
      signalsBindToSnapshot: true,
      pathVerifiedOffline: true,
      anchorWasSelfReported: true,
      reason: null,
      detail: "ok",
    });
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
          content_hash: "ab".repeat(32),
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.result?.valid).toBe(true);
    expect(result.current.anchor?.valid).toBe(true);

    // The tab renders `result` in every stage, so a verdict left behind here
    // would show as the verdict for the bundle that was just rejected.
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "non_existence",
          proof_json: "{}",
          public_signals: ["1", "2"],
        }),
      ),
    );
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/unknown circuit/);
    expect(result.current.parsed).toBeNull();
    expect(result.current.result).toBeNull();
    expect(result.current.anchor).toBeNull();

    // Nor may the discarded bundle still be audited behind the error.
    mockedVerifyZkProof.mockClear();
    await act(async () => {
      await result.current.audit();
    });
    expect(mockedVerifyZkProof).not.toHaveBeenCalled();
  });

  it("a bundle replaced mid-audit discards that audit's late response", async () => {
    // The paste field stays enabled while verifying, so the old audit's
    // response can land after the replacement has already been rejected.
    let resolveVerify!: (v: ZkVerifyResponse) => void;
    mockedVerifyZkProof.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveVerify = resolve;
        }),
    );
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
        }),
      ),
    );
    let pending!: Promise<void>;
    act(() => {
      pending = result.current.audit();
    });
    expect(result.current.stage).toBe("verifying");

    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "non_existence",
          proof_json: "{}",
          public_signals: ["1", "2"],
        }),
      ),
    );
    expect(result.current.stage).toBe("error");

    await act(async () => {
      resolveVerify({ valid: true, circuit: "document_existence" });
      await pending;
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/unknown circuit/);
    expect(result.current.result).toBeNull();
    expect(result.current.anchor).toBeNull();
  });

  it("onBundleText surfaces an error on malformed JSON", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText("not-json"));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toBeTruthy();
  });

  it("audit short-circuits when no parsed bundle is loaded", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.audit();
    });
    expect(mockedVerifyZkProof).not.toHaveBeenCalled();
    expect(result.current.stage).toBe("idle");
  });

  it("audit happy path: an unanchored bundle runs verifyZkProof, skips anchored verify", async () => {
    mockedVerifyZkProof.mockResolvedValue({ valid: true, circuit: "document_existence" });
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.result).toEqual({ valid: true, circuit: "document_existence" });
    expect(result.current.anchor).toBeNull();
    expect(mockedVerifyAnchored).not.toHaveBeenCalled();
  });

  it("audit runs anchored verify on document_existence when content_hash is present", async () => {
    mockedVerifyZkProof.mockResolvedValue({ valid: true, circuit: "document_existence" });
    mockedVerifyAnchored.mockResolvedValue({
      valid: true,
      proofMathValid: true,
      signalsBindToSnapshot: true,
      pathVerifiedOffline: true,
      anchorWasSelfReported: true,
      reason: null,
      detail: "ok",
    });
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["1", "2", "3", "4"],
          content_hash: "ch",
          snapshot_root: "sr",
          snapshot_index: 0,
          snapshot_size: 1,
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(mockedVerifyAnchored).toHaveBeenCalled();
    expect(result.current.anchor?.valid).toBe(true);
  });

  it("audit skips anchored verify when document_existence has no content_hash", async () => {
    mockedVerifyZkProof.mockResolvedValue({ valid: true, circuit: "document_existence" });
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["1", "2", "3", "4"],
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(mockedVerifyAnchored).not.toHaveBeenCalled();
    expect(result.current.anchor).toBeNull();
  });

  it("anchored verify failure is captured as anchor.valid=false (does NOT abort)", async () => {
    mockedVerifyZkProof.mockResolvedValue({ valid: true, circuit: "document_existence" });
    mockedVerifyAnchored.mockRejectedValue(new Error("snapshot endpoint 503"));
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["1", "2", "3", "4"],
          content_hash: "ch",
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    // Proof math succeeded; anchor synthesises a failed result with the err message.
    expect(result.current.result?.valid).toBe(true);
    expect(result.current.anchor?.valid).toBe(false);
    expect(result.current.anchor?.detail).toMatch(/snapshot endpoint 503/);
  });

  it("audit error from verifyZkProof lands in 'error' stage", async () => {
    mockedVerifyZkProof.mockRejectedValue(new Error("zk verify rejected"));
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/zk verify rejected/);
  });

  it("forwards the stored API key to verifyZkProof", async () => {
    mockedGetStoredApiKey.mockReturnValue("oly_stored");
    mockedVerifyZkProof.mockResolvedValue({ valid: false, circuit: "document_existence" });
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
        }),
      ),
    );
    await act(async () => {
      await result.current.audit();
    });
    expect(mockedVerifyZkProof).toHaveBeenCalledWith(expect.any(Object), "oly_stored");
  });

  it("reset returns to the initial state", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({
          circuit: "document_existence",
          proof_json: "{}",
          public_signals: ["a", "b"],
        }),
      ),
    );
    act(() => result.current.reset());
    expect(result.current.stage).toBe("idle");
    expect(result.current.parsed).toBeNull();
  });
});

describe("useAuditProof with path evidence (ADR-0045 step 4)", () => {
  interface SnapshotVector {
    name: string;
    content_hash: string;
    original_root: string;
    snapshot_root: string;
    snapshot_index: number;
    snapshot_size: number;
    path_elements_hex: string[];
    path_indices: number[];
    signature_r8x: string;
    signature_r8y: string;
    signature_s: string;
    signed_at_unix: number | null;
  }
  const fixture = JSON.parse(snapshotVectorsRaw) as {
    authority_pubkey_x: string;
    authority_pubkey_y: string;
    vectors: SnapshotVector[];
  };
  const V = fixture.vectors.find((c) => c.name === "v2_timestamped")!;

  /** The witness exactly as DOWNLOAD_PATH_EVIDENCE saves it. */
  const witness = () => ({
    contentHash: V.content_hash,
    proofId: "p1",
    shardId: "files",
    originalRoot: V.original_root,
    snapshotRoot: V.snapshot_root,
    snapshotIndex: V.snapshot_index,
    snapshotSize: V.snapshot_size,
    pathElementsHex: [...V.path_elements_hex],
    pathIndices: [...V.path_indices],
    signatureR8x: V.signature_r8x,
    signatureR8y: V.signature_r8y,
    signatureS: V.signature_s,
    signedAtUnix: V.signed_at_unix,
    serverReportsValid: true,
  });

  function stubAnchors() {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            role: "checkpoint_authority",
            windowBounds: "inclusive",
            selfReported: true,
            entries: [
              {
                pubkey: { x: fixture.authority_pubkey_x, y: fixture.authority_pubkey_y },
                role: "checkpoint_authority",
                validFrom: null,
                validUntil: null,
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      ),
    );
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("recognises a dropped witness as path evidence, not a Groth16 bundle", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(asFile(witness(), "evidence.json"));
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.parsed).toBeNull();
    expect(result.current.witness?.contentHash).toBe(V.content_hash);
  });

  it("verifies the witness offline and never calls /zk/verify", async () => {
    stubAnchors();
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(mockedVerifyZkProof).not.toHaveBeenCalled();
    expect(mockedVerifyAnchored).not.toHaveBeenCalled();
    expect(result.current.result).toBeNull();
    expect(result.current.existence?.valid).toBe(true);
    // The anchor came from the audited node, so the verdict must say so.
    expect(result.current.existence?.anchorWasSelfReported).toBe(true);
  });

  it("rejects a tampered path even when the witness claims serverReportsValid", async () => {
    stubAnchors();
    const tampered = witness();
    // Flip the first sibling's last hex digit: still well-formed hex, but the
    // path no longer folds to the signed root.
    const first = tampered.pathElementsHex[0]!;
    tampered.pathElementsHex[0] = first.slice(0, -1) + (first.endsWith("0") ? "1" : "0");
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(tampered)));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.witness?.serverReportsValid).toBe(true);
    expect(result.current.existence?.valid).toBe(false);
    expect(result.current.existence?.reason).toBe("root-mismatch");
  });

  it("rejects path evidence missing a signature field with a clear error", () => {
    const partial: Partial<ReturnType<typeof witness>> = witness();
    delete partial.signatureS;
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(partial)));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/signatureS/);
    expect(result.current.witness).toBeNull();
  });
});
