import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

// `verifyRecordExistence` is real throughout: path-evidence audits run the
// actual offline verifier over Rust-generated vectors, with only `fetch`
// stubbed.
import { useAuditProof } from "./useAuditProof";
import treeVectorsRaw from "../../../../verifiers/test_vectors/snapshot_tree_vectors.json?raw";
import v6VectorsRaw from "../../../../verifiers/test_vectors/checkpoint_v6_vectors.json?raw";

/** The shape the retired `zk_bundle` route produced. */
const LEGACY_BUNDLE = {
  circuit: "document_existence",
  proof_json: { pi_a: ["1"], pi_b: [["2"]], pi_c: ["3"] },
  public_signals: ["1", "2", "3"],
  content_hash: "cd".repeat(32),
};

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
    expect(result.current.witness).toBeNull();
    expect(result.current.existence).toBeNull();
    expect(result.current.error).toBeNull();
  });

  it("refuses a dropped Groth16 bundle and names the record's path evidence", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(asFile(LEGACY_BUNDLE));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/Groth16 proof bundles are retired \(ADR-0045\)/);
    expect(result.current.error).toContain(`/monitor/proof/${LEGACY_BUNDLE.content_hash}`);
    expect(result.current.witness).toBeNull();
  });

  it("refuses a pasted bundle without a content hash with a generic pointer", () => {
    const { result } = renderHook(() => useAuditProof());
    const noHash: Partial<typeof LEGACY_BUNDLE> = { ...LEGACY_BUNDLE };
    delete noHash.content_hash;
    act(() => result.current.onBundleText(JSON.stringify(noHash)));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/retired/);
    expect(result.current.error).toMatch(/Verify tab/);
  });

  it("refuses a camelCase snarkjs-style bundle and a non_existence bundle alike", () => {
    const { result } = renderHook(() => useAuditProof());
    for (const bundle of [
      { circuitName: "document_existence", proofJson: "{}", publicSignals: ["1"] },
      { circuit: "non_existence", proof_json: "{}", public_signals: ["1", "2"] },
    ]) {
      act(() => result.current.onBundleText(JSON.stringify(bundle)));
      expect(result.current.stage).toBe("error");
      expect(result.current.error).toMatch(/retired/);
    }
  });

  it("refuses JSON that is neither path evidence nor a bundle", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify({ hello: "world" })));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/recordSiblings/);
  });

  it("onBundleText empty input resets state to INITIAL", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText("   "));
    expect(result.current.stage).toBe("idle");
    expect(result.current.witness).toBeNull();
  });

  it("onBundleText surfaces an error on malformed JSON", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText("not-json"));
    expect(result.current.stage).toBe("error");
    // The parser's own message, not one of the evidence-shape refusals.
    expect(result.current.error).toMatch(/not valid JSON/);
    expect(result.current.witness).toBeNull();
  });

  it("audit short-circuits when no evidence is loaded", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.audit();
    });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(result.current.stage).toBe("idle");
    vi.unstubAllGlobals();
  });
});

describe("useAuditProof with path evidence (ADR-0048 step 4)", () => {
  const B = JSON.parse(v6VectorsRaw).base as {
    shard_id: string;
    snapshot_root: string;
    size: number;
    signed_at_unix: number;
    prior_root: string;
    blake3_smt_root: string;
    key_id: string;
    signature: string;
    trusted_public_key: string;
    record_leaf: string;
    record_index: number;
    record_siblings: string[];
    record_bits: number[];
  };
  // Record index 1 of the same size-5 tree, with its content hash and root.
  const R = (
    JSON.parse(treeVectorsRaw) as {
      trees: {
        root: string;
        paths: { index: number; content_hash: string; original_root: string }[];
      }[];
    }
  ).trees
    .find((t) => t.root === B.snapshot_root)!
    .paths.find((p) => p.index === B.record_index)!;

  /** The witness exactly as DOWNLOAD_PATH_EVIDENCE saves it. */
  const witness = () => ({
    contentHash: R.content_hash,
    proofId: "p1",
    shardId: B.shard_id,
    originalRoot: R.original_root,
    recordLeaf: B.record_leaf,
    recordIndex: String(B.record_index),
    recordSiblings: [...B.record_siblings],
    recordBits: [...B.record_bits],
    checkpoint: {
      checkpointId: "1",
      formatVersion: "3",
      shardId: B.shard_id,
      snapshotRoot: B.snapshot_root,
      size: String(B.size),
      signedAtUnix: String(B.signed_at_unix),
      priorRoot: B.prior_root,
      blake3SmtRoot: B.blake3_smt_root,
      pqSuite: "slh-dsa-sha2-256s",
      keyIdHex: B.key_id,
      signatureHex: B.signature,
    },
    serverReportsValid: true,
    anchoring: "unanchored",
  });

  function stubAnchors() {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            suite: "slh-dsa-sha2-256s",
            windowBounds: "inclusive",
            selfReported: true,
            entries: [
              {
                keyIdHex: B.key_id,
                publicKeyHex: B.trusted_public_key,
                source: "pinned",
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

  it("recognises a dropped witness as path evidence", async () => {
    const { result } = renderHook(() => useAuditProof());
    await act(async () => {
      await result.current.onBundleFile(asFile(witness(), "evidence.json"));
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.witness?.contentHash).toBe(R.content_hash);
  });

  it("verifies the witness offline and never calls /zk/verify", async () => {
    const fetchCalls = () => vi.mocked(fetch).mock.calls.map(([url]) => String(url));
    stubAnchors();
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(fetchCalls().some((u) => u.includes("/zk/"))).toBe(false);
    expect(result.current.existence?.valid).toBe(true);
    // The anchor came from the audited node, so the verdict must say so.
    expect(result.current.existence?.anchorWasSelfReported).toBe(true);
  });

  it("uses an independently supplied pin without fetching the node's authorities", async () => {
    stubAnchors();
    const { result } = renderHook(() => useAuditProof());
    act(() => {
      result.current.onBundleText(JSON.stringify(witness()));
      result.current.onCheckpointPinChange(B.trusted_public_key);
    });
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.existence).toMatchObject({
      valid: true,
      anchorWasSelfReported: false,
      verifiedUnder: { publicKeyHex: B.trusted_public_key },
    });
    expect(fetch).not.toHaveBeenCalled();

    act(() => result.current.onCheckpointPinChange(""));
    expect(result.current.stage).toBe("ready");
    expect(result.current.existence).toBeNull();
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.existence).toMatchObject({ valid: true, anchorWasSelfReported: true });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("refuses an invalid or mismatched pin without a self-reported fallback", async () => {
    stubAnchors();
    const { result } = renderHook(() => useAuditProof());
    act(() => {
      result.current.onBundleText(JSON.stringify(witness()));
      result.current.onCheckpointPinChange(" ");
    });
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/128-character hexadecimal checkpoint public key/);
    expect(result.current.existence).toBeNull();

    act(() => result.current.onCheckpointPinChange("00".repeat(64)));
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.existence).toMatchObject({
      valid: false,
      anchorWasSelfReported: false,
      reason: "no-key-for-signer",
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("ignores an in-flight self-reported verdict if the pin changes and is cleared", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    stubAnchors();
    const anchorsFetch = vi.mocked(fetch).getMockImplementation();
    vi.mocked(fetch).mockImplementation(async (...args) => {
      await gate;
      return anchorsFetch!(...args);
    });
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    let pending!: Promise<void>;
    act(() => {
      pending = result.current.audit();
    });
    expect(result.current.stage).toBe("verifying");

    act(() => {
      result.current.onCheckpointPinChange(B.trusted_public_key);
      result.current.onCheckpointPinChange("");
    });
    await act(async () => {
      release();
      await pending;
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.existence).toBeNull();
  });

  it("rejects a tampered path even when the witness claims serverReportsValid", async () => {
    stubAnchors();
    const tampered = witness();
    // Flip the first sibling's last hex digit: still well-formed hex, but the
    // path no longer folds to the signed root.
    const first = tampered.recordSiblings[0]!;
    tampered.recordSiblings[0] = first.slice(0, -1) + (first.endsWith("0") ? "1" : "0");
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(tampered)));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.witness?.serverReportsValid).toBe(true);
    expect(result.current.existence?.valid).toBe(false);
    expect(result.current.existence?.reason).toBe("record:root_mismatch");
  });

  it("reset returns to the initial state", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    expect(result.current.stage).toBe("ready");
    act(() => result.current.reset());
    expect(result.current.stage).toBe("idle");
    expect(result.current.witness).toBeNull();
  });

  it("rejects path evidence missing a signature field with a clear error", () => {
    const partial = witness();
    const { signatureHex: _dropped, ...checkpoint } = partial.checkpoint;
    void _dropped;
    const evidence = { ...partial, checkpoint };
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(evidence)));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/checkpoint\.signatureHex/);
    expect(result.current.witness).toBeNull();
  });

  it("sends a redaction bundle to the redaction audit", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify({ version: 5, segments: [] })));
    expect(result.current.error).toMatch(/Audit a redaction/);
  });

  it("refuses Poseidon-era path evidence by name", () => {
    const { result } = renderHook(() => useAuditProof());
    act(() =>
      result.current.onBundleText(
        JSON.stringify({ contentHash: "ab".repeat(32), pathElementsHex: [], pathIndices: [] }),
      ),
    );
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/predates the BLAKE3 snapshot tree/);
  });

  it("a rejected replacement paste clears the previous evidence's verdict", async () => {
    stubAnchors();
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.existence?.valid).toBe(true);

    // The tab renders `existence` in every stage, so a verdict left behind
    // here would show as the verdict for the bundle that was just rejected.
    act(() => result.current.onBundleText(JSON.stringify(LEGACY_BUNDLE)));
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/retired/);
    expect(result.current.witness).toBeNull();
    expect(result.current.existence).toBeNull();

    // Nor may the discarded evidence still be audited behind the error.
    vi.mocked(fetch).mockClear();
    await act(async () => {
      await result.current.audit();
    });
    expect(fetch).not.toHaveBeenCalled();
    expect(result.current.stage).toBe("error");
  });

  it("evidence replaced mid-audit discards that audit's late verdict", async () => {
    // The paste field stays enabled while verifying, so the old audit's
    // anchor fetch can land after the replacement has been rejected.
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    stubAnchors();
    const anchorsFetch = vi.mocked(fetch).getMockImplementation();
    vi.mocked(fetch).mockImplementation(async (...args) => {
      await gate;
      return anchorsFetch!(...args);
    });
    const { result } = renderHook(() => useAuditProof());
    act(() => result.current.onBundleText(JSON.stringify(witness())));
    let pending!: Promise<void>;
    act(() => {
      pending = result.current.audit();
    });
    expect(result.current.stage).toBe("verifying");

    act(() => result.current.onBundleText(JSON.stringify(LEGACY_BUNDLE)));
    expect(result.current.stage).toBe("error");

    await act(async () => {
      release();
      await pending;
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/retired/);
    expect(result.current.existence).toBeNull();
  });
});
