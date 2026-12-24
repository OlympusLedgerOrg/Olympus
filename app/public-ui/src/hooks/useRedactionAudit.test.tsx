import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/blake3", () => ({
  hashFile: vi.fn(),
}));
vi.mock("../lib/redactionBinding", () => ({
  verifyRedactionBundle: vi.fn(),
}));
vi.mock("../lib/api", () => ({
  getRedactionIssuerKey: vi.fn(),
}));

import { hashFile } from "../lib/blake3";
import { verifyRedactionBundle } from "../lib/redactionBinding";
import { getRedactionIssuerKey } from "../lib/api";
import { CARRIER_ARTIFACT, carrierFile } from "../test/embeddedProof";
import { useRedactionAudit } from "./useRedactionAudit";

const mockedHashFile = vi.mocked(hashFile);
const mockedVerify = vi.mocked(verifyRedactionBundle);
const mockedIssuerKey = vi.mocked(getRedactionIssuerKey);

const ISSUER = "aa".repeat(32);

function makeFile(name = "redacted.txt", content = "data") {
  return new File([content], name, { type: "text/plain" });
}

function v4Bundle(overrides: Record<string, unknown> = {}) {
  return {
    version: 4,
    original_root: "ab".repeat(32),
    format: "text-line",
    segment_count: 2,
    recipient_id: "12345",
    segments: [
      {
        segment_id: 0,
        redacted: false,
        artifact_offset: 0,
        artifact_length: 4,
        blinding_hex: "07".repeat(32),
      },
      {
        segment_id: 1,
        redacted: true,
        artifact_offset: 4,
        artifact_length: 0,
        leaf_hex: "cd".repeat(32),
      },
    ],
    nullifier: "ef".repeat(32),
    signature_hex: "00".repeat(64),
    ...overrides,
  };
}

const PQ_KEY_ID = "d9".repeat(32);

/** V5 overrides for `v4Bundle`: an slh_dsa block, no Ed25519 signature. */
function v5Overrides(): Record<string, unknown> {
  return {
    version: 5,
    signature_hex: undefined,
    segments: [
      {
        segment_id: 0,
        redacted: false,
        artifact_offset: 0,
        artifact_length: 4,
        blinding_hex: "07".repeat(32),
      },
      {
        segment_id: 1,
        redacted: true,
        artifact_offset: 4,
        artifact_length: 0,
        leaf_hex: "cd".repeat(32),
      },
    ],
    slh_dsa: {
      suite: "slh-dsa-sha2-256s",
      key_id_hex: PQ_KEY_ID,
      signature_hex: "00".repeat(29_792),
    },
  };
}

function makeBundleFile(overrides: Record<string, unknown> = {}, name = "bundle.json") {
  return new File([JSON.stringify(v4Bundle(overrides))], name, { type: "application/json" });
}

beforeEach(() => {
  mockedHashFile.mockReset();
  mockedHashFile.mockResolvedValue("ff".repeat(32));
  mockedVerify.mockReset();
  mockedVerify.mockReturnValue({ ok: true });
  // Default: no issuer key published, so the mount-time auto-fill is a no-op
  // and the issuer field stays empty for the existing assertions.
  mockedIssuerKey.mockReset();
  mockedIssuerKey.mockRejectedValue(new Error("no issuer key"));
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("useRedactionAudit", () => {
  it("starts in idle state with everything null/empty", () => {
    const { result } = renderHook(() => useRedactionAudit());
    expect(result.current.stage).toBe("idle");
    expect(result.current.fileName).toBeNull();
    expect(result.current.fileHash).toBeNull();
    expect(result.current.bundleName).toBeNull();
    expect(result.current.parsed).toBeNull();
    expect(result.current.issuerPubkeyHex).toBe("");
    expect(result.current.issuerKeyAutofilled).toBe(false);
    expect(result.current.verified).toBeNull();
    expect(result.current.error).toBeNull();
  });

  it("auto-fills the issuer key from the instance on mount", async () => {
    mockedIssuerKey.mockReset();
    mockedIssuerKey.mockResolvedValue({ ed25519PubkeyHex: ISSUER, history: [] });
    const { result } = renderHook(() => useRedactionAudit());
    await waitFor(() => {
      expect(result.current.issuerPubkeyHex).toBe(ISSUER);
    });
    expect(result.current.issuerKeyAutofilled).toBe(true);
  });

  it("does not clobber a user-supplied key that arrives before the auto-fill", async () => {
    // Issuer-key fetch resolves with a different value after user input.
    let resolveIssuerKey: (value: { ed25519PubkeyHex: string; history: [] }) => void;
    mockedIssuerKey.mockReset();
    mockedIssuerKey.mockReturnValue(
      new Promise((resolve) => {
        resolveIssuerKey = resolve;
      }),
    );
    const { result } = renderHook(() => useRedactionAudit());
    act(() => {
      result.current.setIssuerPubkey("bb".repeat(32));
    });
    // Now resolve the auto-fill with a different issuer key
    act(() => {
      resolveIssuerKey({ ed25519PubkeyHex: "cc".repeat(32), history: [] });
    });
    await waitFor(() => {
      // User-supplied value should not be clobbered by the delayed auto-fill
      expect(result.current.issuerPubkeyHex).toBe("bb".repeat(32));
      expect(result.current.issuerKeyAutofilled).toBe(false);
    });
  });

  it("onFile transitions through hashing → ready when the bundle is also loaded", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    expect(result.current.stage).toBe("idle"); // no file yet
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    expect(result.current.stage).toBe("ready");
    expect(result.current.fileHash).toBe("ff".repeat(32));
    expect(result.current.parsed?.format).toBe("text-line");
    expect(result.current.parsed?.segment_count).toBe(2);
    expect(result.current.parsed?.segments).toHaveLength(2);
  });

  it("reads the bundle out of a PDF that carries it, and audits the PDF without it", async () => {
    mockedIssuerKey.mockResolvedValue({
      ed25519PubkeyHex: ISSUER,
      history: [],
      slhDsa: null,
      slhDsaTrustedKeys: [
        { suite: "slh-dsa-sha2-256s", keyIdHex: PQ_KEY_ID, publicKeyHex: "ee".repeat(64) },
      ],
    });
    const { result } = renderHook(() => useRedactionAudit());
    await waitFor(() => expect(result.current.issuerPubkeyHex).toBe(ISSUER));
    await act(() => result.current.onFile(carrierFile(v4Bundle(v5Overrides()))));
    expect(result.current.stage).toBe("ready");
    expect(result.current.bundleName).toBe("read from the PDF");
    expect(result.current.issuerPubkeyHex).toBe("ee".repeat(64));
    await act(() => result.current.audit());
    expect(result.current.verified).toBe(true);
    expect(new TextDecoder().decode(mockedVerify.mock.calls[0][1])).toBe(CARRIER_ARTIFACT);

    // The proof belongs to that PDF: another file must not inherit it.
    await act(() => result.current.onFile(makeFile()));
    expect(result.current.parsed).toBeNull();
    expect(result.current.bundleName).toBeNull();
    expect(result.current.stage).toBe("idle");
  });

  it("keeps a bundle the auditor picked over the one inside the PDF", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(() =>
      result.current.onBundleFile(makeBundleFile({ recipient_id: "7" }, "mine.json")),
    );
    await act(() => result.current.onFile(carrierFile(v4Bundle(v5Overrides()))));
    expect(result.current.bundleName).toBe("mine.json");
    expect(result.current.parsed?.recipient_id).toBe("7");
  });

  it("rejects a legacy redaction_validity (V2) bundle with a clear message", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    const f = new File(
      [JSON.stringify({ circuit: "redaction_validity", proof_json: {}, public_signals: [] })],
      "old.json",
      { type: "application/json" },
    );
    await act(async () => {
      await result.current.onBundleFile(f);
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/V2/);
  });

  it("rejects a bundle missing the format tag", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ format: undefined }));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/format/);
  });

  it("accepts an xml-word bundle now that its verifier arm has landed", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ format: "xml-word" }));
    });
    expect(result.current.stage).toBe("idle");
    expect(result.current.error).toBeNull();
    expect(result.current.parsed?.format).toBe("xml-word");
  });

  it("rejects a bundle missing the signature", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ signature_hex: undefined }));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/signature_hex/);
  });

  it("audit short-circuits when no bundle is loaded", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.audit();
    });
    expect(mockedVerify).not.toHaveBeenCalled();
    expect(result.current.stage).toBe("idle");
  });

  it("audit errors when no issuer pubkey is provided", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/Ed25519 public key/);
    expect(mockedVerify).not.toHaveBeenCalled();
  });

  it("audit happy path: verified=true → stage=done", async () => {
    mockedVerify.mockReturnValue({ ok: true });
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    act(() => result.current.setIssuerPubkey(ISSUER));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.verified).toBe(true);
    expect(result.current.verifyReason).toBeNull();
    expect(mockedVerify).toHaveBeenCalledWith(
      expect.objectContaining({ format: "text-line" }),
      expect.any(Uint8Array),
      ISSUER,
      "text-line",
      [],
    );
  });

  it("passes a V4 bundle's version through to the verifier", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ version: 4 }));
    });
    act(() => result.current.setIssuerPubkey(ISSUER));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(mockedVerify).toHaveBeenCalledWith(
      expect.objectContaining({ version: 4, format: "text-line" }),
      expect.any(Uint8Array),
      ISSUER,
      "text-line",
      [],
    );
  });

  it("rejects a retired V3 bundle, which states no version or 3", async () => {
    for (const version of [undefined, 3]) {
      const { result } = renderHook(() => useRedactionAudit());
      await act(async () => {
        await result.current.onBundleFile(makeBundleFile({ version }));
      });
      expect(result.current.stage).toBe("error");
      expect(result.current.error).toMatch(/retired V3 redaction bundle/);
      expect(result.current.parsed).toBeNull();
    }
  });

  it("keeps the V3 message when the artifact or issuer key changes", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ version: 3 }));
    });
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    expect(result.current.error).toMatch(/retired V3 redaction bundle/);
    act(() => result.current.setIssuerPubkey(ISSUER));
    expect(result.current.error).toMatch(/retired V3 redaction bundle/);
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    expect(result.current.error).toBeNull();
    expect(result.current.stage).toBe("ready");
  });

  it("rejects a bundle stating an unknown version", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ version: 6 }));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/version/);
    expect(result.current.parsed).toBeNull();
  });

  it("audit: verified=false → done with the reason surfaced", async () => {
    mockedVerify.mockReturnValue({ ok: false, reason: "fold != original_root" });
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    act(() => result.current.setIssuerPubkey(ISSUER));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(result.current.verified).toBe(false);
    expect(result.current.verifyReason).toMatch(/fold != original_root/);
  });

  it("passes a V5 bundle to the verifier with the field's key as the SLH-DSA pin", async () => {
    const pq = "ab".repeat(64);
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile(v5Overrides()));
    });
    expect(result.current.error).toBeNull();
    expect(result.current.parsed?.slh_dsa?.key_id_hex).toBe(PQ_KEY_ID);
    expect(result.current.parsed?.signature_hex).toBeUndefined();
    act(() => result.current.setIssuerPubkey(pq));
    await act(async () => {
      await result.current.audit();
    });
    await waitFor(() => expect(result.current.stage).toBe("done"));
    expect(mockedVerify).toHaveBeenCalledWith(
      expect.objectContaining({ version: 5, format: "text-line" }),
      expect.any(Uint8Array),
      pq,
      "text-line",
      [pq],
    );
  });

  it("rejects a V5 bundle without an slh_dsa block", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ ...v5Overrides(), slh_dsa: undefined }));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/slh_dsa/);
  });

  it("rejects a V5 bundle whose signature_hex is present but not a string", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ ...v5Overrides(), signature_hex: null }));
    });
    expect(result.current.stage).toBe("error");
    expect(result.current.error).toMatch(/signature_hex/);
    expect(result.current.parsed).toBeNull();
  });

  it("asks for the SLH-DSA key when a V5 bundle has no key", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile(v5Overrides()));
    });
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.error).toMatch(/SLH-DSA public key/);
    expect(mockedVerify).not.toHaveBeenCalled();
  });

  it("auto-fills the pinned SLH-DSA key a V5 bundle names", async () => {
    const pinned = "12".repeat(64);
    mockedIssuerKey.mockReset();
    mockedIssuerKey.mockResolvedValue({
      ed25519PubkeyHex: ISSUER,
      history: [],
      slhDsa: {
        suite: "slh-dsa-sha2-256s",
        keyIdHex: "99".repeat(32),
        publicKeyHex: "34".repeat(64),
      },
      slhDsaTrustedKeys: [
        { suite: "slh-dsa-sha2-256s", keyIdHex: PQ_KEY_ID, publicKeyHex: pinned },
        { suite: "slh-dsa-sha2-256s", keyIdHex: "99".repeat(32), publicKeyHex: "34".repeat(64) },
      ],
    });
    const { result } = renderHook(() => useRedactionAudit());
    await waitFor(() => expect(result.current.issuerPubkeyHex).toBe(ISSUER));
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile(v5Overrides()));
    });
    expect(result.current.issuerPubkeyHex).toBe(pinned);
    expect(result.current.issuerKeyAutofilled).toBe(true);
    // A V4 bundle loaded next swaps the Ed25519 key back in.
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile({ version: 4 }));
    });
    expect(result.current.issuerPubkeyHex).toBe(ISSUER);
  });

  it("never replaces a typed key when a V5 bundle loads", async () => {
    mockedIssuerKey.mockReset();
    mockedIssuerKey.mockResolvedValue({
      ed25519PubkeyHex: ISSUER,
      history: [],
      slhDsa: null,
      slhDsaTrustedKeys: [
        { suite: "slh-dsa-sha2-256s", keyIdHex: PQ_KEY_ID, publicKeyHex: "12".repeat(64) },
      ],
    });
    const { result } = renderHook(() => useRedactionAudit());
    await waitFor(() => expect(result.current.issuerPubkeyHex).toBe(ISSUER));
    act(() => result.current.setIssuerPubkey("56".repeat(64)));
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile(v5Overrides()));
    });
    expect(result.current.issuerPubkeyHex).toBe("56".repeat(64));
    expect(result.current.issuerKeyAutofilled).toBe(false);
  });

  it("reset clears file + bundle + issuer key + verdict state", async () => {
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile());
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    act(() => result.current.setIssuerPubkey(ISSUER));
    act(() => result.current.reset());
    expect(result.current.stage).toBe("idle");
    expect(result.current.parsed).toBeNull();
    expect(result.current.fileHash).toBeNull();
    expect(result.current.bundleName).toBeNull();
    expect(result.current.issuerPubkeyHex).toBe("");
  });

  it("a new file selection clears the previous audit verdict (stale-result protection)", async () => {
    mockedVerify.mockReturnValue({ ok: true });
    const { result } = renderHook(() => useRedactionAudit());
    await act(async () => {
      await result.current.onFile(makeFile("first.txt"));
    });
    await act(async () => {
      await result.current.onBundleFile(makeBundleFile());
    });
    act(() => result.current.setIssuerPubkey(ISSUER));
    await act(async () => {
      await result.current.audit();
    });
    expect(result.current.verified).toBe(true);

    await act(async () => {
      await result.current.onFile(makeFile("second.txt"));
    });
    expect(result.current.verified).toBeNull();
    expect(result.current.verifyReason).toBeNull();
  });
});
