// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/redactionBinding", () => ({ verifyRedactionBundle: vi.fn() }));
vi.mock("../lib/api", () => ({ getRedactionIssuerKey: vi.fn() }));

import { getRedactionIssuerKey } from "../lib/api";
import { verifyRedactionBundle } from "../lib/redactionBinding";
import { CARRIER_ARTIFACT, carrierFile } from "../test/embeddedProof";
import { useEmbeddedRedaction } from "./useEmbeddedRedaction";

const verify = vi.mocked(verifyRedactionBundle);
const issuerKey = vi.mocked(getRedactionIssuerKey);
const KEY_ID = "d9".repeat(32);
const PIN = { suite: "slh-dsa-sha2-256s", keyIdHex: KEY_ID, publicKeyHex: "ee".repeat(64) };
const BUNDLE = {
  version: 5,
  original_root: "ab".repeat(32),
  format: "pdf-object",
  segment_count: 0,
  recipient_id: "1",
  segments: [],
  nullifier: "ef".repeat(32),
  slh_dsa: { suite: PIN.suite, key_id_hex: KEY_ID, signature_hex: "00" },
};

const pins = (slhDsaTrustedKeys: (typeof PIN)[]) =>
  issuerKey.mockResolvedValue({
    ed25519PubkeyHex: "",
    history: [],
    slhDsa: null,
    slhDsaTrustedKeys,
  });

async function settle(file: File) {
  const { result } = renderHook(() => useEmbeddedRedaction(file));
  await waitFor(() => {
    expect(result.current).not.toBeNull();
    expect(result.current?.status).not.toBe("checking");
  });
  return result.current;
}

beforeEach(() => {
  verify.mockReset().mockReturnValue({ ok: true });
  issuerKey.mockReset();
  pins([PIN]);
});

describe("useEmbeddedRedaction", () => {
  it("checks the artifact alone, under the keys the node pins", async () => {
    expect(await settle(carrierFile(BUNDLE))).toMatchObject({ status: "genuine" });
    const [, artifact, , format, keys] = verify.mock.calls[0];
    expect(new TextDecoder().decode(artifact)).toBe(CARRIER_ARTIFACT);
    expect(format).toBe("pdf-object");
    expect(keys).toEqual([PIN.publicKeyHex]);
  });

  it("does not trust the key a proof names unless the node pins it", async () => {
    pins([]);
    expect(await settle(carrierFile(BUNDLE))).toEqual({ status: "unknown-issuer", keyId: KEY_ID });
    expect(verify).not.toHaveBeenCalled();
  });

  it("reports a proof that fails, and one it cannot read, as rejected", async () => {
    verify.mockReturnValue({ ok: false, reason: "fold != original_root" });
    expect(await settle(carrierFile(BUNDLE))).toEqual({
      status: "rejected",
      reason: "fold != original_root",
    });
    verify.mockClear();
    expect(await settle(carrierFile({ version: 5 }))).toEqual({
      status: "rejected",
      reason: expect.stringMatching(/missing a valid 'format' tag/),
    });
    expect(verify).not.toHaveBeenCalled();
  });

  it("says unchecked, not rejected, when the node's keys cannot be read", async () => {
    issuerKey.mockRejectedValue(new Error("offline"));
    expect(await settle(carrierFile(BUNDLE))).toEqual({ status: "unchecked", reason: "offline" });
  });

  it("stays silent for a file with no proof, and drops an answer with its file", async () => {
    const { result, rerender } = renderHook(({ file }) => useEmbeddedRedaction(file), {
      initialProps: { file: carrierFile(BUNDLE) },
    });
    await waitFor(() => expect(result.current?.status).toBe("genuine"));
    rerender({ file: new File(["plain"], "a.txt") });
    expect(result.current).toBeNull();
  });
});
