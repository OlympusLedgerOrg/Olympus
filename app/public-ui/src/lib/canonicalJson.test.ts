// SPDX-License-Identifier: Apache-2.0

/**
 * The JS wrapper in lib/canonicalJson.ts: lazy init caching, retry after a
 * failed init, and pass-through. The encoder itself runs against real WASM in
 * canonicalJson.conformance.test.ts; here the glue is mocked, as for BLAKE3.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const { mockInit, mockCanonicalize } = vi.hoisted(() => ({
  mockInit: vi.fn(),
  mockCanonicalize: vi.fn(),
}));

vi.mock("../wasm/olympus-canonical/olympus_canonical_wasm", () => ({
  default: mockInit,
  canonicalizeJson: mockCanonicalize,
}));
vi.mock("../wasm/olympus-canonical/olympus_canonical_wasm_bg.wasm?url", () => ({
  default: "blob:fake-canonical-wasm",
}));

beforeEach(() => {
  mockInit.mockReset();
  mockCanonicalize.mockReset();
  vi.resetModules();
});

describe("canonicalizeJson", () => {
  it("initializes the WASM once from its URL and returns the encoder's bytes", async () => {
    mockInit.mockResolvedValue(undefined);
    mockCanonicalize.mockReturnValue(Uint8Array.of(0x7b, 0x7d));
    const { canonicalizeJson } = await import("./canonicalJson");
    await canonicalizeJson(Uint8Array.of(0x20));
    await expect(canonicalizeJson(Uint8Array.of(0x20))).resolves.toEqual(Uint8Array.of(0x7b, 0x7d));
    expect(mockInit).toHaveBeenCalledTimes(1);
    expect(mockInit).toHaveBeenCalledWith({ module_or_path: "blob:fake-canonical-wasm" });
  });

  it("reports a failed init and retries it on the next call", async () => {
    mockInit.mockRejectedValueOnce(new Error("CompileError")).mockResolvedValue(undefined);
    mockCanonicalize.mockReturnValue(Uint8Array.of(0x31));
    const { canonicalizeJson } = await import("./canonicalJson");
    await expect(canonicalizeJson(Uint8Array.of(0x31))).rejects.toThrow(
      /Canonical-JSON WASM failed to initialize: CompileError/,
    );
    await expect(canonicalizeJson(Uint8Array.of(0x31))).resolves.toEqual(Uint8Array.of(0x31));
    expect(mockInit).toHaveBeenCalledTimes(2);
  });

  it("surfaces the encoder's refusal unchanged", async () => {
    mockInit.mockResolvedValue(undefined);
    mockCanonicalize.mockImplementation(() => {
      throw new Error("trailing data after JSON value");
    });
    const { canonicalizeJson } = await import("./canonicalJson");
    await expect(canonicalizeJson(Uint8Array.of(0x31))).rejects.toThrow(/trailing data/);
  });
});
