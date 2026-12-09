// SPDX-License-Identifier: Apache-2.0

/**
 * Which bytes `hashFileForLedger` hashes. BLAKE3 and the canonicalizer are
 * mocked (each has its own tests against real WASM); this pins the routing:
 * declared JSON is hashed in canonical form with the raw hash alongside, every
 * other file is hashed raw, and what ingest refuses is refused here first.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const { mockHashBytes, mockHashFile, mockCanonicalize } = vi.hoisted(() => ({
  mockHashBytes: vi.fn(),
  mockHashFile: vi.fn(),
  mockCanonicalize: vi.fn(),
}));

vi.mock("./blake3", () => ({ hashBytes: mockHashBytes, hashFile: mockHashFile }));
vi.mock("./canonicalJson", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./canonicalJson")>()),
  canonicalizeJson: mockCanonicalize,
}));

import { declaresJson, JSON_CANONICALIZE_MAX_BYTES } from "./canonicalJson";
import { hashFileForLedger } from "./ledgerHash";

const text = (b: Uint8Array) => new TextDecoder().decode(b);

beforeEach(() => {
  mockHashBytes.mockReset().mockImplementation(async (b: Uint8Array) => `hash(${text(b)})`);
  mockHashFile.mockReset().mockResolvedValue("raw-file-hash");
  mockCanonicalize.mockReset().mockImplementation(async () => new TextEncoder().encode("{}"));
});

describe("declaresJson", () => {
  // Same cases as the server's `json_is_declared_by_content_type_or_file_name_only`.
  it.each([
    [{ type: "application/json", name: "x" }, true],
    [{ type: "Application/JSON; charset=utf-8", name: "x" }, true],
    [{ type: "application/ld+json", name: "x" }, true],
    [{ type: "", name: "Record.JSON" }, true],
    [{ type: "", name: "x" }, false],
    [{ type: "text/plain", name: "a.txt" }, false],
    [{ type: "text/plain", name: "a.json.txt" }, false],
  ])("%j -> %s", (file, expected) => {
    expect(declaresJson(file)).toBe(expected);
  });
});

describe("hashFileForLedger", () => {
  it("hashes an undeclared file's raw bytes and never canonicalizes it", async () => {
    const file = new File(['{ "a": 1 }'], "data.txt", { type: "text/plain" });
    await expect(hashFileForLedger(file)).resolves.toEqual({
      hash: "raw-file-hash",
      canonicalized: false,
    });
    expect(mockCanonicalize).not.toHaveBeenCalled();
  });

  it("hashes declared JSON in canonical form and keeps the raw hash", async () => {
    const file = new File(['{ "a": 1 }'], "record.json");
    const onProgress = vi.fn();
    await expect(hashFileForLedger(file, onProgress)).resolves.toEqual({
      hash: "hash({})",
      canonicalized: true,
      rawHash: 'hash({ "a": 1 })',
    });
    expect(text(mockCanonicalize.mock.calls[0]?.[0] as Uint8Array)).toBe('{ "a": 1 }');
    expect(mockHashFile).not.toHaveBeenCalled();
    expect(onProgress).toHaveBeenLastCalledWith(100);
  });

  it("refuses declared JSON that does not canonicalize, as ingest's 422", async () => {
    mockCanonicalize.mockRejectedValue(new Error('duplicate key after NFC: "a"'));
    const file = new File(['{"a":1,"a":2}'], "dup.json");
    await expect(hashFileForLedger(file)).rejects.toThrow(/duplicate key.*\(422\)/);
    expect(mockHashBytes).not.toHaveBeenCalled();
  });

  it("refuses declared JSON over the canonicalization cap, as ingest does", async () => {
    const file = new File([new Uint8Array(JSON_CANONICALIZE_MAX_BYTES + 1)], "big.json");
    await expect(hashFileForLedger(file)).rejects.toThrow(
      /canonicalization limit, so ingest refuses it\./,
    );
    expect(mockCanonicalize).not.toHaveBeenCalled();
  });
});
