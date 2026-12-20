// SPDX-License-Identifier: Apache-2.0

/**
 * The committed canonical-JSON WASM against the cross-implementation suite.
 *
 * Loads the real `src/wasm/olympus-canonical` binary (not a mock) and runs
 * every row of `verifiers/test_vectors/canonicalizer_vectors.tsv`, the suite
 * `olympus_crypto::canonical` itself is gated on. A committed build that has
 * drifted from the Rust encoder, or a stale build after an encoder change,
 * fails here byte-for-byte. `hash_hex` is checked too, so the browser's
 * ledger hash for a JSON file is pinned end to end.
 */
import { blake3 } from "@noble/hashes/blake3.js";
import { beforeAll, describe, expect, it } from "vitest";

import vectorsTsv from "../../../../verifiers/test_vectors/canonicalizer_vectors.tsv?raw";
import { canonicalizeJson, initSync } from "../wasm/olympus-canonical/olympus_canonical_wasm";

/** Pinned in `crates/olympus-crypto/src/canonical.rs` too; the suite can't silently shrink. */
const EXPECTED_VECTORS = 780;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const utf8 = (s: string) => new TextEncoder().encode(s);

// The app's tsconfig carries browser types only, so Node built-ins are reached
// through untyped specifiers; vitest always runs these tests under Node.
const NODE_FS = "node:fs";
const NODE_PATH = "node:path";
const NODE_URL = "node:url";

beforeAll(async () => {
  const fs = (await import(/* @vite-ignore */ NODE_FS)) as {
    readFileSync(path: string): Uint8Array;
  };
  const path = (await import(/* @vite-ignore */ NODE_PATH)) as {
    join(...parts: string[]): string;
    dirname(p: string): string;
  };
  const url = (await import(/* @vite-ignore */ NODE_URL)) as {
    fileURLToPath(u: string): string;
  };
  // The committed binary itself, so this tests exactly the bytes the UI ships.
  // Resolved by hand: Vite rewrites a literal `new URL(path, import.meta.url)`
  // into a served-asset path, which is not a file on disk.
  const here = path.dirname(url.fileURLToPath(import.meta.url));
  const wasm = path.join(here, "..", "wasm", "olympus-canonical", "olympus_canonical_wasm_bg.wasm");
  initSync({ module: fs.readFileSync(wasm) });
});

describe("canonical-JSON WASM conformance", () => {
  it("reproduces every canonicalizer vector byte-for-byte, with its BLAKE3", () => {
    let checked = 0;
    // A Windows checkout can give the TSV CRLF endings; the last column would
    // then carry a trailing "\r" and never equal the computed hash.
    for (const line of vectorsTsv.split(/\r?\n/)) {
      if (line === "" || line.startsWith("#")) continue;
      const [group, inputHex, canonicalHex, hashHex] = line.split("\t");
      const out = canonicalizeJson(unhex(inputHex ?? ""));
      expect(hex(out), group).toBe(canonicalHex);
      expect(hex(blake3(out)), group).toBe(hashHex);
      checked += 1;
    }
    expect(checked).toBe(EXPECTED_VECTORS);
  });

  it("keeps exact decimals a JavaScript number would round", () => {
    expect(new TextDecoder().decode(canonicalizeJson(utf8("9007199254740993")))).toBe(
      "9007199254740993",
    );
  });

  // The same Unicode 17 pin as `unicode_17_tables_are_applied` in
  // `crates/olympus-crypto/src/canonical.rs`: U+05C8/U+05C9 are combining
  // marks only from Unicode 18, so a build linking newer NFC tables reorders
  // and composes these and gives the file a different hash than ingest does.
  it.each([
    ['"a\\u05c8\\u0301"', '"a\u05c8\u0301"'],
    ['{"a\\u0316\\u05c9":1}', '{"a\u0316\u05c9":1}'],
  ])("applies the Unicode 17 NFC tables to %s", (input, expected) => {
    expect(new TextDecoder().decode(canonicalizeJson(utf8(input)))).toBe(expected);
  });

  it.each([
    ['{"a":1,"a":2}', /duplicate key/],
    ['{"a":1} x', /trailing data/],
    ["[1", /parse error/],
    ["{1:2}", /keys must be strings/],
  ])("throws the encoder's reason for %j", (input, reason) => {
    expect(() => canonicalizeJson(utf8(input))).toThrow(reason);
  });

  it("throws on invalid UTF-8", () => {
    expect(() => canonicalizeJson(Uint8Array.of(0xff))).toThrow(/not valid UTF-8/);
  });
});
