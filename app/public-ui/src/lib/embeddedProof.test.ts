// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { endsWithProof, splitEmbeddedProof } from "./embeddedProof";

const enc = (s: string) => new TextEncoder().encode(s);
const ARTIFACT = "%PDF-1.7\nstartxref\r\n9\r\n%%EOF\r\n";
// The bytes `embedded.rs::layout_is_pinned` asserts the writer produces.
const CARRIER =
  ARTIFACT +
  "\n%OLYMPUS-REDACTION-PROOF-V1 30\n" +
  "%eyJhIjoieHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4\n" +
  "%eHh4eHh4eHh4In0=\n" +
  "%OLYMPUS-REDACTION-PROOF-END\nstartxref\n9\n%%EOF\n";

describe("splitEmbeddedProof", () => {
  it("reads back what the server writes", async () => {
    const proof = splitEmbeddedProof(enc(CARRIER));
    expect(proof?.bundle).toEqual({ a: "x".repeat(60) });
    expect(new TextDecoder().decode(proof?.artifact)).toBe(ARTIFACT);
    expect(await endsWithProof(new File([CARRIER], "a.pdf"))).toBe(true);
  });

  it("finds nothing in a plain PDF, or in one with bytes after the proof", async () => {
    for (const text of [ARTIFACT, `${CARRIER}more`, ""]) {
      expect(splitEmbeddedProof(enc(text))).toBeNull();
      expect(await endsWithProof(new File([text], "a.pdf"))).toBe(false);
    }
  });

  it.each([
    ["bytes slipped in before the proof", CARRIER.replace("\n%OLYMPUS", "\nx\n%OLYMPUS")],
    ["a comment slipped into the proof", CARRIER.replace("%eHh4", "%\n%eHh4")],
    ["a visible line in the proof", CARRIER.replace("\n%eHh4", "\neHh4")],
    [
      "a closing startxref that opens another document",
      CARRIER.replace("startxref\n9", "startxref\n8"),
    ],
    ["a proof that is not JSON", CARRIER.replace("%eyJh", "%AAAA")],
    ["no header", CARRIER.replace("PROOF-V1", "PROOF-V9")],
  ])("refuses %s", (_name, text) => {
    expect(() => splitEmbeddedProof(enc(text))).toThrow(/changed after it was redacted/);
  });
});
