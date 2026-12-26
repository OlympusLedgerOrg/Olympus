// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { Verdict, VerdictState } from "./types";
import { describeVerdict } from "./verdictCopy";

const ROOT = "6ad17ce3" + "0".repeat(50) + "f99401";
const raw = { status: "verified", timestamp: "2026-12-21T23:45:00", snapshot_root: ROOT };
const say = (verdict: Verdict, over: object = {}, source: VerdictState["source"] = "file") =>
  describeVerdict({ verdict, source, raw: { ...raw, ...over } });

describe("describeVerdict", () => {
  it("names the checkpoint whenever it says VALID", () => {
    const copy = say("verified");
    expect(copy.word).toBe("VALID");
    expect(copy.basis).toBe("Included in signed checkpoint 6ad17ce3…f99401");
    expect(copy.headline).toBe("This file matches the record committed Dec 21, 2026");
  });

  it("refuses VALID when the node names no checkpoint, and says that is why", () => {
    for (const snapshot_root of [null, "", undefined]) {
      const copy = say("verified", { snapshot_root });
      expect(copy.word).toBe("UNANCHORED");
      expect(copy.basis).toBe("no checkpoint named");
    }
  });

  it("does not present the node's own date as an outside timestamp", () => {
    expect(say("verified").meaning).toContain("an outside timestamp is not checked here");
  });

  it("omits a date it cannot read", () => {
    expect(say("verified", { timestamp: "soon" }).headline).toBe(
      "This file matches a record in the ledger",
    );
  });

  it("says a pending record is unsigned, never valid or confirmed", () => {
    // An ingest-time root is not an anchor, so it must not be named as one.
    const copy = say("pending", { status: "pending" });
    expect(copy.word).toBe("UNANCHORED");
    expect(copy.basis).toBe("no signed checkpoint covers it yet");
    expect(Object.values(copy).join(" ")).not.toMatch(/\bvalid\b|confirmed|6ad17ce3/i);
  });

  it("does not claim a record is unsigned before the checkpoint answer arrives", () => {
    const copy = say("pending", { status: undefined });
    expect(copy.basis).toBe("checkpoint not checked");
    expect(copy.headline).not.toMatch(/not signed/);
  });

  it("says INVALID is the ledger's fault, not evidence the file changed", () => {
    const copy = say("failed");
    expect(copy.word).toBe("INVALID");
    expect(copy.basis).toBe("evidence contradicts its checkpoint");
    expect(copy.meaning).toContain("does not show that your file changed");
  });

  it("keeps an unknown hash apart from an invalid record", () => {
    const copy = say("unknown", {}, "hash");
    expect(copy.word).toBe("NOT FOUND");
    expect(copy.headline).toBe("This hash is not in this ledger");
    expect(copy.meaning).toContain("does not show the file was changed");
  });
});
