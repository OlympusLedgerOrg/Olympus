// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { AnchorReceipt, MonitorProofResponse } from "./api";
import { bitcoinStatus, buildProofCard, cardSvg } from "./proofCard";
import type { VerdictState } from "./types";

const ROOT = "6ad17ce3" + "0".repeat(56);
const HASH = "9f".repeat(32);
const state = (over: Partial<VerdictState> = {}, raw: object = {}): VerdictState => ({
  verdict: "verified",
  details: [],
  source: "file",
  displayHash: HASH,
  raw: { status: "verified", timestamp: "2026-12-21T23:45:00", snapshot_root: ROOT, ...raw },
  ...over,
});
const witness = (snapshotRoot = ROOT) =>
  ({
    checkpoint: { checkpointId: "cp-1", snapshotRoot, signedAtUnix: "1798000000" },
  }) as MonitorProofResponse;
const receipt = (over: Partial<AnchorReceipt> = {}): AnchorReceipt => ({
  id: "1",
  anchor_kind: "ots",
  anchored_hash: "aa",
  checkpoint_id: "cp-1",
  target: "https://calendar.example",
  submitted_at: "2026-12-22T00:00:00Z",
  verified_at: null,
  metadata: { phase: "pending" },
  receipt_bytes: 1,
  ...over,
});
const rows = (card: ReturnType<typeof buildProofCard>) => Object.fromEntries(card?.rows ?? []);

describe("buildProofCard", () => {
  it("repeats the verdict's word and names its checkpoint", () => {
    const card = buildProofCard(state(), "a.txt", witness(), [receipt()]);
    expect(card?.word).toBe("VALID");
    expect(card?.basis).toContain("Included in signed checkpoint 6ad17ce3");
    expect(rows(card)["History consistency"]).toBe("No history consistency proof in this export.");
    expect(rows(card).Checkpoint).toMatch(/^6ad17ce3….*, signed Dec \d+, 2026$/);
  });

  it("shows a pending Bitcoin timestamp as pending, never confirmed", () => {
    const card = buildProofCard(state(), "a.txt", witness(), [receipt()]);
    expect(rows(card)["External timestamp (Bitcoin)"]).toBe("Pending, not confirmed");
  });

  it("distinguishes confirmed, absent, and unknown external timestamps in the card", () => {
    const verified = receipt({ verified_at: "2026-12-22T00:00:00Z" });
    expect(
      rows(buildProofCard(state(), "a.txt", witness(), [verified]))["External timestamp (Bitcoin)"],
    ).toMatch(/^Confirmed/);
    expect(
      rows(buildProofCard(state(), "a.txt", witness(), []))["External timestamp (Bitcoin)"],
    ).toBe("No receipt found");
    expect(rows(buildProofCard(state(), "a.txt", witness()))["External timestamp (Bitcoin)"]).toBe(
      "Not checked",
    );
  });

  it("borrows no date or timestamp from a checkpoint the verdict did not name", () => {
    const card = buildProofCard(state(), "a.txt", witness("ff".repeat(32)), [
      receipt({ verified_at: "2026-12-22T00:00:00Z" }),
    ]);
    expect(rows(card).Checkpoint).not.toContain("signed");
    expect(rows(card)["External timestamp (Bitcoin)"]).toBe("Not checked");
  });

  it("says an unsigned record is unanchored and has nothing to timestamp", () => {
    const pending = state({ verdict: "pending" }, { status: "pending" });
    const card = buildProofCard(pending, "a.txt", witness(), [receipt()]);
    expect(card?.word).toBe("UNANCHORED");
    expect(rows(card).Checkpoint).toBe("No signed checkpoint covers it yet");
    expect(rows(card)["External timestamp (Bitcoin)"]).toContain("no checkpoint to timestamp");
  });

  it("makes no card for a failed, missing or unanswered check", () => {
    expect(buildProofCard(state({ verdict: "failed" }), null)).toBeNull();
    expect(buildProofCard(state({ verdict: "unknown" }), null)).toBeNull();
    const unanswered = state({ verdict: "pending" }, { status: undefined });
    expect(buildProofCard(unanswered, null)).toBeNull();
  });
});

describe("bitcoinStatus", () => {
  it("separates unread receipts from no receipt", () => {
    expect(bitcoinStatus("cp-1", undefined)).toBe("Not checked");
    expect(bitcoinStatus("cp-1", [])).toBe("No receipt found");
    expect(bitcoinStatus("cp-1", [receipt({ checkpoint_id: "cp-2" })])).toBe("No receipt found");
  });

  it("claims confirmation only for a receipt checked against a block", () => {
    const upgraded = receipt({ metadata: { phase: "upgraded" } });
    expect(bitcoinStatus("cp-1", [upgraded])).toContain("not checked");
    expect(bitcoinStatus("cp-1", [receipt({ anchor_kind: "rfc3161" })])).toMatch(/^None/);
    const checked = receipt({ verified_at: "2026-12-22T00:00:00Z" });
    expect(bitcoinStatus("cp-1", [checked])).toMatch(/^Confirmed/);
  });
});

describe("cardSvg", () => {
  it("escapes a hostile file name and stays well formed", () => {
    const card = buildProofCard(state(), `<script>"&'\u0001.txt`, witness(), []);
    const svg = cardSvg(card!);
    expect(svg).not.toContain("<script>");
    const doc = new DOMParser().parseFromString(svg, "image/svg+xml");
    expect(doc.querySelector("parsererror")).toBeNull();
  });

  it("carries the whole hash, and no link or image", () => {
    const svg = cardSvg(buildProofCard(state(), "a.txt", witness(), [])!);
    expect(svg).toContain(HASH.slice(0, 32));
    expect(svg).toContain(HASH.slice(32));
    expect(svg).not.toMatch(/href|<image|<a /);
  });
});
