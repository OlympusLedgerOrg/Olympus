// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { AnchorReceipt } from "../../lib/api/node";
import { receiptProvenanceLabel } from "./providerProvenance";

const receipt: AnchorReceipt = {
  id: "id",
  anchor_kind: "ots",
  anchored_hash: "aa",
  checkpoint_id: "checkpoint",
  target: "https://calendar.example",
  submitted_at: "2026-12-26T04:00:00Z",
  verified_at: "2026-12-26T04:30:00Z",
  metadata: {
    bitcoin_attestation_verified: true,
    bitcoin_header_source: "chainstack-and-blockstream",
    bitcoin_provider_observation_digest: "a".repeat(64),
    bitcoin_provider_observed_at_utc: "2026-12-26T04:20:00Z",
  },
  receipt_bytes: 42,
};

describe("receipt provenance", () => {
  it("names reported providers without claiming independent full-node validation", () => {
    expect(receiptProvenanceLabel(receipt)).toContain("reported Chainstack + Blockstream");
    expect(receiptProvenanceLabel(receipt)).toContain("not independent full-node validation");
  });
  it("keeps historical receipts generic and never upgrades missing or partial provenance", () => {
    expect(receiptProvenanceLabel({ ...receipt, metadata: null })).toContain(
      "source not established",
    );
    expect(
      receiptProvenanceLabel({
        ...receipt,
        metadata: { ...receipt.metadata, bitcoin_provider_observation_digest: null },
      }),
    ).toContain("source not established");
  });
  it("does not label pending Bitcoin or unrelated RFC 3161 receipts", () => {
    expect(receiptProvenanceLabel({ ...receipt, verified_at: null })).toBeNull();
    expect(receiptProvenanceLabel({ ...receipt, anchor_kind: "rfc3161" })).toBeNull();
  });
});
