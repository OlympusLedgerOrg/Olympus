// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { AnchorReceipt } from "../../lib/api/node";

/** This node matches an operator-pinned header. A sidecar reports its origin;
 * it cannot independently prove that a provider actually made the response. */
export function receiptProvenanceLabel(receipt: AnchorReceipt): string | null {
  if (receipt.anchor_kind !== "ots" || !receipt.verified_at) return null;
  const m = receipt.metadata;
  if (
    m?.bitcoin_attestation_verified === true &&
    m.bitcoin_header_source === "chainstack-and-blockstream" &&
    typeof m.bitcoin_provider_observation_digest === "string" &&
    /^[0-9a-f]{64}$/.test(m.bitcoin_provider_observation_digest) &&
    typeof m.bitcoin_provider_observed_at_utc === "string" &&
    Number.isFinite(Date.parse(m.bitcoin_provider_observed_at_utc))
  ) {
    return "Operator-pinned header · reported Chainstack + Blockstream agreement (not independent full-node validation)";
  }
  return "Operator-pinned header · source not established";
}
