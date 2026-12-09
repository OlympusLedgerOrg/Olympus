// SPDX-License-Identifier: Apache-2.0

/** Hash verification, proof bundle verification, record detail, dataset, and
 * trust-anchored existence verify — the "verify/check something against the
 * ledger" domain. */

import type {
  HashVerificationResponse,
  ProofVerificationRequest,
  ProofVerificationResponse,
  RecordProofResponse,
  DatasetResponse,
  DatasetVerificationResponse,
} from "../types";
import { apiFetch } from "./core";
import { verifyZkProof, type ZkCircuit } from "./zk";
import {
  getMonitorProof,
  verifyRecordExistence,
  type ExistenceFailureReason,
  type TrustPubKeyWire,
} from "./monitor";

// ─── Hash verification ────────────────────────────────────────────────────────

/**
 * Verify a BLAKE3 content hash against the Olympus ledger.
 * GET /ingest/records/hash/{hash}/verify
 *
 * Requires an API key with the `verify` scope (passed via X-API-Key header).
 */
export function verifyHash(hash: string, apiKey?: string): Promise<HashVerificationResponse> {
  const headers: Record<string, string> = {};
  if (apiKey?.trim()) headers["X-API-Key"] = apiKey.trim();
  return apiFetch<HashVerificationResponse>(`/ingest/records/hash/${hash}/verify`, { headers });
}

// ─── Proof bundle verification ────────────────────────────────────────────────

/**
 * Submit a full proof bundle for server-side verification.
 * POST /ingest/proofs/verify
 */
export function verifyProofBundle(
  bundle: ProofVerificationRequest,
): Promise<ProofVerificationResponse> {
  return apiFetch<ProofVerificationResponse>("/ingest/proofs/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bundle),
  });
}

// ─── Record detail ────────────────────────────────────────────────────────────

/**
 * Fetch the full proof bundle for a specific record.
 * GET /ingest/records/{proof_id}
 */
export function getRecordProof(proofId: string): Promise<RecordProofResponse> {
  return apiFetch<RecordProofResponse>(`/ingest/records/${proofId}`);
}

// ─── Dataset ──────────────────────────────────────────────────────────────────

/**
 * Fetch full dataset detail.
 * GET /datasets/{dataset_id}
 */
export function getDataset(datasetId: string): Promise<DatasetResponse> {
  return apiFetch<DatasetResponse>(`/datasets/${datasetId}`);
}

/**
 * Run independent verification for a dataset.
 * GET /datasets/{dataset_id}/verify
 */
export function verifyDataset(datasetId: string): Promise<DatasetVerificationResponse> {
  return apiFetch<DatasetVerificationResponse>(`/datasets/${datasetId}/verify`);
}

export type PublicStatsResponse = {
  nodes: number;
  copies?: number;
  shards: number;
  proofs: number;
  sbts_issued: number;
  uptime: string;
  uptime_seconds: number;
};

export function getPublicStats(): Promise<PublicStatsResponse> {
  return apiFetch<PublicStatsResponse>("/v1/public/stats", {
    cache: "no-store",
  });
}

// ─── Trust-anchored existence verify ──────────────────────────────────────────

/**
 * Outcome of an anchored existence verify (ADR-0045 step 4).
 *
 * Composes three checks, ALL of which must pass for `valid`. The second and
 * third are now computed **locally** from the witness
 * `GET /monitor/proof/{contentHash}` serves; neither asks the server for its
 * own verdict about its own ledger, which is what ADR-0045 removes:
 *
 *   - `proofMathValid` — Groth16 verifies against the embedded vkey. Still
 *     checked while the circuit exists; ADR-0045's later steps delete it.
 *   - `signalsBindToSnapshot` — the proof's public `root`, `leafIndex` and
 *     `treeSize` match the witness's `snapshotRoot`, `snapshotIndex` and
 *     `snapshotSize`. Compared against the witness rather than a server
 *     verdict, so a proof cannot anchor to a root the operator never
 *     committed to.
 *   - `pathVerifiedOffline` — the depth-20 Poseidon path folds to that
 *     signed root and the Baby Jubjub signature verifies under an in-window
 *     `checkpoint_authority` anchor. This replaces the old `snapshotTrusted`,
 *     which was the server reporting `status: "verified"` about itself.
 */
export interface AnchoredVerifyResult {
  valid: boolean;
  proofMathValid: boolean;
  signalsBindToSnapshot: boolean;
  /** The signed path verified offline under a trust anchor. */
  pathVerifiedOffline: boolean;
  /** `true` when the trust anchor came from the audited node rather than
   *  out-of-band. The UI MUST surface this: a node that forged a snapshot
   *  would serve the key it forged under. */
  anchorWasSelfReported: boolean;
  /** Typed reason for an offline-verification failure, else `null`. */
  reason: ExistenceFailureReason | null;
  /** Concise human-readable detail aggregating any failures. */
  detail: string;
}

/**
 * Trust-anchored verify for a `document_existence` bundle.
 *
 * The proof math alone says "leaf X is at index N in a tree of root R and
 * size S" — but says nothing about whether R is a ledger root the operator
 * ever committed to. Anchoring binds R to a signed snapshot, and ADR-0045
 * step 4 makes the caller check that signature itself rather than trust the
 * server's `serverReportsValid`.
 *
 * Pass `authority` to pin an out-of-band anchor, the only mode in which the
 * verdict is evidence about an untrusted node rather than about its own
 * internal consistency.
 */
export async function verifyAnchoredExistence(
  bundle: {
    circuit: ZkCircuit;
    proofJson: string;
    publicSignals: string[];
    contentHash: string;
    snapshotRoot?: string;
    snapshotIndex?: number;
    snapshotSize?: number;
  },
  apiKey?: string,
  options: { authority?: TrustPubKeyWire } = {},
): Promise<AnchoredVerifyResult> {
  if (bundle.circuit !== "document_existence") {
    throw new Error(
      // Bundles arrive as untyped JSON, so the guard stays even though the
      // type now has a single member.
      `verifyAnchoredExistence only supports document_existence; got ${String(bundle.circuit)}`,
    );
  }

  // 1. Proof math.
  const proofMath = await verifyZkProof(
    {
      circuit: bundle.circuit,
      proofJson: bundle.proofJson,
      publicSignals: bundle.publicSignals,
    },
    apiKey,
  );

  // 2. The witness: the raw evidence, not a verdict.
  const witness = await getMonitorProof(bundle.contentHash);

  // 2a. The witness must be about the record the auditor asked for. The
  //     signature covers the witness's own content hash, and the proof's
  //     public signals bind only (root, leafIndex, treeSize), so a node can
  //     answer a request for A with record B's genuine, correctly signed
  //     witness and bundle: every other check then passes on B while the
  //     auditor believes they verified A.
  const requestedHash = bundle.contentHash.trim().toLowerCase().replace(/^0x/, "");
  const servedHash = witness.contentHash.trim().toLowerCase().replace(/^0x/, "");
  if (servedHash !== requestedHash) {
    return {
      valid: false,
      proofMathValid: proofMath.valid,
      signalsBindToSnapshot: false,
      pathVerifiedOffline: false,
      // Nothing was verified under any key, so no anchor provenance to claim.
      anchorWasSelfReported: false,
      reason: "witness-hash-mismatch",
      detail:
        `the node served a witness for ${servedHash || "(empty)"} in answer to a ` +
        `request for ${requestedHash || "(empty)"}`,
    };
  }

  // 3. Offline verification of the signed path under a trust anchor.
  const existence = await verifyRecordExistence(witness, options);

  // 4. Signal-to-witness binding, computed here rather than asked for.
  //    `document_existence` public signal order is [root, leafIndex, treeSize].
  //    The signal root is a decimal Fr and the witness root is hex, so the
  //    comparison normalises through BigInt.
  const sigRoot = (bundle.publicSignals[0] ?? "").trim();
  const sigLeafIndex = (bundle.publicSignals[1] ?? "").trim();
  const sigTreeSize = (bundle.publicSignals[2] ?? "").trim();

  let signalsBindToSnapshot = false;
  if (sigRoot && sigLeafIndex && sigTreeSize) {
    try {
      const witnessRootDec = BigInt("0x" + witness.snapshotRoot.replace(/^0x/, "")).toString();
      signalsBindToSnapshot =
        sigRoot === witnessRootDec &&
        sigLeafIndex === String(witness.snapshotIndex) &&
        sigTreeSize === String(witness.snapshotSize);
    } catch {
      signalsBindToSnapshot = false;
    }
  }

  // A bundle that states its own snapshot fields must agree too: a mismatch
  // means the bundle was altered after issuance.
  const bundleClaims: [string | undefined, string][] = [
    [bundle.snapshotRoot?.trim(), "snapshotRoot"],
    [bundle.snapshotIndex != null ? String(bundle.snapshotIndex) : undefined, "snapshotIndex"],
    [bundle.snapshotSize != null ? String(bundle.snapshotSize) : undefined, "snapshotSize"],
  ];
  if (signalsBindToSnapshot && bundleClaims[0][0] != null) {
    try {
      const claimedDec = BigInt("0x" + bundleClaims[0][0].replace(/^0x/, "")).toString();
      if (claimedDec !== sigRoot) signalsBindToSnapshot = false;
    } catch {
      signalsBindToSnapshot = false;
    }
  }
  if (signalsBindToSnapshot && bundleClaims[1][0] != null && bundleClaims[1][0] !== sigLeafIndex) {
    signalsBindToSnapshot = false;
  }
  if (signalsBindToSnapshot && bundleClaims[2][0] != null && bundleClaims[2][0] !== sigTreeSize) {
    signalsBindToSnapshot = false;
  }

  const valid = proofMath.valid && signalsBindToSnapshot && existence.valid;

  const failures: string[] = [];
  if (!proofMath.valid) failures.push("proof math invalid");
  if (!signalsBindToSnapshot) failures.push("public signals do not bind to the signed witness");
  if (!existence.valid) failures.push(`path not verified offline: ${existence.detail}`);

  return {
    valid,
    proofMathValid: proofMath.valid,
    signalsBindToSnapshot,
    pathVerifiedOffline: existence.valid,
    anchorWasSelfReported: existence.anchorWasSelfReported,
    reason: existence.reason,
    detail: valid
      ? "Proof math, signal binding, and the offline-verified signed path all check out."
      : failures.join("; "),
  };
}
