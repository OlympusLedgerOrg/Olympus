// SPDX-License-Identifier: Apache-2.0

/**
 * Monitor endpoints for **fully offline record-existence verification**
 * (ADR-0045 step 4).
 *
 * The auditor's old path asked the server for its own verdict about its own
 * ledger: `POST /ingest/proofs/verify` returned `status: "verified"` and the
 * UI believed it. ADR-0045 replaces that with evidence the caller checks
 * itself — fold the depth-20 Poseidon path, derive the index from the path
 * bits, and verify the Baby Jubjub signature under a pinned authority key.
 *
 * Two endpoints supply the halves:
 *
 * - `GET /monitor/proof/{contentHash}` — the witness (leaf, 20 siblings,
 *   direction bits, signature, signing time).
 * - `GET /monitor/checkpoint-authorities` — the `checkpoint_authority`-role
 *   trust anchors with their validity windows.
 *
 * **The anchors are self-reported.** They come from the node being audited,
 * so on their own they prove only internal consistency: a node that forged a
 * snapshot would serve the key it forged under. The response says so
 * (`selfReported: true`), but that flag is the node's own claim and is never
 * what this module reports: `anchorWasSelfReported` is derived from where the
 * key actually came from — `true` whenever it was fetched from the node, even
 * if the node answered `selfReported: false` — so a node cannot dress its own
 * key up as an out-of-band one. `verifyRecordExistence` returns it so a caller
 * can surface it, and accepts an out-of-band `authority` to pin instead. That
 * mirrors `getRedactionIssuerKey`'s caveat and how `useRedactionAudit`
 * already treats an autofilled issuer key.
 *
 * `serverReportsValid` on the witness is deliberately **not** consulted here.
 * It is the server's own opinion; the point of this module is to recompute it.
 */

import { apiFetch } from "./core";
import { verifySnapshot, type LedgerSnapshot, type SnapshotFailureReason } from "../ledgerSnapshot";

/**
 * The ADR-0041 wire tag of the role that signs ledger snapshots.
 *
 * Mirrors `TrustRole::CheckpointAuthority.wire_tag()`
 * (`crates/olympus-crypto/src/trust_list.rs`), which is frozen because it is
 * covered by the trust-snapshot digest. Entries carrying any other role are
 * dropped: the filter is fail-closed, because accepting a snapshot signature
 * from a credential- or revocation-authority key would cross a role boundary
 * the trust list exists to keep.
 */
export const CHECKPOINT_AUTHORITY_ROLE = "checkpoint_authority";

/**
 * The only `windowBounds` convention this client understands.
 *
 * The server states the convention on the wire instead of leaving it implicit
 * precisely because ADR-0041's own windows are half-open while these are
 * inclusive, and the difference is an off-by-one at the exact boundary the
 * window adjudicates. So an unrecognised value is refused rather than
 * guessed — see `coversSigningTime`.
 */
export const WINDOW_BOUNDS_INCLUSIVE = "inclusive";

/** Baby Jubjub public coordinates, 64-char lowercase hex each. */
export interface TrustPubKeyWire {
  x: string;
  y: string;
}

/** One `checkpoint_authority`-role anchor from `GET /monitor/checkpoint-authorities`. */
export interface CheckpointAuthorityEntry {
  pubkey: TrustPubKeyWire;
  /** Always `CHECKPOINT_AUTHORITY_ROLE`; carried per entry so the scope stays
   *  attached to the key rather than to the envelope it arrived in. */
  role: string;
  /** Earliest signing time accepted, Unix seconds, **inclusive**. `null` = unbounded. */
  validFrom: number | null;
  /** Latest signing time accepted, Unix seconds, **inclusive**. `null` = unbounded.
   *  A past value marks a retired key, still served so snapshots signed inside
   *  its window keep verifying. */
  validUntil: number | null;
}

/** Response of `GET /monitor/checkpoint-authorities`. */
export interface CheckpointAuthoritiesResponse {
  role: string;
  /** Bound convention for `validFrom` / `validUntil`. See `WINDOW_BOUNDS_INCLUSIVE`. */
  windowBounds: string;
  /** Always `true` — these keys are reported by the node being audited. */
  selfReported: boolean;
  entries: CheckpointAuthorityEntry[];
}

/**
 * Response of `GET /monitor/proof/{contentHash}` — the raw existence witness.
 *
 * Extends `LedgerSnapshot` (the subset `verifySnapshot` consumes) with the
 * record identity and the server's own verdict.
 */
export interface MonitorProofResponse extends LedgerSnapshot {
  contentHash: string;
  proofId: string;
  shardId: string;
  /** The snapshot leaf: this record's own chunk-tree root. */
  originalRoot: string;
  /** The server's opinion of its own witness. Never consulted by
   *  `verifyRecordExistence`; present so a caller can compare verdicts. */
  serverReportsValid: boolean;
}

/** Why `verifyRecordExistence` refused, or `null` when it verified. */
export type ExistenceFailureReason =
  | "no-authorities"
  | "unknown-window-bounds"
  | "no-authority-in-window"
  | "witness-hash-mismatch"
  | SnapshotFailureReason;

export interface RecordExistenceResult {
  valid: boolean;
  reason: ExistenceFailureReason | null;
  /** Human-readable detail. Never the sole basis for a decision; read `valid`. */
  detail: string;
  /** The anchor the witness verified under, or `null` if none did. */
  verifiedUnder: TrustPubKeyWire | null;
  /** `true` when the anchor came from the audited node rather than out-of-band.
   *  A caller MUST surface this: see the module docs' trust note. */
  anchorWasSelfReported: boolean;
  /** The server's own verdict, for comparison only. */
  serverReportsValid: boolean;
}

/** Fetch the existence witness for a record. */
export function getMonitorProof(contentHash: string): Promise<MonitorProofResponse> {
  const hash = contentHash.trim().toLowerCase();
  return apiFetch<MonitorProofResponse>(`/monitor/proof/${encodeURIComponent(hash)}`, {
    cache: "no-store",
  });
}

/** Fetch this node's self-reported `checkpoint_authority` trust anchors. */
export function getCheckpointAuthorities(): Promise<CheckpointAuthoritiesResponse> {
  return apiFetch<CheckpointAuthoritiesResponse>("/monitor/checkpoint-authorities", {
    cache: "no-store",
  });
}

/**
 * Whether `entry` is accepted for a snapshot signed at `signedAtUnix`.
 *
 * Bounds are **inclusive at both ends**, matching the server's stated
 * convention and `issuer.covers(signed_at)` in `api::monitor::proof`. A V1
 * snapshot carries no signing time (`signedAtUnix` is `null`); it predates
 * timestamped signing, so there is no time to adjudicate and only an
 * unbounded-start entry can cover it — a windowed key would otherwise be
 * silently applied outside the window it was issued for.
 */
export function coversSigningTime(
  entry: CheckpointAuthorityEntry,
  signedAtUnix: number | null,
): boolean {
  if (entry.role !== CHECKPOINT_AUTHORITY_ROLE) return false;
  if (signedAtUnix === null) return entry.validFrom === null && entry.validUntil === null;
  if (entry.validFrom !== null && signedAtUnix < entry.validFrom) return false;
  if (entry.validUntil !== null && signedAtUnix > entry.validUntil) return false;
  return true;
}

/**
 * Verify a record's existence offline, against anchors rather than a verdict.
 *
 * Pass `authority` to pin an out-of-band key, which skips the self-reported
 * set entirely — the only mode in which the result is evidence about an
 * untrusted node rather than about its internal consistency.
 *
 * An anchor is tried only if its role and window admit the witness's signing
 * time; the witness must then verify under it by the full `verifySnapshot`
 * check. Where several anchors are in window (a rotation overlap) any one
 * verifying is enough, and the first failure's reason is reported if none do.
 */
export async function verifyRecordExistence(
  witness: MonitorProofResponse,
  options: { authority?: TrustPubKeyWire } = {},
): Promise<RecordExistenceResult> {
  const serverReportsValid = witness.serverReportsValid;
  const outcome = (
    valid: boolean,
    reason: ExistenceFailureReason | null,
    detail: string,
    verifiedUnder: TrustPubKeyWire | null,
    selfReported: boolean,
  ): RecordExistenceResult => ({
    valid,
    reason,
    detail,
    verifiedUnder,
    anchorWasSelfReported: selfReported,
    serverReportsValid,
  });

  let candidates: CheckpointAuthorityEntry[];
  let selfReported: boolean;

  if (options.authority) {
    // An out-of-band key carries no window: the auditor pinned it deliberately.
    candidates = [
      {
        pubkey: options.authority,
        role: CHECKPOINT_AUTHORITY_ROLE,
        validFrom: null,
        validUntil: null,
      },
    ];
    selfReported = false;
  } else {
    const anchors = await getCheckpointAuthorities();
    // Derived from provenance, not from `anchors.selfReported`: a key fetched
    // from the audited node is self-reported by construction, and forwarding
    // the node's flag would let it claim otherwise and have the UI print
    // "anchor pinned out-of-band" over a key the node chose.
    selfReported = true;
    if (anchors.windowBounds !== WINDOW_BOUNDS_INCLUSIVE) {
      return outcome(
        false,
        "unknown-window-bounds",
        `server declares windowBounds "${anchors.windowBounds}"; this client only ` +
          `understands "${WINDOW_BOUNDS_INCLUSIVE}" and will not guess the convention`,
        null,
        selfReported,
      );
    }
    if (anchors.entries.length === 0) {
      return outcome(
        false,
        "no-authorities",
        "the node served no trust anchors",
        null,
        selfReported,
      );
    }
    candidates = anchors.entries;
  }

  // Normalise exactly as `verifySnapshot` does (`snapshot.signedAtUnix ?? null`).
  // `signedAtUnix` is optional on the wire, and if the window check treated a
  // missing field differently from an explicit `null` it could admit an anchor
  // under one signing domain while the signature was checked under the other.
  const signedAt = witness.signedAtUnix ?? null;

  const inWindow = candidates.filter((e) => coversSigningTime(e, signedAt));
  if (inWindow.length === 0) {
    return outcome(
      false,
      "no-authority-in-window",
      signedAt === null
        ? "the snapshot is a legacy V1 row with no signing time, and no unbounded anchor covers it"
        : `no ${CHECKPOINT_AUTHORITY_ROLE} anchor is valid at signing time ${signedAt}`,
      null,
      selfReported,
    );
  }

  let firstReason: SnapshotFailureReason | null = null;
  let firstDetail: string | null = null;
  for (const entry of inWindow) {
    const result = verifySnapshot(
      witness,
      witness.contentHash,
      witness.originalRoot,
      entry.pubkey.x,
      entry.pubkey.y,
    );
    if (result.valid) {
      return outcome(
        true,
        null,
        "the signed path folds to the attested root under an in-window anchor",
        entry.pubkey,
        selfReported,
      );
    }
    if (firstReason === null) {
      firstReason = result.reason;
      firstDetail = result.detail;
    }
  }

  return outcome(
    false,
    firstReason,
    firstDetail ?? "the witness did not verify under any in-window anchor",
    null,
    selfReported,
  );
}
