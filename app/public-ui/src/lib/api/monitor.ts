// SPDX-License-Identifier: Apache-2.0

/**
 * Monitor endpoints for **fully offline record-existence verification**
 * (ADR-0048 step 4, format-3 checkpoints).
 *
 * The server's verdict about its own ledger is never what this module
 * reports. It fetches the evidence and checks it in the browser
 * (`lib/checkpointV6.ts`): the record's leaf is recomputed from its content
 * hash, its BLAKE3 path is folded to the checkpoint's signed snapshot root,
 * and the checkpoint's SLH-DSA-SHA2-256s signature is verified under a key
 * the caller trusts.
 *
 * Two endpoints supply the halves:
 *
 * - `GET /monitor/proof/{contentHash}` — the record's leaf, its 32-level path,
 *   and the newest checkpoint covering it (signed fields, key ID, signature).
 * - `GET /monitor/checkpoint-authorities` — the checkpoint keys the node
 *   accepts, by key ID, with any pin window.
 *
 * **The keys are self-reported.** They come from the node being audited, so
 * on their own they prove only internal consistency: a node that forged a
 * checkpoint would serve the key it forged under. `anchorWasSelfReported` is
 * derived from where the key came from (`true` whenever it was fetched from
 * the node), never from the node's own `selfReported` flag, and
 * `verifyRecordExistence` accepts an out-of-band `publicKeyHex` to pin
 * instead.
 *
 * `serverReportsValid` on the witness is deliberately **not** consulted here.
 */

import { apiFetch } from "./core";
import { getStoredAdminKey, getStoredApiKey, normalizeApiKey } from "../storage";
import {
  CheckpointV6Error,
  PQ_SUITE,
  bytesToHex,
  hexToBytes,
  keyId,
  leafHash,
  verifyRecord,
  type CheckpointV6,
} from "../checkpointV6";

/** The checkpoint format these evidence fields describe. */
export const CHECKPOINT_FORMAT_VERSION = "3";

/**
 * The only `windowBounds` convention this client understands: both ends of a
 * pin window inclusive, as the server's `PinWindow::covers`. An unrecognised
 * value is refused rather than guessed.
 */
export const WINDOW_BOUNDS_INCLUSIVE = "inclusive";

/**
 * The `code` of the `503` from `GET /monitor/checkpoint-authorities` when the
 * node's trust list decides checkpoint trust and grants no key — usually a
 * stale Active snapshot. Unlike `NO_CHECKPOINT_KEY`, loading or pinning a key
 * does not fix it.
 */
export const TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY = "TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY";

/** One checkpoint key from `GET /monitor/checkpoint-authorities`. */
export interface CheckpointAuthorityEntry {
  /** `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || publicKey)`, lowercase hex. */
  keyIdHex: string;
  /** SLH-DSA-SHA2-256s public key, 64 bytes as lowercase hex. */
  publicKeyHex: string;
  /**
   * `"pinned"` by the operator, `"local"`: the node's own unpinned key, or
   * `"trust_list"`: a `checkpoint_authority` entry of the Active trust-list
   * snapshot (after an ADR-0041 genesis), whose window is that entry's.
   */
  source: string;
  /** Earliest checkpoint time accepted, Unix seconds, inclusive. `null` = unbounded. */
  validFrom: number | null;
  /** Latest checkpoint time accepted, Unix seconds, inclusive. `null` = unbounded. */
  validUntil: number | null;
}

/** Response of `GET /monitor/checkpoint-authorities`. */
export interface CheckpointAuthoritiesResponse {
  suite: string;
  windowBounds: string;
  /** Always `true` — these keys are reported by the node being audited. */
  selfReported: boolean;
  entries: CheckpointAuthorityEntry[];
}

/** The checkpoint fields a record's evidence carries. Integers are decimal strings. */
export interface CheckpointEvidence {
  checkpointId: string;
  formatVersion: string;
  shardId: string;
  snapshotRoot: string;
  size: string;
  signedAtUnix: string;
  priorRoot: string;
  blake3SmtRoot: string;
  pqSuite: string;
  keyIdHex: string;
  signatureHex: string;
}

/** Response of `GET /monitor/proof/{contentHash}` — the record's evidence. */
export interface MonitorProofResponse {
  contentHash: string;
  proofId: string;
  shardId: string;
  /** The record's own root: with `contentHash`, the input to its leaf. */
  originalRoot: string;
  recordLeaf: string;
  /** Decimal string. */
  recordIndex: string;
  /** 32 sibling hashes, leaf to root. */
  recordSiblings: string[];
  /** 32 direction bits (1 = this branch is the right child at that level). */
  recordBits: number[];
  checkpoint: CheckpointEvidence;
  /** The server's opinion of its own evidence. Never consulted here. */
  serverReportsValid: boolean;
  anchoring?: string;
}

/** Why `verifyRecordExistence` refused, or `null` when it verified. */
export type ExistenceFailureReason =
  | "no-authorities"
  | "unknown-window-bounds"
  | "unsupported-checkpoint"
  | "malformed-field"
  | "shard-mismatch"
  | "leaf-mismatch"
  | "no-key-for-signer"
  | "key-out-of-window"
  /** A producer reason code: `record:<tree code>` or `signature:<code>`. */
  | `record:${string}`
  | `signature:${string}`;

/** The key a record verified under. */
export interface VerifiedKey {
  keyIdHex: string;
  publicKeyHex: string;
}

export interface RecordExistenceResult {
  valid: boolean;
  reason: ExistenceFailureReason | null;
  /** Human-readable detail. Never the sole basis for a decision; read `valid`. */
  detail: string;
  verifiedUnder: VerifiedKey | null;
  /** `true` when the key came from the audited node rather than out-of-band.
   *  A caller MUST surface this: see the module docs' trust note. */
  anchorWasSelfReported: boolean;
  /** The server's own verdict, for comparison only. */
  serverReportsValid: boolean;
}

/** Fetch the existence evidence for a record. */
export function getMonitorProof(contentHash: string): Promise<MonitorProofResponse> {
  const hash = contentHash.trim().toLowerCase();
  return apiFetch<MonitorProofResponse>(`/monitor/proof/${encodeURIComponent(hash)}`, {
    cache: "no-store",
  });
}

/** Fetch this node's self-reported checkpoint keys. */
export function getCheckpointAuthorities(): Promise<CheckpointAuthoritiesResponse> {
  return apiFetch<CheckpointAuthoritiesResponse>("/monitor/checkpoint-authorities", {
    cache: "no-store",
  });
}

/** Whether `entry`'s window (inclusive at both ends) covers `signedAtUnix`. */
export function coversSigningTime(entry: CheckpointAuthorityEntry, signedAtUnix: bigint): boolean {
  if (entry.validFrom !== null && signedAtUnix < BigInt(entry.validFrom)) return false;
  if (entry.validUntil !== null && signedAtUnix > BigInt(entry.validUntil)) return false;
  return true;
}

/** A non-negative decimal integer string, exactly; `null` otherwise. */
function decimal(s: unknown): bigint | null {
  return typeof s === "string" && /^(0|[1-9][0-9]*)$/.test(s) ? BigInt(s) : null;
}

interface DecodedEvidence {
  checkpoint: CheckpointV6;
  contentHash: Uint8Array;
  originalRoot: Uint8Array;
  recordLeaf: Uint8Array;
  index: bigint;
  siblings: Uint8Array[];
  bits: number[];
  signerKeyId: Uint8Array;
  signature: Uint8Array;
}

/** Decode every field strictly; the first bad one is named. */
function decode(w: MonitorProofResponse): DecodedEvidence | string {
  const cp = w.checkpoint;
  const h32 = (v: unknown, name: string): Uint8Array | string =>
    (typeof v === "string" && hexToBytes(v, 32)) || `${name} is not 64 lowercase hex characters`;
  const fields = {
    contentHash: h32(w.contentHash, "contentHash"),
    originalRoot: h32(w.originalRoot, "originalRoot"),
    recordLeaf: h32(w.recordLeaf, "recordLeaf"),
    snapshotRoot: h32(cp.snapshotRoot, "checkpoint.snapshotRoot"),
    priorRoot: h32(cp.priorRoot, "checkpoint.priorRoot"),
    blake3SmtRoot: h32(cp.blake3SmtRoot, "checkpoint.blake3SmtRoot"),
    signerKeyId: h32(cp.keyIdHex, "checkpoint.keyIdHex"),
  };
  for (const v of Object.values(fields)) if (typeof v === "string") return v;
  const index = decimal(w.recordIndex);
  const size = decimal(cp.size);
  const signedAt = decimal(cp.signedAtUnix);
  if (index === null) return "recordIndex is not a decimal integer string";
  if (size === null) return "checkpoint.size is not a decimal integer string";
  if (signedAt === null) return "checkpoint.signedAtUnix is not a decimal integer string";
  if (!Array.isArray(w.recordSiblings) || !Array.isArray(w.recordBits)) {
    return "recordSiblings and recordBits must be arrays";
  }
  const siblings: Uint8Array[] = [];
  for (const s of w.recordSiblings) {
    const bytes = typeof s === "string" ? hexToBytes(s, 32) : null;
    if (!bytes) return "a recordSiblings entry is not 64 lowercase hex characters";
    siblings.push(bytes);
  }
  const signature = typeof cp.signatureHex === "string" ? hexToBytes(cp.signatureHex) : null;
  if (!signature) return "checkpoint.signatureHex is not lowercase hex";
  const f = fields as Record<keyof typeof fields, Uint8Array>;
  return {
    checkpoint: {
      shardId: cp.shardId,
      snapshotRoot: f.snapshotRoot,
      size,
      signedAtUnix: signedAt,
      priorRoot: f.priorRoot,
      blake3SmtRoot: f.blake3SmtRoot,
    },
    contentHash: f.contentHash,
    originalRoot: f.originalRoot,
    recordLeaf: f.recordLeaf,
    index,
    siblings,
    bits: w.recordBits,
    signerKeyId: f.signerKeyId,
    signature,
  };
}

/**
 * Verify a record's existence offline, against a key rather than a verdict.
 *
 * Checks, in order: the evidence is a format-3 SLH-DSA checkpoint for the
 * record's own shard; every field decodes strictly; the leaf recomputed from
 * `contentHash` and `originalRoot` is the evidence's leaf; a trusted key
 * carries the checkpoint's key ID (and, when it has a window, covers the
 * checkpoint's signing time); then the path and the signature
 * (`verifyRecord`, producer reason codes).
 *
 * Pass `publicKeyHex` to pin an out-of-band key, which skips the node's
 * self-reported set entirely — the only mode in which the result is evidence
 * about an untrusted node rather than about its internal consistency.
 */
export async function verifyRecordExistence(
  witness: MonitorProofResponse,
  options: { publicKeyHex?: string } = {},
): Promise<RecordExistenceResult> {
  const serverReportsValid = witness.serverReportsValid === true;
  const selfReported = options.publicKeyHex === undefined;
  const outcome = (
    reason: ExistenceFailureReason | null,
    detail: string,
    verifiedUnder: VerifiedKey | null = null,
  ): RecordExistenceResult => ({
    valid: reason === null,
    reason,
    detail,
    verifiedUnder,
    anchorWasSelfReported: selfReported,
    serverReportsValid,
  });

  const cp = witness.checkpoint;
  if (!cp || cp.formatVersion !== CHECKPOINT_FORMAT_VERSION || cp.pqSuite !== PQ_SUITE) {
    return outcome(
      "unsupported-checkpoint",
      `this client verifies format ${CHECKPOINT_FORMAT_VERSION} ${PQ_SUITE} checkpoints; ` +
        "Poseidon-era evidence predates the BLAKE3 snapshot tree and cannot be verified",
    );
  }
  if (cp.shardId !== witness.shardId) {
    return outcome(
      "shard-mismatch",
      `the record is in shard "${witness.shardId}" but the checkpoint signs shard "${cp.shardId}"`,
    );
  }
  const ev = decode(witness);
  if (typeof ev === "string") return outcome("malformed-field", ev);
  const leaf = leafHash(ev.contentHash, ev.originalRoot);
  if (bytesToHex(leaf) !== witness.recordLeaf) {
    return outcome(
      "leaf-mismatch",
      "the evidence's leaf is not BLAKE3(OLY:SNAP:LEAF:V1, contentHash, originalRoot)",
    );
  }

  let candidates: CheckpointAuthorityEntry[];
  if (options.publicKeyHex !== undefined) {
    const pk = hexToBytes(options.publicKeyHex.trim().toLowerCase());
    if (!pk) return outcome("malformed-field", "the pinned public key is not hex");
    // An out-of-band key carries no window: the auditor pinned it deliberately.
    candidates = [
      {
        keyIdHex: bytesToHex(keyId(pk)),
        publicKeyHex: bytesToHex(pk),
        source: "pinned",
        validFrom: null,
        validUntil: null,
      },
    ];
  } else {
    const anchors = await getCheckpointAuthorities();
    if (anchors.windowBounds !== WINDOW_BOUNDS_INCLUSIVE) {
      return outcome(
        "unknown-window-bounds",
        `server declares windowBounds "${anchors.windowBounds}"; this client only ` +
          `understands "${WINDOW_BOUNDS_INCLUSIVE}" and will not guess the convention`,
      );
    }
    if (anchors.suite !== PQ_SUITE || anchors.entries.length === 0) {
      return outcome("no-authorities", `the node served no ${PQ_SUITE} checkpoint key`);
    }
    candidates = anchors.entries;
  }

  // The key ID is recomputed from the key, never taken from the entry's label.
  const byId = candidates.find((e) => {
    const pk = hexToBytes(e.publicKeyHex, 64);
    return pk !== null && bytesToHex(keyId(pk)) === cp.keyIdHex;
  });
  if (!byId) {
    return outcome(
      "no-key-for-signer",
      `no trusted key has key ID ${cp.keyIdHex}, the key that signed this checkpoint`,
    );
  }
  if (!coversSigningTime(byId, ev.checkpoint.signedAtUnix)) {
    return outcome(
      "key-out-of-window",
      `the key's window does not cover the checkpoint's signing time ${cp.signedAtUnix}`,
    );
  }
  const publicKey = hexToBytes(byId.publicKeyHex, 64) as Uint8Array;

  try {
    verifyRecord(
      ev.checkpoint,
      ev.recordLeaf,
      ev.siblings,
      ev.bits,
      ev.index,
      publicKey,
      ev.signerKeyId,
      ev.signature,
    );
  } catch (e) {
    if (e instanceof CheckpointV6Error) {
      return outcome(e.code as ExistenceFailureReason, e.message);
    }
    return outcome("malformed-field", e instanceof Error ? e.message : String(e));
  }
  return outcome(
    null,
    "the record's path folds to the checkpoint's signed root, and the SLH-DSA signature verifies",
    { keyIdHex: cp.keyIdHex, publicKeyHex: byId.publicKeyHex },
  );
}

/** Checkpoint bundle as served by the admin export route. Kept opaque
 * apart from the schema label the UI checks before saving: the offline
 * verifier, not this client, is what validates the contents. */
export interface CheckpointBundleExport {
  schema: string;
  anchoring?: string;
  checkpoint?: { id?: string; shard_id?: string; size?: string };
  [key: string]: unknown;
}

/** Export the v9 checkpoint bundle for `checkpointId`, anchored at
 * genesis (`anchor_size=0`). Admin-gated server-side. Credential
 * selection: a stored operator key that *is* the first-operator session
 * key (setup stores the same key in both slots) must go as `x-api-key`
 * — replaying it as `x-admin-key`, the `OLYMPUS_ADMIN_KEY` env path,
 * fails. A distinct stored operator key keeps the `x-admin-key` path,
 * and with no session it is the fallback. The comparison is normalized
 * because the session getter strips the `oly_` prefix the stored admin
 * copy retains. No credential is ever prompted for here — without one
 * the server's 401/403 detail surfaces to the caller by name. */
export function getCheckpointBundle(checkpointId: string): Promise<CheckpointBundleExport> {
  const headers: Record<string, string> = {};
  const adminKey = getStoredAdminKey();
  const apiKey = getStoredApiKey();
  if (apiKey && (!adminKey || normalizeApiKey(adminKey) === normalizeApiKey(apiKey))) {
    headers["x-api-key"] = apiKey;
  } else if (adminKey) {
    headers["x-admin-key"] = adminKey;
  }
  return apiFetch<CheckpointBundleExport>(
    `/api/admin/checkpoints/${encodeURIComponent(checkpointId)}/bundle?anchor_size=0`,
    { cache: "no-store", headers },
  );
}
