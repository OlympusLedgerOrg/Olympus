// SPDX-License-Identifier: Apache-2.0

/**
 * The `content_hash` ingest would assign a file, computed locally.
 *
 * For most files that is plain BLAKE3 over the bytes. A declared-JSON file is
 * canonicalized first (ADR-0045 step 5), so its ledger hash is BLAKE3 over the
 * canonical form and two encodings of one JSON value share one record.
 *
 * An upload that claims to redact a committed record (its `original_hash`
 * resolves to one in the shard) is never canonicalized, so a redacted JSON
 * file is recorded under its raw hash; an unresolvable `original_hash` is
 * refused, and the size cap applies regardless of the label. That is why
 * the raw hash is always returned for declared JSON, and why JSON that
 * ingest would refuse to canonicalize (malformed, or over the size cap)
 * still resolves: with the raw hash and the `refusal` reason, rather than
 * rejecting, so the file can still be looked up or committed as a redaction.
 */

import { hashBytes, hashFile } from "./blake3";
import {
  CanonicalJsonRefusal,
  JSON_CANONICALIZE_MAX_BYTES,
  canonicalizeJson,
  declaresJson,
} from "./canonicalJson";

export interface LedgerFileHash {
  /** BLAKE3 hex digest ingest commits for this file. */
  hash: string;
  /** True when `hash` is over the canonical JSON form, not the raw bytes. */
  canonicalized: boolean;
  /** BLAKE3 hex of the raw bytes; present for every declared-JSON file. */
  rawHash?: string;
  /**
   * Set when the file declares JSON but ingest would refuse to canonicalize it
   * (`422` without a resolvable `original_hash`; `413` over the cap regardless). `hash` is then the raw-bytes hash,
   * which is what a redaction upload of the file is recorded under.
   */
  refusal?: string;
}

/**
 * Refuse a phantom file by name before hashing. A chooser can hand back
 * a File for a nonexistent typed path (QA9, GTK): its size reads as
 * empty, so it hashed as empty content and only failed at commit with
 * "The object can not be found here." Probing one byte distinguishes
 * "no file" (read throws) from a genuinely empty 0-byte file (read
 * succeeds with zero bytes), which stays ingestible.
 */
async function assertReadable(file: File): Promise<void> {
  try {
    await file.slice(0, 1).arrayBuffer();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `cannot read "${file.name}": file not found or unreadable (${detail}). ` +
        "Pick an existing file and try again.",
    );
  }
}

export async function hashFileForLedger(
  file: File,
  onProgress?: (pct: number) => void,
): Promise<LedgerFileHash> {
  await assertReadable(file);
  if (!declaresJson(file)) {
    return { hash: await hashFile(file, onProgress), canonicalized: false };
  }
  if (file.size > JSON_CANONICALIZE_MAX_BYTES) {
    const raw = await hashFile(file, onProgress);
    return {
      hash: raw,
      canonicalized: false,
      rawHash: raw,
      refusal: `over the ${JSON_CANONICALIZE_MAX_BYTES / (1024 * 1024)} MiB canonicalization limit`,
    };
  }
  const raw = new Uint8Array(await file.arrayBuffer());
  let canonical: Uint8Array;
  try {
    canonical = await canonicalizeJson(raw);
  } catch (err) {
    // Only the encoder's refusal is about the file; a WASM init failure is not
    // a verdict on it, so it propagates instead of passing as "invalid JSON".
    if (!(err instanceof CanonicalJsonRefusal)) throw err;
    const rawHash = await hashBytes(raw);
    onProgress?.(100);
    return { hash: rawHash, canonicalized: false, rawHash, refusal: err.message };
  }
  const [hash, rawHash] = await Promise.all([hashBytes(canonical), hashBytes(raw)]);
  onProgress?.(100);
  return { hash, canonicalized: true, rawHash };
}
