// SPDX-License-Identifier: Apache-2.0

/**
 * The `content_hash` ingest would assign a file, computed locally.
 *
 * For most files that is plain BLAKE3 over the bytes. A declared-JSON file is
 * canonicalized first (ADR-0045 step 5), so its ledger hash is BLAKE3 over the
 * canonical form and two encodings of one JSON value share one record. The
 * raw-bytes hash is still returned for a JSON file so the UI can show it: a
 * redaction upload is never canonicalized, so a redacted JSON file is recorded
 * under its raw hash.
 */

import { hashBytes, hashFile } from "./blake3";
import { JSON_CANONICALIZE_MAX_BYTES, canonicalizeJson, declaresJson } from "./canonicalJson";

export interface LedgerFileHash {
  /** BLAKE3 hex digest ingest commits for this file. */
  hash: string;
  /** True when `hash` is over the canonical JSON form, not the raw bytes. */
  canonicalized: boolean;
  /** BLAKE3 hex of the raw bytes, present only when `canonicalized`. */
  rawHash?: string;
}

export async function hashFileForLedger(
  file: File,
  onProgress?: (pct: number) => void,
): Promise<LedgerFileHash> {
  if (!declaresJson(file)) {
    return { hash: await hashFile(file, onProgress), canonicalized: false };
  }
  if (file.size > JSON_CANONICALIZE_MAX_BYTES) {
    throw new Error(
      `JSON file is over the ${JSON_CANONICALIZE_MAX_BYTES / (1024 * 1024)} MiB ` +
        "canonicalization limit, so ingest refuses it (413).",
    );
  }
  const raw = new Uint8Array(await file.arrayBuffer());
  let canonical: Uint8Array;
  try {
    canonical = await canonicalizeJson(raw);
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    throw new Error(`Not canonicalizable JSON (${why}), so ingest refuses it (422).`);
  }
  const [hash, rawHash] = await Promise.all([hashBytes(canonical), hashBytes(raw)]);
  onProgress?.(100);
  return { hash, canonicalized: true, rawHash };
}
