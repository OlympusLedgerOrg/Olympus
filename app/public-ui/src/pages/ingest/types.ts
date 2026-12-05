// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

export type Stage = "idle" | "hashing" | "ready" | "committing" | "done" | "error";

export type CommitResult = {
  proof_id: string;
  content_hash: string;
  record_id: string;
  shard_id: string;
  deduplicated: boolean;
  /** Segmentation format this request committed; null when nothing was
   *  segmented (deduplicated upload, or a document with no segmenter). */
  redaction_format: string | null;
};

/** Redaction granularity offered at ingest (ADR-0029 B1). Object is the
 *  conservative default; word is strictly opt-in and can be declined by the
 *  server — see the notice rendered from `redaction_format` below. */
export type Granularity = "object" | "word";
