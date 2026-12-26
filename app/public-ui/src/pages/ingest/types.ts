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

/** Word is the desktop default; if unsupported the record is verify-only.
 * Legacy object/natural-format granularity remains an explicit choice. */
export type Granularity = "object" | "word";
