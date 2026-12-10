// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { short } from "./format";
import { accent, purple } from "./theme";

interface ManifestHeaderProps {
  contentHash: string | null;
  originalRoot: string;
  objectCount: number;
  /** Word formats count committed segments (words + container leaves), not
   *  PDF objects, so the row is labelled `segments` for them. */
  wordCommitment?: boolean;
}

/** content_hash / original_root / segment-count summary for the loaded manifest. */
export function ManifestHeader({
  contentHash,
  originalRoot,
  objectCount,
  wordCommitment = false,
}: ManifestHeaderProps) {
  return (
    <div
      style={{
        marginTop: "0.85rem",
        fontSize: "0.64rem",
        color: `${purple}0.7)`,
        display: "grid",
        gridTemplateColumns: "8.5rem 1fr",
        gap: "0.25rem 0.5rem",
      }}
    >
      <span>content_hash</span>
      <code style={{ color: accent }} title={contentHash ?? undefined}>
        {contentHash ? short(contentHash) : "-"}
      </code>
      <span>original_root</span>
      <code style={{ color: accent }} title={originalRoot}>
        {short(originalRoot)}
      </code>
      <span>{wordCommitment ? "segments" : "objects"}</span>
      <code style={{ color: accent }}>{objectCount}</code>
    </div>
  );
}
