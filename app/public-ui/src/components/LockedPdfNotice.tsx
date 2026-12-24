// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from "react";
import { isEncryptedPdf } from "../lib/pdfEncryption";

/**
 * Tells someone adding a password-protected PDF, before they record it, that
 * the record will not be redactable. It never blocks the commit and never asks
 * for the password: the unlocked file is a different file with its own record.
 */
export default function LockedPdfNotice({ file }: { file: File | null }) {
  // Remembers which file was found locked, so a slow check of an earlier file
  // cannot put the notice on a later one.
  const [lockedFile, setLockedFile] = useState<File | null>(null);

  useEffect(() => {
    if (!file) return;
    let stale = false;
    isEncryptedPdf(file)
      .then((locked) => {
        if (locked && !stale) setLockedFile(file);
      })
      // An unreadable file is reported by hashing; this notice is only advice.
      .catch(() => {});
    return () => {
      stale = true;
    };
  }, [file]);

  if (!file || lockedFile !== file) return null;
  return (
    <div
      role="status"
      style={{
        marginBottom: "1.2rem",
        padding: "0.75rem 0.85rem",
        fontSize: "0.75rem",
        lineHeight: 1.5,
        color: "rgba(255,196,0,0.9)",
        border: "1px solid rgba(255,196,0,0.35)",
        background: "rgba(255,196,0,0.05)",
      }}
    >
      <strong>This PDF is password-protected.</strong> You can record and verify it, but not redact
      it. To redact it, remove the password in your PDF app and add the unlocked copy as a new
      record.
    </div>
  );
}
