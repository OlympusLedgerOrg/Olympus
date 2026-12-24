// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** A PDF carrying `bundle`, laid out as `embedded.rs` writes it. */
export const CARRIER_ARTIFACT = "%PDF-1.7\nstartxref\n9\n%%EOF\n";

export function carrierFile(bundle: unknown): File {
  const lines = btoa(JSON.stringify(bundle)).match(/.{1,76}/g) ?? [];
  return new File(
    [
      CARRIER_ARTIFACT,
      `\n%OLYMPUS-REDACTION-PROOF-V1 ${CARRIER_ARTIFACT.length}\n`,
      ...lines.map((l) => `%${l}\n`),
      "%OLYMPUS-REDACTION-PROOF-END\nstartxref\n9\n%%EOF\n",
    ],
    "redacted.pdf",
    { type: "application/pdf" },
  );
}
