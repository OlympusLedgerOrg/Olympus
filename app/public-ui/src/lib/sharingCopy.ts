// SPDX-License-Identifier: Apache-2.0

export const MAX_SHARE_TEXT_BYTES = 1024 * 1024;
export const SHARE_COPY_NAME = "sharing-copy.txt";
export const SHARE_REPORT_NAME = "sharing-copy-inspection.json";

export function sharingTextKind(name: string): "text" | "markdown" | null {
  if (/\.txt$/i.test(name)) return "text";
  if (/\.(md|markdown)$/i.test(name)) return "markdown";
  return null;
}

const fold = (value: string) => value.normalize("NFC").toLowerCase().normalize("NFC");

/** Recognizes text-encoded PDF, RTF and XML files that were renamed to a text extension. */
function hasDocumentSignature(text: string): boolean {
  // PDF readers accept a header anywhere in the first 1024 bytes.
  const head = text.slice(0, 1024);
  const start = head.trimStart();
  return (
    /%PDF-\d/.test(head) ||
    start.startsWith("{\\rtf") ||
    (start.startsWith("<") && /<\?xml\s|<!doctype\s|\sxmlns(?::[\w.-]+)?\s*=/i.test(start))
  );
}

/** A bounded text-only filter, not a guarantee against encodings or undisclosed secrets. */
export function prepareSharingCopy(bytes: Uint8Array, name: string, terms: string) {
  const kind = sharingTextKind(name);
  if (!kind) throw new Error("Unsupported format. No sharing copy was created.");
  if (bytes.length === 0 || bytes.length > MAX_SHARE_TEXT_BYTES) {
    throw new Error("Choose a nonempty UTF-8 text file up to 1 MiB.");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("This file is not valid UTF-8. No sharing copy was created.");
  }
  if (hasDocumentSignature(text)) {
    throw new Error("This looks like a renamed PDF, RTF or XML file. No sharing copy was created.");
  }
  // Reject non-text control bytes, rather than interpreting a binary file as text.
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code < 32 && code !== 9 && code !== 10 && code !== 13) || (code >= 127 && code <= 159)) {
      throw new Error("This file contains unsupported control characters.");
    }
  }

  const phrases = [
    ...new Set(
      terms
        .split(/\r\n?|\n/)
        .map((s) => fold(s.trim()))
        .filter(Boolean),
    ),
  ];
  if (phrases.length < 1 || phrases.length > 16 || phrases.some((s) => s.length > 128)) {
    throw new Error("Enter 1 to 16 phrases, one per line and up to 128 characters each.");
  }
  let lines = text.split(/\r\n?|\n/);
  let frontMatterLines = 0;
  const initial = lines[0].trimEnd();
  if (kind === "markdown" && (initial === "---" || initial === "+++")) {
    const closing = lines.findIndex(
      (line, i) =>
        i > 0 && (line.trimEnd() === initial || (initial === "---" && line.trimEnd() === "...")),
    );
    if (closing < 0)
      throw new Error("Markdown front matter did not close. No sharing copy was created.");
    frontMatterLines = closing + 1;
    lines = lines.slice(frontMatterLines);
  }

  const retained = lines.filter((line) => {
    const normalized = fold(line);
    return !phrases.some((needle) => normalized.includes(needle));
  });
  const output = retained.join("\n");
  if (!output.trim()) throw new Error("No shareable text would remain.");
  // Validate the output as a whole, not only the lines processed above.
  const foldedOutput = fold(output);
  if (phrases.some((needle) => foldedOutput.includes(needle))) {
    throw new Error("A requested phrase remained. No sharing copy was created.");
  }
  return {
    output,
    inspection: {
      schema: "olympus-sharing-inspection/v1",
      sourceKind: kind,
      checks: ["valid UTF-8 text", "NFC lowercase literal phrase scan", "plain text output"],
      phrasesChecked: phrases.length,
      matchingLinesRemoved: lines.length - retained.length,
      frontMatterLinesRemoved: frontMatterLines,
      limitations:
        "Checks do not detect unknown, transformed or encoded copies. Not a redaction proof or sanitization guarantee.",
    },
  };
}
