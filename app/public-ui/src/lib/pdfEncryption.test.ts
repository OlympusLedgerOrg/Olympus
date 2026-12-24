// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { isEncryptedPdf } from "./pdfEncryption";

const bytes = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));

/** A PDF whose `startxref` points at `section`, `shift` bytes off its position. */
function pdf(section: string, { body = "", prefix = "", shift = 0 } = {}): Blob {
  const head = `${prefix}%PDF-1.7\n${body}`;
  return new Blob([bytes(`${head}${section}\nstartxref\n${head.length - shift}\n%%EOF\n`)]);
}
const classic = (extra: string, entries = 1) =>
  `xref\n0 ${entries}\n${"0000000000 65535 f \n".repeat(entries)}trailer\n<< /Size 1 /Root 1 0 R ${extra} >>`;
const xrefStream = (extra: string) =>
  `9 0 obj\n<< /Type /XRef /Size 9 /W [1 2 1] ${extra} >>\nstream\n\x00\xff\nendstream\nendobj`;

describe("isEncryptedPdf", () => {
  it.each([
    ["a classic trailer reference", pdf(classic("/Encrypt 5 0 R"))],
    ["an inline encryption dictionary", pdf(classic("/Encrypt<</Filter/Standard>>"))],
    ["a cross-reference stream", pdf(xrefStream("/Encrypt 5 0 R"))],
    ["a table larger than the first read", pdf(classic("/Encrypt 5 0 R", 4000))],
    ["bytes before the header", pdf(classic("/Encrypt 5 0 R"), { prefix: "junk\n", shift: 5 })],
  ])("detects %s", async (_, file) => {
    expect(await isEncryptedPdf(file)).toBe(true);
  });

  it.each([
    ["an ordinary classic PDF", pdf(classic(""))],
    ["an ordinary modern PDF", pdf(xrefStream(""))],
    ["/Encrypt only in the body", pdf(classic(""), { body: "trailer << /Encrypt 5 0 R >>\n" })],
    ["/EncryptMetadata", pdf(classic("/EncryptMetadata 5 0 R"))],
    ["a PDF with no startxref", new Blob([bytes("%PDF-1.7\n/Encrypt 5 0 R")])],
    ["a startxref past the end", new Blob([bytes("%PDF-1.7\nstartxref\n99999\n%%EOF")])],
    ["a non-PDF", new Blob([bytes("trailer /Encrypt 5 0 R startxref\n0\n%%EOF")])],
    ["an empty file", new Blob([])],
  ])("does not flag %s", async (_, file) => {
    expect(await isEncryptedPdf(file)).toBe(false);
  });
});
