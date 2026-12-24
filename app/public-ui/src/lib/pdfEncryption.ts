// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Does a picked file look like an encrypted PDF?
 *
 * Advisory only. Rust decides what a document commits to, and both of its PDF
 * readers refuse `/Encrypt`, so such a file is recorded whole with nothing to
 * redact. This lets the UI say so before the file is recorded. A miss costs the
 * operator the early notice, never a wrong commitment.
 *
 * The answer comes from the newest cross-reference section, which `startxref`
 * points at: a classic trailer, or a cross-reference stream's dictionary. Both
 * are plaintext in an encrypted file. Searching the whole file instead would
 * match `/Encrypt` inside page content or an attached PDF.
 */

const HEADER_WINDOW = 1024;
const TAIL_WINDOW = 4096;
const SECTION_WINDOW = 64 * 1024;
/** A classic xref table of ~1.6M objects; past this, give up quietly. */
const MAX_SECTION_WINDOW = 32 * 1024 * 1024;

async function readLatin1(file: Blob, start: number, end: number): Promise<string> {
  return new TextDecoder("latin1").decode(await file.slice(start, end).arrayBuffer());
}

/**
 * The section's text up to the end of its dictionary: `stream` for an xref
 * stream, `startxref` for a classic table and trailer.
 */
async function readSection(file: Blob, start: number): Promise<string | null> {
  for (const window of [SECTION_WINDOW, MAX_SECTION_WINDOW]) {
    const text = await readLatin1(file, start, start + window);
    if (!/^\s*(?:xref\b|\d+\s+\d+\s+obj\b)/.test(text)) return null;
    const end = text.search(/startxref|stream/);
    if (end >= 0) return text.slice(0, end);
    if (start + window >= file.size) return null;
  }
  return null;
}

export async function isEncryptedPdf(file: Blob): Promise<boolean> {
  const headerAt = (await readLatin1(file, 0, HEADER_WINDOW)).indexOf("%PDF-");
  if (headerAt < 0) return false;

  const tail = await readLatin1(file, Math.max(0, file.size - TAIL_WINDOW), file.size);
  const offset = [...tail.matchAll(/startxref\s+(\d+)/g)].at(-1)?.[1];
  if (offset === undefined) return false;

  // Offsets count from the header when a file has bytes in front of it, though
  // some writers count from the start of the file anyway.
  for (const start of new Set([Number(offset), Number(offset) + headerAt])) {
    const section = await readSection(file, start);
    // The value is an indirect reference or an inline dictionary; requiring one
    // keeps `/EncryptMetadata` and stray text from matching.
    if (section !== null) return /\/Encrypt\s*(?:\d+\s+\d+\s+R\b|<<)/.test(section);
  }
  return false;
}
