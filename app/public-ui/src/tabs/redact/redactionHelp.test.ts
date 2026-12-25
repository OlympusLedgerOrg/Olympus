// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { RedactionFormat } from "../../lib/api";
import { redactionHelp } from "./redactionHelp";

const FORMATS: RedactionFormat[] = [
  "pdf-object",
  "pdf-xref-stream",
  "pdf-textrun",
  "text-line",
  "ooxml-part",
  "xml-word",
  "ooxml-word",
];

describe("redaction drop-zone help", () => {
  it("names every supported type before a file is loaded", () => {
    const help = redactionHelp(null);
    for (const kind of ["PDF", ".docx", ".xlsx", ".pptx", "<?xml", ".txt", ".md", ".csv"]) {
      expect(help).toContain(kind);
    }
  });

  it("gives each commitment format its own help, none of it about PDFs alone", () => {
    const texts = FORMATS.map(redactionHelp);
    expect(new Set(texts).size).toBe(FORMATS.length);
    expect(texts).not.toContain(redactionHelp(null));
    for (const [index, format] of FORMATS.entries()) {
      if (!format.startsWith("pdf-")) expect(texts[index]).not.toMatch(/PDF|indirect object/);
    }
  });

  it("does not promise that a text or PDF object redaction keeps the file length", () => {
    expect(redactionHelp("text-line")).toContain("[REDACTED]");
    for (const format of ["text-line", "pdf-object"] as const) {
      expect(redactionHelp(format)).not.toMatch(/zero-filled|length \+ offsets preserved/);
      expect(redactionHelp(format)).toMatch(/length and(?: the)? offsets.* can change/);
    }
  });
});
