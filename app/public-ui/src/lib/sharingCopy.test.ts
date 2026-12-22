// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { MAX_SHARE_TEXT_BYTES, prepareSharingCopy } from "./sharingCopy";

const bytes = (s: string) => new TextEncoder().encode(s);

describe("sharing copy", () => {
  it("removes every matching line from exported bytes and excludes terms from the report", () => {
    const result = prepareSharingCopy(
      bytes("Keep\r\nExample Secret\r\nkeep again\r\nexample secret"),
      "private.txt",
      "example secret",
    );
    expect(result.output).toBe("Keep\nkeep again");
    expect(result.inspection.matchingLinesRemoved).toBe(2);
    expect(JSON.stringify(result.inspection)).not.toMatch(/example secret|private.txt/i);
  });

  it("handles canonically equivalent text and strips known front matter", () => {
    const result = prepareSharingCopy(
      bytes("---\nauthor: sensitive\n---\n# Keep\nCafe\u0301\n"),
      "example.md",
      "CAFÉ",
    );
    expect(result.output).toBe("# Keep\n");
    expect(result.inspection.frontMatterLinesRemoved).toBe(3);
    expect(result.inspection.matchingLinesRemoved).toBe(1);
  });

  it("refuses unsupported formats, invalid text, and unclosed front matter", () => {
    for (const name of ["x.pdf", "x.xml", "x.docx", "x.xlsx", "x.pptx"]) {
      expect(() => prepareSharingCopy(bytes("hello"), name, "secret")).toThrow(
        "Unsupported format",
      );
    }
    expect(() => prepareSharingCopy(Uint8Array.of(255), "x.txt", "secret")).toThrow("UTF-8");
    expect(() => prepareSharingCopy(bytes("hi\0"), "x.txt", "secret")).toThrow("control");
    expect(() => prepareSharingCopy(bytes("---\nauthor: private"), "x.md", "secret")).toThrow(
      "did not close",
    );
    expect(() =>
      prepareSharingCopy(new Uint8Array(MAX_SHARE_TEXT_BYTES + 1), "x.txt", "secret"),
    ).toThrow("1 MiB");
  });

  it("refuses documents renamed to a text extension", () => {
    for (const content of [
      "%PDF-1.7\n1 0 obj",
      "leading bytes\n%PDF-1.4\n",
      "{\\rtf1\\ansi hello}",
      '\uFEFF<?xml version="1.0"?><a>hello</a>',
      "\n <!DOCTYPE note><note>hello</note>",
      '<!-- note --><svg xmlns="http://www.w3.org/2000/svg"/>',
      '<w:document xmlns:w="urn:example">hello</w:document>',
    ]) {
      for (const name of ["x.txt", "x.md"]) {
        expect(() => prepareSharingCopy(bytes(content), name, "secret")).toThrow("renamed");
      }
    }
  });

  it("still accepts Markdown that uses HTML or shows XML in an example", () => {
    for (const content of [
      '<p align="center">Title</p>\n',
      '# Example\n\n```xml\n<?xml version="1.0"?>\n```\n',
    ]) {
      expect(prepareSharingCopy(bytes(content), "x.md", "secret").output).toBe(content);
    }
  });

  it("requires a bounded phrase list and refuses to export empty output", () => {
    expect(() => prepareSharingCopy(bytes("hello"), "x.txt", " ")).toThrow("1 to 16");
    expect(() => prepareSharingCopy(bytes("hello"), "x.txt", "hello")).toThrow("No shareable text");
  });
});
