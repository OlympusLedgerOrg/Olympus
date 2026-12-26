// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertImageOnlySharingCopy,
  preparePdfSharingCopy,
  writeImageOnlyPdf,
  type SharingPage,
} from "./pdfSharingCopy";

const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0x00, 0xff, 0xd9]);
const preview = `data:image/jpeg;base64,${btoa(String.fromCharCode(...jpeg))}`;
const page: SharingPage = {
  width: 612,
  height: 792,
  pixelWidth: 1224,
  pixelHeight: 1584,
  jpeg,
  preview,
};
const sourceMetadata = [
  "SECRET SOURCE METADATA",
  "SYNTHETIC_AUTHOR",
  "SYNTHETIC_CREATOR_TOOL",
  "SYNTHETIC_PRODUCER",
  "D:20250101000000Z",
  "SYNTHETIC_TITLE_GUID",
];
const bytes = new TextEncoder().encode(`%PDF-1.4\n${sourceMetadata.join("\n")}`);
const sourcePage = () => ({
  getViewport: ({ scale }: { scale: number }) => ({ width: 612 * scale, height: 792 * scale }),
  render: vi.fn(() => ({ promise: Promise.resolve(), cancel: vi.fn() })),
  view: [0, 0, 612, 792],
});
function canvasMocks() {
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
    fillRect: vi.fn(),
    fillStyle: "",
  } as unknown as CanvasRenderingContext2D);
  vi.spyOn(HTMLCanvasElement.prototype, "toDataURL").mockReturnValue(preview);
}
afterEach(() => vi.restoreAllMocks());

describe("fresh image-only PDF writer", () => {
  it("contains only new page streams, one xref and valid byte offsets", () => {
    const output = writeImageOnlyPdf([page, page]);
    const text = Array.from(output, (b) => String.fromCharCode(b)).join("");
    expect(text).toContain("/Count 2");
    expect(text.match(/\/Subtype \/Image/g)).toHaveLength(2);
    expect(text.match(/%%EOF/g)).toHaveLength(1);
    for (const key of [
      "/Metadata",
      "/PieceInfo",
      "/Names",
      "/ID",
      "/OCProperties",
      "/Info",
      "/Prev",
      "/Annots",
      "/AcroForm",
      "/EmbeddedFiles",
      "/Font",
      "/JavaScript",
      "/Encrypt",
    ])
      expect(text).not.toContain(key);
    assertImageOnlySharingCopy(output, [page, page]);
    const xref = Number(/startxref\n(\d+)/.exec(text)![1]);
    expect(text.slice(xref, xref + 4)).toBe("xref");
    const entries = text.slice(xref).split("\n").slice(3, 11);
    expect(entries).toHaveLength(8);
    entries.forEach((entry, i) => {
      const offset = Number(entry.split(" ")[0]);
      expect(text.slice(offset)).toMatch(new RegExp(`^${i + 1} 0 obj`));
    });
  });
  it.each([
    ["empty catalog form", "/Type /Catalog", "/Type /Catalog /AcroForm << /Fields [] >>"],
    ["XMP reference", "/Type /Catalog", "/Type /Catalog /Metadata 99 0 R"],
    ["PieceInfo reference", "/Type /Catalog", "/Type /Catalog /PieceInfo 99 0 R"],
    ["names tree", "/Type /Catalog", "/Type /Catalog /Names 99 0 R"],
    ["document ID", "/Root 1 0 R", "/Root 1 0 R /ID [<1234><5678>]"],
    ["Info reference", "/Root 1 0 R", "/Root 1 0 R /Info 99 0 R"],
    ["prior revision", "/Root 1 0 R", "/Root 1 0 R /Prev 123"],
    ["orphan object", "xref\n", "99 0 obj\n<< /Author (SYNTHETIC_AUTHOR) >>\nendobj\nxref\n"],
    ["extra EOF", "%%EOF\n", "%%EOF\n%%EOF\n"],
  ])("refuses %s rather than exporting", (_, from, to) => {
    const output = writeImageOnlyPdf([page]);
    // Keep the binary header and image bytes intact, changing only ASCII
    // structure (including unreachable objects and trailing bytes).
    const needle = new TextEncoder().encode(from);
    const start = output.findIndex((_, i) => needle.every((value, j) => output[i + j] === value));
    expect(start).toBeGreaterThanOrEqual(0);
    const replacement = new TextEncoder().encode(to);
    const changed = new Uint8Array(output.length - needle.length + replacement.length);
    changed.set(output.subarray(0, start));
    changed.set(replacement, start);
    changed.set(output.subarray(start + needle.length), start + replacement.length);
    expect(() => assertImageOnlySharingCopy(changed, [page])).toThrow("PDF sharing copy refused");
  });
  it("refuses changed image bytes and wrong page sequence", () => {
    const output = writeImageOnlyPdf([page]);
    expect(() =>
      assertImageOnlySharingCopy(output, [
        { ...page, jpeg: Uint8Array.of(0xff, 0xd8, 1, 2, 0xff, 0xd9) },
      ]),
    ).toThrow("PDF sharing copy refused");
    expect(() => assertImageOnlySharingCopy(output, [page, page])).toThrow(
      "PDF sharing copy refused",
    );
  });

  it("rejects bogus dimensions and non-JPEG bytes", () => {
    expect(() => writeImageOnlyPdf([{ ...page, width: Infinity }])).toThrow();
    expect(() => writeImageOnlyPdf([{ ...page, jpeg: new Uint8Array([1, 2, 3, 4]) }])).toThrow();
    expect(() => writeImageOnlyPdf([{ ...page, pixelWidth: 3000, pixelHeight: 3000 }])).toThrow();
  });
});

describe("local PDF sharing rendering", () => {
  it("renders every page without annotations, uses generated pixels only, destroys worker", async () => {
    canvasMocks();
    const source = sourcePage();
    const destroy = vi.fn();
    const progress = vi.fn();
    const getPage = vi.fn(async () => source);
    const result = await preparePdfSharingCopy(bytes, progress, async () => ({
      doc: { numPages: 3, getPage },
      destroy,
    }));
    expect(getPage.mock.calls.flat()).toEqual([1, 2, 3]);
    expect(progress.mock.calls).toEqual([
      [1, 3],
      [2, 3],
      [3, 3],
    ]);
    expect(source.render).toHaveBeenCalledTimes(3);
    expect(source.render).toHaveBeenCalledWith(
      expect.objectContaining({ annotationMode: 0, background: "rgb(255,255,255)" }),
    );
    expect(HTMLCanvasElement.prototype.toDataURL).toHaveBeenCalledTimes(3);
    expect(HTMLCanvasElement.prototype.toDataURL).toHaveBeenCalledWith("image/jpeg", 0.6);
    expect(result.pages.map((p) => [p.pixelWidth, p.pixelHeight])).toEqual([
      [1224, 1584],
      [1224, 1584],
      [1224, 1584],
    ]);
    expect(result.pages.map((p) => p.preview)).toEqual([preview, preview, preview]);
    expect(result.pages.map((p) => p.jpeg)).toEqual([jpeg, jpeg, jpeg]);
    assertImageOnlySharingCopy(result.pdf, result.pages);
    for (const value of sourceMetadata)
      expect(new TextDecoder().decode(result.pdf)).not.toContain(value);
    expect(destroy).toHaveBeenCalledTimes(1);
  });
  it("fails the whole export on failed page and destroys worker", async () => {
    canvasMocks();
    const destroy = vi.fn();
    const source = sourcePage();
    const getPage = vi.fn(async (n: number) => {
      if (n === 2) throw new Error("bad page");
      return source;
    });
    await expect(
      preparePdfSharingCopy(bytes, undefined, async () => ({
        doc: { numPages: 3, getPage },
        destroy,
      })),
    ).rejects.toThrow("bad page");
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(getPage.mock.calls.flat()).toEqual([1, 2]);
  });
  it("rejects oversized page counts before rendering", async () => {
    const getPage = vi.fn();
    const destroy = vi.fn();
    await expect(
      preparePdfSharingCopy(bytes, undefined, async () => ({
        doc: { numPages: 101, getPage },
        destroy,
      })),
    ).rejects.toThrow("pages");
    expect(getPage).not.toHaveBeenCalled();
    expect(destroy).toHaveBeenCalled();
  });
});
