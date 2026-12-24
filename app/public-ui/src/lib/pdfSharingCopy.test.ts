// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { preparePdfSharingCopy, writeImageOnlyPdf, type SharingPage } from "./pdfSharingCopy";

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
const bytes = new TextEncoder().encode("%PDF-1.4\nSECRET SOURCE METADATA");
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
    const xref = Number(/startxref\n(\d+)/.exec(text)![1]);
    expect(text.slice(xref, xref + 4)).toBe("xref");
    const entries = text.slice(xref).split("\n").slice(3, 11);
    expect(entries).toHaveLength(8);
    entries.forEach((entry, i) => {
      const offset = Number(entry.split(" ")[0]);
      expect(text.slice(offset)).toMatch(new RegExp(`^${i + 1} 0 obj`));
    });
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
    expect(result.pages.map((p) => p.preview)).toEqual([preview, preview, preview]);
    expect(new TextDecoder().decode(result.pdf)).not.toContain("SECRET SOURCE METADATA");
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
