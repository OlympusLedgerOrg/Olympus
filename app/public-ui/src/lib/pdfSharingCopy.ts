// SPDX-License-Identifier: Apache-2.0

import { loadPdfDocument, type LoadedPdf } from "./pdfDocument";

export const PDF_SHARING_NAME = "sharing-copy.pdf";
export const MAX_PDF_SHARING_INPUT = 32 * 1024 * 1024;
const MAX_PAGES = 100;
const MAX_PAGE_PIXELS = 4_000_000;
const MAX_TOTAL_PIXELS = 100_000_000;
const MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
const SCALE = 2; // 144 DPI at the original page size.
// Keep the raster resolution (including fine print); compress fresh page pixels
// instead. The review preview and the embedded image use these exact bytes.
const JPEG_QUALITY = 0.6;
const encoder = new TextEncoder();

export interface SharingPage {
  width: number; // PDF points, accounting for page rotation
  height: number;
  pixelWidth: number;
  pixelHeight: number;
  jpeg: Uint8Array;
  preview: string; // generated canvas JPEG, NOT a source PDF object
}

function finiteSize(value: number) {
  return Number.isFinite(value) && value >= 1 && value <= 20_000;
}

function validPage(page: SharingPage) {
  return (
    finiteSize(page.width) &&
    finiteSize(page.height) &&
    Number.isSafeInteger(page.pixelWidth) &&
    Number.isSafeInteger(page.pixelHeight) &&
    page.pixelWidth > 0 &&
    page.pixelHeight > 0 &&
    page.pixelWidth * page.pixelHeight <= MAX_PAGE_PIXELS &&
    page.jpeg.length >= 4 &&
    page.jpeg[0] === 0xff &&
    page.jpeg[1] === 0xd8 &&
    page.jpeg[page.jpeg.length - 2] === 0xff &&
    page.jpeg[page.jpeg.length - 1] === 0xd9
  );
}

/** Build a NEW image-only PDF. No source bytes, object dictionaries, metadata,
 * incremental revisions, text layers, annotations, actions or attachments enter
 * this writer. The only variable byte payloads are fresh canvas JPEGs and
 * bounded numeric page dimensions. This output is not the proof-bound PDF.
 */
export function writeImageOnlyPdf(pages: readonly SharingPage[]): Uint8Array<ArrayBuffer> {
  if (!pages.length || pages.length > MAX_PAGES) throw new Error("PDF page limit exceeded.");
  let pixels = 0;
  let images = 0;
  for (const page of pages) {
    if (!validPage(page)) throw new Error("Invalid rendered page.");
    pixels += page.pixelWidth * page.pixelHeight;
    images += page.jpeg.length;
    if (pixels > MAX_TOTAL_PIXELS || images > MAX_OUTPUT_BYTES)
      throw new Error("PDF sharing copy exceeds its resource limit.");
  }
  const chunks: Uint8Array[] = [];
  const offsets = [0];
  let length = 0;
  function push(bytes: Uint8Array) {
    length += bytes.length;
    if (length > MAX_OUTPUT_BYTES) throw new Error("PDF sharing copy exceeds 32 MiB.");
    chunks.push(bytes);
  }
  function ascii(text: string) {
    push(encoder.encode(text));
  }
  function startObject(id: number) {
    if (id !== offsets.length) throw new Error("Invalid PDF object order.");
    offsets.push(length);
    ascii(`${id} 0 obj\n`);
  }
  function object(id: number, body: string) {
    startObject(id);
    ascii(`${body}\nendobj\n`);
  }
  function stream(id: number, dict: string, bytes: Uint8Array) {
    startObject(id);
    ascii(`<< ${dict} /Length ${bytes.length} >>\nstream\n`);
    push(bytes);
    ascii("\nendstream\nendobj\n");
  }
  ascii("%PDF-1.4\n");
  push(new Uint8Array([0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));
  object(1, "<< /Type /Catalog /Pages 2 0 R >>");
  object(
    2,
    `<< /Type /Pages /Count ${pages.length} /Kids [${pages.map((_, i) => `${3 + 3 * i} 0 R`).join(" ")}] >>`,
  );
  for (const [i, page] of pages.entries()) {
    const id = 3 + 3 * i;
    const w = page.width.toFixed(3),
      h = page.height.toFixed(3);
    object(
      id,
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${w} ${h}] /Resources << /XObject << /Im0 ${id + 1} 0 R >> >> /Contents ${id + 2} 0 R >>`,
    );
    stream(
      id + 1,
      `/Type /XObject /Subtype /Image /Width ${page.pixelWidth} /Height ${page.pixelHeight} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode`,
      page.jpeg,
    );
    stream(id + 2, "", encoder.encode(`q\n${w} 0 0 ${h} 0 0 cm\n/Im0 Do\nQ\n`));
  }
  const xref = length;
  ascii(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`);
  for (const offset of offsets.slice(1)) ascii(`${offset.toString().padStart(10, "0")} 00000 n \n`);
  ascii(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

/**
 * Validate only our deliberately tiny, generated sharing-copy dialect.
 * Consume every byte, including exact stream lengths and xref offsets. PDF
 * parser recovery, extra dictionaries, orphan objects and trailing revisions
 * are not accepted. JPEG payloads must be the exact fresh rendered images;
 * this does not inspect the information visible in those pixels.
 */
export function assertImageOnlySharingCopy(bytes: Uint8Array, pages: readonly SharingPage[]): void {
  const refuse = () => {
    throw new Error("PDF sharing copy refused: unexpected PDF structure or metadata.");
  };
  if (
    !pages.length ||
    pages.length > MAX_PAGES ||
    bytes.length > MAX_OUTPUT_BYTES ||
    !pages.every(validPage)
  )
    refuse();

  let cursor = 0;
  const offsets: number[] = [];
  function consume(expected: Uint8Array) {
    if (cursor + expected.length > bytes.length) refuse();
    for (let i = 0; i < expected.length; i++) {
      if (bytes[cursor + i] !== expected[i]) refuse();
    }
    cursor += expected.length;
  }
  function literal(value: string) {
    consume(encoder.encode(value));
  }
  function begin(id: number) {
    offsets.push(cursor);
    literal(`${id} 0 obj\n`);
  }

  literal("%PDF-1.4\n");
  consume(Uint8Array.of(0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a));
  begin(1);
  literal("<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
  begin(2);
  literal(
    `<< /Type /Pages /Count ${pages.length} /Kids [${pages.map((_, i) => `${3 + 3 * i} 0 R`).join(" ")}] >>\nendobj\n`,
  );
  for (const [i, page] of pages.entries()) {
    const id = 3 + i * 3;
    const w = page.width.toFixed(3);
    const h = page.height.toFixed(3);
    begin(id);
    literal(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${w} ${h}] /Resources << /XObject << /Im0 ${id + 1} 0 R >> >> /Contents ${id + 2} 0 R >>\nendobj\n`,
    );
    begin(id + 1);
    literal(
      `<< /Type /XObject /Subtype /Image /Width ${page.pixelWidth} /Height ${page.pixelHeight} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${page.jpeg.length} >>\nstream\n`,
    );
    consume(page.jpeg);
    literal("\nendstream\nendobj\n");
    begin(id + 2);
    const draw = encoder.encode(`q\n${w} 0 0 ${h} 0 0 cm\n/Im0 Do\nQ\n`);
    literal(`<<  /Length ${draw.length} >>\nstream\n`);
    consume(draw);
    literal("\nendstream\nendobj\n");
  }
  const xref = cursor;
  literal(`xref\n0 ${offsets.length + 1}\n0000000000 65535 f \n`);
  for (const offset of offsets) literal(`${offset.toString().padStart(10, "0")} 00000 n \n`);
  literal(`trailer\n<< /Size ${offsets.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  if (cursor !== bytes.length) refuse();
}

/** Render visible page pixels locally. Annotations/forms are omitted deliberately.
 * Each preview is the exact freshly encoded JPEG used in the new PDF. A failed
 * or over-budget page fails the entire export instead of dropping a page.
 */
export async function preparePdfSharingCopy(
  bytes: Uint8Array,
  onPage?: (done: number, total: number) => void,
  load: (bytes: Uint8Array) => Promise<LoadedPdf> = loadPdfDocument,
): Promise<{ pages: SharingPage[]; pdf: Uint8Array<ArrayBuffer> }> {
  if (
    bytes.length < 5 ||
    bytes.length > MAX_PDF_SHARING_INPUT ||
    new TextDecoder().decode(bytes.subarray(0, 5)) !== "%PDF-"
  )
    throw new Error("Choose a PDF up to 32 MiB.");
  const loaded = await load(bytes);
  const pages: SharingPage[] = [];
  let pixels = 0;
  let images = 0;
  try {
    if (
      !Number.isSafeInteger(loaded.doc.numPages) ||
      loaded.doc.numPages < 1 ||
      loaded.doc.numPages > MAX_PAGES
    )
      throw new Error("PDF sharing copy supports 1–100 pages.");
    for (let n = 1; n <= loaded.doc.numPages; n++) {
      const page = await loaded.doc.getPage(n);
      const size = page.getViewport({ scale: 1 });
      if (!finiteSize(size.width) || !finiteSize(size.height))
        throw new Error(`Invalid page size at page ${n}.`);
      const viewport = page.getViewport({ scale: SCALE });
      const pixelWidth = Math.ceil(viewport.width),
        pixelHeight = Math.ceil(viewport.height);
      const count = pixelWidth * pixelHeight;
      if (
        !Number.isSafeInteger(count) ||
        pixelWidth < 1 ||
        pixelHeight < 1 ||
        count > MAX_PAGE_PIXELS ||
        pixels + count > MAX_TOTAL_PIXELS
      )
        throw new Error(`Page ${n} exceeds the PDF sharing raster limit.`);
      pixels += count;
      const canvas = document.createElement("canvas");
      canvas.width = pixelWidth;
      canvas.height = pixelHeight;
      try {
        const ctx = canvas.getContext("2d", { alpha: false });
        if (!ctx) throw new Error("Could not create PDF sharing canvas.");
        ctx.fillStyle = "white";
        ctx.fillRect(0, 0, pixelWidth, pixelHeight);
        // PDF.js AnnotationMode.DISABLE = 0. Do not retain widgets, annotations,
        // their appearances or field values in the new sharing copy.
        await page.render({
          canvas,
          canvasContext: ctx,
          viewport,
          annotationMode: 0,
          background: "rgb(255,255,255)",
        }).promise;
        const preview = canvas.toDataURL("image/jpeg", JPEG_QUALITY);
        const prefix = "data:image/jpeg;base64,";
        if (!preview.startsWith(prefix)) throw new Error(`Could not encode page ${n} as JPEG.`);
        const decoded = atob(preview.slice(prefix.length));
        const jpeg = Uint8Array.from(decoded, (value) => value.charCodeAt(0));
        images += jpeg.length;
        if (images > MAX_OUTPUT_BYTES) throw new Error("PDF sharing copy exceeds 32 MiB.");
        pages.push({
          width: size.width,
          height: size.height,
          pixelWidth,
          pixelHeight,
          jpeg,
          preview,
        });
      } finally {
        canvas.width = 0;
        canvas.height = 0;
      }
      onPage?.(n, loaded.doc.numPages);
    }
    const pdf = writeImageOnlyPdf(pages);
    assertImageOnlySharingCopy(pdf, pages);
    return { pages, pdf };
  } finally {
    loaded.destroy();
  }
}
