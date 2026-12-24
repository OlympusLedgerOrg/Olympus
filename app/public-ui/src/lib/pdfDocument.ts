// SPDX-License-Identifier: Apache-2.0

/**
 * The one place the producer UI loads a PDF for display.
 *
 * Both preview surfaces (`PdfBoxSelect` and `PdfWordSelect`) render a committed
 * document with pdf.js. Three details of that load must not drift between them,
 * so they live here:
 *
 *  * **Dynamic import.** pdf.js stays out of the main bundle and out of jsdom's
 *    way in tests.
 *  * **Same-origin worker.** The Tauri CSP is `script-src 'self'
 *    'wasm-unsafe-eval'`, which allows no `blob:`, so a `blob:` worker would be
 *    refused. The worker URL is bundled (`?url`) and served same-origin.
 *  * **A copy of the bytes.** The worker may transfer/detach the buffer it is
 *    given, and the caller's buffer is also used for hashing and the page-words
 *    request, so it must survive.
 *
 * Display only, never a trust boundary (ADR-0029, Security & invariants):
 * pdf.js draws pixels for a human to point at, and Rust decides what a document
 * commits to.
 */

/** The slice of the pdf.js page proxy the preview surfaces use. */
export interface PdfPageLike {
  getViewport(params: { scale: number; rotation?: number }): { width: number; height: number };
  render(params: {
    canvas: HTMLCanvasElement;
    canvasContext: CanvasRenderingContext2D;
    viewport: unknown;
    annotationMode?: number;
    background?: string;
  }): { promise: Promise<void>; cancel(): void };
  /** The page box in PDF user space, `[x0, y0, x1, y1]`. */
  view: number[];
}

/** The slice of the pdf.js document proxy the preview surfaces use. */
export interface PdfDocumentLike {
  numPages: number;
  getPage(page: number): Promise<PdfPageLike>;
}

export interface LoadedPdf {
  doc: PdfDocumentLike;
  /** Tear the worker down. Call once, on unmount or when the bytes change. */
  destroy: () => void;
}

/**
 * Load `bytes` into a pdf.js document.
 *
 * The worker is torn down by the returned `destroy`; a failed load tears it down
 * before the error is rethrown, so a bad file cannot leak a worker.
 */
export async function loadPdfDocument(bytes: Uint8Array): Promise<LoadedPdf> {
  const pdfjs = await import("pdfjs-dist");
  const workerUrl = await import("pdfjs-dist/build/pdf.worker.min.mjs?url");
  pdfjs.GlobalWorkerOptions.workerSrc = workerUrl.default;

  const loadingTask = pdfjs.getDocument({ data: new Uint8Array(bytes) });
  // v6: `destroy()` lives on the loading task, not the document proxy, and it is
  // what tears the worker down.
  const destroy = () => void loadingTask.destroy();
  try {
    const doc = (await loadingTask.promise) as unknown as PdfDocumentLike;
    return { doc, destroy };
  } catch (e) {
    destroy();
    throw e;
  }
}
