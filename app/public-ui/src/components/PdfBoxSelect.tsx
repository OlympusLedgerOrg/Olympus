// SPDX-License-Identifier: Apache-2.0

/**
 * ADR-0029 A.5-4: render a committed PDF page and let the operator drag a box
 * over the region they want to hide.
 *
 * **pdf.js is display-only and is NOT a trust boundary** (ADR-0029 §5). It draws
 * pixels so a human can point; the box it produces is only a *suggestion* of
 * object ids. The cut, the leaf binding, and the re-validation against the
 * committed manifest all happen in Rust — a renderer that drew the wrong thing
 * costs the user a bad suggestion, never a bad commitment.
 *
 * Two environment constraints shape this file:
 *
 *  * The Tauri CSP is `script-src 'self' 'wasm-unsafe-eval'` — no `unsafe-eval`.
 *    pdf.js v6 removed its eval-based path entirely, so nothing extra is needed
 *    (v5 and earlier wanted `isEvalSupported: false`; that option no longer
 *    exists). Its worker loads from a same-origin bundled URL, which
 *    `default-src 'self'` permits — a `blob:` worker would not be.
 *  * pdf.js is imported **dynamically**, so it stays out of the main bundle and
 *    out of jsdom's way in tests.
 */

import { useCallback, useEffect, useRef, useState } from "react";

import { loadPdfDocument, type LoadedPdf, type PdfDocumentLike } from "../lib/pdfDocument";
import {
  objectsUnderBox,
  rectFromDrag,
  type BoxHit,
  type CanvasRect,
  type PageBox,
} from "../lib/redactionHitTest";
import type { RedactionObjectDescription } from "../lib/api";

/** Render scale. 1.5 keeps a Letter page legible without a huge canvas. */
const RENDER_SCALE = 1.5;

export interface PdfBoxSelectProps {
  /** The committed document's bytes — for *display* only. */
  bytes: Uint8Array;
  /** 1-based page to render. */
  page: number;
  busy?: boolean;
  onPageChange?: () => void;
  /** Descriptions from `POST /redaction/describe`, carrying `placements[]`. */
  descriptions: readonly RedactionObjectDescription[];
  /** Called when a drag resolves to one or more objects, smallest-area first. */
  onResolve: (hits: BoxHit[]) => void;
}

type LoadState =
  | { status: "loading" }
  | { status: "ready"; pageBox: PageBox }
  | { status: "error"; message: string };

export function PdfBoxSelect({
  bytes,
  page: initialPage,
  descriptions,
  onResolve,
  busy = false,
  onPageChange,
}: PdfBoxSelectProps) {
  const [page, setPage] = useState(initialPage);
  const [document, setDocument] = useState<{ bytes: Uint8Array; doc: PdfDocumentLike } | null>(
    null,
  );
  const doc = document?.bytes === bytes ? document.doc : null;
  const pageCount = doc?.numPages ?? 0;
  const [loadedPage, setLoadedPage] = useState(0);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [load, setLoad] = useState<LoadState>({ status: "loading" });
  /**
   * A drag in flight, tracked in BOTH spaces: `box` is backing-store pixels for
   * the hit test, `boxCss` is displayed CSS pixels for positioning the overlay.
   * They diverge whenever the canvas is CSS-downscaled.
   */
  const [drag, setDrag] = useState<{
    from: { x: number; y: number };
    fromCss: { x: number; y: number };
    box: CanvasRect;
    boxCss: CanvasRect;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    let loaded: LoadedPdf | undefined;

    (async () => {
      try {
        loaded = await loadPdfDocument(bytes);
        if (cancelled) {
          loaded.destroy();
          return;
        }

        setDocument({ bytes, doc: loaded.doc });
      } catch (e) {
        if (!cancelled)
          setLoad({ status: "error", message: e instanceof Error ? e.message : String(e) });
      }
    })();

    return () => {
      cancelled = true;
      loaded?.destroy();
    };
  }, [bytes]);

  useEffect(() => {
    if (!doc) return;
    let cancelled = false;
    let renderTask: { cancel(): void } | null = null;

    (async () => {
      try {
        const pdfPage = await doc.getPage(page);
        if (cancelled) return;

        // Object placements use unrotated PDF user space.
        const viewport = pdfPage.getViewport({ scale: RENDER_SCALE, rotation: 0 });
        const canvas = canvasRef.current;
        if (!canvas) {
          // Without a canvas there is nothing to draw on and no retry; failing
          // here beats sitting on "Rendering page N…" forever.
          setLoad({
            status: "error",
            message: "canvas element unavailable at render time",
          });
          return;
        }
        canvas.width = Math.ceil(viewport.width);
        canvas.height = Math.ceil(viewport.height);
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          setLoad({ status: "error", message: "canvas 2d context unavailable" });
          return;
        }
        const task = pdfPage.render({ canvas, canvasContext: ctx, viewport });
        renderTask = task;
        await task.promise;
        if (cancelled) return;

        // `page.view` is the page box in PDF user space — the same space the
        // placements are in, including a non-zero origin.
        const view = pdfPage.view;
        setLoadedPage(page);
        setLoad({
          status: "ready",
          pageBox: [view[0], view[1], view[2], view[3]] as PageBox,
        });
      } catch (e) {
        if (!cancelled) {
          setLoad({
            status: "error",
            message: e instanceof Error ? e.message : String(e),
          });
        }
      }
    })();

    return () => {
      cancelled = true;
      renderTask?.cancel?.();
    };
  }, [doc, page]);

  /**
   * Pointer position in **canvas backing-store pixels** — the space
   * `placementToCanvasRect` works in.
   *
   * The canvas carries `max-w-full`, so any container narrower than the rendered
   * width displays it downscaled. Reading the pointer in CSS pixels and treating
   * them as backing-store pixels would resolve the box to a different region
   * than the operator drew, silently — the same class of failure as getting the
   * y-flip wrong.
   */
  const pointAt = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    const canvas = canvasRef.current;
    const target = canvas ?? e.currentTarget;
    const r = target.getBoundingClientRect();
    const sx = canvas && r.width > 0 ? canvas.width / r.width : 1;
    const sy = canvas && r.height > 0 ? canvas.height / r.height : 1;
    return { x: (e.clientX - r.left) * sx, y: (e.clientY - r.top) * sy };
  }, []);

  /** The same point in displayed CSS pixels, for positioning the overlay. */
  const cssPointAt = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  }, []);

  const onPointerDown = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (!doc || busy || loadedPage !== page || load.status !== "ready") return;
      const p = pointAt(e);
      const pCss = cssPointAt(e);
      e.currentTarget.setPointerCapture?.(e.pointerId);
      setDrag({
        from: p,
        fromCss: pCss,
        box: { ...p, w: 0, h: 0 },
        boxCss: { ...pCss, w: 0, h: 0 },
      });
    },
    [doc, busy, loadedPage, page, load.status, pointAt, cssPointAt],
  );

  const onPointerMove = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (!drag) return;
      setDrag({
        ...drag,
        box: rectFromDrag(drag.from, pointAt(e)),
        boxCss: rectFromDrag(drag.fromCss, cssPointAt(e)),
      });
    },
    [drag, pointAt, cssPointAt],
  );

  const onPointerUp = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (!doc || !drag || busy || loadedPage !== page || load.status !== "ready") return;
      const box = rectFromDrag(drag.from, pointAt(e));
      setDrag(null);
      onResolve(objectsUnderBox(box, page, descriptions, load.pageBox, RENDER_SCALE));
    },
    [doc, drag, busy, loadedPage, load, onResolve, page, descriptions, pointAt],
  );

  function goTo(next: number) {
    setDrag(null);
    setLoad({ status: "loading" });
    setPage(next);
    onPageChange?.();
  }

  return (
    <div>
      {pageCount > 0 && (
        <div className="mb-2 flex items-center gap-2 text-xs">
          <button
            type="button"
            aria-label="Previous page"
            disabled={busy || page <= 1}
            onClick={() => goTo(page - 1)}
            className="rounded border px-2 disabled:opacity-40"
          >
            ‹ Prev
          </button>
          <span aria-live="polite">
            Page {page} of {pageCount}
          </span>
          <button
            type="button"
            aria-label="Next page"
            disabled={busy || page >= pageCount}
            onClick={() => goTo(page + 1)}
            className="rounded border px-2 disabled:opacity-40"
          >
            Next ›
          </button>
        </div>
      )}
      {load.status === "error" && (
        <div role="alert" className="text-sm text-red-600">
          Could not render this page for box selection ({load.message}). The object checklist below
          still works.
        </div>
      )}
      <div
        data-testid="pdf-box-select"
        className="relative inline-block touch-none select-none"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={() => setDrag(null)}
      >
        <canvas key={page} ref={canvasRef} className="block max-w-full" />
        {drag && drag.boxCss.w > 0 && drag.boxCss.h > 0 && (
          <div
            data-testid="pdf-box-select-rect"
            className="pointer-events-none absolute border-2 border-blue-500 bg-blue-500/20"
            style={{
              left: drag.boxCss.x,
              top: drag.boxCss.y,
              width: drag.boxCss.w,
              height: drag.boxCss.h,
            }}
          />
        )}
        {load.status === "loading" && (
          <div className="text-sm text-slate-500">Rendering page {page}…</div>
        )}
      </div>
    </div>
  );
}
