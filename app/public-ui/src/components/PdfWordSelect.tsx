// SPDX-License-Identifier: Apache-2.0

/**
 * Clickable **word boxes** over a rendered page (preview plan P2, ADR-0029
 * B-3).
 *
 * A word-granularity commitment turns a document into hundreds of words. The
 * searchable list (`WordSelect`) is accurate but not visual: the operator reads
 * a name and trusts that it is the one on the page. This component shows the
 * page and lets them click the word itself.
 *
 * **The server supplies the id with the box.** pdf.js splits and joins runs by
 * its own rules, so deriving a committed id from text order in JS would silently
 * hide the wrong word when the orders diverge. `POST /redaction/page-words`
 * returns `{ segmentId, x, y, w, h }` per visible word. A joined TJ word is one
 * committed segment, so one box carries one id and a click toggles only that id
 * (ADR-0029, Security & invariants: a renderer can mislead a human, never change
 * the cut).
 *
 * **Coordinates** are ADR-0037 normalized page space: origin bottom-left of the
 * displayed page, y up, `/Rotate` already applied. pdf.js draws the page with
 * its own `/Rotate`, which is the same orientation the server normalized to.
 *
 * Boxes are placed as **fractions of the page extent** (`x / pageWidth`), not
 * as pixels scaled once. The canvas is CSS-scaled to its container (`w-full`),
 * so a window resize changes the drawn size with no re-render; fractions of the
 * same box follow it exactly, and no size measurement can go stale.
 *
 * pdf.js stays **display-only**: dynamic import, same-origin worker, no crypto
 * and no commitment logic in TypeScript.
 */

import { useEffect, useMemo, useRef, useState } from "react";

import { getPageWords, type RedactionPageWords } from "../lib/api";
import { bytesToBase64 } from "../lib/bytes";
import { loadPdfDocument, type LoadedPdf, type PdfDocumentLike } from "../lib/pdfDocument";
import { rectFromDrag, rectsIntersect, type CanvasRect } from "../lib/redactionHitTest";
import { getStoredApiKey } from "../lib/storage";

/** Width used before the container is measured (and in jsdom, which has no
 *  layout). 612pt is US Letter at scale 1. */
const FALLBACK_WIDTH = 612;

type DocState =
  | { status: "loading"; forBytes: Uint8Array }
  | { status: "ready"; forBytes: Uint8Array; doc: PdfDocumentLike }
  | { status: "error"; forBytes: Uint8Array; message: string };

type WordsState =
  | { status: "idle" }
  | { status: "ready"; page: number; data: RedactionPageWords }
  | { status: "error"; page: number; message: string };

export interface PdfWordSelectProps {
  /** The committed document's bytes — for display **and** the page-words call. */
  bytes: Uint8Array;
  /** Committed content hash (the on-ledger identity of these bytes). */
  contentHash: string;
  /** Exact committed root, when the manifest carries one. */
  originalRoot?: string | null;
  /** Segment ids currently selected for redaction. */
  selectedIds: readonly number[];
  /** Toggle one committed word id. */
  onToggle: (segmentId: number) => void;
  /** Disable clicks while a redaction is running. */
  busy?: boolean;
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

type Point = { x: number; y: number };

function wordRect(word: RedactionPageWords["words"][number], data: RedactionPageWords): CanvasRect {
  return {
    x: word.x / data.pageWidth,
    y: (data.pageHeight - word.y - word.h) / data.pageHeight,
    w: word.w / data.pageWidth,
    h: word.h / data.pageHeight,
  };
}

function WordBoxOverlay({
  data,
  onSelect,
}: {
  data: RedactionPageWords;
  onSelect: (ids: number[]) => void;
}) {
  const start = useRef<{ point: Point; pointer: number } | null>(null);
  const [box, setBox] = useState<CanvasRect | null>(null);
  function pointAt(e: React.PointerEvent<HTMLDivElement>): Point | null {
    const bounds = e.currentTarget.getBoundingClientRect();
    if (bounds.width <= 0 || bounds.height <= 0) return null;
    const clamp = (n: number) => Math.min(1, Math.max(0, n));
    return {
      x: clamp((e.clientX - bounds.left) / bounds.width),
      y: clamp((e.clientY - bounds.top) / bounds.height),
    };
  }
  function clear() {
    start.current = null;
    setBox(null);
  }
  return (
    <div
      className="absolute inset-0 cursor-crosshair touch-none"
      data-testid="word-box-overlay"
      onPointerDown={(e) => {
        if (start.current || e.button !== 0) return;
        const point = pointAt(e);
        if (!point) return;
        start.current = { point, pointer: e.pointerId };
        e.currentTarget.setPointerCapture?.(e.pointerId);
      }}
      onPointerMove={(e) => {
        const point = pointAt(e);
        if (point && start.current?.pointer === e.pointerId && start.current) {
          setBox(rectFromDrag(start.current.point, point));
        }
      }}
      onPointerUp={(e) => {
        const current = start.current;
        if (!current || current.pointer !== e.pointerId) return;
        const point = pointAt(e);
        clear();
        if (!point) return;
        const region = rectFromDrag(current.point, point);
        const bounds = e.currentTarget.getBoundingClientRect();
        if (region.w * bounds.width < 4 || region.h * bounds.height < 4) return;
        onSelect(
          data.words
            .filter((word) => rectsIntersect(region, wordRect(word, data)))
            .map((word) => word.segmentId),
        );
      }}
      onPointerCancel={clear}
      onLostPointerCapture={clear}
    >
      {box && (
        <div
          className="pointer-events-none absolute border-2 border-blue-500 bg-blue-500/20"
          style={{
            left: `${box.x * 100}%`,
            top: `${box.y * 100}%`,
            width: `${box.w * 100}%`,
            height: `${box.h * 100}%`,
          }}
        />
      )}
    </div>
  );
}

export function PdfWordSelect({
  bytes,
  contentHash,
  originalRoot,
  selectedIds,
  onToggle,
  busy = false,
}: PdfWordSelectProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  const [docState, setDocState] = useState<DocState>({ status: "loading", forBytes: bytes });
  const [rawPage, setRawPage] = useState(1);
  const [words, setWords] = useState<WordsState>({ status: "idle" });
  const [mode, setMode] = useState<"click" | "box">("click");
  const [drawnPage, setDrawnPage] = useState<{ bytes: Uint8Array; page: number } | null>(null);
  const [renderError, setRenderError] = useState<string | null>(null);

  // ── Load the document once per file (worker torn down on change/unmount) ──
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
        setDocState({ status: "ready", forBytes: bytes, doc: loaded.doc });
      } catch (e) {
        if (!cancelled) {
          setDocState({ status: "error", forBytes: bytes, message: messageOf(e) });
        }
      }
    })();

    return () => {
      cancelled = true;
      loaded?.destroy();
    };
  }, [bytes]);

  const totalPages = docState.status === "ready" ? docState.doc.numPages : 0;
  // A new document can retire the page that was selected; clamping in render
  // keeps the view valid without a setState-in-effect.
  const page = totalPages > 0 ? Math.min(rawPage, totalPages) : rawPage;

  // ── Render the current page, fit to the container width (no zoom) ─────────
  useEffect(() => {
    if (docState.status !== "ready" || docState.forBytes !== bytes) return;
    let cancelled = false;
    // pdf.js refuses a second render on a canvas while the first is in flight
    // ("Cannot use the same canvas during multiple render() operations"). The
    // one canvas is reused for every page, so a page change — or React's
    // development double-effect — must cancel the old task, not only ignore its
    // result: an uncancelled task leaves the canvas unusable and the preview
    // stuck on the previous page.
    let task: { cancel(): void } | null = null;

    (async () => {
      try {
        const pdfPage = await docState.doc.getPage(page);
        if (cancelled) return;
        const canvas = canvasRef.current;
        if (!canvas) {
          setRenderError("canvas element unavailable at render time");
          return;
        }
        const base = pdfPage.getViewport({ scale: 1 });
        const containerWidth = wrapRef.current?.clientWidth || FALLBACK_WIDTH;
        const scale = base.width > 0 ? containerWidth / base.width : 1;
        const viewport = pdfPage.getViewport({ scale });
        canvas.width = Math.ceil(viewport.width);
        canvas.height = Math.ceil(viewport.height);
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          setRenderError("canvas 2d context unavailable");
          return;
        }
        const renderTask = pdfPage.render({ canvas, canvasContext: ctx, viewport });
        task = renderTask;
        await renderTask.promise;
        if (cancelled) return;
        setRenderError(null);
        setDrawnPage({ bytes, page });
      } catch (e) {
        // A cancelled task rejects; that is the expected way to stop a stale
        // render, not a failure to report.
        if (!cancelled && !(e instanceof Error && e.name === "RenderingCancelledException")) {
          setRenderError(messageOf(e));
        }
      }
    })();

    return () => {
      cancelled = true;
      task?.cancel();
    };
  }, [bytes, docState, page]);

  // ── Fetch this page's word boxes (0-based page_num on the wire) ───────────
  const originalBase64 = useMemo(() => bytesToBase64(bytes), [bytes]);
  const selector = useMemo(
    () => (originalRoot?.trim() ? { originalRoot: originalRoot.trim() } : {}),
    [originalRoot],
  );

  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        const data = await getPageWords(
          originalBase64,
          contentHash,
          page - 1,
          getStoredApiKey() || undefined,
          selector,
        );
        if (data.pageNum !== page - 1 || data.contentHash !== contentHash) {
          throw new Error("word geometry does not match this document and page");
        }
        if (!cancelled) setWords({ status: "ready", page, data });
      } catch (e) {
        if (!cancelled) setWords({ status: "error", page, message: messageOf(e) });
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [originalBase64, contentHash, page, selector]);

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const data = words.status === "ready" && words.page === page ? words.data : null;
  const fetchError = words.status === "error" && words.page === page ? words.message : null;

  // Boxes are placed as fractions of the page extent, so they ride the canvas
  // at any size without a measurement. Both extents must be usable first.
  const placeable =
    data !== null &&
    drawnPage?.page === page &&
    drawnPage.bytes === bytes &&
    Number.isFinite(data.pageWidth) &&
    data.pageWidth > 0 &&
    Number.isFinite(data.pageHeight) &&
    data.pageHeight > 0;

  const goPrev = () => goTo(page - 1);
  const goNext = () => goTo(page + 1);
  function goTo(next: number) {
    setDrawnPage(null);
    setRenderError(null);
    setWords({ status: "idle" });
    setRawPage(next);
  }

  if (docState.status === "error") {
    return (
      <div role="alert" className="text-sm text-red-600" data-testid="pdf-word-select-error">
        Could not render this document for word selection ({docState.message}). The word list below
        still works.
      </div>
    );
  }

  return (
    <div data-testid="pdf-word-select">
      <div className="mb-2 flex items-center gap-2 text-xs">
        <button
          type="button"
          onClick={goPrev}
          disabled={busy || page <= 1}
          aria-label="Previous page"
          className="rounded border border-slate-500/40 px-2 py-0.5 disabled:opacity-40"
        >
          ‹ Prev
        </button>
        <span data-testid="pdf-word-select-page" aria-live="polite">
          Page {page}
          {totalPages > 0 ? ` of ${totalPages}` : ""}
        </span>
        <button
          type="button"
          onClick={goNext}
          disabled={busy || totalPages === 0 || page >= totalPages}
          aria-label="Next page"
          className="rounded border border-slate-500/40 px-2 py-0.5 disabled:opacity-40"
        >
          Next ›
        </button>
        <button
          type="button"
          aria-pressed={mode === "click"}
          disabled={busy}
          onClick={() => setMode("click")}
          className="rounded border px-2 aria-pressed:border-blue-500"
        >
          Click words
        </button>
        <button
          type="button"
          aria-pressed={mode === "box"}
          disabled={busy}
          onClick={() => setMode("box")}
          className="rounded border px-2 aria-pressed:border-blue-500"
        >
          Draw box
        </button>
      </div>

      <div ref={wrapRef} className="relative inline-block w-full select-none">
        <canvas key={page} ref={canvasRef} className="block w-full" />
        {data && placeable && (
          <div className="absolute inset-0">
            {data.words.map((word) => {
              const rect = wordRect(word, data);
              const selected = selectedSet.has(word.segmentId);
              const label = word.text ?? `#${word.segmentId.toString()}`;
              return (
                <button
                  key={word.segmentId}
                  type="button"
                  data-segment-id={word.segmentId}
                  aria-pressed={selected}
                  aria-label={`${selected ? "Show" : "Hide"} word ${label}`}
                  title={label}
                  onClick={() => {
                    if (!busy && mode === "click") onToggle(word.segmentId);
                  }}
                  disabled={busy || mode === "box"}
                  className={
                    selected
                      ? "absolute rounded-sm border border-red-600 bg-red-500/40"
                      : "absolute rounded-sm border border-dashed border-blue-400/40 bg-blue-400/10 hover:bg-blue-400/25"
                  }
                  style={{
                    left: `${rect.x * 100}%`,
                    top: `${rect.y * 100}%`,
                    width: `${rect.w * 100}%`,
                    height: `${rect.h * 100}%`,
                  }}
                />
              );
            })}
          </div>
        )}
        {mode === "box" && data && placeable && !busy && (
          <WordBoxOverlay
            key={page}
            data={data}
            onSelect={(ids) => {
              for (const id of new Set(ids)) if (!selectedSet.has(id)) onToggle(id);
            }}
          />
        )}
      </div>

      {!data && fetchError === null && <p className="muted">Loading words for page {page}…</p>}

      {fetchError !== null && (
        <p className="text-sm text-red-600" data-testid="pdf-word-select-fetch-error">
          Could not load word boxes for this page ({fetchError}). The word list below still works.
        </p>
      )}

      {renderError !== null && (
        <p className="text-sm text-red-600" data-testid="pdf-word-select-render-error">
          Could not draw this page ({renderError}). The word list below still works.
        </p>
      )}

      {data && data.omitted > 0 && (
        <p className="muted" data-testid="pdf-word-select-omitted">
          {data.omitted} {data.omitted === 1 ? "word has" : "words have"} no box — use the word list
          for them.
        </p>
      )}

      {data && data.truncated && (
        <p className="muted" data-testid="pdf-word-select-truncated">
          This page has more words than the preview draws; boxes stop at the cap. Use the word list
          for the rest.
        </p>
      )}
    </div>
  );
}
