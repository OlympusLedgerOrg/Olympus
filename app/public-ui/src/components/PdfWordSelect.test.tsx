// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

// The server call and the renderer are both mocked: pdf.js cannot draw in
// jsdom, and the point of these tests is the click→id mapping and the notices.
const { getPageWordsMock } = vi.hoisted(() => ({ getPageWordsMock: vi.fn() }));

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, getPageWords: getPageWordsMock };
});

const renderPage = vi.fn(() => ({ promise: Promise.resolve(), cancel: vi.fn() }));
const getViewport = vi.fn(({ scale }: { scale: number }) => ({
  width: 612 * scale,
  height: 792 * scale,
}));
const destroy = vi.fn();

vi.mock("pdfjs-dist", () => ({
  GlobalWorkerOptions: { workerSrc: "" },
  getDocument: vi.fn(() => ({
    destroy,
    promise: Promise.resolve({
      numPages: 2,
      getPage: vi.fn(async () => ({ getViewport, render: renderPage })),
    }),
  })),
}));
vi.mock("pdfjs-dist/build/pdf.worker.min.mjs?url", () => ({
  default: "/assets/pdf.worker.mjs",
}));

import { PdfWordSelect } from "./PdfWordSelect";
import type { RedactionPageWords } from "../lib/api";

const CONTENT_HASH = "ab".repeat(32);
const BYTES = new Uint8Array([1, 2, 3]);

function pageWords(over: Partial<RedactionPageWords> = {}): RedactionPageWords {
  return {
    contentHash: CONTENT_HASH,
    manifestVersion: "42",
    pageNum: 0,
    pageWidth: 612,
    pageHeight: 792,
    rotation: 0,
    // Canvas is 612 wide at the fallback width and the page extent is 612, so
    // scale 1: this box is 50×12 at (100, 80) from the top.
    words: [{ segmentId: 7, segmentIds: [7], text: "SECRET", x: 100, y: 700, w: 50, h: 12 }],
    omitted: 0,
    truncated: false,
    ...over,
  };
}

function setup(
  over: {
    selectedIds?: number[];
    onToggle?: (id: number) => void;
    onToggleMany?: (ids: readonly number[]) => void;
  } = {},
) {
  const onToggle = over.onToggle ?? vi.fn();
  render(
    <PdfWordSelect
      bytes={BYTES}
      contentHash={CONTENT_HASH}
      selectedIds={over.selectedIds ?? []}
      onToggle={onToggle}
      onToggleMany={over.onToggleMany}
    />,
  );
  return { onToggle, onToggleMany: over.onToggleMany };
}

beforeEach(() => {
  vi.clearAllMocks();
  getPageWordsMock.mockResolvedValue(pageWords());
  // jsdom has no 2d context.
  HTMLCanvasElement.prototype.getContext = vi.fn(() => ({}) as never);
});

/**
 * Read one inline placement value. It must be a percentage: a measured pixel
 * scale (the shape the resize bug had) fails this before any arithmetic runs.
 */
function placement(el: HTMLElement, key: "left" | "top" | "width" | "height"): number {
  const raw = el.style.getPropertyValue(key);
  expect(raw, `${key} must be a percentage of the page, not a pixel`).toMatch(/%$/);
  const value = Number.parseFloat(raw);
  expect(Number.isFinite(value), `${key}: ${raw}`).toBe(true);
  return value;
}

describe("PdfWordSelect", () => {
  it("places every box as a fraction of the page geometry", async () => {
    // A page extent that is NOT the fixture default (612 x 792), so a component
    // that placed boxes from hardcoded numbers — or from anything but the
    // response — cannot pass. Off-origin x, page-space y (counted from the
    // bottom) and sizes that are not round in either axis.
    const page = pageWords({
      pageWidth: 500,
      pageHeight: 700,
      words: [
        { segmentId: 3, segmentIds: [3], text: "Hello", x: 40, y: 620, w: 60, h: 12 },
        { segmentId: 9, segmentIds: [9], text: "SECRET", x: 100, y: 620, w: 90, h: 12 },
        { segmentId: 12, segmentIds: [12], text: "World", x: 212.5, y: 450, w: 45.5, h: 18 },
      ],
    });
    getPageWordsMock.mockResolvedValue(page);
    setup();

    for (const word of page.words) {
      const box = await screen.findByRole("button", { name: `Hide word ${word.text}` });
      const left = placement(box, "left");
      const top = placement(box, "top");
      const width = placement(box, "width");
      const height = placement(box, "height");

      // Each edge is the word's share of the extent the server sent. Three
      // places is 0.001% — under 0.01 px on this page — so a real drift fails
      // while the browser's rounding of the percentage string does not.
      expect(left).toBeCloseTo((word.x / page.pageWidth) * 100, 3);
      expect(width).toBeCloseTo((word.w / page.pageWidth) * 100, 3);
      // Page space counts y from the bottom; CSS counts it from the top.
      expect(top).toBeCloseTo(((page.pageHeight - word.y - word.h) / page.pageHeight) * 100, 3);
      expect(height).toBeCloseTo((word.h / page.pageHeight) * 100, 3);

      // And every box stays inside the page, however it was rounded.
      expect(left).toBeGreaterThanOrEqual(0);
      expect(top).toBeGreaterThanOrEqual(0);
      expect(left + width).toBeLessThanOrEqual(100 + 1e-6);
      expect(top + height).toBeLessThanOrEqual(100 + 1e-6);
    }

    // Fractions only mean the page's own edges while the overlay is the
    // canvas's box. If it stopped covering the canvas (a width class, a margin),
    // every box would move while the percentages above stayed "right".
    const canvas = document.querySelector("canvas");
    const overlay = canvas?.parentElement?.querySelector(":scope > div");
    expect(overlay, "the box overlay must sit on the canvas").not.toBeNull();
    expect(overlay!.className).toContain("absolute");
    expect(overlay!.className).toContain("inset-0");
    expect(overlay).toContainElement(screen.getByRole("button", { name: "Hide word Hello" }));
  });

  it("draws a box per word and toggles the server id, not an index", async () => {
    const { onToggle } = setup();
    const box = await screen.findByRole("button", { name: "Hide word SECRET" });
    fireEvent.click(box);
    expect(onToggle).toHaveBeenCalledWith(7);
  });

  it("draws one box for a TJ word and toggles its committed id", async () => {
    const onToggleMany = vi.fn();
    getPageWordsMock.mockResolvedValue(
      pageWords({
        words: [
          {
            segmentId: 25,
            segmentIds: [25],
            text: "Meadow",
            x: 100,
            y: 700,
            w: 50,
            h: 12,
          },
        ],
      }),
    );
    setup({ onToggleMany });
    const box = await screen.findByRole("button", { name: "Hide word Meadow" });
    expect(box).toHaveAttribute("data-segment-id", "25");
    expect(box).toHaveAttribute("data-segment-ids", "25");
    fireEvent.click(box);
    expect(onToggleMany).toHaveBeenCalledWith([25]);
  });

  it("toggles every id when a legacy box covers several committed pieces", async () => {
    const onToggleMany = vi.fn();
    getPageWordsMock.mockResolvedValue(
      pageWords({
        words: [
          {
            segmentId: 25,
            segmentIds: [25, 26],
            text: "Meadow",
            x: 100,
            y: 700,
            w: 50,
            h: 12,
          },
        ],
      }),
    );
    setup({ onToggleMany });
    const box = await screen.findByRole("button", { name: "Hide word Meadow" });
    expect(box).toHaveAttribute("data-segment-ids", "25,26");
    fireEvent.click(box);
    expect(onToggleMany).toHaveBeenCalledWith([25, 26]);
  });

  it("marks a legacy multi-id box partly selected until every piece is selected", async () => {
    getPageWordsMock.mockResolvedValue(
      pageWords({
        words: [
          {
            segmentId: 25,
            segmentIds: [25, 26],
            text: "Meadow",
            x: 100,
            y: 700,
            w: 50,
            h: 12,
          },
        ],
      }),
    );
    setup({ selectedIds: [25], onToggleMany: vi.fn() });
    const box = await screen.findByRole("button", { name: "Hide word Meadow" });
    expect(box).toHaveAttribute("aria-pressed", "false");
    expect(box).toHaveAttribute("title", "Meadow (partly selected)");
  });

  it("labels a selected word as a show action", async () => {
    setup({ selectedIds: [7] });
    expect(await screen.findByRole("button", { name: "Show word SECRET" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });

  it("falls back to the id when the word has no printable text", async () => {
    getPageWordsMock.mockResolvedValue(
      pageWords({
        words: [{ segmentId: 12, segmentIds: [12], text: null, x: 10, y: 10, w: 20, h: 10 }],
      }),
    );
    setup();
    expect(await screen.findByRole("button", { name: "Hide word #12" })).toBeInTheDocument();
  });

  it("says how many words have no box and when the page was cut short", async () => {
    getPageWordsMock.mockResolvedValue(pageWords({ omitted: 3, truncated: true }));
    setup();
    expect(await screen.findByTestId("pdf-word-select-omitted")).toHaveTextContent(
      "3 words have no box",
    );
    expect(screen.getByTestId("pdf-word-select-truncated")).toHaveTextContent(/cap/i);
  });

  it("asks for the next page with a zero-based page_num", async () => {
    setup();
    await screen.findByRole("button", { name: "Hide word SECRET" });
    expect(vi.mocked(getPageWordsMock).mock.calls.at(-1)?.[2]).toBe(0);

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await waitFor(() => expect(vi.mocked(getPageWordsMock).mock.calls.at(-1)?.[2]).toBe(1));
    expect(screen.getByTestId("pdf-word-select-page")).toHaveTextContent("Page 2 of 2");
  });

  it("keeps the word list usable when the page call fails", async () => {
    getPageWordsMock.mockRejectedValueOnce(new Error("nope"));
    setup();
    expect(await screen.findByTestId("pdf-word-select-fetch-error")).toHaveTextContent(
      /word list below still works/i,
    );
    // The renderer is independent of the call, so the page is still drawn. The
    // document load and the failed call settle in different microtask chains, so
    // wait for the render instead of assuming the fetch error implies it.
    await waitFor(() => expect(renderPage).toHaveBeenCalled());
  });
});
