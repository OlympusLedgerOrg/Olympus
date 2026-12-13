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

const renderPage = vi.fn(() => ({ promise: Promise.resolve() }));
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
    words: [{ segmentId: 7, text: "SECRET", x: 100, y: 700, w: 50, h: 12 }],
    omitted: 0,
    truncated: false,
    ...over,
  };
}

function setup(over: { selectedIds?: number[]; onToggle?: (id: number) => void } = {}) {
  const onToggle = over.onToggle ?? vi.fn();
  render(
    <PdfWordSelect
      bytes={BYTES}
      contentHash={CONTENT_HASH}
      selectedIds={over.selectedIds ?? []}
      onToggle={onToggle}
    />,
  );
  return { onToggle };
}

beforeEach(() => {
  vi.clearAllMocks();
  getPageWordsMock.mockResolvedValue(pageWords());
  // jsdom has no 2d context.
  HTMLCanvasElement.prototype.getContext = vi.fn(() => ({}) as never);
});

describe("PdfWordSelect", () => {
  it("draws a box per word and toggles the server id, not an index", async () => {
    const { onToggle } = setup();
    const box = await screen.findByRole("button", { name: "Hide word SECRET" });
    fireEvent.click(box);
    expect(onToggle).toHaveBeenCalledWith(7);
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
      pageWords({ words: [{ segmentId: 12, text: null, x: 10, y: 10, w: 20, h: 10 }] }),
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
