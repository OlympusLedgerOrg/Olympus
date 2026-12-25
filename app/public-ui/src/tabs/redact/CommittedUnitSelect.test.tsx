// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CommittedUnitSelect } from "./CommittedUnitSelect";
import type { RedactionSegmentDescription } from "../../lib/api";

type Props = React.ComponentProps<typeof CommittedUnitSelect>;
const xmlSegments = [
  { segmentId: 0, text: "alpha", redactable: true },
  { segmentId: 1, text: "beta", redactable: true },
  { segmentId: 2, text: "<hidden markup>", redactable: false },
] as RedactionSegmentDescription[];

function setup(format: Props["format"], over: Partial<Props> = {}) {
  const onToggleIds = vi.fn();
  render(
    <CommittedUnitSelect
      format={format}
      segments={xmlSegments}
      bytes={new TextEncoder().encode("é\nlast\n")}
      objects={[
        {
          segmentId: 0,
          label: format === "ooxml-part" ? "word/media/image.png" : "line 1",
          byteLength: 3,
        },
        {
          segmentId: 1,
          label: format === "ooxml-part" ? "word/media/audio.mp3" : "line 2",
          byteLength: 5,
        },
        ...(format === "ooxml-part"
          ? [{ segmentId: 2, label: "word/document.XML", byteLength: 99 }]
          : []),
      ]}
      busy={false}
      selectedIds={[]}
      onClear={vi.fn()}
      onToggleIds={onToggleIds}
      {...over}
    />,
  );
  return onToggleIds;
}

function rect(left: number, top: number, width: number, height: number): DOMRect {
  return { left, top, width, height } as DOMRect;
}

describe("committed selection units", () => {
  it.each([
    ["xml-word", "alpha", "beta"],
    ["text-line", "line 1", "line 2"],
    ["ooxml-part", "word/media/image.png", "word/media/audio.mp3"],
  ] as const)(
    "clicks and drags existing %s IDs, without toggling selected rows off",
    (format, first, second) => {
      const onToggleIds = setup(format, { selectedIds: [0] });
      const firstBox = screen.getByRole("checkbox", { name: `Hide ${first}` });
      const secondBox = screen.getByRole("checkbox", { name: `Hide ${second}` });
      fireEvent.click(secondBox);
      expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([1]);
      onToggleIds.mockClear();
      fireEvent.click(screen.getByRole("button", { name: "Draw box" }));
      const overlay = screen.getByTestId("unit-drag-overlay");
      vi.spyOn(overlay, "getBoundingClientRect").mockReturnValue(rect(0, 0, 200, 100));
      for (const [row, y] of [
        [firstBox, 5],
        [secondBox, 35],
      ] as const) {
        vi.spyOn(row.closest("label")!, "getBoundingClientRect").mockReturnValue(
          rect(0, y, 200, 30),
        );
      }
      fireEvent.pointerDown(overlay, { clientX: 180, clientY: 90, pointerId: 1, button: 0 });
      fireEvent.pointerUp(overlay, { clientX: 10, clientY: 3, pointerId: 1 });
      expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([1]);
    },
  );

  it("lists an Office word once, hides all its pieces and the preview picture", () => {
    const onToggleIds = setup("ooxml-word", {
      segments: [
        { segmentId: 0, kind: "word", text: "Author", redactable: true, shown: false },
        {
          segmentId: 1,
          kind: "word",
          text: "Smith",
          redactable: true,
          group: 1,
          location: "Pay B7",
        },
        {
          segmentId: 2,
          kind: "word",
          text: "Smith",
          redactable: true,
          group: 1,
          location: "Pay B7",
        },
        { segmentId: 3, kind: "word", text: "SUM(B2)", redactable: false, shown: false },
        { segmentId: 4, kind: "part", text: "docProps/thumbnail.jpeg", redactable: true },
        { segmentId: 5, kind: "part", text: "xl/workbook.xml", redactable: false },
      ] as RedactionSegmentDescription[],
    });
    const names = screen.getAllByRole("checkbox").map((box) => box.getAttribute("aria-label"));
    expect(names).toEqual(["Hide Smith", "Hide docProps/thumbnail.jpeg", "Hide Author"]);
    expect(screen.getByText("Pay B7")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Hide Smith" }));
    expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([1, 2, 4]);
  });

  it("hides the stored character counts together with an Office word", () => {
    const count = { kind: "word", redactable: true, shown: false };
    const location = "Document properties (character count)";
    const onToggleIds = setup("ooxml-word", {
      segments: [
        { ...count, segmentId: 0, text: "11", location },
        { ...count, segmentId: 1, text: "13", location },
        { segmentId: 2, kind: "word", text: "Smith", redactable: true, location: "Document" },
        { segmentId: 3, kind: "word", text: "now", redactable: true, location: "Document" },
      ] as RedactionSegmentDescription[],
    });
    fireEvent.click(screen.getByRole("checkbox", { name: "Hide Smith" }));
    expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([2, 0, 1]);
  });

  it("never offers XML skeleton or OOXML structural parts for drawing", () => {
    setup("ooxml-part");
    const structural = screen.getByRole("checkbox", { name: "Hide word/document.XML" });
    expect(structural).toBeDisabled();
    expect(structural.closest("label")).not.toHaveAttribute("data-selectable-unit");
  });

  it("excludes the XML skeleton and pages through every matching word", () => {
    setup("xml-word", {
      segments: [
        ...xmlSegments,
        ...Array.from(
          { length: 100 },
          (_, i) =>
            ({
              segmentId: i + 3,
              redactable: true,
              text: `extra-${i}`,
            }) as RedactionSegmentDescription,
        ),
      ],
    });
    expect(screen.queryByText("<hidden markup>")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next group" }));
    expect(screen.getByRole("checkbox", { name: "Hide extra-99" })).toBeInTheDocument();
  });

  it("uses committed byte lengths for UTF-8 text snippets", () => {
    setup("text-line");
    expect(screen.getByText("é")).toBeInTheDocument();
    expect(screen.getByText("last")).toBeInTheDocument();
  });

  it("finds and shows text anywhere in a long line, not only its start", () => {
    const line = `${"a".repeat(300)} SecretName ${"b".repeat(400)}\n`;
    const bytes = new TextEncoder().encode(line);
    setup("text-line", {
      bytes,
      objects: [{ segmentId: 0, label: "line 1", byteLength: bytes.length }],
    });
    expect(screen.queryByText(/SecretName/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "secretname" } });
    expect(screen.getByRole("checkbox", { name: "Hide line 1" })).toBeInTheDocument();
    expect(screen.getByText(/SecretName/).textContent!.length).toBeLessThan(300);
  });

  it("says an empty search covered only labels when the file text is unavailable", () => {
    setup("text-line", { bytes: null });
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "last" } });
    expect(screen.getByText(/only labels were searched/)).toBeInTheDocument();
  });
});

describe("Office page view", () => {
  const word = (segmentId: number, text: string, block: number, section = "Document") =>
    ({
      segmentId,
      kind: "word",
      text,
      redactable: true,
      shown: true,
      location: section,
      block,
      section,
    }) as RedactionSegmentDescription;
  const segments = [
    word(0, "Pay", 0),
    word(1, "Smith", 0),
    word(2, "now", 1),
    word(3, "Draft", 2, "Header"),
    { segmentId: 4, kind: "word", text: "Author", redactable: true, shown: false },
    { segmentId: 5, kind: "word", text: "7123", redactable: false, shown: true, block: 1 },
    { segmentId: 6, kind: "part", text: "docProps/thumbnail.jpeg", redactable: true },
  ] as RedactionSegmentDescription[];

  function page() {
    return screen.getByRole("group", { name: "Document page view" });
  }

  it("lays out the committed words by paragraph and part, leaving out what cannot be hidden", () => {
    setup("ooxml-word", { segments });
    const view = within(page());
    const paragraphs = page().querySelectorAll("p.mb-2");
    expect([...paragraphs].map((p) => p.textContent?.trim())).toEqual([
      "Pay Smith",
      "now",
      "Draft",
    ]);
    expect(view.getByText("Document")).toBeInTheDocument();
    expect(view.getByText("Header")).toBeInTheDocument();
    // A stored copy and a protected word are not on the page.
    expect(view.queryByRole("button", { name: "Hide Author" })).not.toBeInTheDocument();
    expect(view.queryByText("7123")).not.toBeInTheDocument();
  });

  it("clicks a word on the page with the same companions as the list", () => {
    const onToggleIds = setup("ooxml-word", { segments });
    fireEvent.click(within(page()).getByRole("button", { name: "Hide Smith" }));
    expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([1, 6]);
  });

  it("marks selected words on the page", () => {
    setup("ooxml-word", { segments, selectedIds: [2] });
    expect(within(page()).getByRole("button", { name: "Hide now" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });

  it("draws a box over words on the page and adds only the unselected ones", () => {
    const onToggleIds = setup("ooxml-word", { segments, selectedIds: [0] });
    fireEvent.click(screen.getByRole("button", { name: "Draw box" }));
    const overlay = within(page()).getByTestId("unit-drag-overlay");
    vi.spyOn(overlay, "getBoundingClientRect").mockReturnValue(rect(0, 0, 400, 300));
    const place = (name: string, x: number, y: number) =>
      vi
        .spyOn(within(page()).getByRole("button", { name }), "getBoundingClientRect")
        .mockReturnValue(rect(x, y, 40, 16));
    place("Hide Pay", 10, 10);
    place("Hide Smith", 60, 10);
    place("Hide now", 10, 40);
    place("Hide Draft", 10, 200);
    fireEvent.pointerDown(overlay, { clientX: 5, clientY: 5, pointerId: 1, button: 0 });
    fireEvent.pointerUp(overlay, { clientX: 120, clientY: 60, pointerId: 1 });
    expect(onToggleIds).toHaveBeenCalledExactlyOnceWith([1, 2, 6]);
  });

  it("drops a box drag that is still held when the page changes", () => {
    const many = Array.from({ length: 450 }, (_, i) => word(i, `w${i}`, i));
    const onToggleIds = setup("ooxml-word", { segments: many });
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (
      this: Element,
    ) {
      return this.getAttribute("data-testid") === "unit-drag-overlay"
        ? rect(0, 0, 400, 300)
        : rect(10, 10, 40, 16);
    });
    fireEvent.click(screen.getByRole("button", { name: "Draw box" }));
    fireEvent.pointerDown(within(page()).getByTestId("unit-drag-overlay"), {
      clientX: 5,
      clientY: 5,
      pointerId: 1,
      button: 0,
    });
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByText("Page 2 of 2")).toBeInTheDocument();
    fireEvent.pointerUp(within(page()).getByTestId("unit-drag-overlay"), {
      clientX: 120,
      clientY: 60,
      pointerId: 1,
    });
    expect(onToggleIds).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });

  it("is not shown for a commitment of whole parts", () => {
    setup("ooxml-part");
    expect(screen.queryByRole("group", { name: "Document page view" })).not.toBeInTheDocument();
    expect(screen.getByText(/none of it can be hidden/)).toBeInTheDocument();
  });
});
