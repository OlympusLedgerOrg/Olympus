// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen } from "@testing-library/react";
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
