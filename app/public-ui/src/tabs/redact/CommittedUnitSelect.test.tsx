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
  const onToggle = vi.fn();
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
      onToggle={onToggle}
      {...over}
    />,
  );
  return onToggle;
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
      const onToggle = setup(format, { selectedIds: [0] });
      const firstBox = screen.getByRole("checkbox", { name: `Hide ${first}` });
      const secondBox = screen.getByRole("checkbox", { name: `Hide ${second}` });
      fireEvent.click(secondBox);
      expect(onToggle).toHaveBeenCalledExactlyOnceWith(1);
      onToggle.mockClear();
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
      expect(onToggle).toHaveBeenCalledExactlyOnceWith(1);
    },
  );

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
});
