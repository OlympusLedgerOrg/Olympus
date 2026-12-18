// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BoxHitsNotice } from "./BoxHitsNotice";
import type { BoxHit } from "../../lib/redactionHitTest";

const HIT: BoxHit = { objId: 6, label: "Image 8×8", kind: "image", wholePage: false };
const CLEAR = "Nothing committed lies under that box.";
const PARTIAL = /could not place every object/;

function show(hits: BoxHit[], geometryComplete: boolean) {
  render(
    <BoxHitsNotice
      hits={hits}
      geometryComplete={geometryComplete}
      selectedIds={[]}
      busy={false}
      onToggle={vi.fn()}
    />,
  );
}

describe("BoxHitsNotice", () => {
  it("says the box is clear only when every object was placed", () => {
    show([], true);
    expect(screen.getByText(CLEAR)).toBeInTheDocument();
    expect(screen.queryByText(PARTIAL)).not.toBeInTheDocument();
  });

  // Review finding on the V8 P1 fix: a placement walk that stopped at its work
  // budget must not read as "nothing here".
  it("does not call the box clear when placement is incomplete", () => {
    show([], false);
    expect(screen.queryByText(CLEAR)).not.toBeInTheDocument();
    expect(screen.getByText(PARTIAL)).toBeInTheDocument();
  });

  it("warns that a hit list may be short when placement is incomplete", () => {
    show([HIT], false);
    expect(screen.getByText("That box covers:")).toBeInTheDocument();
    expect(screen.getByText(PARTIAL)).toBeInTheDocument();
  });
});
