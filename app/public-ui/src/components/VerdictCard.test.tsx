// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/audio", () => ({ playGlitchSound: vi.fn() }));

import { playGlitchSound } from "../lib/audio";
import type { VerdictDetail } from "../lib/types";
import { describeVerdict } from "../lib/verdictCopy";
import type { Verdict } from "../lib/types";
import VerdictCard from "./VerdictCard";

const say = (verdict: Verdict, snapshot_root: string | null = "ab".repeat(32)) =>
  describeVerdict({ verdict, raw: { status: verdict, snapshot_root } });

beforeEach(() => {
  vi.mocked(playGlitchSound).mockReset();
});

describe("<VerdictCard>", () => {
  it("shows the sentence, then the word beside what it rests on", () => {
    render(<VerdictCard copy={say("verified")} />);
    expect(screen.getByRole("heading")).toHaveTextContent(/matches a record in the ledger/);
    expect(screen.getByText("VALID").parentElement).toHaveTextContent(
      "VALID Included in signed checkpoint abababab",
    );
  });

  it("plays the success cue only for an anchored VALID", () => {
    const { rerender } = render(<VerdictCard copy={say("verified", null)} />);
    expect(playGlitchSound).toHaveBeenLastCalledWith("noise");
    rerender(<VerdictCard copy={say("failed")} />);
    expect(playGlitchSound).toHaveBeenLastCalledWith("fail");
    rerender(<VerdictCard copy={say("verified")} />);
    expect(playGlitchSound).toHaveBeenLastCalledWith("success");
  });

  it("renders detail rows, with a copy button only where asked", () => {
    const details: VerdictDetail[] = [
      { key: "Content Hash", value: "ch-abc", status: "ok", copyable: true },
      { key: "Shard ID", value: "shard-1", status: "neutral" },
    ];
    render(<VerdictCard copy={say("verified")} details={details} />);
    expect(screen.getByText("Content Hash")).toBeInTheDocument();
    expect(screen.getByText("shard-1")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /copy to clipboard/i })).toHaveLength(1);
  });

  it("renders no detail list when there are no rows", () => {
    const { container } = render(<VerdictCard copy={say("unknown")} />);
    expect(container.querySelector("dl")).toBeNull();
  });
});
