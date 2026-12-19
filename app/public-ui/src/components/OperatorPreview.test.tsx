// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import OperatorPreview from "./OperatorPreview";

const choose = (name: string) => userEvent.click(screen.getByRole("button", { name }));
const region = (name: string) => within(screen.getByRole("region", { name }));
const evidence = () => region("From record to public evidence");

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("GODMODE operator preview", () => {
  it("is labelled as demo data and never fetches", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    render(<OperatorPreview />);
    expect(screen.getByText("DEMO DATA")).toBeInTheDocument();
    for (const name of ["New node", "Problems", "Offline", "Healthy"]) await choose(name);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("keeps a verified timestamp separate from archive acceptance", () => {
    render(<OperatorPreview />);
    expect(screen.getByRole("status")).toHaveTextContent("All systems nominal");
    expect(region("Node health").getByText(/^12d /)).toBeInTheDocument();
    expect(evidence().getByText("No backlog seen")).toBeInTheDocument();
    expect(evidence().getByText("Verified in Bitcoin")).toBeInTheDocument();
    expect(evidence().getByText("Not tracked here")).toBeInTheDocument();
    expect(evidence().getByText(/does not mean an archive accepted/)).toBeInTheDocument();
  });

  it("separates waiting records from a missing checkpoint and an absent feature", async () => {
    render(<OperatorPreview />);
    await choose("New node");
    expect(screen.getByRole("button", { name: "New node" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(evidence().getByText("About 3 waiting")).toBeInTheDocument();
    expect(evidence().getByText("Nothing to timestamp")).toBeInTheDocument();
    expect(region("Shards").getAllByText("No signed checkpoint yet")).toHaveLength(1);
    expect(region("Federation").getByText("Not included in this build.")).toBeInTheDocument();
    expect(region("Signing keys").getByText("Not pinned")).toBeInTheDocument();
  });

  it("puts the most severe finding first", async () => {
    render(<OperatorPreview />);
    await choose("Problems");
    expect(screen.getByRole("status")).toHaveTextContent("Critical");
    const findings = region("Attention").getAllByRole("listitem");
    expect(findings[0]).toHaveTextContent("1 equivocation event recorded");
    expect(findings.at(-1)).toHaveTextContent("Info");
    expect(region("Federation").getByText("Failing")).toBeInTheDocument();
    expect(region("Attention").getByText("Server restarted")).toBeInTheDocument();
  });

  it("never presents an offline node's last readings as current", async () => {
    render(<OperatorPreview />);
    await choose("Offline");
    expect(screen.getByRole("status")).toHaveTextContent("Critical");
    expect(region("Node health").getByText("No signal")).toBeInTheDocument();
    expect(evidence().getAllByText("Unknown now")).toHaveLength(3);
    expect(evidence().queryByText("Verified in Bitcoin")).not.toBeInTheDocument();
    expect(region("State tree").getByText(/Last read 4 min ago/)).toBeInTheDocument();
  });
});
