// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../lib/api", async (original) => ({
  ...(await original<typeof import("../../lib/api")>()),
  checkCalendars: vi.fn(),
}));

import { ApiError, checkCalendars, type CalendarReachability } from "../../lib/api";
import CalendarCheck from "./CalendarCheck";

const mocked = vi.mocked(checkCalendars);
const entry = (name: string, over: Partial<CalendarReachability> = {}): CalendarReachability => ({
  target: `https://${name}.example/`,
  http_status: 200,
  no_answer: null,
  elapsed_ms: 120,
  ...over,
});
const answer = (...calendars: CalendarReachability[]) =>
  mocked.mockResolvedValue({ checked_at: new Date().toISOString(), calendars });
const down = { http_status: null, no_answer: "timeout" } as const;

async function check() {
  render(<CalendarCheck apiKey="key" />);
  await userEvent.click(screen.getByRole("button"));
  return within(screen.getByRole("status", { name: "Calendar check" }));
}

beforeEach(() => {
  mocked.mockReset();
});

describe("<CalendarCheck>", () => {
  it("contacts nothing until asked", async () => {
    answer(entry("one"));
    render(<CalendarCheck apiKey="key" />);
    expect(mocked).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Check calendar reachability" }));
    expect(mocked).toHaveBeenCalledExactlyOnceWith("key");
  });

  it("does not read a reachable calendar as a confirmed timestamp", async () => {
    answer(entry("one"), entry("two"));
    const status = await check();
    expect(await status.findByText(/can reach every calendar/)).toHaveTextContent(
      "They are still pending.",
    );
    expect(status.getAllByText(/Reachable, 120 ms/)).toHaveLength(2);
  });

  it("names the calendars that did not answer, and why", async () => {
    answer(entry("one"), entry("two", down));
    const status = await check();
    expect(await status.findByText(/can use 1 of 2 calendars/)).toBeInTheDocument();
    expect(status.getByText("two.example").parentElement).toHaveTextContent("No answer in time");
  });

  it("does not count an error page or a redirect as reachable", async () => {
    answer(entry("one", { http_status: 503 }), entry("two", { http_status: 302 }));
    const status = await check();
    expect(await status.findByText(/could not use any calendar/)).toBeInTheDocument();
    expect(status.getByText(/HTTP 503/)).toBeInTheDocument();
    expect(status.getByText(/HTTP 302/)).toBeInTheDocument();
    expect(status.queryByText(/^Reachable/)).not.toBeInTheDocument();
  });

  it("says when no calendar is configured, instead of claiming all are reachable", async () => {
    answer();
    const status = await check();
    expect(await status.findByText(/No calendar is configured/)).toBeInTheDocument();
    expect(status.queryByText(/every calendar/)).not.toBeInTheDocument();
  });

  it("says why a check could not run", async () => {
    mocked.mockRejectedValue(new ApiError(501, "not_implemented"));
    const status = await check();
    expect(await status.findByText("This build cannot check calendars.")).toBeInTheDocument();
  });

  it("clears the last answer while a new check runs", async () => {
    answer(entry("one"));
    const status = await check();
    await status.findByText(/can reach every calendar/);
    mocked.mockReturnValue(new Promise(() => {}));
    await userEvent.click(screen.getByRole("button"));
    expect(screen.getByRole("button", { name: /Checking/ })).toBeDisabled();
    await waitFor(() => expect(status.queryByText(/every calendar/)).not.toBeInTheDocument());
  });
});
