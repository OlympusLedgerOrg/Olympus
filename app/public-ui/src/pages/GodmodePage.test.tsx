// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildScenario } from "../components/godmode/fixtures";
import { useNodeConsole } from "../hooks/useNodeConsole";
import { clearStoredAdminKey, clearStoredApiKey, setStoredApiKey } from "../lib/storage";
import GodmodePage from "./GodmodePage";

vi.mock("../hooks/useNodeConsole", () => ({ useNodeConsole: vi.fn() }));
const hook = vi.mocked(useNodeConsole);
const KEY = "ab".repeat(32);

const show = () =>
  render(
    <MemoryRouter>
      <GodmodePage />
    </MemoryRouter>,
  );

beforeEach(() => {
  hook.mockReset();
  clearStoredApiKey();
  clearStoredAdminKey();
});

describe("<GodmodePage>", () => {
  it("polls nothing without a session", () => {
    show();
    expect(screen.getByText(/No admin session/)).toBeInTheDocument();
    expect(hook).not.toHaveBeenCalled();
  });

  it("reads the node with the session key and refreshes on request", async () => {
    setStoredApiKey(KEY);
    const refresh = vi.fn();
    const now = Date.now();
    hook.mockReturnValue({
      snapshot: buildScenario("healthy", now),
      now,
      refreshing: false,
      refresh,
    });
    show();
    expect(hook).toHaveBeenCalledWith(KEY);
    expect(screen.queryByText("DEMO DATA")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(refresh).toHaveBeenCalledOnce();
  });
});
