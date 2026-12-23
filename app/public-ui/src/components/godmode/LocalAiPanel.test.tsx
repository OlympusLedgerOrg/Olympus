// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { tauriInvoke } from "../../lib/api";
import LocalAiPanel from "./LocalAiPanel";

vi.mock("../../lib/api", () => ({ tauriInvoke: vi.fn() }));
const invoke = vi.mocked(tauriInvoke);
const reply = {
  device: "NPU",
  actual_devices: ["NPU"],
  device_name: "Intel AI Boost",
  compile_ms: 2200,
  median_ms: 1.72,
  matches: [{ index: 0, similarity: 0.5 }],
};
beforeEach(() => {
  invoke.mockReset();
});

describe("LocalAiPanel", () => {
  it("does not call the runtime before explicit action", () => {
    render(<LocalAiPanel />);
    expect(invoke).not.toHaveBeenCalled();
  });

  it("selects NPU explicitly and reports actual execution after a synthetic probe", async () => {
    invoke.mockResolvedValue(reply);
    render(<LocalAiPanel />);
    await userEvent.click(screen.getByRole("button", { name: "Test accelerator" }));
    await waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("local_ai_rank", {
        request: {
          device: "NPU",
          query: "Sensitive personal identifying information",
          lines: expect.arrayContaining([expect.stringContaining("personnel record")]),
        },
      }),
    );
    expect(await screen.findByText(/Intel AI Boost/)).toBeInTheDocument();
    expect(screen.getByText(/1.72 ms/)).toBeInTheDocument();
  });

  it("does not report CPU fallback as an NPU success", async () => {
    invoke.mockResolvedValue({ ...reply, actual_devices: ["CPU"] });
    render(<LocalAiPanel />);
    await userEvent.click(screen.getByRole("button", { name: "Test accelerator" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/not confirmed/);
    expect(screen.queryByText(/Actual execution device/)).not.toBeInTheDocument();
  });

  it("only submits explicit text and clears the old result on input changes", async () => {
    invoke.mockResolvedValue(reply);
    render(<LocalAiPanel />);
    await userEvent.type(screen.getByLabelText("Text lines (not saved)"), "My example");
    expect(invoke).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Rank pasted text locally" }));
    expect(await screen.findByText(/Actual execution device/)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("My example");
    expect(invoke).toHaveBeenCalledWith("local_ai_rank", {
      request: {
        device: "NPU",
        query: "Sensitive personal identifying information",
        lines: ["My example"],
      },
    });
    await userEvent.selectOptions(screen.getByLabelText("Accelerator"), "CPU");
    expect(screen.queryByText(/Actual execution device/)).not.toBeInTheDocument();
  });
});
