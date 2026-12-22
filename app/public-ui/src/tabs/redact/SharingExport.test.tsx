// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SharingExport } from "./SharingExport";

const native = vi.hoisted(() => vi.fn());
vi.mock("../../lib/api", () => ({ isTauri: () => true, tauriInvoke: native }));
vi.mock("../../lib/blake3", () => ({ hashBytes: async () => "a".repeat(64) }));

function choose(name: string, content: string) {
  const file = new File([content], name);
  Object.defineProperty(file, "arrayBuffer", {
    value: async () => new TextEncoder().encode(content).buffer,
  });
  fireEvent.change(screen.getByLabelText("Choose a redacted TXT or Markdown file"), {
    target: { files: [file] },
  });
}

beforeEach(() => {
  native.mockReset();
  native.mockResolvedValue("local/path");
});

describe("Sanitize for sharing", () => {
  it("blocks unsupported documents even if the user supplies phrases", () => {
    render(<SharingExport />);
    choose("demo.docx", "example");
    fireEvent.change(screen.getByLabelText(/Sensitive phrases/), { target: { value: "example" } });
    expect(screen.getByRole("alert")).toHaveTextContent("Unsupported format");
    expect(screen.getByText("Inspect sharing copy")).toBeDisabled();
    expect(native).not.toHaveBeenCalled();
  });

  it("requires preview review and saves only the new text with no overwrite", async () => {
    render(<SharingExport />);
    choose("sensitive-name.md", "---\nauthor: hidden\n---\nSafe\nsecret\n");
    fireEvent.change(screen.getByLabelText(/Sensitive phrases/), { target: { value: "secret" } });
    fireEvent.click(screen.getByText("Inspect sharing copy"));
    expect(await screen.findByText(/Removed 1 matching lines/)).toBeInTheDocument();
    const save = screen.getByText("Save sharing copy");
    expect(save).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I reviewed/));
    fireEvent.click(save);
    await waitFor(() =>
      expect(native).toHaveBeenCalledExactlyOnceWith("save_text_to_disk", {
        content: "Safe\n",
        filenameHint: "sharing-copy.txt",
        newFileOnly: true,
      }),
    );
    fireEvent.change(screen.getByLabelText(/Sensitive phrases/), { target: { value: "Safe" } });
    expect(screen.queryByText("Save sharing copy")).not.toBeInTheDocument();
  });
});
