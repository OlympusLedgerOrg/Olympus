// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PdfSharingExport } from "./PdfSharingExport";
const renderPdf = vi.hoisted(() => vi.fn());
const save = vi.hoisted(() => vi.fn());
const validate = vi.hoisted(() => vi.fn());
const hash = vi.hoisted(() => vi.fn());
vi.mock("../../lib/pdfSharingCopy", () => ({
  assertImageOnlySharingCopy: validate,
  MAX_PDF_SHARING_INPUT: 32 * 1024 * 1024,
  PDF_SHARING_NAME: "sharing-copy.pdf",
  preparePdfSharingCopy: renderPdf,
}));
vi.mock("../../lib/download", () => ({ downloadBlob: save }));
vi.mock("../../lib/blake3", () => ({ hashBytes: hash }));
function choose(name: string) {
  const file = new File(["%PDF-1.4"], name);
  Object.defineProperty(file, "arrayBuffer", {
    value: async () => new TextEncoder().encode("%PDF-1.4").buffer,
  });
  fireEvent.change(screen.getByLabelText("Choose an already redacted PDF"), {
    target: { files: [file] },
  });
}
beforeEach(() => {
  renderPdf.mockReset();
  save.mockReset();
  validate.mockReset();
  hash.mockReset();
  hash.mockResolvedValueOnce("a".repeat(64)).mockResolvedValueOnce("b".repeat(64));
});
describe("PDF sharing copy", () => {
  it("requires rendered page review and downloads only new PDF", async () => {
    renderPdf.mockResolvedValue({
      pages: [
        { preview: "data:image/jpeg;base64,AQ==" },
        { preview: "data:image/jpeg;base64,Ag==" },
      ],
      pdf: new Uint8Array([1, 2, 3]),
    });
    render(<PdfSharingExport />);
    choose("redacted-person.pdf");
    fireEvent.click(screen.getByText("Inspect PDF sharing copy"));
    expect(await screen.findByText(/2 pages rendered/)).toBeInTheDocument();
    expect(screen.getByAltText("Sharing copy page 2")).toBeInTheDocument();
    const btn = screen.getByText("Save PDF sharing copy");
    expect(btn).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I reviewed every/));
    fireEvent.click(btn);
    expect(save).toHaveBeenCalledTimes(1);
    expect(save.mock.calls[0][1]).toBe("sharing-copy.pdf");
    expect(save.mock.calls[0][0].size).toBe(3);
    choose("new.pdf");
    expect(screen.queryByText("Save PDF sharing copy")).not.toBeInTheDocument();
  });
  it("refuses download if output validation fails", async () => {
    renderPdf.mockResolvedValue({
      pages: [{ preview: "data:image/jpeg;base64,AQ==" }],
      pdf: new Uint8Array([1, 2, 3]),
    });
    validate.mockImplementation(() => {
      throw new Error("PDF sharing copy refused: unexpected PDF structure or metadata.");
    });
    render(<PdfSharingExport />);
    choose("redacted.pdf");
    fireEvent.click(screen.getByText("Inspect PDF sharing copy"));
    await screen.findByText(/1 pages rendered/);
    fireEvent.click(screen.getByLabelText(/I reviewed every/));
    fireEvent.click(screen.getByText("Save PDF sharing copy"));
    expect(screen.getByRole("alert")).toHaveTextContent("PDF sharing copy refused");
    expect(save).not.toHaveBeenCalled();
    expect(screen.queryByText(/download started/)).not.toBeInTheDocument();
  });
  it("does not allow download if a page fails", async () => {
    renderPdf.mockRejectedValue(new Error("bad page"));
    render(<PdfSharingExport />);
    choose("redacted.pdf");
    fireEvent.click(screen.getByText("Inspect PDF sharing copy"));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("bad page"));
    expect(save).not.toHaveBeenCalled();
    expect(screen.queryByText("Save PDF sharing copy")).not.toBeInTheDocument();
  });
});
