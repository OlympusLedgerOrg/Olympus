// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PdfSharingExport } from "./PdfSharingExport";
const renderPdf = vi.hoisted(() => vi.fn());
const save = vi.hoisted(() => vi.fn());
const validate = vi.hoisted(() => vi.fn());
const hash = vi.hoisted(() => vi.fn());
const desktop = vi.hoisted(() => vi.fn());
const ipc = vi.hoisted(() => vi.fn());
vi.mock("../../lib/api", () => ({ isTauri: desktop, tauriInvoke: ipc }));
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
  desktop.mockReset().mockReturnValue(false);
  ipc.mockReset();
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
  it("uses the native approved-path picker and renders exact selected bytes", async () => {
    desktop.mockReturnValue(true);
    const bytes = new TextEncoder().encode("%PDF-1.4").buffer;
    ipc
      .mockResolvedValueOnce({ name: "redacted.pdf", path: "C:/test/redacted.pdf" })
      .mockResolvedValueOnce(bytes);
    renderPdf.mockResolvedValue({
      pages: [{ preview: "data:image/jpeg;base64,AQ==" }],
      pdf: new Uint8Array([1, 2, 3]),
    });
    render(<PdfSharingExport />);
    const inspect = screen.getByText("Inspect PDF sharing copy");
    expect(inspect).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Choose an already redacted PDF" }));
    expect(await screen.findByText("redacted.pdf")).toBeInTheDocument();
    expect(ipc.mock.calls).toEqual([
      ["pick_file_path", {}],
      ["read_file_for_render", { path: "C:/test/redacted.pdf" }],
    ]);
    expect(inspect).not.toBeDisabled();
    fireEvent.click(inspect);
    await screen.findByText(/1 pages rendered/);
    expect(renderPdf.mock.calls[0][0]).toEqual(new Uint8Array(bytes));
    expect(screen.getByText("Save PDF sharing copy")).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I reviewed every/));
    fireEvent.click(screen.getByText("Save PDF sharing copy"));
    expect(save).toHaveBeenCalledTimes(1);
  });
  it("cancelling a new native pick clears the old candidate", async () => {
    desktop.mockReturnValue(true);
    ipc
      .mockResolvedValueOnce({ name: "redacted.pdf", path: "C:/test/redacted.pdf" })
      .mockResolvedValueOnce(new TextEncoder().encode("%PDF-1.4").buffer)
      .mockResolvedValueOnce(null);
    renderPdf.mockResolvedValue({
      pages: [{ preview: "data:image/jpeg;base64,AQ==" }],
      pdf: new Uint8Array([1, 2, 3]),
    });
    render(<PdfSharingExport />);
    const picker = screen.getByRole("button", { name: "Choose an already redacted PDF" });
    fireEvent.click(picker);
    await screen.findByText("redacted.pdf");
    fireEvent.click(screen.getByText("Inspect PDF sharing copy"));
    await screen.findByText(/1 pages rendered/);
    fireEvent.click(picker);
    await waitFor(() => expect(picker).not.toBeDisabled());
    expect(screen.getByText("No file chosen")).toBeInTheDocument();
    expect(screen.getByText("Inspect PDF sharing copy")).toBeDisabled();
    expect(screen.queryByText("Save PDF sharing copy")).not.toBeInTheDocument();
  });
  it("displays native read errors and refuses to render", async () => {
    desktop.mockReturnValue(true);
    ipc
      .mockResolvedValueOnce({ name: "redacted.pdf", path: "C:/test/redacted.pdf" })
      .mockRejectedValueOnce("Native read denied");
    render(<PdfSharingExport />);
    fireEvent.click(screen.getByRole("button", { name: "Choose an already redacted PDF" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Native read denied");
    expect(screen.getByText("Inspect PDF sharing copy")).toBeDisabled();
    expect(renderPdf).not.toHaveBeenCalled();
  });
  it("refuses a non-PDF selection without reading bytes", async () => {
    desktop.mockReturnValue(true);
    ipc.mockResolvedValueOnce({ name: "other.txt", path: "C:/test/other.txt" });
    render(<PdfSharingExport />);
    fireEvent.click(screen.getByRole("button", { name: "Choose an already redacted PDF" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Choose a redacted PDF");
    expect(ipc).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Inspect PDF sharing copy")).toBeDisabled();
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
