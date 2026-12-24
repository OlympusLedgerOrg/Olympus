// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/pdfEncryption", () => ({ isEncryptedPdf: vi.fn() }));

import { isEncryptedPdf } from "../lib/pdfEncryption";
import LockedPdfNotice from "./LockedPdfNotice";

const check = vi.mocked(isEncryptedPdf);
const locked = new File(["a"], "locked.pdf");
const open = new File(["b"], "open.pdf");

describe("<LockedPdfNotice>", () => {
  beforeEach(() => {
    check.mockReset();
  });

  it("explains what a locked PDF can and cannot do", async () => {
    check.mockResolvedValue(true);
    render(<LockedPdfNotice file={locked} />);
    const notice = await screen.findByRole("status");
    expect(notice).toHaveTextContent(
      "This PDF is password-protected. You can record and verify it, but not redact it.",
    );
    expect(notice).toHaveTextContent("add the unlocked copy as a new record");
  });

  it("goes away when an unlocked file replaces the locked one", async () => {
    check.mockImplementation(async (f) => f === locked);
    const { rerender } = render(<LockedPdfNotice file={locked} />);
    await screen.findByRole("status");
    rerender(<LockedPdfNotice file={open} />);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("ignores a slow answer about a file that was replaced", async () => {
    let answer: (v: boolean) => void = () => {};
    check.mockImplementation((f) =>
      f === locked ? new Promise((r) => (answer = r)) : Promise.resolve(false),
    );
    const { rerender } = render(<LockedPdfNotice file={locked} />);
    rerender(<LockedPdfNotice file={open} />);
    await act(async () => answer(true));
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("stays silent when the check fails", async () => {
    check.mockRejectedValue(new Error("unreadable"));
    render(<LockedPdfNotice file={locked} />);
    await act(async () => {});
    expect(screen.queryByRole("status")).toBeNull();
  });
});
