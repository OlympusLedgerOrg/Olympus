import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/blake3", () => ({
  hashFile: vi.fn(),
  hashBytes: vi.fn(),
}));
// Declared JSON goes through the canonicalizer; its real WASM is covered by
// lib/canonicalJson.conformance.test.ts, so only the call is stubbed here.
vi.mock("../lib/canonicalJson", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/canonicalJson")>()),
  canonicalizeJson: vi.fn(async () => new TextEncoder().encode('{"a":1}')),
}));

import { hashBytes, hashFile } from "../lib/blake3";
import { CanonicalJsonRefusal, canonicalizeJson } from "../lib/canonicalJson";
import FileHasher from "./FileHasher";

const mockedHashFile = vi.mocked(hashFile);
const mockedHashBytes = vi.mocked(hashBytes);

function makeFile(name = "doc.pdf", size = 1024) {
  return new File([new Uint8Array(size)], name, { type: "application/pdf" });
}

beforeEach(() => {
  mockedHashFile.mockReset();
  mockedHashBytes.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<FileHasher>", () => {
  it("renders the empty-state prompt by default", () => {
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    expect(screen.getByText(/Drop a file here/)).toBeInTheDocument();
    expect(screen.getByText(/browse files/)).toBeInTheDocument();
    // Dropping sends the hash at once, so the copy must not say nothing is sent.
    expect(screen.getByText(/only the hash is sent/)).toBeInTheDocument();
  });

  it("hashes a dropped file and emits the hex to onHash + 0% start to onProgress", async () => {
    const onHash = vi.fn();
    const onProgress = vi.fn();
    mockedHashFile.mockResolvedValue("ff".repeat(32));
    render(<FileHasher onHash={onHash} onProgress={onProgress} />);
    const file = makeFile("dropped.pdf");
    fireEvent.drop(screen.getByRole("button"), {
      dataTransfer: { files: [file] },
    });
    await waitFor(() =>
      expect(onHash).toHaveBeenCalledWith("ff".repeat(32), {
        hash: "ff".repeat(32),
        canonicalized: false,
      }),
    );
    // onProgress(0) is fired before hashFile; intermediate calls come from
    // hashFile's progress callback (if any). The source does NOT call
    // onProgress(100) on completion — only the internal setProgress(100).
    expect(onProgress).toHaveBeenCalledWith(0);
  });

  it("emits the canonical hash for a JSON file and shows the raw-bytes hash", async () => {
    const onHash = vi.fn();
    mockedHashBytes.mockImplementation(async (b: Uint8Array) =>
      new TextDecoder().decode(b) === '{"a":1}' ? "c".repeat(64) : "r".repeat(64),
    );
    render(<FileHasher onHash={onHash} onProgress={vi.fn()} />);
    const file = new File(['{ "a" : 1 }'], "record.json", { type: "application/json" });
    fireEvent.drop(screen.getByRole("button"), { dataTransfer: { files: [file] } });
    await waitFor(() =>
      expect(onHash).toHaveBeenCalledWith("c".repeat(64), {
        hash: "c".repeat(64),
        canonicalized: true,
        rawHash: "r".repeat(64),
      }),
    );
    expect(mockedHashFile).not.toHaveBeenCalled();
    expect(await screen.findByTestId("canonical-json-note")).toHaveTextContent("r".repeat(64));
    expect(screen.queryByTestId("json-refusal-note")).not.toBeInTheDocument();
  });

  it("emits the raw hash with the reason for JSON ingest will not canonicalize", async () => {
    const onHash = vi.fn();
    vi.mocked(canonicalizeJson).mockRejectedValueOnce(
      new CanonicalJsonRefusal("trailing data after JSON value"),
    );
    mockedHashBytes.mockResolvedValue("r".repeat(64));
    render(<FileHasher onHash={onHash} onProgress={vi.fn()} />);
    const file = new File(['{"a":1} x'], "redacted.json", { type: "application/json" });
    fireEvent.drop(screen.getByRole("button"), { dataTransfer: { files: [file] } });
    await waitFor(() =>
      expect(onHash).toHaveBeenCalledWith("r".repeat(64), {
        hash: "r".repeat(64),
        canonicalized: false,
        rawHash: "r".repeat(64),
        refusal: "trailing data after JSON value",
      }),
    );
    expect(await screen.findByTestId("json-refusal-note")).toHaveTextContent(
      /trailing data after JSON value.*redaction upload/,
    );
    expect(screen.queryByTestId("canonical-json-note")).not.toBeInTheDocument();
  });

  it("forwards onFile when the trio is supplied", async () => {
    const onFile = vi.fn();
    mockedHashFile.mockResolvedValue("ab".repeat(32));
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} onFile={onFile} />);
    const file = makeFile();
    fireEvent.drop(screen.getByRole("button"), {
      dataTransfer: { files: [file] },
    });
    await waitFor(() => expect(onFile).toHaveBeenCalledWith(file));
  });

  it("shows HASHING: <filename> with a progress bar while in flight", async () => {
    // Promise that resolves only when we release it, so the hashing state
    // is observable.
    let release!: (h: string) => void;
    mockedHashFile.mockImplementation(() => new Promise<string>((r) => (release = r)));
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    fireEvent.drop(screen.getByRole("button"), {
      dataTransfer: { files: [makeFile("doc.pdf")] },
    });
    expect(await screen.findByText(/HASHING:/)).toBeInTheDocument();
    expect(screen.getByText("doc.pdf")).toBeInTheDocument();
    release("ab".repeat(32));
  });

  it("renders an error message when hashFile rejects", async () => {
    mockedHashFile.mockRejectedValue(new Error("blake3 wasm blocked"));
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    fireEvent.drop(screen.getByRole("button"), {
      dataTransfer: { files: [makeFile()] },
    });
    expect(await screen.findByText(/blake3 wasm blocked/)).toBeInTheDocument();
  });

  it("file-input change fires the same hash pipeline as drop", async () => {
    const onHash = vi.fn();
    mockedHashFile.mockResolvedValue("cc".repeat(32));
    render(<FileHasher onHash={onHash} onProgress={vi.fn()} />);
    const input = document.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [makeFile("via-input.pdf")] } });
    await waitFor(() => expect(onHash).toHaveBeenCalledWith("cc".repeat(32), expect.anything()));
  });

  it("after hashing completes, renders the file name + 'drop another' hint", async () => {
    mockedHashFile.mockResolvedValue("aa".repeat(32));
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    fireEvent.drop(screen.getByRole("button"), {
      dataTransfer: { files: [makeFile("done.pdf", 2 * 1024 * 1024)] },
    });
    // Wait on the "drop another" hint, not the file name: the name is also
    // rendered in the HASHING state, so waiting on it can resolve before
    // hashFile settles and race the completed-state assertions on slow
    // runners. The hint shares a text node with the file size, so use a
    // function matcher rather than an exact string.
    expect(
      await screen.findByText((text) => /drop another/i.test(text), undefined, {
        timeout: 3000,
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/HASHING:/)).not.toBeInTheDocument();
    expect(screen.getByText("done.pdf")).toBeInTheDocument();
    // 2 MB formatted as "2.0 MB"
    expect(screen.getByText((text) => /2\.0 MB/.test(text))).toBeInTheDocument();
  });

  it("Enter on the drop region opens the chooser once; repeats are ignored while it is open", () => {
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    const region = screen.getByRole("button");
    const input = document.querySelector('input[type="file"]') as HTMLInputElement;
    const clickSpy = vi.spyOn(input, "click");
    fireEvent.keyDown(region, { key: "Enter" });
    expect(clickSpy).toHaveBeenCalledTimes(1);
    // QA7: a second activation while the native chooser is open queued
    // another chooser behind it. The guard must swallow repeats...
    fireEvent.keyDown(region, { key: " " });
    fireEvent.click(region);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    // ...until the chooser closes and window focus returns (cancel path),
    // after which opening works again.
    fireEvent.focus(window);
    fireEvent.click(region);
    expect(clickSpy).toHaveBeenCalledTimes(2);
  });

  it("chooser cancel clears the guard without window focus returning (QA9)", () => {
    render(<FileHasher onHash={vi.fn()} onProgress={vi.fn()} />);
    const region = screen.getByRole("button");
    const input = document.querySelector('input[type="file"]') as HTMLInputElement;
    const clickSpy = vi.spyOn(input, "click");
    fireEvent.click(region);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    // GTK cancel in QA9 never returned window focus, so the focus-only
    // clearing left the guard stuck until reload. The input's cancel
    // event is the exit path that must clear it.
    fireEvent(input, new Event("cancel"));
    fireEvent.click(region);
    expect(clickSpy).toHaveBeenCalledTimes(2);
    // Double activation while open still opens exactly one.
    fireEvent.click(region);
    expect(clickSpy).toHaveBeenCalledTimes(2);
  });
});
