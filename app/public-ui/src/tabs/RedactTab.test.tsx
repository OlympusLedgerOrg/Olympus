/**
 * Smoke + interaction tests for <RedactTab> (the object-level redaction
 * producer UI, ADR-0026).
 *
 * The tab is a thin view over `useRedactionCreate`; these tests drive it with a
 * hand-built hook stub and assert the view wires user actions to the right hook
 * callbacks and renders each state (empty / loading manifest / object checklist
 * / done / error).
 *
 * Two execution paths share this component:
 *
 *   • Browser fallback — `isTauri()` is false (the default mock). The drop zone
 *     forwards bytes via `hook.onFile`, the picker clicks a hidden <input>, and
 *     redact progress is indeterminate.
 *   • Tauri (desktop) — `isTauri()` returns true. A native `file-dropped` event
 *     listener registers on mount, the picker calls the `pick_file_path` IPC
 *     command, the browser <input>/onDrop paths become no-ops, and redact
 *     progress is a determinate percent bar fed from Rust.
 *
 * The Tauri branches are the ones a real desktop user hits but jsdom cannot
 * exercise without mocking `isTauri`, `tauriInvoke`, and the `@tauri-apps/api/
 * event` `listen` import — which is what this file covers.
 */
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// `../lib/api` is mocked so we can flip `isTauri()` per test and observe the
// `tauriInvoke` calls the Tauri code paths make. The component only imports
// `isTauri` + `tauriInvoke` from this module; the type-only imports below are
// erased at compile time and do not need to appear in the factory.
vi.mock("../lib/api", async (importOriginal) => {
  // Only `isTauri`/`tauriInvoke` are stubbed. The format predicates come from
  // the REAL module: RedactTab gates the box-selection block on `supportsRender`
  // and the no-safe-fallback notice on `describesWords`, so a hand-copied
  // predicate would stop tracking the real one and hide a wrong gate (a `.docx`
  // reaching pdf.js) rather than catch it.
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, isTauri: vi.fn(() => false), tauriInvoke: vi.fn() };
});

// The native drag-drop listener is registered via a dynamic
// `import("@tauri-apps/api/event")` inside RedactTab's mount effect. Each test
// that needs it sets `mockedListen`'s implementation to capture the callback.
// pdf.js cannot render in jsdom. The drag→object-id mapping has its own suites
// (redactionHitTest, PdfBoxSelect); here the component is a stub whose button
// fires `onResolve`, so this file can cover RedactTab's box-hit rendering.
vi.mock("../components/PdfBoxSelect", () => ({
  PdfBoxSelect: ({ onResolve }: { onResolve: (h: unknown[]) => void }) => (
    <button
      data-testid="stub-resolve"
      onClick={() =>
        onResolve([
          { objId: 96, label: "Image 200×100", kind: "image", wholePage: false },
          { objId: 2, label: "Page 1 — text", kind: "content_stream", wholePage: true },
        ])
      }
    >
      resolve
    </button>
  ),
}));

// The word overlay has its own suite (PdfWordSelect.test.tsx); here the gate
// and placement in the tab are what matter, so the component is a stub.
vi.mock("../components/PdfWordSelect", () => ({
  PdfWordSelect: () => <div data-testid="stub-pdf-word-select" />,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

import RedactTab from "./RedactTab";
import { renderWithSkin } from "../__tests__/render";
import { isTauri, tauriInvoke } from "../lib/api";
import { listen } from "@tauri-apps/api/event";
import type { useRedactionCreate } from "../hooks/useRedactionCreate";
import type { RedactionManifestResponse, RedactDocumentResponse } from "../lib/api";

type Hook = ReturnType<typeof useRedactionCreate>;

const mockedIsTauri = vi.mocked(isTauri);
const mockedTauriInvoke = vi.mocked(tauriInvoke);
const mockedListen = vi.mocked(listen);

const CONTENT_HASH = "ab".repeat(32);

function manifest(
  ids: number[],
  format: RedactionManifestResponse["format"] = "pdf-object",
): RedactionManifestResponse {
  return {
    contentHash: CONTENT_HASH,
    format,
    originalRoot: "cd".repeat(32),
    objectCount: ids.length,
    objects: ids.map((segmentId) => ({ segmentId, byteLength: 100, label: null })),
  };
}

function doneResult(redactedObjIds: number[]): RedactDocumentResponse {
  const redacted = new Set(redactedObjIds);
  return {
    redactedBase64: "QUJD",
    proofEmbedded: false,
    bundle: {
      version: 5,
      original_root: "cd".repeat(32),
      format: "pdf-object",
      segment_count: 3,
      recipient_id: "1",
      segments: [1, 2, 3].map((id) =>
        redacted.has(id)
          ? {
              segment_id: id,
              redacted: true,
              artifact_offset: 0,
              artifact_length: 0,
              leaf_hex: "ab".repeat(32),
            }
          : {
              segment_id: id,
              redacted: false,
              artifact_offset: 0,
              artifact_length: 10,
              blinding_hex: "12".repeat(32),
            },
      ),
      nullifier: "ef".repeat(32),
      slh_dsa: {
        suite: "slh-dsa-sha2-256s",
        key_id_hex: "d9".repeat(32),
        signature_hex: "00".repeat(29_792),
      },
    },
  };
}

/** Full hand-built stub of `useRedactionCreate`'s return value: every state
 *  field RedactTab reads plus every callback it may invoke. */
function makeHook(overrides: Partial<Hook> = {}): Hook {
  return {
    // ── State ──
    stage: "idle",
    fileName: null,
    fileSize: 0,
    contentHash: null,
    manifest: null,
    descriptions: null,
    segments: null,
    selectedIds: [],
    recipientId: "",
    result: null,
    error: null,
    progress: null,
    savedRedactedPath: null,
    filePath: null,
    documentBytes: null,
    // ── Callbacks ──
    onFile: vi.fn(),
    onFilePath: vi.fn(),
    toggleId: vi.fn(),
    toggleIds: vi.fn(),
    clearSelection: vi.fn(),
    setRecipientId: vi.fn(),
    redact: vi.fn(),
    downloadRedacted: vi.fn(),
    downloadBundle: vi.fn(),
    reset: vi.fn(),
    ...overrides,
  } as Hook;
}

function setup(overrides: Partial<Hook> = {}) {
  const hook = makeHook(overrides);
  return { hook, ...renderWithSkin(<RedactTab hook={hook} />) };
}

/** The picker button is the first <button> inside the drop region. */
function pickerButton(region: HTMLElement): HTMLButtonElement {
  const btn = region.querySelector("button");
  if (!btn) throw new Error("picker button not found inside drop region");
  return btn as HTMLButtonElement;
}

function getDropRegion(): HTMLElement {
  return screen.getByRole("region", { name: /Drop the original document/i });
}

beforeEach(() => {
  mockedIsTauri.mockReset();
  mockedIsTauri.mockReturnValue(false); // browser by default
  mockedTauriInvoke.mockReset();
  mockedListen.mockReset();
  mockedListen.mockImplementation(async () => () => {});
});

afterEach(() => {
  vi.clearAllMocks();
});

// ── Browser-path rendering + wiring ──────────────────────────────────────────

describe("<RedactTab> (browser path)", () => {
  it("renders the original-document drop zone naming every supported type", () => {
    setup();
    expect(getDropRegion()).toBeInTheDocument();
    expect(screen.getByText(/ORIGINAL_DOCUMENT/)).toBeInTheDocument();
    expect(
      screen.getByText(/committed PDF, Word, Excel, PowerPoint, XML or text/),
    ).toBeInTheDocument();
    expect(screen.getByText(/\.docx, \.xlsx, \.pptx/)).toBeInTheDocument();
    expect(screen.queryByText(/original PDF/)).not.toBeInTheDocument();
  });

  it("shows a loading affordance while the manifest is fetched", () => {
    setup({ stage: "loading_manifest", fileName: "doc.pdf", fileSize: 320 });
    expect(screen.getByText(/Loading object manifest/i)).toBeInTheDocument();
  });

  it("renders the object checklist with size info and wires toggle", () => {
    const hook = makeHook({
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.getByText("#1")).toBeInTheDocument();
    expect(screen.getByText("#3")).toBeInTheDocument();
    expect(screen.getByText(/0\/3 hidden/)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Hide object 2"));
    expect(hook.toggleId).toHaveBeenCalledWith(2);
  });

  it("reflects the selected (hidden) count and wires clear all", () => {
    const hook = makeHook({
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.getByText(/1\/3 hidden/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("clear all"));
    expect(hook.clearSelection).toHaveBeenCalled();
  });

  it("renders the ADR-0029 A2 page-grouped, labelled checklist when descriptions are present", () => {
    const { hook } = setup({
      manifest: manifest([1, 2, 3]),
      descriptions: [
        {
          objId: 1,
          byteLength: 100,
          kind: "page",
          label: "Page 1 (structure)",
          page: 1,
          preview: null,
          width: null,
          height: null,
          filter: null,
          baseFont: null,
          typeName: "Page",
          placements: [],
          placementsComplete: true,
        },
        {
          objId: 2,
          byteLength: 100,
          kind: "content_stream",
          label: "Page 1 — text",
          page: 1,
          preview: "Hello SECRET name",
          width: null,
          height: null,
          filter: null,
          baseFont: null,
          typeName: null,
          placements: [{ page: 1, x: 0, y: 0, w: 612, h: 792 }],
          placementsComplete: true,
        },
        {
          objId: 3,
          byteLength: 100,
          kind: "font",
          label: "Font: Helvetica",
          page: null,
          preview: null,
          width: null,
          height: null,
          filter: null,
          baseFont: "Helvetica",
          typeName: null,
          placements: [],
          placementsComplete: true,
        },
      ],
    });
    // Page-group + document-level headers.
    expect(screen.getByText("PAGE 1")).toBeInTheDocument();
    expect(screen.getByText("DOCUMENT-LEVEL")).toBeInTheDocument();
    // Human labels replace the bare id/size listing.
    expect(screen.getByText("Page 1 — text")).toBeInTheDocument();
    expect(screen.getByText("Font: Helvetica")).toBeInTheDocument();
    // Content-stream preview surfaced.
    expect(screen.getByText(/Hello SECRET name/)).toBeInTheDocument();
    // Checkboxes still wired by segment id.
    fireEvent.click(screen.getByLabelText("Hide object 2"));
    expect(hook.toggleId).toHaveBeenCalledWith(2);
  });

  it("disables REDACT until a manifest is loaded and an object is selected", () => {
    const { rerender } = setup({
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [],
    });
    expect(screen.getByText("REDACT_DOCUMENT")).toBeDisabled();
    rerender(
      <RedactTab
        hook={makeHook({
          fileName: "doc.pdf",
          fileSize: 320,
          contentHash: CONTENT_HASH,
          manifest: manifest([1, 2, 3]),
          selectedIds: [2],
          recipientId: "1",
        })}
      />,
    );
    expect(screen.getByText(/Metadata can still identify/)).toHaveTextContent(
      /original author, title, creator\/producer tools and creation\/modification dates/,
    );
    expect(screen.getByText("REDACT_DOCUMENT")).not.toBeDisabled();
  });

  it("wires the recipient input", () => {
    const hook = makeHook({
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
    });
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.change(screen.getByLabelText("Recipient ID"), { target: { value: "42" } });
    expect(hook.setRecipientId).toHaveBeenCalledWith("42");
  });

  it("renders download buttons and revealed segments on success (browser)", () => {
    const hook = makeHook({
      stage: "done",
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
      result: doneResult([2]),
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.getByText(/REVEALED_SEGMENTS/)).toBeInTheDocument();
    // Each revealed segment shows its hex blinding (segments 1 and 3).
    expect(screen.getAllByTitle("12".repeat(32))).toHaveLength(2);
    // Browser path shows the in-memory download button…
    fireEvent.click(screen.getByText("DOWNLOAD_REDACTED_FILE"));
    expect(hook.downloadRedacted).toHaveBeenCalled();
    // …and labels the bundle button DOWNLOAD (not SAVE).
    fireEvent.click(screen.getByText("DOWNLOAD_BUNDLE.json"));
    expect(hook.downloadBundle).toHaveBeenCalled();
  });

  it("shows what the hidden words can still give away", () => {
    const message = "1 hidden word(s) can still be measured";
    const hook = makeHook({
      stage: "done",
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      result: { ...doneResult([2]), warnings: [{ code: "wordWidth", message }] },
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.getByRole("alert")).toHaveTextContent(message);
  });

  it("surfaces an error message", () => {
    setup({ fileName: "doc.pdf", fileSize: 10, error: "boom" });
    expect(screen.getByText("boom")).toBeInTheDocument();
  });

  it("loads a file via the hidden file input", () => {
    const hook = makeHook();
    const { container } = renderWithSkin(<RedactTab hook={hook} />);
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(input).not.toBeNull();
    const f = new File(["data"], "in.pdf", { type: "application/pdf" });
    fireEvent.change(input, { target: { files: [f] } });
    expect(hook.onFile).toHaveBeenCalledWith(f);
  });

  it("fires redact from the action button", () => {
    const hook = makeHook({
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
    });
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.click(screen.getByText("REDACT_DOCUMENT"));
    expect(hook.redact).toHaveBeenCalled();
  });

  it("shows the busy label and disables actions while redacting", () => {
    setup({
      stage: "redacting",
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
    });
    expect(screen.getByText("REDACTING...")).toBeDisabled();
    expect(screen.getByText("RESET")).toBeDisabled();
  });

  it("fires reset from the action button when a file is loaded", () => {
    const hook = makeHook({
      stage: "done",
      fileName: "doc.pdf",
      fileSize: 10,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
      result: doneResult([2]),
    });
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.click(screen.getByText("RESET"));
    expect(hook.reset).toHaveBeenCalled();
  });

  // Branch 3: picker click in the browser routes to the hidden <input>, NOT to
  // any Tauri IPC. jsdom won't open a file chooser from a synthetic
  // input.click(), so we just assert no Tauri path was taken and onFilePath was
  // never called.
  it("picker click in the browser does not invoke Tauri IPC or onFilePath", () => {
    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.click(pickerButton(getDropRegion()));
    expect(mockedTauriInvoke).not.toHaveBeenCalled();
    expect(hook.onFilePath).not.toHaveBeenCalled();
  });

  // Branch 5: onDrop in the browser forwards the dropped File to hook.onFile.
  it("drop on the region forwards the file to hook.onFile (browser)", () => {
    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);
    const region = getDropRegion();
    const f = new File(["data"], "drop.pdf", { type: "application/pdf" });
    fireEvent.dragOver(region);
    fireEvent.dragLeave(region);
    fireEvent.drop(region, { dataTransfer: { files: [f] } });
    expect(hook.onFile).toHaveBeenCalledWith(f);
  });

  // Branch 6b: indeterminate "Redacting…" text shows when progress is null.
  it("renders the indeterminate Redacting text when progress is null", () => {
    setup({
      stage: "redacting",
      progress: null,
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
    });
    // The indeterminate paragraph reads "Redacting…" (ellipsis). The button
    // label is the upper-case "REDACTING..."; match the paragraph specifically.
    expect(screen.getByText(/^Redacting…$/)).toBeInTheDocument();
  });
});

// ── Tauri (desktop) path ──────────────────────────────────────────────────────
// These cover the branches a real desktop user hits: native drag-drop event,
// path-based picker IPC, browser-handler no-ops, and the determinate progress
// bar. Each test opts into Tauri mode via mockedIsTauri.mockReturnValue(true).

describe("<RedactTab> (Tauri path)", () => {
  beforeEach(() => {
    mockedIsTauri.mockReturnValue(true);
  });

  // Branch 1: the native `file-dropped` listener registers on mount, and its
  // callback forwards the dropped path/name to hook.onFilePath.
  it("registers the file-dropped listener on mount and forwards path+name", async () => {
    let captured: ((event: { payload: { path: string; name: string } }) => void) | undefined;
    mockedListen.mockImplementation(async (_event, cb) => {
      captured = cb as typeof captured;
      return () => {};
    });

    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);

    await waitFor(() =>
      expect(mockedListen).toHaveBeenCalledWith("file-dropped", expect.any(Function)),
    );
    expect(captured).toBeTypeOf("function");

    // Simulate the OS dropping a file onto the window.
    captured!({ payload: { path: "/p.pdf", name: "p.pdf" } });
    expect(hook.onFilePath).toHaveBeenCalledWith("/p.pdf", "p.pdf");
  });

  // Branch 2: clicking the picker in Tauri calls `pick_file_path` and forwards
  // the returned {path,name} to hook.onFilePath.
  it("picker click calls pick_file_path then forwards to onFilePath", async () => {
    mockedTauriInvoke.mockResolvedValue({ name: "x.pdf", path: "/x.pdf" });
    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);

    fireEvent.click(pickerButton(getDropRegion()));

    await waitFor(() => expect(mockedTauriInvoke).toHaveBeenCalledWith("pick_file_path", {}));
    await waitFor(() => expect(hook.onFilePath).toHaveBeenCalledWith("/x.pdf", "x.pdf"));
    // Browser <input> path must not be involved.
    expect(hook.onFile).not.toHaveBeenCalled();
  });

  // Branch 2b: a cancelled picker (null result) forwards nothing.
  it("picker click with a cancelled (null) result does not call onFilePath", async () => {
    mockedTauriInvoke.mockResolvedValue(null);
    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);

    fireEvent.click(pickerButton(getDropRegion()));

    await waitFor(() => expect(mockedTauriInvoke).toHaveBeenCalledWith("pick_file_path", {}));
    expect(hook.onFilePath).not.toHaveBeenCalled();
  });

  // Branch 4: onDrop is a no-op in Tauri — the native file-dropped event owns
  // drag-drop, so the React onDrop handler must NOT call hook.onFile.
  it("drop on the region is a no-op (native event handles it)", () => {
    const hook = makeHook();
    renderWithSkin(<RedactTab hook={hook} />);
    const region = getDropRegion();
    const f = new File(["data"], "drop.pdf", { type: "application/pdf" });
    fireEvent.drop(region, { dataTransfer: { files: [f] } });
    expect(hook.onFile).not.toHaveBeenCalled();
  });

  // Branch 6a: determinate progress bar renders an inner element scaled to the
  // current percent.
  it("renders a determinate progress bar at the current percent", () => {
    const { container } = setup({
      stage: "redacting",
      progress: 42,
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
      filePath: "/abs/doc.pdf",
    });
    // The percent is shown in the header…
    expect(screen.getByText("42%")).toBeInTheDocument();
    // …and the fill bar's inline width is "42%".
    const fill = container.querySelector('[style*="42%"]');
    expect(fill).not.toBeNull();
  });

  // The done panel hides the in-memory download button (file is already on
  // disk) and labels the bundle button SAVE rather than DOWNLOAD.
  it("hides DOWNLOAD_REDACTED_FILE and labels the bundle button SAVE on success", () => {
    const hook = makeHook({
      stage: "done",
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
      result: doneResult([2]),
      savedRedactedPath: "/out/doc_redacted.pdf",
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.queryByText("DOWNLOAD_REDACTED_FILE")).toBeNull();
    expect(screen.getByText("SAVE_BUNDLE.json")).toBeInTheDocument();
    // The saved path's basename is surfaced.
    expect(screen.getByText("doc_redacted.pdf")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByText("SAVE_BUNDLE.json"));
    expect(hook.downloadBundle).toHaveBeenCalled();
  });

  // A cancelled save dialog (also how a Windows-blocked save ends) leaves no file.
  it("says the redacted file was not saved when the save dialog returned no path", () => {
    const hook = makeHook({
      stage: "done",
      fileName: "doc.pdf",
      fileSize: 320,
      contentHash: CONTENT_HASH,
      manifest: manifest([1, 2, 3]),
      selectedIds: [2],
      recipientId: "1",
      result: doneResult([2]),
      savedRedactedPath: null,
    });
    renderWithSkin(<RedactTab hook={hook} />);
    expect(screen.getByRole("alert")).toHaveTextContent("The redacted file was not saved");
  });

  // The hidden browser <input> is not rendered in Tauri mode.
  it("does not render the hidden browser file input in Tauri mode", () => {
    setup();
    expect(screen.queryByTestId("redaction-original-picker")).toBeNull();
  });
});

// ── ADR-0029 A.5-4: box selection ────────────────────────────────────────────
// The drag itself is covered by PdfBoxSelect/redactionHitTest; these cover what
// RedactTab does with the result.

describe("RedactTab box selection", () => {
  const withBytes = (over: Partial<Hook> = {}) =>
    makeHook({
      manifest: manifest([1, 2, 3]),
      documentBytes: new Uint8Array([1, 2, 3]),
      descriptions: [
        {
          objId: 96,
          byteLength: 100,
          kind: "image",
          label: "Image 200×100",
          page: 1,
          preview: null,
          width: 200,
          height: 100,
          filter: "DCTDecode",
          baseFont: null,
          typeName: "XObject",
          placements: [{ page: 1, x: 50, y: 600, w: 200, h: 100 }],
          placementsComplete: true,
        },
      ],
      ...over,
    } as Partial<Hook>);

  it("offers box selection only when bytes are in hand", () => {
    // Both paths supply bytes since A.5-5 (`read_file_for_render` on the desktop
    // side), but either can still come up empty — an over-cap or failed render
    // read, or a format nothing described. Then it is checklist-only, no canvas.
    renderWithSkin(<RedactTab hook={withBytes({ documentBytes: null })} />);
    expect(screen.queryByTestId("stub-resolve")).toBeNull();
  });

  it("keeps a non-renderable format away from the PDF renderer", () => {
    // The `supportsRender` gate lives here rather than in the hooks so one check
    // covers both paths — the browser path holds bytes for *every* format it
    // loads, so this is the only thing standing between a `.docx` and pdf.js.
    // Production cannot reach this state today (nothing describes a non-PDF), so
    // the guard is defensive; this pins it before that changes.
    renderWithSkin(
      <RedactTab
        hook={withBytes({
          manifest: { ...manifest([1, 2, 3]), format: "ooxml-part" },
        })}
      />,
    );
    expect(screen.queryByTestId("stub-resolve")).toBeNull();
  });

  it("explains object selection can hide a whole page", () => {
    // A multi-page document renders only page 1; the operator must not read the
    // prompt as whole-document coverage.
    renderWithSkin(<RedactTab hook={withBytes()} />);
    expect(
      screen.getByText(/selecting a page text stream hides the whole page/i),
    ).toBeInTheDocument();
  });

  it("lists what the box covers and flags a whole-page hit", () => {
    renderWithSkin(<RedactTab hook={withBytes()} />);
    fireEvent.click(screen.getByTestId("stub-resolve"));
    expect(screen.getByText(/that box covers/i)).toBeInTheDocument();
    expect(screen.getByText("Image 200×100")).toBeInTheDocument();
    // ADR-0029 §5: over-redaction is surfaced before the operator commits.
    expect(screen.getByText(/hides the entire page/i)).toBeInTheDocument();
  });

  it("toggles a hit into the redaction set", () => {
    const hook = withBytes();
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.click(screen.getByTestId("stub-resolve"));
    const boxes = screen.getAllByRole("checkbox");
    fireEvent.click(boxes[0]);
    expect(hook.toggleId).toHaveBeenCalled();
  });

  it("does not let a hit be toggled while a redaction is running", () => {
    // Matches the other checklists: toggleId also clears result/savedRedactedPath,
    // which would conflict with the in-flight call.
    const hook = withBytes({ stage: "redacting" });
    renderWithSkin(<RedactTab hook={hook} />);
    fireEvent.click(screen.getByTestId("stub-resolve"));
    for (const cb of screen.getAllByRole("checkbox")) {
      expect(cb).toBeDisabled();
    }
  });
});

describe("<RedactTab> word commitments (ADR-0029 B-3)", () => {
  const wordSegments = [
    {
      segmentId: 0,
      kind: "word" as const,
      redactable: true,
      objId: 4,
      page: 1,
      text: "CONFIDENTIAL",
      byteLength: 12,
    },
    {
      segmentId: 1,
      kind: "skeleton" as const,
      redactable: false,
      objId: 4,
      page: 1,
      text: null,
      byteLength: 40,
    },
  ];

  it("renders the word selector, not the object checklist", () => {
    setup({
      manifest: manifest([0, 1], "pdf-textrun"),
      segments: wordSegments,
    });
    expect(screen.getByTestId("word-select")).toBeInTheDocument();
    expect(screen.getByText("CONFIDENTIAL")).toBeInTheDocument();
    expect(screen.queryByText(/OBJECTS — check to hide/)).not.toBeInTheDocument();
  });

  it("renders selectable word units for an xml-word commitment (RFC-0002)", () => {
    // `describesWords` must route XML words to the searchable word list too, or
    // the tab offers the plain checklist for ids that mix words with the
    // skeleton — rows the redact call can only reject.
    setup({
      manifest: manifest([0, 1], "xml-word"),
      segments: wordSegments,
    });
    expect(screen.getByRole("region", { name: "Committed redaction units" })).toBeInTheDocument();
    expect(screen.getByText("CONFIDENTIAL")).toBeInTheDocument();
    expect(screen.queryByText(/OBJECTS — check to hide/)).not.toBeInTheDocument();
  });

  it("refuses the plain checklist when a word listing is unavailable", () => {
    // The regression this guards: the manifest lists EVERY committed segment,
    // and for pdf-textrun that is words plus the container leaves that bind
    // them. The plain checklist cannot tell them apart, so offering it here
    // would invite the operator to check rows the redact call can only reject.
    setup({
      manifest: manifest([0, 1], "pdf-textrun"),
      segments: null,
      descriptions: null,
    });
    expect(screen.queryByText(/OBJECTS — check to hide/)).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.getByText(/word listing could not be loaded/i)).toBeInTheDocument();
  });

  it("offers clickable word boxes for a pdf-textrun document with bytes", () => {
    setup({
      manifest: manifest([0, 1], "pdf-textrun"),
      segments: wordSegments,
      contentHash: CONTENT_HASH,
      documentBytes: new Uint8Array([1, 2, 3]),
    });
    expect(screen.getByTestId("stub-pdf-word-select")).toBeInTheDocument();
  });

  it("hides the word boxes for xml-word, which has no pages", () => {
    setup({
      manifest: manifest([0, 1], "xml-word"),
      segments: wordSegments,
      contentHash: CONTENT_HASH,
      documentBytes: new Uint8Array([1, 2, 3]),
    });
    expect(screen.queryByTestId("stub-pdf-word-select")).toBeNull();
    // XML uses a unit list rather than pretending it has PDF page geometry.
    expect(screen.getByRole("region", { name: "Committed redaction units" })).toBeInTheDocument();
  });

  it("hides the word boxes when the bytes are not in hand", () => {
    setup({
      manifest: manifest([0, 1], "pdf-textrun"),
      segments: wordSegments,
      contentHash: CONTENT_HASH,
      documentBytes: null,
    });
    expect(screen.queryByTestId("stub-pdf-word-select")).toBeNull();
  });

  it("still shows the plain checklist for an object format with no describe data", () => {
    // The other direction: the notice must not swallow the fallback that the
    // object schemes legitimately rely on (Tauri path / describe failure).
    setup({ manifest: manifest([1, 2]), segments: null, descriptions: null });
    expect(screen.getByText(/OBJECTS — check to hide/)).toBeInTheDocument();
    expect(screen.queryByText(/word listing could not be loaded/i)).not.toBeInTheDocument();
  });
});
