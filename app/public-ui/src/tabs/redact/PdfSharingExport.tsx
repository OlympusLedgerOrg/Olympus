// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { isTauri, tauriInvoke } from "../../lib/api";
import { hashBytes } from "../../lib/blake3";
import { downloadBlob } from "../../lib/download";
import {
  assertImageOnlySharingCopy,
  MAX_PDF_SHARING_INPUT,
  PDF_SHARING_NAME,
  preparePdfSharingCopy,
} from "../../lib/pdfSharingCopy";

type SharingSource = { name: string; size: number; read: () => Promise<ArrayBuffer> };

type Candidate = Awaited<ReturnType<typeof preparePdfSharingCopy>> & {
  sourceHash: string;
  outputHash: string;
};

export function PdfSharingExport() {
  const [file, setFile] = useState<SharingSource | null>(null);
  const [candidate, setCandidate] = useState<Candidate | null>(null);
  const [busy, setBusy] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  function clear() {
    setCandidate(null);
    setReviewed(false);
    setError("");
    setProgress("");
    setSaved(false);
  }

  async function chooseNative() {
    if (busy) return;
    clear();
    setFile(null);
    setBusy(true);
    try {
      const picked = await tauriInvoke<{ name: string; path: string }>("pick_file_path", {});
      if (!picked) return; // cancelled; do not reuse a previous selection
      if (!/\.pdf$/i.test(picked.name)) throw new Error("Choose a redacted PDF.");
      // The native picker grants the existing approval for this exact path.
      // Reuse its bounded binary render read; never send the PDF to the API.
      const bytes = await tauriInvoke<ArrayBuffer>("read_file_for_render", { path: picked.path });
      if (!bytes) throw new Error("The selected PDF could not be read.");
      if (bytes.byteLength > MAX_PDF_SHARING_INPUT)
        throw new Error("Choose a redacted PDF up to 32 MiB.");
      setFile({ name: picked.name, size: bytes.byteLength, read: async () => bytes });
    } catch (e) {
      setError(typeof e === "string" ? e : e instanceof Error ? e.message : "Could not open PDF.");
    } finally {
      setBusy(false);
    }
  }
  async function inspect() {
    if (!file || busy) return;
    clear();
    setBusy(true);
    try {
      if (!/\.pdf$/i.test(file.name) || file.size > MAX_PDF_SHARING_INPUT)
        throw new Error("Choose a redacted PDF up to 32 MiB.");
      const bytes = new Uint8Array(await file.read());
      const sourceHash = await hashBytes(bytes);
      const rendered = await preparePdfSharingCopy(bytes, (n, total) =>
        setProgress(`Rendered ${n} of ${total} pages.`),
      );
      const outputHash = await hashBytes(rendered.pdf);
      if (outputHash === sourceHash) throw new Error("Sharing copy must have different bytes.");
      setCandidate({ ...rendered, sourceHash, outputHash });
    } catch (e) {
      setError(e instanceof Error ? e.message : "PDF sharing copy could not be prepared.");
    } finally {
      setBusy(false);
    }
  }

  function save() {
    if (!candidate || !reviewed || busy) return;
    try {
      assertImageOnlySharingCopy(candidate.pdf, candidate.pages);
      downloadBlob(new Blob([candidate.pdf], { type: "application/pdf" }), PDF_SHARING_NAME);
      setSaved(true);
    } catch (e) {
      setSaved(false);
      setError(e instanceof Error ? e.message : "Could not start PDF download.");
    }
  }

  return (
    <details className="mt-4 rounded border border-slate-500/40 p-3 text-sm">
      <summary className="cursor-pointer">Sanitize PDF for sharing</summary>
      <p className="mt-2">
        Create a separate image-only PDF from the visible pages of an already redacted PDF. The new
        document contains fresh page images rather than source objects, text layers, original
        metadata, attachments, forms or annotations. Forms and annotation appearances are omitted.
        The export refuses unexpected PDF objects, metadata dictionaries, forms or revisions. Text
        search and accessibility are lost.
      </p>
      <p className="mt-1">
        Visible sensitive information, duplicates in page pixels and OCR of visible text can remain.
        Review every page. This copy has a different hash and is not covered by the original
        redaction proof; preserve that artifact separately and commit a new record if this copy
        needs its own proof.
      </p>
      {isTauri() ? (
        <div className="mt-2">
          <button
            type="button"
            className="ods-btn"
            disabled={busy}
            onClick={() => void chooseNative()}
          >
            Choose an already redacted PDF
          </button>
          <p className="break-all" role="status">
            {file?.name ?? "No file chosen"}
          </p>
        </div>
      ) : (
        <label className="mt-2 block">
          Choose an already redacted PDF
          <input
            type="file"
            accept=".pdf,application/pdf"
            className="block"
            disabled={busy}
            onChange={(e) => {
              const selected = e.target.files?.[0];
              setFile(
                selected
                  ? { name: selected.name, size: selected.size, read: () => selected.arrayBuffer() }
                  : null,
              );
              clear();
            }}
          />
        </label>
      )}
      <button
        type="button"
        className="ods-btn mt-2"
        disabled={!file || busy || !/\.pdf$/i.test(file.name)}
        onClick={() => void inspect()}
      >
        Inspect PDF sharing copy
      </button>
      {busy && <p role="status">{progress || "Rendering PDF pages…"}</p>}
      {error && (
        <p role="alert" className="mt-2">
          {error}
        </p>
      )}
      {candidate && (
        <div className="mt-2">
          <p>
            {candidate.pages.length} pages rendered. Review these exact page images before saving.
          </p>
          <div
            className="my-2 max-h-[70vh] overflow-auto space-y-3 rounded border p-2"
            aria-label="Rendered sharing copy pages"
          >
            {candidate.pages.map((page, i) => (
              <figure key={i} className="rounded border p-1">
                <figcaption>
                  Page {i + 1} of {candidate.pages.length}
                </figcaption>
                <img
                  src={page.preview}
                  alt={`Sharing copy page ${i + 1}`}
                  className="w-full bg-white"
                />
              </figure>
            ))}
          </div>
          <p className="break-all text-xs">Source BLAKE3: {candidate.sourceHash}</p>
          <p className="break-all text-xs">Sharing copy BLAKE3: {candidate.outputHash}</p>
          <label className="block mt-2">
            <input
              type="checkbox"
              checked={reviewed}
              onChange={(e) => setReviewed(e.target.checked)}
            />{" "}
            I reviewed every rendered page for information I do not intend to share.
          </label>
          <button type="button" className="ods-btn mt-2" disabled={!reviewed} onClick={save}>
            Save PDF sharing copy
          </button>
          {saved && (
            <p role="status">
              PDF sharing copy download started. Keep the original proof-bound file separate.
            </p>
          )}
        </div>
      )}
    </details>
  );
}
