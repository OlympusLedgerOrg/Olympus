// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { isTauri, tauriInvoke } from "../../lib/api";
import { hashBytes } from "../../lib/blake3";
import { downloadBlob } from "../../lib/download";
import {
  MAX_SHARE_TEXT_BYTES,
  SHARE_COPY_NAME,
  SHARE_REPORT_NAME,
  prepareSharingCopy,
  sharingTextKind,
} from "../../lib/sharingCopy";

type Candidate = ReturnType<typeof prepareSharingCopy> & {
  sourceBlake3: string;
  outputBlake3: string;
};

async function save(content: string, filenameHint: string, mime: string) {
  if (isTauri()) {
    return (
      (await tauriInvoke<string>("save_text_to_disk", {
        content,
        filenameHint,
        newFileOnly: true,
      })) !== null
    );
  }
  downloadBlob(new Blob([content], { type: mime }), filenameHint);
  return true;
}

export function SharingExport() {
  const [file, setFile] = useState<File | null>(null);
  const [terms, setTerms] = useState("");
  const [candidate, setCandidate] = useState<Candidate | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const unsupported = file && !sharingTextKind(file.name);

  function invalidate() {
    setReviewed(false);
    setCandidate(null);
    setFeedback("");
  }
  async function inspect() {
    if (!file || unsupported || busy) return;
    invalidate();
    setBusy(true);
    try {
      if (file.size > MAX_SHARE_TEXT_BYTES)
        throw new Error("File exceeds the 1 MiB inspection limit.");
      const bytes = new Uint8Array(await file.arrayBuffer());
      const prepared = prepareSharingCopy(bytes, file.name, terms);
      const [sourceBlake3, outputBlake3] = await Promise.all([
        hashBytes(bytes),
        hashBytes(new TextEncoder().encode(prepared.output)),
      ]);
      setCandidate({ ...prepared, sourceBlake3, outputBlake3 });
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : "Inspection failed.");
    } finally {
      setBusy(false);
    }
  }
  async function exportFile(report: boolean) {
    if (!candidate || !reviewed || busy) return;
    setFeedback("");
    setBusy(true);
    try {
      const saved = report
        ? await save(
            JSON.stringify(
              {
                ...candidate.inspection,
                sourceBlake3: candidate.sourceBlake3,
                outputBlake3: candidate.outputBlake3,
              },
              null,
              2,
            ),
            SHARE_REPORT_NAME,
            "application/json",
          )
        : await save(candidate.output, SHARE_COPY_NAME, "text/plain;charset=utf-8");
      if (saved)
        setFeedback(
          report
            ? "Inspection report saved or download started."
            : "New sharing copy saved or download started.",
        );
    } catch {
      setFeedback("Save failed. Choose a new filename and try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="mt-4 rounded border border-slate-500/40 p-3 text-sm">
      <summary className="cursor-pointer">Sanitize for sharing</summary>
      <p className="mt-2">
        Create a new plain-text copy of a TXT or Markdown export on this device. No file or search
        phrase is sent to a server. PDF, XML, and Office files are not supported by this inspection.
      </p>
      <p className="mt-1">
        This checks only the phrases you list. Unknown or encoded copies can remain. The sharing
        copy has different bytes; do not attach the original proof to it.
      </p>
      <label className="mt-2 block">
        Choose a redacted TXT or Markdown file
        <input
          type="file"
          disabled={busy}
          className="block"
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            invalidate();
          }}
        />
      </label>
      {unsupported && <p role="alert">Unsupported format. No sharing copy can be exported.</p>}
      <label className="mt-2 block">
        Sensitive phrases to remove, one per line
        <textarea
          rows={3}
          disabled={busy}
          maxLength={4096}
          className="block w-full"
          autoComplete="off"
          spellCheck={false}
          value={terms}
          onChange={(e) => {
            setTerms(e.target.value);
            invalidate();
          }}
        />
      </label>
      <button
        type="button"
        className="ods-btn mt-2"
        disabled={!file || !!unsupported || !terms.trim() || busy}
        onClick={() => void inspect()}
      >
        Inspect sharing copy
      </button>
      {candidate && (
        <div className="mt-2">
          <p>
            Checked {candidate.inspection.phrasesChecked} phrases. Removed{" "}
            {candidate.inspection.matchingLinesRemoved} matching lines and{" "}
            {candidate.inspection.frontMatterLinesRemoved} Markdown front-matter lines.
          </p>
          <pre className="my-2 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded border p-2">
            {candidate.output}
          </pre>
          <label>
            <input
              type="checkbox"
              checked={reviewed}
              disabled={busy}
              onChange={(e) => setReviewed(e.target.checked)}
            />{" "}
            I reviewed the output for information I do not intend to share.
          </label>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              type="button"
              className="ods-btn"
              disabled={!reviewed || busy}
              onClick={() => void exportFile(false)}
            >
              Save sharing copy
            </button>
            <button
              type="button"
              className="ods-btn-ghost"
              disabled={!reviewed || busy}
              onClick={() => void exportFile(true)}
            >
              Save inspection report
            </button>
          </div>
        </div>
      )}
      {feedback && (
        <p role="status" className="mt-2">
          {feedback}
        </p>
      )}
    </details>
  );
}
