/**
 * RedactTab — producer side of object-level redaction (issuer view, ADR-0026).
 *
 * Workflow:
 *   1. Load the ORIGINAL (already-committed) document: a PDF, an Office file
 *      (Word, Excel, PowerPoint), an XML file or UTF-8 text.
 *   2. Its committed object manifest is fetched automatically
 *      (GET /redaction/manifest/{content_hash}); check the indirect objects to
 *      hide from the listing.
 *   3. Set the recipient ID, then REDACT.
 *   4. Download the redacted artifact and the ADR-0048 V5 signed-Merkle bundle and
 *      hand both to the recipient, who audits them in the REDACTION tab.
 *
 * Tauri path: uses path-based invoke flow — `pick_file_path` for the click
 * trigger, `file-dropped` native OS event for drag-drop. No base64 encoding
 * in JS. Progress bar shows real percent from Rust's Channel<ProgressEvent>.
 *
 * Browser fallback: `<input type="file">` + JS bytes + triggerDownload.
 *
 * The presentational surfaces and the file-input plumbing live in
 * `./redact/`; this component owns the derived selection state and composes
 * them in the original order.
 */
import { useCallback, useMemo, useState } from "react";
import { describesWords, isTauri, supportsRender } from "../lib/api";
import { PdfBoxSelect } from "../components/PdfBoxSelect";
import { PdfWordSelect } from "../components/PdfWordSelect";
import { WordSelect } from "../components/WordSelect";
import type { BoxHit } from "../lib/redactionHitTest";
import { BoxHitsNotice } from "./redact/BoxHitsNotice";
import { GroupedObjectList } from "./redact/GroupedObjectList";
import type { RedactHook } from "./redact/hook";
import { ManifestHeader } from "./redact/ManifestHeader";
import { CommittedUnitSelect } from "./redact/CommittedUnitSelect";
import { ObjectChecklist } from "./redact/ObjectChecklist";
import { OriginalDropZone } from "./redact/OriginalDropZone";
import { RecipientField } from "./redact/RecipientField";
import { RedactProgress } from "./redact/RedactProgress";
import { SharingExport } from "./redact/SharingExport";
import { PdfSharingExport } from "./redact/PdfSharingExport";
import { RedactResult } from "./redact/RedactResult";
import { accent, purple } from "./redact/theme";
import { useRedactFileInput } from "./redact/useRedactFileInput";

interface RedactTabProps {
  hook: RedactHook;
}

export default function RedactTab({ hook }: RedactTabProps) {
  const { fileRef, dragging, setDragging, handlePickerClick, onDrop } = useRedactFileInput(hook);

  const busy = hook.stage === "redacting" || hook.stage === "loading_manifest";

  // Memoised so the `pageGroups` useMemo below has a stable dependency
  // (a fresh `?? []` array each render would defeat its memoisation).
  const objects = useMemo(() => hook.manifest?.objects ?? [], [hook.manifest]);
  const objectCount = hook.manifest?.objectCount ?? 0;
  // What the last drag resolved to, tagged with the document it came from.
  // A new document invalidates the previous box: those object ids belong to the
  // old file. The server would reject an unknown id, but an id that ALSO exists
  // in the new document would redact the wrong object. Tagging and comparing on
  // render makes a stale hit *unrepresentable*, rather than relying on an effect
  // to clear it after the fact (which also trips `react-hooks/set-state-in-effect`).
  const [boxSel, setBoxSel] = useState<{
    contentHash: string | null;
    hits: BoxHit[];
  } | null>(null);
  const boxHits = boxSel && boxSel.contentHash === hook.contentHash ? boxSel.hits : null;
  const setBoxHits = useCallback(
    (hits: BoxHit[]) => setBoxSel({ contentHash: hook.contentHash, hits }),
    [hook.contentHash],
  );
  const selectedCount = hook.selectedIds.length;
  // Drives the no-safe-fallback notice below: this format's manifest ids are not
  // interchangeable with the object checklist's.
  const format = hook.manifest?.format;
  const unitFormat =
    format === "text-line" ||
    format === "ooxml-part" ||
    format === "xml-word" ||
    format === "ooxml-word"
      ? format
      : null;
  const isWordCommitment = hook.manifest ? describesWords(hook.manifest.format) : false;
  // Largest object's span — used to scale the proportional size bars.
  const maxByteLength = objects.reduce((m, o) => Math.max(m, o.byteLength), 0);

  // ── ADR-0029 A2: page/type-grouped, labelled view (when /redaction/describe
  // enrichment is available). `descriptions` is null on the Tauri path and for
  // non-pdf-object formats — those fall through to the plain listing above. ──
  const descById = useMemo(
    () => new Map((hook.descriptions ?? []).map((d) => [d.objId, d])),
    [hook.descriptions],
  );
  const pageGroups = useMemo(() => {
    if (!hook.descriptions) return null;
    const groups = new Map<number | null, typeof objects>();
    for (const o of objects) {
      const page = descById.get(o.segmentId)?.page ?? null;
      const bucket = groups.get(page);
      if (bucket) bucket.push(o);
      else groups.set(page, [o]);
    }
    // Pages ascending; document-level (null page) last.
    return [...groups.entries()].sort((a, b) => {
      if (a[0] === b[0]) return 0;
      if (a[0] === null) return 1;
      if (b[0] === null) return -1;
      return a[0] - b[0];
    });
  }, [hook.descriptions, objects, descById]);

  return (
    <div style={{ fontFamily: "var(--font-terminal)" }}>
      {/* Original file drop zone */}
      <OriginalDropZone
        fileName={hook.fileName}
        format={hook.manifest?.format ?? null}
        fileSize={hook.fileSize}
        busy={busy}
        dragging={dragging}
        setDragging={setDragging}
        onDrop={onDrop}
        onPick={() => void handlePickerClick()}
      />

      {hook.stage === "loading_manifest" && (
        <p style={{ marginTop: "0.7rem", fontSize: "0.7rem", color: `${purple}0.6)` }}>
          Loading object manifest…
        </p>
      )}

      {/* Manifest header */}
      {hook.manifest && (
        <ManifestHeader
          contentHash={hook.contentHash}
          originalRoot={hook.manifest.originalRoot}
          objectCount={objectCount}
          wordCommitment={isWordCommitment}
        />
      )}

      {/* ADR-0029 A.5-4: render PDF pages and let the operator drag a box instead of
          guessing object numbers. Both paths now — the desktop path gets its
          bytes from `read_file_for_render`, since pdf.js runs in the webview and
          a second native renderer would mean a second copy of the coordinate
          flip. The box only *proposes* ids; the server re-validates every one
          against the committed manifest.

          `supportsRender` gates the format here rather than at each hook, so the
          single check covers both paths: the browser path holds bytes for every
          format it loads, and only this guard stops a non-PDF reaching pdf.js. */}
      {hook.documentBytes &&
        hook.descriptions &&
        hook.manifest &&
        supportsRender(hook.manifest.format) && (
          <div style={{ marginTop: "0.85rem" }}>
            <div style={{ marginBottom: "0.35rem", fontSize: "0.8rem", opacity: 0.75 }}>
              Browse every page and drag a box to find committed objects. This file was committed at
              object level: selecting a page text stream hides the whole page. To select individual
              words, commit a supported PDF with Word granularity.
            </div>
            <PdfBoxSelect
              key={hook.contentHash ?? hook.fileName ?? "object-pdf"}
              busy={busy}
              onPageChange={() => setBoxSel(null)}
              bytes={hook.documentBytes}
              page={1}
              descriptions={hook.descriptions}
              onResolve={setBoxHits}
            />
            {boxHits !== null && (
              <BoxHitsNotice
                hits={boxHits}
                geometryComplete={hook.descriptions.every((d) => d.placementsComplete)}
                selectedIds={hook.selectedIds}
                busy={busy}
                onToggle={hook.toggleId}
              />
            )}
          </div>
        )}

      {/* Preview plan P2: rendered page with a click target per committed word.
          Only `pdf-textrun` gets boxes (the server has geometry for that format
          alone); `xml-word` and `ooxml-word` have no pages, so their searchable list is the whole
          affordance. The bytes are already in hand on both paths — the browser
          path holds them, the desktop path reads them with
          `read_file_for_render` — so no extra IPC is needed for the render, and
          the same bytes are base64'd for the page-words call. A failure here is
          non-fatal: the word list below stays the complete, authoritative
          selection surface. */}
      {hook.manifest?.format === "pdf-textrun" && hook.documentBytes && hook.contentHash && (
        <div style={{ marginTop: "0.85rem" }}>
          <div style={{ marginBottom: "0.35rem", fontSize: "0.8rem", opacity: 0.75 }}>
            Click individual words or switch to box mode to select several words.
          </div>
          <PdfWordSelect
            key={JSON.stringify([hook.contentHash, hook.manifest.originalRoot])}
            bytes={hook.documentBytes}
            contentHash={hook.contentHash}
            originalRoot={hook.manifest.originalRoot}
            selectedIds={hook.selectedIds}
            onToggle={hook.toggleId}
            busy={busy}
          />
        </div>
      )}

      {/* Word selector — the PRIMARY selection UI for a `pdf-textrun`
          commitment, not a fallback. */}
      {hook.manifest && hook.segments && unitFormat === null && (
        <WordSelect
          segments={hook.segments}
          selectedIds={hook.selectedIds}
          onToggle={hook.toggleId}
          onClear={hook.clearSelection}
          busy={busy}
          purple={purple}
          accent={accent}
        />
      )}

      {/* A word commitment with no word listing has NO safe plain fallback. The
          manifest lists every committed segment, and for this format that is
          words *and* the container leaves that bind them (RFC-0001) — the plain
          checklist below cannot tell them apart, so it would invite the operator
          to check rows the redact call can only reject. Say what happened
          instead. */}
      {isWordCommitment && !hook.segments && (
        <div
          style={{
            marginTop: "0.85rem",
            padding: "0.6rem",
            fontSize: "0.68rem",
            color: `${purple}0.75)`,
            border: `1px solid ${purple}0.25)`,
            borderRadius: "6px",
            background: "rgba(0,0,0,0.25)",
          }}
        >
          This document is committed at word granularity, but its word listing could not be loaded,
          so there is nothing safe to select from — the committed ids mix hideable words with
          container leaves that bind the document. Reload the file to try again.
        </div>
      )}

      {unitFormat && (isWordCommitment ? hook.segments !== null : objects.length > 0) && (
        <CommittedUnitSelect
          key={JSON.stringify([hook.contentHash, hook.manifest?.originalRoot, unitFormat])}
          format={unitFormat}
          objects={objects}
          segments={hook.segments}
          bytes={hook.documentBytes}
          selectedIds={hook.selectedIds}
          busy={busy}
          onToggleIds={hook.toggleIds}
          onClear={hook.clearSelection}
        />
      )}

      {hook.manifest &&
        objects.length > 0 &&
        !hook.descriptions &&
        !hook.segments &&
        !isWordCommitment &&
        unitFormat === null && (
          <ObjectChecklist
            objects={objects}
            selectedIds={hook.selectedIds}
            selectedCount={selectedCount}
            objectCount={objectCount}
            maxByteLength={maxByteLength}
            busy={busy}
            onToggle={hook.toggleId}
            onClear={hook.clearSelection}
          />
        )}

      {/* Object checklist — ADR-0029 A2 page/type-grouped, labelled view, shown
          when /redaction/describe enrichment is available (browser path). */}
      {hook.manifest && objects.length > 0 && pageGroups && unitFormat === null && (
        <GroupedObjectList
          pageGroups={pageGroups}
          descById={descById}
          selectedIds={hook.selectedIds}
          selectedCount={selectedCount}
          objectCount={objectCount}
          busy={busy}
          onToggle={hook.toggleId}
          onClear={hook.clearSelection}
        />
      )}

      {format?.startsWith("pdf-") && (
        <p className="mt-2 text-xs">
          This is a proof-bound PDF redaction, not a sanitized sharing copy. Metadata can still
          identify the original author, title, creator/producer tools and creation/modification
          dates. Forms, annotations, attachments and other source objects may remain. To discard
          source PDF metadata, use Sanitize PDF for sharing after redacting; commit that separate
          copy for its own proof.
        </p>
      )}
      {/* Recipient */}
      {hook.manifest && (
        <RecipientField recipientId={hook.recipientId} onChange={hook.setRecipientId} />
      )}

      {hook.error && (
        <p className="ods-error" style={{ marginTop: "0.6rem" }}>
          {hook.error}
        </p>
      )}

      {/* Determinate progress bar (Tauri path) / indeterminate spinner (browser) */}
      {hook.stage === "redacting" && <RedactProgress progress={hook.progress} />}

      {/* Result */}
      {hook.stage === "done" && hook.result && (
        <RedactResult
          result={hook.result}
          objectCount={objectCount}
          savedRedactedPath={hook.savedRedactedPath}
          onDownloadRedacted={hook.downloadRedacted}
          onDownloadBundle={() => void hook.downloadBundle()}
        />
      )}

      {/* Hidden file input (browser path only) */}
      {!isTauri() && (
        <input
          ref={fileRef}
          data-testid="redaction-original-picker"
          type="file"
          style={{ display: "none" }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void hook.onFile(f);
            e.target.value = "";
          }}
        />
      )}

      <div style={{ display: "flex", gap: "0.6rem", marginTop: "0.9rem" }}>
        <button
          type="button"
          className="ods-btn"
          onClick={() => void hook.redact()}
          disabled={busy || !hook.manifest || hook.selectedIds.length === 0}
          style={{ flex: 1 }}
        >
          {hook.stage === "redacting" ? "REDACTING..." : "REDACT_DOCUMENT"}
        </button>
        <button
          type="button"
          className="ods-btn-ghost"
          onClick={hook.reset}
          disabled={busy || (hook.stage === "idle" && !hook.fileName)}
          style={{ flex: "0 0 8rem" }}
        >
          RESET
        </button>
      </div>
      <SharingExport />
      <PdfSharingExport />
    </div>
  );
}
