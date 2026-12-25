// SPDX-License-Identifier: Apache-2.0

import { useMemo, useRef, useState } from "react";
import type { ManifestObject, RedactionSegmentDescription } from "../../lib/api";
import { rectFromDrag, rectsIntersect, type CanvasRect } from "../../lib/redactionHitTest";
import { OfficePageView, type PageWord } from "./OfficePageView";

const PAGE_SIZE = 100;
const PREVIEW_CHARS = 256;
const PREVIEW_LEAD = 60;
type Point = { x: number; y: number };
type Unit = {
  /** The first of `ids`. */
  id: number;
  /** Every segment this row hides; more than one for a word stored in pieces. */
  ids: number[];
  label: string;
  text?: string;
  protected?: boolean;
  isWord?: boolean;
  /** `ooxml-word` words: false for a stored copy that is not on the page. */
  shown?: boolean;
  /** `ooxml-word` words: page-view layout, from the server. */
  block?: number;
  section?: string;
};
type Props = {
  format: "xml-word" | "ooxml-word" | "text-line" | "ooxml-part";
  objects: readonly ManifestObject[];
  segments: readonly RedactionSegmentDescription[] | null;
  bytes: Uint8Array | null;
  selectedIds: readonly number[];
  busy: boolean;
  /** Toggle every id in one update; a word can be thousands of segments. */
  onToggleIds: (ids: readonly number[]) => void;
  onClear: () => void;
};

/** A bounded excerpt of `text` that includes the first match for `term`. */
function previewOf(text: string, term: string): string {
  const hit = term ? text.toLowerCase().indexOf(term) : 0;
  const start = hit + term.length > PREVIEW_CHARS ? Math.max(0, hit - PREVIEW_LEAD) : 0;
  const end = start + PREVIEW_CHARS;
  return `${start > 0 ? "…" : ""}${text.slice(start, end)}${end < text.length ? "…" : ""}`;
}

/** Words on the page first, then pictures and other parts, then stored copies. */
function officeUnits(segments: readonly RedactionSegmentDescription[]): Unit[] {
  const groups = new Map<number, Unit>();
  const shown: Unit[] = [];
  const parts: Unit[] = [];
  const copies: Unit[] = [];
  for (const s of segments) {
    if (!s.redactable) continue;
    const whole = s.group === undefined ? undefined : groups.get(s.group);
    if (whole) {
      whole.ids.push(s.segmentId);
      continue;
    }
    const isWord = s.kind === "word";
    const unit: Unit = {
      id: s.segmentId,
      ids: [s.segmentId],
      label: s.text ?? `Segment #${s.segmentId}`,
      text: s.location,
      isWord,
      shown: s.shown,
      block: s.block,
      section: s.section,
    };
    if (s.group !== undefined) groups.set(s.group, unit);
    (isWord ? (s.shown === false ? copies : shown) : parts).push(unit);
  }
  return [...shown, ...parts, ...copies];
}

function unitsOf({
  format,
  objects,
  segments,
  bytes,
}: Pick<Props, "format" | "objects" | "segments" | "bytes">): Unit[] {
  if (format === "ooxml-word") return officeUnits(segments ?? []);
  if (format === "xml-word") {
    return (segments ?? [])
      .filter((s) => s.redactable)
      .map((s) => ({
        id: s.segmentId,
        ids: [s.segmentId],
        label: s.text ?? `Word #${s.segmentId}`,
      }));
  }
  if (format === "ooxml-part") {
    return objects.map((obj) => ({
      id: obj.segmentId,
      ids: [obj.segmentId],
      label: obj.label ?? `Unknown part #${obj.segmentId}`,
      protected: !obj.label || /\.(xml|rels)$/i.test(obj.label),
    }));
  }

  // Text-line spans tile the exact, hash-matched UTF-8 bytes in ID order.
  // Decode each block in full so search covers all of it; rows render only a
  // bounded excerpt, and Markdown is never interpreted as HTML.
  const ordered = [...objects].sort((a, b) => a.segmentId - b.segmentId);
  const canDecode =
    bytes &&
    ordered.every(
      (obj, index) =>
        obj.segmentId === index && Number.isSafeInteger(obj.byteLength) && obj.byteLength > 0,
    ) &&
    ordered.reduce((sum, obj) => sum + obj.byteLength, 0) === bytes.length;
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  let offset = 0;
  return ordered.map((obj) => {
    const end = offset + obj.byteLength;
    const text = bytes && canDecode ? decoder.decode(bytes.subarray(offset, end)) : undefined;
    offset = end;
    return {
      id: obj.segmentId,
      ids: [obj.segmentId],
      label: obj.label ?? `Line block #${obj.segmentId}`,
      text,
    };
  });
}

function DragUnits({ onSelect }: { onSelect: (ids: number[]) => void }) {
  const start = useRef<{ point: Point; pointer: number } | null>(null);
  const [box, setBox] = useState<CanvasRect | null>(null);
  function pointAt(e: React.PointerEvent<HTMLDivElement>): Point {
    const bounds = e.currentTarget.getBoundingClientRect();
    return {
      x: Math.max(0, Math.min(bounds.width, e.clientX - bounds.left)),
      y: Math.max(0, Math.min(bounds.height, e.clientY - bounds.top)),
    };
  }
  function clear() {
    start.current = null;
    setBox(null);
  }
  return (
    <div
      className="absolute inset-0 cursor-crosshair touch-none select-none"
      data-testid="unit-drag-overlay"
      onPointerDown={(e) => {
        if (e.button !== 0 || start.current) return;
        start.current = { point: pointAt(e), pointer: e.pointerId };
        e.currentTarget.setPointerCapture?.(e.pointerId);
      }}
      onPointerMove={(e) => {
        const current = start.current;
        if (current && current.pointer === e.pointerId) {
          setBox(rectFromDrag(current.point, pointAt(e)));
        }
      }}
      onPointerUp={(e) => {
        const current = start.current;
        if (!current || current.pointer !== e.pointerId) return;
        const bounds = e.currentTarget.getBoundingClientRect();
        const region = rectFromDrag(current.point, pointAt(e));
        clear();
        if (region.w < 4 || region.h < 4) return;
        const ids: number[] = [];
        for (const row of e.currentTarget.parentElement?.querySelectorAll<HTMLElement>(
          "[data-selectable-unit]",
        ) ?? []) {
          const r = row.getBoundingClientRect();
          if (
            rectsIntersect(region, {
              x: r.left - bounds.left,
              y: r.top - bounds.top,
              w: r.width,
              h: r.height,
            })
          ) {
            const id = Number(row.dataset.selectableUnit);
            if (Number.isSafeInteger(id)) ids.push(id);
          }
        }
        onSelect(ids);
      }}
      onPointerCancel={clear}
      onLostPointerCapture={clear}
    >
      {box && (
        <div
          className="pointer-events-none absolute border-2 border-blue-500 bg-blue-500/20"
          style={{ left: box.x, top: box.y, width: box.w, height: box.h }}
        />
      )}
    </div>
  );
}

export function CommittedUnitSelect(props: Props) {
  const { format, objects, segments, bytes, selectedIds, busy, onToggleIds, onClear } = props;
  const [mode, setMode] = useState<"click" | "box">("click");
  const [query, setQuery] = useState("");
  const [requestedPage, setPage] = useState(0);
  const units = useMemo(
    () => unitsOf({ format, objects, segments, bytes }),
    [format, objects, segments, bytes],
  );
  // The page view: hideable words that are on the page, in segment order.
  const pageWords = useMemo<PageWord[]>(
    () =>
      format === "ooxml-word"
        ? units
            .filter((u) => u.isWord && u.shown !== false)
            .map((u) => ({
              id: u.id,
              label: u.label,
              location: u.text,
              block: u.block,
              section: u.section,
            }))
        : [],
    [format, units],
  );
  const unitById = useMemo(() => new Map(units.map((u) => [u.id, u])), [units]);
  const term = query.trim().toLowerCase();
  const matches = useMemo(
    () =>
      units.filter(
        (u) =>
          !term || u.label.toLowerCase().includes(term) || u.text?.toLowerCase().includes(term),
      ),
    [units, term],
  );
  const pageCount = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const page = Math.min(requestedPage, pageCount - 1);
  const selected = new Set(selectedIds);
  const isSelected = (u: Unit) => u.ids.every((id) => selected.has(id));
  /** Toggle rows that share one state. Hiding a word also hides what the server would
   *  refuse to leave: the file's stored preview picture, which can show the word, and
   *  its stored character counts, which give the hidden length away. */
  function toggle(rows: Unit[]) {
    const ids = new Set(rows.flatMap((u) => u.ids));
    if (rows.some((u) => u.isWord && !isSelected(u))) {
      for (const u of units) {
        const goesWithWords = u.isWord
          ? u.text?.endsWith("(character count)")
          : /thumbnail/i.test(u.label);
        if (goesWithWords && !isSelected(u)) ids.add(u.id);
      }
    }
    if (ids.size > 0) onToggleIds([...ids]);
  }
  const unit =
    format === "xml-word" || format === "ooxml-word"
      ? "word"
      : format === "text-line"
        ? "line block"
        : "package part";
  // Without the file's text, search sees only labels; say so rather than let an
  // empty result read as "this text is not in the file".
  const labelsOnly = format === "text-line" && units.some((u) => u.text === undefined);
  const description =
    format === "xml-word"
      ? "Select committed XML words. XML markup is not selectable."
      : format === "ooxml-word"
        ? "Click words on the page or draw a box over them. The page shows the committed words in reading order, not the file's exact layout, and leaves out words that cannot be hidden. Pictures and stored copies, such as document properties and comments, are in the list below the page. Results that a visible formula calculates from a hidden number can give it away."
        : format === "text-line"
          ? "Select whole committed lines or line blocks. Text and Markdown are shown as plain text."
          : "This file was committed as whole package parts, not words, so there is no page to select from. Only pictures and other non-XML parts can be hidden: the text lives in XML parts, which are protected, so none of it can be hidden from this commitment.";
  return (
    <section className="mt-3" aria-label="Committed redaction units">
      <p className="mb-2 text-xs">{description}</p>
      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
        <button
          type="button"
          aria-pressed={mode === "click"}
          disabled={busy}
          onClick={() => setMode("click")}
        >
          Click to select
        </button>
        <button
          type="button"
          aria-pressed={mode === "box"}
          disabled={busy}
          onClick={() => setMode("box")}
        >
          Draw box
        </button>
        <input
          type="search"
          aria-label="Search committed units"
          value={query}
          disabled={busy}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(0);
          }}
          placeholder={`Search ${unit}s…`}
        />
        {selectedIds.length > 0 && (
          <button type="button" disabled={busy} onClick={onClear}>
            Clear all ({selectedIds.length})
          </button>
        )}
      </div>
      <OfficePageView
        words={pageWords}
        isSelected={(id) => {
          const u = unitById.get(id);
          return u !== undefined && isSelected(u);
        }}
        onToggle={(id) => {
          const u = unitById.get(id);
          if (u) toggle([u]);
        }}
        busy={busy}
        boxMode={mode === "box"}
        overlay={
          <DragUnits
            onSelect={(ids) =>
              toggle(
                ids.flatMap((id) => {
                  const u = unitById.get(id);
                  return u && !isSelected(u) ? [u] : [];
                }),
              )
            }
          />
        }
      />
      <div className="mb-2 flex items-center gap-2 text-xs">
        <button type="button" disabled={busy || page <= 0} onClick={() => setPage(page - 1)}>
          Previous group
        </button>
        <span aria-live="polite">
          Group {page + 1} of {pageCount}
        </span>
        <button
          type="button"
          disabled={busy || page + 1 >= pageCount}
          onClick={() => setPage(page + 1)}
        >
          Next group
        </button>
      </div>
      <div className="relative">
        <div
          className="max-h-72 overflow-y-auto rounded border border-slate-500/40"
          key={`${term}:${page}`}
        >
          {matches.length === 0 && (
            <p className="p-2 text-xs">
              No matching committed units.
              {labelsOnly && " The file's text could not be read, so only labels were searched."}
            </p>
          )}
          {matches.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((row) => (
            <label
              key={row.id}
              data-selectable-unit={row.protected ? undefined : row.id}
              className={`flex items-start gap-2 border-b border-slate-500/30 p-2 text-xs ${isSelected(row) ? "bg-red-500/20" : ""}`}
            >
              <input
                type="checkbox"
                aria-label={`Hide ${row.label}`}
                checked={isSelected(row)}
                disabled={busy || mode === "box" || row.protected}
                onChange={() => toggle([row])}
              />
              <span className="min-w-0 break-all">
                {row.label}
                {row.protected && " (protected)"}
                {row.text !== undefined && (
                  <span className="block whitespace-pre-wrap opacity-70">
                    {previewOf(row.text, term)}
                  </span>
                )}
              </span>
            </label>
          ))}
        </div>
        {mode === "box" && !busy && matches.length > 0 && (
          <DragUnits
            key={`drag:${term}:${page}`}
            onSelect={(ids) => {
              const hit = new Set(ids);
              toggle(matches.filter((u) => hit.has(u.id) && !isSelected(u)));
            }}
          />
        )}
      </div>
      {mode === "box" && (
        <p className="mt-1 text-xs">
          Drag over rows in view. Switch to click mode to scroll within this group.
        </p>
      )}
    </section>
  );
}
