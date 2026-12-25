// SPDX-License-Identifier: Apache-2.0

/**
 * Page view for an `ooxml-word` commitment (Word, Excel, PowerPoint).
 *
 * The PDF page view draws the file with pdf.js and asks the server which
 * committed word sits under each box. An Office file has no fixed layout to draw
 * the same way: its pages exist only once Word lays the text out with the
 * reader's fonts and printer. A rendered Word page would therefore show text
 * whose link to a committed segment the UI would have to guess, and a wrong
 * guess hides the wrong word.
 *
 * So this view is built from the committed words themselves. Every word on it
 * is one row of `POST /redaction/describe`, laid out in reading order, broken
 * into paragraphs and cells by the server's `block` numbers and headed by the
 * part it is in. A click or a box can only ever select an id the server listed,
 * exactly as in the list below it, and the server re-validates every id at
 * redaction time. It reads like the document; it is not Word's exact layout.
 *
 * Words that cannot be hidden (formula results, field codes, indexes) and
 * stored copies that are not on the page are left out; the list still shows
 * the copies, pictures and parts.
 */

import { Fragment, useMemo, useState } from "react";

/** About one screen of reading per view page. */
const WORDS_PER_PAGE = 400;

export interface PageWord {
  /** The first committed id of the word; the key into the caller's selection. */
  id: number;
  /** The word as it reads. */
  label: string;
  /** Where the word is, for the tooltip, such as `Pay B7`. */
  location?: string;
  block?: number;
  section?: string;
}

interface Paragraph {
  key: string;
  section: string | undefined;
  words: PageWord[];
}

interface Props {
  words: readonly PageWord[];
  isSelected: (id: number) => boolean;
  /** Toggle one word in click mode. */
  onToggle: (id: number) => void;
  busy: boolean;
  /** Draw-box mode: words are not individually clickable and the overlay
   *  (rendered by the caller as `overlay`) picks them up by `data-selectable-unit`. */
  boxMode: boolean;
  overlay: React.ReactNode;
}

/** Group consecutive words that share a block (or, with no block, a section). */
function paragraphsOf(words: readonly PageWord[]): Paragraph[] {
  const out: Paragraph[] = [];
  let last: Paragraph | undefined;
  let lastBlock: number | undefined;
  for (const word of words) {
    const same =
      last !== undefined &&
      last.section === word.section &&
      (word.block === undefined ? lastBlock === undefined : word.block === lastBlock);
    if (!same || !last) {
      last = { key: `${word.id}`, section: word.section, words: [] };
      out.push(last);
    }
    last.words.push(word);
    lastBlock = word.block;
  }
  return out;
}

/** Split paragraphs into view pages of about `WORDS_PER_PAGE` words, never
 *  breaking a paragraph unless it alone is longer than a page. */
function pagesOf(paragraphs: readonly Paragraph[]): Paragraph[][] {
  const pages: Paragraph[][] = [];
  let page: Paragraph[] = [];
  let count = 0;
  for (const paragraph of paragraphs) {
    for (let start = 0; start < paragraph.words.length; start += WORDS_PER_PAGE) {
      const words = paragraph.words.slice(start, start + WORDS_PER_PAGE);
      if (count > 0 && count + words.length > WORDS_PER_PAGE) {
        pages.push(page);
        page = [];
        count = 0;
      }
      const key = start === 0 ? paragraph.key : `${words[0].id}`;
      page.push({ ...paragraph, key, words });
      count += words.length;
    }
  }
  if (page.length > 0) pages.push(page);
  return pages;
}

export function OfficePageView({ words, isSelected, onToggle, busy, boxMode, overlay }: Props) {
  const pages = useMemo(() => pagesOf(paragraphsOf(words)), [words]);
  const [requested, setPage] = useState(0);
  const page = Math.min(requested, Math.max(0, pages.length - 1));
  if (words.length === 0) return null;
  const shown = pages[page] ?? [];
  return (
    <div className="mb-3" aria-label="Document page view" role="group">
      <div className="mb-1 flex items-center gap-2 text-xs">
        <button type="button" disabled={busy || page <= 0} onClick={() => setPage(page - 1)}>
          Previous page
        </button>
        <span aria-live="polite">
          Page {page + 1} of {pages.length}
        </span>
        <button
          type="button"
          disabled={busy || page + 1 >= pages.length}
          onClick={() => setPage(page + 1)}
        >
          Next page
        </button>
      </div>
      <div className="relative">
        <div
          className="max-h-[32rem] overflow-y-auto rounded bg-white px-6 py-5 font-serif text-sm leading-relaxed text-slate-900 shadow"
          key={page}
        >
          {shown.map((paragraph, index) => {
            const heading =
              paragraph.section !== undefined &&
              (index === 0 || shown[index - 1].section !== paragraph.section);
            return (
              <div key={paragraph.key}>
                {heading && (
                  <p className="mb-1 mt-3 font-sans text-[0.65rem] uppercase tracking-wide text-slate-500 first:mt-0">
                    {paragraph.section}
                  </p>
                )}
                <p className="mb-2">
                  {paragraph.words.map((word) => {
                    const selected = isSelected(word.id);
                    return (
                      <span key={word.id}>
                        <button
                          type="button"
                          aria-pressed={selected}
                          aria-label={`Hide ${word.label}`}
                          title={word.location}
                          data-selectable-unit={word.id}
                          disabled={busy || boxMode}
                          onClick={() => onToggle(word.id)}
                          className={`rounded-sm px-px ${
                            selected
                              ? "bg-slate-900 text-white"
                              : "hover:bg-purple-200 disabled:hover:bg-transparent"
                          } disabled:cursor-default`}
                        >
                          {word.label}
                        </button>{" "}
                      </span>
                    );
                  })}
                </p>
              </div>
            );
          })}
        </div>
        {/* Keyed by page: a page change remounts the overlay, which drops any drag
            still in progress, so a box begun on one page never selects words on
            the next. */}
        {boxMode && !busy && <Fragment key={page}>{overlay}</Fragment>}
      </div>
    </div>
  );
}
