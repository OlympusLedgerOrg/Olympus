# Plan: Redaction Preview — All Pages and Word-Level Selection

**Status:** Draft for review; **P2-1 to P2-3 implemented 2026-12-12**, P2-4's
automated and manual halves on 2026-12-13; P1-1/P1-2 still open. Extends ADR-0029
(A.5-4 render + B-3 word hit-test) and reuses the normalized page-space contract
of ADR-0037. Companion to [`visual-box-redaction.md`](visual-box-redaction.md),
which owns the segmenter and placement phases; this document owns only the
**preview** surface.

---

## 1. What the operator has today

- `RedactTab` draws **one rendered page (page 1 only)** with a drag-box, and says
  so: *"page 1 only; other pages stay checklist-only"*
  (`app/public-ui/src/tabs/RedactTab.tsx`).
- Word-committed documents (`pdf-textrun`, `xml-word`) get a **searchable word
  list** (`WordSelect`), capped at 400 visible rows per page. It is accurate but
  not visual: the operator reads a name in a list and trusts that it is the one
  on the page.
- `POST /redaction/describe` returns, per committed segment: id, kind, obj id,
  1-based page, decoded text, byte length. It carries **no position on the
  page** (`src-tauri/src/zk/pdf_describe.rs:108`, `SegmentDescription`).
- The PDF word parser only scans show-string operands
  (`src-tauri/src/zk/segment/pdf_textrun.rs`, `show_string_ranges`). It does not
  track text state or glyph advances, so it does not know where a word paints.

So "see all pages" is a UI gap, and "click the word on the page" is a **data
gap**: the app cannot map a click to a committed word id.

## 2. Goals

1. See **every page** of the document, in order, rendered, with a page label and
   a jump-to-page control — for every PDF format the app renders today, and for
   `pdf-textrun` too (rendering is display-only).
2. Select **words by clicking them on the page**, and see which words are
   already selected.
3. Never let a drawn box or a click change the cut by accident. The id that is
   hidden is always the id the **server** supplied for that box.

## 3. Non-goals

- No change to the commitment, the segmentation, or the leaf hash. Word ids and
  the committed set stay exactly as generated at ingest.
- No new renderer. pdf.js stays display-only (`PdfBoxSelect` module docs).
- No partial-glyph or partial-image redaction; the committed unit is the word or
  the object.
- No multi-document or side-by-side compare view.
- `xml-word` documents have no pages, so the viewer is hidden for them; their
  searchable list is unchanged.

## 4. Two increments, shipped separately

### P1 — all-pages viewer (UI only, no server change)

A new `PdfDocumentViewer` component replaces the single-page block in
`RedactTab`:

- Loads the document **once** (the bytes are already available: browser path
  holds them, desktop path gets them from `read_file_for_render`).
- Renders pages **lazily** as they scroll into view (`IntersectionObserver`),
  one render in flight, canvases kept in the DOM; the pdf.js document is
  destroyed on unmount or file change.
- Shows `Page N of M` under each canvas and a numeric **jump to page**.
- Fits every page to the container width, with **no zoom control** (§10): one
  scale for every page means the drag-box and the word boxes never have to track
  a zoom level.
- Keeps the existing drag-box per page for object formats — `objectsUnderBox`
  already takes a page number, so this is a loop, not a new hit test.
- For `pdf-textrun`: renders the page as a **picture only** in P1. Word
  selection stays in the list until P2.

Why this is safe and small: no new endpoint, no contract change, no Rust. It
touches one page of React plus tests, and it removes the "page 1 only"
limitation that is the most visible gap.

### P2 — word boxes on the page (server owns geometry)

The frontend cannot derive word ids from pdf.js text order. pdf.js splits and
joins runs by its own rules (kerning, `TJ` arrays, ligatures, hex operands), and
the committed word is a whitespace-delimited run inside **one show operand**.
Matching them positionally in JS would silently redact the wrong word when the
orders diverge — the exact failure B-3 warns about ("a canonical ordering
contract, defined once, agreed both sides"). So the **server sends the rectangle
with the id**:

`POST /redaction/page-words` — one page per call, shaped like ADR-0037's
`/redaction/page-objects`:

| Field | Meaning |
|---|---|
| `content_hash`, `original_base64`, `original_root?`, `shard_id?` | same upload identity as every other redaction endpoint |
| `page_num` | **zero-based** page index (ADR-0037 spelling) |

Response: `contentHash`, `manifestVersion`, `pageNum`, `pageWidth`,
`pageHeight`, `rotation`, and `words: [{ segmentId, text, x, y, w, h }]`, all in
**normalized page-space**
(ADR-0037: origin bottom-left of the displayed page, `/Rotate` applied, finite,
non-negative, clipped). `text` mirrors `describe`'s rule — `null` when the bytes
do not decode to printable text.

The UI draws one hit target per entry, tagged with `segmentId`; a click toggles
that id and nothing else. The box never produces an id by arithmetic.

**Why a per-page endpoint and not a new field on `/redaction/describe`**:
`describe` is whole-document and eager. The viewer is lazy per page, so a page
endpoint matches the render loop and keeps the payload bounded. Extending
`describe` stays available as a fallback if a reviewer prefers one call.

## 5. How the rectangles are computed (Rust)

New module beside the other PDF geometry helpers (`zk/pdf_text_geometry.rs`),
byte-only, no renderer — the discipline of `pdf_placement`:

1. Walk each content stream with a small **text-state machine**: `BT`/`ET`,
   `Tm`, `Td`, `TD`, `T*`, `TL`, `Tf` (size), `Tc`, `Tw`, `Tz`, `Ts`, and the
   show operators `Tj`, `TJ`, `'`, `"`.
2. Consume the **same word ranges the segmenter produced**
   (`show_string_ranges`), never a second tokenizer, so ids and rects cannot
   drift apart. The id the response carries is the committed id.
3. Advance per glyph from the font's own metrics: `/Widths` + `/FirstChar` for
   simple fonts (the standard-14 metrics when a producer omits `/Widths`,
   codes 32..=126), Type3 scaled by `/FontMatrix`, and `/W` + `/DW` for composite
   Type0/CID fonts. The Type0 `/Encoding` decides the code length and the
   code→CID map: `Identity-H`, a UCS-2/UTF-16 predefined CMap, or an embedded
   CMap stream (`begincodespacerange`, `begincidrange`/`begincidchar`). Vertical
   writing and legacy variable-length CJK CMaps get no rect (§10). `TJ` numbers
   adjust the advance; `Tw` applies to the single-byte space; `Tc` and `Tz`
   apply per the spec.
4. Map the user-space rect through the page's `PageFrame`
   (`src-tauri/src/zk/pdf_page_objects.rs`), which already applies `/MediaBox`
   origin, `/Parent` inheritance and `/Rotate`, and clips to the page. Reuse it;
   do not add a second coordinate contract.
5. A content stream referenced by more than one page is listed on the page
   `describe` assigns it to (the first page that references it), exactly like
   the word list's page filter — so the preview and the list cannot disagree
   about which page a word is on. Its `segmentId` is still one id, so hiding it
   hides the shared text on every page that draws it. That consequence is not
   yet surfaced in the preview; the selection list remains the honest record.

**Boxes are click targets, not typography.** Height is the font size over the
baseline (plus `Ts`), width is the summed advance. That is honest enough to
point at, and it never decides what is cut. The plan does not promise glyph
bounding boxes.

**Hidden text is still text.** A word shown with render mode `Tr 3` paints
nothing but is committed and can leak, so it gets a box like any other word. The
marking decided in §10 is **not implemented yet**: the walker does not read `Tr`,
so such a word currently draws like a visible one, with no label.

**Fail-soft:** a font with no resolvable widths (a non-standard simple font with
no `/Widths`, a code outside the standard-14 tables), a degenerate matrix, or an
unparseable stream yields **no
rect** for the affected words. The response reports those words as omitted, and
the UI keeps them selectable from the list while saying the page preview cannot
point at them. A wrong box misleads; a missing one only costs a nicety.

## 6. Security

- Geometry is **presentation only** and recomputed on demand, exactly like
  `pdf_placement` and `page_objects`: never persisted, never part of the
  commitment (ADR-0029 Phase A and Security & invariants; ADR-0037).
- The selection is re-validated server-side against the live committed manifest
  on the redact path, unchanged. An unknown id is rejected there, not here.
- No crypto in TypeScript; the frontend hashes and signs nothing.
- Over-redaction is surfaced before commit: the selection list, the selected
  count and the warnings stay visible next to the preview.
- A shared content object used by two pages cannot be half-hidden; the UI
  should warn when the same `segmentId` appears on more than one page (not yet
  implemented, see §5).

## 7. Limits

- **Words per page are capped at 2,000, or ~256 KiB of JSON, whichever comes
  first.** Past the cap the page reports `truncated: true`, boxes stop, and the
  list remains the way in.
- Why 2,000: the only page the repo has measured is **~142 word units on page 2
  of `2.pdf`** ([`visual-box-redaction.md`](visual-box-redaction.md) §6a), and
  that page is sparser than a full text page. A normal single-spaced page runs
  roughly 400–600 words; dense small print runs 700–900. 2,000 is therefore
  ~2–4× a full dense page: a bound on a pathological or generated page, not a
  working limit. Each entry is roughly 90–120 bytes of JSON (id, text, five
  numbers), so 2,000 keeps one page call near 256 KiB and the viewer draws at
  most 2,000 boxes.
- **The cap is set at 2,000** (decided 2026-12-12). P2-2 still records the
  measured payload on the 28-page fixture to confirm one page stays near the
  256 KiB budget; if it does not, the byte budget moves, not the word cap. Any
  page cap must stay far below the protocol cap `MAX_REDACTION_SEGMENTS` (65,536
  per document, `src-tauri/src/zk/segment.rs`); this one bounds a preview, not a
  commitment.
- Words with no rect (font metrics unavailable) are listed, not drawn.
- Very large documents: lazy render plus a page cap in flight; the viewer never
  holds every canvas at once.

## 8. Milestones and PR split

| # | Deliverable | Surface | Size |
|---|---|---|---|
| P1-1 | `PdfDocumentViewer`: all pages, lazy render, page labels, jump, per-page drag-box for object formats | `app/public-ui` only | M (~350 lines) |
| P1-2 | Tests: N pages rendered, lazy calls, page-1 box still resolves, no crash on unmount | frontend | S |
| P2-1 | `zk/pdf_word_boxes.rs`: word rects from the segmenter's own ranges + tests — **done 2026-12-12**; widened the same day to Type0/CID (`/W` + `/DW`, name and embedded CMaps), Type3 (`/FontMatrix`) and the standard-14 metrics when `/Widths` is absent, with 16 unit tests | Rust | L |
| P2-2 | `POST /redaction/page-words` + caps — **done 2026-12-12** (2,000 words / 256 KiB enforced; page format and page index fail closed; endpoint API tests in `src-tauri/tests/api_db/redaction.rs`). | Rust | M |
| P2-3 | Word overlay, click-to-toggle, page navigation, omitted/truncated notices — **done 2026-12-12** (frontend tests pass; not yet viewed in the running app) | frontend | M |
| P2-4 | End-to-end check on a real fixture (`2.pdf`): click one word, redact, confirm only it is gone — **done 2026-12-13**, automated (`api_db::redaction::redacting_a_page_word_hides_only_that_word`) and in the browser: on page 2 a real click selected `CHILDHOOD`; the artifact has exactly one redacted segment, its span reads `REDACTED`, and `POSITIVE`, `AL`, `LIANCE,`, `INC.` are unchanged. The boxes kept their normalized positions when the viewport went 1280×720 → 900×900. The pass fixed two defects: the preview never cancelled the previous pdf.js render task, so a page change kept page 1's canvas and reported a render error; and a `TJ` array placed every string after the first at the line origin (`2.pdf` splits its header into `(POSITIVE CHILDHOOD AL)` and `(LIANCE, INC.)`). | manual + test | S |

P1 ships alone and helps immediately. P2-1/P2-2 are crypto-adjacent only in the
sense that they live in `zk/`; they change **no** leaf, id or manifest, and the
repo's rule that `crates/olympus-crypto` and hash layout get their own PR still
applies if anything reaches those files (it should not).

## 9. Tests

- Rust: text-state math (`Td` vs `Tm` vs `T*`), `TJ` kerning, `/Rotate 90`
  through `PageFrame`, shared content stream on two pages, missing `/Widths`
  yields no rect, hidden text (`Tr 3`) still yields a box, word ids equal
  `describe`'s ids for the same fixture.
- Frontend: viewer renders every page exactly once; clicking a drawn word toggles
  its server id (never an index); an omitted or truncated page shows the message
  and leaves the list usable; selection survives page scroll.
- **P2-4:** the id a page box returns, fed to the shipping producer, hides
  exactly that word and leaves its neighbours in the artifact
  (`api_db::redaction::redacting_a_page_word_hides_only_that_word`).
- Manual: all pages visible on a 28-page fixture; a redacted word disappears and
  its neighbours stay byte-identical in the artifact.

## 10. Decisions (2026-12-12)

These were open questions. The owner settled them as follows. They are decisions,
not preferences: change one with a new line here and its reason.

- **Font metrics scope — every family the widths resolve for** (widened
  2026-12-12 at the owner's request: "redact any word, not just simple fonts").
  P2-1 resolves widths for simple fonts (Type1/TrueType/MMType1 with `/Widths`
  + `/FirstChar`, or the Adobe standard-14 metrics for codes 32..=126 when
  `/Widths` is absent, as the spec allows), Type3 (`/Widths` scaled by
  `/FontMatrix`), and composite Type0/CID (`/W` + `/DW`, codes read through the
  `/Encoding`: `Identity-H`, a UCS-2/UTF-16 CMap, or an embedded CMap stream).
  `Symbol` and `ZapfDingbats` are not tabled: their glyphs are not text. The
  tables are keyed by StandardEncoding, so a font that does not follow a
  standard encoding gets no standard widths either: a `/Differences` list in
  its `/Encoding`, an encoding name this module does not model
  (`MacExpertEncoding`, a producer's own), or an embedded font program with no
  `/Encoding` to override its built-in one. A code whose glyph is unknown would
  make the box wrong, and a wrong box is worse than none.
  Words in a font whose widths
  still cannot be resolved — a non-standard simple font with no `/Widths`,
  vertical writing, a legacy variable-length CJK CMap — get **no rect** and
  fall back to the list, with the page saying it cannot point at them.
- **`manifestVersion` — include it.** The page-words response carries the
  decimal manifest version for parity with `/redaction/page-objects`, even
  though the current redact path does not stage. It is cheap, and the ADR-0037
  staging flow may replace `/redaction/redact` later.
- **Cache — none in v1.** Recompute rectangles per page request. The parse is
  the same work `describe` already does once per document, the viewer asks only
  for pages the operator actually scrolls to, and an in-memory cache keyed by
  `(content_hash, page_num)` adds invalidation risk for no measured gain. Add
  one only if profiling shows the call is slow.
- **Hidden text (`Tr 3`) — draw its boxes, labelled.** Invisible render-mode
  text is still committed text and can leak. The preview draws it like any other
  word and marks it (a dashed outline, and "hidden text" in the hover label) so
  the operator is not surprised that a blank-looking region has words. *The
  marking is not implemented yet (2026-12-12): the walker does not read `Tr`, so
  such a word currently draws like a visible one, with no label.*
- **Zoom — fit to width, no zoom control.** Every page renders at the container
  width, so boxes and text always share one scale and there is no zoom state to
  keep in sync with the hit test. The operator can resize the window. A zoom
  control is a later request, not a P1/P2 feature.
