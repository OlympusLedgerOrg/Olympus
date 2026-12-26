# Plan (for review): Redaction input coverage

**Status:** Draft for review. Re-checked against `6f122ba8` on 2026-12-13.
Extends ADR-0026, ADR-0028, ADR-0029, ADR-0031 and ADR-0037. This is a plan, not
an ADR: any change to a leaf set, a format tag or the ledger rules still needs an
RFC/ADR first.

**Goal:** close the useful input gaps without weakening the byte commitment,
the insert-only ledger, or cross-language verifier parity.

## What is true today

Checked against `6f122ba8`, with PR #2174 open (not merged).

- Seven commitment formats exist: `pdf-object`, `pdf-xref-stream`, `pdf-textrun`,
  `text-line`, `ooxml-part`, `xml-word`, `ooxml-word` (added 2026-12-24).
- The desktop requests strict Word by default (ADR-0029 amendment). Word yields a supported word manifest or verify-only chunk commitment; omitted API or explicit legacy Object mode retains earlier natural units. The choice is fixed at first ingest.
- A rendered-page drag-box exists for whole PDF objects, one page at a time
  (ADR-0029 A.5). Word boxes are on `main` since PR #2140 (merged 2026-12-13):
  one rectangle per word in normalized page space, and selection spans pages.
  PR #2171 makes a `TJ` word whose pieces are joined by kerning numbers one
  word; PR #2174 (open) gives each box a single segment id.
- An annotation whose `/AP` appearance stream is not selected is a **blocking**
  staging warning. It is not silent, and staging refuses it until the stream is
  selected.
- Encrypted PDFs and hybrid PDFs (classic table plus `/XRefStm`) are rejected
  and fall back to a whole-file fingerprint.
- Every OOXML `.xml` and `.rels` part is protected from whole-part redaction.
  Only non-XML parts (images, media, embedded binaries) can be emptied. The words
  inside XML parts are separate segments in `ooxml-word`, which new Office uploads
  commit as.
- Content-stream word extraction accepts no filter or a single Flate filter.
  Other filters and filter chains are skipped; the object leaves still cover
  the bytes.
- Font `ToUnicode` tables are read only to look for copies of a hidden word
  elsewhere in the PDF. A hidden word whose font does not say which letters it
  shows is refused. Word cutting and the word list do not use those tables: a hex
  string is one word, literal strings split on ASCII whitespace, and non-Latin
  word text can be missing from the list.
- `MAX_REDACTION_SEGMENTS` is `2^16` in the producer, both offline verifiers and
  the frontend. Strict Word mode refuses oversized or unsupported word inputs; legacy mode retains its existing natural-format fallback paths.
- A `(shard_id, content_hash)` record is first-write-wins. The ledger is
  insert-only, so an existing record cannot be re-cut at a finer granularity.

## Rules any fix must keep

1. **The commitment is bytes.** A redaction can only hide leaves the segmenter
   created at ingest. A renderer, OCR engine or font decoder is presentation
   input, never commitment truth.
2. **A new leaf set is a new format.** It moves the producer, both offline
   verifiers and the vector files together, in one commit. No silent change to
   an existing tag.
3. **The ledger is insert-only.** Finer granularity needs a new record, not a
   re-cut of an old one.
4. **Fail closed.** An unsupported structure in Word mode falls back only to a whole-file commitment without redactable segments; explicit legacy mode keeps its prior behavior. It never produces a partial or guessed document.
5. **No new dependency without owner approval.** This applies to OCR engines,
   PDF decryption libraries and font/CMap parsers.
6. **One concern per PR.** New formats and hash-adjacent changes get their own
   PR and top-tier review.

## Triage

| Gap | Current state | Decision | First step |
|---|---|---|---|
| OCR for scanned PDFs | No OCR. A scanned PDF is redactable only as whole objects. | **Do not add as word redaction.** OCR text is not in the PDF bytes, so it cannot be a hiding leaf of that document's commitment. | If needed, OCR outside Olympus and ingest the searchable PDF. A future OCR *derivative* needs its own record, format tag and parser/model provenance, plus an ADR. |
| Encrypted PDFs | `/Encrypt` is rejected by both PDF readers. | **Do not add without an ADR.** The commitment is over the ciphertext; hiding plaintext words means decrypting, changing the artifact and changing record identity. Password handling is a new secret surface. | Keep the fail-closed path. Offer "decrypt outside Olympus, then ingest" as the workflow. |
| Hybrid PDFs | The classic reader rejects `/XRefStm`; the modern reader requires `startxref` to point at an `/XRef` stream. Both fail, then chunk fallback. | **Add.** This is a parser gap, not a crypto change. The object set must match the modern reader. | One PR: read the classic trailer, follow `/XRefStm`, merge the two entry views without letting a stale entry shadow a newer one, and keep ObjStm/XRef containers excluded. Test against a real hybrid fixture. Size M. |
| DOCX/XLSX/PPTX text | Words can be hidden through `ooxml-word`. Strict Word refuses a file the word format cannot take; legacy mode can fall back to whole parts. | **Added** ([RFC](../rfcs/0000-ooxml-word-partition.md)). | Check redacted files in Microsoft Office: they have been opened in LibreOffice only. |
| Non-ASCII text and CMaps | Font `ToUnicode` tables are read only by the copy check, not for the word list or word cutting. Hex operands are coarse. | **Split into two stages.** (a) Display-only `ToUnicode` decoding for the word list: no leaf change. (b) CMap-aware word splitting: a new format version, because it changes the leaf set. | Stage (a): decode only for `text` in `describe`; roots stay byte-identical. Stage (b) needs an RFC and verifier parity. Size M then L. |
| Multi-filter streams | Only no filter or a single Flate filter is decoded for words. | **Add.** Producer-only: decode the supported filters, then re-emit the content uncompressed. The verifier already sees the canonical uncompressed artifact, so no verifier change. | One PR: `ASCIIHexDecode`, `ASCII85Decode`, `RunLengthDecode`, and Flate, including chains, under the existing cumulative inflate budget. Reject unknown filters. Size M. |
| Word drag-box UI | Engine is on `main` (PR #2140), with `TJ` grouping (PR #2171). PR #2174, still open, narrows each box to one segment id. | **Addressed. Do not build a second engine.** | Review rotation coverage in the merged engine and finish PR #2174. |
| Width-preserving redaction | A hidden word becomes a fixed token; the line reflows. RFC-0000 is still Draft. | **Blocked on RFC-0000.** A `TJ` adjustment inserted at redaction time lands inside a committed skeleton run and breaks the leaf. | New `pdf-textrun2` format with a committed width slot per word, plus a threat-model amendment. Not a small fix. Size L. |
| Rotated text boxes | Word geometry is on `main` (PR #2140): one rectangle per word. Its handling of text matrices has not had a dedicated review. | **Review, then add tests inside the merged engine.** Do not build a parallel engine. | Add matrix tests for 0/90/180/270 and arbitrary `Tm`; fail soft when geometry cannot be resolved. Size S/M. |
| Annotation scrubbing | Missing `/AP` stream is a **blocking** warning; staging refuses the selection. | **Add a convenience, not a silent auto-cut.** Keep the blocking guard. | UI: "also select the appearance stream" action, or server-side expansion returned explicitly in the staging response. Size S. |
| 65,536-segment cap | A hard bound in the producer and both verifiers. It limits unauthenticated Poseidon work. Strict Word mode commits without a redaction manifest past the cap. Legacy mode retains coarse segmentation where supported. | **Do not raise casually.** Raising it needs an ADR and coordinated verifier/vector changes. Run-block grouping is a new granularity, not a no-op. | Keep the cap. Improve the fallback message and document the limit. A cap change is a separate ADR. Size ADR. |
| Retroactive re-cutting | Impossible on the same record: `(shard_id, content_hash)` is first-write-wins and the ledger is insert-only. | **Do not re-cut.** If the workflow needs it, add a parent-linked derivative record with its own content hash and `original_hash` pointing to the parent. | ADR + API/UI design. Size L. |

## Recommended order

PR #2174 (one segment id per box) is open and independent; land it first.

1. Hybrid PDF parser (safe, self-contained, turns whole files redactable).
2. Content-stream filter chains (safe, producer-only).
3. Annotation appearance convenience (small UX fix; guard stays).
4. Display-only `ToUnicode` word text (no leaf change).
5. Rotated-text coverage in the merged word-box engine, if the review finds a gap.
6. `ooxml-word` format (RFC, producer, verifiers, vectors). Done.
7. Width-preserving `pdf-textrun2` (RFC-0000 first).
8. Cap change or parent-linked derivative record (ADR).

## Tests each PR must add

- **Hybrid:** a real hybrid fixture; the object set and round-trip match the
  modern path; no ObjStm/XRef container is re-emitted.
- **Filters:** each supported filter and a two-filter chain; cumulative budget
  stops a bomb; unknown filter falls back; revealed words reproduce.
- **Annotation:** the blocking warning still appears when the user declines;
  the convenience adds the `/AP` object and clears it.
- **ToUnicode:** display text improves; leaves, roots and bundle bytes do not
  change.
- **Rotated text:** boxes match pdf.js for 0/90/180/270 and a non-axis-aligned
  matrix; unresolved words are counted as omitted, not guessed.
- **OOXML words:** the redacted package opens; XML stays well-formed; structural
  parts stay protected; both verifiers accept producer vectors.
- **Width:** RFC accepted; a width-compensated word does not break the skeleton;
  the threat model names width preservation as an honest-producer property.

## Non-goals

- OCR output becoming commitment truth.
- Encrypted input without an ADR.
- Re-cutting an existing ledger record.
- Raising the segment cap without an ADR.
- Changing an existing format tag or leaf layout.
- Rasterizing a page as a substitute for a byte commitment (ADR-0023/0024).
