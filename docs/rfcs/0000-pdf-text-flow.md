# RFC-0000: PDF word redaction that hides the word's width (`pdf-textflow`)

| Field           | Value                                                                                   |
| --------------- | --------------------------------------------------------------------------------------- |
| Status          | **Draft**                                                                               |
| Author(s)       | OlympusLedgerOrg                                                                        |
| Date            | 2026-12-24                                                                              |
| Builds on       | RFC-0001 (partition of the PDF), ADR-0029 Phase B, ADR-0030, ADR-0034                   |
| Supersedes      | The draft [width-preserving redaction](0000-width-preserving-redaction.md), if accepted |
| Protocol change | New format tag `pdf-textflow`. No hash, domain tag, signature, key or migration change  |

## Summary

A hidden word in a `pdf-textrun` document becomes a fixed token, but the positions of
the text around it stay in the file, and they give the word's width away. This RFC
adds a PDF word format in which a hidden word becomes a **box of constant width** and
the rest of its line **moves up against the box**. To allow that, the layout of each
line gets a leaf of its own. Hiding a word hides the layout of its line too, and
**verifiers refuse a file where it was left in place.**

## Motivation

Threat model T4b lists what a word-level PDF redaction can give away. Reproduced on
the shipping producer: with `Smith` hidden in

```
(Paid) Tj 30 0 Td (Smith) Tj 34 0 Td (today) Tj
```

the artifact still says `34 0 Td`. That is the width of `Smith` plus a space. In
12 pt Helvetica `Ali` is 13.3 pt wide, `Jane` 26.0 and `Robert` 36.0, so the number
can pick a name from a short list.

`pdf-textrun` cannot be repaired in place: its skeleton leaf commits those
coordinates, so moving anything breaks the proof (RFC-0001).

Covering the gap with a bar, or moving only the text after it, is not enough either:

| Line is        | What still gives the width away if only later words move               |
| -------------- | ---------------------------------------------------------------------- |
| left-aligned   | nothing further on that line                                           |
| justified      | the line's word spaces: they were stretched to fill a known line width |
| centred, right | the line's starting point: it depends on the total width               |

So the start and every space of the line have to go together.

## Detailed design

### 1. Lines and words (ingest)

The ingest segmenter rewrites each page's text into **lines**. A line is a run of text
on one baseline. A gap wider than 2 em starts a new line, so the cells of a table row
are separate lines. Each line is written in exactly one way:

```
BT
/F1 12 Tf                      style
1 0 0 1 72 720 Tm              start: x, y
[(Paid )] TJ                   word 0
[0] TJ                         gap 0
[(S) 12 (mith )] TJ            word 1
[0] TJ                         gap 1
[(today)] TJ                   word 2
ET
```

- A **word** holds its own letters and the kerning inside it. Letters that the source
  places one by one are joined into words by their distances, so a hidden word leaves
  one box however the source wrote it.
- A **space glyph** stays with the word before it, and ends that word. No glyph is
  dropped: a font can say that a glyph reads as a space, but not that it shows nothing.
  At the start of a line or of a new style the space begins the next word instead.
- A space that the source sets **apart** from its word is a word of its own. Some writers
  put part of a justified line's stretch in front of the space, and that number belongs to
  the layout, not to a word that stays revealed.
- A **gap** is the distance from the end of one word to the start of the next. It is
  measured from the end, which PDF text operators track by themselves, so a word can
  change width without any other number changing. It is `0` where the space glyph alone
  separates two words, and about `-278` where the source has no space glyph.
- Word and letter spacing (`Tw`, `Tc`) and `'`, `"`, `T*`, `Td` become gaps, kerning
  and starts. Style changes (font, size, color) stand between words.

Working out gaps needs font widths (`/Widths`; `/W` and `/DW` for composite fonts).
Only the producer needs them, at ingest.

### 2. Leaves

With `W` words, `L` lines and `C` containers:

| ids              | leaf       | committed bytes                                                       | can be hidden          |
| ---------------- | ---------- | --------------------------------------------------------------------- | ---------------------- |
| `0 .. W-1`       | **word**   | the word's `TJ` array contents                                        | yes                    |
| `W .. W+L-1`     | **layout** | `lp(x) \|\| lp(gap_0) \|\| … ` of one line                            | only with a word of it |
| `W+L .. W+L+C-1` | container  | RFC-0001's skeleton (words, `x`, gaps and `/Length` elided) or object | no                     |

One layout leaf covers the whole line, so it is hidden as a whole or not at all. The
baseline `y`, the styles and the order of lines and words stay in the skeleton. The
hiding commitment, blinding, fold and signature are those of ADR-0048 step 7, unchanged:
the blinding already binds the format tag. `W + L + C` is at most
`MAX_REDACTION_SEGMENTS`.

### 3. Hiding a word

| segment | becomes                                                                         |
| ------- | ------------------------------------------------------------------------------- |
| word    | the box: one glyph, 4 em wide                                                   |
| gap     | `-278`                                                                          |
| `x`     | the `x` of a line on the same page whose layout stays revealed, or `36` if none |

**The box is a glyph, not a drawn rectangle.** A rectangle needs coordinates, which
depend on the width of every word before it, and verifiers would have to read font
widths. Instead ingest adds one constant Type 3 font to every page. Its single glyph
is a filled box 4 em wide, and its `/ToUnicode` reads `[REDACTED]`, so copied text says
so too. A hidden word is `/OlyBox 12 Tf [(R)] TJ /F1 12 Tf`, at the size and with the
font already in force. It also displays correctly where today's `REDACTED` does not: an
embedded font often lacks those letters.

**Why `x` is taken from another line.** A centred line's start gives its width away. A
fixed value would throw table cells across the page. The producer picks the nearest
revealed start, which is normally the column's own.

### 4. What a verifier checks

1. The page text follows the grammar of §1 exactly. Anything else is refused.
2. The words, lines and containers derived from the file match the bundle's segments.
3. A hidden word is the box, byte for byte.
4. **A line's layout is hidden if and only if one of its words is.** Left revealed, it
   is refused as `line layout discloses a hidden word`. Hidden without a hidden word,
   it is refused too, so nobody can move a line that has nothing to hide.
5. In a hidden layout every gap is `-278`, and `x` is one of the values §3 allows.
6. Revealed leaves, fold, table, signature and nullifier as in ADR-0030.

No verifier reads a font width. Unlike the copy check, rule 4 needs no trust in the
producer: a recipient can see that the layout was hidden.

### 5. What the producer refuses

As today, a copy of a hidden word elsewhere in the file. New, because a verifier cannot
judge them:

- **A shape that follows the word**: a rectangle, line or annotation area on the hidden
  line that starts or ends inside or next to the hidden word (underline, highlight, link).
- **A letter that only the hidden word uses**: an embedded font that lists a character
  the visible text never shows. This one is independent of the format, and
  `pdf-textrun` and object redaction should get it first.
- **A picture behind the text**, as in a scan with recognized text: hiding the text
  leaves the word in the picture.

### 6. When a PDF cannot be cut into lines

Rotated or vertical text, a font without usable widths, text drawn inside a form or
pattern, or more than 65,536 segments: the file commits at object granularity, as an
unsupported PDF does today, and the response says so.

### 7. Existing records

The ledger is insert-only, and a document has one manifest per shard, so a record keeps
its format. `pdf-textrun` stays verifiable. To use the new format on a recorded PDF, add
it to another shard. New word-level uploads use `pdf-textflow` once it is switched on.

### 8. Rollout

As RFC-0001 and RFC-0002, in separate pull requests:

1. **Now, no format change:** the font check of §5, and a warning for `pdf-textrun` when
   text after a hidden word on its line is placed separately.
2. Producer behind a feature that is off by default. All three verifiers refuse the tag
   by name.
3. Verifiers and shared vectors, including one for each refusal in §4.
4. On by default, with the Redact screen showing the result before it is issued.

| Piece                                                  | Size |
| ------------------------------------------------------ | ---- |
| Font widths and text state, simple and composite fonts | L    |
| Line and word building, canonical writer               | L    |
| Box font in page resources, inherited ones included    | M    |
| Three verifiers and vectors                            | M    |
| Producer checks of §5                                  | M    |

## What still shows

- **Where lines break.** A word that fitted on its line is no wider than the room there
  was; one pushed to the next line was wider than the room left. Avoiding this means
  re-breaking the paragraph, and a verifier could no longer tell what moved.
- **An estimate on justified text.** The line's full width is known from its neighbours.
  The original spaces are gone, so it gives a range where it used to give the exact
  width. The range is narrow when the line has few words.
- **How many words** were hidden, their font and size, and on which line. By design.

Where even a range matters, hide the whole line, or commit at object granularity.

## Security & invariant impact

- No Critical Invariant changes: no ledger leaf, SMT, key or domain tag is touched.
- **Layout trust.** On a line with a hidden word the horizontal positions of the visible
  words are no longer the committed ones. They are constants, and `x` comes from a short
  public list, so the producer has almost no freedom. Text, order, line, style and
  height stay committed. On every other line nothing can move.
- **Ingest rewrites more of the page.** A wrong font width would shift visible text in
  the committed form. The uploaded file's own hash is recorded separately, so this is
  detectable, but it is the main correctness risk.
- `docs/threat-model.md` T4b changes with step 4.

## Alternatives considered

- **Keep the original width** (the draft this supersedes). It keeps the page looking the
  same by writing the hidden width into the file.
- **A random width.** The box would mislead instead of disclose, but the neighbours'
  positions would still give the true width.
- **Round positions to a grid.** Verifiers could check it, but it still leaks, only more
  coarsely, and moves every line.
- **Always hide whole lines.** Simple and tighter, but hiding one name would remove a
  sentence. It stays available: hide every word of the line.
- **Turn the page into a picture.** Rejected in ADR-0023 and ADR-0024.

## Drawbacks & risks

- The redacted line looks different: spaces even out, and a justified line no longer
  reaches the margin. The page shows that something was removed.
- A box can be wider than the word and run into the next table cell.
- It is the largest segmenter so far, and most of the work is in reading fonts.

## Unresolved questions

1. Is 4 em the right box, and 2 em the right cell limit? Both become part of the format,
   so they should be tried on real court filings, forms and tables first.
2. Should a hidden word also hide the style around it? A single bold word says something.
3. Should link and highlight annotations be hideable objects, so the operator can remove
   them rather than be refused?
4. Is the "nearest start" for `x` good enough on pages where every cell is right-aligned?
5. What should the gap in a hidden layout be (§3)? With `-278`, words that keep their own
   space stand about twice as far apart. With `0`, words from a source without space
   glyphs run together, and so does the text after a box. Allowing both needs a rule for
   which one applies that a verifier can check without reading the font.
