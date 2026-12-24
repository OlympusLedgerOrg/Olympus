# RFC-0000: Office word redaction over a partition of the package

| Field           | Value                                                                                    |
| --------------- | ---------------------------------------------------------------------------------------- |
| Status          | **Draft**                                                                                |
| Date            | 2026-12-24                                                                               |
| Builds on       | RFC-0002 (XML words + skeleton), ADR-0026 (canonical Office package), ADR-0030, ADR-0034 |
| Protocol change | New format tag `ooxml-word`. No hash, domain tag, signature, key or migration change.    |

## Summary

`ooxml-part` commits one leaf per package part of a `.docx`, `.xlsx` or `.pptx`.
Its XML parts cannot be emptied without breaking the file, so no text can be
hidden. `ooxml-word` commits the words of those parts as leaves of their own.

It combines two rules that already exist: the **canonical package** of
`ooxml-part`, and the **tokenizer and skeleton** of `xml-word` (RFC-0002),
applied to each XML part. Neither changes.

## Canonical package

As `ooxml-part`: parts sorted by name, Stored, zeroed ZIP metadata. An **XML
part** is one whose name ends in `.xml` or `.rels`, ignoring ASCII case. Every
other part is **opaque**.

## Leaf set

With `W` words over all XML parts and `P` parts:

| ids          | leaf     | committed bytes                                                    |
| ------------ | -------- | ------------------------------------------------------------------ |
| `0 .. W-1`   | **word** | the word's bytes                                                   |
| `W .. W+P-1` | **part** | XML part: `lp(name) \|\| skeleton_preimage`                        |
|              |          | opaque part: `lp(name) \|\| payload` (the `ooxml-part` leaf input) |

- Words are numbered in canonical part order, then document order. The tokenizer
  is RFC-0002's, run on each XML part separately. It has no knowledge of Office
  elements: **every** run of character data is a word, whether or not a producer
  would let anyone hide it.
- `skeleton_preimage` is RFC-0002's `lp(run_0) || … || lp(run_K)` for that part's
  own words. An XML part with no words has the one run `lp(payload)`.
- Every byte of every part is covered by exactly one leaf, and every part name by
  its part leaf. A part's run count fixes how many words it holds, so a word id
  cannot move to another part.
- `W + P` is at most `MAX_REDACTION_SEGMENTS` (65,536), and `W` is at least 1.

In a bundle, a part segment carries its name as `label`. A word segment carries
no label.

## Redaction

| segment     | hidden as                                                                                                |
| ----------- | -------------------------------------------------------------------------------------------------------- |
| word        | `REDACTED`, or `-9.99E+307` where the file format demands a number, or `-1` for a stored character count |
| opaque part | an empty payload (as `ooxml-part`)                                                                       |
| XML part    | never                                                                                                    |

The word tokens are fixed, so none discloses the hidden length by itself (see
_Character counts_ and _Limits_ for what else can). Each is one word under the
tokenizer, so the word count does not change and every skeleton
reproduces.

The number token exists because `REDACTED` in a numeric spreadsheet cell makes
the file invalid. Zero would be valid but reads as a genuine value. The token is
near the largest magnitude a spreadsheet accepts, so it cannot be mistaken for
data. The count token exists because the document properties demand a whole
number, which neither other token is. Which one a producer writes is not a
security matter: all are constants, so a verifier accepts any of them for any
hidden word.

## Verifier recipe

1. Parse the artifact with the canonical package checks of `ooxml-part`.
2. Tokenize each XML part. The segment count must equal `W + P`.
3. A word's span is its absolute range in the artifact. A part's span is its
   payload range. Bundle offsets, lengths and labels must equal the derived ones,
   and ids must be dense from 0.
4. A hidden word's slice must equal one of the three tokens. A hidden opaque part
   must be empty. A hidden XML part is refused.
5. Recompute the revealed leaves, then fold, table hash, signature and nullifier
   as in ADR-0030.

## Producer policy (not part of the commitment)

A verifier cannot check the rules below. They can change without a new format tag.

**What may be hidden.** Displayed text (`w:t`, `a:t`, shared and inline strings,
comments, headers and footers), typed numbers in cells, chart caches, document
properties, and custom XML data. Formula text, results of formulas, field codes,
shared-string indexes and similar structure stay bound but cannot be hidden,
because replacing them breaks the file or is undone when it is opened.

**Split words.** Office often splits one visible word over several runs
(`Sm` + `ith`). The pieces are separate leaves. The producer lists them as one
word and refuses to hide only some of them.

**Copies.** A hidden word can also be stored where no reader sees it. The producer
refuses the redaction, naming the place, when the word is still readable in:

- a content-bearing attribute (alternative text, author, sheet or table name,
  link target, pivot cache), a comment, CDATA or a processing instruction;
- formula or field-code text, or a formula's stored result;
- text that is not on the page: tracked deletions, hidden text, compatibility
  fallbacks, chart caches, SmartArt data, comments, document properties, custom XML;
- an embedded Office file, or text stored in another opaque part.

It also refuses while a part it cannot search stays in the file: the preview
picture (`thumbnail`), an embedded object that is not an Office file, or macros.
Such a part can be hidden together with the words.

Another occurrence in the visible text is not refused. It is the operator's
choice, as in the other word formats. Nor is a copy of a one-character word or of
a common word such as "the", which would refuse almost every file.

**Character counts.** `docProps/app.xml` can store the document's `Characters` and
`CharactersWithSpaces`. The count less the visible characters is the length of the
hidden text, exactly so when one word is hidden and the count is current. The
producer refuses to hide any word while such a count stays readable, naming its
segments, so the operator hides them too.

## Ingest

An Office file commits as `ooxml-word`. When it cannot (over the cap, an XML part
that is not well-formed UTF-8, no text to hide) it commits as `ooxml-part`, as
before. Existing records keep their format: the ledger is insert-only.

## Rollout

As RFC-0001 and RFC-0002:

1. Producer behind the `ooxml-word-segmenter` feature, off by default, while all
   three verifiers refused the tag **by name**.
2. Verifier arms and shared vectors, then the feature default-on with the Redact
   screen. This is the current state.

Rolling back is one-way for committed records. A record committed as `ooxml-word`
keeps that format, and uploading the file again does not change it. A build
without the feature cannot redact such a record, so a deployment that has ingested
Office files must keep it on every node that issues redactions. Recipients need a
verifier from step 2 or later; older ones refuse the format.

## Limits

- Words are whitespace runs, so punctuation stays attached.
- A word in a picture is not text. Hide the picture.
- Recalculation can disclose a hidden number: a visible `=B2*12` gives `B2` away.
  The producer finds equal copies, not values that can be worked out.
- Layout can hint at a hidden length: a column fitted to its widest cell, a text box
  sized to its text, or the stored line and page counts. A word split over several
  runs shows one token per piece.
- Not searched for copies: style and font names, printer settings, and the pixels
  of pictures.
- A digital signature inside the Office file stops being valid, as it does for any
  redaction.

## Security & invariant impact

No new hash, domain tag, key or assumption. The producer policy above is trusted
the same way RFC-0002's copy check is: a verifier never sees the hidden words, so
it cannot confirm that no copy was left behind. It does confirm that everything
except the hidden segments is the committed document.

## Alternatives considered

- **Tokenize only text elements** (`w:t`, `a:t`, `t`, `v`). It gives fewer leaves,
  but puts Office schema knowledge into three verifiers, and a new hideable element
  would need a new format. Rejected.
- **One leaf per run or paragraph.** It cannot hide one name in a sentence.
- **Extend `ooxml-part` in place.** It would change the leaf set under an existing
  tag, which the rules for formats forbid.

## Drawbacks

Large workbooks reach the segment cap sooner, because shared-string indexes count
as words. They fall back to `ooxml-part`.
