# RFC-0002: XML word redaction over a partition of the document

| Field           | Value                                                                                     |
| --------------- | ----------------------------------------------------------------------------------------- |
| Status          | **Steps 1–2 landed** (producer and all three verifiers)                                   |
| Date            | 2026-12-10                                                                                |
| Builds on       | RFC-0001 (the partition rule), ADR-0030 (fold + V3 bundle), ADR-0034 (fixed-width tokens) |
| Protocol change | New format tag `xml-word`. No hash, domain tag, circuit, ceremony or key change.          |

## Summary

`pdf-textrun` commits one hiding leaf per word inside a page content stream.
XML word redaction does the same for character data, and reuses RFC-0001's
answer to the question that killed the first `pdf-textrun` attempt: **words
alone leave the markup uncommitted**, so a verifier cannot bound the bytes
around them.

The leaf set is therefore a **partition of the document**:

| leaf kind    | covers                                                                 | count        |
| ------------ | ---------------------------------------------------------------------- | ------------ |
| **word**     | one maximal run of non-whitespace bytes in character data              | one per word |
| **skeleton** | the whole document with the word spans elided, as length-prefixed runs | exactly one  |

Every byte is covered by exactly one leaf. There are no embedded objects in
XML, so there is no third kind.

## Normative tokenizer (must be byte-identical in every implementation)

Input must be valid UTF-8. One optional UTF-8 BOM may lead the file; it is
skeleton bytes (part of `run_0`), **never** a word and never redactable.

Scan left to right:

1. At `<`, skip one markup construct:
   - `<!--` … `-->`
   - `<![CDATA[` … `]]>`
   - `<?` … `?>`
   - `<!` … `>`, tracking `[` … `]` **and quoted strings**, so a DOCTYPE
     internal subset may contain `>` and a quoted `]>`
   - otherwise an element tag: `>` inside a `"` or `'` quoted attribute value
     does **not** end the tag.
     Unterminated markup is a parse error, never an empty document.
2. Outside markup is **character data**. XML whitespace is exactly
   `SP` (0x20), `TAB` (0x09), `CR` (0x0d), `LF` (0x0a). A word is a maximal
   run of bytes that are not XML whitespace. This is **not** Unicode
   `White_Space`: NBSP (`C2 A0`) and every other non-ASCII byte are word bytes.
   A host-language `\s` class must not be used — JS `\s` splits NBSP and would
   drift from this rule.
3. Words are numbered in document order from `0`. Attribute values, comments,
   CDATA bodies, processing-instruction bodies and the DOCTYPE are **not** word
   sources; the skeleton binds them.
4. Entity references are left as bytes and never expanded.

A document with no words is not redactable (`N < 2`, ADR-0030 §1).

## Skeleton

With `W` words at spans `w_0 … w_{W-1}`, let `run_0 … run_W` be the bytes
between them (including the prefix before `w_0` and the suffix after
`w_{W-1}`). The skeleton's committed bytes are

```
skeleton_preimage = lp(run_0) || lp(run_1) || … || lp(run_W)
```

with `lp(x)` the ADR-0005 4-byte big-endian length prefix. No byte value is
special, the elision count is pinned structurally by the run count, and run
boundaries pin each word's **position** without disclosing its length.

The skeleton leaf is computed over that preimage with the existing
`olympus_crypto::redaction::redaction_leaf_for_segment` primitive, exactly like
a word leaf. Nothing in the leaf function changes.

## Ids and redaction

- Words: `0 .. W-1`, in document order.
- Skeleton: `W`.
- The redactable set is the contiguous prefix `id < W`. The skeleton is
  rejected with a 422 that names it, before the re-emit can call the present
  row `UnknownSegment`.
- A redacted word's span in the artifact is the fixed token `REDACTED`
  (8 bytes). It contains no `<`, `&` or whitespace, so the artifact stays
  well-formed and the token remains exactly one word under the tokenizer — the
  word count, and therefore the span count, is invariant.

The token length does not depend on the hidden text (ADR-0034). Following text
shifts when a word changes length; width preservation is out of scope.

## Why the skeleton is invariant

Replacing a word with `REDACTED` changes bytes **inside** an elided span. The
runs between words are untouched, so `skeleton_preimage` reproduces byte for
byte from the redacted artifact. A single leaf committed at ingest therefore
binds every tag, attribute, comment and inter-word byte of the artifact the
recipient receives.

## Verifier recipe

1. Parse the artifact with the tokenizer above. It must yield `W` words; the
   bundle's `segment_count` must be `W + 1`.
2. The first `W` spans are the words, in order. The last span is the skeleton:
   offset `0`, length = artifact length, with the preimage recomputed from the
   artifact.
3. A revealed word's committed bytes are its artifact slice. A redacted word's
   slice must equal `REDACTED`; its leaf comes from the bundle.
4. The skeleton is never redactable; its preimage is the recomputed one.
5. Fold the `W + 1` leaves with the ADR-0030 §1 variable-depth rule, then
   `table_hash`, signature and nullifier as in ADR-0030 §2.

## Rollout: the RFC-0001 two-step

- **Step 1 (landed):** producer behind the then non-default `xml-segmenter`
  feature. The tag round-trips and `bundle_v3` accepts it, but both offline
  verifiers and the in-app verifier refused `xml-word` **by name**
  (`REJECTED_FORMATS`), so no verifiable `xml-word` bundle could pass.
- **Step 2 (landed):** the span/skeleton arms in the Rust verifier, the
  JavaScript reference and `app/public-ui/src/lib/redactionBinding.ts`; the
  golden vectors in `verifiers/test_vectors/xml_word_vectors.json` (generated by
  `cargo run -p olympus-desktop --features xml-segmenter --example gen_xml_word_vectors`)
  carry producer-signed V3 bundles plus tokenizer spans and are asserted by all
  three; `REJECTED_FORMATS` is empty, the tag is on every accepted list, and the
  feature is default-on. `POST /redaction/describe` lists the words and the
  skeleton for the REDACT tab.

A declaration-bearing document whose words plus skeleton exceed the cap, that
has no words, or whose markup does not tokenize is committed as `text-line`
instead — the format such a document had before this RFC. Detection is a sniff,
not a promise, and a word-granularity failure must not demote an upload below
the format it used to get.

## Limits

- Attribute values are bound but not redactable. If a hidden word also appears in
  an attribute value, comment, CDATA section, processing instruction or entity
  declaration, the producer refuses the redaction: the skeleton leaf binds those
  bytes, so the copy would stay readable. This is a producer check. A verifier
  cannot make it, because it never sees the hidden word.
- Words are whitespace-delimited; punctuation stays attached.
- Documents without an `<?xml` declaration stay on `text-line`.
- Over `MAX_REDACTION_SEGMENTS` (65,536: words + 1) the document falls back to
  `text-line` (or the chunk commitment when `text-line` cannot take it).
  Run-block grouping (ADR-0029 B-4) is not implemented for this format.
