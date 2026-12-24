/**
 * ADR-0048 **V4 and V5 redaction bundles** — in-app offline recipient verifier.
 *
 * Browser-pure port of the authoritative JavaScript reference
 * `verifiers/javascript/test_redaction.js` (`verifyV4` / `verifyV5` + helpers),
 * which is in turn a port of the canonical Rust `olympus_crypto::redaction_v4`
 * and `redaction_v5` encoders the producer uses. This module lets the in-app
 * auditor (and the read-only Tor public_router web auditor, where Tauri IPC
 * isn't available) verify a delivered redacted artifact against a bundle and
 * the issuer's key, with NO server round-trip:
 *
 *   - structural checks (N == len, 2 <= N <= 2^16, strictly-ascending-unique
 *     u32 ids, ooxml-part dense 0..N-1 + label per entry),
 *   - per-segment optional-field + canonical-form REJECTS (hard reject any
 *     non-canonical leaf_hex / blinding_hex / recipient_id / original_root),
 *   - per-format revealed-leaf reconstruction + the variable-depth BLAKE3 fold
 *     (pad 32 zero bytes to 2^ceil(log2 N), then bind N over the top node
 *     under `OLY:REDACT:ROOT:V1`) == original_root,
 *   - recompute table_hash + the signing payload, verify the issuer signature,
 *     recompute + check the nullifier.
 *
 * **V4 (ADR-0048 step 7).** A revealed row carries a 64-hex `blinding_hex`, the
 * leaf is `BLAKE3(OLY:REDACT:LEAF:V1 || C)` over `C = BLAKE3(OLY:REDACT:COMMIT:V1
 * || lp(content) || lp(blinding))`, the fold pads with 32 zero bytes under
 * `OLY:REDACT:NODE:V1`, and the table and payload use the `:V4` domains. The
 * issuer signs the payload with Ed25519. A bundle states `"version": 4`.
 *
 * **V5 (ADR-0048 step 5).** V4's commitment, table and nullifier, with the
 * payload moved to the `:V5` domain and the Ed25519 signature replaced by an
 * `slh_dsa` block (suite, key ID, SLH-DSA-SHA2-256s signature). The signature
 * is over `BLAKE3(OLY:REDACTION:PQ:V1 || lp(key_id) || BLAKE3(payload))` with
 * FIPS 205 context `OLY:REDACTION:PQ:V1`, and verifies only under a key the
 * caller pins; a key carried in the bundle is never used. This is a port of the
 * V5 path of `test_redaction.js` and `slh_dsa.js`, on `@noble/post-quantum`.
 *
 * The ADR-0030 V3 bundle (Pedersen on Baby Jubjub, Poseidon fold) is no longer
 * accepted: ADR-0048 step 8 retired it, and a bundle with no version or
 * `"version": 3` is refused.
 *
 * If you change ANY constant or step here, you MUST also update the canonical
 * Rust encoders, the JS reference `verifiers/javascript/test_redaction.js`, and
 * the Vitest `redactionBinding.conformance.test.ts` in the same commit. Drift
 * between the desktop, web, and reference auditors would silently invalidate
 * every redaction audit.
 */
import { blake3 } from "@noble/hashes/blake3.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { slh_dsa_sha2_256s } from "@noble/post-quantum/slh-dsa.js";
import { utf8 } from "./bytes";

// ── Domain tags (mirror olympus_crypto::redaction_v4) ────────────────────────
const NULLIFIER_V1_PREFIX = "OLY:REDACTION:NULLIFIER:V1";

// ADR-0048 step 7: the BLAKE3 commitment V4 bundles fold over (mirror
// olympus_crypto::redaction_v4).
const V4_CONTENT_DOMAIN = "OLY:REDACT:CONTENT:V1";
const V4_COMMIT_DOMAIN = "OLY:REDACT:COMMIT:V1";
const V4_LEAF_DOMAIN = "OLY:REDACT:LEAF:V1";
const V4_NODE_DOMAIN = "OLY:REDACT:NODE:V1";
const V4_ROOT_DOMAIN = "OLY:REDACT:ROOT:V1";
const BUNDLE_V4_PREFIX = "OLY:REDACTION_BUNDLE:V4";
const TABLE_V4_PREFIX = "OLY:REDACTION:TABLE:V4";

// ADR-0048 step 5: V5 re-signs V4's payload under SLH-DSA-SHA2-256s (mirror
// olympus_crypto::redaction_v5).
const BUNDLE_V5_PREFIX = "OLY:REDACTION_BUNDLE:V5";
const REDACTION_PQ_KEY_DOMAIN = "OLY:REDACTION:PQ:KEY:V1";
const REDACTION_PQ_DOMAIN = "OLY:REDACTION:PQ:V1";
/** The only signature suite a V5 bundle may name. */
export const REDACTION_PQ_SUITE = "slh-dsa-sha2-256s";
const PQ_PUBLIC_KEY_LEN = 64;
const PQ_SIGNATURE_LEN = 29_792;

/** V5 domain tags, pinned by the conformance test. */
export const DOMAIN_TAGS_V5 = {
  bundle: BUNDLE_V5_PREFIX,
  keyId: REDACTION_PQ_KEY_DOMAIN,
  signature: REDACTION_PQ_DOMAIN,
} as const;

/** V4 domain tags, pinned by the conformance test against the shared vectors. */
export const DOMAIN_TAGS_V4 = {
  content: V4_CONTENT_DOMAIN,
  commit: V4_COMMIT_DOMAIN,
  leaf: V4_LEAF_DOMAIN,
  node: V4_NODE_DOMAIN,
  root: V4_ROOT_DOMAIN,
  bundle: BUNDLE_V4_PREFIX,
  table: TABLE_V4_PREFIX,
  nullifier: NULLIFIER_V1_PREFIX,
} as const;

// BN254 scalar field modulus `r` (a recipient_id lives in [0, r)).
export const BN254_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const MAX_REDACTION_SEGMENTS = 1n << 16n;
// Formats this verifier will certify.
//
// `pdf-textrun` was admitted once RFC-0001 made its leaf set a **partition of
// the artifact**. Before that it was refused here, and no verifier-side check
// could have rescued it: a verifier cannot constrain bytes the commitment never
// covered, and that format committed words alone.
//
// What changed is all producer-side — skeleton leaves over each content object's
// logical body (word spans and the `/Length` value elided as length-prefixed
// runs), object leaves over every non-content object, hex operands treated as
// word sources, and a real destruction token written over a redacted word so the
// "were the bytes destroyed" check has something to inspect. The arm below
// re-derives all of it from the artifact and never reads the bundle's `label` to
// decide a segment's kind.
const FORMAT_TAGS = new Set([
  "pdf-object",
  "pdf-xref-stream",
  "text-line",
  "ooxml-part",
  "pdf-textrun",
  "xml-word",
  "ooxml-word",
]);
// Recognised but refused, with the reason surfaced so a rejection is never
// mistaken for an unknown/typo'd tag.
//
// Empty: `pdf-textrun` (RFC-0001), `xml-word` (RFC-0002) and `ooxml-word` have
// all been promoted. Kept because the mechanism is how a future format gets refused
// *by name* rather than falling through to "unknown format", which would be
// indistinguishable from a typo. Mirrors REJECTED_FORMATS in
// verifiers/rust/src/redaction.rs and verifiers/javascript/test_redaction.js —
// all three must agree, or the implementations have drifted.
const REJECTED_FORMATS = new Map<string, string>();
// pdf-xref-stream trim charset (ADR-0030 §3): SP, TAB, CR, LF, FF, NUL.
const PDF_WS = new Set([0x20, 0x09, 0x0d, 0x0a, 0x0c, 0x00]);

// ── byte helpers ─────────────────────────────────────────────────────────────
export function isU32(n: number): boolean {
  return Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
}

/** u32 big-endian. MUST throw on a non-u32 — do NOT silently wrap with `>>>0`. */
export function u32be(n: number): Uint8Array {
  if (!isU32(n)) throw new RangeError(`u32be: not a uint32: ${n}`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

const U64_MAX = (1n << 64n) - 1n;

/** A non-negative JS-safe integer usable as a uint64 byte offset/length. */
export function isSafeU64(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

/** u64 big-endian. MUST throw on a non-uint64 — mirror `u32be`'s fail-closed contract. */
export function u64be(n: number | bigint): Uint8Array {
  const v = typeof n === "bigint" ? n : isSafeU64(n) ? BigInt(n) : null;
  if (v === null || v < 0n || v > U64_MAX) {
    throw new RangeError(`u64be: not a uint64: ${String(n)}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

/** u32be length prefix followed by the raw bytes. */
export function lp(buf: Uint8Array): Uint8Array {
  return concatBytes(u32be(buf.length), buf);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  return concatByteList(parts);
}

/**
 * Joins a list of any length. Callers whose part count grows with the input
 * (one entry per segment, word or xref row) use this, never `concatBytes(...)`:
 * spreading ~150,000 arguments overflows the call stack, which an Office file
 * of 25,000 words reaches in `tableHash`.
 */
function concatByteList(parts: readonly Uint8Array[]): Uint8Array {
  const n = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function ascii(s: string): Uint8Array {
  // Domain tags and decimal strings are ASCII; OOXML labels use the same helper
  // intentionally because it produces their canonical UTF-8 bytes.
  return utf8(s);
}

/** Destruction token written over a redacted `xml-word` word. Must equal
 *  `xml_word::REDACTED_XML_WORD`: eight bytes, no `<`, `&` or whitespace, so it
 *  stays exactly one word and leaks no length. */
const REDACTED_XML_WORD_TOKEN = ascii("REDACTED");
// The second ooxml-word token, for a word that has to stay a number. Every token
// is a constant, so any destroys any word.
const REDACTED_NUMBER_TOKEN = ascii("-9.99E+307");
// The third, for a stored character count, which has to stay a whole number.
const REDACTED_COUNT_TOKEN = ascii("-1");

/**
 * Bytes as latin-1, one byte to one code unit.
 *
 * Used to read PDF content-stream operator names and `/Length` digits, which are
 * byte-oriented and must NOT go through UTF-8 decoding: a stray high byte would
 * become U+FFFD and silently change an operator name.
 */
function latin1(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const byte of b) s += byte.toString(16).padStart(2, "0");
  return s;
}

// ── canonical-form validators (REJECT, do not reduce — ADR-0030 §2) ──────────
export function isCanonicalDecimal(s: unknown): boolean {
  if (typeof s !== "string" || s.length === 0) return false;
  if (!/^[0-9]+$/.test(s)) return false;
  if (s.length > 1 && s[0] === "0") return false; // no leading zero except "0"
  return true;
}

/** recipient_id: canonical decimal and < r. */
export function validRecipient(s: unknown): boolean {
  return isCanonicalDecimal(s) && BigInt(s as string) < BN254_R;
}

/** V4 root, leaf and blinding: exactly 64 lowercase-hex chars, any value. */
export function validHex32(s: unknown): boolean {
  return typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
}

// ── V4 crypto core (mirrors olympus_crypto::redaction_v4) ────────────────────

/**
 * The V4 leaf a verifier recomputes for a revealed segment:
 * `BLAKE3(LEAF || BLAKE3(COMMIT || lp(content) || lp(blinding)))`, where
 * `content = BLAKE3(CONTENT || lp(u32_be(segId)) || lp(bytes))`.
 */
export function v4RevealedLeaf(
  segId: number,
  contentBytes: Uint8Array,
  blinding: Uint8Array,
): Uint8Array {
  const content = blake3(concatBytes(ascii(V4_CONTENT_DOMAIN), lp(u32be(segId)), lp(contentBytes)));
  const commitment = blake3(concatBytes(ascii(V4_COMMIT_DOMAIN), lp(content), lp(blinding)));
  return blake3(concatBytes(ascii(V4_LEAF_DOMAIN), commitment));
}

/**
 * V4 fold: pad to 2^ceil(log2 N) with 32 zero bytes, `BLAKE3(NODE || l || r)`,
 * then `BLAKE3(ROOT || u32be(N) || top)`, so the root commits to the count.
 */
export function v4FoldRoot(leaves: Uint8Array[]): Uint8Array {
  const n = leaves.length;
  if (n < 2 || BigInt(n) > MAX_REDACTION_SEGMENTS) throw new Error("N out of [2, 2^16]: " + n);
  let width = 1;
  while (width < n) width *= 2;
  let level = leaves.slice();
  while (level.length < width) level.push(new Uint8Array(32));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(blake3(concatBytes(ascii(V4_NODE_DOMAIN), level[i], level[i + 1])));
    }
    level = next;
  }
  return blake3(concatBytes(ascii(V4_ROOT_DOMAIN), u32be(n), level[0]));
}

/**
 * Per-format content_bytes for a revealed segment (ADR-0030 §3 table). Returns
 * the bytes fed to `v4RevealedLeaf`. ooxml-part binds `lp(label) || payload`.
 */
export function revealedContentBytes(
  format: string,
  slice: Uint8Array,
  label: string,
  kind?: TextRunKind,
  preimage?: Uint8Array,
): Uint8Array {
  // A word's committed bytes ARE the artifact slice. A container's are not: for
  // a skeleton the commitment is over the length-prefixed runs recomputed from
  // this artifact by `pdfTextRunSpans`.
  if (format === "pdf-textrun") {
    if (kind === "word-literal" || kind === "word-hex") return slice;
    if (kind === "container") {
      if (!preimage) throw new Error("pdf-textrun container leaf has no derived preimage");
      return preimage;
    }
    throw new Error("pdf-textrun segment kind not derived");
  }
  if (format === "xml-word") {
    // A word's committed bytes ARE the artifact slice. The skeleton's are the
    // length-prefixed runs re-derived from this artifact by xmlWordSpans.
    if (kind === "container") {
      if (!preimage) throw new Error("xml-word skeleton leaf has no derived preimage");
      return preimage;
    }
    return slice;
  }
  if (format === "ooxml-word") {
    // A word is its slice; a part is lp(name) and then its skeleton or payload.
    if (kind === undefined) return slice;
    if (!preimage) throw new Error("ooxml-word part leaf has no derived content");
    return preimage;
  }
  if (format === "pdf-object" || format === "text-line") {
    return slice; // plain slice (untrimmed; text keeps trailing \n)
  }
  if (format === "ooxml-part") {
    // committed = lp(label) || payload  (payload = the raw Stored slice)
    return concatBytes(lp(ascii(label)), slice);
  }
  if (format === "pdf-xref-stream") {
    // inner = slice[find("obj")+3 .. rfind("endobj")], trim with PDF_WS.
    const objIdx = indexOfBytes(slice, ascii("obj"));
    const endIdx = lastIndexOfBytes(slice, ascii("endobj"));
    if (objIdx < 0 || endIdx < 0 || endIdx < objIdx + 3) {
      throw new Error("pdf-xref-stream: obj/endobj framing not found");
    }
    let lo = objIdx + 3;
    let hi = endIdx; // exclusive
    while (lo < hi && PDF_WS.has(slice[lo])) lo++;
    while (hi > lo && PDF_WS.has(slice[hi - 1])) hi--;
    return slice.slice(lo, hi);
  }
  throw new Error("unknown format " + format);
}

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, from = 0): number {
  outer: for (let i = Math.max(from, 0); i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function lastIndexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = haystack.length - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

// ── artifact replay parsers ─────────────────────────────────────────────────

/**
 * A container-leaf kind, re-derived by this verifier from the artifact.
 *
 * The kind decides what the committed content is. `pdf-textrun` uses all three
 * values; `xml-word` reuses `container` for its one skeleton and carries the
 * recomputed preimage beside it. `ooxml-word` marks an XML part `container` and
 * any other part `opaque-part`. A kind is never taken from the bundle.
 */
type TextRunKind = "word-literal" | "word-hex" | "container" | "opaque-part";

export interface ArtifactSpan {
  segment_id: number;
  artifact_offset: number;
  artifact_length: number;
  label?: string;
  /** `pdf-textrun` only: what this segment is, re-derived from the artifact. */
  kind?: TextRunKind;
  /**
   * `pdf-textrun` container leaves only: the skeleton preimage recomputed from
   * this artifact. A container's committed bytes are NOT its artifact slice.
   */
  preimage?: Uint8Array;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function bytesAt(buf: Uint8Array, at: number, expected: Uint8Array): boolean {
  return (
    at >= 0 &&
    at + expected.length <= buf.length &&
    bytesEqual(buf.slice(at, at + expected.length), expected)
  );
}

function isAsciiWhitespace(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a || b === 0x0c;
}

function assertTile(artifactLength: number, spans: ArtifactSpan[]): void {
  let pos = 0;
  for (const span of spans) {
    if (span.artifact_offset !== pos) throw new Error("artifact bytes not fully covered");
    pos += span.artifact_length;
    if (!Number.isSafeInteger(pos)) throw new Error("artifact span overflow");
  }
  if (pos !== artifactLength) throw new Error("artifact bytes not fully covered");
}

function textArtifactSpans(artifact: Uint8Array, segments: RedactionSegment[]): ArtifactSpan[] {
  if (artifact.length === 0) throw new Error("empty text artifact");
  // Redacting a multi-line source block re-emits one fixed token, so the new
  // line count cannot reconstruct the original grouping. Replay the SIGNED
  // geometry and require exact, gap-free coverage; the fold pass validates the
  // token in every redacted range and binds all revealed bytes.
  const spans: ArtifactSpan[] = segments.map((segment) => ({
    segment_id: segment.segment_id,
    artifact_offset: segment.artifact_offset,
    artifact_length: segment.artifact_length,
  }));
  assertTile(artifact.length, spans);
  return spans;
}

function readPdfUint(buf: Uint8Array, at: number): [number, number] | undefined {
  let i = at;
  while (i < buf.length && isAsciiWhitespace(buf[i])) i++;
  const start = i;
  let value = 0;
  while (i < buf.length && buf[i] >= 0x30 && buf[i] <= 0x39) {
    value = value * 10 + (buf[i] - 0x30);
    if (!Number.isSafeInteger(value)) return undefined;
    i++;
  }
  return i === start ? undefined : [value, i];
}

function pdfObjectSpan(
  artifact: Uint8Array,
  offset: number,
  scanEnd: number,
  expectedId: number,
  expectedGeneration: number,
): [number, number] | undefined {
  if (offset < 0 || offset >= scanEnd || scanEnd > artifact.length) return undefined;
  let read = readPdfUint(artifact, offset);
  if (!read || read[0] !== expectedId) return undefined;
  read = readPdfUint(artifact, read[1]);
  if (!read || read[0] !== expectedGeneration) return undefined;
  let headerEnd = read[1];
  while (headerEnd < scanEnd && isAsciiWhitespace(artifact[headerEnd])) headerEnd++;
  if (
    !bytesAt(artifact, headerEnd, ascii("obj")) ||
    headerEnd + 3 >= scanEnd ||
    !isAsciiWhitespace(artifact[headerEnd + 3])
  )
    return undefined;

  const region = artifact.slice(offset, scanEnd);
  const firstEnd = indexOfBytes(region, ascii("endobj"));
  if (firstEnd < 0) return undefined;
  const stream = indexOfBytes(region, ascii("stream"));
  let rel = firstEnd;
  if (stream >= 0 && stream < firstEnd) {
    const afterStream = stream + 6;
    const es = indexOfBytes(region.slice(afterStream), ascii("endstream"));
    if (es < 0) return undefined;
    const afterEndstream = afterStream + es + 9;
    const endAfter = indexOfBytes(region.slice(afterEndstream), ascii("endobj"));
    if (endAfter < 0) return undefined;
    rel = afterEndstream + endAfter;
  }
  return [offset, offset + rel + 6];
}

interface PdfEntry {
  off: number;
  generation: number;
}

function validateCanonicalPdfContainer(
  artifact: Uint8Array,
  entries: Map<number, PdfEntry>,
  spans: ArtifactSpan[],
  xrefOff: number,
  afterEof: number,
): void {
  const h17 = ascii("%PDF-1.7\n");
  const h14 = ascii("%PDF-1.4\n");
  const header = bytesAt(artifact, 0, h17) ? h17 : bytesAt(artifact, 0, h14) ? h14 : undefined;
  if (!header) throw new Error("non-canonical pdf container");

  const ordered = spans.slice().sort((a, b) => a.artifact_offset - b.artifact_offset);
  let pos = header.length;
  for (const span of ordered) {
    if (span.artifact_offset !== pos) throw new Error("non-canonical pdf container");
    pos += span.artifact_length;
    if (pos >= xrefOff || artifact[pos] !== 0x0a) throw new Error("non-canonical pdf container");
    pos++;
  }
  if (pos !== xrefOff) throw new Error("non-canonical pdf container");

  const ids = [...entries.keys()].sort((a, b) => a - b);
  if (ids.length === 0) throw new Error("artifact segment count mismatch");
  const maxId = ids[ids.length - 1];
  const chunks: Uint8Array[] = [ascii("xref\n0 1\n0000000000 65535 f \n")];
  let i = 0;
  while (i < ids.length) {
    let j = i;
    while (j + 1 < ids.length && ids[j + 1] === ids[j] + 1) j++;
    chunks.push(ascii(`${ids[i]} ${j - i + 1}\n`));
    for (const id of ids.slice(i, j + 1)) {
      const entry = entries.get(id) as PdfEntry;
      chunks.push(
        ascii(
          `${String(entry.off).padStart(10, "0")} ${String(entry.generation).padStart(5, "0")} n \n`,
        ),
      );
    }
    i = j + 1;
  }
  const expectedXref = concatByteList(chunks);
  if (!bytesAt(artifact, xrefOff, expectedXref)) throw new Error("non-canonical pdf container");

  let tail = xrefOff + expectedXref.length;
  const prefix = ascii(`trailer\n<< /Size ${maxId + 1} /Root `);
  if (!bytesAt(artifact, tail, prefix)) throw new Error("non-canonical pdf container");
  tail += prefix.length;
  let read = readPdfUint(artifact, tail);
  if (!read) throw new Error("bad pdf root");
  const rootId = read[0];
  read = readPdfUint(artifact, read[1]);
  if (!read) throw new Error("bad pdf root");
  const rootGeneration = read[0];
  if (entries.get(rootId)?.generation !== rootGeneration) {
    throw new Error("pdf root is not an active object");
  }
  const suffix = ascii(` R >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  if (
    !bytesAt(artifact, read[1], suffix) ||
    read[1] + suffix.length !== artifact.length ||
    afterEof + 1 !== artifact.length
  ) {
    throw new Error("non-canonical pdf container");
  }
}

function pdfArtifactSpans(artifact: Uint8Array, expectedN?: number): ArtifactSpan[] {
  const sx = lastIndexOfBytes(artifact, ascii("startxref"));
  if (sx < 0) throw new Error("pdf startxref missing");
  const startxref = readPdfUint(artifact, sx + 9);
  if (!startxref) throw new Error("bad startxref");
  const xrefOff = startxref[0];
  if (!bytesAt(artifact, xrefOff, ascii("xref"))) throw new Error("pdf xref table missing");

  let i = xrefOff + 4;
  let parsedRows = 0;
  const entries = new Map<number, PdfEntry>();
  for (;;) {
    while (i < artifact.length && isAsciiWhitespace(artifact[i])) i++;
    if (bytesAt(artifact, i, ascii("trailer"))) break;
    let read = readPdfUint(artifact, i);
    if (!read) throw new Error("bad xref subsection");
    const startObj = read[0];
    read = readPdfUint(artifact, read[1]);
    if (!read) throw new Error("bad xref subsection");
    const count = read[0];
    i = read[1];
    const cap = Number(MAX_REDACTION_SEGMENTS) + 1;
    if (count > cap || startObj + Math.max(0, count - 1) > 0xffffffff || parsedRows + count > cap) {
      throw new Error("pdf xref entry cap exceeded");
    }
    parsedRows += count;
    for (let k = 0; k < count; k++) {
      read = readPdfUint(artifact, i);
      if (!read) throw new Error("bad xref entry");
      const off = read[0];
      read = readPdfUint(artifact, read[1]);
      if (!read) throw new Error("bad xref entry");
      const generation = read[0];
      i = read[1];
      while (i < artifact.length && isAsciiWhitespace(artifact[i])) i++;
      const ty = artifact[i++];
      const id = startObj + k;
      if (ty === 0x6e) {
        if (generation > 0xffff || entries.has(id)) throw new Error("bad xref entry");
        entries.set(id, { off, generation });
      } else if (ty !== 0x66) {
        throw new Error("bad xref entry");
      }
    }
  }
  if (expectedN !== undefined && entries.size !== expectedN) {
    throw new Error("artifact segment count mismatch");
  }
  const offsets = [...entries.values()].map((e) => e.off).sort((a, b) => a - b);
  if (new Set(offsets).size !== offsets.length) throw new Error("overlapping pdf object offsets");
  const scanEnds = new Map(
    offsets.map((off, index) => [off, index + 1 < offsets.length ? offsets[index + 1] : xrefOff]),
  );

  const eof = lastIndexOfBytes(artifact, ascii("%%EOF"));
  if (eof < 0) throw new Error("pdf EOF marker missing");
  const afterEof = eof + 5;
  for (const b of artifact.slice(afterEof)) {
    if (!isAsciiWhitespace(b)) throw new Error("hidden bytes after pdf EOF");
  }
  const spans: ArtifactSpan[] = [];
  for (const [id, entry] of [...entries.entries()].sort((a, b) => a[0] - b[0])) {
    const scanEnd = scanEnds.get(entry.off);
    if (scanEnd === undefined) throw new Error("pdf object offset missing");
    const span = pdfObjectSpan(artifact, entry.off, scanEnd, id, entry.generation);
    if (!span) throw new Error("malformed pdf object");
    spans.push({ segment_id: id, artifact_offset: span[0], artifact_length: span[1] - span[0] });
  }
  validateCanonicalPdfContainer(artifact, entries, spans, xrefOff, afterEof);
  return spans;
}

function le16(buf: Uint8Array, i: number): number | undefined {
  if (i < 0 || i + 2 > buf.length) return undefined;
  return buf[i] | (buf[i + 1] << 8);
}

function le32(buf: Uint8Array, i: number): number | undefined {
  if (i < 0 || i + 4 > buf.length) return undefined;
  return (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24)) >>> 0;
}

function crc32(buf: Uint8Array): number {
  let crc = 0xffffffff;
  for (const b of buf) {
    crc = (crc ^ b) >>> 0;
    for (let i = 0; i < 8; i++) {
      const mask = -(crc & 1);
      crc = ((crc >>> 1) ^ (0xedb88320 & mask)) >>> 0;
    }
  }
  return ~crc >>> 0;
}

interface OoxmlEntry {
  label: string;
  versionNeeded: number;
  flags: number;
  mtime: number;
  mdate: number;
  crc: number;
  size: number;
  localHeaderOffset: number;
}

function compareUtf8(a: string, b: string): number {
  const aa = ascii(a);
  const bb = ascii(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) if (aa[i] !== bb[i]) return aa[i] - bb[i];
  return aa.length - bb.length;
}

function validateCanonicalOoxmlDirectory(
  artifact: Uint8Array,
  centralStart: number,
  entries: OoxmlEntry[],
): void {
  let i = centralStart;
  for (const entry of entries) {
    if (!bytesAt(artifact, i, new Uint8Array([0x50, 0x4b, 0x01, 0x02]))) {
      throw new Error("non-canonical ooxml zip entry");
    }
    const madeBy = le16(artifact, i + 4);
    const external = le32(artifact, i + 38);
    if (
      madeBy === undefined ||
      ![0, 3].includes(madeBy >>> 8) ||
      (madeBy & 0xff) < 10 ||
      (madeBy & 0xff) > 63 ||
      le16(artifact, i + 6) !== entry.versionNeeded ||
      le16(artifact, i + 8) !== entry.flags ||
      le16(artifact, i + 10) !== 0 ||
      le16(artifact, i + 12) !== entry.mtime ||
      le16(artifact, i + 14) !== entry.mdate ||
      le32(artifact, i + 16) !== entry.crc ||
      le32(artifact, i + 20) !== entry.size ||
      le32(artifact, i + 24) !== entry.size ||
      le16(artifact, i + 30) !== 0 ||
      le16(artifact, i + 32) !== 0 ||
      le16(artifact, i + 34) !== 0 ||
      le16(artifact, i + 36) !== 0 ||
      (external !== 0 && external !== 0x81a40000) ||
      le32(artifact, i + 42) !== entry.localHeaderOffset
    ) {
      throw new Error("non-canonical ooxml zip entry");
    }
    const nameLen = le16(artifact, i + 28);
    if (nameLen === undefined) throw new Error("non-canonical ooxml zip entry");
    const nameStart = i + 46;
    const nameEnd = nameStart + nameLen;
    if (
      !bytesAt(artifact, nameStart, ascii(entry.label)) ||
      nameEnd !== nameStart + ascii(entry.label).length
    ) {
      throw new Error("non-canonical ooxml zip entry");
    }
    i = nameEnd;
  }
  const centralSize = i - centralStart;
  const count = entries.length;
  if (
    !bytesAt(artifact, i, new Uint8Array([0x50, 0x4b, 0x05, 0x06])) ||
    le16(artifact, i + 4) !== 0 ||
    le16(artifact, i + 6) !== 0 ||
    le16(artifact, i + 8) !== count ||
    le16(artifact, i + 10) !== count ||
    le32(artifact, i + 12) !== centralSize ||
    le32(artifact, i + 16) !== centralStart ||
    le16(artifact, i + 20) !== 0 ||
    i + 22 !== artifact.length
  ) {
    throw new Error("hidden bytes after ooxml EOCD");
  }
}

function ooxmlArtifactSpans(artifact: Uint8Array, expectedN: number, exact = true): ArtifactSpan[] {
  const local = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);
  const central = new Uint8Array([0x50, 0x4b, 0x01, 0x02]);
  const eocd = new Uint8Array([0x50, 0x4b, 0x05, 0x06]);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const spans: ArtifactSpan[] = [];
  const entries: OoxmlEntry[] = [];
  const seen = new Set<string>();
  let i = 0;
  while (i + 4 <= artifact.length) {
    if (bytesAt(artifact, i, central) || bytesAt(artifact, i, eocd)) break;
    if (!bytesAt(artifact, i, local)) throw new Error("malformed zip local header");
    const localHeaderOffset = i;
    const version = le16(artifact, i + 4);
    const flags = le16(artifact, i + 6);
    const method = le16(artifact, i + 8);
    const mtime = le16(artifact, i + 10);
    const mdate = le16(artifact, i + 12);
    const crc = le32(artifact, i + 14);
    const comp = le32(artifact, i + 18);
    const uncomp = le32(artifact, i + 22);
    const nameLen = le16(artifact, i + 26);
    const extraLen = le16(artifact, i + 28);
    if (
      version === undefined ||
      flags === undefined ||
      mtime === undefined ||
      mdate === undefined ||
      crc === undefined ||
      comp === undefined ||
      nameLen === undefined ||
      extraLen === undefined ||
      ![10, 20].includes(version) ||
      (flags & ~0x0800) !== 0 ||
      method !== 0 ||
      mtime !== 0 ||
      ![0, 33].includes(mdate) ||
      comp !== uncomp ||
      extraLen !== 0
    ) {
      throw new Error("non-canonical ooxml zip entry");
    }
    const nameStart = i + 30;
    const dataStart = nameStart + nameLen;
    const dataEnd = dataStart + comp;
    if (dataEnd > artifact.length) throw new Error("zip data outside artifact");
    const payload = artifact.slice(dataStart, dataEnd);
    if (crc !== crc32(payload)) throw new Error("non-canonical ooxml zip entry");
    let label: string;
    try {
      label = decoder.decode(artifact.slice(nameStart, nameStart + nameLen));
    } catch {
      throw new Error("zip part name not utf8");
    }
    if (seen.has(label)) throw new Error("duplicate ooxml part");
    seen.add(label);
    if (spans.length >= expectedN || BigInt(spans.length) >= MAX_REDACTION_SEGMENTS) {
      throw new Error("artifact segment count mismatch");
    }
    spans.push({
      segment_id: spans.length,
      artifact_offset: dataStart,
      artifact_length: comp,
      label,
    });
    entries.push({
      label,
      versionNeeded: version,
      flags,
      mtime,
      mdate,
      crc,
      size: comp,
      localHeaderOffset,
    });
    i = dataEnd;
  }
  if (exact ? spans.length !== expectedN : spans.length < 2) {
    throw new Error("artifact segment count mismatch");
  }
  const labels = spans.map((s) => s.label as string);
  const sorted = labels.slice().sort(compareUtf8);
  if (labels.some((label, index) => label !== sorted[index])) {
    throw new Error("ooxml parts not deterministically ordered");
  }
  validateCanonicalOoxmlDirectory(artifact, i, entries);
  return spans;
}

// ── pdf-textrun: content-stream tokenizer + skeleton encoding ────────────────
//
// A byte-exact port of src-tauri/src/zk/segment/pdf_textrun.rs and of the two
// offline verifiers' arms. Four implementations must now agree on every byte;
// the vectors in verifiers/test_vectors/redaction_textrun_v4_vectors.json come from
// the real producer, so a divergence here fails the conformance test rather than
// certifying a bundle the producer never made.

/** Written over a redacted word inside a literal `( … )` operand. */
const REDACTED_WORD_TOKEN = ascii("REDACTED");

const isDigitByte = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isAlphaByte = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const isAlnumByte = (c: number): boolean => isAlphaByte(c) || isDigitByte(c);

/** End offset (exclusive) of the literal string opening at `open`. */
function trScanLiteralString(b: Uint8Array, open: number): number {
  let i = open + 1;
  let depth = 1;
  while (i < b.length) {
    const c = b[i];
    if (c === 0x5c) i += 2;
    else if (c === 0x28) {
      depth++;
      i++;
    } else if (c === 0x29) {
      depth--;
      i++;
      if (depth === 0) return i;
    } else i++;
  }
  return i;
}

type ShowRange = [number, number, boolean];

/** `[start, end, isHex]` for every show-string operand, in stream order. */
function trShowStringRanges(b: Uint8Array): ShowRange[] {
  const shows: ShowRange[] = [];
  let pending: ShowRange[] = [];
  let i = 0;
  while (i < b.length) {
    const c = b[i];
    if (PDF_WS.has(c)) {
      i++;
    } else if (c === 0x28) {
      const end = trScanLiteralString(b, i);
      pending.push([i, end, false]);
      i = end;
    } else if (c === 0x3c) {
      if (b[i + 1] === 0x3c) {
        let depth = 1;
        i += 2;
        while (i + 1 < b.length && depth > 0) {
          if (b[i] === 0x3c && b[i + 1] === 0x3c) {
            depth++;
            i += 2;
          } else if (b[i] === 0x3e && b[i + 1] === 0x3e) {
            depth--;
            i += 2;
          } else i++;
        }
      } else {
        const open = i;
        i++;
        while (i < b.length && b[i] !== 0x3e) i++;
        i = Math.min(i + 1, b.length);
        pending.push([open, i, true]);
      }
    } else if (c === 0x2f) {
      i++;
      while (
        i < b.length &&
        !PDF_WS.has(b[i]) &&
        ![0x28, 0x3c, 0x5b, 0x5d, 0x2f, 0x7b, 0x7d, 0x25].includes(b[i])
      )
        i++;
    } else if ([0x5b, 0x5d, 0x7b, 0x7d, 0x29, 0x3e].includes(c)) {
      i++;
    } else if (c === 0x27 || c === 0x22) {
      shows.push(...pending);
      pending = [];
      i++;
    } else if (isDigitByte(c) || c === 0x2b || c === 0x2d || c === 0x2e) {
      i++;
      while (i < b.length && (isDigitByte(b[i]) || [0x2b, 0x2d, 0x2e, 0x65, 0x45].includes(b[i])))
        i++;
    } else if (isAlphaByte(c)) {
      const st = i;
      while (i < b.length && (isAlnumByte(b[i]) || b[i] === 0x2a)) i++;
      const op = latin1(b.slice(st, i));
      if (op === "Tj" || op === "TJ") {
        shows.push(...pending);
        pending = [];
      } else pending = [];
    } else {
      i++;
    }
  }
  return shows;
}

/**
 * `[start, end, isHex]` per word. A literal splits on whitespace; a hex operand
 * is one word whole (RFC-0001 Q1).
 */
function trWordRanges(content: Uint8Array): ShowRange[] {
  const words: ShowRange[] = [];
  for (const [s, e, isHex] of trShowStringRanges(content)) {
    const cs = s + 1;
    const ce = Math.max(e - 1, cs);
    if (cs >= ce) continue;
    if (isHex) {
      words.push([cs, ce, true]);
    } else {
      let i = cs;
      while (i < ce) {
        if (PDF_WS.has(content[i])) {
          i++;
          continue;
        }
        const ws = i;
        while (i < ce && !PDF_WS.has(content[i])) i++;
        words.push([ws, i, false]);
      }
    }
  }
  return words;
}

/**
 * Span of the `/Length` *value* digits.
 *
 * `/Length1` / `/Length2` are real font-descriptor keys sharing the prefix, so
 * the key must be followed by whitespace or a delimiter.
 */
function trLengthValueSpan(body: Uint8Array): [number, number] | null {
  const KEY = ascii("/Length");
  let from = 0;
  let afterKey = -1;
  for (;;) {
    const hit = indexOfBytes(body, KEY, from);
    if (hit < 0) return null;
    const after = hit + KEY.length;
    if (after >= body.length) return null;
    const c = body[after];
    if (PDF_WS.has(c) || [0x2f, 0x5b, 0x5d, 0x3c, 0x3e, 0x28, 0x29].includes(c)) {
      afterKey = after;
      break;
    }
    from = after;
  }
  let i = afterKey;
  while (i < body.length && PDF_WS.has(body[i])) i++;
  const start = i;
  while (i < body.length && isDigitByte(body[i])) i++;
  return i > start ? [start, i] : null;
}

/**
 * Length-prefixed runs between the elided spans.
 *
 * Throws on a malformed elision list rather than reading out of range — here the
 * list is derived from attacker-supplied artifact bytes.
 */
function trSkeletonPreimage(body: Uint8Array, elided: [number, number][]): Uint8Array {
  let prevEnd = 0;
  for (const [s, e] of elided) {
    if (s < prevEnd || e < s || e > body.length) {
      throw new Error("pdf-textrun skeleton elision spans invalid");
    }
    prevEnd = e;
  }
  const parts: Uint8Array[] = [];
  const push = (run: Uint8Array) => {
    parts.push(u32be(run.length), run);
  };
  let cur = 0;
  for (const [s, e] of elided) {
    push(body.slice(cur, s));
    cur = e;
  }
  push(body.slice(cur));
  return concatByteList(parts);
}

/** Strip `N G obj … endobj` framing to the trimmed logical body, as `[lo, hi)`. */
function trObjectBody(framed: Uint8Array): [number, number] {
  const o = indexOfBytes(framed, ascii("obj"));
  const e = lastIndexOfBytes(framed, ascii("endobj"));
  if (o < 0 || e < 0 || e < o + 3) throw new Error("pdf-textrun obj/endobj framing");
  let lo = o + 3;
  let hi = e;
  while (lo < hi && PDF_WS.has(framed[lo])) lo++;
  while (hi > lo && PDF_WS.has(framed[hi - 1])) hi--;
  return [lo, hi];
}

/**
 * Uncompressed stream payload as `[start, end)`, or null.
 *
 * Returns null for ANY object carrying a `/Filter`. That is why this verifier
 * needs no inflate: the producer re-emits every content object uncompressed, so
 * a filtered object in the artifact is by definition not a content object. It is
 * also what makes the content/non-content split agree with the producer's, which
 * classified on the original (possibly Flate) bytes.
 */
function trStreamPayload(body: Uint8Array): [number, number] | null {
  const s = indexOfBytes(body, ascii("stream"));
  if (s < 0) return null;
  if (indexOfBytes(body.slice(0, s), ascii("/Filter")) >= 0) return null;
  let ds = s + "stream".length;
  if (body[ds] === 0x0d) ds++;
  if (body[ds] === 0x0a) ds++;
  let e = lastIndexOfBytes(body, ascii("endstream"));
  if (e < 0) return null;
  if (e > ds && body[e - 1] === 0x0a) e--;
  if (e > ds && body[e - 1] === 0x0d) e--;
  return e >= ds ? [ds, e] : null;
}

/**
 * Re-derive every `pdf-textrun` span and kind from the artifact alone: words
 * `0..W-1`, then containers `W..N-1`. Never reads the bundle.
 */
function pdfTextRunSpans(artifact: Uint8Array): ArtifactSpan[] {
  const objects = pdfArtifactSpans(artifact);
  const words: ArtifactSpan[] = [];
  const containers: ArtifactSpan[] = [];

  for (const obj of objects) {
    const off = obj.artifact_offset;
    const end = off + obj.artifact_length;
    if (end > artifact.length) throw new Error("pdf-textrun object span outside artifact");
    const framed = artifact.slice(off, end);
    const [blo, bhi] = trObjectBody(framed);
    const body = framed.slice(blo, bhi);

    const payload = trStreamPayload(body);
    let w: ShowRange[] | null = null;
    if (payload) {
      const cand = trWordRanges(body.slice(payload[0], payload[1]));
      if (cand.length > 0) w = cand;
    }

    if (w && payload) {
      const ps = payload[0];
      for (const [ws, we, isHex] of w) {
        words.push({
          segment_id: 0,
          artifact_offset: off + blo + ps + ws,
          artifact_length: we - ws,
          kind: isHex ? "word-hex" : "word-literal",
        });
      }
      const elided: [number, number][] = [];
      const ls = trLengthValueSpan(body);
      if (ls) {
        // RECOMPUTE the declared /Length before eliding it. It is left out of
        // the skeleton because it is not invariant under redaction; elided AND
        // unchecked, a same-digit-count edit would keep every span, object
        // length, xref offset, and the fold valid, so the artifact's declared
        // stream length could disagree with its committed content.
        const declared = Number(latin1(body.slice(ls[0], ls[1])));
        if (!Number.isInteger(declared) || declared !== payload[1] - payload[0]) {
          throw new Error("pdf-textrun /Length disagrees with payload");
        }
        elided.push(ls);
      }
      for (const [ws, we] of w) elided.push([ps + ws, ps + we]);
      elided.sort((a, b) => a[0] - b[0]);
      containers.push({
        segment_id: 0,
        artifact_offset: obj.artifact_offset,
        artifact_length: obj.artifact_length,
        kind: "container",
        preimage: trSkeletonPreimage(body, elided),
      });
    } else {
      containers.push({
        segment_id: 0,
        artifact_offset: obj.artifact_offset,
        artifact_length: obj.artifact_length,
        kind: "container",
        preimage: body.slice(),
      });
    }
  }

  const out = words.concat(containers);
  if (BigInt(out.length) > MAX_REDACTION_SEGMENTS) {
    throw new Error("artifact segment count mismatch");
  }
  out.forEach((sp, i) => {
    sp.segment_id = i;
  });
  return out;
}

// ── xml-word: character-data tokenizer + skeleton encoding ──────────────────
//
// A byte-exact port of src-tauri/src/zk/segment/xml_word.rs and of the other
// verifiers' arms. Words are maximal runs of non-XML-whitespace bytes in
// character data; markup is skipped and never tokenized. The signed vectors in
// xml_word_v4_vectors.json come from the real producer, so a tokenizer divergence
// fails conformance instead of certifying a bundle the producer never made.

function isXmlWs(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a;
}

/** Skip one markup construct at `b[i] === '<'`; -1 if it never closes. */
function xmlSkipMarkup(b: Uint8Array, i: number): number {
  const starts = (needle: string): boolean => {
    const n = ascii(needle);
    if (i + n.length > b.length) return false;
    for (let k = 0; k < n.length; k++) if (b[i + k] !== n[k]) return false;
    return true;
  };
  if (starts("<!--")) {
    const e = indexOfBytes(b, ascii("-->"), i + 4);
    return e < 0 ? -1 : e + 3;
  }
  if (starts("<![CDATA[")) {
    const e = indexOfBytes(b, ascii("]]>"), i + 9);
    return e < 0 ? -1 : e + 3;
  }
  if (starts("<?")) {
    const e = indexOfBytes(b, ascii("?>"), i + 2);
    return e < 0 ? -1 : e + 2;
  }
  if (starts("<!")) {
    let j = i + 2;
    let inSubset = false;
    let quote: number | null = null;
    while (j < b.length) {
      const c = b[j];
      if (quote !== null) {
        if (c === quote) quote = null;
      } else if (c === 0x22 || c === 0x27) {
        quote = c;
      } else if (c === 0x5b) {
        inSubset = true;
      } else if (c === 0x5d) {
        inSubset = false;
      } else if (c === 0x3e && !inSubset) {
        return j + 1;
      }
      j++;
    }
    return -1;
  }
  let j = i + 1;
  let quote: number | null = null;
  while (j < b.length) {
    const c = b[j];
    if (quote !== null) {
      if (c === quote) quote = null;
    } else if (c === 0x22 || c === 0x27) {
      quote = c;
    } else if (c === 0x3e) {
      return j + 1;
    }
    j++;
  }
  return -1;
}

/** Word `[start, end]` ranges in document order; null if the artifact is not
 *  valid UTF-8 or has an unterminated markup construct. */
function xmlWordRanges(b: Uint8Array): Array<[number, number]> | null {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return null;
  }
  let i = b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? 3 : 0;
  const words: Array<[number, number]> = [];
  while (i < b.length) {
    if (b[i] === 0x3c) {
      const next = xmlSkipMarkup(b, i);
      if (next < 0) return null;
      i = next;
      continue;
    }
    const start = i;
    while (i < b.length && b[i] !== 0x3c && !isXmlWs(b[i])) i++;
    if (i > start) words.push([start, i]);
    while (i < b.length && isXmlWs(b[i])) i++;
  }
  return words;
}

function xmlSkeletonPreimage(b: Uint8Array, words: Array<[number, number]>): Uint8Array {
  const parts: Uint8Array[] = [];
  let pos = 0;
  for (const [s, e] of words) {
    parts.push(lp(b.slice(pos, s)));
    pos = e;
  }
  parts.push(lp(b.slice(pos)));
  return concatByteList(parts);
}

/** Re-derive every xml-word span from the artifact alone: words 0..W-1, then
 *  the one skeleton W (whole-artifact span, preimage carried alongside). */
function xmlWordSpans(artifact: Uint8Array): ArtifactSpan[] {
  const words = xmlWordRanges(artifact);
  if (!words) throw new Error("xml-word: not valid UTF-8 or unterminated markup");
  if (words.length === 0) throw new Error("xml-word: artifact has no words");
  const total = words.length + 1;
  if (BigInt(total) > MAX_REDACTION_SEGMENTS) {
    throw new Error("artifact segment count mismatch");
  }
  const spans: ArtifactSpan[] = words.map(([s, e], i) => ({
    segment_id: i,
    artifact_offset: s,
    artifact_length: e - s,
  }));
  spans.push({
    segment_id: words.length,
    artifact_offset: 0,
    artifact_length: artifact.length,
    kind: "container",
    preimage: xmlSkeletonPreimage(artifact, words),
  });
  return spans;
}

/** Whether an Office package part is tokenized and can never be hidden. */
function isXmlPart(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith(".xml") || lower.endsWith(".rels");
}

/** Re-derive every ooxml-word span from the artifact alone: the words of every
 *  XML part, in part order, then one segment per part. */
function ooxmlWordSpans(artifact: Uint8Array, expectedN: number): ArtifactSpan[] {
  const parts = ooxmlArtifactSpans(artifact, expectedN, false);
  const words: ArtifactSpan[] = [];
  for (const part of parts) {
    const base = part.artifact_offset;
    const payload = artifact.slice(base, base + part.artifact_length);
    const name = lp(ascii(part.label ?? ""));
    if (!isXmlPart(part.label ?? "")) {
      part.kind = "opaque-part";
      part.preimage = concatBytes(name, payload);
      continue;
    }
    const ranges = xmlWordRanges(payload);
    if (!ranges) throw new Error("xml-word: not valid UTF-8 or unterminated markup");
    if (words.length + ranges.length > expectedN) {
      throw new Error("artifact segment count mismatch");
    }
    for (const [s, e] of ranges) {
      words.push({ segment_id: 0, artifact_offset: base + s, artifact_length: e - s });
    }
    part.kind = "container";
    part.preimage = concatBytes(name, xmlSkeletonPreimage(payload, ranges));
  }
  if (words.length === 0) throw new Error("ooxml-word: artifact has no words");
  const spans = [...words, ...parts];
  if (spans.length !== expectedN) throw new Error("artifact segment count mismatch");
  spans.forEach((span, i) => {
    span.segment_id = i;
  });
  return spans;
}

export function artifactSpans(
  format: string,
  artifact: Uint8Array,
  segments: RedactionSegment[],
): ArtifactSpan[] {
  if (format === "text-line") return textArtifactSpans(artifact, segments);
  if (format === "pdf-object" || format === "pdf-xref-stream") {
    return pdfArtifactSpans(artifact, segments.length);
  }
  if (format === "ooxml-part") return ooxmlArtifactSpans(artifact, segments.length);
  if (format === "pdf-textrun") {
    const spans = pdfTextRunSpans(artifact);
    if (spans.length !== segments.length) throw new Error("artifact segment count mismatch");
    return spans;
  }
  if (format === "ooxml-word") return ooxmlWordSpans(artifact, segments.length);
  if (format === "xml-word") {
    const spans = xmlWordSpans(artifact);
    if (spans.length !== segments.length) throw new Error("artifact segment count mismatch");
    return spans;
  }
  throw new Error("unknown format " + format);
}

function validateRedactedBytes(
  format: string,
  slice: Uint8Array,
  label: string,
  kind?: TextRunKind,
): void {
  if (format === "xml-word") {
    // The skeleton binds the whole document; hiding it would destroy the proof
    // that the markup is intact. The producer refuses to build this; do not
    // take that on trust.
    if (kind === "container") throw new Error("xml-word skeleton leaf marked redacted");
    if (!bytesEqual(slice, REDACTED_XML_WORD_TOKEN)) {
      throw new Error("redacted xml word bytes not destroyed");
    }
    return;
  }
  if (format === "ooxml-word") {
    if (kind === "container") throw new Error("structural ooxml part was redacted");
    if (kind === "opaque-part") {
      if (slice.length !== 0) throw new Error("redacted ooxml bytes not destroyed");
    } else if (
      !bytesEqual(slice, REDACTED_XML_WORD_TOKEN) &&
      !bytesEqual(slice, REDACTED_NUMBER_TOKEN) &&
      !bytesEqual(slice, REDACTED_COUNT_TOKEN)
    ) {
      throw new Error("redacted ooxml word bytes not destroyed");
    }
    return;
  }
  if (format === "pdf-textrun") {
    // Per-syntax destruction token: a hex operand cannot hold `REDACTED` (not
    // valid hex), so it becomes a run of ASCII `0`. The producer's run has a
    // fixed length; older artifacts copied the original word's, so any non-empty
    // run is accepted.
    if (kind === "word-literal") {
      if (!bytesEqual(slice, REDACTED_WORD_TOKEN)) {
        throw new Error("redacted word bytes not destroyed");
      }
      return;
    }
    if (kind === "word-hex") {
      if (slice.length === 0 || !slice.every((b) => b === 0x30)) {
        throw new Error("redacted hex word bytes not destroyed");
      }
      return;
    }
    // Container leaves bind the document. The producer refuses to build this;
    // do not take that on trust.
    throw new Error("pdf-textrun container leaf marked redacted");
  }
  if (format === "text-line") {
    if (!bytesEqual(slice, ascii("[REDACTED]\n")))
      throw new Error("redacted text bytes not destroyed");
    return;
  }
  if (format === "pdf-object" || format === "pdf-xref-stream") {
    const inner = revealedContentBytes("pdf-xref-stream", slice, "");
    if (!bytesEqual(inner, ascii("null"))) throw new Error("redacted pdf bytes not destroyed");
    return;
  }
  if (format === "ooxml-part") {
    if (isXmlPart(label)) {
      throw new Error("structural ooxml part was redacted");
    }
    if (slice.length !== 0) throw new Error("redacted ooxml bytes not destroyed");
    return;
  }
  throw new Error("unknown format " + format);
}

// ── encodings (ADR-0030 §2) ──────────────────────────────────────────────────

/**
 * table_hash = BLAKE3(TABLE_V4 || for each seg: u32(id) || u8(redacted) ||
 *   u64(offset) || u64(length) || lp(label) || lp(redacted?leaf_hex:blinding_hex)).
 * V5 keeps V4's table.
 */
export function tableHash(segments: RedactionSegment[]): Uint8Array {
  const parts: Uint8Array[] = [ascii(TABLE_V4_PREFIX)];
  for (const s of segments) {
    parts.push(u32be(s.segment_id));
    parts.push(new Uint8Array([s.redacted ? 0x01 : 0x00]));
    parts.push(u64be(s.artifact_offset));
    parts.push(u64be(s.artifact_length));
    parts.push(lp(ascii(s.label ?? "")));
    const valueText = s.redacted ? (s.leaf_hex ?? "") : (s.blinding_hex ?? "");
    parts.push(lp(ascii(valueText)));
  }
  return blake3(concatByteList(parts));
}

export function signingPayload(
  rootHex: string,
  format: string,
  n: number,
  recipientDec: string,
  th: Uint8Array,
  version: BundleVersion,
): Uint8Array {
  return concatBytes(
    ascii(version === 5 ? BUNDLE_V5_PREFIX : BUNDLE_V4_PREFIX),
    lp(ascii(rootHex)),
    lp(ascii(format)),
    u32be(n),
    lp(ascii(recipientDec)),
    th, // un-length-prefixed terminal 32 bytes
  );
}

export function nullifier(rootRaw32: Uint8Array, th: Uint8Array, recipientDec: string): Uint8Array {
  return blake3(concatBytes(ascii(NULLIFIER_V1_PREFIX), rootRaw32, th, lp(ascii(recipientDec))));
}

// ── bundle types (mirror the Rust serde shape) ───────────────────────────────

/** Bundle version: 4 (ADR-0048 step 7) or 5 (ADR-0048 step 5). */
export type BundleVersion = 4 | 5;

/** One segment row of a V4 or V5 bundle (V5 rows are V4 rows). */
export interface RedactionSegment {
  segment_id: number;
  redacted: boolean;
  /** Byte range into the redacted artifact the recipient holds. */
  artifact_offset: number;
  artifact_length: number;
  /** Present (and bound into the leaf) for `ooxml-part`. */
  label?: string;
  /** Revealed segments only: 64-char lowercase-hex blinding, so the recipient
   *  recomputes the leaf. */
  blinding_hex?: string;
  /** Redacted segments only: the committed blinded leaf (64-char lowercase hex). */
  leaf_hex?: string;
}

/** A V5 bundle's issuer signature block. */
export interface SlhDsaBlock {
  /** Must be `slh-dsa-sha2-256s`. */
  suite: string;
  /** 64-char lowercase hex `BLAKE3(OLY:REDACTION:PQ:KEY:V1 || public key)`. */
  key_id_hex: string;
  /** Lowercase hex of the 29,792-byte SLH-DSA-SHA2-256s signature. */
  signature_hex: string;
}

/** A complete V4 or V5 redaction bundle. */
export interface RedactionBundle {
  /** `4` or `5`. Typed loosely so a dropped bundle of any version can be
   *  parsed and then refused by the verifier. */
  version?: number;
  /** 64-char lowercase hex of the committed variable-depth fold root. */
  original_root: string;
  /** Frozen segment-format tag. */
  format: string;
  segment_count: number;
  /** Canonical decimal recipient field element. */
  recipient_id: string;
  segments: RedactionSegment[];
  /** 64-char lowercase hex BLAKE3 nullifier (derived; recompute-and-check). */
  nullifier: string;
  /** V4 only: Ed25519 signature over the signing payload, hex. */
  signature_hex?: string;
  /** V5 only: the SLH-DSA issuer signature over the V5 payload. */
  slh_dsa?: SlhDsaBlock;
  /** Optional convenience hint — NOT authoritative; the signature is. */
  table_hash_hex?: string;
  /** Optional: hex of the redacted artifact the bundle binds (used when no
   *  artifact bytes are passed in to the verifier). */
  artifact_hex?: string;
}

export interface VerifyRedactionOptions {
  /** Defaults true; set false for the byte-dump fixture whose original_root is a
   *  fixed layout anchor (NOT a fold of the segments). */
  verifyFold?: boolean;
  /** Override the artifact bytes used for revealed-segment reconstruction (else
   *  `bundle.artifact_hex`). */
  artifactBytes?: Uint8Array;
}

/** A pinned V5 issuer key, as hex or raw bytes (64-byte SLH-DSA public key). */
export type PinnedPqKey = string | Uint8Array;

/**
 * Full V4 verification (ADR-0048 step 7): structure, canonical form, the BLAKE3
 * leaf and fold, the table and payload, the Ed25519 issuer signature and the
 * nullifier. Throws on the FIRST failed check.
 */
export function verifyV4(
  bundle: RedactionBundle,
  issuerPubkey: Uint8Array,
  format: string,
  opts: VerifyRedactionOptions = {},
): void {
  verifyBundleAs(4, bundle, issuerPubkey, [], format, opts);
}

/**
 * Full V5 verification (ADR-0048 step 5): V4's checks, then the SLH-DSA issuer
 * signature against `trustedKeys` (64-byte public keys the caller pins), then
 * the nullifier. A key carried in the bundle is never used. Throws on the FIRST
 * failed check.
 */
export function verifyV5(
  bundle: RedactionBundle,
  trustedKeys: PinnedPqKey[],
  format: string,
  opts: VerifyRedactionOptions = {},
): void {
  const pins = trustedKeys.map((k) => {
    if (typeof k === "string" && !/^[0-9a-fA-F]*$/.test(k.trim())) {
      throw new Error("pinned SLH-DSA public key is not hex");
    }
    const bytes = typeof k === "string" ? hexToBytes(k.trim()) : k;
    if (bytes.length !== PQ_PUBLIC_KEY_LEN || (typeof k === "string" && k.trim().length % 2)) {
      throw new Error("pinned SLH-DSA public key must be 64 bytes");
    }
    return bytes;
  });
  verifyBundleAs(5, bundle, null, pins, format, opts);
}

const isLowerHex = (s: unknown, len: number): s is string =>
  typeof s === "string" && s.length === len && /^[0-9a-f]*$/.test(s);

/** `BLAKE3(OLY:REDACTION:PQ:KEY:V1 || public key)`: a V5 issuer's key ID. */
export function redactionPqKeyId(publicKey: Uint8Array): Uint8Array {
  return blake3(concatBytes(ascii(REDACTION_PQ_KEY_DOMAIN), publicKey));
}

/** `BLAKE3(OLY:REDACTION:PQ:V1 || lp(key_id) || BLAKE3(payload))`: what a V5 issuer signs. */
export function redactionPqDigest(keyId: Uint8Array, payload: Uint8Array): Uint8Array {
  return blake3(concatBytes(ascii(REDACTION_PQ_DOMAIN), lp(keyId), blake3(payload)));
}

/** Check a V5 bundle's `slh_dsa` block and return the pinned key it names. */
function v5IssuerKey(sig: SlhDsaBlock, trustedKeys: Uint8Array[]): Uint8Array {
  if (sig.suite !== REDACTION_PQ_SUITE) throw new Error("unsupported slh_dsa suite");
  if (!isLowerHex(sig.key_id_hex, 64)) throw new Error("non-canonical slh_dsa key_id_hex");
  if (!isLowerHex(sig.signature_hex, 2 * PQ_SIGNATURE_LEN)) {
    throw new Error("non-canonical slh_dsa signature_hex");
  }
  const key = trustedKeys.find((pk) => bytesToHex(redactionPqKeyId(pk)) === sig.key_id_hex);
  if (!key) throw new Error("slh_dsa key_id not pinned");
  return key;
}

/** The retired V3 `blinding_decimal` field, if a row carries one (it is refused). */
function legacyBlinding(s: RedactionSegment): unknown {
  return (s as { blinding_decimal?: unknown }).blinding_decimal;
}

function verifyBundleAs(
  version: BundleVersion,
  bundle: RedactionBundle,
  issuerPubkey: Uint8Array | null,
  trustedPqKeys: Uint8Array[],
  format: string,
  opts: VerifyRedactionOptions,
): void {
  // Same order as the Rust verifier: the signature fields that do not need
  // the table are checked first.
  if (version === 5) {
    if (bundle.version !== 5) throw new Error("not a V5 bundle");
    if (bundle.signature_hex !== undefined && bundle.signature_hex !== "") {
      throw new Error("V5 bundle carries an Ed25519 signature_hex");
    }
    if (bundle.slh_dsa === undefined) throw new Error("V5 bundle missing slh_dsa");
  } else {
    if (bundle.version === 5) throw new Error("V5 bundle needs pinned SLH-DSA keys");
    if (bundle.slh_dsa !== undefined) throw new Error("V4 bundle carries slh_dsa");
  }
  // V5 rows, roots and leaves are V4's: raw BLAKE3 outputs.
  if (bundle.version !== version) {
    throw new Error(`bundle version mismatch: ${String(bundle.version)} != ${version}`);
  }
  const verifyFold = opts.verifyFold !== false;
  const segs = bundle.segments;
  const n = bundle.segment_count;

  // 1. Structural.
  const refused = REJECTED_FORMATS.get(format);
  if (refused) throw new Error(refused);
  if (!FORMAT_TAGS.has(format)) throw new Error("unknown format " + format);
  // The caller-supplied format also drives the signed payload + the displayed
  // metadata; a bundle whose own `format` disagrees must NOT verify (else the UI
  // would show a different format than what was signed).
  if (bundle.format !== format) {
    throw new Error(`bundle format mismatch: ${bundle.format} != ${format}`);
  }
  if (typeof n !== "number" || BigInt(n) < 2n || BigInt(n) > MAX_REDACTION_SEGMENTS) {
    throw new Error("N out of [2, 2^16]: " + n);
  }
  if (!Array.isArray(segs) || segs.length !== n) {
    throw new Error("segment_count != segments.len()");
  }
  if (!validHex32(bundle.original_root)) {
    throw new Error("non-canonical original_root");
  }
  if (!validRecipient(bundle.recipient_id)) {
    throw new Error("non-canonical recipient_id");
  }

  const ooxml = format === "ooxml-part";
  const denseWords = format === "xml-word" || format === "ooxml-word";
  const labelled = ooxml || format === "ooxml-word";
  let prev: number | null = null;
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i];
    if (!isU32(s.segment_id)) throw new Error("segment_id not a uint32 at " + i);
    if (prev !== null && s.segment_id <= prev) {
      throw new Error("ids not strictly ascending at " + i);
    }
    prev = s.segment_id;
    // Hard-reject non-canonical untyped JSON fields before they reach the
    // cryptographic serialization (u64be) or byte-slicing, so the JS verifier
    // cannot diverge from the Rust wire contract on precision/type coercion.
    if (typeof s.redacted !== "boolean") {
      throw new Error("redacted flag not a boolean at " + i);
    }
    if (!isSafeU64(s.artifact_offset) || !isSafeU64(s.artifact_length)) {
      throw new Error("artifact byte range not a safe uint64 at " + i);
    }
    if (s.label !== undefined && typeof s.label !== "string") {
      throw new Error("label not a string at " + i);
    }
    if (ooxml && (s.segment_id !== i || !s.label || s.label.length === 0)) {
      throw new Error("ooxml-part requires dense 0..N-1 ids + label at " + i);
    }
    if (denseWords && s.segment_id !== i) {
      throw new Error("word format requires dense 0..N-1 ids at " + i);
    }
    // optional-field correctness + canonical-form rejects
    if (s.redacted) {
      if (typeof s.leaf_hex !== "string") {
        throw new Error("redacted seg missing leaf_hex");
      }
      if (!validHex32(s.leaf_hex)) {
        throw new Error("non-canonical leaf_hex at seg " + s.segment_id);
      }
      if (legacyBlinding(s) !== undefined || s.blinding_hex !== undefined) {
        throw new Error("redacted seg carries blinding");
      }
    } else {
      if (typeof s.blinding_hex !== "string") {
        throw new Error("revealed seg missing blinding_hex");
      }
      if (!validHex32(s.blinding_hex)) {
        throw new Error("non-canonical blinding_hex at seg " + s.segment_id);
      }
      if (legacyBlinding(s) !== undefined) {
        throw new Error("V4 seg carries blinding_decimal");
      }
      if (s.leaf_hex !== undefined) {
        throw new Error("revealed seg carries leaf_hex");
      }
    }
  }

  // 2/3. Reconstruct + fold.
  if (verifyFold) {
    const artifact = opts.artifactBytes
      ? opts.artifactBytes
      : bundle.artifact_hex !== undefined
        ? hexToBytes(bundle.artifact_hex)
        : undefined;
    if (artifact === undefined) {
      throw new Error("no artifact bytes available for fold reconstruction");
    }
    const derived = new Map(
      artifactSpans(format, artifact, segs).map((span) => [span.segment_id, span]),
    );
    const leaves: Uint8Array[] = [];
    for (const s of segs) {
      const span = derived.get(s.segment_id);
      if (!span) throw new Error("bundle segment absent from artifact");
      if (
        s.artifact_offset !== span.artifact_offset ||
        s.artifact_length !== span.artifact_length
      ) {
        throw new Error("bundle offset/length != artifact-derived span");
      }
      if (labelled && (s.label ?? "") !== (span.label ?? "")) {
        throw new Error("bundle label != artifact-derived label");
      }
      const off = span.artifact_offset;
      const len = span.artifact_length;
      const slice = artifact.slice(off, off + len);
      if (s.redacted) {
        validateRedactedBytes(format, slice, s.label ?? "", span.kind);
        leaves.push(hexToBytes(s.leaf_hex as string));
      } else {
        const end = off + len;
        if (!Number.isSafeInteger(end) || end > artifact.length) {
          throw new Error("byte range outside artifact at seg " + s.segment_id);
        }
        const cb = revealedContentBytes(format, slice, s.label ?? "", span.kind, span.preimage);
        leaves.push(v4RevealedLeaf(s.segment_id, cb, hexToBytes(s.blinding_hex as string)));
      }
    }
    const rootHex = bytesToHex(v4FoldRoot(leaves));
    if (rootHex !== bundle.original_root) {
      throw new Error("fold != original_root");
    }
  }

  // 4. table_hash + payload + signature + nullifier. table_hash is re-derived
  //    SOLELY from `segments`; the `table_hash_hex` field is a convenience hint,
  //    NOT authoritative — the signature over the recomputed payload is. So
  //    flipping a flag changes the recomputed table_hash and breaks the signature.
  const th = tableHash(segs);
  const payload = signingPayload(bundle.original_root, format, n, bundle.recipient_id, th, version);
  if (version === 5) {
    const block = bundle.slh_dsa as SlhDsaBlock;
    const key = v5IssuerKey(block, trustedPqKeys);
    const keyId = hexToBytes(block.key_id_hex);
    const ok = slh_dsa_sha2_256s.verify(
      hexToBytes(block.signature_hex),
      redactionPqDigest(keyId, payload),
      key,
      { context: ascii(REDACTION_PQ_DOMAIN) },
    );
    if (!ok) throw new Error("SLH-DSA signature invalid");
  } else {
    if (typeof bundle.signature_hex !== "string" || issuerPubkey === null) {
      throw new Error("bundle missing Ed25519 signature_hex");
    }
    const sig = hexToBytes(bundle.signature_hex);
    if (!ed25519.verify(sig, payload, issuerPubkey)) {
      throw new Error("Ed25519 signature invalid");
    }
  }

  const rootRaw = hexToBytes(bundle.original_root);
  const nf = nullifier(rootRaw, th, bundle.recipient_id);
  if (bytesToHex(nf) !== bundle.nullifier) {
    throw new Error("nullifier mismatch");
  }
}

/**
 * Version-aware in-app verifier: runs the full V5 verification for a bundle
 * stating `"version": 5` (against `trustedPqKeys`, the pinned SLH-DSA issuer
 * keys) and the full V4 verification for one stating `4` (against the Ed25519
 * `issuerPubkeyHex`). Any other version, including a retired V3 bundle that
 * states none, is refused. Errors are returned as `{ ok: false, reason }`.
 */
export function verifyRedactionBundle(
  bundle: RedactionBundle,
  artifactBytes: Uint8Array,
  issuerPubkeyHex: string,
  format: string,
  trustedPqKeys: PinnedPqKey[] = [],
): { ok: boolean; reason?: string } {
  try {
    if (bundle.version === 5) {
      verifyV5(bundle, trustedPqKeys, format, { artifactBytes });
      return { ok: true };
    }
    if (bundle.version !== 4) {
      throw new Error("unsupported bundle version " + String(bundle.version));
    }
    verifyV4(bundle, hexToBytes(issuerPubkeyHex.trim()), format, { artifactBytes });
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) };
  }
}
