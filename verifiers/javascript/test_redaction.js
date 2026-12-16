/**
 * Cross-language conformance for the **ADR-0030 V3 signed-Merkle redaction
 * bundle** (Phase 3 offline recipient verifier).
 *
 * Loads the shared golden vectors generated from the canonical Rust reference
 * (`olympus-crypto examples/gen_redaction_vectors.rs`, the same
 * `olympus_crypto::redaction` encoders the producer uses) and reproduces the
 * full §3 verification byte-for-byte with an independent JavaScript
 * implementation:
 *
 *   - structural checks (N == len, 2 <= N <= 2^16, strictly-ascending-unique
 *     ids, ooxml-part dense 0..N-1 + label per entry),
 *   - per-format revealed-leaf reconstruction (slice + the §3 content_bytes rule
 *     per format),
 *   - the variable-depth fold (pad Fr(0) to 2^ceil(log2 N); domain_node(2,l,r))
 *     == original_root,
 *   - recompute table_hash + the signing payload, verify the Ed25519 issuer
 *     signature (@noble/curves), recompute + check the nullifier,
 *   - canonical-form REJECT rules (NO `% l` / `% r` reduction — hard reject any
 *     out-of-range leaf_hex / blinding_decimal / recipient_id).
 *
 * Poseidon comes from the local circom-compatible shim; Pedersen from
 * verifier.js (the existing cross-checked Baby Jubjub code). BLAKE3 from
 * @noble/hashes. Ed25519 from @noble/curves.
 *
 * V4 (ADR-0048 step 7) keeps the same bundle shape, segmenters and checks and
 * swaps the commitment for BLAKE3 (`redaction_v4.js`): a revealed row carries a
 * 64-hex `blinding_hex`, the fold pads with 32 zero bytes, and the table and
 * signed payload use the `:V4` domains. A row carrying the other version's
 * blinding field is refused.
 *
 * V5 (ADR-0048 step 5) keeps V4's commitment, table and nullifier, moves the
 * payload to the `:V5` domain and replaces the Ed25519 signature with an
 * `slh_dsa` block (suite, key ID, SLH-DSA-SHA2-256s signature). `verifyV5`
 * resolves the key ID against keys the caller pins; it mirrors the Rust
 * `verify_bundle_v5`, reject reasons included.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { blake3 } = require("@noble/hashes/blake3.js");
const { ed25519 } = require("@noble/curves/ed25519.js");
const { buildPoseidon } = require("./circom_compat.js");
const { pedersenCommit } = require("./verifier.js");
const v4 = require("./redaction_v4.js");
const { redactionPqKeyId, verifyRedactionV5 } = require("./slh_dsa.js");

const OBJ_DOMAIN = "OLY:REDACTION:OBJ:V1";
const BLIND_PREFIX = "OLY:REDACTION:BLIND:V1";
const BUNDLE_V3_PREFIX = "OLY:REDACTION_BUNDLE:V3";
const TABLE_V3_PREFIX = "OLY:REDACTION:TABLE:V3";
const NULLIFIER_V1_PREFIX = "OLY:REDACTION:NULLIFIER:V1";
const BUNDLE_V4_PREFIX = v4.DOMAINS.bundle;
const TABLE_V4_PREFIX = v4.DOMAINS.table;
const BUNDLE_V5_PREFIX = v4.BUNDLE_V5_DOMAIN;
const REDACTION_PQ_SUITE = "slh-dsa-sha2-256s";
const V5_VECTORS_PATH = path.join(
  __dirname,
  "..",
  "test_vectors",
  "redaction_v5_bundle_vectors.json",
);

// Baby Jubjub prime-order subgroup order `l` (blinding scalars live in [0, l)).
const BJJ_L = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
// BN254 scalar field modulus `r` (leaf/recipient field elements live in [0, r)).
const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const MAX_REDACTION_SEGMENTS = 1n << 16n;
// Formats this verifier will certify. `pdf-textrun` is deliberately absent —
// Formats this verifier will certify.
//
// pdf-textrun was admitted once RFC-0001 made its leaf set a PARTITION of the
// artifact. Before that it was refused, and no verifier-side check could have
// rescued it: a verifier cannot constrain bytes the commitment never covered,
// and that format committed words alone — every operator, coordinate,
// inter-word byte, and whole non-content object was covered by nothing.
//
// What changed, all producer-side: skeleton leaves (one per content object, over
// its whole body with the word spans and the /Length value elided, as
// length-prefixed runs), object leaves (one per non-content object), hex
// operands promoted to word sources (they were an uncommitted channel for
// re-showing "redacted" text), and real spans for redacted words carrying a
// destruction token — so the "were the bytes destroyed" check has something to
// inspect rather than the vacuous artifact[0..0] it used to get.
//
// Mirrors FORMATS in verifiers/rust/src/redaction.rs — keep the two in step.
const FORMAT_TAGS = new Set([
  "pdf-object",
  "pdf-xref-stream",
  "text-line",
  "ooxml-part",
  "pdf-textrun",
  "xml-word",
]);
// Recognised but refused, with the reason surfaced so a rejection is never
// mistaken for an unknown/typo'd tag. Empty: RFC-0001 promoted pdf-textrun and
// RFC-0002 step 2 promoted xml-word. Kept because this is how a future format
// gets refused BY NAME rather than falling through to "unknown format", which
// reads as a typo.
const REJECTED_FORMATS = new Map();
const REDACTED_XML_WORD_TOKEN = Buffer.from("REDACTED");
const REDACTION_TEXT_TOKEN = Buffer.from("[REDACTED]\n");
// pdf-xref-stream trim charset (ADR-0030 §3): SP, TAB, CR, LF, FF, NUL. Includes
// NUL (0x00) and FF (0x0c), which the JS regex \s class EXCLUDES — hardcode it.
const PDF_WS = new Set([0x20, 0x09, 0x0d, 0x0a, 0x0c, 0x00]);

const VECTORS_PATH = path.join(__dirname, "..", "test_vectors", "redaction_vectors.json");
const XML_VECTORS_PATH = path.join(__dirname, "..", "test_vectors", "xml_word_vectors.json");
const XML_V4_VECTORS_PATH = path.join(__dirname, "..", "test_vectors", "xml_word_v4_vectors.json");

// ── byte helpers ─────────────────────────────────────────────────────────────
function isU32(n) {
  return Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
}
function isSafeU64(n) {
  return Number.isSafeInteger(n) && n >= 0;
}
function u32be(n) {
  if (!isU32(n)) throw new RangeError(`u32be: not a uint32: ${n}`);
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}
function u64be(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}
function lp(buf) {
  return Buffer.concat([u32be(buf.length), Buffer.from(buf)]);
}
function bytesBEToBigInt(u8) {
  let x = 0n;
  for (const b of u8) x = (x << 8n) | BigInt(b);
  return x;
}
function toHex32(x) {
  return x.toString(16).padStart(64, "0");
}
function hexToBuf(h) {
  return Buffer.from(h, "hex");
}
function le16(buf, off) {
  return buf.readUInt16LE(off);
}
function le32(buf, off) {
  return buf.readUInt32LE(off);
}

// ── canonical-form validators (REJECT, do not reduce — ADR-0030 §2) ──────────
function isCanonicalDecimal(s) {
  if (typeof s !== "string" || s.length === 0) return false;
  if (!/^[0-9]+$/.test(s)) return false;
  if (s.length > 1 && s[0] === "0") return false; // no leading zero except "0"
  return true;
}
/** recipient_id: canonical decimal and < r. */
function validRecipient(s) {
  return isCanonicalDecimal(s) && BigInt(s) < BN254_R;
}
/** blinding_decimal: canonical decimal and in [0, l). */
function validBlinding(s) {
  return isCanonicalDecimal(s) && BigInt(s) < BJJ_L;
}
/** leaf_hex: exactly 64 lowercase-hex chars and < r. */
function validLeafHex(s) {
  if (typeof s !== "string" || s.length !== 64) return false;
  if (!/^[0-9a-f]{64}$/.test(s)) return false;
  return bytesBEToBigInt(hexToBuf(s)) < BN254_R;
}
/** original_root: exactly 64 lowercase-hex chars and < r. */
function validRootHex(s) {
  return validLeafHex(s);
}
/** V4 root, leaf and blinding: exactly 64 lowercase-hex chars, any value. */
function validHex32(s) {
  return typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
}

// ── crypto core (mirrors olympus_crypto::redaction) ──────────────────────────
function makeCrypto(poseidon, blindSecret, contentHash) {
  const obj = (x) => poseidon.F.toObject(x);

  // content = reduce_l( BLAKE3_XOF(OBJ_DOMAIN || lp(u32_be(segId)) || contentBytes)[..64] )
  function contentScalar(segId, contentBytes) {
    const input = Buffer.concat([
      Buffer.from(OBJ_DOMAIN, "ascii"),
      lp(u32be(segId)),
      Buffer.from(contentBytes),
    ]);
    return bytesBEToBigInt(blake3(input, { dkLen: 64 })) % BJJ_L;
  }
  // b = reduce_l( BLAKE3_XOF(BLIND_PREFIX || lp(blindSecret) || lp(contentHash) || lp(u32_be(segId)))[..64] )
  function deriveBlinding(segId) {
    const input = Buffer.concat([
      Buffer.from(BLIND_PREFIX, "ascii"),
      lp(blindSecret),
      lp(contentHash),
      lp(u32be(segId)),
    ]);
    return bytesBEToBigInt(blake3(input, { dkLen: 64 })) % BJJ_L;
  }
  // leaf = Poseidon(C.x, C.y), C = content*G + blinding*H (Pedersen on BJJ).
  function leafFrom(content, blinding) {
    const c = pedersenCommit(content, blinding);
    return obj(poseidon([c.x, c.y]));
  }
  // domain_node(2, l, r) = Poseidon(Poseidon(2, l), r).
  function domainNode(d, left, right) {
    const inner = obj(poseidon([BigInt(d), left]));
    return obj(poseidon([inner, right]));
  }
  // Variable-depth fold (ADR-0030 §1): pad Fr(0) to 2^ceil(log2 N), domain 2.
  function variableDepthFold(leaves) {
    const n = leaves.length;
    if (n < 2) throw new Error("N must be >= 2");
    let depth = 0;
    while (1 << depth < n) depth++;
    const width = 1 << depth;
    let level = leaves.slice();
    while (level.length < width) level.push(0n);
    for (let d = 0; d < depth; d++) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) next.push(domainNode(2, level[i], level[i + 1])); // NODE=2 (audit L-4 split)
      level = next;
    }
    return level[0];
  }
  return { contentScalar, deriveBlinding, leafFrom, domainNode, variableDepthFold };
}

// Per-format content_bytes for a revealed segment (ADR-0030 §3 table). Returns the
// bytes fed to content_scalar. ooxml-part binds lp(label) || payload.
function revealedContentBytes(format, slice, label, kind, preimage) {
  // A word's committed bytes ARE the artifact slice. A container's are not: for a
  // skeleton the commitment is over the length-prefixed runs recomputed from this
  // artifact by pdfTextRunSpans.
  if (format === "pdf-textrun") {
    if (kind === "word-literal" || kind === "word-hex") return Buffer.from(slice);
    if (kind === "container") return Buffer.from(preimage);
    throw new Error("pdf-textrun segment kind not derived");
  }
  if (format === "xml-word") {
    // A word's committed bytes ARE the artifact slice. The skeleton's are the
    // length-prefixed runs re-derived from this artifact by xmlWordSpans.
    if (kind === "container") return Buffer.from(preimage);
    return Buffer.from(slice);
  }
  if (format === "pdf-object" || format === "text-line") {
    // plain slice: full pdf object span / text line block (keeps trailing \n) /
    // the committed content IS the raw artifact slice.
    return Buffer.from(slice);
  }
  if (format === "ooxml-part") {
    // committed = lp(label) || payload  (payload = the raw Stored slice)
    return Buffer.concat([lp(Buffer.from(label, "utf8")), Buffer.from(slice)]);
  }
  if (format === "pdf-xref-stream") {
    // inner = slice[find("obj")+3 .. rfind("endobj")], trim with PDF_WS.
    const objIdx = slice.indexOf(Buffer.from("obj"));
    const endIdx = slice.lastIndexOf(Buffer.from("endobj"));
    if (objIdx < 0 || endIdx < 0 || endIdx < objIdx + 3) {
      throw new Error("pdf-xref-stream: obj/endobj framing not found");
    }
    let lo = objIdx + 3;
    let hi = endIdx; // exclusive
    while (lo < hi && PDF_WS.has(slice[lo])) lo++;
    while (hi > lo && PDF_WS.has(slice[hi - 1])) hi--;
    return Buffer.from(slice.slice(lo, hi));
  }
  throw new Error("unknown format " + format);
}

// ── artifact replay parsers ─────────────────────────────────────────────────
function assertTile(artifact, spans) {
  let pos = 0;
  for (const s of spans) {
    if (s.artifact_offset !== pos) throw new Error("artifact bytes not fully covered");
    pos = s.artifact_offset + s.artifact_length;
  }
  if (pos !== artifact.length) throw new Error("artifact bytes not fully covered");
}

function textSpans(artifact, segments) {
  if (artifact.length === 0) throw new Error("empty text artifact");
  // A redacted multi-line source block is re-emitted as one fixed token, so the
  // artifact line count cannot reproduce the original grouping. Replay the
  // signed geometry and require exact coverage; validateRedactedBytes below
  // checks every hidden range and revealed leaves bind every other byte.
  const spans = segments.map((segment) => ({
    segment_id: segment.segment_id,
    artifact_offset: segment.artifact_offset,
    artifact_length: segment.artifact_length,
  }));
  assertTile(artifact, spans);
  return spans;
}

function isAsciiPdfWhitespace(byte) {
  return byte === 0x20 || byte === 0x09 || byte === 0x0d || byte === 0x0a || byte === 0x0c;
}

function readPdfUint(buf, i) {
  while (i < buf.length && isAsciiPdfWhitespace(buf[i])) i++;
  const start = i;
  while (i < buf.length && buf[i] >= 0x30 && buf[i] <= 0x39) i++;
  if (i === start) return null;
  const value = Number(buf.slice(start, i).toString("ascii"));
  return Number.isSafeInteger(value) ? [value, i] : null;
}

function pdfObjectSpan(buf, offset, scanEnd, expectedId, expectedGeneration) {
  if (offset >= scanEnd || scanEnd > buf.length) return null;
  const region = buf.slice(offset, scanEnd);
  let read = readPdfUint(region, 0);
  if (!read || read[0] !== expectedId) return null;
  read = readPdfUint(region, read[1]);
  if (!read || read[0] !== expectedGeneration) return null;
  let kw = read[1];
  while (kw < region.length && isAsciiPdfWhitespace(region[kw])) kw++;
  if (
    !region.slice(kw, kw + 3).equals(Buffer.from("obj")) ||
    kw + 3 >= region.length ||
    !isAsciiPdfWhitespace(region[kw + 3])
  )
    return null;
  const firstEnd = region.indexOf(Buffer.from("endobj"));
  if (firstEnd < 0) return null;
  const stream = region.indexOf(Buffer.from("stream"));
  let rel = firstEnd;
  if (stream >= 0 && stream < firstEnd) {
    const afterStream = stream + "stream".length;
    const es = region.slice(afterStream).indexOf(Buffer.from("endstream"));
    if (es < 0) return null;
    const afterEndstream = afterStream + es + "endstream".length;
    const endAfter = region.slice(afterEndstream).indexOf(Buffer.from("endobj"));
    if (endAfter < 0) return null;
    rel = afterEndstream + endAfter;
  }
  return [offset, offset + rel + "endobj".length];
}

function pdfSpans(artifact, expectedN) {
  const sx = artifact.lastIndexOf(Buffer.from("startxref"));
  if (sx < 0) throw new Error("pdf startxref missing");
  const read = readPdfUint(artifact, sx + "startxref".length);
  if (!read) throw new Error("bad startxref");
  const xrefOff = read[0];
  if (
    xrefOff >= artifact.length ||
    !artifact.slice(xrefOff).subarray(0, 4).equals(Buffer.from("xref"))
  ) {
    throw new Error("pdf xref table missing");
  }
  let i = xrefOff + "xref".length;
  const entries = new Map();
  let parsedRows = 0;
  for (;;) {
    while (i < artifact.length && /\s/.test(String.fromCharCode(artifact[i]))) i++;
    if (artifact.slice(i).subarray(0, "trailer".length).equals(Buffer.from("trailer"))) break;
    let r = readPdfUint(artifact, i);
    if (!r) throw new Error("bad xref subsection");
    const startObj = r[0];
    i = r[1];
    r = readPdfUint(artifact, i);
    if (!r) throw new Error("bad xref subsection");
    const count = r[0];
    i = r[1];
    if (
      count > Number(MAX_REDACTION_SEGMENTS) + 1 ||
      startObj + Math.max(0, count - 1) > 0xffffffff ||
      parsedRows + count > Number(MAX_REDACTION_SEGMENTS) + 1
    ) {
      throw new Error("pdf xref entry cap exceeded");
    }
    parsedRows += count;
    for (let k = 0; k < count; k++) {
      r = readPdfUint(artifact, i);
      if (!r) throw new Error("bad xref entry");
      const off = r[0];
      i = r[1];
      r = readPdfUint(artifact, i);
      if (!r) throw new Error("bad xref entry");
      const generation = r[0];
      i = r[1];
      while (i < artifact.length && /\s/.test(String.fromCharCode(artifact[i]))) i++;
      const ty = artifact[i++];
      if (ty === 0x6e) {
        const id = startObj + k;
        if (generation > 0xffff || entries.has(id)) throw new Error("bad xref entry");
        entries.set(id, { off, generation });
      } else if (ty !== 0x66) {
        throw new Error("bad xref entry");
      }
    }
  }
  // `expectedN === null` means the caller is pdf-textrun, where objects and
  // segments are NOT one-to-one (words are sub-units of a content object), so
  // the count is checked by the caller against the assembled span list instead.
  if (expectedN !== null && entries.size !== expectedN) {
    throw new Error("artifact segment count mismatch");
  }
  const offsets = Array.from(entries.values(), (e) => e.off).sort((a, b) => a - b);
  if (new Set(offsets).size !== offsets.length) throw new Error("overlapping pdf object offsets");
  const scanEnds = new Map(
    offsets.map((off, index) => [off, index + 1 < offsets.length ? offsets[index + 1] : xrefOff]),
  );
  const eof = artifact.lastIndexOf(Buffer.from("%%EOF"));
  if (eof < 0) throw new Error("pdf EOF marker missing");
  const afterEof = eof + "%%EOF".length;
  for (const b of artifact.slice(eof + "%%EOF".length)) {
    if (!/\s/.test(String.fromCharCode(b))) throw new Error("hidden bytes after pdf EOF");
  }
  const spans = [];
  for (const [id, entry] of Array.from(entries.entries()).sort((a, b) => a[0] - b[0])) {
    const off = entry.off;
    const scanEnd = scanEnds.get(off);
    if (scanEnd === undefined) throw new Error("pdf object offset missing");
    const span = pdfObjectSpan(artifact, off, scanEnd, id, entry.generation);
    if (!span) throw new Error("malformed pdf object");
    spans.push({ segment_id: id, artifact_offset: span[0], artifact_length: span[1] - span[0] });
  }
  validateCanonicalPdfContainer(artifact, entries, spans, xrefOff, afterEof);
  return spans;
}

function validateCanonicalPdfContainer(artifact, entries, spans, xrefOff, afterEof) {
  const h17 = Buffer.from("%PDF-1.7\n");
  const h14 = Buffer.from("%PDF-1.4\n");
  const header = artifact.subarray(0, h17.length).equals(h17)
    ? h17
    : artifact.subarray(0, h14.length).equals(h14)
      ? h14
      : null;
  if (!header) {
    throw new Error("non-canonical pdf container");
  }

  const ordered = spans.slice().sort((a, b) => a.artifact_offset - b.artifact_offset);
  let pos = header.length;
  for (const span of ordered) {
    if (span.artifact_offset !== pos) throw new Error("non-canonical pdf container");
    pos = span.artifact_offset + span.artifact_length;
    if (pos >= xrefOff || artifact[pos] !== 0x0a) throw new Error("non-canonical pdf container");
    pos++;
  }
  if (pos !== xrefOff) throw new Error("non-canonical pdf container");

  const ids = Array.from(entries.keys()).sort((a, b) => a - b);
  const maxId = ids[ids.length - 1];
  const chunks = [Buffer.from("xref\n0 1\n0000000000 65535 f \n")];
  let idx = 0;
  while (idx < ids.length) {
    let end = idx;
    while (end + 1 < ids.length && ids[end + 1] === ids[end] + 1) end++;
    chunks.push(Buffer.from(`${ids[idx]} ${end - idx + 1}\n`));
    for (const id of ids.slice(idx, end + 1)) {
      const { off, generation } = entries.get(id);
      chunks.push(
        Buffer.from(`${String(off).padStart(10, "0")} ${String(generation).padStart(5, "0")} n \n`),
      );
    }
    idx = end + 1;
  }
  const expectedXref = Buffer.concat(chunks);
  if (!artifact.slice(xrefOff, xrefOff + expectedXref.length).equals(expectedXref)) {
    throw new Error("non-canonical pdf container");
  }
  let tail = xrefOff + expectedXref.length;
  const prefix = Buffer.from(`trailer\n<< /Size ${maxId + 1} /Root `);
  if (!artifact.slice(tail, tail + prefix.length).equals(prefix)) {
    throw new Error("non-canonical pdf container");
  }
  tail += prefix.length;
  let r = readPdfUint(artifact, tail);
  if (!r) throw new Error("bad pdf root");
  const rootId = r[0];
  r = readPdfUint(artifact, r[1]);
  if (!r) throw new Error("bad pdf root");
  const rootGeneration = r[0];
  const root = entries.get(rootId);
  if (!root || root.generation !== rootGeneration) {
    throw new Error("pdf root is not an active object");
  }
  const suffix = Buffer.from(` R >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  if (
    !artifact.slice(r[1], r[1] + suffix.length).equals(suffix) ||
    r[1] + suffix.length !== artifact.length ||
    afterEof + 1 !== artifact.length
  ) {
    throw new Error("non-canonical pdf container");
  }
}

function crc32(buf) {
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

function ooxmlSpans(artifact, expectedN) {
  const spans = [];
  const entries = [];
  const seen = new Set();
  let i = 0;
  while (i + 4 <= artifact.length) {
    const sig = artifact.slice(i, i + 4).toString("binary");
    if (sig === "PK\x01\x02" || sig === "PK\x05\x06") break;
    if (sig !== "PK\x03\x04") throw new Error("malformed zip local header");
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
    const dataStart = nameStart + nameLen + extraLen;
    const dataEnd = dataStart + comp;
    if (dataEnd > artifact.length) throw new Error("zip data outside artifact");
    const payload = artifact.slice(dataStart, dataEnd);
    if (crc !== crc32(payload)) throw new Error("non-canonical ooxml zip entry");
    const rawLabel = artifact.slice(nameStart, nameStart + nameLen);
    const label = rawLabel.toString("utf8");
    if (!Buffer.from(label, "utf8").equals(rawLabel)) {
      throw new Error("zip part name not utf8");
    }
    if (seen.has(label)) throw new Error("duplicate ooxml part");
    seen.add(label);
    if (spans.length >= expectedN || spans.length >= Number(MAX_REDACTION_SEGMENTS)) {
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
  if (spans.length !== expectedN) throw new Error("artifact segment count mismatch");
  const labels = spans.map((s) => s.label);
  assert.deepStrictEqual(
    labels,
    labels.slice().sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"))),
    "ooxml parts not deterministically ordered",
  );
  validateCanonicalOoxmlCentralDirectory(artifact, i, entries);
  return spans;
}

function validateCanonicalOoxmlCentralDirectory(artifact, centralStart, entries) {
  let i = centralStart;
  for (const entry of entries) {
    if (!artifact.slice(i, i + 4).equals(Buffer.from("PK\x01\x02", "binary"))) {
      throw new Error("non-canonical ooxml zip entry");
    }
    const madeBy = le16(artifact, i + 4);
    const madeBySystem = madeBy >>> 8;
    const madeByVersion = madeBy & 0xff;
    const externalAttrs = le32(artifact, i + 38);
    if (
      ![0, 3].includes(madeBySystem) ||
      madeByVersion < 10 ||
      madeByVersion > 63 ||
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
      ![0, 0x81a40000].includes(externalAttrs) ||
      le32(artifact, i + 42) !== entry.localHeaderOffset
    ) {
      throw new Error("non-canonical ooxml zip entry");
    }
    const nameLen = le16(artifact, i + 28);
    const nameStart = i + 46;
    const nameEnd = nameStart + nameLen;
    if (!artifact.slice(nameStart, nameEnd).equals(Buffer.from(entry.label, "utf8"))) {
      throw new Error("non-canonical ooxml zip entry");
    }
    i = nameEnd;
  }

  const centralSize = i - centralStart;
  if (!artifact.slice(i, i + 4).equals(Buffer.from("PK\x05\x06", "binary"))) {
    throw new Error("non-canonical ooxml zip entry");
  }
  if (
    le16(artifact, i + 4) !== 0 ||
    le16(artifact, i + 6) !== 0 ||
    le16(artifact, i + 8) !== entries.length ||
    le16(artifact, i + 10) !== entries.length ||
    le32(artifact, i + 12) !== centralSize ||
    le32(artifact, i + 16) !== centralStart ||
    le16(artifact, i + 20) !== 0
  ) {
    throw new Error("non-canonical ooxml zip entry");
  }
  if (i + 22 !== artifact.length) throw new Error("hidden bytes after ooxml EOCD");
}

// ── pdf-textrun: content-stream tokenizer + skeleton encoding ────────────────
//
// A byte-exact port of src-tauri/src/zk/segment/pdf_textrun.rs and of the Rust
// verifier's arm. Three implementations must agree on every byte; the vectors in
// redaction_textrun_vectors.json come from the real producer, so a divergence
// here fails loudly rather than certifying a bundle the producer never made.

const REDACTED_WORD_TOKEN = Buffer.from("REDACTED");

// PDF whitespace, including NUL and FF.
function trIsWs(b) {
  return b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a || b === 0x0c || b === 0x00;
}

function trScanLiteralString(b, open) {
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

const isDigit = (c) => c >= 0x30 && c <= 0x39;
const isAlpha = (c) => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const isAlnum = (c) => isAlpha(c) || isDigit(c);

// Show-string groups: [operand ranges, isTJArray]. A TJ array is one group so
// adjacent pieces can join into one word; a string outside the array is its own
// group. Must match the producer's show_string_groups.
function trShowStringGroups(b) {
  const groups = [];
  let pending = [];
  let arrayDepth = 0;
  let i = 0;
  while (i < b.length) {
    const c = b[i];
    if (trIsWs(c)) {
      i++;
    } else if (c === 0x28) {
      const end = trScanLiteralString(b, i);
      pending.push([i, end, false, arrayDepth > 0]);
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
        pending.push([open, i, true, arrayDepth > 0]);
      }
    } else if (c === 0x5b) {
      arrayDepth++;
      i++;
    } else if (c === 0x5d) {
      arrayDepth = Math.max(0, arrayDepth - 1);
      i++;
    } else if (c === 0x2f) {
      i++;
      while (
        i < b.length &&
        !trIsWs(b[i]) &&
        ![0x28, 0x3c, 0x5b, 0x5d, 0x2f, 0x7b, 0x7d, 0x25].includes(b[i])
      )
        i++;
    } else if ([0x7b, 0x7d, 0x29, 0x3e].includes(c)) {
      i++;
    } else if (c === 0x27 || c === 0x22) {
      for (const r of pending) groups.push([[[r[0], r[1], r[2]]], false]);
      pending = [];
      i++;
    } else if (isDigit(c) || c === 0x2b || c === 0x2d || c === 0x2e) {
      i++;
      while (i < b.length && (isDigit(b[i]) || [0x2b, 0x2d, 0x2e, 0x65, 0x45].includes(b[i]))) i++;
    } else if (isAlpha(c)) {
      const st = i;
      while (i < b.length && (isAlnum(b[i]) || b[i] === 0x2a)) i++;
      const op = b.slice(st, i).toString("latin1");
      if (op === "Tj" || op === "TJ") {
        const isTJ = op === "TJ";
        const arrayGroup = [];
        for (const r of pending) {
          if (isTJ && r[3]) arrayGroup.push([r[0], r[1], r[2]]);
          else groups.push([[[r[0], r[1], r[2]]], false]);
        }
        pending = [];
        if (arrayGroup.length > 0) groups.push([arrayGroup, true]);
      } else pending = [];
    } else {
      i++;
    }
  }
  return groups;
}

// True when two TJ pieces are separated only by string delimiters, kerning
// numbers and whitespace. Must match the producer.
function trJoinGapIsSafe(content, from, to) {
  if (from > to) return false;
  for (let i = from; i < to; i++) {
    const b = content[i];
    if (
      !trIsWs(b) &&
      b !== 0x29 &&
      b !== 0x28 &&
      !(b >= 0x30 && b <= 0x39) &&
      b !== 0x2b &&
      b !== 0x2d &&
      b !== 0x2e
    ) {
      return false;
    }
  }
  return true;
}

// [start, end, isHex] per word. A literal splits on whitespace; a hex operand is
// one word whole (RFC-0001 Q1). Adjacent TJ pieces with no space join into one
// range, exactly as the producer commits them.
function trWordRanges(content) {
  const words = [];
  for (const [strings, isTJ] of trShowStringGroups(content)) {
    let previousEndedAWord = false;
    let previousWordEnd = 0;
    let previousHex = false;
    for (const [s, e, isHex] of strings) {
      const cs = s + 1;
      const ce = Math.max(e - 1, cs);
      const pieces = [];
      if (cs < ce) {
        if (isHex) {
          pieces.push([cs, ce, true]);
        } else {
          let i = cs;
          while (i < ce) {
            if (trIsWs(content[i])) {
              i++;
              continue;
            }
            const ws = i;
            while (i < ce && !trIsWs(content[i])) i++;
            pieces.push([ws, i, false]);
          }
        }
      }
      const startsAtContentStart = pieces.length > 0 && pieces[0][0] === cs;
      pieces.forEach(([ws, we, pieceIsHex], index) => {
        const joins =
          isTJ &&
          index === 0 &&
          previousEndedAWord &&
          startsAtContentStart &&
          !previousHex &&
          !pieceIsHex &&
          trJoinGapIsSafe(content, previousWordEnd, cs);
        if (joins) {
          words[words.length - 1][1] = we;
        } else {
          words.push([ws, we, pieceIsHex]);
        }
      });
      previousEndedAWord = pieces.length > 0 && pieces[pieces.length - 1][1] === ce;
      previousWordEnd = pieces.length > 0 ? pieces[pieces.length - 1][1] : ce;
      previousHex = pieces.length > 0 ? pieces[pieces.length - 1][2] : isHex;
    }
  }
  return words;
}

// `/Length1` / `/Length2` are real font-descriptor keys sharing the prefix, so
// the key must be followed by whitespace or a delimiter.
function trLengthValueSpan(body) {
  const KEY = Buffer.from("/Length");
  let from = 0;
  let afterKey = -1;
  for (;;) {
    const hit = body.indexOf(KEY, from);
    if (hit < 0) return null;
    const after = hit + KEY.length;
    if (after >= body.length) return null;
    const c = body[after];
    if (trIsWs(c) || [0x2f, 0x5b, 0x5d, 0x3c, 0x3e, 0x28, 0x29].includes(c)) {
      afterKey = after;
      break;
    }
    from = after;
  }
  let i = afterKey;
  while (i < body.length && trIsWs(body[i])) i++;
  const start = i;
  while (i < body.length && isDigit(body[i])) i++;
  return i > start ? [start, i] : null;
}

// Length-prefixed runs between the elided spans. Throws on a malformed elision
// list rather than reading out of range — here the list is derived from
// attacker-supplied artifact bytes.
function trSkeletonPreimage(body, elided) {
  let prevEnd = 0;
  for (const [s, e] of elided) {
    if (s < prevEnd || e < s || e > body.length) {
      throw new Error("pdf-textrun skeleton elision spans invalid");
    }
    prevEnd = e;
  }
  const parts = [];
  const push = (run) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(run.length, 0);
    parts.push(len, run);
  };
  let cur = 0;
  for (const [s, e] of elided) {
    push(body.slice(cur, s));
    cur = e;
  }
  push(body.slice(cur));
  return Buffer.concat(parts);
}

// Strip `N G obj … endobj` framing to the trimmed logical body, as [lo, hi).
function trObjectBody(framed) {
  const o = framed.indexOf(Buffer.from("obj"));
  const e = framed.lastIndexOf(Buffer.from("endobj"));
  if (o < 0 || e < 0 || e < o + 3) throw new Error("pdf-textrun obj/endobj framing");
  let lo = o + 3;
  let hi = e;
  while (lo < hi && PDF_WS.has(framed[lo])) lo++;
  while (hi > lo && PDF_WS.has(framed[hi - 1])) hi--;
  return [lo, hi];
}

// Uncompressed stream payload as [start, end), or null.
//
// Returns null for ANY object carrying a /Filter. That is why this verifier
// needs no inflate: the producer re-emits every content object uncompressed, so
// a filtered object in the artifact is by definition not a content object. It is
// also what makes the content/non-content split agree with the producer's, which
// classified on the original (possibly Flate) bytes.
function trStreamPayload(body) {
  const s = body.indexOf(Buffer.from("stream"));
  if (s < 0) return null;
  if (body.slice(0, s).indexOf(Buffer.from("/Filter")) >= 0) return null;
  let ds = s + "stream".length;
  if (body[ds] === 0x0d) ds++;
  if (body[ds] === 0x0a) ds++;
  let e = body.lastIndexOf(Buffer.from("endstream"));
  if (e < 0) return null;
  if (e > ds && body[e - 1] === 0x0a) e--;
  if (e > ds && body[e - 1] === 0x0d) e--;
  return e >= ds ? [ds, e] : null;
}

// Re-derive every pdf-textrun span and kind from the artifact alone: words
// 0..W-1, then containers W..N-1. Never reads the bundle.
function pdfTextRunSpans(artifact) {
  const objects = pdfSpans(artifact, null);
  const words = [];
  const containers = [];

  for (const obj of objects) {
    const off = obj.artifact_offset;
    const end = off + obj.artifact_length;
    if (end > artifact.length) throw new Error("pdf-textrun object span outside artifact");
    const framed = artifact.slice(off, end);
    const [blo, bhi] = trObjectBody(framed);
    const body = framed.slice(blo, bhi);

    const payload = trStreamPayload(body);
    let w = null;
    if (payload) {
      const cand = trWordRanges(body.slice(payload[0], payload[1]));
      if (cand.length > 0) w = cand;
    }

    if (w) {
      const ps = payload[0];
      for (const [ws, we, isHex] of w) {
        words.push({
          segment_id: 0,
          artifact_offset: off + blo + ps + ws,
          artifact_length: we - ws,
          kind: isHex ? "word-hex" : "word-literal",
        });
      }
      const elided = [];
      const ls = trLengthValueSpan(body);
      if (ls) {
        // RECOMPUTE the declared /Length before eliding it. It is left out of
        // the skeleton because it is not invariant under redaction; elided AND
        // unchecked, a same-digit-count edit would keep every span, object
        // length, xref offset, and the fold valid, so the artifact's declared
        // stream length could disagree with its committed content.
        const declared = Number(body.slice(ls[0], ls[1]).toString("latin1"));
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
        preimage: Buffer.from(body),
      });
    }
  }

  const out = words.concat(containers);
  if (out.length > MAX_REDACTION_SEGMENTS) {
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
// xml_word_vectors.json come from the real producer, so a tokenizer divergence
// fails conformance instead of certifying a bundle the producer never made.

function isXmlWs(b) {
  return b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a;
}

/** Skip one markup construct at `b[i] === '<'`; -1 if it never closes. */
function xmlSkipMarkup(b, i) {
  const starts = (needle) => b.slice(i, i + needle.length).equals(needle);
  if (starts(Buffer.from("<!--"))) {
    const e = b.indexOf(Buffer.from("-->"), i + 4);
    return e < 0 ? -1 : e + 3;
  }
  if (starts(Buffer.from("<![CDATA["))) {
    const e = b.indexOf(Buffer.from("]]>"), i + 9);
    return e < 0 ? -1 : e + 3;
  }
  if (starts(Buffer.from("<?"))) {
    const e = b.indexOf(Buffer.from("?>"), i + 2);
    return e < 0 ? -1 : e + 2;
  }
  if (starts(Buffer.from("<!"))) {
    let j = i + 2;
    let inSubset = false;
    let quote = null;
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
  let quote = null;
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
function xmlWordRanges(b) {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return null;
  }
  let i = b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? 3 : 0;
  const words = [];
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

function xmlSkeletonPreimage(b, words) {
  const parts = [];
  let pos = 0;
  for (const [s, e] of words) {
    parts.push(lp(b.slice(pos, s)));
    pos = e;
  }
  parts.push(lp(b.slice(pos)));
  return Buffer.concat(parts);
}

/** Re-derive every xml-word span from the artifact alone: words 0..W-1, then
 *  the one skeleton W (whole-artifact span, preimage carried alongside). */
function xmlWordSpans(artifact) {
  const words = xmlWordRanges(artifact);
  if (!words) throw new Error("xml-word: not valid UTF-8 or unterminated markup");
  if (words.length === 0) throw new Error("xml-word: artifact has no words");
  const total = words.length + 1;
  if (BigInt(total) > MAX_REDACTION_SEGMENTS) {
    throw new Error("artifact segment count mismatch");
  }
  const spans = words.map(([s, e], i) => ({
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

function artifactSpans(format, artifact, segments) {
  const expectedN = segments.length;
  if (format === "text-line") return textSpans(artifact, segments);
  if (format === "pdf-object" || format === "pdf-xref-stream") return pdfSpans(artifact, expectedN);
  if (format === "ooxml-part") return ooxmlSpans(artifact, expectedN);
  if (format === "pdf-textrun") {
    const spans = pdfTextRunSpans(artifact);
    if (spans.length !== expectedN) throw new Error("artifact segment count mismatch");
    return spans;
  }
  if (format === "xml-word") {
    const spans = xmlWordSpans(artifact);
    if (spans.length !== expectedN) throw new Error("artifact segment count mismatch");
    return spans;
  }
  throw new Error("unknown format " + format);
}

function validateRedactedBytes(format, slice, label = "", kind) {
  if (format === "xml-word") {
    // The skeleton binds the whole document; hiding it would destroy the proof
    // that the markup is intact. The producer refuses to build this; do not
    // take that on trust.
    if (kind === "container") throw new Error("xml-word skeleton leaf marked redacted");
    if (!slice.equals(REDACTED_XML_WORD_TOKEN)) {
      throw new Error("redacted xml word bytes not destroyed");
    }
    return;
  }
  if (format === "pdf-textrun") {
    // Per-syntax destruction token: a hex operand cannot hold `REDACTED` (not
    // valid hex), so it becomes a same-length ASCII-`0` run instead.
    if (kind === "word-literal") {
      if (!slice.equals(REDACTED_WORD_TOKEN)) {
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
    if (!slice.equals(REDACTION_TEXT_TOKEN)) {
      throw new Error("redacted text bytes not destroyed");
    }
    return;
  }
  if (format === "pdf-object") {
    const objIdx = slice.indexOf(Buffer.from("obj"));
    const endIdx = slice.lastIndexOf(Buffer.from("endobj"));
    if (objIdx < 0 || endIdx < objIdx + 3) throw new Error("malformed pdf object");
    const inner = slice.slice(objIdx + 3, endIdx);
    let lo = 0;
    let hi = inner.length;
    while (lo < hi && PDF_WS.has(inner[lo])) lo++;
    while (hi > lo && PDF_WS.has(inner[hi - 1])) hi--;
    if (!inner.slice(lo, hi).equals(Buffer.from("null"))) {
      throw new Error("redacted pdf bytes not destroyed");
    }
    return;
  }
  if (format === "pdf-xref-stream") {
    if (Buffer.compare(revealedContentBytes(format, slice, ""), Buffer.from("null")) !== 0) {
      throw new Error("redacted pdf bytes not destroyed");
    }
    return;
  }
  if (format === "ooxml-part") {
    const lower = label.toLowerCase();
    if (lower.endsWith(".xml") || lower.endsWith(".rels")) {
      throw new Error("structural ooxml part was redacted");
    }
    if (slice.length !== 0) throw new Error("redacted ooxml bytes not destroyed");
    return;
  }
  throw new Error("unknown format " + format);
}

// table_hash = BLAKE3(TABLE_V3 || for each seg: u32(id) || u8(redacted) ||
//   u64(offset) || u64(length) || lp(label) || lp(redacted?leaf_hex:blinding_decimal))
// V4 uses TABLE_V4 and the revealed row's blinding_hex; V5 keeps V4's table.
function tableHash(segments, version = 3) {
  const blake3Table = version === 4 || version === 5;
  const parts = [Buffer.from(blake3Table ? TABLE_V4_PREFIX : TABLE_V3_PREFIX, "ascii")];
  for (const s of segments) {
    parts.push(u32be(s.segment_id));
    parts.push(Buffer.from([s.redacted ? 0x01 : 0x00]));
    parts.push(u64be(s.artifact_offset));
    parts.push(u64be(s.artifact_length));
    parts.push(lp(Buffer.from(s.label || "", "utf8")));
    const blinding = blake3Table ? s.blinding_hex : s.blinding_decimal;
    const valueText = s.redacted ? s.leaf_hex : blinding;
    parts.push(lp(Buffer.from(valueText, "ascii")));
  }
  return Buffer.from(blake3(Buffer.concat(parts)));
}

function signingPayload(rootHex, format, n, recipientDec, th, version = 3) {
  return Buffer.concat([
    Buffer.from(
      version === 5 ? BUNDLE_V5_PREFIX : version === 4 ? BUNDLE_V4_PREFIX : BUNDLE_V3_PREFIX,
      "ascii",
    ),
    lp(Buffer.from(rootHex, "ascii")),
    lp(Buffer.from(format, "ascii")),
    u32be(n),
    lp(Buffer.from(recipientDec, "ascii")),
    th, // un-length-prefixed terminal 32 bytes
  ]);
}

function nullifier(rootRaw32, th, recipientDec) {
  return Buffer.from(
    blake3(
      Buffer.concat([
        Buffer.from(NULLIFIER_V1_PREFIX, "ascii"),
        rootRaw32,
        th,
        lp(Buffer.from(recipientDec, "ascii")),
      ]),
    ),
  );
}

/**
 * Full V3 verification (ADR-0030 §3). Throws on the FIRST failed check with a
 * descriptive reason. `verifyFold` defaults true; the byte-dump fixture sets it
 * false (its original_root is a fixed layout anchor, not a fold of the segments).
 */
function verifyV3(bundle, crypto, issuerPubkey, format, opts = {}) {
  verifyBundle(bundle, crypto, issuerPubkey, format, { ...opts, version: 3 });
}

/** Full V4 verification (ADR-0048 step 7). It needs no Poseidon/Pedersen state. */
function verifyV4(bundle, issuerPubkey, format, opts = {}) {
  verifyBundle(bundle, null, issuerPubkey, format, { ...opts, version: 4 });
}

/**
 * Full V5 verification (ADR-0048 step 5): V4's checks, then the SLH-DSA issuer
 * signature against `trustedKeys` (64-byte public keys the caller pins), then
 * the nullifier. A key carried in the bundle is never used.
 */
function verifyV5(bundle, trustedKeys, format, opts = {}) {
  verifyBundle(bundle, null, null, format, { ...opts, version: 5, trustedKeys });
}

const isLowerHex = (s, len) => typeof s === "string" && s.length === len && /^[0-9a-f]*$/.test(s);

/** Check a V5 bundle's `slh_dsa` block and return the pinned key it names. */
function v5IssuerKey(sig, trustedKeys) {
  if (sig.suite !== REDACTION_PQ_SUITE) throw new Error("unsupported slh_dsa suite");
  if (!isLowerHex(sig.key_id_hex, 64)) throw new Error("non-canonical slh_dsa key_id_hex");
  if (!isLowerHex(sig.signature_hex, 2 * 29_792)) {
    throw new Error("non-canonical slh_dsa signature_hex");
  }
  const keyId = sig.key_id_hex;
  const key = trustedKeys.find((pk) => Buffer.from(redactionPqKeyId(pk)).toString("hex") === keyId);
  if (!key) throw new Error("slh_dsa key_id not pinned");
  return key;
}

function verifyBundle(bundle, crypto, issuerPubkey, format, opts) {
  const version = opts.version;
  if (version !== 3 && version !== 4 && version !== 5) throw new Error("unknown bundle version");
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
    if (bundle.slh_dsa !== undefined) throw new Error("V3/V4 bundle carries slh_dsa");
  }
  const isV4 = version === 4 || version === 5;
  const validRootOrLeaf = isV4 ? validHex32 : validLeafHex;
  const verifyFold = opts.verifyFold !== false;
  const artifactHex = bundle.artifact_hex;
  const segs = bundle.segments;
  const n = bundle.segment_count;

  // 1. Structural.
  const refused = REJECTED_FORMATS.get(format);
  if (refused) throw new Error(refused);
  if (!FORMAT_TAGS.has(format)) throw new Error("unknown format " + format);
  if (bundle.format !== format) {
    throw new Error(`bundle format mismatch: ${bundle.format} != ${format}`);
  }
  if (!Number.isSafeInteger(n) || n < 2 || BigInt(n) > MAX_REDACTION_SEGMENTS) {
    throw new Error("N out of [2, 2^16]: " + n);
  }
  if (!Array.isArray(segs) || segs.length !== n) {
    throw new Error("segment_count != segments.len()");
  }
  if (!validRootOrLeaf(bundle.original_root)) throw new Error("non-canonical original_root");
  if (!validRecipient(bundle.recipient_id)) throw new Error("non-canonical recipient_id");

  const ooxml = format === "ooxml-part";
  const denseWords = format === "xml-word";
  let prev = null;
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i];
    if (!isU32(s.segment_id)) throw new Error("segment_id not a uint32 at " + i);
    if (prev !== null && s.segment_id <= prev)
      throw new Error("ids not strictly ascending at " + i);
    prev = s.segment_id;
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
      throw new Error("xml-word requires dense 0..N-1 ids at " + i);
    }
    // optional-field correctness + canonical-form rejects
    if (s.redacted) {
      if (typeof s.leaf_hex !== "string") throw new Error("redacted seg missing leaf_hex");
      if (!validRootOrLeaf(s.leaf_hex))
        throw new Error("non-canonical leaf_hex at seg " + s.segment_id);
      if (s.blinding_decimal !== undefined || s.blinding_hex !== undefined)
        throw new Error("redacted seg carries blinding");
    } else if (isV4) {
      // Same check order as the Rust verifier.
      if (typeof s.blinding_hex !== "string") throw new Error("revealed seg missing blinding_hex");
      if (!validHex32(s.blinding_hex))
        throw new Error("non-canonical blinding_hex at seg " + s.segment_id);
      if (s.blinding_decimal !== undefined) throw new Error("V4 seg carries blinding_decimal");
      if (s.leaf_hex !== undefined) throw new Error("revealed seg carries leaf_hex");
    } else {
      if (typeof s.blinding_decimal !== "string")
        throw new Error("revealed seg missing blinding_decimal");
      if (!validBlinding(s.blinding_decimal))
        throw new Error("non-canonical blinding at seg " + s.segment_id);
      if (s.blinding_hex !== undefined) throw new Error("V3 seg carries blinding_hex");
      if (s.leaf_hex !== undefined) throw new Error("revealed seg carries leaf_hex");
    }
  }

  // 2/3. Reconstruct + fold.
  if (verifyFold) {
    const artifact = hexToBuf(artifactHex);
    const derived = new Map(
      artifactSpans(format, artifact, segs).map((span) => [span.segment_id, span]),
    );
    const leaves = [];
    for (const s of segs) {
      const span = derived.get(s.segment_id);
      if (!span) throw new Error("bundle segment absent from artifact");
      if (
        s.artifact_offset !== span.artifact_offset ||
        s.artifact_length !== span.artifact_length
      ) {
        throw new Error("bundle offset/length != artifact-derived span");
      }
      if (format === "ooxml-part" && (s.label || "") !== (span.label || "")) {
        throw new Error("bundle label != artifact-derived label");
      }
      const off = Number(span.artifact_offset);
      const len = Number(span.artifact_length);
      if (off + len > artifact.length)
        throw new Error("byte range outside artifact at seg " + s.segment_id);
      const slice = artifact.slice(off, off + len);
      if (s.redacted) {
        validateRedactedBytes(format, slice, s.label || "", span.kind);
        leaves.push(isV4 ? hexToBuf(s.leaf_hex) : bytesBEToBigInt(hexToBuf(s.leaf_hex)));
      } else if (isV4) {
        const cb = revealedContentBytes(format, slice, s.label || "", span.kind, span.preimage);
        leaves.push(v4.revealedLeaf(s.segment_id, cb, hexToBuf(s.blinding_hex)));
      } else {
        const cb = revealedContentBytes(format, slice, s.label || "", span.kind, span.preimage);
        const content = crypto.contentScalar(s.segment_id, cb);
        const blinding = BigInt(s.blinding_decimal);
        leaves.push(crypto.leafFrom(content, blinding));
      }
    }
    const rootHex = isV4
      ? Buffer.from(v4.foldRoot(leaves)).toString("hex")
      : toHex32(crypto.variableDepthFold(leaves));
    if (rootHex !== bundle.original_root) {
      throw new Error("fold != original_root");
    }
  }

  // 4. table_hash + payload + signature + nullifier. table_hash is re-derived
  //    SOLELY from `segments` (the reveal/redact mask comes from each signed
  //    `redacted` flag); the `table_hash_hex` field, when present, is a
  //    convenience hint, NOT authoritative — the signature over the recomputed
  //    payload is. (So flipping a flag changes the recomputed table_hash and
  //    breaks the signature, per RT-1.)
  const th = tableHash(segs, version);
  const payload = signingPayload(bundle.original_root, format, n, bundle.recipient_id, th, version);
  if (version === 5) {
    const key = v5IssuerKey(bundle.slh_dsa, opts.trustedKeys);
    const ok = verifyRedactionV5(
      key,
      payload,
      hexToBuf(bundle.slh_dsa.key_id_hex),
      hexToBuf(bundle.slh_dsa.signature_hex),
    );
    if (!ok) throw new Error("SLH-DSA signature invalid");
  } else {
    const sig = hexToBuf(bundle.signature_hex);
    // Strict RFC 8032 acceptance (`zip215: false`) to match the Rust side's
    // `verify_strict` — the @noble/curves default is cofactored/ZIP-215.
    if (!ed25519.verify(sig, payload, issuerPubkey, { zip215: false }))
      throw new Error("Ed25519 signature invalid");
  }

  const rootRaw = hexToBuf(bundle.original_root);
  const nf = nullifier(rootRaw, th, bundle.recipient_id);
  if (nf.toString("hex") !== bundle.nullifier) throw new Error("nullifier mismatch");
}

async function main() {
  const data = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
  assert.strictEqual(data.scheme, "redaction-signed-merkle-adr0030-v3", "scheme mismatch");
  assert.strictEqual(data.obj_domain, OBJ_DOMAIN, "obj_domain mismatch");
  assert.strictEqual(data.domain_tags.bundle, BUNDLE_V3_PREFIX, "bundle tag mismatch");
  assert.strictEqual(data.domain_tags.table, TABLE_V3_PREFIX, "table tag mismatch");
  assert.strictEqual(data.domain_tags.nullifier, NULLIFIER_V1_PREFIX, "nullifier tag mismatch");
  assert.strictEqual(data.domain_tags.blind, BLIND_PREFIX, "blind tag mismatch");
  assert.strictEqual(
    Number(data.max_redaction_segments),
    Number(MAX_REDACTION_SEGMENTS),
    "cap mismatch",
  );

  const poseidon = await buildPoseidon();
  const blindSecret = hexToBuf(data.blind_secret_hex);
  const contentHash = hexToBuf(data.content_hash_hex);
  const issuerPubkey = hexToBuf(data.issuer_ed25519_pubkey_hex);
  const crypto = makeCrypto(poseidon, blindSecret, contentHash);
  let checks = 0;

  for (const whitespace of [0x20, 0x09, 0x0d, 0x0a, 0x0c]) {
    assert.deepStrictEqual(readPdfUint(Buffer.from([whitespace, 0x31]), 0), [1, 2]);
  }
  assert.strictEqual(readPdfUint(Buffer.from([0xa0, 0x31]), 0), null);
  checks++;

  // 1. Per-format positive bundles — each must fully verify, and the recomputed
  //    table_hash must match the bundle's convenience field (parity pin).
  for (const fmt of ["pdf-object", "text-line", "pdf-xref-stream", "ooxml-part"]) {
    const b = data.format_bundles[fmt];
    assert.ok(b, `missing ${fmt} bundle`);
    verifyV3(b, crypto, issuerPubkey, fmt);
    assert.strictEqual(
      tableHash(b.segments).toString("hex"),
      b.table_hash_hex,
      `${fmt} table_hash parity`,
    );
    checks++;
  }

  // 1b. pdf-textrun is now ACCEPTED, against vectors generated by the REAL
  //     producer (src-tauri/examples/gen_textrun_vectors.rs). This is a genuine
  //     cross-implementation check: if this tokenizer, the skeleton encoding, or
  //     the container classification differ from the Rust producer by one byte,
  //     the fold will not reach original_root and this throws. It runs over
  //     the frozen V3 fixture and the producer's V4 one (ADR-0048 step 7).
  for (const tfile of ["redaction_textrun_vectors.json", "redaction_textrun_v4_vectors.json"]) {
    const td = JSON.parse(fs.readFileSync(path.join(__dirname, "../test_vectors", tfile), "utf8"));
    const tvk = hexToBuf(td.issuer_ed25519_pubkey_hex);
    // Its own crypto: this fixture has a different content_hash from
    // redaction_vectors.json. Verification does not consume it today (revealed
    // leaves use the published blinding_decimal), but reusing the wrong hash
    // would silently mislead a future deriveBlinding assertion.
    const tcrypto = makeCrypto(
      poseidon,
      hexToBuf(td.blind_secret_hex),
      hexToBuf(td.content_hash_hex),
    );
    const verifyText = (b) =>
      b.version === 4 ? verifyV4(b, tvk, "pdf-textrun") : verifyV3(b, tcrypto, tvk, "pdf-textrun");
    verifyText(td.bundle);
    verifyText(td.none_redacted_bundle);
    checks += 2;

    // Negative cases. Each flips one byte in the artifact and must reject.
    // `pattern` is required, not optional: asserting only that SOMETHING threw
    // would let an unrelated early reject (canonical-container, obj/endobj
    // framing, a hex-decode failure) satisfy a test whose whole point is that a
    // specific leaf caught the edit — the exact coverage RFC-0001 added.
    const tamper = (needle, why, pattern, offset = 0) => {
      const b = JSON.parse(JSON.stringify(td.bundle));
      const art = hexToBuf(b.artifact_hex);
      const at = art.indexOf(Buffer.from(needle)) + offset;
      assert.ok(at > offset - 1, `fixture must contain ${needle}`);
      art[at] ^= 0x01;
      b.artifact_hex = art.toString("hex");
      assert.throws(() => verifyText(b), pattern, why);
      checks++;
    };
    // The property RFC-0001 exists for: before it, neither of these was covered
    // by any leaf, so both edits were invisible to this verifier.
    tamper(
      "Td",
      "a tampered content-stream operator must break a skeleton leaf",
      /fold != original_root/,
    );
    tamper(
      "/MediaBox",
      "a tampered non-content object must break its object leaf",
      /fold != original_root/,
      2,
    );
    tamper("public", "a tampered revealed word must break its own leaf", /fold != original_root/);

    // Leftover plaintext in a redacted span, same length so every span still
    // lines up — the check that was vacuous when redacted spans were (0, 0).
    {
      const b = JSON.parse(JSON.stringify(td.bundle));
      const art = hexToBuf(b.artifact_hex);
      const at = art.indexOf(Buffer.from("REDACTED"));
      assert.ok(at >= 0, "fixture must contain the destruction token");
      Buffer.from("SECRETS!").copy(art, at);
      b.artifact_hex = art.toString("hex");
      assert.throws(
        () => verifyText(b),
        /redacted word bytes not destroyed/,
        "leftover plaintext in a redacted span must reject",
      );
      checks++;
    }

    // The /Length value is elided from the skeleton and must therefore be
    // recomputed. Same digit count, so every span, object length, xref offset,
    // and the fold stay valid — only the declared stream length is wrong.
    {
      const b = JSON.parse(JSON.stringify(td.bundle));
      const art = hexToBuf(b.artifact_hex);
      const at = art.indexOf(Buffer.from("/Length ")) + "/Length ".length;
      assert.ok(at > "/Length ".length - 1, "fixture must contain a canonical /Length");
      art[at] = art[at] === 0x39 ? 0x31 : art[at] + 1;
      b.artifact_hex = art.toString("hex");
      assert.throws(
        () => verifyText(b),
        /\/Length disagrees with payload/,
        "a mismatched /Length must reject",
      );
      checks++;
    }

    // A container leaf marked redacted must be refused rather than trusted.
    {
      const b = JSON.parse(JSON.stringify(td.bundle));
      const seg = b.segments.find((x) => x.segment_id === td.word_count);
      assert.ok(seg, "first container segment");
      seg.redacted = true;
      seg.leaf_hex = "00".repeat(32);
      delete seg.blinding_decimal;
      delete seg.blinding_hex;
      assert.throws(
        () => verifyText(b),
        /container leaf marked redacted/,
        "a redacted container leaf must be refused",
      );
      checks++;
    }
  }

  // 1c. xml-word is ACCEPTED, against signed bundles generated by the real
  //     producer (src-tauri/examples/gen_xml_word_vectors.rs). The tokenizer,
  //     span table and skeleton preimage must agree byte-for-byte or the fold
  //     will not reach original_root. It runs over the frozen V3 fixture and
  //     the producer's V4 one (ADR-0048 step 7).
  for (const xpath of [XML_VECTORS_PATH, XML_V4_VECTORS_PATH]) {
    const xd = JSON.parse(fs.readFileSync(xpath, "utf8"));
    assert.strictEqual(xd.format, "xml-word", "xml vector format tag");
    assert.strictEqual(xd.redacted_token_hex, REDACTED_XML_WORD_TOKEN.toString("hex"));
    const xvk = hexToBuf(xd.issuer_ed25519_pubkey_hex);
    const xcrypto = makeCrypto(poseidon, hexToBuf(xd.blind_secret_hex), Buffer.alloc(0));
    const verifyXml = (b) =>
      b.version === 4 ? verifyV4(b, xvk, "xml-word") : verifyV3(b, xcrypto, xvk, "xml-word");
    let bundles = 0;
    for (const c of xd.cases) {
      const doc = Buffer.from(c.doc, "utf8");
      const words = xmlWordRanges(doc);
      assert.ok(words, `${c.name}: tokenizer must parse the fixture`);
      assert.strictEqual(words.length, c.words.length, `${c.name}: word count`);
      words.forEach(([s, e], i) => {
        assert.strictEqual(s, c.words[i].start, `${c.name}: word ${i} start`);
        assert.strictEqual(e, c.words[i].end, `${c.name}: word ${i} end`);
      });
      if (c.skeleton_preimage_hex) {
        assert.strictEqual(
          xmlSkeletonPreimage(doc, words).toString("hex"),
          c.skeleton_preimage_hex,
          `${c.name}: skeleton preimage`,
        );
      }
      if (c.bundle) {
        verifyXml(c.bundle);
        bundles++;
      }
      checks++;
    }
    assert.ok(bundles >= 2, "xml vectors must carry signed bundles");

    // A tampered tag byte still parses, so only the skeleton leaf can catch it.
    {
      const b = JSON.parse(JSON.stringify(xd.cases.find((c) => c.bundle).bundle));
      const art = hexToBuf(b.artifact_hex);
      const at = art.indexOf(Buffer.from("<?xml"));
      assert.ok(at >= 0, "fixture must open with a declaration");
      art[at + 2] ^= 0x01;
      b.artifact_hex = art.toString("hex");
      assert.throws(
        () => verifyXml(b),
        /fold != original_root/,
        "a tampered declaration must break the skeleton leaf",
      );
      checks++;
    }

    // Leftover plaintext over the fixed token, same length so every span lines
    // up. The destruction check is what must catch it.
    {
      const b = JSON.parse(JSON.stringify(xd.cases.find((c) => c.bundle).bundle));
      const art = hexToBuf(b.artifact_hex);
      const red = b.segments.find((s) => s.redacted);
      assert.ok(red, "fixture redacts a word");
      Buffer.from("SECRET!!").copy(art, red.artifact_offset);
      b.artifact_hex = art.toString("hex");
      assert.throws(
        () => verifyXml(b),
        /redacted xml word bytes not destroyed/,
        "plaintext over the token must reject",
      );
      checks++;
    }

    assert.throws(
      () => verifyXml(xd.negatives.tampered_markup_bundle),
      /fold != original_root/,
      "tampered markup vector",
    );
    assert.throws(
      () => verifyXml(xd.negatives.skeleton_redacted_bundle),
      /xml-word skeleton leaf marked redacted/,
      "skeleton leaf marked redacted must be refused",
    );
    checks += 2;
  }

  // 2. Variable-depth fold roots: N=2, N=3 (Fr(0) padding), N=1024 + parity.
  for (const key of ["n2", "n3"]) {
    const fv = data.fold_vectors[key];
    const leaves = fv.leaves_hex.map((h) => bytesBEToBigInt(hexToBuf(h)));
    assert.strictEqual(leaves.length, fv.n, `${key} leaf count`);
    const root = crypto.variableDepthFold(leaves);
    assert.strictEqual(toHex32(root), fv.root_hex, `${key} fold root mismatch`);
    checks++;
  }
  {
    // N=1024: fold the 1024 provided leaf hexes (Poseidon-only — fast), assert
    // the root + the legacy fixed-1024 parity. To independently pin the leaf
    // construction we ALSO reconstruct + check a small sample of Pedersen leaves
    // (full 1024 in pure-bigint JS is prohibitively slow; the depth-10 fold over
    // the supplied leaves is the cross-language root check).
    const fv = data.fold_vectors.n1024;
    assert.strictEqual(fv.leaves_hex.length, 1024, "n1024 leaf count");
    const leaves = fv.leaves_hex.map((h) => bytesBEToBigInt(hexToBuf(h)));
    const root = crypto.variableDepthFold(leaves);
    assert.strictEqual(toHex32(root), fv.root_hex, "n1024 fold root mismatch");
    assert.strictEqual(fv.root_hex, fv.legacy_fixed_1024_root_hex, "n1024 legacy parity mismatch");
    assert.strictEqual(fv.parity, true, "n1024 parity flag");
    // Sample leaf reconstruction (indices 0 and 1023) pins the leaf_rule.
    for (const i of [0, 1023]) {
      const content = crypto.contentScalar(i, Buffer.from(`leaf-content-${i}`, "ascii"));
      const blinding = crypto.deriveBlinding(i);
      assert.strictEqual(
        toHex32(crypto.leafFrom(content, blinding)),
        fv.leaves_hex[i],
        `n1024 leaf[${i}] reconstruction`,
      );
    }
    checks++;
  }

  // 3. all-redacted + none-redacted bundles both verify.
  verifyV3(data.all_redacted_bundle, crypto, issuerPubkey, data.all_redacted_bundle.format);
  checks++;
  verifyV3(data.none_redacted_bundle, crypto, issuerPubkey, data.none_redacted_bundle.format);
  checks++;

  // 4. Byte-dump fixture: self-check the byte layout end-to-end. Its
  //    original_root is a fixed layout anchor (NOT a fold), so verifyFold=false.
  {
    const bd = data.byte_dump;
    const th = tableHash(bd.segments);
    assert.strictEqual(th.toString("hex"), bd.table_hash_hex, "byte_dump table_hash");
    const payload = signingPayload(
      bd.original_root,
      bd.format,
      bd.segment_count,
      bd.recipient_id,
      th,
    );
    assert.strictEqual(
      Buffer.from(payload).toString("hex"),
      bd.signing_payload_hex,
      "byte_dump payload",
    );
    assert.ok(
      // Strict RFC 8032 acceptance (`zip215: false`) to match Rust `verify_strict`.
      ed25519.verify(hexToBuf(bd.signature_hex), payload, issuerPubkey, { zip215: false }),
      "byte_dump signature",
    );
    const nf = nullifier(hexToBuf(bd.original_root), th, bd.recipient_id);
    assert.strictEqual(nf.toString("hex"), bd.nullifier, "byte_dump nullifier");
    checks++;
  }

  // 5. Negative vectors — each MUST be rejected for the stated reason.
  const neg = data.negatives;

  // N=0 / N=1: structural reject on the count.
  assert.throws(
    () => {
      const b = {
        format: "text-line",
        segment_count: 0,
        segments: [],
        original_root: "00".repeat(32),
        recipient_id: "1",
      };
      verifyV3(b, crypto, issuerPubkey, "text-line");
    },
    /N out of/,
    "N=0 must reject",
  );
  checks++;
  assert.throws(
    () => {
      const b = {
        format: "text-line",
        segment_count: 1,
        segments: neg.n1_rejected.segments,
        original_root: "00".repeat(32),
        recipient_id: "1",
      };
      verifyV3(b, crypto, issuerPubkey, "text-line");
    },
    /N out of/,
    "N=1 must reject",
  );
  checks++;

  // Over-cap: reject on the declared count BEFORE allocating leaves.
  assert.throws(
    () => {
      const b = {
        format: "text-line",
        segment_count: neg.over_cap_rejected.segment_count,
        segments: [],
        original_root: "00".repeat(32),
        recipient_id: "1",
      };
      verifyV3(b, crypto, issuerPubkey, "text-line");
    },
    /N out of/,
    "over-cap must reject",
  );
  checks++;

  // Flip-flag: signature must fail (table_hash changed under a stale signature).
  assert.throws(
    () => {
      verifyV3(neg.flip_flag_signature_fails.bundle, crypto, issuerPubkey, "text-line");
    },
    /signature invalid|bytes not destroyed/,
    "flip-flag must fail verification",
  );
  checks++;

  // The verifier rejects that bundle on the destroyed-bytes check before it
  // reaches the signature, so check the stale signature directly: it must not
  // verify over the payload recomputed from the flipped table (ADR-0030).
  {
    const ff = neg.flip_flag_signature_fails.bundle;
    const payload = signingPayload(
      ff.original_root,
      ff.format,
      ff.segment_count,
      ff.recipient_id,
      tableHash(ff.segments, 3),
      3,
    );
    assert.strictEqual(
      ed25519.verify(hexToBuf(ff.signature_hex), payload, issuerPubkey, { zip215: false }),
      false,
      "flip-flag: stale signature must not verify over the flipped table",
    );
    checks++;
  }

  // Tampered revealed bytes: fold must != original_root.
  assert.throws(
    () => {
      verifyV3(neg.tampered_revealed_bytes_fold_mismatch.bundle, crypto, issuerPubkey, "text-line");
    },
    /fold != original_root/,
    "tampered bytes must break the fold",
  );
  checks++;

  // Canonical-range: reject == r / == l; accept == r-1 / == l-1.
  const cr = neg.canonical_range;
  assert.throws(
    () => {
      verifyV3(cr.recipient_id_equals_r_rejected.bundle, crypto, issuerPubkey, "text-line");
    },
    /recipient_id/,
    "recipient == r must reject",
  );
  checks++;
  verifyV3(cr.recipient_id_equals_r_minus_1_accepted.bundle, crypto, issuerPubkey, "text-line");
  checks++;

  assert.throws(
    () => {
      verifyV3(cr.blinding_equals_l_rejected.bundle, crypto, issuerPubkey, "text-line");
    },
    /blinding/,
    "blinding == l must reject",
  );
  checks++;
  verifyV3(cr.blinding_equals_l_minus_1_accepted.bundle, crypto, issuerPubkey, "text-line");
  checks++;

  assert.throws(
    () => {
      verifyV3(cr.leaf_hex_equals_r_rejected.bundle, crypto, issuerPubkey, "text-line");
    },
    /leaf_hex/,
    "leaf_hex == r must reject",
  );
  checks++;
  verifyV3(cr.leaf_hex_equals_r_minus_1_accepted.bundle, crypto, issuerPubkey, "text-line");
  checks++;

  // Defensive: the canonical-form rejects must NOT silently mod-reduce. Assert r
  // and l themselves fail their validators directly.
  assert.ok(!validRecipient(BN254_R.toString()), "r must not pass recipient validator");
  assert.ok(validRecipient((BN254_R - 1n).toString()), "r-1 must pass recipient validator");
  assert.ok(!validBlinding(BJJ_L.toString()), "l must not pass blinding validator");
  assert.ok(validBlinding((BJJ_L - 1n).toString()), "l-1 must pass blinding validator");
  assert.ok(!validLeafHex(toHex32(BN254_R)), "r must not pass leaf_hex validator");
  assert.ok(validLeafHex(toHex32(BN254_R - 1n)), "r-1 must pass leaf_hex validator");
  checks++;

  // 6. Adversarial artifact/table replay checks. These pin the hardened verifier
  //    rule: offsets and labels are replayed from the artifact, never trusted.
  {
    const base = JSON.parse(JSON.stringify(data.format_bundles["text-line"]));
    const reject = (mutate, pattern, label) => {
      const b = JSON.parse(JSON.stringify(base));
      mutate(b);
      assert.throws(() => verifyV3(b, crypto, issuerPubkey, b.format), pattern, label);
      checks++;
    };
    reject((b) => b.segments.reverse(), /ids|signature|segment/, "swapped segments reject");
    reject(
      (b) => {
        b.segments[1].segment_id = 0;
      },
      /ids/,
      "duplicate ids reject",
    );
    reject(
      (b) => {
        b.segments[0].artifact_offset += 1;
      },
      /artifact-derived span|fully covered/,
      "offset manipulation reject",
    );
    reject(
      (b) => {
        b.segments[0].artifact_length -= 1;
      },
      /artifact-derived span|fully covered/,
      "length manipulation reject",
    );
    reject(
      (b) => {
        b.segments[1].artifact_offset = 0;
      },
      /artifact-derived span|fully covered/,
      "overlap manipulation reject",
    );
    reject(
      (b) => {
        b.artifact_hex += Buffer.from("hidden\n").toString("hex");
      },
      /segment count|covered|span|fold/,
      "hidden bytes reject",
    );
    reject(
      (b) => {
        b.format = "pdf-object";
      },
      /pdf|signature|unknown/,
      "parser substitution reject",
    );
    reject(
      (b) => {
        b.recipient_id = "42";
      },
      /signature|recipient/,
      "signature replay reject",
    );
    reject(
      (b) => {
        b.segments.pop();
        b.segment_count -= 1;
      },
      /N out|segment_count|signature/,
      "bundle truncation reject",
    );
  }

  {
    const pdf = JSON.parse(JSON.stringify(data.format_bundles["pdf-object"]));
    pdf.artifact_hex += Buffer.from("hidden-after-eof").toString("hex");
    assert.throws(
      () => verifyV3(pdf, crypto, issuerPubkey, pdf.format),
      /hidden bytes after pdf EOF/,
    );
    checks++;

    const pdfTrailer = JSON.parse(JSON.stringify(data.format_bundles["pdf-object"]));
    const pdfArtifact = Buffer.from(pdfTrailer.artifact_hex, "hex");
    const root = pdfArtifact.indexOf(Buffer.from("/Root 1 0 R"));
    assert.notStrictEqual(root, -1, "pdf trailer root present");
    pdfArtifact[root + "/Root ".length] ^= 0x01;
    pdfTrailer.artifact_hex = pdfArtifact.toString("hex");
    assert.throws(
      () => verifyV3(pdfTrailer, crypto, issuerPubkey, pdfTrailer.format),
      /non-canonical pdf container|pdf root/,
    );
    checks++;

    const ooxml = JSON.parse(JSON.stringify(data.format_bundles["ooxml-part"]));
    ooxml.segments[0].label = "word/document.xml";
    assert.throws(() => verifyV3(ooxml, crypto, issuerPubkey, ooxml.format), /label|signature/);
    checks++;

    const ooxmlCentral = JSON.parse(JSON.stringify(data.format_bundles["ooxml-part"]));
    const ooxmlArtifact = Buffer.from(ooxmlCentral.artifact_hex, "hex");
    const central = ooxmlArtifact.indexOf(Buffer.from("PK\x01\x02", "binary"));
    assert.notStrictEqual(central, -1, "ooxml central directory present");
    ooxmlArtifact[central + 16] ^= 0x01;
    ooxmlCentral.artifact_hex = ooxmlArtifact.toString("hex");
    assert.throws(
      () => verifyV3(ooxmlCentral, crypto, issuerPubkey, ooxmlCentral.format),
      /non-canonical ooxml zip entry/,
    );
    checks++;

    const ooxmlHidden = JSON.parse(JSON.stringify(data.format_bundles["ooxml-part"]));
    ooxmlHidden.artifact_hex += Buffer.from("hidden-after-eocd").toString("hex");
    assert.throws(
      () => verifyV3(ooxmlHidden, crypto, issuerPubkey, ooxmlHidden.format),
      /hidden bytes after ooxml EOCD/,
    );
    checks++;
  }

  // V4 (ADR-0048 step 7): the BLAKE3 commitment through the same checks.
  {
    // 1. The shared V4 bundles: this file's table and payload encoders, with
    //    the V4 domains, reproduce the producer's bytes.
    const v4d = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, "..", "test_vectors", "redaction_v4_vectors.json"),
        "utf8",
      ),
    );
    assert.strictEqual(v4d.domains.table, TABLE_V4_PREFIX, "V4 table tag mismatch");
    assert.strictEqual(v4d.domains.bundle, BUNDLE_V4_PREFIX, "V4 bundle tag mismatch");
    for (const vb of v4d.bundles) {
      const segs = vb.segments.map((r) => ({
        segment_id: r.segment_id,
        redacted: r.redacted,
        artifact_offset: r.artifact_offset,
        artifact_length: r.artifact_length,
        label: r.label,
        ...(r.redacted ? { leaf_hex: r.leaf } : { blinding_hex: r.blinding }),
      }));
      const th = tableHash(segs, 4);
      assert.strictEqual(th.toString("hex"), vb.table_hash, `${vb.note}: V4 table_hash`);
      const payload = signingPayload(
        vb.original_root,
        vb.format,
        segs.length,
        vb.recipient_id,
        th,
        4,
      );
      assert.strictEqual(payload.toString("hex"), vb.signing_message_hex, `${vb.note}: payload`);
      assert.strictEqual(
        nullifier(hexToBuf(vb.original_root), th, vb.recipient_id).toString("hex"),
        vb.nullifier,
        `${vb.note}: nullifier`,
      );
      checks++;
    }

    // 2. Re-commit a real artifact of every format under V4, sign it with a
    //    test key, and verify end to end. The byte-span formats come from the
    //    shared V3 vectors; the word formats from their producer-generated files.
    const sk = new Uint8Array(32).fill(0x24);
    const vk = ed25519.getPublicKey(sk);
    const td = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, "../test_vectors/redaction_textrun_vectors.json"),
        "utf8",
      ),
    );
    const xd = JSON.parse(fs.readFileSync(XML_VECTORS_PATH, "utf8"));
    const toV4 = (v3) => {
      const b = JSON.parse(JSON.stringify(v3));
      const artifact = hexToBuf(b.artifact_hex);
      const spans = new Map(
        artifactSpans(b.format, artifact, b.segments).map((sp) => [sp.segment_id, sp]),
      );
      const leaves = [];
      for (const seg of b.segments) {
        const sp = spans.get(seg.segment_id);
        if (seg.redacted) {
          const leafBytes = Buffer.from(blake3(u32be(seg.segment_id)));
          seg.leaf_hex = leafBytes.toString("hex");
          leaves.push(leafBytes);
        } else {
          const off = Number(sp.artifact_offset);
          const slice = artifact.slice(off, off + Number(sp.artifact_length));
          const cb = revealedContentBytes(b.format, slice, seg.label || "", sp.kind, sp.preimage);
          const blinding = Buffer.from(
            blake3(Buffer.concat([u32be(seg.segment_id), Buffer.from([7, 7, 7, 7])])),
          );
          delete seg.blinding_decimal;
          seg.blinding_hex = blinding.toString("hex");
          leaves.push(v4.revealedLeaf(seg.segment_id, cb, blinding));
        }
      }
      b.original_root = Buffer.from(v4.foldRoot(leaves)).toString("hex");
      const th = tableHash(b.segments, 4);
      const payload = signingPayload(
        b.original_root,
        b.format,
        b.segment_count,
        b.recipient_id,
        th,
        4,
      );
      b.signature_hex = Buffer.from(ed25519.sign(payload, sk)).toString("hex");
      b.nullifier = nullifier(hexToBuf(b.original_root), th, b.recipient_id).toString("hex");
      delete b.table_hash_hex;
      return b;
    };
    const v4Bundles = ["pdf-object", "pdf-xref-stream", "ooxml-part", "text-line"]
      .map((f) => data.format_bundles[f])
      .concat([td.bundle, xd.cases[0].bundle])
      .map(toV4);
    for (const b of v4Bundles) {
      verifyV4(b, vk, b.format);
      checks++;
    }

    // 3. Tampering and mixed versions are refused.
    const base = v4Bundles.find((b) => b.format === "text-line");
    const revealed = base.segments.findIndex((seg) => !seg.redacted);
    const hidden = base.segments.findIndex((seg) => seg.redacted);
    assert.ok(revealed >= 0 && hidden >= 0, "text-line V4 bundle has both kinds of row");
    const mutate = (fn) => {
      const b = JSON.parse(JSON.stringify(base));
      fn(b);
      return b;
    };
    const mustReject = (b, pattern, why, verify = (x) => verifyV4(x, vk, x.format)) => {
      assert.throws(() => verify(b), pattern, why);
      checks++;
    };
    mustReject(
      mutate((b) => (b.segments[revealed].blinding_hex = "00".repeat(32))),
      /fold != original_root/,
      "wrong blinding",
    );
    mustReject(
      mutate((b) => (b.segments[hidden].leaf_hex = "01".repeat(32))),
      /fold != original_root/,
      "wrong hidden leaf",
    );
    mustReject(
      mutate((b) => (b.segments[revealed].blinding_decimal = "1")),
      /V4 seg carries blinding_decimal/,
      "decimal blinding on a V4 row",
    );
    mustReject(
      mutate((b) => (b.segments[revealed].blinding_hex = "A".repeat(64))),
      /non-canonical blinding_hex/,
      "uppercase blinding",
    );
    mustReject(
      mutate((b) => delete b.segments[revealed].blinding_hex),
      /revealed seg missing blinding_hex/,
      "missing blinding",
    );
    mustReject(
      mutate((b) => (b.segments[hidden].blinding_hex = "00".repeat(32))),
      /redacted seg carries blinding/,
      "blinding on a hidden row",
    );
    mustReject(base, /revealed seg missing blinding_decimal/, "V4 bundle read as V3", (x) =>
      verifyV3(x, crypto, vk, x.format),
    );
    mustReject(
      mutate((b) => {
        // V4 table hash (the rows carry blinding_hex), signed under the V3
        // payload domain: only the domain is wrong.
        const th = tableHash(b.segments, 4);
        const payload = signingPayload(
          b.original_root,
          b.format,
          b.segment_count,
          b.recipient_id,
          th,
          3,
        );
        b.signature_hex = Buffer.from(ed25519.sign(payload, sk)).toString("hex");
      }),
      /Ed25519 signature invalid/,
      "V3-domain signature",
    );
    const v3 = JSON.parse(JSON.stringify(data.format_bundles["text-line"]));
    v3.segments.find((seg) => !seg.redacted).blinding_hex = "00".repeat(32);
    mustReject(v3, /V3 seg carries blinding_hex/, "hex blinding on a V3 row", (x) =>
      verifyV3(x, crypto, issuerPubkey, x.format),
    );
  }

  // V5 (ADR-0048 step 5): the producer's V4 bundles re-signed under the V5
  // payload domain with an SLH-DSA issuer key.
  {
    const v5d = JSON.parse(fs.readFileSync(V5_VECTORS_PATH, "utf8"));
    assert.strictEqual(v5d.suite, REDACTION_PQ_SUITE, "V5 suite mismatch");
    const pin = new Uint8Array(hexToBuf(v5d.issuer_public_key_hex));
    assert.strictEqual(
      Buffer.from(redactionPqKeyId(pin)).toString("hex"),
      v5d.issuer_key_id_hex,
      "V5 key ID mismatch",
    );
    assert.deepStrictEqual(
      v5d.cases.map((c) => c.name),
      ["pdf-textrun", "xml-word", "text-line", "pdf-object", "pdf-xref-stream", "ooxml-part"],
      "V5 cases cover every producer format",
    );
    for (const c of v5d.cases) {
      const b = c.bundle;
      verifyV5(b, [pin], b.format);
      const th = tableHash(b.segments, 5);
      assert.strictEqual(th.toString("hex"), c.table_hash_hex, `${c.name}: V5 table_hash`);
      assert.ok(th.equals(tableHash(b.segments, 4)), `${c.name}: V5 keeps V4's table`);
      const payload = signingPayload(
        b.original_root,
        b.format,
        b.segment_count,
        b.recipient_id,
        th,
        5,
      );
      assert.strictEqual(payload.toString("hex"), c.payload_hex, `${c.name}: V5 payload`);
      checks += 3;
    }

    const base = v5d.cases[1].bundle;
    const mutate = (fn) => {
      const b = JSON.parse(JSON.stringify(base));
      fn(b);
      return b;
    };
    const mustReject = (b, pattern, why, verify = (x) => verifyV5(x, [pin], x.format)) => {
      assert.throws(() => verify(b), pattern, why);
      checks++;
    };
    mustReject(base, /slh_dsa key_id not pinned/, "no pins", (x) => verifyV5(x, [], x.format));
    const other = new Uint8Array(pin);
    other[63] ^= 1;
    mustReject(base, /slh_dsa key_id not pinned/, "another key", (x) =>
      verifyV5(x, [other], x.format),
    );
    mustReject(base, /V5 bundle needs pinned SLH-DSA keys/, "V5 through the V4 entry", (x) =>
      verifyV4(x, pin, x.format),
    );
    mustReject(
      mutate((b) => (b.version = 4)),
      /not a V5 bundle/,
      "V4 through the V5 entry",
    );
    mustReject(
      mutate((b) => delete b.slh_dsa),
      /V5 bundle missing slh_dsa/,
      "no signature block",
    );
    mustReject(
      mutate((b) => (b.signature_hex = "00".repeat(64))),
      /V5 bundle carries an Ed25519 signature_hex/,
      "Ed25519 signature on a V5 bundle",
    );
    mustReject(
      mutate((b) => (b.slh_dsa.suite = "ed25519")),
      /unsupported slh_dsa suite/,
      "other suite",
    );
    mustReject(
      mutate((b) => (b.slh_dsa.key_id_hex = b.slh_dsa.key_id_hex.toUpperCase())),
      /non-canonical slh_dsa key_id_hex/,
      "uppercase key ID",
    );
    mustReject(
      mutate((b) => (b.slh_dsa.signature_hex = b.slh_dsa.signature_hex.slice(0, 128))),
      /non-canonical slh_dsa signature_hex/,
      "short signature",
    );
    mustReject(
      mutate((b) => (b.nullifier = "0".repeat(64))),
      /nullifier mismatch/,
      "tampered nullifier",
    );
    // A flipped partition flag changes the table hash; the fold catches it
    // first, so check the signature alone with the fold off.
    mustReject(
      mutate((b) => {
        const s = b.segments.find((seg) => !seg.redacted);
        s.redacted = true;
        s.leaf_hex = s.blinding_hex;
        delete s.blinding_hex;
      }),
      /SLH-DSA signature invalid/,
      "flipped partition flag",
      (x) => verifyV5(x, [pin], x.format, { verifyFold: false }),
    );
  }

  console.log(
    `PASS test_redaction.js — ${checks} checks (ADR-0030 V3 and ADR-0048 V4/V5 signed-Merkle redaction)`,
  );
}

main().catch((e) => {
  console.error("FAIL test_redaction.js:", e.message);
  process.exit(1);
});
