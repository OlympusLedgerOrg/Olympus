/**
 * Cross-language conformance for the **ADR-0048 V4 redaction bundle** (the
 * in-app offline recipient verifier). V5 has its own suite in
 * `redactionBindingV5.conformance.test.ts`.
 *
 * Mirrors the authoritative JS reference `verifiers/javascript/test_redaction.js`
 * in Vitest, driving the SAME shared vectors, which the canonical Rust producer
 * emits: `redaction_formats_v4_vectors.json` (text-line, pdf-object,
 * pdf-xref-stream, ooxml-part), `redaction_textrun_v4_vectors.json`,
 * `xml_word_v4_vectors.json` and the encoder vectors in
 * `redaction_v4_vectors.json`. If ANY side changes (a domain tag, the leaf or
 * fold rule, the table or payload byte layout, a segmenter), the vectors diverge
 * and these assertions fail — that's the point. Drift between desktop, web, and
 * reference auditors would silently invalidate every redaction audit.
 */
import { describe, it, expect } from "vitest";
// Vite `?raw` import — works in vitest and satisfies `tsc -b` via the
// `vite/client` ambient module types (no node types in tsconfig.app.json).
import formatsVectorsRaw from "../../../../verifiers/test_vectors/redaction_formats_v4_vectors.json?raw";
import textrunVectorsRaw from "../../../../verifiers/test_vectors/redaction_textrun_v4_vectors.json?raw";
import ooxmlWordVectorsRaw from "../../../../verifiers/test_vectors/ooxml_word_v4_vectors.json?raw";
import xmlWordVectorsRaw from "../../../../verifiers/test_vectors/xml_word_v4_vectors.json?raw";
import v4VectorsRaw from "../../../../verifiers/test_vectors/redaction_v4_vectors.json?raw";

import {
  BN254_R,
  MAX_REDACTION_SEGMENTS,
  DOMAIN_TAGS_V4,
  verifyRedactionBundle,
  verifyV4,
  v4RevealedLeaf,
  v4FoldRoot,
  tableHash,
  signingPayload,
  nullifier,
  validRecipient,
  validHex32,
  isCanonicalDecimal,
  isSafeU64,
  u32be,
  u64be,
  revealedContentBytes,
  bytesToHex,
  hexToBytes,
  type RedactionBundle,
  type RedactionSegment,
} from "./redactionBinding";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";

interface FormatsVectors {
  version: number;
  issuer_ed25519_pubkey_hex: string;
  cases: Array<{ name: string; bundle: RedactionBundle }>;
}
interface TextrunVectors {
  version: number;
  issuer_ed25519_pubkey_hex: string;
  bundle: RedactionBundle;
  none_redacted_bundle: RedactionBundle;
  word_count: number;
}
interface XmlWordVectors {
  format: string;
  redacted_token_hex: string;
  issuer_ed25519_pubkey_hex: string;
  cases: Array<{ name: string; bundle?: RedactionBundle | null }>;
  negatives: {
    tampered_markup_bundle: RedactionBundle;
    skeleton_redacted_bundle: RedactionBundle;
  };
}
interface V4SharedBundle {
  note: string;
  format: string;
  original_root: string;
  recipient_id: string;
  segments: Array<{
    segment_id: number;
    redacted: boolean;
    artifact_offset: number;
    artifact_length: number;
    label?: string;
    leaf?: string;
    blinding?: string;
  }>;
  table_hash: string;
  signing_message_hex: string;
  nullifier: string;
}
interface V4Vectors {
  domains: Record<string, string>;
  bundles: V4SharedBundle[];
  folds: Array<{ n: number; leaves: string[]; root: string }>;
  count_forgeries: Array<{ note: string; anchored_root: string; leaves: string[] }>;
  openings: Array<{ segment_id: number; bytes_hex: string; blinding: string; leaf: string }>;
}

const formats: FormatsVectors = JSON.parse(formatsVectorsRaw);
const td: TextrunVectors = JSON.parse(textrunVectorsRaw);
const xd: XmlWordVectors = JSON.parse(xmlWordVectorsRaw);
const v4d: V4Vectors = JSON.parse(v4VectorsRaw);

const ISSUER = formats.issuer_ed25519_pubkey_hex;
const ISSUER_PK = hexToBytes(ISSUER);
// The generator's signing key, for the cases below that must be re-signed
// after an edit.
const ISSUER_SK = new Uint8Array(32).fill(0x42);
const FORMATS = ["text-line", "pdf-object", "pdf-xref-stream", "ooxml-part"] as const;

/** A redaction row as a retired V3 bundle shaped it, to test that it is refused. */
type LegacyRow = RedactionSegment & { blinding_decimal?: string };

const clone = (b: RedactionBundle): RedactionBundle =>
  JSON.parse(JSON.stringify(b)) as RedactionBundle;

/** A copy of the producer's bundle for one byte-span format. */
function formatBundle(name: string): RedactionBundle {
  const c = formats.cases.find((x) => x.name === name);
  if (!c) throw new Error(`missing ${name} case`);
  return clone(c.bundle);
}

/** Decode a bundle's own embedded artifact bytes for the fold reconstruction. */
function artifactOf(b: RedactionBundle): Uint8Array {
  if (typeof b.artifact_hex !== "string") {
    throw new Error("bundle is missing artifact_hex");
  }
  return hexToBytes(b.artifact_hex);
}

/** First offset of `needle` in `hay`, or -1. */
function find(hay: Uint8Array, needle: string): number {
  const n = new TextEncoder().encode(needle);
  outer: for (let i = 0; i + n.length <= hay.length; i++) {
    for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
    return i;
  }
  return -1;
}

/**
 * Re-sign a V4 bundle with `sk` after an edit: recompute the table, payload,
 * Ed25519 signature and nullifier. The leaves and the root are left as they are.
 */
function resign(bundle: RedactionBundle, sk: Uint8Array): RedactionBundle {
  const b = clone(bundle);
  const th = tableHash(b.segments);
  const payload = signingPayload(b.original_root, b.format, b.segment_count, b.recipient_id, th, 4);
  b.signature_hex = bytesToHex(ed25519.sign(payload, sk));
  b.nullifier = bytesToHex(nullifier(hexToBytes(b.original_root), th, b.recipient_id));
  return b;
}

describe("redactionBinding V4: per-format producer bundles", () => {
  it("pins the issuer key and covers every byte-span format", () => {
    expect(formats.version).toBe(4);
    expect(bytesToHex(ed25519.getPublicKey(ISSUER_SK))).toBe(ISSUER);
    expect(formats.cases.map((c) => c.name)).toEqual([...FORMATS]);
  });

  for (const fmt of FORMATS) {
    it(`${fmt} verifies end to end`, () => {
      const b = formatBundle(fmt);
      expect(b.format).toBe(fmt);
      const r = verifyRedactionBundle(b, artifactOf(b), ISSUER, fmt);
      expect(r.ok, r.reason).toBe(true);
    });
  }

  it("rejects overwritten redacted bytes under an unchanged signed table", () => {
    const b = formatBundle("text-line");
    const artifact = artifactOf(b);
    const redacted = b.segments.find((s) => s.redacted);
    expect(redacted).toBeTruthy();
    const replacement = new TextEncoder().encode("SECRET DATA");
    expect(replacement.length).toBe(redacted!.artifact_length);
    artifact.set(replacement, redacted!.artifact_offset);
    const r = verifyRedactionBundle(b, artifact, ISSUER, "text-line");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/redacted text bytes not destroyed/);
  });

  it("rejects empty and non-tiling text artifacts", () => {
    const b = formatBundle("text-line");
    expect(verifyRedactionBundle(b, new Uint8Array(), ISSUER, "text-line").reason).toMatch(
      /empty text artifact/,
    );

    const shifted = clone(b);
    shifted.segments[0].artifact_offset = 1;
    expect(verifyRedactionBundle(shifted, artifactOf(b), ISSUER, "text-line").reason).toMatch(
      /artifact bytes not fully covered/,
    );
  });

  it("rejects hidden bytes appended after an otherwise valid signed artifact", () => {
    const expected = {
      "text-line": /artifact bytes not fully covered/,
      "pdf-object": /hidden bytes after pdf EOF/,
      "ooxml-part": /hidden bytes after ooxml EOCD/,
    } as const;
    for (const fmt of ["text-line", "pdf-object", "ooxml-part"] as const) {
      const b = formatBundle(fmt);
      const artifact = artifactOf(b);
      const appended = new Uint8Array(artifact.length + 6);
      appended.set(artifact);
      appended.set(new TextEncoder().encode("HIDDEN"), artifact.length);
      const r = verifyRedactionBundle(b, appended, ISSUER, fmt);
      expect(r.ok, fmt).toBe(false);
      expect(r.reason, fmt).toMatch(expected[fmt]);
    }
  });

  it("uses only ASCII PDF whitespace around object headers", () => {
    const b = formatBundle("pdf-object");
    const original = artifactOf(b);
    const marker = find(original, "1 0 obj");
    expect(marker).toBeGreaterThanOrEqual(0);

    for (const whitespace of [0x20, 0x09, 0x0d, 0x0a, 0x0c]) {
      const artifact = original.slice();
      artifact[marker + 1] = whitespace;
      const result = verifyRedactionBundle(b, artifact, ISSUER, "pdf-object");
      expect(result.reason ?? "").not.toMatch(/malformed pdf object/);

      const afterKeyword = original.slice();
      afterKeyword[marker + "1 0 obj".length] = whitespace;
      const keywordResult = verifyRedactionBundle(b, afterKeyword, ISSUER, "pdf-object");
      expect(keywordResult.reason ?? "").not.toMatch(/malformed pdf object/);
    }

    const artifact = original.slice();
    artifact[marker + 1] = 0xa0;
    const result = verifyRedactionBundle(b, artifact, ISSUER, "pdf-object");
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/malformed pdf object/);
  });

  it("rejects hidden bytes after the PDF EOF, a tampered trailer and a wrong ooxml label", () => {
    const pdf = formatBundle("pdf-object");
    pdf.artifact_hex += bytesToHex(new TextEncoder().encode("hidden-after-eof"));
    expect(() => verifyV4(pdf, ISSUER_PK, pdf.format)).toThrow(/hidden bytes after pdf EOF/);

    const trailer = formatBundle("pdf-object");
    const art = artifactOf(trailer);
    const root = find(art, "/Root 1 0 R");
    expect(root).toBeGreaterThanOrEqual(0);
    art[root + "/Root ".length] ^= 0x01;
    trailer.artifact_hex = bytesToHex(art);
    expect(() => verifyV4(trailer, ISSUER_PK, trailer.format)).toThrow(
      /non-canonical pdf container|pdf root/,
    );

    const ooxml = formatBundle("ooxml-part");
    ooxml.segments[0].label = "word/document.xml";
    expect(() => verifyV4(ooxml, ISSUER_PK, ooxml.format)).toThrow(/label|signature/);
  });

  it("rejects a tampered ooxml central directory and hidden bytes after the EOCD", () => {
    const central = formatBundle("ooxml-part");
    const art = artifactOf(central);
    const at = find(art, "PK\x01\x02");
    expect(at).toBeGreaterThanOrEqual(0);
    art[at + 16] ^= 0x01;
    central.artifact_hex = bytesToHex(art);
    expect(() => verifyV4(central, ISSUER_PK, central.format)).toThrow(
      /non-canonical ooxml zip entry/,
    );

    const hidden = formatBundle("ooxml-part");
    hidden.artifact_hex += bytesToHex(new TextEncoder().encode("hidden-after-eocd"));
    expect(() => verifyV4(hidden, ISSUER_PK, hidden.format)).toThrow(
      /hidden bytes after ooxml EOCD/,
    );
  });
});

describe("redactionBinding V4: structural and canonical-form rejects", () => {
  const stub = (n: number, segments: RedactionSegment[]) =>
    ({
      version: 4,
      format: "text-line",
      segment_count: n,
      segments,
      original_root: "00".repeat(32),
      recipient_id: "1",
    }) as unknown as RedactionBundle;

  it("N=0, N=1 and over the cap reject on the declared count before allocating leaves", () => {
    const base = formatBundle("text-line");
    expect(() => verifyV4(stub(0, []), ISSUER_PK, "text-line")).toThrow(/N out of/);
    expect(() => verifyV4(stub(1, base.segments.slice(0, 1)), ISSUER_PK, "text-line")).toThrow(
      /N out of/,
    );
    expect(() =>
      verifyV4(stub(Number(MAX_REDACTION_SEGMENTS) + 1, []), ISSUER_PK, "text-line"),
    ).toThrow(/N out of/);
  });

  it("rejects when bundle.format disagrees with the verifier format", () => {
    // A valid text-line bundle must not verify when audited as pdf-object:
    // the signed payload + displayed metadata would otherwise diverge.
    const b = formatBundle("text-line");
    const r = verifyRedactionBundle(b, artifactOf(b), ISSUER, "pdf-object");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/format mismatch/);
  });

  it("a flipped partition flag fails, and the stale signature fails over the new table", () => {
    // The destroyed-bytes check fires first in the full verifier, so check the
    // signature directly as well.
    const b = formatBundle("text-line");
    const s = b.segments.find((seg) => !seg.redacted)!;
    s.redacted = true;
    s.leaf_hex = s.blinding_hex;
    delete s.blinding_hex;
    expect(() => verifyV4(b, ISSUER_PK, "text-line")).toThrow(
      /signature invalid|bytes not destroyed/,
    );
    const payload = signingPayload(
      b.original_root,
      b.format,
      b.segment_count,
      b.recipient_id,
      tableHash(b.segments),
      4,
    );
    expect(ed25519.verify(hexToBytes(b.signature_hex!), payload, ISSUER_PK)).toBe(false);
  });

  it("recipient_id is a canonical decimal below r: r and a leading zero reject, r-1 verifies", () => {
    const base = formatBundle("text-line");
    const atR = clone(base);
    atR.recipient_id = BN254_R.toString();
    expect(() => verifyV4(resign(atR, ISSUER_SK), ISSUER_PK, "text-line")).toThrow(/recipient_id/);
    const belowR = clone(base);
    belowR.recipient_id = (BN254_R - 1n).toString();
    expect(() => verifyV4(resign(belowR, ISSUER_SK), ISSUER_PK, "text-line")).not.toThrow();
    const leadingZero = clone(base);
    leadingZero.recipient_id = "0" + base.recipient_id;
    expect(() => verifyV4(resign(leadingZero, ISSUER_SK), ISSUER_PK, "text-line")).toThrow(
      /recipient_id/,
    );
  });

  it("the canonical-form validators do not silently mod-reduce", () => {
    expect(validRecipient(BN254_R.toString())).toBe(false);
    expect(validRecipient((BN254_R - 1n).toString())).toBe(true);
    expect(validHex32("A".repeat(64))).toBe(false);
    expect(validHex32("0".repeat(63))).toBe(false);
    expect(validHex32(null)).toBe(false);
    expect(validHex32("f".repeat(64))).toBe(true);
  });

  describe("replays offsets and labels from the artifact, never trusting the table", () => {
    const reject = (mutate: (b: RedactionBundle) => void, pattern: RegExp) => {
      const b = formatBundle("text-line");
      mutate(b);
      expect(() => verifyV4(b, ISSUER_PK, b.format)).toThrow(pattern);
    };
    it("swapped segments", () => reject((b) => b.segments.reverse(), /ids|signature|segment/));
    it("duplicate ids", () => reject((b) => (b.segments[1].segment_id = 0), /ids/));
    it("a moved offset", () =>
      reject((b) => (b.segments[0].artifact_offset += 1), /artifact-derived span|fully covered/));
    it("a shortened length", () =>
      reject((b) => (b.segments[0].artifact_length -= 1), /artifact-derived span|fully covered/));
    it("an overlap", () =>
      reject((b) => (b.segments[1].artifact_offset = 0), /artifact-derived span|fully covered/));
    it("hidden bytes", () =>
      reject(
        (b) => (b.artifact_hex += bytesToHex(new TextEncoder().encode("hidden\n"))),
        /segment count|covered|span|fold/,
      ));
    it("a substituted parser", () =>
      reject((b) => (b.format = "pdf-object"), /pdf|signature|unknown/));
    it("a replayed signature", () => reject((b) => (b.recipient_id = "42"), /signature|recipient/));
    it("a truncated bundle", () =>
      reject((b) => {
        b.segments.pop();
        b.segment_count -= 1;
      }, /N out|segment_count|covered|signature/));
  });

  it("rejects non-canonical integer encodings and malformed revealed-content inputs", () => {
    expect(isCanonicalDecimal(null)).toBe(false);
    expect(isCanonicalDecimal("")).toBe(false);
    expect(isCanonicalDecimal("-1")).toBe(false);
    expect(isCanonicalDecimal("01")).toBe(false);
    expect(isCanonicalDecimal("0")).toBe(true);

    expect(isSafeU64(null)).toBe(false);
    expect(isSafeU64(1.5)).toBe(false);
    expect(isSafeU64(-1)).toBe(false);
    expect(isSafeU64(0)).toBe(true);
    expect(() => u32be(-1)).toThrow(/uint32/);
    expect(() => u32be(1.5)).toThrow(/uint32/);
    expect(() => u32be(0x1_0000_0000)).toThrow(/uint32/);
    expect(Array.from(u32be(0))).toEqual([0, 0, 0, 0]);
    expect(() => u64be(-1n)).toThrow(/uint64/);
    expect(() => u64be(1n << 64n)).toThrow(/uint64/);
    expect(() => u64be(-1)).toThrow(/uint64/);
    expect(Array.from(u64be(0))).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(Array.from(u64be(0n))).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);

    expect(() => v4FoldRoot([new Uint8Array(32)])).toThrow(/N out of/);
    expect(() => revealedContentBytes("unknown", new Uint8Array(), "")).toThrow(/unknown format/);
    expect(() =>
      revealedContentBytes("pdf-xref-stream", new TextEncoder().encode("obj only"), ""),
    ).toThrow(/framing not found/);
  });
});

/**
 * `pdf-textrun` (ADR-0029 Phase B / RFC-0001), against vectors emitted by the
 * REAL producer (`src-tauri/examples/gen_textrun_vectors.rs`).
 *
 * This is a genuine cross-implementation check, not a self-consistency one: if
 * this file's tokenizer, skeleton encoding, or container classification differ
 * from the Rust producer by a single byte, the fold cannot reach
 * `original_root` and every assertion below fails.
 */
describe("pdf-textrun conformance", () => {
  const vk = hexToBytes(td.issuer_ed25519_pubkey_hex);
  const verifyText = (b: RedactionBundle) => verifyV4(b, vk, "pdf-textrun");

  it("is a V4 vector set", () => {
    expect(td.version).toBe(4);
  });

  it("verifies the producer's redacted bundle", () => {
    expect(() => verifyText(td.bundle)).not.toThrow();
  });

  it("verifies the producer's none-redacted bundle", () => {
    expect(() => verifyText(td.none_redacted_bundle)).not.toThrow();
  });

  // Each case flips one byte and must reject with a NAMED reason. Asserting only
  // that something threw would let an unrelated early reject (canonical
  // container, obj/endobj framing, a hex-decode failure) satisfy a test whose
  // whole point is that a specific leaf caught the edit.
  const tamper = (needle: string, offset = 0): (() => void) => {
    const b = clone(td.bundle);
    const art = artifactOf(b);
    const at = find(art, needle) + offset;
    expect(at).toBeGreaterThan(offset - 1);
    art[at] ^= 0x01;
    b.artifact_hex = bytesToHex(art);
    return () => verifyText(b);
  };

  // The property RFC-0001 exists for: before it, neither of the first two edits
  // was covered by any leaf, so both were invisible to this verifier.
  it("rejects a tampered content-stream operator via its skeleton leaf", () => {
    expect(tamper("Td")).toThrow(/fold != original_root/);
  });

  it("rejects a tampered non-content object via its object leaf", () => {
    expect(tamper("/MediaBox", 2)).toThrow(/fold != original_root/);
  });

  it("rejects a tampered revealed word via its own leaf", () => {
    expect(tamper("public")).toThrow(/fold != original_root/);
  });

  it("rejects leftover plaintext in a redacted span", () => {
    // Same length, so every span still lines up.
    const b = clone(td.bundle);
    const art = artifactOf(b);
    const at = find(art, "REDACTED");
    expect(at).toBeGreaterThanOrEqual(0);
    art.set(new TextEncoder().encode("SECRETS!"), at);
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyText(b)).toThrow(/redacted word bytes not destroyed/);
  });

  it("recomputes the elided /Length and rejects a mismatch", () => {
    // Same digit count, so every span, object length, xref offset and the fold
    // stay valid — only the declared stream length is wrong.
    const b = clone(td.bundle);
    const art = artifactOf(b);
    const at = find(art, "/Length ") + "/Length ".length;
    expect(at).toBeGreaterThan("/Length ".length - 1);
    art[at] = art[at] === 0x39 ? 0x31 : art[at] + 1;
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyText(b)).toThrow(/\/Length disagrees with payload/);
  });

  it("rejects hidden show-string bytes appended to the artifact", () => {
    // Bytes smuggled outside every committed span must not survive verification.
    const b = clone(td.bundle);
    const art = artifactOf(b);
    const suffix = new TextEncoder().encode(" (HIDDEN) Tj");
    const appended = new Uint8Array(art.length + suffix.length);
    appended.set(art);
    appended.set(suffix, art.length);
    b.artifact_hex = bytesToHex(appended);
    expect(() => verifyText(b)).toThrow(/hidden bytes after pdf EOF/);
  });

  it("refuses a container leaf marked redacted rather than trusting it", () => {
    const b = clone(td.bundle);
    const seg = b.segments.find((x) => x.segment_id === td.word_count);
    expect(seg).toBeTruthy();
    seg!.redacted = true;
    seg!.leaf_hex = "00".repeat(32);
    delete seg!.blinding_hex;
    expect(() => verifyText(b)).toThrow(/container leaf marked redacted/);
  });
});

/**
 * `xml-word` (RFC-0002), against signed bundles generated by the real producer
 * (`src-tauri/examples/gen_xml_word_vectors.rs`). The tokenizer, span table and
 * skeleton preimage must agree byte-for-byte or the fold will not reach
 * `original_root`.
 */
describe("xml-word conformance", () => {
  const vk = hexToBytes(xd.issuer_ed25519_pubkey_hex);
  const verifyXml = (b: RedactionBundle) => verifyV4(b, vk, "xml-word");
  const signedCases = xd.cases.filter((c) => c.bundle);

  it("pins the format and destruction token and carries at least two signed bundles", () => {
    expect(xd.format).toBe("xml-word");
    expect(xd.redacted_token_hex).toBe(bytesToHex(new TextEncoder().encode("REDACTED")));
    expect(signedCases.length).toBeGreaterThanOrEqual(2);
  });

  for (const c of signedCases) {
    it(`verifies the producer-signed bundle end to end: ${c.name}`, () => {
      expect(() => verifyXml(c.bundle!)).not.toThrow();
    });
  }

  it("rejects a tampered declaration through the skeleton leaf", () => {
    // A tampered tag byte still parses, so only the skeleton leaf can catch it.
    const b = clone(signedCases[0].bundle!);
    const art = artifactOf(b);
    const at = find(art, "<?xml");
    expect(at).toBeGreaterThanOrEqual(0);
    art[at + 2] ^= 0x01;
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyXml(b)).toThrow(/fold != original_root/);
  });

  it("rejects an undestroyed redacted word", () => {
    // Same length as the token, so every span lines up.
    const b = clone(signedCases[0].bundle!);
    const art = artifactOf(b);
    const red = b.segments.find((s) => s.redacted);
    expect(red).toBeTruthy();
    art.set(new TextEncoder().encode("SECRET!!"), red!.artifact_offset);
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyXml(b)).toThrow(/redacted xml word bytes not destroyed/);
  });

  it("rejects the tampered-markup and redacted-skeleton vectors", () => {
    expect(() => verifyXml(xd.negatives.tampered_markup_bundle)).toThrow(/fold != original_root/);
    expect(() => verifyXml(xd.negatives.skeleton_redacted_bundle)).toThrow(
      /xml-word skeleton leaf marked redacted/,
    );
  });
});

/**
 * `ooxml-word`, against signed bundles from the real producer
 * (`src-tauri/examples/gen_ooxml_word_vectors.rs`). Each negative names the reason
 * every verifier must give.
 */
describe("ooxml-word conformance", () => {
  const od = JSON.parse(ooxmlWordVectorsRaw) as {
    issuer_ed25519_pubkey_hex: string;
    cases: Array<{ name: string; bundle: RedactionBundle }>;
    negatives: Array<{ name: string; reason: string; bundle: RedactionBundle }>;
  };
  const vk = hexToBytes(od.issuer_ed25519_pubkey_hex);
  const verifyOffice = (b: RedactionBundle) => verifyV4(b, vk, "ooxml-word");

  it("carries two documents and a workbook", () => {
    expect(od.cases.length).toBe(3);
    expect(od.negatives.length).toBe(7);
  });

  for (const c of od.cases) {
    it(`verifies the producer-signed bundle: ${c.name}`, () => {
      expect(() => verifyOffice(c.bundle)).not.toThrow();
    });
  }

  for (const n of od.negatives) {
    it(`rejects ${n.name}`, () => {
      expect(() => verifyOffice(n.bundle)).toThrow(n.reason);
    });
  }
});

describe("redactionBinding V4: shared encoder vectors and mixed versions", () => {
  const sk = new Uint8Array(32).fill(0x24);
  const vk = ed25519.getPublicKey(sk);
  const vkHex = bytesToHex(vk);

  it("pins the V4 domain tags against the shared vectors", () => {
    for (const k of [
      "content",
      "commit",
      "leaf",
      "node",
      "root",
      "bundle",
      "table",
      "nullifier",
    ] as const) {
      expect(v4d.domains[k], k).toBe(DOMAIN_TAGS_V4[k]);
    }
  });

  it("reproduces the shared V4 openings and folds", () => {
    for (const o of v4d.openings) {
      const leaf = v4RevealedLeaf(o.segment_id, hexToBytes(o.bytes_hex), hexToBytes(o.blinding));
      expect(bytesToHex(leaf)).toBe(o.leaf);
    }
    for (const f of v4d.folds) {
      expect(bytesToHex(v4FoldRoot(f.leaves.map(hexToBytes)))).toBe(f.root);
    }
  });

  it("never folds a leaf set for one segment count to another's root (C1-P3-4)", () => {
    expect(v4d.count_forgeries).toHaveLength(2);
    for (const f of v4d.count_forgeries) {
      expect(bytesToHex(v4FoldRoot(f.leaves.map(hexToBytes))), f.note).not.toBe(f.anchored_root);
    }
  });

  it("reproduces the shared V4 table hash, payload and nullifier", () => {
    for (const vb of v4d.bundles) {
      const segs: RedactionSegment[] = vb.segments.map((r) => ({
        segment_id: r.segment_id,
        redacted: r.redacted,
        artifact_offset: r.artifact_offset,
        artifact_length: r.artifact_length,
        label: r.label,
        ...(r.redacted ? { leaf_hex: r.leaf } : { blinding_hex: r.blinding }),
      }));
      const th = tableHash(segs);
      expect(bytesToHex(th), vb.note).toBe(vb.table_hash);
      const payload = signingPayload(
        vb.original_root,
        vb.format,
        segs.length,
        vb.recipient_id,
        th,
        4,
      );
      expect(bytesToHex(payload), vb.note).toBe(vb.signing_message_hex);
      expect(
        bytesToHex(nullifier(hexToBytes(vb.original_root), th, vb.recipient_id)),
        vb.note,
      ).toBe(vb.nullifier);
    }
  });

  // Every producer bundle, re-signed with another test key, verifies through
  // the version-aware entry point: the table, payload and nullifier this file
  // recomputes must match what the verifier checks.
  const resigned = formats.cases
    .map((c) => c.bundle)
    .concat([td.bundle, xd.cases.find((c) => c.bundle)!.bundle!])
    .map((b) => resign(b, sk));

  describe("every format verifies re-signed through the version-aware entry point", () => {
    for (const b of resigned) {
      it(b.format, () => {
        const r = verifyRedactionBundle(b, artifactOf(b), vkHex, b.format);
        expect(r.ok, r.reason).toBe(true);
      });
    }
  });

  describe("refuses tampering, retired V3 bundles and other versions", () => {
    const base = () => clone(resigned.find((b) => b.format === "text-line")!);
    const revealedIdx = (b: RedactionBundle) => b.segments.findIndex((s) => !s.redacted);
    const hiddenIdx = (b: RedactionBundle) => b.segments.findIndex((s) => s.redacted);
    const reject = (b: RedactionBundle, pattern: RegExp) => {
      const r = verifyRedactionBundle(b, artifactOf(b), vkHex, b.format);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(pattern);
    };

    it("a wrong blinding breaks the fold", () => {
      const b = base();
      b.segments[revealedIdx(b)].blinding_hex = "00".repeat(32);
      reject(b, /fold != original_root/);
    });
    it("a wrong hidden leaf breaks the fold", () => {
      const b = base();
      b.segments[hiddenIdx(b)].leaf_hex = "01".repeat(32);
      reject(b, /fold != original_root/);
    });
    it("a decimal blinding on a V4 row", () => {
      const b = base();
      (b.segments[revealedIdx(b)] as LegacyRow).blinding_decimal = "1";
      reject(b, /V4 seg carries blinding_decimal/);
    });
    it("an uppercase blinding", () => {
      const b = base();
      b.segments[revealedIdx(b)].blinding_hex = "A".repeat(64);
      reject(b, /non-canonical blinding_hex/);
    });
    it("a missing blinding", () => {
      const b = base();
      delete b.segments[revealedIdx(b)].blinding_hex;
      reject(b, /revealed seg missing blinding_hex/);
    });
    it("a blinding on a hidden row", () => {
      const b = base();
      b.segments[hiddenIdx(b)].blinding_hex = "00".repeat(32);
      reject(b, /redacted seg carries blinding/);
    });
    it("a signature over the V5 payload domain", () => {
      // V4 table hash, signed under the V5 payload domain: only the domain is
      // wrong.
      const b = base();
      const payload = signingPayload(
        b.original_root,
        b.format,
        b.segment_count,
        b.recipient_id,
        tableHash(b.segments),
        5,
      );
      b.signature_hex = bytesToHex(ed25519.sign(payload, sk));
      reject(b, /Ed25519 signature invalid/);
    });
    it("a bundle stating no version, as a retired V3 bundle did", () => {
      const b = base();
      delete b.version;
      reject(b, /unsupported bundle version undefined/);
    });
    it("a bundle stating version 3", () => {
      const b = base();
      b.version = 3;
      reject(b, /unsupported bundle version 3/);
    });
    it("an unknown version", () => {
      const b = base();
      b.version = 6;
      reject(b, /unsupported bundle version 6/);
    });
    it("a bundle stating version 3, passed straight to the V4 verifier", () => {
      const b = base();
      b.version = 3;
      expect(() => verifyV4(b, vk, b.format)).toThrow(/bundle version mismatch/);
    });
  });
});

describe("redactionBinding V4: table hash of a large Office bundle", () => {
  // A 25,000-word document with four package parts: 25,004 segments, six
  // table entries each. Spreading ~150,000 entries into one call overflows
  // the stack, which the verifier would report as a failed verification.
  it("hashes 25,004 segments to the same digest as hashing each field in turn", () => {
    const enc = new TextEncoder();
    const lpBytes = (b: Uint8Array) => [u32be(b.length), b];
    const segments: RedactionSegment[] = [];
    for (let i = 0; i < 25_004; i++) {
      const redacted = i % 7 === 0;
      const hex = (i % 256).toString(16).padStart(2, "0").repeat(32);
      segments.push({
        segment_id: i,
        redacted,
        artifact_offset: i * 6,
        artifact_length: 5,
        label: i < 4 ? `word/part${i}.xml` : "w",
        leaf_hex: redacted ? hex : undefined,
        blinding_hex: redacted ? undefined : hex,
      } as RedactionSegment);
    }
    const ref = blake3.create();
    ref.update(enc.encode(DOMAIN_TAGS_V4.table));
    for (const s of segments) {
      ref.update(u32be(s.segment_id));
      ref.update(new Uint8Array([s.redacted ? 1 : 0]));
      ref.update(u64be(s.artifact_offset));
      ref.update(u64be(s.artifact_length));
      for (const b of lpBytes(enc.encode(s.label ?? ""))) ref.update(b);
      const value = s.redacted ? s.leaf_hex : s.blinding_hex;
      for (const b of lpBytes(enc.encode(value ?? ""))) ref.update(b);
    }
    expect(bytesToHex(tableHash(segments))).toBe(bytesToHex(ref.digest()));
  });
});
