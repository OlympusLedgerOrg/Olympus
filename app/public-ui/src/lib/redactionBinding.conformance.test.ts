/**
 * Cross-language conformance for the **ADR-0048 redaction commitment and
 * segment table** (the in-app offline recipient verifier). The signed V5
 * bundle has its own suite in `redactionBindingV5.conformance.test.ts`.
 *
 * Mirrors the authoritative JS reference `verifiers/javascript/test_redaction.js`
 * in Vitest, driving the SAME shared vectors, which the canonical Rust producer
 * emits: the unsigned tables in `redaction_formats_vectors.json` (text-line,
 * pdf-object, pdf-xref-stream, ooxml-part), `redaction_textrun_vectors.json`,
 * `xml_word_vectors.json` and `ooxml_word_vectors.json`, and the encoder
 * vectors in `redaction_commitment_vectors.json`. `verifyTable` runs every check but
 * the signature on them; the V5 suite checks the signatures over the same
 * tables. If ANY side changes (a domain tag, the leaf or fold rule, the table
 * byte layout, a segmenter), the vectors diverge and these assertions fail —
 * that's the point. Drift between desktop, web, and reference auditors would
 * silently invalidate every redaction audit.
 */
import { describe, it, expect } from "vitest";
// Vite `?raw` import — works in vitest and satisfies `tsc -b` via the
// `vite/client` ambient module types (no node types in tsconfig.app.json).
import formatsVectorsRaw from "../../../../verifiers/test_vectors/redaction_formats_vectors.json?raw";
import textrunVectorsRaw from "../../../../verifiers/test_vectors/redaction_textrun_vectors.json?raw";
import ooxmlWordVectorsRaw from "../../../../verifiers/test_vectors/ooxml_word_vectors.json?raw";
import xmlWordVectorsRaw from "../../../../verifiers/test_vectors/xml_word_vectors.json?raw";
import commitmentVectorsRaw from "../../../../verifiers/test_vectors/redaction_commitment_vectors.json?raw";
import v5VectorsRaw from "../../../../verifiers/test_vectors/redaction_v5_bundle_vectors.json?raw";

import {
  BN254_R,
  MAX_REDACTION_SEGMENTS,
  DOMAIN_TAGS,
  verifyTable,
  revealedLeaf,
  foldRoot,
  tableHash,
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
import { blake3 } from "@noble/hashes/blake3.js";

interface FormatsVectors {
  cases: Array<{ name: string; bundle: RedactionBundle }>;
}
interface TextrunVectors {
  bundle: RedactionBundle;
  none_redacted_bundle: RedactionBundle;
  word_count: number;
}
interface XmlWordVectors {
  format: string;
  redacted_token_hex: string;
  cases: Array<{ name: string; bundle?: RedactionBundle | null }>;
  negatives: {
    tampered_markup_bundle: RedactionBundle;
    skeleton_redacted_bundle: RedactionBundle;
  };
}
interface SharedBundle {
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
  nullifier: string;
}
interface CommitmentVectors {
  domains: Record<string, string>;
  bundles: SharedBundle[];
  folds: Array<{ n: number; leaves: string[]; root: string }>;
  count_forgeries: Array<{ note: string; anchored_root: string; leaves: string[] }>;
  openings: Array<{ segment_id: number; bytes_hex: string; blinding: string; leaf: string }>;
}

const formats: FormatsVectors = JSON.parse(formatsVectorsRaw);
const td: TextrunVectors = JSON.parse(textrunVectorsRaw);
const xd: XmlWordVectors = JSON.parse(xmlWordVectorsRaw);
const cd: CommitmentVectors = JSON.parse(commitmentVectorsRaw);

const FORMATS = ["text-line", "pdf-object", "pdf-xref-stream", "ooxml-part"] as const;

/** A redaction row as a retired V3 bundle shaped it, to test that it is refused. */
type LegacyRow = RedactionSegment & { blinding_decimal?: string };

const clone = (b: RedactionBundle): RedactionBundle =>
  JSON.parse(JSON.stringify(b)) as RedactionBundle;

/** A copy of the producer's table for one byte-span format. */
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
 * Recompute the nullifier after a test edits a table, so the check under test
 * is the only one that can fail. The leaves and the root are left as they are.
 */
function refreshNullifier(bundle: RedactionBundle): RedactionBundle {
  const b = clone(bundle);
  const th = tableHash(b.segments);
  b.nullifier = bytesToHex(nullifier(hexToBytes(b.original_root), th, b.recipient_id));
  return b;
}

/** `verifyTable` over the given artifact bytes, as `{ ok, reason }`. */
function audit(
  b: RedactionBundle,
  artifactBytes: Uint8Array,
  format: string,
): { ok: boolean; reason?: string } {
  try {
    verifyTable(b, format, { artifactBytes });
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) };
  }
}

describe("redactionBinding: per-format producer tables", () => {
  it("covers every byte-span format", () => {
    expect(formats.cases.map((c) => c.name)).toEqual([...FORMATS]);
  });

  for (const fmt of FORMATS) {
    it(`${fmt} verifies end to end`, () => {
      const b = formatBundle(fmt);
      expect(b.format).toBe(fmt);
      const r = audit(b, artifactOf(b), fmt);
      expect(r.ok, r.reason).toBe(true);
    });
  }

  it("rejects overwritten redacted bytes under an unchanged table", () => {
    const b = formatBundle("text-line");
    const artifact = artifactOf(b);
    const redacted = b.segments.find((s) => s.redacted);
    expect(redacted).toBeTruthy();
    const replacement = new TextEncoder().encode("SECRET DATA");
    expect(replacement.length).toBe(redacted!.artifact_length);
    artifact.set(replacement, redacted!.artifact_offset);
    const r = audit(b, artifact, "text-line");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/redacted text bytes not destroyed/);
  });

  it("rejects empty and non-tiling text artifacts", () => {
    const b = formatBundle("text-line");
    expect(audit(b, new Uint8Array(), "text-line").reason).toMatch(/empty text artifact/);

    const shifted = clone(b);
    shifted.segments[0].artifact_offset = 1;
    expect(audit(shifted, artifactOf(b), "text-line").reason).toMatch(
      /artifact bytes not fully covered/,
    );
  });

  it("rejects hidden bytes appended after an otherwise valid artifact", () => {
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
      const r = audit(b, appended, fmt);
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
      const result = audit(b, artifact, "pdf-object");
      expect(result.reason ?? "").not.toMatch(/malformed pdf object/);

      const afterKeyword = original.slice();
      afterKeyword[marker + "1 0 obj".length] = whitespace;
      const keywordResult = audit(b, afterKeyword, "pdf-object");
      expect(keywordResult.reason ?? "").not.toMatch(/malformed pdf object/);
    }

    const artifact = original.slice();
    artifact[marker + 1] = 0xa0;
    const result = audit(b, artifact, "pdf-object");
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/malformed pdf object/);
  });

  it("rejects hidden bytes after the PDF EOF, a tampered trailer and a wrong ooxml label", () => {
    const pdf = formatBundle("pdf-object");
    pdf.artifact_hex += bytesToHex(new TextEncoder().encode("hidden-after-eof"));
    expect(() => verifyTable(pdf, pdf.format)).toThrow(/hidden bytes after pdf EOF/);

    const trailer = formatBundle("pdf-object");
    const art = artifactOf(trailer);
    const root = find(art, "/Root 1 0 R");
    expect(root).toBeGreaterThanOrEqual(0);
    art[root + "/Root ".length] ^= 0x01;
    trailer.artifact_hex = bytesToHex(art);
    expect(() => verifyTable(trailer, trailer.format)).toThrow(
      /non-canonical pdf container|pdf root/,
    );

    const ooxml = formatBundle("ooxml-part");
    ooxml.segments[0].label = "word/document.xml";
    expect(() => verifyTable(ooxml, ooxml.format)).toThrow(/label/);
  });

  it("rejects a tampered ooxml central directory and hidden bytes after the EOCD", () => {
    const central = formatBundle("ooxml-part");
    const art = artifactOf(central);
    const at = find(art, "PK\x01\x02");
    expect(at).toBeGreaterThanOrEqual(0);
    art[at + 16] ^= 0x01;
    central.artifact_hex = bytesToHex(art);
    expect(() => verifyTable(central, central.format)).toThrow(/non-canonical ooxml zip entry/);

    const hidden = formatBundle("ooxml-part");
    hidden.artifact_hex += bytesToHex(new TextEncoder().encode("hidden-after-eocd"));
    expect(() => verifyTable(hidden, hidden.format)).toThrow(/hidden bytes after ooxml EOCD/);
  });
});

describe("redactionBinding: structural and canonical-form rejects", () => {
  const stub = (n: number, segments: RedactionSegment[]) =>
    ({
      format: "text-line",
      segment_count: n,
      segments,
      original_root: "00".repeat(32),
      recipient_id: "1",
    }) as unknown as RedactionBundle;

  it("N=0, N=1 and over the cap reject on the declared count before allocating leaves", () => {
    const base = formatBundle("text-line");
    expect(() => verifyTable(stub(0, []), "text-line")).toThrow(/N out of/);
    expect(() => verifyTable(stub(1, base.segments.slice(0, 1)), "text-line")).toThrow(/N out of/);
    expect(() => verifyTable(stub(Number(MAX_REDACTION_SEGMENTS) + 1, []), "text-line")).toThrow(
      /N out of/,
    );
  });

  it("rejects when bundle.format disagrees with the verifier format", () => {
    // A valid text-line table must not verify when audited as pdf-object:
    // the signed payload + displayed metadata would otherwise diverge.
    const b = formatBundle("text-line");
    const r = audit(b, artifactOf(b), "pdf-object");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/format mismatch/);
  });

  it("a flipped partition flag fails, and the stale nullifier fails over the new table", () => {
    // The destroyed-bytes check fires first in the full check, so check the
    // nullifier directly with the fold off as well. (The V5 suite checks that
    // the stale signature fails too.)
    const b = formatBundle("text-line");
    const s = b.segments.find((seg) => !seg.redacted)!;
    s.redacted = true;
    s.leaf_hex = s.blinding_hex;
    delete s.blinding_hex;
    expect(() => verifyTable(b, "text-line")).toThrow(/bytes not destroyed/);
    expect(() => verifyTable(b, "text-line", { verifyFold: false })).toThrow(/nullifier mismatch/);
  });

  it("recipient_id is a canonical decimal below r: r and a leading zero reject, r-1 verifies", () => {
    const base = formatBundle("text-line");
    const atR = clone(base);
    atR.recipient_id = BN254_R.toString();
    expect(() => verifyTable(refreshNullifier(atR), "text-line")).toThrow(/recipient_id/);
    const belowR = clone(base);
    belowR.recipient_id = (BN254_R - 1n).toString();
    expect(() => verifyTable(refreshNullifier(belowR), "text-line")).not.toThrow();
    const leadingZero = clone(base);
    leadingZero.recipient_id = "0" + base.recipient_id;
    expect(() => verifyTable(refreshNullifier(leadingZero), "text-line")).toThrow(/recipient_id/);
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
      expect(() => verifyTable(b, b.format)).toThrow(pattern);
    };
    it("swapped segments", () => reject((b) => b.segments.reverse(), /ids|segment/));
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
    it("a substituted parser", () => reject((b) => (b.format = "pdf-object"), /pdf|unknown/));
    it("a replayed recipient", () => reject((b) => (b.recipient_id = "42"), /nullifier mismatch/));
    it("a truncated bundle", () =>
      reject((b) => {
        b.segments.pop();
        b.segment_count -= 1;
      }, /N out|segment_count|covered/));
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

    expect(() => foldRoot([new Uint8Array(32)])).toThrow(/N out of/);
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
  const verifyText = (b: RedactionBundle) => verifyTable(b, "pdf-textrun");

  it("is an unsigned table set", () => {
    expect(td.bundle.version).toBeUndefined();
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
 * `xml-word` (RFC-0002), against tables generated by the real producer
 * (`src-tauri/examples/gen_xml_word_vectors.rs`). The tokenizer, span table and
 * skeleton preimage must agree byte-for-byte or the fold will not reach
 * `original_root`.
 */
describe("xml-word conformance", () => {
  const verifyXml = (b: RedactionBundle) => verifyTable(b, "xml-word");
  const signedCases = xd.cases.filter((c) => c.bundle);

  it("pins the format and destruction token and carries at least two tables", () => {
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
 * `ooxml-word`, against tables from the real producer
 * (`src-tauri/examples/gen_ooxml_word_vectors.rs`). Each negative names the reason
 * every verifier must give.
 */
describe("ooxml-word conformance", () => {
  const od = JSON.parse(ooxmlWordVectorsRaw) as {
    cases: Array<{ name: string; bundle: RedactionBundle }>;
    negatives: Array<{ name: string; reason: string; bundle: RedactionBundle }>;
  };
  const verifyOffice = (b: RedactionBundle) => verifyTable(b, "ooxml-word");

  it("carries two documents and a workbook", () => {
    expect(od.cases.length).toBe(3);
    expect(od.negatives.length).toBe(7);
  });

  for (const c of od.cases) {
    it(`verifies the producer table: ${c.name}`, () => {
      expect(() => verifyOffice(c.bundle)).not.toThrow();
    });
  }

  for (const n of od.negatives) {
    it(`rejects ${n.name}`, () => {
      expect(() => verifyOffice(n.bundle)).toThrow(n.reason);
    });
  }
});

describe("redactionBinding: shared commitment vectors and every format's table", () => {
  it("pins the commitment and table domain tags against the shared vectors", () => {
    for (const k of ["content", "commit", "leaf", "node", "root", "table", "nullifier"] as const) {
      expect(cd.domains[k], k).toBe(DOMAIN_TAGS[k]);
    }
  });

  it("reproduces the shared openings and folds", () => {
    for (const o of cd.openings) {
      const leaf = revealedLeaf(o.segment_id, hexToBytes(o.bytes_hex), hexToBytes(o.blinding));
      expect(bytesToHex(leaf)).toBe(o.leaf);
    }
    for (const f of cd.folds) {
      expect(bytesToHex(foldRoot(f.leaves.map(hexToBytes)))).toBe(f.root);
    }
  });

  it("never folds a leaf set for one segment count to another's root (C1-P3-4)", () => {
    expect(cd.count_forgeries).toHaveLength(2);
    for (const f of cd.count_forgeries) {
      expect(bytesToHex(foldRoot(f.leaves.map(hexToBytes))), f.note).not.toBe(f.anchored_root);
    }
  });

  it("reproduces the shared table hash and nullifier", () => {
    for (const vb of cd.bundles) {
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
      expect(
        bytesToHex(nullifier(hexToBytes(vb.original_root), th, vb.recipient_id)),
        vb.note,
      ).toBe(vb.nullifier);
    }
  });

  // One producer table per format, in the order the V5 vectors sign them.
  const od = JSON.parse(ooxmlWordVectorsRaw) as { cases: Array<{ bundle: RedactionBundle }> };
  const tables = [
    td.bundle,
    xd.cases.find((c) => c.bundle)!.bundle!,
    ...formats.cases.map((c) => c.bundle),
    od.cases[0].bundle,
  ];

  describe("every format's table verifies", () => {
    for (const b of tables) {
      it(b.format, () => {
        const r = audit(b, artifactOf(b), b.format);
        expect(r.ok, r.reason).toBe(true);
      });
    }
  });

  it("each signed V5 case signs exactly the producer's table for its format", () => {
    const v5 = JSON.parse(v5VectorsRaw) as {
      cases: Array<{ name: string; bundle: RedactionBundle }>;
    };
    expect(v5.cases).toHaveLength(tables.length);
    v5.cases.forEach((c, i) => {
      const { version, slh_dsa, ...table } = c.bundle;
      expect(version, c.name).toBe(5);
      expect(slh_dsa, c.name).toBeDefined();
      expect(table, c.name).toEqual(tables[i]);
    });
  });

  describe("refuses tampered openings", () => {
    const base = () => formatBundle("text-line");
    const revealedIdx = (b: RedactionBundle) => b.segments.findIndex((s) => !s.redacted);
    const hiddenIdx = (b: RedactionBundle) => b.segments.findIndex((s) => s.redacted);
    const reject = (b: RedactionBundle, pattern: RegExp) => {
      const r = audit(b, artifactOf(b), b.format);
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
    it("a retired decimal blinding on a revealed row", () => {
      const b = base();
      (b.segments[revealedIdx(b)] as LegacyRow).blinding_decimal = "1";
      reject(b, /revealed seg carries blinding_decimal/);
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
  });
});

describe("redactionBinding: table hash of a large Office bundle", () => {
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
    ref.update(enc.encode(DOMAIN_TAGS.table));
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
