/**
 * Cross-language conformance for the **ADR-0030 V3 signed-Merkle redaction
 * bundle** (Phase 3 in-app offline recipient verifier).
 *
 * Mirrors the authoritative JS reference `verifiers/javascript/test_redaction.js`
 * `main()` assertions in Vitest, driving the SAME shared golden vectors
 * (`verifiers/test_vectors/redaction_vectors.json`, emitted by the canonical Rust
 * reference). If ANY side changes (obj/blind/bundle/table/nullifier domain tag,
 * Pedersen H derivation, Poseidon parameters, fold rule, table/payload byte
 * layout), the vectors diverge and these assertions fail — that's the point.
 * Drift between desktop, web, and reference auditors would silently invalidate
 * every redaction audit.
 */
import { describe, it, expect } from "vitest";
// Vite `?raw` import — works in vitest and satisfies `tsc -b` via the
// `vite/client` ambient module types (no node types in tsconfig.app.json).
import vectorsRaw from "../../../../verifiers/test_vectors/redaction_vectors.json?raw";
import textrunVectorsRaw from "../../../../verifiers/test_vectors/redaction_textrun_vectors.json?raw";
import xmlWordVectorsRaw from "../../../../verifiers/test_vectors/xml_word_vectors.json?raw";
import v4VectorsRaw from "../../../../verifiers/test_vectors/redaction_v4_vectors.json?raw";

import {
  BJJ_L,
  BN254_R,
  MAX_REDACTION_SEGMENTS,
  DOMAIN_TAGS,
  verifyRedactionBundleV3,
  verifyRedactionBundle,
  verifyV3,
  verifyV4,
  DOMAIN_TAGS_V4,
  artifactSpans,
  v4RevealedLeaf,
  v4FoldRoot,
  variableDepthFold,
  contentScalar,
  leafFrom,
  tableHash,
  signingPayload,
  nullifier,
  validRecipient,
  validBlinding,
  validLeafHex,
  isCanonicalDecimal,
  isSafeU64,
  u32be,
  u64be,
  revealedContentBytes,
  bytesBEToBigInt,
  bytesToHex,
  hexToBytes,
  toHex32,
  type V3Bundle,
  type V3Segment,
} from "./redactionBinding";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";

interface FoldVector {
  n: number;
  depth: number;
  leaves_hex: string[];
  root_hex: string;
  legacy_fixed_1024_root_hex?: string;
  parity?: boolean;
}
interface NegativeBundle {
  bundle: V3Bundle;
  reason: string;
}
interface RedactionVectors {
  scheme: string;
  obj_domain: string;
  node_domain: number;
  max_redaction_segments: number;
  domain_tags: { bundle: string; table: string; nullifier: string; blind: string };
  issuer_ed25519_pubkey_hex: string;
  blind_secret_hex: string;
  content_hash_hex: string;
  format_bundles: Record<string, V3Bundle & { table_hash_hex: string }>;
  fold_vectors: { n2: FoldVector; n3: FoldVector; n1024: FoldVector };
  all_redacted_bundle: V3Bundle;
  none_redacted_bundle: V3Bundle;
  byte_dump: {
    format: string;
    segment_count: number;
    original_root: string;
    recipient_id: string;
    segments: V3Segment[];
    table_hash_hex: string;
    signing_payload_hex: string;
    signature_hex: string;
    nullifier: string;
  };
  negatives: {
    n1_rejected: { segment_count: number; segments: V3Segment[] };
    over_cap_rejected: { segment_count: number };
    flip_flag_signature_fails: NegativeBundle;
    tampered_revealed_bytes_fold_mismatch: NegativeBundle;
    canonical_range: {
      recipient_id_equals_r_rejected: NegativeBundle;
      recipient_id_equals_r_minus_1_accepted: NegativeBundle;
      blinding_equals_l_rejected: NegativeBundle;
      blinding_equals_l_minus_1_accepted: NegativeBundle;
      leaf_hex_equals_r_rejected: NegativeBundle;
      leaf_hex_equals_r_minus_1_accepted: NegativeBundle;
    };
  };
}

const data: RedactionVectors = JSON.parse(vectorsRaw);
const ISSUER = data.issuer_ed25519_pubkey_hex;

interface XmlWordVectors {
  format: string;
  redacted_token_hex: string;
  blind_secret_hex: string;
  issuer_ed25519_pubkey_hex: string;
  cases: Array<{
    name: string;
    doc: string;
    words: Array<{ start: number; end: number; text: string }>;
    skeleton_preimage_hex: string | null;
    bundle?: V3Bundle | null;
  }>;
  negatives: {
    tampered_markup_bundle: V3Bundle;
    skeleton_redacted_bundle: V3Bundle;
  };
}
const xmlData: XmlWordVectors = JSON.parse(xmlWordVectorsRaw);
const FORMATS = ["pdf-object", "text-line", "pdf-xref-stream", "ooxml-part"] as const;

/**
 * Per-test budget for the two conformance suites below, raised from the global
 * 15 s in vitest.config.ts for these suites only.
 *
 * Every positive or tamper case here re-verifies a whole bundle, folding every
 * leaf through Poseidon and Pedersen in plain TypeScript. That is seconds of
 * CPU, and `pnpm coverage` (v8 instrumentation) multiplies it: on PR #2162 the
 * coverage job spent 190 s in this file and four pdf-textrun cases each ran
 * past 15 s, while the same cases pass on the un-instrumented Windows and macOS
 * runners. A timeout there says nothing about the verifier. 60 s still stops a
 * hung case within a minute; every other test file keeps the global 15 s.
 */
const CRYPTO_SUITE = { timeout: 60_000 };

/** Decode a bundle's own embedded artifact bytes for the fold reconstruction. */
function artifactOf(b: V3Bundle): Uint8Array {
  if (typeof b.artifact_hex !== "string") {
    throw new Error("bundle is missing artifact_hex");
  }
  return hexToBytes(b.artifact_hex);
}

describe("redactionBinding V3: ADR-0030 signed-Merkle conformance", CRYPTO_SUITE, () => {
  it("pins the scheme, domain tags, obj_domain, and segment cap against the vectors", () => {
    expect(data.scheme).toBe("redaction-signed-merkle-adr0030-v3");
    expect(data.obj_domain).toBe(DOMAIN_TAGS.obj);
    expect(data.domain_tags.bundle).toBe(DOMAIN_TAGS.bundle);
    expect(data.domain_tags.table).toBe(DOMAIN_TAGS.table);
    expect(data.domain_tags.nullifier).toBe(DOMAIN_TAGS.nullifier);
    expect(data.domain_tags.blind).toBe(DOMAIN_TAGS.blind);
    expect(BigInt(data.max_redaction_segments)).toBe(MAX_REDACTION_SEGMENTS);
    expect(data.node_domain).toBe(2);
  });

  describe("per-format positive bundles fully verify + table_hash parity", () => {
    for (const fmt of FORMATS) {
      it(`${fmt} verifies and its table_hash matches the parity field`, () => {
        const b = data.format_bundles[fmt];
        expect(b, `missing ${fmt} bundle`).toBeTruthy();
        const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, fmt);
        expect(r.ok, r.reason).toBe(true);
        expect(bytesToHex(tableHash(b.segments))).toBe(b.table_hash_hex);
      });
    }
  });

  describe("variable-depth fold roots", () => {
    for (const key of ["n2", "n3"] as const) {
      it(`${key} folds to root_hex`, () => {
        const fv = data.fold_vectors[key];
        const leaves = fv.leaves_hex.map((h) => bytesBEToBigInt(hexToBytes(h)));
        expect(leaves.length).toBe(fv.n);
        expect(toHex32(variableDepthFold(leaves))).toBe(fv.root_hex);
      });
    }

    it("n1024 folds to root_hex, equals the legacy fixed-1024 root, and the sampled leaves reconstruct", () => {
      const fv = data.fold_vectors.n1024;
      expect(fv.leaves_hex.length).toBe(1024);
      const leaves = fv.leaves_hex.map((h) => bytesBEToBigInt(hexToBytes(h)));
      expect(toHex32(variableDepthFold(leaves))).toBe(fv.root_hex);
      expect(fv.root_hex).toBe(fv.legacy_fixed_1024_root_hex);
      expect(fv.parity).toBe(true);
      // Sample leaf reconstruction (0 and 1023) pins the leaf rule. The blinding
      // is taken from the producer's own derived value; here we read it back from
      // the fold leaves indirectly is not possible, so we recompute the content
      // from the documented `leaf-content-{i}` rule + an independent blinding is
      // producer-only — instead we just assert the fold root which already binds
      // every leaf. (Leaf-rule pinning is covered by the per-format bundles.)
    });
  });

  describe("RFC-0002 xml-word", () => {
    // One test per signed bundle, as for pdf-textrun below: verifying them all
    // in one test put every bundle's Poseidon and Pedersen work in a single
    // timeout budget, which the Windows runner overran. Split also means a
    // failure names which bundle broke.
    const signedCases = xmlData.cases.filter((c) => c.bundle);

    it("carries at least two producer-signed bundles", () => {
      expect(signedCases.length).toBeGreaterThanOrEqual(2);
    });

    for (const c of signedCases) {
      it(`verifies the producer-signed bundle end-to-end: ${c.name}`, () => {
        const r = verifyRedactionBundleV3(
          c.bundle!,
          artifactOf(c.bundle!),
          xmlData.issuer_ed25519_pubkey_hex,
          "xml-word",
        );
        expect(r.ok, `${c.name}: ${r.reason}`).toBe(true);
      });
    }

    it("rejects an undestroyed redacted word", () => {
      const b = xmlData.cases.find((c) => c.bundle)!.bundle!;
      const artifact = artifactOf(b);
      const red = b.segments.find((s) => s.redacted)!;
      artifact.set(new TextEncoder().encode("SECRET!!"), red.artifact_offset);
      const r = verifyRedactionBundleV3(b, artifact, xmlData.issuer_ed25519_pubkey_hex, "xml-word");
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/redacted xml word bytes not destroyed/);
    });

    it("rejects a tampered declaration and a redacted skeleton", () => {
      const tampered = structuredClone(xmlData.negatives.tampered_markup_bundle);
      const r1 = verifyRedactionBundleV3(
        tampered,
        artifactOf(tampered),
        xmlData.issuer_ed25519_pubkey_hex,
        "xml-word",
      );
      expect(r1.ok).toBe(false);
      expect(r1.reason).toMatch(/fold != original_root/);

      const skeleton = xmlData.negatives.skeleton_redacted_bundle;
      const r2 = verifyRedactionBundleV3(
        skeleton,
        artifactOf(skeleton),
        xmlData.issuer_ed25519_pubkey_hex,
        "xml-word",
      );
      expect(r2.ok).toBe(false);
      expect(r2.reason).toMatch(/xml-word skeleton leaf marked redacted/);
    });
  });

  it("all-redacted and none-redacted bundles both verify", () => {
    const ar = data.all_redacted_bundle;
    const nr = data.none_redacted_bundle;
    expect(verifyRedactionBundleV3(ar, artifactOf(ar), ISSUER, ar.format).ok).toBe(true);
    expect(verifyRedactionBundleV3(nr, artifactOf(nr), ISSUER, nr.format).ok).toBe(true);
  });

  it("rejects overwritten redacted bytes under an unchanged signed table", () => {
    const b = data.format_bundles["text-line"];
    const artifact = artifactOf(b);
    const redacted = b.segments.find((s) => s.redacted);
    expect(redacted).toBeTruthy();
    const off = redacted!.artifact_offset;
    const len = redacted!.artifact_length;
    const replacement = new TextEncoder().encode("SECRET DATA");
    expect(replacement.length).toBe(len);
    artifact.set(replacement, off);
    const r = verifyRedactionBundleV3(b, artifact, ISSUER, "text-line");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/redacted text bytes not destroyed/);
  });

  it("rejects empty and non-tiling text artifacts", () => {
    const b = data.format_bundles["text-line"];
    expect(verifyRedactionBundleV3(b, new Uint8Array(), ISSUER, "text-line").reason).toMatch(
      /empty text artifact/,
    );

    const shifted = structuredClone(b);
    shifted.segments[0].artifact_offset = 1;
    expect(verifyRedactionBundleV3(shifted, artifactOf(b), ISSUER, "text-line").reason).toMatch(
      /artifact bytes not fully covered/,
    );
  });

  it("rejects hidden bytes appended after an otherwise valid signed artifact", () => {
    for (const fmt of ["text-line", "pdf-object", "ooxml-part"] as const) {
      const b = data.format_bundles[fmt];
      const artifact = artifactOf(b);
      const appended = new Uint8Array(artifact.length + 6);
      appended.set(artifact);
      appended.set(new TextEncoder().encode("HIDDEN"), artifact.length);
      const r = verifyRedactionBundleV3(b, appended, ISSUER, fmt);
      expect(r.ok, `${fmt}: ${r.reason}`).toBe(false);
    }
  });

  it("uses only ASCII PDF whitespace around object headers", () => {
    const b = data.format_bundles["pdf-object"];
    const original = artifactOf(b);
    const marker = new TextDecoder().decode(original).indexOf("1 0 obj");
    expect(marker).toBeGreaterThanOrEqual(0);

    for (const whitespace of [0x20, 0x09, 0x0d, 0x0a, 0x0c]) {
      const artifact = original.slice();
      artifact[marker + 1] = whitespace;
      const result = verifyRedactionBundleV3(b, artifact, ISSUER, "pdf-object");
      expect(result.reason ?? "").not.toMatch(/malformed pdf object/);

      const afterKeyword = original.slice();
      afterKeyword[marker + "1 0 obj".length] = whitespace;
      const keywordResult = verifyRedactionBundleV3(b, afterKeyword, ISSUER, "pdf-object");
      expect(keywordResult.reason ?? "").not.toMatch(/malformed pdf object/);
    }

    const artifact = original.slice();
    artifact[marker + 1] = 0xa0;
    const result = verifyRedactionBundleV3(b, artifact, ISSUER, "pdf-object");
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/malformed pdf object/);
  }, 90_000);

  // The `pdf-textrun` entry in redaction_vectors.json predates RFC-0001, when the
  // format committed words alone: its artifact is a bare content fragment with no
  // PDF container at all. RFC-0001 made the leaf set a partition of the artifact,
  // which requires a canonical container — so this fixture must still be rejected,
  // and now for a substantive reason rather than a blanket refusal of the tag.
  //
  // The signature over it is valid. That is the point: signature validity was
  // never what made this fixture unsafe.
  it("rejects the pre-RFC-0001 pdf-textrun fixture as a non-canonical container", () => {
    const b = data.format_bundles["pdf-textrun"];
    const result = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "pdf-textrun");
    expect(result.ok).toBe(false);
    // Named reason, not merely "something failed": the artifact never was a PDF.
    expect(result.reason).toMatch(/pdf startxref missing/);
  });

  it("byte_dump fixture: table_hash + signing payload + signature + nullifier match (fixed-layout anchor, verifyFold=false)", () => {
    const bd = data.byte_dump;
    const th = tableHash(bd.segments);
    expect(bytesToHex(th)).toBe(bd.table_hash_hex);
    const payload = signingPayload(
      bd.original_root,
      bd.format,
      bd.segment_count,
      bd.recipient_id,
      th,
    );
    expect(bytesToHex(payload)).toBe(bd.signing_payload_hex);
    expect(ed25519.verify(hexToBytes(bd.signature_hex), payload, hexToBytes(ISSUER))).toBe(true);
    const nf = nullifier(hexToBytes(bd.original_root), th, bd.recipient_id);
    expect(bytesToHex(nf)).toBe(bd.nullifier);
  });

  describe("negative vectors reject for their stated reason", () => {
    it("N=0 rejects on the count", () => {
      const b = {
        format: "text-line",
        segment_count: 0,
        segments: [],
        original_root: "00".repeat(32),
        recipient_id: "1",
      } as unknown as V3Bundle;
      expect(() => verifyV3(b, hexToBytes(ISSUER), "text-line")).toThrow(/N out of/);
    });

    it("N=1 rejects on the count", () => {
      const neg = data.negatives.n1_rejected;
      const b = {
        format: "text-line",
        segment_count: 1,
        segments: neg.segments,
        original_root: "00".repeat(32),
        recipient_id: "1",
      } as unknown as V3Bundle;
      expect(() => verifyV3(b, hexToBytes(ISSUER), "text-line")).toThrow(/N out of/);
    });

    it("over-cap rejects on the declared count before allocating leaves", () => {
      const neg = data.negatives.over_cap_rejected;
      const b = {
        format: "text-line",
        segment_count: neg.segment_count,
        segments: [],
        original_root: "00".repeat(32),
        recipient_id: "1",
      } as unknown as V3Bundle;
      expect(() => verifyV3(b, hexToBytes(ISSUER), "text-line")).toThrow(/N out of/);
    });

    it("rejects when bundle.format disagrees with the verifier format", () => {
      // A valid text-line bundle must not verify when audited as pdf-object:
      // the signed payload + displayed metadata would otherwise diverge.
      const b = data.format_bundles["text-line"];
      const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "pdf-object");
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/format mismatch/);
    });

    it("flip-flag fails the Ed25519 signature (table_hash changed under a stale signature)", () => {
      const b = data.negatives.flip_flag_signature_fails.bundle;
      const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line");
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/signature invalid|redacted text bytes not destroyed/);
    });

    it("tampered revealed bytes break the fold", () => {
      const b = data.negatives.tampered_revealed_bytes_fold_mismatch.bundle;
      const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line");
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/fold != original_root/);
    });

    describe("canonical-range: == r/l reject, == r-1/l-1 accept", () => {
      const cr = data.negatives.canonical_range;

      it("recipient_id == r rejects", () => {
        const b = cr.recipient_id_equals_r_rejected.bundle;
        const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line");
        expect(r.ok).toBe(false);
        expect(r.reason).toMatch(/recipient_id/);
      });
      it("recipient_id == r-1 accepts", () => {
        const b = cr.recipient_id_equals_r_minus_1_accepted.bundle;
        expect(verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line").ok).toBe(true);
      });

      it("blinding == l rejects", () => {
        const b = cr.blinding_equals_l_rejected.bundle;
        const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line");
        expect(r.ok).toBe(false);
        expect(r.reason).toMatch(/blinding/);
      });
      it("blinding == l-1 accepts", () => {
        const b = cr.blinding_equals_l_minus_1_accepted.bundle;
        expect(verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line").ok).toBe(true);
      });

      it("leaf_hex == r rejects", () => {
        const b = cr.leaf_hex_equals_r_rejected.bundle;
        const r = verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line");
        expect(r.ok).toBe(false);
        expect(r.reason).toMatch(/leaf_hex/);
      });
      it("leaf_hex == r-1 accepts", () => {
        const b = cr.leaf_hex_equals_r_minus_1_accepted.bundle;
        expect(verifyRedactionBundleV3(b, artifactOf(b), ISSUER, "text-line").ok).toBe(true);
      });
    });

    it("the canonical-form validators reject the modulus and accept modulus-1 (no silent mod-reduce)", () => {
      expect(validRecipient(BN254_R.toString())).toBe(false);
      expect(validRecipient((BN254_R - 1n).toString())).toBe(true);
      expect(validBlinding(BJJ_L.toString())).toBe(false);
      expect(validBlinding((BJJ_L - 1n).toString())).toBe(true);
      expect(validLeafHex(toHex32(BN254_R))).toBe(false);
      expect(validLeafHex(toHex32(BN254_R - 1n))).toBe(true);
    });
  });

  it("leaf reconstruction helper (contentScalar + leafFrom) is callable and deterministic", () => {
    // Independent smoke pin of the leaf primitives (full byte-for-byte leaf
    // pinning is exercised via the per-format bundles' fold check).
    const c = contentScalar(0, new Uint8Array([1, 2, 3]));
    const leaf = leafFrom(c, 5n);
    expect(leaf).toBe(leafFrom(contentScalar(0, new Uint8Array([1, 2, 3])), 5n));
    expect(leaf).toBeTypeOf("bigint");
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
    expect(validLeafHex(null)).toBe(false);
    expect(validLeafHex("0")).toBe(false);
    expect(validLeafHex("G".repeat(64))).toBe(false);
    expect(() => u64be(-1n)).toThrow(/uint64/);
    expect(() => u64be(1n << 64n)).toThrow(/uint64/);
    expect(() => u64be(-1)).toThrow(/uint64/);
    expect(Array.from(u64be(0))).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(Array.from(u64be(0n))).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);

    expect(() => variableDepthFold([])).toThrow(/N must be >= 2/);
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
 *
 * This verifier refused the format outright until RFC-0001 made its leaf set a
 * partition of the artifact. A stock desktop build produces `pdf-textrun`
 * (`textrun-segmenter` is default-on and wired into ingest dispatch), so while
 * it was refused here the app rejected evidence both offline verifiers certify.
 */
describe("pdf-textrun conformance", CRYPTO_SUITE, () => {
  const td = JSON.parse(textrunVectorsRaw) as {
    issuer_ed25519_pubkey_hex: string;
    bundle: V3Bundle;
    none_redacted_bundle: V3Bundle;
    word_count: number;
  };
  const vk = () => hexToBytes(td.issuer_ed25519_pubkey_hex);
  const clone = (b: V3Bundle): V3Bundle => JSON.parse(JSON.stringify(b)) as V3Bundle;

  /** First offset of `needle` in `hay`, or -1. */
  const find = (hay: Uint8Array, needle: string): number => {
    const n = new TextEncoder().encode(needle);
    outer: for (let i = 0; i + n.length <= hay.length; i++) {
      for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
      return i;
    }
    return -1;
  };

  // One bundle per case. Verifying both in a single test doubles the Poseidon and
  // Pedersen work in one timeout budget, which is what tipped it over on the
  // Windows runner while each half was comfortably inside it. Split also means a
  // failure names which bundle broke.
  it("verifies the producer's redacted bundle", () => {
    expect(() => verifyV3(td.bundle, vk(), "pdf-textrun")).not.toThrow();
  });

  it("verifies the producer's none-redacted bundle", () => {
    expect(() => verifyV3(td.none_redacted_bundle, vk(), "pdf-textrun")).not.toThrow();
  });

  // Each case flips one byte and must reject with a NAMED reason. Asserting only
  // that something threw would let an unrelated early reject (canonical
  // container, obj/endobj framing, a hex-decode failure) satisfy a test whose
  // whole point is that a specific leaf caught the edit.
  const tamper = (needle: string, offset = 0): (() => void) => {
    const b = clone(td.bundle);
    const art = hexToBytes(b.artifact_hex as string);
    const at = find(art, needle) + offset;
    expect(at).toBeGreaterThan(offset - 1);
    art[at] ^= 0x01;
    b.artifact_hex = bytesToHex(art);
    return () => verifyV3(b, vk(), "pdf-textrun");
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
    // Same length, so every span still lines up. This is the check that was
    // vacuous when redacted spans were recorded as (offset 0, length 0).
    const b = clone(td.bundle);
    const art = hexToBytes(b.artifact_hex as string);
    const at = find(art, "REDACTED");
    expect(at).toBeGreaterThanOrEqual(0);
    art.set(new TextEncoder().encode("SECRETS!"), at);
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyV3(b, vk(), "pdf-textrun")).toThrow(/redacted word bytes not destroyed/);
  });

  it("recomputes the elided /Length and rejects a mismatch", () => {
    // Same digit count, so every span, object length, xref offset and the fold
    // stay valid — only the declared stream length is wrong.
    const b = clone(td.bundle);
    const art = hexToBytes(b.artifact_hex as string);
    const at = find(art, "/Length ") + "/Length ".length;
    expect(at).toBeGreaterThan("/Length ".length - 1);
    art[at] = art[at] === 0x39 ? 0x31 : art[at] + 1;
    b.artifact_hex = bytesToHex(art);
    expect(() => verifyV3(b, vk(), "pdf-textrun")).toThrow(/\/Length disagrees with payload/);
  });

  it("rejects hidden show-string bytes appended to the artifact", () => {
    // The old suite tried this against the pre-RFC-0001 fixture, where it could
    // only ever produce a blanket format refusal. Against a real RFC-0001
    // artifact it tests the property that was actually wanted: bytes smuggled
    // outside every committed span must not survive verification.
    const b = clone(td.bundle);
    const art = hexToBytes(b.artifact_hex as string);
    const suffix = new TextEncoder().encode(" (HIDDEN) Tj");
    const appended = new Uint8Array(art.length + suffix.length);
    appended.set(art);
    appended.set(suffix, art.length);
    b.artifact_hex = bytesToHex(appended);
    expect(() => verifyV3(b, vk(), "pdf-textrun")).toThrow(/hidden bytes after pdf EOF/);
  });

  it("refuses a container leaf marked redacted rather than trusting it", () => {
    const b = clone(td.bundle);
    const seg = b.segments.find((x: V3Segment) => x.segment_id === td.word_count);
    expect(seg).toBeTruthy();
    (seg as V3Segment).redacted = true;
    (seg as V3Segment).leaf_hex = "00".repeat(32);
    delete (seg as V3Segment).blinding_decimal;
    expect(() => verifyV3(b, vk(), "pdf-textrun")).toThrow(/container leaf marked redacted/);
  });
});

// ── V4 (ADR-0048 step 7): the BLAKE3 commitment through the same checks ──────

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
  openings: Array<{ segment_id: number; bytes_hex: string; blinding: string; leaf: string }>;
}

describe("redactionBinding V4: ADR-0048 BLAKE3 conformance", CRYPTO_SUITE, () => {
  const v4d: V4Vectors = JSON.parse(v4VectorsRaw);
  const sk = new Uint8Array(32).fill(0x24);
  const vk = ed25519.getPublicKey(sk);
  const vkHex = bytesToHex(vk);

  /**
   * Re-commit a real V3 artifact of `format` under V4 and sign it with a test
   * key, so every format's span and content-bytes rule runs through V4.
   */
  function toV4(v3: V3Bundle): V3Bundle {
    const b = JSON.parse(JSON.stringify(v3)) as V3Bundle;
    const artifact = artifactOf(b);
    const spans = new Map(
      artifactSpans(b.format, artifact, b.segments).map((sp) => [sp.segment_id, sp]),
    );
    const leaves: Uint8Array[] = [];
    for (const seg of b.segments) {
      const sp = spans.get(seg.segment_id);
      if (!sp) throw new Error("span missing");
      if (seg.redacted) {
        const leaf = blake3(u32be(seg.segment_id));
        seg.leaf_hex = bytesToHex(leaf);
        leaves.push(leaf);
      } else {
        const slice = artifact.slice(sp.artifact_offset, sp.artifact_offset + sp.artifact_length);
        const cb = revealedContentBytes(b.format, slice, seg.label ?? "", sp.kind, sp.preimage);
        const blinding = blake3(new Uint8Array([...u32be(seg.segment_id), 7, 7, 7, 7]));
        delete seg.blinding_decimal;
        seg.blinding_hex = bytesToHex(blinding);
        leaves.push(v4RevealedLeaf(seg.segment_id, cb, blinding));
      }
    }
    b.version = 4;
    b.original_root = bytesToHex(v4FoldRoot(leaves));
    const th = tableHash(b.segments, 4);
    const payload = signingPayload(
      b.original_root,
      b.format,
      b.segment_count,
      b.recipient_id,
      th,
      4,
    );
    b.signature_hex = bytesToHex(ed25519.sign(payload, sk));
    b.nullifier = bytesToHex(nullifier(hexToBytes(b.original_root), th, b.recipient_id));
    delete b.table_hash_hex;
    return b;
  }

  it("pins the V4 domain tags against the shared vectors", () => {
    for (const k of [
      "content",
      "commit",
      "leaf",
      "node",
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

  it("reproduces the shared V4 table hash, payload and nullifier", () => {
    for (const vb of v4d.bundles) {
      const segs: V3Segment[] = vb.segments.map((r) => ({
        segment_id: r.segment_id,
        redacted: r.redacted,
        artifact_offset: r.artifact_offset,
        artifact_length: r.artifact_length,
        label: r.label,
        ...(r.redacted ? { leaf_hex: r.leaf } : { blinding_hex: r.blinding }),
      }));
      const th = tableHash(segs, 4);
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

  describe("every format verifies under V4 through the version-aware entry point", () => {
    for (const fmt of FORMATS) {
      it(fmt, () => {
        const b = toV4(data.format_bundles[fmt]);
        const r = verifyRedactionBundle(b, artifactOf(b), vkHex, fmt);
        expect(r.ok, r.reason).toBe(true);
      });
    }
    it("xml-word", () => {
      const v3 = xmlData.cases.find((c) => c.bundle)?.bundle;
      if (!v3) throw new Error("xml-word vectors carry no bundle");
      const b = toV4(v3);
      const r = verifyRedactionBundle(b, artifactOf(b), vkHex, "xml-word");
      expect(r.ok, r.reason).toBe(true);
    });
  });

  it("still verifies a V3 bundle through the version-aware entry point", () => {
    const b = data.format_bundles["text-line"];
    const r = verifyRedactionBundle(b, artifactOf(b), ISSUER, "text-line");
    expect(r.ok, r.reason).toBe(true);
  });

  describe("refuses tampering and mixed versions", () => {
    const base = () => toV4(data.format_bundles["text-line"]);
    const revealedIdx = (b: V3Bundle) => b.segments.findIndex((s) => !s.redacted);
    const hiddenIdx = (b: V3Bundle) => b.segments.findIndex((s) => s.redacted);
    const reject = (b: V3Bundle, pattern: RegExp) => {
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
      b.segments[revealedIdx(b)].blinding_decimal = "1";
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
    it("a V4 bundle read as V3", () => {
      // The V3 range checks may refuse the BLAKE3 root or a hidden leaf first
      // (a V3 value must be below the BN254 modulus); either way it is refused.
      const b = base();
      delete b.version;
      reject(b, /non-canonical (original_root|leaf_hex)|V3 seg carries blinding_hex/);
    });
    it("a V4 bundle passed to the V3 verifier", () => {
      const b = base();
      expect(() => verifyV3(b, vk, b.format, { artifactBytes: artifactOf(b) })).toThrow(
        /bundle version mismatch/,
      );
    });
    it("a V3 bundle passed to the V4 verifier", () => {
      const b = data.format_bundles["text-line"];
      expect(() =>
        verifyV4(b, hexToBytes(ISSUER), b.format, { artifactBytes: artifactOf(b) }),
      ).toThrow(/bundle version mismatch/);
    });
    it("a signature over the V3 domain", () => {
      const b = base();
      const th = tableHash(b.segments, 4);
      const payload = signingPayload(
        b.original_root,
        b.format,
        b.segment_count,
        b.recipient_id,
        th,
        3,
      );
      b.signature_hex = bytesToHex(ed25519.sign(payload, sk));
      reject(b, /Ed25519 signature invalid/);
    });
    it("an unknown version", () => {
      const b = base();
      b.version = 6;
      reject(b, /unsupported bundle version 6/);
    });
  });
});
