// SPDX-License-Identifier: Apache-2.0

/**
 * Rust-to-browser conformance for the **ADR-0048 step 5 V5 redaction bundle**:
 * the producer's segment table and nullifier, the payload under the `:V5`
 * domain and an SLH-DSA-SHA2-256s issuer signature.
 *
 * Drives the shared `redaction_v5_bundle_vectors.json` (written by the Rust
 * producer, also run by `verifiers/javascript/test_redaction.js` and the
 * offline Rust verifier) and mirrors the reference JS rejects, reason for
 * reason, so the in-app auditor cannot drift from the other two.
 */
import { describe, expect, it } from "vitest";

import v5VectorsRaw from "../../../../verifiers/test_vectors/redaction_v5_bundle_vectors.json?raw";

import {
  DOMAIN_TAGS_V5,
  REDACTION_PQ_SUITE,
  bytesToHex,
  hexToBytes,
  nullifier,
  redactionPqKeyId,
  signingPayload,
  tableHash,
  verifyRedactionBundle,
  verifyV5,
  type RedactionBundle,
} from "./redactionBinding";

interface V5Case {
  name: string;
  bundle: RedactionBundle & { artifact_hex: string };
  payload_hex: string;
  table_hash_hex: string;
}

interface V5Vectors {
  suite: string;
  issuer_public_key_hex: string;
  issuer_key_id_hex: string;
  cases: V5Case[];
}

const v5 = JSON.parse(v5VectorsRaw) as V5Vectors;
const PIN = hexToBytes(v5.issuer_public_key_hex);
const CRYPTO_SUITE = { timeout: 60_000 };

const clone = (b: RedactionBundle): RedactionBundle =>
  JSON.parse(JSON.stringify(b)) as RedactionBundle;
const mutate = (fn: (b: RedactionBundle) => void): RedactionBundle => {
  const b = clone(v5.cases[1].bundle);
  fn(b);
  return b;
};
const verifyPinned = (b: RedactionBundle) => verifyV5(b, [PIN], b.format);

describe("redactionBinding V5: ADR-0048 step 5 SLH-DSA conformance", CRYPTO_SUITE, () => {
  it("pins the suite, domains and issuer key ID against the shared vectors", () => {
    expect(v5.suite).toBe(REDACTION_PQ_SUITE);
    expect(DOMAIN_TAGS_V5).toEqual({
      bundle: "OLY:REDACTION_BUNDLE:V5",
      keyId: "OLY:REDACTION:PQ:KEY:V1",
      signature: "OLY:REDACTION:PQ:V1",
    });
    expect(PIN.length).toBe(64);
    expect(bytesToHex(redactionPqKeyId(PIN))).toBe(v5.issuer_key_id_hex);
    expect(v5.cases.map((c) => c.name)).toEqual([
      "pdf-textrun",
      "xml-word",
      "text-line",
      "pdf-object",
      "pdf-xref-stream",
      "ooxml-part",
      "ooxml-word",
    ]);
  });

  it("reproduces each case's table hash and V5 payload", () => {
    for (const c of v5.cases) {
      const b = c.bundle;
      const th = tableHash(b.segments);
      expect(bytesToHex(th), c.name).toBe(c.table_hash_hex);
      const payload = signingPayload(
        b.original_root,
        b.format,
        b.segment_count,
        b.recipient_id,
        th,
      );
      expect(bytesToHex(payload), c.name).toBe(c.payload_hex);
    }
  });

  it("verifies each producer bundle under the pinned key", () => {
    for (const c of v5.cases) {
      expect(() => verifyPinned(c.bundle), c.name).not.toThrow();
    }
  });

  it("verifies through the version-aware entry point with a hex pin", () => {
    const c = v5.cases[0];
    const artifact = hexToBytes(c.bundle.artifact_hex);
    expect(
      verifyRedactionBundle(c.bundle, artifact, c.bundle.format, [v5.issuer_public_key_hex]),
    ).toEqual({ ok: true });
    const unpinned = verifyRedactionBundle(c.bundle, artifact, c.bundle.format, []);
    expect(unpinned.ok).toBe(false);
    expect(unpinned.reason).toMatch(/slh_dsa key_id not pinned/);
  });

  it("refuses an unpinned or different key", () => {
    const base = v5.cases[1].bundle;
    expect(() => verifyV5(base, [], base.format)).toThrow(/slh_dsa key_id not pinned/);
    const other = new Uint8Array(PIN);
    other[63] ^= 1;
    expect(() => verifyV5(base, [other], base.format)).toThrow(/slh_dsa key_id not pinned/);
    expect(() => verifyV5(base, ["ab".repeat(32)], base.format)).toThrow(/must be 64 bytes/);
  });

  it("refuses every other version, the retired V3 and V4 included", () => {
    expect(() => verifyPinned(mutate((b) => (b.version = 4)))).toThrow(/not a V5 bundle/);
    const c = v5.cases[1];
    const artifact = hexToBytes(c.bundle.artifact_hex);
    for (const version of [undefined, 3, 4, 6]) {
      const b = mutate((x) => {
        if (version === undefined) delete x.version;
        else x.version = version;
      });
      const r = verifyRedactionBundle(b, artifact, b.format, [PIN]);
      expect(r.ok, String(version)).toBe(false);
      expect(r.reason).toBe("unsupported bundle version " + String(version));
    }
  });

  it("rejects a malformed signature block", () => {
    expect(() => verifyPinned(mutate((b) => delete b.slh_dsa))).toThrow(
      /V5 bundle missing slh_dsa/,
    );
    expect(() => verifyPinned(mutate((b) => (b.slh_dsa!.suite = "ed25519")))).toThrow(
      /unsupported slh_dsa suite/,
    );
    expect(() =>
      verifyPinned(mutate((b) => (b.slh_dsa!.key_id_hex = b.slh_dsa!.key_id_hex.toUpperCase()))),
    ).toThrow(/non-canonical slh_dsa key_id_hex/);
    expect(() =>
      verifyPinned(
        mutate((b) => (b.slh_dsa!.signature_hex = b.slh_dsa!.signature_hex.slice(0, 128))),
      ),
    ).toThrow(/non-canonical slh_dsa signature_hex/);
  });

  it("rejects a tampered signature, nullifier or partition flag", () => {
    expect(() =>
      verifyPinned(
        mutate((b) => {
          const sig = b.slh_dsa!.signature_hex;
          const last = sig.at(-1) === "0" ? "1" : "0";
          b.slh_dsa!.signature_hex = sig.slice(0, -1) + last;
        }),
      ),
    ).toThrow(/SLH-DSA signature invalid/);
    expect(() => verifyPinned(mutate((b) => (b.nullifier = "0".repeat(64))))).toThrow(
      /nullifier mismatch/,
    );
    // Re-addressed to another recipient with the nullifier recomputed to match:
    // only the signature can catch it.
    const replay = mutate((b) => {
      b.recipient_id = "99999";
      const th = tableHash(b.segments);
      b.nullifier = bytesToHex(nullifier(hexToBytes(b.original_root), th, b.recipient_id));
    });
    expect(() => verifyPinned(replay)).toThrow(/SLH-DSA signature invalid/);
    // A flipped flag changes the table hash; the fold catches it first, so
    // check the signature alone with the fold off.
    const flipped = mutate((b) => {
      const s = b.segments.find((seg) => !seg.redacted)!;
      s.redacted = true;
      s.leaf_hex = s.blinding_hex;
      delete s.blinding_hex;
    });
    expect(() => verifyV5(flipped, [PIN], flipped.format, { verifyFold: false })).toThrow(
      /SLH-DSA signature invalid/,
    );
  });
});
