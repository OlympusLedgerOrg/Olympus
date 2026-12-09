// SPDX-License-Identifier: Apache-2.0

/**
 * Tests for offline record-existence verification (ADR-0045 step 4).
 *
 * The witness and the valid authority key come from the Rust-generated
 * fixture `verifiers/test_vectors/snapshot_vectors.json`, so "verifies" here
 * means the same bytes the production Rust verifier accepts — not a locally
 * contrived pass.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import snapshotVectorsRaw from "../../../../../verifiers/test_vectors/snapshot_vectors.json?raw";
import {
  CHECKPOINT_AUTHORITY_ROLE,
  WINDOW_BOUNDS_INCLUSIVE,
  coversSigningTime,
  verifyRecordExistence,
  type CheckpointAuthorityEntry,
  type CheckpointAuthoritiesResponse,
  type MonitorProofResponse,
} from "./monitor";

interface Vector {
  name: string;
  expect_valid: boolean;
  content_hash: string;
  original_root: string;
  snapshot_root: string;
  snapshot_index: number;
  snapshot_size: number;
  path_elements_hex: string[];
  path_indices: number[];
  signature_r8x: string;
  signature_r8y: string;
  signature_s: string;
  signed_at_unix: number | null;
}
const fixture = JSON.parse(snapshotVectorsRaw) as {
  authority_pubkey_x: string;
  authority_pubkey_y: string;
  vectors: Vector[];
};

const AUTHORITY = { x: fixture.authority_pubkey_x, y: fixture.authority_pubkey_y };

function vec(name: string): Vector {
  const v = fixture.vectors.find((c) => c.name === name);
  if (!v) throw new Error(`fixture vector ${name} missing`);
  return v;
}

/** Longhand on purpose: an implicit cast would hide a renamed wire field. */
function witnessFrom(v: Vector): MonitorProofResponse {
  return {
    contentHash: v.content_hash,
    proofId: "proof-1",
    shardId: "files",
    originalRoot: v.original_root,
    snapshotRoot: v.snapshot_root,
    snapshotIndex: v.snapshot_index,
    snapshotSize: v.snapshot_size,
    pathElementsHex: v.path_elements_hex,
    pathIndices: v.path_indices,
    signatureR8x: v.signature_r8x,
    signatureR8y: v.signature_r8y,
    signatureS: v.signature_s,
    signedAtUnix: v.signed_at_unix,
    serverReportsValid: true,
  };
}

const anchors = (
  entries: CheckpointAuthorityEntry[],
  overrides: Partial<CheckpointAuthoritiesResponse> = {},
): CheckpointAuthoritiesResponse => ({
  role: CHECKPOINT_AUTHORITY_ROLE,
  windowBounds: WINDOW_BOUNDS_INCLUSIVE,
  selfReported: true,
  entries,
  ...overrides,
});

const entry = (o: Partial<CheckpointAuthorityEntry> = {}): CheckpointAuthorityEntry => ({
  pubkey: AUTHORITY,
  role: CHECKPOINT_AUTHORITY_ROLE,
  validFrom: null,
  validUntil: null,
  ...o,
});

/** Stub the anchors endpoint without touching `apiFetch`'s own behaviour. */
function serveAnchors(body: CheckpointAuthoritiesResponse) {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("coversSigningTime", () => {
  it("treats both bounds as inclusive, matching the server's declared convention", () => {
    const e = entry({ validFrom: 100, validUntil: 200 });
    expect(coversSigningTime(e, 100)).toBe(true);
    expect(coversSigningTime(e, 200)).toBe(true);
    expect(coversSigningTime(e, 99)).toBe(false);
    expect(coversSigningTime(e, 201)).toBe(false);
  });

  it("treats a null bound as unbounded on that side only", () => {
    expect(coversSigningTime(entry({ validFrom: null, validUntil: 50 }), 1)).toBe(true);
    expect(coversSigningTime(entry({ validFrom: null, validUntil: 50 }), 51)).toBe(false);
    expect(coversSigningTime(entry({ validFrom: 50, validUntil: null }), 1e9)).toBe(true);
    expect(coversSigningTime(entry({ validFrom: 50, validUntil: null }), 49)).toBe(false);
  });

  it("admits a V1 row (no signing time) only under a fully unbounded anchor", () => {
    expect(coversSigningTime(entry(), null)).toBe(true);
    expect(coversSigningTime(entry({ validFrom: 1 }), null)).toBe(false);
    expect(coversSigningTime(entry({ validUntil: 1 }), null)).toBe(false);
  });

  it("is fail-closed on role: another role's key never signs a snapshot", () => {
    expect(coversSigningTime(entry({ role: "credential_authority" }), 100)).toBe(false);
    expect(coversSigningTime(entry({ role: "revocation_authority" }), 100)).toBe(false);
    expect(coversSigningTime(entry({ role: "" }), 100)).toBe(false);
  });
});

describe("verifyRecordExistence", () => {
  it("verifies a real Rust-generated witness under an in-window anchor", async () => {
    const v = vec("v2_timestamped");
    serveAnchors(anchors([entry({ validFrom: v.signed_at_unix, validUntil: v.signed_at_unix })]));
    const out = await verifyRecordExistence(witnessFrom(v));
    expect(out.valid).toBe(true);
    expect(out.reason).toBeNull();
    expect(out.verifiedUnder).toEqual(AUTHORITY);
    expect(out.anchorWasSelfReported).toBe(true);
  });

  it("reports the anchor as not self-reported when one is pinned out-of-band", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    const out = await verifyRecordExistence(witnessFrom(vec("v2_timestamped")), {
      authority: AUTHORITY,
    });
    expect(out.valid).toBe(true);
    expect(out.anchorWasSelfReported).toBe(false);
    // A pinned anchor must not consult the audited node at all.
    expect(spy).not.toHaveBeenCalled();
  });

  it("still calls a node-fetched anchor self-reported when the node says otherwise", async () => {
    // Provenance is derived from where the key came from, never from the
    // node's own flag — otherwise a node could have the UI present its own
    // key as pinned out-of-band.
    const v = vec("v2_timestamped");
    serveAnchors(
      anchors([entry({ validFrom: v.signed_at_unix, validUntil: v.signed_at_unix })], {
        selfReported: false,
      }),
    );
    const out = await verifyRecordExistence(witnessFrom(v));
    expect(out.valid).toBe(true);
    expect(out.anchorWasSelfReported).toBe(true);
  });

  it("refuses a witness signed outside every anchor's window", async () => {
    const v = vec("v2_timestamped");
    serveAnchors(anchors([entry({ validFrom: (v.signed_at_unix ?? 0) + 1 })]));
    const out = await verifyRecordExistence(witnessFrom(v));
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("no-authority-in-window");
  });

  it("refuses when the only anchor carries a different role", async () => {
    const v = vec("v2_timestamped");
    serveAnchors(anchors([entry({ role: "credential_authority" })]));
    const out = await verifyRecordExistence(witnessFrom(v));
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("no-authority-in-window");
  });

  it("refuses an empty anchor set rather than defaulting to trust", async () => {
    serveAnchors(anchors([]));
    const out = await verifyRecordExistence(witnessFrom(vec("v2_timestamped")));
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("no-authorities");
  });

  it("refuses an unrecognised window-bounds convention rather than guessing", async () => {
    serveAnchors(anchors([entry()], { windowBounds: "half_open" }));
    const out = await verifyRecordExistence(witnessFrom(vec("v2_timestamped")));
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("unknown-window-bounds");
  });

  it("accepts when one of several in-window anchors verifies (rotation overlap)", async () => {
    const wrong = { x: fixture.authority_pubkey_x, y: fixture.authority_pubkey_x };
    serveAnchors(anchors([entry({ pubkey: wrong }), entry()]));
    const out = await verifyRecordExistence(witnessFrom(vec("v2_timestamped")));
    expect(out.valid).toBe(true);
    expect(out.verifiedUnder).toEqual(AUTHORITY);
  });

  it("does not inherit the server's verdict — a bad witness fails though the server says valid", async () => {
    const v = vec("neg_tampered_sibling");
    serveAnchors(anchors([entry()]));
    const w = witnessFrom(v);
    w.serverReportsValid = true;
    const out = await verifyRecordExistence(w);
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("root-mismatch");
    // Surfaced for comparison, never consulted.
    expect(out.serverReportsValid).toBe(true);
  });

  it("verifies though the server says invalid — the recomputation is authoritative", async () => {
    serveAnchors(anchors([entry()]));
    const w = witnessFrom(vec("v2_timestamped"));
    w.serverReportsValid = false;
    const out = await verifyRecordExistence(w);
    expect(out.valid).toBe(true);
    expect(out.serverReportsValid).toBe(false);
  });

  it("rejects every negative in the fixture under a valid in-window anchor", async () => {
    for (const v of fixture.vectors.filter((c) => !c.expect_valid)) {
      serveAnchors(anchors([entry()]));
      const out = await verifyRecordExistence(witnessFrom(v));
      expect(out.valid, `${v.name} must not verify`).toBe(false);
      expect(out.reason, `${v.name} must name a reason`).not.toBeNull();
      vi.restoreAllMocks();
    }
  });
});
