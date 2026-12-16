// SPDX-License-Identifier: Apache-2.0

/**
 * Tests for offline record-existence verification (ADR-0048 step 4).
 *
 * The evidence is the producer crate's own: record index 1 of the size-5 tree
 * in `snapshot_tree_vectors.json`, under the signed checkpoint in
 * `checkpoint_v6_vectors.json` (same root, same path). "Verifies" here means
 * the bytes the Rust verifier accepts, not a locally contrived pass.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import treeVectorsRaw from "../../../../../verifiers/test_vectors/snapshot_tree_vectors.json?raw";
import v6VectorsRaw from "../../../../../verifiers/test_vectors/checkpoint_v6_vectors.json?raw";
import {
  clearStoredAdminKey,
  clearStoredApiKey,
  setStoredAdminKey,
  setStoredApiKey,
} from "../storage";
import {
  WINDOW_BOUNDS_INCLUSIVE,
  coversSigningTime,
  getCheckpointBundle,
  verifyRecordExistence,
  type CheckpointAuthoritiesResponse,
  type CheckpointAuthorityEntry,
  type MonitorProofResponse,
} from "./monitor";

const v6 = JSON.parse(v6VectorsRaw).base as {
  shard_id: string;
  snapshot_root: string;
  size: number;
  signed_at_unix: number;
  prior_root: string;
  blake3_smt_root: string;
  key_id: string;
  signature: string;
  trusted_public_key: string;
  record_leaf: string;
  record_index: number;
  record_siblings: string[];
  record_bits: number[];
};
const tree = JSON.parse(treeVectorsRaw) as {
  trees: {
    root: string;
    paths: { index: number; content_hash: string; original_root: string }[];
  }[];
};
const record = (() => {
  const t = tree.trees.find((x) => x.root === v6.snapshot_root);
  const p = t?.paths.find((x) => x.index === v6.record_index);
  if (!p) throw new Error("fixture record missing");
  return p;
})();

const OTHER_KEY = "07".repeat(64);

/** Longhand on purpose: an implicit cast would hide a renamed wire field. */
function witness(): MonitorProofResponse {
  return {
    contentHash: record.content_hash,
    proofId: "proof-1",
    shardId: v6.shard_id,
    originalRoot: record.original_root,
    recordLeaf: v6.record_leaf,
    recordIndex: String(v6.record_index),
    recordSiblings: [...v6.record_siblings],
    recordBits: [...v6.record_bits],
    checkpoint: {
      checkpointId: "1",
      formatVersion: "3",
      shardId: v6.shard_id,
      snapshotRoot: v6.snapshot_root,
      size: String(v6.size),
      signedAtUnix: String(v6.signed_at_unix),
      priorRoot: v6.prior_root,
      blake3SmtRoot: v6.blake3_smt_root,
      pqSuite: "slh-dsa-sha2-256s",
      keyIdHex: v6.key_id,
      signatureHex: v6.signature,
    },
    // The verdict must not depend on this: it is false throughout.
    serverReportsValid: false,
    anchoring: "unanchored",
  };
}

const entry = (o: Partial<CheckpointAuthorityEntry> = {}): CheckpointAuthorityEntry => ({
  keyIdHex: v6.key_id,
  publicKeyHex: v6.trusted_public_key,
  source: "pinned",
  validFrom: null,
  validUntil: null,
  ...o,
});

const anchors = (
  entries: CheckpointAuthorityEntry[],
  overrides: Partial<CheckpointAuthoritiesResponse> = {},
): CheckpointAuthoritiesResponse => ({
  suite: "slh-dsa-sha2-256s",
  windowBounds: WINDOW_BOUNDS_INCLUSIVE,
  selfReported: true,
  entries,
  ...overrides,
});

/** Stub the keys endpoint without touching `apiFetch`'s own behaviour. */
function serveAnchors(body: CheckpointAuthoritiesResponse) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

afterEach(() => {
  vi.restoreAllMocks();
  clearStoredApiKey();
  clearStoredAdminKey();
});

describe("coversSigningTime", () => {
  it("treats both bounds as inclusive and a null bound as unbounded", () => {
    const e = entry({ validFrom: 100, validUntil: 200 });
    expect(coversSigningTime(e, 100n)).toBe(true);
    expect(coversSigningTime(e, 200n)).toBe(true);
    expect(coversSigningTime(e, 99n)).toBe(false);
    expect(coversSigningTime(e, 201n)).toBe(false);
    expect(coversSigningTime(entry({ validUntil: 50 }), 1n)).toBe(true);
    expect(coversSigningTime(entry({ validFrom: 50 }), 49n)).toBe(false);
  });
});

describe("verifyRecordExistence", () => {
  it("verifies producer evidence under a self-reported key, without the server's verdict", async () => {
    serveAnchors(anchors([entry({ publicKeyHex: OTHER_KEY, keyIdHex: "00".repeat(32) }), entry()]));
    const out = await verifyRecordExistence(witness());
    expect(out).toMatchObject({ valid: true, reason: null, anchorWasSelfReported: true });
    expect(out.verifiedUnder).toEqual({ keyIdHex: v6.key_id, publicKeyHex: v6.trusted_public_key });
    expect(out.serverReportsValid).toBe(false);
  });

  it("reports a fetched key as self-reported even if the node claims otherwise", async () => {
    serveAnchors(anchors([entry()], { selfReported: false }));
    const out = await verifyRecordExistence(witness());
    expect(out.valid).toBe(true);
    expect(out.anchorWasSelfReported).toBe(true);
  });

  it("uses an out-of-band key without fetching the node's keys", async () => {
    const fetchSpy = serveAnchors(anchors([]));
    const out = await verifyRecordExistence(witness(), {
      publicKeyHex: v6.trusted_public_key.toUpperCase(),
    });
    expect(out).toMatchObject({ valid: true, anchorWasSelfReported: false });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refuses when no key carries the signer's key ID, even under a lying label", async () => {
    serveAnchors(anchors([entry({ publicKeyHex: OTHER_KEY })]));
    const out = await verifyRecordExistence(witness());
    expect(out).toMatchObject({ valid: false, reason: "no-key-for-signer" });
    const pinned = await verifyRecordExistence(witness(), { publicKeyHex: OTHER_KEY });
    expect(pinned.reason).toBe("no-key-for-signer");
  });

  it("applies a key's window at the checkpoint's signing time, inclusively", async () => {
    const at = v6.signed_at_unix;
    serveAnchors(anchors([entry({ validFrom: at, validUntil: at })]));
    expect((await verifyRecordExistence(witness())).valid).toBe(true);
    vi.restoreAllMocks();
    serveAnchors(anchors([entry({ validUntil: at - 1 })]));
    expect((await verifyRecordExistence(witness())).reason).toBe("key-out-of-window");
  });

  it("refuses an unknown window convention, an empty set, and another suite", async () => {
    serveAnchors(anchors([entry()], { windowBounds: "half-open" }));
    expect((await verifyRecordExistence(witness())).reason).toBe("unknown-window-bounds");
    vi.restoreAllMocks();
    serveAnchors(anchors([]));
    expect((await verifyRecordExistence(witness())).reason).toBe("no-authorities");
    vi.restoreAllMocks();
    serveAnchors(anchors([entry()], { suite: "bjj-eddsa-poseidon" }));
    expect((await verifyRecordExistence(witness())).reason).toBe("no-authorities");
  });

  it("refuses Poseidon-era or other-suite evidence by name", async () => {
    const w = witness();
    w.checkpoint.formatVersion = "2";
    expect((await verifyRecordExistence(w, { publicKeyHex: v6.trusted_public_key })).reason).toBe(
      "unsupported-checkpoint",
    );
  });

  it("binds the leaf to the record's own content hash and root", async () => {
    const w = witness();
    w.originalRoot = w.originalRoot.slice(0, 63) + (w.originalRoot.endsWith("0") ? "1" : "0");
    expect((await verifyRecordExistence(w, { publicKeyHex: v6.trusted_public_key })).reason).toBe(
      "leaf-mismatch",
    );
  });

  it("refuses a checkpoint for another shard", async () => {
    const w = witness();
    w.shardId = "other";
    expect((await verifyRecordExistence(w, { publicKeyHex: v6.trusted_public_key })).reason).toBe(
      "shard-mismatch",
    );
  });

  it("refuses non-canonical hex instead of normalising it", async () => {
    const w = witness();
    w.recordLeaf = w.recordLeaf.toUpperCase();
    expect((await verifyRecordExistence(w, { publicKeyHex: v6.trusted_public_key })).reason).toBe(
      "malformed-field",
    );
  });

  it("reports the producer's reason for a broken path or signature", async () => {
    const pin = { publicKeyHex: v6.trusted_public_key };
    const badPath = witness();
    badPath.recordSiblings[0] = "00".repeat(32);
    expect((await verifyRecordExistence(badPath, pin)).reason).toBe("record:root_mismatch");

    const badTime = witness();
    badTime.checkpoint.signedAtUnix = String(v6.signed_at_unix + 1);
    expect((await verifyRecordExistence(badTime, pin)).reason).toBe("signature:invalid_signature");
  }, 60_000);
});

describe("getCheckpointBundle credential selection", () => {
  const SESSION_HEX = "ab".repeat(32);

  function serveBundle() {
    return vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ schema: "olympus-checkpoint-bundle/v9" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  }

  function sentHeaders(fetchSpy: ReturnType<typeof serveBundle>): Record<string, string> {
    const init = fetchSpy.mock.calls[fetchSpy.mock.calls.length - 1][1] as RequestInit;
    return init.headers as Record<string, string>;
  }

  it("stored admin key equal to the session key goes as x-api-key, not x-admin-key", async () => {
    // First-operator setup stores the raw `oly_…` key in both slots; the
    // session getter strips the prefix, the admin copy retains it.
    setStoredApiKey(`oly_${SESSION_HEX}`);
    setStoredAdminKey(`oly_${SESSION_HEX}`);
    const fetchSpy = serveBundle();
    await getCheckpointBundle("cp-1");
    const headers = sentHeaders(fetchSpy);
    expect(headers["x-api-key"]).toBe(SESSION_HEX);
    expect(headers["x-admin-key"]).toBeUndefined();
  });

  it("a distinct stored operator key keeps the x-admin-key path", async () => {
    setStoredApiKey(`oly_${SESSION_HEX}`);
    setStoredAdminKey("distinct-operator-env-key");
    const fetchSpy = serveBundle();
    await getCheckpointBundle("cp-1");
    const headers = sentHeaders(fetchSpy);
    expect(headers["x-admin-key"]).toBe("distinct-operator-env-key");
    expect(headers["x-api-key"]).toBeUndefined();
  });

  it("with no session, the stored operator key is the fallback", async () => {
    setStoredAdminKey("operator-env-key");
    const fetchSpy = serveBundle();
    await getCheckpointBundle("cp-1");
    const headers = sentHeaders(fetchSpy);
    expect(headers["x-admin-key"]).toBe("operator-env-key");
    expect(headers["x-api-key"]).toBeUndefined();
  });

  it("session-only sends x-api-key", async () => {
    setStoredApiKey(`oly_${SESSION_HEX}`);
    const fetchSpy = serveBundle();
    await getCheckpointBundle("cp-1");
    const headers = sentHeaders(fetchSpy);
    expect(headers["x-api-key"]).toBe(SESSION_HEX);
    expect(headers["x-admin-key"]).toBeUndefined();
  });
});
