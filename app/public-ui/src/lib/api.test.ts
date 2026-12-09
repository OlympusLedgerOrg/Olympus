import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiFetch,
  getDataset,
  getPublicStats,
  getRecordProof,
  getRedactionManifest,
  redactDocument,
  supportsDescribe,
  supportsRender,
  issueZkBundle,
  verifyAnchoredExistence,
  verifyDataset,
  verifyHash,
  verifyProofBundle,
  verifyZkProof,
} from "./api";
import type { RedactionFormat, ZkCircuit } from "./api";

import snapshotVectorsRaw from "../../../../verifiers/test_vectors/snapshot_vectors.json?raw";

interface SnapshotVector {
  name: string;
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
const snapshotFixture = JSON.parse(snapshotVectorsRaw) as {
  authority_pubkey_x: string;
  authority_pubkey_y: string;
  vectors: SnapshotVector[];
};

function jsonResponse(body: unknown, init: ResponseInit = { status: 200 }): Response {
  return new Response(JSON.stringify(body), {
    headers: { "content-type": "application/json" },
    ...init,
  });
}

function htmlResponse(status = 200): Response {
  return new Response(`<!DOCTYPE html><html></html>`, {
    status,
    headers: { "content-type": "text/html" },
  });
}

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("apiFetch", () => {
  it("returns parsed JSON on a 2xx response", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ ok: true, n: 7 }));
    const data = await apiFetch<{ ok: boolean; n: number }>("/x");
    expect(data).toEqual({ ok: true, n: 7 });
  });

  it("throws ApiError carrying status + detail on a JSON error body", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ detail: "no key" }, { status: 401 }));
    await expect(apiFetch("/x")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      detail: "no key",
    });
  });

  it("ApiError surfaces required_scope and granted_scopes from a 403 body", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse(
        { detail: "needs admin", required_scope: "admin", granted_scopes: ["read"] },
        { status: 403 },
      ),
    );
    try {
      await apiFetch("/x");
      throw new Error("should have thrown");
    } catch (e) {
      const err = e as ApiError;
      expect(err).toBeInstanceOf(ApiError);
      expect(err.requiredScope).toBe("admin");
      expect(err.grantedScopes).toEqual(["read"]);
    }
  });

  it("uses json.error when json.detail is missing", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ error: "boom" }, { status: 500 }));
    await expect(apiFetch("/x")).rejects.toMatchObject({ detail: "boom" });
  });

  it("returns 'Server not ready' detail when the error body is HTML (asset server)", async () => {
    vi.mocked(fetch).mockResolvedValue(htmlResponse(404));
    await expect(apiFetch("/x")).rejects.toMatchObject({
      status: 404,
      detail: expect.stringMatching(/Server not ready/),
    });
  });

  it("throws a plain Error on a 200 response with HTML body", async () => {
    vi.mocked(fetch).mockResolvedValue(htmlResponse(200));
    await expect(apiFetch("/foo")).rejects.toThrow(/Server not ready/);
  });

  it("falls back to statusText when the error body is empty", async () => {
    vi.mocked(fetch).mockResolvedValue(
      new Response("", { status: 502, statusText: "Bad Gateway" }),
    );
    await expect(apiFetch("/x")).rejects.toMatchObject({ status: 502, detail: "Bad Gateway" });
  });
});

describe("simple GET wrappers", () => {
  it("verifyHash hits /ingest/records/hash/{hash}/verify with X-API-Key header", async () => {
    const fetchSpy = vi.mocked(fetch);
    fetchSpy.mockResolvedValue(jsonResponse({ ok: true }));
    await verifyHash("deadbeef", "  oly_x  ");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0];
    expect(String(url)).toMatch(/\/ingest\/records\/hash\/deadbeef\/verify$/);
    // apiKey is trimmed before being sent
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("oly_x");
  });

  it("verifyHash omits X-API-Key when no key is passed", async () => {
    const fetchSpy = vi.mocked(fetch);
    fetchSpy.mockResolvedValue(jsonResponse({ ok: true }));
    await verifyHash("aa");
    const [, init] = fetchSpy.mock.calls[0];
    expect(init?.headers as Record<string, string>).not.toHaveProperty("X-API-Key");
  });

  it("getRecordProof hits /ingest/records/{proofId}", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ proof_id: "p1" }));
    await getRecordProof("p1");
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toMatch(/\/ingest\/records\/p1$/);
  });

  it("getDataset hits /datasets/{id}", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ dataset_id: "d1" }));
    await getDataset("d1");
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toMatch(/\/datasets\/d1$/);
  });

  it("verifyDataset hits /datasets/{id}/verify", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ verified: true }));
    await verifyDataset("d1");
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toMatch(/\/datasets\/d1\/verify$/);
  });

  it("getPublicStats hits /v1/public/stats with cache:'no-store'", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({
        nodes: 0,
        shards: 0,
        proofs: 0,
        sbts_issued: 0,
        uptime: "0s",
        uptime_seconds: 0,
      }),
    );
    await getPublicStats();
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/v1\/public\/stats$/);
    expect(init?.cache).toBe("no-store");
  });
});

describe("POST wrappers", () => {
  it("verifyProofBundle sends a JSON body to /ingest/proofs/verify", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ status: "verified" }));
    await verifyProofBundle({
      content_hash: "ch",
      merkle_root: "root",
      merkle_proof: { siblings: [] },
    });
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/ingest\/proofs\/verify$/);
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toMatchObject({ content_hash: "ch" });
  });

  it("verifyZkProof posts to /zk/verify and forwards the API key header", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ valid: true, circuit: "document_existence" }),
    );
    await verifyZkProof(
      { circuit: "document_existence", proofJson: "{}", publicSignals: ["a", "b", "c"] },
      "key-1",
    );
    const [, init] = vi.mocked(fetch).mock.calls[0];
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("key-1");
  });

  it("issueZkBundle hits /ingest/records/hash/{hash}/zk_bundle", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ circuit: "document_existence", publicSignals: [], contentHash: "ch" }),
    );
    await issueZkBundle("aa", "key");
    expect(String(vi.mocked(fetch).mock.calls[0][0])).toMatch(
      /\/ingest\/records\/hash\/aa\/zk_bundle$/,
    );
  });

  it("redactDocument POSTs /redaction/redact with object ids, recipient, and key", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({
        redactedBase64: "QUJD",
        bundle: { format: "text-line", segment_count: 2, segments: [] },
      }),
    );
    const redactedObjIds = [3, 7];
    await redactDocument("Ym9keQ==", redactedObjIds, "1", "key-r");
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/redaction\/redact$/);
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("key-r");
    expect(JSON.parse(init?.body as string)).toEqual({
      original_base64: "Ym9keQ==",
      redacted_obj_ids: redactedObjIds,
      recipient_id: "1",
    });
  });

  it("getRedactionManifest GETs /redaction/manifest/{hash} with the key header", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ contentHash: "aa", originalRoot: "or", objectCount: 0, objects: [] }),
    );
    await getRedactionManifest("aa", "key-m");
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/redaction\/manifest\/aa$/);
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("key-m");
  });

  it("getRedactionManifest can bind lookup by original root", async () => {
    vi.mocked(fetch).mockResolvedValue(
      jsonResponse({ contentHash: "aa", originalRoot: "bb", objectCount: 0, objects: [] }),
    );
    await getRedactionManifest("aa", "key-m", { originalRoot: "bb" });
    const [url] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/redaction\/manifest\/aa\?original_root=bb$/);
  });

  it("redactDocument POSTs /redaction/redact with object ids", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ redactedBase64: "QUJD", bundle: {} }));
    await redactDocument("Zm9v", [5], "1", "key-d");
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/redaction\/redact$/);
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("key-d");
    expect(JSON.parse(init?.body as string)).toEqual({
      original_base64: "Zm9v",
      redacted_obj_ids: [5],
      recipient_id: "1",
    });
  });

  it("redactDocument binds the reviewed original root when provided", async () => {
    vi.mocked(fetch).mockResolvedValue(jsonResponse({ redactedBase64: "QUJD", bundle: {} }));
    await redactDocument("Zm9v", [5], "1", "key-d", "aa".repeat(32));
    const [, init] = vi.mocked(fetch).mock.calls[0];
    expect(JSON.parse(init?.body as string)).toMatchObject({
      original_root: "aa".repeat(32),
      redacted_obj_ids: [5],
      recipient_id: "1",
    });
  });
});

describe("verifyAnchoredExistence", () => {
  // The witness is a real Rust-generated vector, so "verified offline" here
  // means the same bytes `olympus_crypto::ledger_snapshot::verify_snapshot`
  // accepts — not a locally contrived pass. Its snapshot root is hex while the
  // circuit's public signal is a decimal Fr, so the expected signal is derived
  // rather than hardcoded.
  const V = snapshotFixture.vectors.find((c) => c.name === "v2_timestamped")!;
  const SIGNALS = [
    BigInt("0x" + V.snapshot_root).toString(),
    String(V.snapshot_index),
    String(V.snapshot_size),
  ];
  const PUBKEY = {
    x: snapshotFixture.authority_pubkey_x,
    y: snapshotFixture.authority_pubkey_y,
  };

  const witnessBody = () => ({
    contentHash: V.content_hash,
    proofId: "p1",
    shardId: "files",
    originalRoot: V.original_root,
    snapshotRoot: V.snapshot_root,
    snapshotIndex: V.snapshot_index,
    snapshotSize: V.snapshot_size,
    pathElementsHex: [...V.path_elements_hex],
    pathIndices: [...V.path_indices],
    signatureR8x: V.signature_r8x,
    signatureR8y: V.signature_r8y,
    signatureS: V.signature_s,
    signedAtUnix: V.signed_at_unix,
    serverReportsValid: true,
  });

  const anchorsBody = (entries?: unknown[]) => ({
    role: "checkpoint_authority",
    windowBounds: "inclusive",
    selfReported: true,
    entries: entries ?? [
      { pubkey: PUBKEY, role: "checkpoint_authority", validFrom: null, validUntil: null },
    ],
  });

  /** Mock the three calls the flow makes, in order. */
  function mockFlow(opts: { proofValid?: boolean; anchors?: unknown[] } = {}) {
    vi.mocked(fetch)
      .mockResolvedValueOnce(
        jsonResponse({ valid: opts.proofValid ?? true, circuit: "document_existence" }),
      )
      .mockResolvedValueOnce(jsonResponse(witnessBody()))
      .mockResolvedValueOnce(jsonResponse(anchorsBody(opts.anchors)));
  }

  it("rejects non-document_existence circuits", async () => {
    await expect(
      verifyAnchoredExistence({
        // A retired circuit name can still arrive in untyped bundle JSON.
        circuit: "non_existence" as ZkCircuit,
        proofJson: "{}",
        publicSignals: [],
        contentHash: "ch",
      }),
    ).rejects.toThrow(/only supports document_existence/);
  });

  it("returns valid=true when math, binding and the offline path all pass", async () => {
    mockFlow();
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: V.content_hash,
    });
    expect(out).toMatchObject({
      valid: true,
      proofMathValid: true,
      signalsBindToSnapshot: true,
      pathVerifiedOffline: true,
      anchorWasSelfReported: true,
      reason: null,
    });
    expect(out.detail).toMatch(/Proof math, signal binding/);
  });

  it("does not inherit the server's verdict — a tampered witness fails though it claims valid", async () => {
    const tampered = witnessBody();
    const sib = tampered.pathElementsHex[0];
    tampered.pathElementsHex[0] = sib.slice(0, -1) + (sib.endsWith("0") ? "1" : "0");
    vi.mocked(fetch)
      .mockResolvedValueOnce(jsonResponse({ valid: true, circuit: "document_existence" }))
      .mockResolvedValueOnce(jsonResponse(tampered))
      .mockResolvedValueOnce(jsonResponse(anchorsBody()));

    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: V.content_hash,
    });
    // serverReportsValid stayed true; the recomputation is what decides.
    expect(out.pathVerifiedOffline).toBe(false);
    expect(out.reason).toBe("root-mismatch");
    expect(out.valid).toBe(false);
  });

  it("rejects a replayed witness for a different record, signature and all", async () => {
    // The node answers a request for a *different* hash with this fixture's
    // own genuine, correctly signed witness. Everything downstream would
    // verify — against the wrong record.
    const other = "a".repeat(64);
    mockFlow();
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: other,
    });
    expect(out.reason).toBe("witness-hash-mismatch");
    expect(out.pathVerifiedOffline).toBe(false);
    expect(out.valid).toBe(false);
    // The witness is never verified under any key, so no provenance is claimed.
    expect(out.anchorWasSelfReported).toBe(false);
    expect(out.detail).toContain(other);
  });

  it("returns valid=false when the proof math fails", async () => {
    mockFlow({ proofValid: false });
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: V.content_hash,
    });
    expect(out.valid).toBe(false);
    expect(out.detail).toMatch(/proof math invalid/);
  });

  it("returns valid=false when public signals do not match the signed witness", async () => {
    mockFlow();
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      // Wrong leafIndex.
      publicSignals: [SIGNALS[0], "999", SIGNALS[2]],
      contentHash: V.content_hash,
    });
    expect(out.signalsBindToSnapshot).toBe(false);
    expect(out.valid).toBe(false);
  });

  it("returns valid=false when no anchor covers the witness's signing time", async () => {
    mockFlow({
      anchors: [
        {
          pubkey: PUBKEY,
          role: "checkpoint_authority",
          validFrom: (V.signed_at_unix ?? 0) + 1,
          validUntil: null,
        },
      ],
    });
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: V.content_hash,
    });
    expect(out.pathVerifiedOffline).toBe(false);
    expect(out.reason).toBe("no-authority-in-window");
    expect(out.detail).toMatch(/path not verified offline/);
  });

  it("reports the anchor as not self-reported when one is pinned out-of-band", async () => {
    vi.mocked(fetch)
      .mockResolvedValueOnce(jsonResponse({ valid: true, circuit: "document_existence" }))
      .mockResolvedValueOnce(jsonResponse(witnessBody()));
    const out = await verifyAnchoredExistence(
      {
        circuit: "document_existence",
        proofJson: "{}",
        publicSignals: SIGNALS,
        contentHash: V.content_hash,
      },
      undefined,
      { authority: PUBKEY },
    );
    expect(out.valid).toBe(true);
    expect(out.anchorWasSelfReported).toBe(false);
    // Only /zk/verify and the witness were fetched: the audited node was never
    // asked for a key.
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(2);
  });

  it("flags a bundle whose own claimed snapshotRoot disagrees with the public signals", async () => {
    mockFlow();
    const out = await verifyAnchoredExistence({
      circuit: "document_existence",
      proofJson: "{}",
      publicSignals: SIGNALS,
      contentHash: V.content_hash,
      // Different from the public signal — tamper sentinel.
      snapshotRoot: "1f",
    });
    expect(out.signalsBindToSnapshot).toBe(false);
    expect(out.valid).toBe(false);
  });
});

describe("redaction format predicates", () => {
  // Both PDF object schemes; nothing else. `supportsDescribe` mirrors the
  // server-side match in `api::redaction::describe`, `supportsRender` mirrors
  // what pdf.js can draw. They agree today and are still separate functions
  // on purpose — see their doc comments — so each is pinned to its own
  // contract rather than to the other.
  const ALL: RedactionFormat[] = ["pdf-object", "pdf-xref-stream", "text-line", "ooxml-part"];

  it("describes only the two PDF object schemes", () => {
    expect(ALL.filter(supportsDescribe)).toEqual(["pdf-object", "pdf-xref-stream"]);
  });

  it("renders only the two PDF object schemes", () => {
    expect(ALL.filter(supportsRender)).toEqual(["pdf-object", "pdf-xref-stream"]);
  });

  it("fails closed on a format it has never heard of", () => {
    // Server-supplied strings; an unknown one must grant nothing rather than
    // reaching a describe call or a PDF renderer.
    const unknown = "svg-layer" as RedactionFormat;
    expect(supportsDescribe(unknown)).toBe(false);
    expect(supportsRender(unknown)).toBe(false);
  });
});
