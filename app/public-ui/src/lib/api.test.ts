import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiFetch,
  getDataset,
  getPublicStats,
  getRecordProof,
  getRedactionManifest,
  redactDocument,
  describesWords,
  supportsDescribe,
  supportsRender,
  verifyDataset,
  verifyHash,
  verifyProofBundle,
} from "./api";
import type { RedactionFormat } from "./api";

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

describe("redaction format predicates", () => {
  // `supportsDescribe` mirrors the server-side match in
  // `api::redaction::describe`; `supportsRender` mirrors what pdf.js can draw.
  // They are separate functions on purpose — see their doc comments — so each
  // is pinned to its own contract rather than to the other.
  const ALL: RedactionFormat[] = [
    "pdf-object",
    "pdf-xref-stream",
    "pdf-textrun",
    "text-line",
    "ooxml-part",
    "xml-word",
  ];

  it("describes exactly the segmented formats the server handles", () => {
    expect(ALL.filter(supportsDescribe)).toEqual([
      "pdf-object",
      "pdf-xref-stream",
      "pdf-textrun",
      "xml-word",
    ]);
  });

  it("renders only the two PDF object schemes", () => {
    expect(ALL.filter(supportsRender)).toEqual(["pdf-object", "pdf-xref-stream"]);
  });

  it("reads word listings for both word formats only", () => {
    expect(ALL.filter(describesWords)).toEqual(["pdf-textrun", "xml-word"]);
  });

  it("fails closed on a format it has never heard of", () => {
    // Server-supplied strings; an unknown one must grant nothing rather than
    // reaching a describe call or a PDF renderer.
    const unknown = "svg-layer" as RedactionFormat;
    expect(supportsDescribe(unknown)).toBe(false);
    expect(supportsRender(unknown)).toBe(false);
  });
});
