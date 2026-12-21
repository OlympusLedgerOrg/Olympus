// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * OlympusClient: every route it calls must be one the node registers.
 *
 * The client previously called `/ingest/commit`, `/ingest/records/{id}/proof`
 * and `POST /ingest/proofs`, none of which the node serves, and nothing
 * noticed. This test records each request through a fake fetch and checks
 * the route template against the ingest router's source.
 */

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { OlympusClient, OlympusApiError } = require("./client");

const HASH = "ab".repeat(32);
const ROUTER_SRC = fs.readFileSync(
  path.join(__dirname, "..", "..", "src-tauri", "src", "api", "ingest", "mod.rs"),
  "utf8",
);

function registered(method, template) {
  const verb = method.toLowerCase();
  const re = new RegExp(
    `\\.route\\(\\s*"${template.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}",\\s*${verb}\\(`,
  );
  return re.test(ROUTER_SRC);
}

function fakeFetch(calls, { status = 200, body = { ok: true } } = {}) {
  return async (url, init) => {
    calls.push({ url, init });
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => JSON.stringify(body),
    };
  };
}

async function main() {
  const calls = [];
  const client = new OlympusClient({
    baseUrl: "http://node.test/",
    apiKey: "k",
    fetchImpl: fakeFetch(calls),
  });

  await client.ingestFile({
    fileBytes: new TextEncoder().encode("{}"),
    fileName: "a.json",
    contentType: "application/json",
    shardId: "files",
    recordId: "r1",
  });
  await client.getRecord("p/1");
  await client.getRecordByHash(HASH.toUpperCase());
  await client.getInclusion(HASH);
  await client.verifyContentHash(HASH, { proofId: "p1" });

  const expected = [
    ["POST", "/ingest/files", "/ingest/files"],
    ["GET", "/ingest/records/p%2F1", "/ingest/records/{proof_id}"],
    ["GET", `/ingest/records/hash/${HASH}/verify`, "/ingest/records/hash/{hash}/verify"],
    ["GET", `/ingest/records/hash/${HASH}/inclusion`, "/ingest/records/hash/{hash}/inclusion"],
    ["POST", "/ingest/proofs/verify", "/ingest/proofs/verify"],
  ];
  assert.equal(calls.length, expected.length);
  expected.forEach(([method, urlPath, template], i) => {
    assert.equal(calls[i].init.method, method);
    assert.equal(calls[i].url, `http://node.test${urlPath}`);
    assert.equal(calls[i].init.headers["X-API-Key"], "k");
    assert.ok(
      registered(method, template),
      `${method} ${template} is not registered by the ingest router`,
    );
  });

  // Negative control: the retired routes are not registered, so the check above
  // can fail.
  assert.ok(!registered("POST", "/ingest/commit"));
  assert.ok(!registered("GET", "/ingest/records/{proof_id}/proof"));

  // Multipart upload carries the file and the typed fields; no JSON content type.
  const form = calls[0].init.body;
  assert.ok(form instanceof FormData);
  assert.equal(form.get("shard_id"), "files");
  assert.equal(form.get("record_id"), "r1");
  assert.equal(form.get("file").name, "a.json");
  assert.equal(form.get("file").type, "application/json");
  assert.equal(calls[0].init.headers["Content-Type"], undefined);

  // Verify body names only the hash and proof id.
  assert.deepEqual(JSON.parse(calls[4].init.body), { content_hash: HASH, proof_id: "p1" });

  // Malformed hashes are refused before any request.
  await assert.rejects(client.getInclusion("../admin"), TypeError);
  await assert.rejects(client.verifyContentHash("ab"), TypeError);
  assert.equal(calls.length, expected.length);

  // Non-2xx answers surface the status and parsed body.
  const pending = new OlympusClient({
    fetchImpl: fakeFetch([], { status: 503, body: { detail: "pending" } }),
  });
  await assert.rejects(pending.getInclusion(HASH), (e) => {
    assert.ok(e instanceof OlympusApiError);
    assert.equal(e.status, 503);
    assert.deepEqual(e.body, { detail: "pending" });
    return true;
  });

  // The development server's current default port; no requests go to the
  // historical Python server port unless the caller explicitly selects it.
  const defaultCalls = [];
  await new OlympusClient({ fetchImpl: fakeFetch(defaultCalls) }).getInclusion(HASH);
  assert.equal(defaultCalls[0].url, `http://127.0.0.1:3737/ingest/records/hash/${HASH}/inclusion`);

  console.log("test_client: all checks passed");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
