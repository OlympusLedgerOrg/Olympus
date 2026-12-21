/**
 * Lightweight REST client for an Olympus node's ingest and record routes.
 *
 * The client only calls routes the node serves today:
 *
 *   POST /ingest/files                          — multipart upload; the server hashes the bytes
 *   GET  /ingest/records/{proof_id}             — the stored record
 *   GET  /ingest/records/hash/{hash}/verify     — the record for a content hash
 *   GET  /ingest/records/hash/{hash}/inclusion  — checkpoint-signed evidence (503 while pending)
 *   POST /ingest/proofs/verify                  — the server's verdict for a content hash
 *
 * Every answer here is the node's own claim. To trust a record without
 * trusting the node, verify the inclusion evidence offline against a pinned
 * checkpoint key (`verifyRecord` in checkpoint_v6.js).
 */

class OlympusApiError extends Error {
  /**
   * @param {number} status
   * @param {string} path
   * @param {unknown} body
   */
  constructor(status, path, body) {
    super(`Olympus API returned HTTP ${status} for ${path}`);
    this.name = "OlympusApiError";
    this.status = status;
    this.path = path;
    this.body = body;
  }
}

const HEX64 = /^[0-9a-fA-F]{64}$/;

function requireContentHash(contentHash) {
  if (typeof contentHash !== "string" || !HEX64.test(contentHash)) {
    throw new TypeError("contentHash must be a 64-character hex BLAKE3 digest");
  }
  return contentHash.toLowerCase();
}

function requireProofId(proofId) {
  if (typeof proofId !== "string" || proofId.length === 0) {
    throw new TypeError("proofId must be a non-empty string");
  }
  return encodeURIComponent(proofId);
}

class OlympusClient {
  /**
   * @param {{baseUrl?: string, apiKey?: string, fetchImpl?: typeof fetch}} [options]
   */
  constructor(options = {}) {
    this.baseUrl = (options.baseUrl || "http://127.0.0.1:3737").replace(/\/$/, "");
    this.apiKey = options.apiKey || "";
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    if (!this.fetchImpl) {
      throw new Error("OlympusClient requires fetch support");
    }
  }

  async _request(path, { method = "GET", json, form } = {}) {
    const headers = {};
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    let body;
    if (json !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(json);
    } else if (form !== undefined) {
      // fetch sets the multipart boundary itself.
      body = form;
    }
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, { method, headers, body });
    let parsed = null;
    const text = await response.text();
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (!response.ok) {
      throw new OlympusApiError(response.status, path, parsed);
    }
    return parsed;
  }

  /**
   * Upload a file to `POST /ingest/files`. The server hashes the committed
   * bytes; an upload declared JSON (by `contentType` or a `.json` file name)
   * is canonicalized first, so its content hash is that of the canonical form.
   *
   * @param {{
   *   fileBytes: ArrayBuffer | Uint8Array,
   *   fileName?: string,
   *   contentType?: string,
   *   shardId?: string,
   *   recordId?: string,
   * }} input
   */
  async ingestFile({ fileBytes, fileName = "upload.bin", contentType, shardId, recordId }) {
    if (!fileBytes) {
      throw new TypeError("fileBytes is required");
    }
    const form = new FormData();
    const blob = new Blob([fileBytes], contentType ? { type: contentType } : undefined);
    form.append("file", blob, fileName);
    if (shardId !== undefined) form.append("shard_id", shardId);
    if (recordId !== undefined) form.append("record_id", recordId);
    return this._request("/ingest/files", { method: "POST", form });
  }

  /** `GET /ingest/records/{proof_id}`. */
  async getRecord(proofId) {
    return this._request(`/ingest/records/${requireProofId(proofId)}`);
  }

  /** `GET /ingest/records/hash/{hash}/verify` — the record stored for a content hash. */
  async getRecordByHash(contentHash) {
    return this._request(`/ingest/records/hash/${requireContentHash(contentHash)}/verify`);
  }

  /**
   * `GET /ingest/records/hash/{hash}/inclusion` — the record's path under the
   * newest checkpoint covering it. Rejects with status 503 while no
   * checkpoint covers the record yet.
   */
  async getInclusion(contentHash) {
    return this._request(`/ingest/records/hash/${requireContentHash(contentHash)}/inclusion`);
  }

  /**
   * `POST /ingest/proofs/verify` — the server decides from its own rows.
   * `status` is one of `verified`, `pending`, `invalid` or `unknown`.
   */
  async verifyContentHash(contentHash, { proofId } = {}) {
    return this._request("/ingest/proofs/verify", {
      method: "POST",
      json: { content_hash: requireContentHash(contentHash), proof_id: proofId ?? null },
    });
  }
}

module.exports = {
  OlympusApiError,
  OlympusClient,
};
