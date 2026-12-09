// SPDX-License-Identifier: Apache-2.0

/**
 * Olympus canonical JSON in the browser, via the authoritative Rust encoder.
 *
 * `POST /ingest/files` canonicalizes a declared-JSON upload before hashing it
 * (ADR-0045 step 5), so a JSON record's `content_hash` is BLAKE3 over the
 * canonical bytes, not over the file on disk. Olympus canonical JSON departs
 * from RFC 8785 on purpose (NFC normalization, exact-decimal numbers), so no
 * JavaScript JCS library reproduces it; `src/wasm/olympus-canonical` is
 * `crates/olympus-canonical-wasm` compiled by `scripts/build-canonical-wasm.sh`
 * and runs `olympus_crypto::canonical` itself.
 */

import init, {
  canonicalizeJson as _canonicalize,
} from "../wasm/olympus-canonical/olympus_canonical_wasm";
import canonicalWasmUrl from "../wasm/olympus-canonical/olympus_canonical_wasm_bg.wasm?url";

/**
 * Largest declared-JSON file ingest canonicalizes. Above it ingest answers `413`,
 * or `422` when it is also over the general 100 MB file limit.
 * Mirrors `JSON_CANONICALIZE_MAX_BYTES` in `src-tauri/src/api/ingest/files/route.rs`.
 */
export const JSON_CANONICALIZE_MAX_BYTES = 16 * 1024 * 1024;

let initPromise: ReturnType<typeof init> | null = null;

function ensureInit(): ReturnType<typeof init> {
  if (!initPromise) {
    initPromise = init({ module_or_path: canonicalWasmUrl }).then(
      (r) => r,
      (err: unknown) => {
        initPromise = null;
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Canonical-JSON WASM failed to initialize: ${msg}`);
      },
    );
  }
  return initPromise;
}

/**
 * Whether ingest treats `file` as JSON: a `application/json` or `+json` media
 * type, or a `.json` name. The same rule as the server's `declares_json` (no
 * content sniffing), so the browser canonicalizes exactly what ingest does.
 */
export function declaresJson(file: Pick<File, "name" | "type">): boolean {
  const essence = file.type.split(";")[0]?.trim().toLowerCase() ?? "";
  const typeIsJson = essence === "application/json" || essence.endsWith("+json");
  return typeIsJson || file.name.toLowerCase().endsWith(".json");
}

/**
 * The encoder refused the input as not canonicalizable JSON. Distinct from a
 * WASM init failure (a plain `Error`), which says nothing about the file.
 */
export class CanonicalJsonRefusal extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "CanonicalJsonRefusal";
  }
}

/**
 * Canonical-JSON bytes of `input`. Rejects with a `CanonicalJsonRefusal`
 * carrying the encoder's reason when `input` is not canonicalizable (invalid
 * UTF-8, malformed JSON, duplicate keys after NFC, nesting over 64), which is
 * when ingest answers `422`. A WASM init failure rejects with a plain `Error`.
 */
export async function canonicalizeJson(input: Uint8Array): Promise<Uint8Array> {
  await ensureInit();
  try {
    return _canonicalize(input);
  } catch (err) {
    throw new CanonicalJsonRefusal(err instanceof Error ? err.message : String(err));
  }
}
