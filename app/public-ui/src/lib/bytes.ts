/**
 * Byte ↔ base64 helpers for the redaction producer flow.
 *
 * `btoa`/`atob` only speak "binary strings" (one char per byte), so the bytes
 * are walked in fixed-size chunks: `String.fromCharCode(...wholeArray)` blows
 * the call stack on multi-MB files, and a per-byte string concat is O(n²).
 * Chunking keeps both bounded while staying pure-browser (no Buffer, no deps).
 */

// 32 KiB per chunk — comfortably under the argument-count limit of
// `String.fromCharCode.apply` while keeping the loop count low.
const CHUNK = 0x8000;

const TEXT_ENCODER = new TextEncoder();

/**
 * UTF-8 bytes of text that goes into a hash.
 *
 * `TextEncoder` writes a lone surrogate as U+FFFD, so two different strings
 * would hash alike. Rust cannot encode such text at all; refuse it here too.
 */
export function utf8(text: string): Uint8Array {
  if (/\p{Surrogate}/u.test(text)) {
    throw new TypeError("text to hash contains a lone surrogate");
  }
  return TEXT_ENCODER.encode(text);
}

/** Encode raw bytes to a standard (RFC 4648) base64 string. */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, i + CHUNK);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/**
 * Decode a standard base64 string back to raw bytes.
 *
 * Returns `Uint8Array<ArrayBuffer>` (not the default `ArrayBufferLike`) so the
 * result is a valid `BlobPart` under TS 5.7+ generic typed-array lib types —
 * `new Blob([base64ToBytes(...)])` won't type-check otherwise.
 */
export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
