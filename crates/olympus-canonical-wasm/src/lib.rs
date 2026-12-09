// SPDX-License-Identifier: Apache-2.0

//! Browser binding to [`olympus_crypto::canonical`].
//!
//! `POST /ingest/files` canonicalizes a declared-JSON upload before hashing it
//! (ADR-0045 step 5), so a JSON record's `content_hash` is BLAKE3 over the
//! canonical bytes, not over the file as it sits on disk. The UI's local hash
//! check has to reproduce that, and the canonical form has two deliberate
//! divergences from RFC 8785 (NFC, exact-decimal numbers) that no JavaScript
//! JCS library implements. This crate compiles the authoritative Rust encoder
//! to WebAssembly instead of re-deriving it a fifth time.

use wasm_bindgen::prelude::*;

/// Canonicalize JSON `input` bytes, or explain why they are not canonical-JSON
/// input. Split from the `wasm_bindgen` export so it is testable natively.
pub fn canonicalize(input: &[u8]) -> Result<Vec<u8>, String> {
    olympus_crypto::canonical::canonicalize_bytes(input).map_err(|e| e.to_string())
}

/// Canonical-JSON bytes of `input`. Throws a JS `Error` carrying the
/// encoder's message when `input` is not valid canonical-JSON input
/// (invalid UTF-8, malformed JSON, duplicate keys after NFC, depth over 64,
/// and the rest of `CanonError`), which is exactly when ingest answers `422`.
#[wasm_bindgen(js_name = canonicalizeJson)]
pub fn canonicalize_json(input: &[u8]) -> Result<Vec<u8>, JsError> {
    canonicalize(input).map_err(|m| JsError::new(&m))
}

#[cfg(test)]
mod tests {
    use super::canonicalize;

    #[test]
    fn reorders_keys_and_strips_whitespace() {
        let out = canonicalize(br#" { "b" : 1 , "a" : [ 1.50 , "x" ] } "#).unwrap();
        assert_eq!(out, br#"{"a":[1.5,"x"],"b":1}"#);
    }

    #[test]
    fn keeps_exact_decimals_a_js_number_would_round() {
        assert_eq!(
            canonicalize(b"9007199254740993").unwrap(),
            b"9007199254740993"
        );
    }

    #[test]
    fn refuses_what_ingest_refuses() {
        // Each case names the encoder message it must fail with, so a refusal
        // for some other reason (say, a parser that stops at the first byte)
        // does not pass.
        for (bad, expected) in [
            (&b"{\"a\":1,\"a\":2}"[..], "duplicate key after NFC"),
            (&b"{\"a\":1} x"[..], "trailing data after JSON value"),
            (&b"\xff"[..], "input is not valid UTF-8"),
            (&b"[1,"[..], "JSON parse error"),
            (&b"{"[..], "object keys must be strings"),
        ] {
            let err = canonicalize(bad).expect_err(expected);
            assert!(err.contains(expected), "expected {expected:?}, got {err:?}");
        }
    }
}
