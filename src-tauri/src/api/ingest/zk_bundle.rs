//! `GET /ingest/records/hash/{hash}/zk_bundle` — retired (ADR-0045 step 4).
//!
//! This route used to prove a record's snapshot membership with the Groth16
//! `document_existence` circuit and cache the bundle in
//! `ingest_records.zk_bundle`. ADR-0045 replaces that proof with the plain
//! signed Poseidon path it was wrapping: the witness
//! `GET /ingest/records/hash/{hash}/inclusion` serves verifies fully offline (path
//! fold + Baby Jubjub snapshot signature under a `checkpoint_authority`
//! anchor), so the Groth16 layer added a trusted setup and no binding.
//!
//! The path stays registered only to answer `410 Gone` with a pointer to its
//! replacement, following the precedent of the retired `_sign` and
//! `non_existence` identifiers in `api::zk`. It runs no auth, reads no row and
//! takes no hash: the answer is the same for every caller and every path, so
//! it can disclose nothing about the ledger. The `zk_bundle` column is no
//! longer read or written here; ADR-0045 step 7 drops it.

use axum::http::StatusCode;

use super::{err, ApiError};
use crate::api::middleware::auth::RateLimit;

/// The 410 body. Names the replacement route and why the old one is gone.
pub(super) const RETIRED_ZK_BUNDLE_DETAIL: &str =
    "zk_bundle is retired (ADR-0045): the Groth16 document_existence bundle is \
     replaced by the signed snapshot path it wrapped. Fetch \
     GET /ingest/records/hash/{hash}/inclusion and verify it offline (path fold + \
     snapshot signature under a checkpoint_authority anchor from \
     GET /monitor/checkpoint-authorities).";

fn retired_zk_bundle_error() -> ApiError {
    err(StatusCode::GONE, RETIRED_ZK_BUNDLE_DETAIL)
}

/// Answers every request `410 Gone`. `RateLimit` is kept so the retired path
/// costs a caller the same budget as any other route.
pub(super) async fn retired_zk_bundle(_rl: RateLimit) -> ApiError {
    retired_zk_bundle_error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_zk_bundle_answers_410_with_a_pointer_to_the_offline_path() {
        let (status, body) = retired_zk_bundle_error();
        assert_eq!(status, StatusCode::GONE);
        // The pointer is the whole point of answering 410 instead of 404: a
        // client must be able to find the replacement from the body alone.
        let detail = body.0["detail"].as_str().expect("detail is a string");
        assert!(detail.contains("GET /ingest/records/hash/{hash}/inclusion"));
        assert!(detail.contains("ADR-0045"));
    }
}
