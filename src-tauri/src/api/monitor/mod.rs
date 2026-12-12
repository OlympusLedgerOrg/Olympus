// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Public read-only "Monitor API" (ADR-0021): CT-inspired surfaces for
//! roots, proofs, and delayed-inclusion evidence, so a third party can
//! independently audit Olympus's operational behavior over HTTP without an
//! API key.
//!
//! Routes
//! ------
//! * `GET /monitor/checkpoints` — recent signed checkpoints for one shard,
//!   newest first (a "get-sth-history" equivalent).
//! * `GET /monitor/checkpoints/latest` — the single latest signed checkpoint
//!   for one shard (a "get-sth" equivalent). Checkpoint rows are verified
//!   before serving (Phase 3 PR-6): a malformed or unverifiable row — a
//!   planted huge-`tree_size` row included — is skipped and logged, never
//!   served, on latest, list, MMD and the membership proofs. Served rows
//!   carry an in-body `anchoring` label, `"unanchored"` unless a
//!   consistency proof is served with them; the server never claims
//!   `"anchored"`, which only the caller's pin can establish. With
//!   `?anchor_size=N` latest also
//!   carries the consistency proof from size `N` to the latest size
//!   (Phase 3 PR-2), served through the same budget as
//!   `POST /federation/consistency-proof`; without it the response is
//!   labelled `"anchoring": "unanchored"`.
//! * `GET /monitor/proof/{content_hash}` — the raw, offline-verifiable
//!   Poseidon ledger-snapshot inclusion witness for a committed record (a
//!   "get-proof-by-hash" equivalent). Serves exactly the evidence
//!   `POST /ingest/proofs/verify` already parses and verifies server-side —
//!   see `api::ingest::snapshot_evidence` — but returns the raw witness
//!   itself instead of only a verdict, so a monitor can check it without
//!   trusting this server's computation.
//! * `GET /monitor/proof/blake3/{content_hash}` — (ADR-0044) the analogous
//!   BLAKE3 CD-HS-ST parser-bound SMT membership proof, verified against the
//!   shard's signed `SmtRootAttestation` — see `proof_blake3`'s module doc.
//! * `GET /monitor/proof/blake3/absence` — (OLY-H2) an anchored absence proof
//!   for one `(shard_id, record_type, record_id, version)` key, served only
//!   against the shard's signed `SmtRootAttestation` root and `tree_size`.
//!   Never accepts a caller-supplied root — see `proof_blake3`'s absence
//!   section.
//! * `GET /monitor/checkpoint-authorities` — (ADR-0045 step 4) this node's
//!   Baby Jubjub `CheckpointAuthority` trusted-issuer entries, role-scoped and
//!   with their validity windows: the trust anchor
//!   `GET /monitor/proof/{content_hash}` computes `serverReportsValid` against,
//!   served once and pinnably so an auditor can fold the path and check the
//!   snapshot signature itself instead of taking this server's verdict. Public
//!   coordinates only, and self-reported by the audited node — see the
//!   handler's module docs for the trust caveat.
//! * `GET /monitor/mmd/{content_hash}` — Maximum Merge Delay evidence: how
//!   long after ingest the record's first covering signed checkpoint
//!   appeared, and whether that met the configured MMD policy
//!   (`OLYMPUS_MMD_SECONDS`, `crate::mmd::MmdPolicy`).
//!
//! **Scope note on what "root" means here.** Witness cosigning (ADR-0033,
//! `quorum::checkpoint`) and gossip/equivocation detection
//! (`federation::gossip`, `federation::equivocation`) already exist and are
//! documented in ADR-0021's update — this module does not duplicate them.
//! This module serves both trees Olympus signs: the **Poseidon
//! ledger-snapshot tree** (`crates/olympus-crypto::ledger_snapshot`, depth 20)
//! via `/monitor/proof/{content_hash}`, and the **BLAKE3 CD-HS-ST
//! parser-bound SMT** (`crate::smt::tree::PersistentSmt`, depth 256, the tree
//! ADR-0003/0004/0005 describe as the canonical per-leaf commitment) via
//! `/monitor/proof/blake3/{content_hash}` — ADR-0044 made the latter's shard
//! subtree root signable, closing the gap this doc comment used to describe
//! as unaddressed (see ADR-0021's "Known limitation" note, now superseded by
//! ADR-0044). Federation gossip carriage of the BLAKE3 attestation is still a
//! separate, unaddressed follow-up (ADR-0044's own "what this does not do
//! yet").
//!
//! All routes except the anchored absence route take only `RateLimit` and are
//! mounted on both the default loopback listener and, when the `federation`
//! feature is compiled, the Tor-facing listener (`public_router`) — nothing
//! served there reveals content, filenames, or holder identity, only
//! already-signed/public commitments and record identifiers the caller
//! already has.
//!
//! `GET /monitor/proof/blake3/absence` is the exception: it takes an
//! `AuthenticatedKey` (`read`/`verify`/`admin`) and is deliberately **not** in
//! `public_router`. Its input is a caller-chosen `(shard, type, id, version)`
//! and its status distinguishes present from absent, so exposing it
//! anonymously would be an existence oracle for record IDs.

mod checkpoint_authorities;
mod checkpoints;
mod mmd;
mod proof;
mod proof_blake3;

use axum::{routing::get, Router};

use crate::state::AppState;

pub use checkpoint_authorities::{
    CheckpointAuthoritiesResponse, CheckpointAuthorityEntry, WINDOW_BOUNDS_INCLUSIVE,
};
pub use checkpoints::{
    CheckpointSummary, CheckpointsResponse, LatestCheckpointResponse, MonitorCheckpoint,
};
pub use mmd::MmdResponse;
pub(crate) use proof::load_existence_witness;
pub use proof::MonitorProofResponse;
pub use proof_blake3::MonitorBlake3ProofResponse;

pub fn router() -> Router<AppState> {
    public_routes().route(
        "/monitor/proof/blake3/absence",
        get(proof_blake3::get_blake3_absence_proof),
    )
}

/// The unauthenticated route set both listeners share. [`router`] adds the
/// authenticated absence route on top of this; [`public_router`] serves it
/// as-is. Writing the six routes once is what keeps the two surfaces from
/// drifting apart.
fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/monitor/checkpoints", get(checkpoints::list_checkpoints))
        .route(
            "/monitor/checkpoints/latest",
            get(checkpoints::latest_checkpoint),
        )
        // Unauthenticated, and on the Tor surface too: the response is a
        // constant set of PUBLIC keys with no caller-chosen input, so unlike
        // the absence route below it is not an existence oracle. Same
        // reasoning as `/redaction/issuer-key`.
        .route(
            "/monitor/checkpoint-authorities",
            get(checkpoint_authorities::get_checkpoint_authorities),
        )
        .route("/monitor/proof/{content_hash}", get(proof::get_proof))
        .route(
            "/monitor/proof/blake3/{content_hash}",
            get(proof_blake3::get_blake3_proof),
        )
        .route("/monitor/mmd/{content_hash}", get(mmd::get_mmd_evidence))
}

/// Tor-facing Monitor API: [`public_routes`] minus the
/// authenticated absence route (see the module docs for why). Also compiled
/// under `test` so the default test build can drive the real router.
#[cfg(any(test, feature = "federation"))]
pub fn public_router() -> Router<AppState> {
    public_routes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    async fn status_of(uri: &str) -> StatusCode {
        let app = public_router().with_state(AppState::new(None));
        app.oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("router is infallible")
        .status()
    }

    /// Every route the anonymous Tor listener is expected to serve. Each
    /// request passes its handler's input validation and then stops at the
    /// absent pool (`503`), so a route dropped from `public_router` answers
    /// `404` instead and fails here. The absence route is deliberately not
    /// in this list — it is asserted `422` below.
    ///
    /// `/monitor/checkpoint-authorities` reaches the same `503` for its own
    /// reason rather than an absent pool: this `AppState` carries no
    /// `CheckpointAuthority` trusted issuer, which the handler fails closed
    /// on (see its docs). Either way a `404` here means the route left the
    /// Tor surface.
    const PUBLIC_MONITOR_PATHS: [&str; 6] = [
        "/monitor/checkpoints?shard_id=s",
        "/monitor/checkpoints/latest?shard_id=s",
        "/monitor/checkpoint-authorities",
        "/monitor/proof/0000000000000000000000000000000000000000000000000000000000000000",
        "/monitor/proof/blake3/0000000000000000000000000000000000000000000000000000000000000000",
        "/monitor/mmd/0000000000000000000000000000000000000000000000000000000000000000",
    ];

    #[tokio::test]
    async fn tor_surface_serves_exactly_the_public_monitor_routes() {
        for path in PUBLIC_MONITOR_PATHS {
            assert_eq!(
                status_of(path).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{path} must stay routed on the Tor surface; a dropped route \
                 answers 404 instead of reaching the absent-pool check"
            );
        }

        // `absence` is a legal single path segment, so on this router it
        // is captured by `/monitor/proof/blake3/{content_hash}` and
        // rejected there as a malformed hash. A 422 therefore proves the
        // request never reached the authenticated handler: a mounted
        // absence route would match statically and answer 401 first.
        assert_eq!(
            status_of(
                "/monitor/proof/blake3/absence?shard_id=s&record_type=t&record_id=r&version=0"
            )
            .await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "the absence URL must fall through to the membership route's hash \
             validation, not reach the authenticated absence handler"
        );
    }
}
