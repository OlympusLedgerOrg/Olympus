// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /federation/persistence-challenge` — ADR-0031 §4 (Option 1,
//! submitter-scoped). A caller who knows a `(content_hash, shard_id)` asks
//! whether the node's *signed* view of the ledger still contains that record,
//! and receives an answer signed with the node's checkpoint SLH-DSA key
//! (`OLY:PERSISTENCE:CHALLENGE:V2`, ADR-0048 step 4): `proven`, `pending`
//! (with a reason), `unproven`, or `not_found`.
//!
//! Three properties make the answer evidence rather than a claim:
//!
//! * the record key is rebuilt from the **stored row's** identity
//!   (`record_type`/`record_id`/`version`), never from caller input — dedup can
//!   return an identity that differs from the one a re-upload asked for;
//! * the proof must fold to the shard SMT root the latest format-3
//!   checkpoint signs (ADR-0044), not to `proof.root_hash` (the tree's global
//!   root), and that checkpoint must verify under a key pinned in
//!   `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` whose validity window covers the
//!   checkpoint's timestamp before the answer may say `proven`. The node's own
//!   key, unpinned, is not enough: a root no third party was told to accept is
//!   not a `proven` (see `answer_challenge`). An existence
//!   proof must also carry the caller's `value_hash`, or a rewritten leaf at the
//!   same key would still answer `proven`;
//! * the whole answer — including a denial — is signed over a fresh nonce and
//!   the checkpoint's own signed message, so it cannot be replayed from before
//!   a deletion (ADR-0031 §4 "Answer").
//!
//! `pending` is not an accusation, and the only accusing status is `unproven`,
//! which requires the flag written at commit time (`smt_committed = TRUE`) and a
//! *non-existence* proof that folds to the attested root. The flag is
//! bookkeeping, never the tree: a `FALSE` row whose leaf is live answers
//! `proven`.
//!
//! The rate-limit budget is the route's own, not isolation: the Tor listener
//! already charged every request to the shared 60/min bucket before this
//! handler runs, so this module caps what the route can *add* (per hash and per
//! origin) and leaves `build_tor_router`'s layering untouched. Identical
//! challenges are single-flighted, so concurrent duplicates share one `prove`
//! walk instead of multiplying it six times.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use axum::{
    body::Bytes,
    extract::State,
    http::{request::Parts, StatusCode},
    Json,
};
use serde::Deserialize;
use sqlx::PgPool;

use olympus_crypto::persistence_challenge_v2::PersistenceChallengeAnswerV2;
use olympus_crypto::smt::{
    verify_existence_proof_against_shard_root, verify_nonexistence_proof_against_shard_root, Proof,
};
use olympus_crypto::{PersistenceChallengeReason, PersistenceChallengeStatus};

use crate::anchoring::{self, own_checkpoint};
use crate::api::ingest::sanitize_shard;
use crate::api::middleware::auth::RateLimit;
use crate::api::monitor::CheckpointSummary;
use crate::smt::{PersistentSmt, PgBackend};
use crate::state::{AppState, ChallengeHashKey, ChallengeOriginKey, RateLimitOrigin};

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

/// Request body cap (ADR-0031 §4: ~2 KiB). The endpoint takes no file bytes and
/// no path, so this is generous for four short fields.
pub const MAX_CHALLENGE_BYTES: usize = 2 * 1024;

/// Shortest accepted `nonce`, in bytes. A nonce is the freshness anchor that
/// makes an archived proof useless; too short a value is guessable and lets a
/// node pre-compute answers, so the floor is not cosmetic.
pub const MIN_NONCE_BYTES: usize = 16;
/// Longest accepted `nonce`, in bytes — keeps the signed preimage bounded.
pub const MAX_NONCE_BYTES: usize = 128;

/// Version 3 answers are signed with the node's checkpoint SLH-DSA key over
/// `OLY:PERSISTENCE:CHALLENGE:V2`, bind the checkpoint by its own signed
/// message, and carry no Poseidon ingest receipt (ADR-0048 step 4). Version 2
/// (format-3 checkpoint evidence, Baby Jubjub answer signature) and version 1
/// (Poseidon/BJJ throughout) are refused as unsupported rather than answered
/// in the new layout under an old number.
pub const CHALLENGE_VERSION: u16 = 3;

/// One identical challenge in flight. Keyed by the pair the rate limiter also
/// keys, so a client polling one record cannot multiply `prove` work.
type Flight = Arc<tokio::sync::Mutex<()>>;

fn in_flight() -> &'static StdMutex<HashMap<(String, String), Flight>> {
    static IN_FLIGHT: OnceLock<StdMutex<HashMap<(String, String), Flight>>> = OnceLock::new();
    IN_FLIGHT.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// The lock for one `(shard_id, content_hash)` pair, created on first use.
fn challenge_flight(shard_id: &str, content_hash: &str) -> Flight {
    let mut map = in_flight().lock().unwrap_or_else(|e| e.into_inner());
    let key = (shard_id.to_owned(), content_hash.to_owned());
    map.entry(key)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Drop an idle flight so the map does not grow with every hash a client names.
/// Only the last holder removes the entry, which is why the count is checked
/// both before and after taking the map lock.
fn release_challenge_flight(flight: &Flight, shard_id: &str, content_hash: &str) {
    if Arc::strong_count(flight) != 2 {
        return;
    }
    let mut map = in_flight().lock().unwrap_or_else(|e| e.into_inner());
    let key = (shard_id.to_owned(), content_hash.to_owned());
    if let Some(existing) = map.get(&key) {
        if Arc::ptr_eq(existing, flight) && Arc::strong_count(existing) == 2 {
            map.remove(&key);
        }
    }
}

/// Releases the flight entry when dropped, including when the request future is
/// cancelled between acquiring the lock and answering.
struct FlightGuard {
    flight: Flight,
    shard_id: String,
    content_hash: String,
}

impl FlightGuard {
    fn new(flight: Flight, shard_id: &str, content_hash: &str) -> Self {
        Self {
            flight,
            shard_id: shard_id.to_owned(),
            content_hash: content_hash.to_owned(),
        }
    }

    fn flight(&self) -> &Flight {
        &self.flight
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        release_challenge_flight(&self.flight, &self.shard_id, &self.content_hash);
    }
}

// ── Request ───────────────────────────────────────────────────────────────────

/// The canonical request envelope (ADR-0031 §4). Unknown fields are rejected:
/// an implementation that ignored them would sign a digest over data the caller
/// did not send.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub challenge_version: u16,
    pub content_hash: String,
    pub shard_id: String,
    pub nonce: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChallengeRequestError {
    NotCanonical,
    Malformed(String),
    UnsupportedVersion(u16),
    InvalidContentHash,
    InvalidShard,
    InvalidNonce,
}

impl ChallengeRequestError {
    pub fn detail(&self) -> String {
        match self {
            Self::NotCanonical => "Request body is not Olympus canonical JSON \
                 (JCS/RFC 8785 structure plus NFC normalization and \
                 exact-decimal numbers; re-canonicalisation produced \
                 different bytes)."
                .to_owned(),
            Self::Malformed(detail) => format!("Malformed challenge request: {detail}"),
            Self::UnsupportedVersion(version) => {
                format!(
                    "Unsupported challenge_version {version}; this node implements \
                     {CHALLENGE_VERSION}."
                )
            }
            Self::InvalidContentHash => {
                "content_hash must be 64 lowercase hex characters.".to_owned()
            }
            Self::InvalidShard => "Invalid shard_id.".to_owned(),
            Self::InvalidNonce => format!(
                "nonce must be {MIN_NONCE_BYTES}..={MAX_NONCE_BYTES} bytes of printable \
                 ASCII (0x21..=0x7e)."
            ),
        }
    }
}

fn is_canonical_content_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_nonce(value: &str) -> bool {
    (MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Parse and validate a challenge request, rejecting anything that is not
/// byte-identical to its JCS canonical form — the same discipline
/// `parse_canonical_checkpoint` applies to federation envelopes, so the signed
/// bytes and the received bytes can never disagree.
pub fn parse_challenge_request(bytes: &[u8]) -> Result<ChallengeRequest, ChallengeRequestError> {
    let canonical = olympus_crypto::canonical::canonicalize_bytes(bytes)
        .map_err(|e| ChallengeRequestError::Malformed(e.to_string()))?;
    if canonical != bytes {
        return Err(ChallengeRequestError::NotCanonical);
    }
    let request: ChallengeRequest = serde_json::from_slice(&canonical)
        .map_err(|e| ChallengeRequestError::Malformed(e.to_string()))?;
    if request.challenge_version != CHALLENGE_VERSION {
        return Err(ChallengeRequestError::UnsupportedVersion(
            request.challenge_version,
        ));
    }
    if !is_canonical_content_hash(&request.content_hash) {
        return Err(ChallengeRequestError::InvalidContentHash);
    }
    if !sanitize_shard(&request.shard_id) {
        return Err(ChallengeRequestError::InvalidShard);
    }
    if !is_valid_nonce(&request.nonce) {
        return Err(ChallengeRequestError::InvalidNonce);
    }
    Ok(request)
}

// ── Taxonomy ──────────────────────────────────────────────────────────────────
//
// The order is fixed by ADR-0031 §4: row, attestation presence, attestation
// trust, proof fold, flag. Splitting it in two keeps that order in the types:
// the first stage can finish without a proof at all, and the second stage is
// only reachable once the row exists and the attestation is trusted.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowPresence {
    Absent,
    Present { smt_committed: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationTrust {
    /// No signed SMT-root attestation for the shard.
    Absent,
    /// An attestation exists but no trusted, in-window `CheckpointAuthority`
    /// key verifies it.
    Untrusted,
    Trusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofShape {
    /// `prove` returned an existence proof. `folds` says whether it folds to
    /// the attested shard root; `value_matches` says whether the leaf still
    /// holds the caller's `value_hash`.
    Existence { folds: bool, value_matches: bool },
    /// `prove` returned a non-existence proof; `folds` as above. A
    /// non-existence proof that does not fold cannot support `unproven`.
    NonExistence { folds: bool },
}

pub type Classification = (
    PersistenceChallengeStatus,
    Option<PersistenceChallengeReason>,
);

/// The prefix of the classification that needs no proof (ADR-0031 §4's first
/// three stages). `None` means "continue to [`classify_proof`]".
pub fn classify_without_proof(
    row: RowPresence,
    attestation: AttestationTrust,
) -> Option<Classification> {
    match (row, attestation) {
        (RowPresence::Absent, _) => Some((PersistenceChallengeStatus::NotFound, None)),
        (RowPresence::Present { .. }, AttestationTrust::Absent) => Some((
            PersistenceChallengeStatus::Pending,
            Some(PersistenceChallengeReason::NoAttestation),
        )),
        (RowPresence::Present { .. }, AttestationTrust::Untrusted) => Some((
            PersistenceChallengeStatus::Pending,
            Some(PersistenceChallengeReason::UntrustedAttestation),
        )),
        (RowPresence::Present { .. }, AttestationTrust::Trusted) => None,
    }
}

/// The proof stage. Only reachable for a present row under a trusted
/// attestation, so every branch is decided by the proof and (for
/// non-existence) the commit flag.
pub fn classify_proof(smt_committed: bool, proof: ProofShape) -> Classification {
    match proof {
        // Both the fold and the value must hold: a proof for a different root
        // is stale, and one whose leaf holds a different `value_hash` names a
        // different record at the same key.
        ProofShape::Existence {
            folds: true,
            value_matches: true,
        } => (PersistenceChallengeStatus::Proven, None),
        ProofShape::Existence { .. } => (
            PersistenceChallengeStatus::Pending,
            Some(PersistenceChallengeReason::AwaitingCheckpoint),
        ),
        // Accusing requires absence *relative to the attested state*.
        ProofShape::NonExistence { folds: true } if smt_committed => {
            (PersistenceChallengeStatus::Unproven, None)
        }
        ProofShape::NonExistence { folds: true } => (
            PersistenceChallengeStatus::Pending,
            Some(PersistenceChallengeReason::SmtCommitPending),
        ),
        ProofShape::NonExistence { folds: false } => (
            PersistenceChallengeStatus::Pending,
            Some(PersistenceChallengeReason::AwaitingCheckpoint),
        ),
    }
}

// ── Response ──────────────────────────────────────────────────────────────────

/// The `smt` bundle: the proof, the root it is relative to, and the
/// attestation tuple a verifier must check. `proof` is serialised verbatim from
/// `olympus_crypto::smt::Proof` (the type `MonitorBlake3ProofResponse` already
/// exposes); nothing is re-encoded.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeSmt {
    pub blake3_smt_root: String,
    /// `None` for `not_found`: the signed denial still needs the attested root
    /// to be checkable, but there is no leaf to prove. The checkpoint's SLH-DSA
    /// signature over that root is in the response's `checkpoint` object.
    pub proof: Option<Proof>,
    pub checkpoint_id: String,
    pub ledger_root: String,
    pub tree_size: i64,
}

/// The SLH-DSA signature over the `OLY:PERSISTENCE:CHALLENGE:V2` answer
/// digest, by the node's checkpoint key. `publicKey` is a hint only: a
/// verifier resolves the key from its own pin by `keyId`, never from the
/// answer.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnswerSignature {
    pub suite: &'static str,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
}

/// The wire answer (ADR-0031 §4). `checkpoint` is the `CheckpointSummary`
/// object `GET /monitor/checkpoints/latest` serves, embedded verbatim (its own
/// field naming included). `checkpointMessage` is that checkpoint's signed
/// `checkpoint_pq_message`, which the answer signature covers; a verifier
/// recomputes it from `checkpoint`.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge_version: u16,
    pub status: &'static str,
    /// Empty string when the status is not `pending`; the digest always covers
    /// this field, present-but-empty rather than absent.
    pub reason: &'static str,
    pub nonce: String,
    pub content_hash: String,
    pub shard_id: String,
    pub answered_at: u64,
    pub checkpoint: Option<CheckpointSummary>,
    pub checkpoint_message: Option<String>,
    pub smt: Option<ChallengeSmt>,
    pub answer_signature: AnswerSignature,
}

// ── Handler ───────────────────────────────────────────────────────────────────

fn origin_of(parts: &Parts) -> RateLimitOrigin {
    parts
        .extensions
        .get::<RateLimitOrigin>()
        .copied()
        .unwrap_or(RateLimitOrigin::Local)
}

fn too_many_requests() -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": "Rate limit exceeded.",
            "code": "RATE_LIMITED"
        })),
    )
}

/// A keyed governor keeps one entry per key forever unless pruned. Hash keys are
/// attacker-chosen, so prune on a sparse schedule: `retain_recent` walks the
/// map, and doing that per request would cost more than the map itself.
fn maybe_prune_limiter_state(state: &AppState) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const PRUNE_EVERY: u64 = 512;
    static TICKS: AtomicU64 = AtomicU64::new(0);
    if !TICKS
        .fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(PRUNE_EVERY)
    {
        return;
    }
    state.challenge_hash_limiter.retain_recent();
    state.challenge_origin_limiter.retain_recent();
}

/// Charge the route's own budget. The shared 60/min bucket was already charged
/// by `rate_limit_auth_attempts` on the Tor listener (and by the `RateLimit`
/// extractor on both), so this only bounds what this route can add: first the
/// origin ceiling, then the per-hash bucket. Charging the origin first means a
/// rejected flood does not burn a specific record's allowance.
fn charge_challenge_budget(
    state: &AppState,
    origin: RateLimitOrigin,
    shard_id: &str,
    content_hash: &str,
) -> Result<(), ApiError> {
    state
        .challenge_origin_limiter
        .check_key(&ChallengeOriginKey { origin })
        .map_err(|_| too_many_requests())?;
    state
        .challenge_hash_limiter
        .check_key(&ChallengeHashKey {
            origin,
            shard_id: shard_id.to_owned(),
            content_hash: content_hash.to_owned(),
        })
        .map_err(|_| too_many_requests())?;
    maybe_prune_limiter_state(state);
    Ok(())
}

fn hex_to_bytes32(h: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(h).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored blake3_smt_root is not valid hex.",
        )
    })?;
    bytes.try_into().map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored blake3_smt_root is not 32 bytes.",
        )
    })
}

/// Whether an existence proof's leaf carries the value the caller asked about.
fn existence_value_matches(proof: &Proof, expected: &[u8; 32]) -> bool {
    matches!(proof, Proof::Existence(p) if p.value_hash == *expected)
}

fn proof_shape_of(
    proof: &Proof,
    shard_id: &str,
    root: &[u8; 32],
    expected_value: &[u8; 32],
) -> ProofShape {
    match proof {
        Proof::Existence(p) => ProofShape::Existence {
            folds: verify_existence_proof_against_shard_root(p, shard_id, root),
            value_matches: existence_value_matches(proof, expected_value),
        },
        Proof::NonExistence(p) => ProofShape::NonExistence {
            folds: verify_nonexistence_proof_against_shard_root(p, shard_id, root),
        },
    }
}

/// The row a challenge answers about.
#[derive(Debug, sqlx::FromRow)]
struct ChallengeRow {
    record_type: String,
    record_id: String,
    version: i32,
    smt_committed: bool,
}

/// The answer itself, run under the per-pair flight lock so duplicates share
/// one `prove` walk.
async fn answer_challenge(
    pool: &PgPool,
    request: &ChallengeRequest,
    expected_value: &[u8; 32],
) -> Result<ChallengeResponse, ApiError> {
    // Row lookup is scoped to the pair: dedup is per `(content_hash, shard_id)`
    // (migration 0038), so a hash alone can name records in two shards.
    let row = sqlx::query_as::<_, ChallengeRow>(
        "SELECT record_type, record_id, version, smt_committed
         FROM ingest_records
         WHERE content_hash = $1 AND shard_id = $2
         LIMIT 1",
    )
    .bind(&request.content_hash)
    .bind(&request.shard_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!("persistence-challenge: row lookup: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
    })?;

    let attestation = own_checkpoint::latest_for_shard(
        pool,
        anchoring::CHECKPOINT_SCOPE_SHARD,
        &request.shard_id,
    )
    .await
    .map_err(|e| {
        tracing::error!("persistence-challenge: attestation lookup: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
    })?;

    // The checkpoint object is embedded even for `not_found`, so a denial is
    // bound to a signed state whenever the shard has one.
    let checkpoint_summary = attestation.clone().map(CheckpointSummary::from);

    let attested_root_bytes = match &attestation {
        Some(checkpoint) => Some(hex_to_bytes32(&checkpoint.blake3_smt_root)?),
        None => None,
    };
    // Format-3 checkpoints sign the SMT root with their one SLH-DSA signature.
    // `proven` needs that signature to verify AND its key to be pinned in
    // OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS with a window covering the
    // checkpoint's timestamp (ADR-0031 §4). Anything else, including the
    // node's own unpinned key, fails closed to `pending/untrusted_attestation`,
    // before any proof fold.
    let trust = match &attestation {
        Some(checkpoint) => attestation_trust(checkpoint),
        None => AttestationTrust::Absent,
    };

    let presence = match &row {
        Some(row) => RowPresence::Present {
            smt_committed: row.smt_committed,
        },
        None => RowPresence::Absent,
    };

    let mut smt: Option<ChallengeSmt> = None;
    let mut proof_shape: Option<ProofShape> = None;

    // `smt` mirrors `checkpoint`: present whenever the shard has an
    // attestation. For `not_found` it carries the attested root and signature
    // with `proof: null`, because the signed denial's digest covers that root
    // and a verifier cannot reconstruct it from `checkpoint` alone.
    if let (Some(checkpoint), Some(root_bytes)) = (&attestation, attested_root_bytes) {
        let mut proof = None;
        // Only a trusted attestation can lead to a proof-based status, so an
        // untrusted one is classified without walking the tree: a failed
        // `prove` cannot turn `pending/untrusted_attestation` into a 500.
        let needs_proof = matches!(trust, AttestationTrust::Trusted);
        if let (Some(row), true) = (&row, needs_proof) {
            // Key from the **stored** identity, never from caller input.
            let version_u64 = u64::try_from(row.version).map_err(|_| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Stored record has a negative version; cannot address the parser-SMT tree.",
                )
            })?;
            let record_key =
                olympus_crypto::record_key(&row.record_type, &row.record_id, version_u64);
            let key = olympus_crypto::smt::shard_record_key(&request.shard_id, &record_key);

            let tree = PersistentSmt::open_deferred(PgBackend::new(pool.clone()));
            let built = tree.prove(&key).await.map_err(|e| {
                tracing::error!("persistence-challenge: prove failed: {e}");
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to build the SMT membership proof.",
                )
            })?;
            proof_shape = Some(proof_shape_of(
                &built,
                &request.shard_id,
                &root_bytes,
                expected_value,
            ));
            proof = Some(built);
        }
        smt = Some(ChallengeSmt {
            blake3_smt_root: checkpoint.blake3_smt_root.clone(),
            proof,
            checkpoint_id: checkpoint.id.to_string(),
            ledger_root: checkpoint.ledger_root.clone(),
            tree_size: checkpoint.tree_size,
        });
    }

    let (status, reason) = match classify_without_proof(presence, trust) {
        Some(classification) => classification,
        None => {
            let committed = row.as_ref().map(|r| r.smt_committed).unwrap_or(false);
            // `classify_without_proof` returning None means present + trusted,
            // and that pair always computed a proof above.
            let shape = proof_shape.ok_or_else(|| {
                tracing::error!(
                    "persistence-challenge: present+trusted row without a proof; refusing to guess"
                );
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Challenge could not be classified.",
                )
            })?;
            classify_proof(committed, shape)
        }
    };

    let answered_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // The answer binds the checkpoint by its own signed message, which commits
    // to the signer, shard, roots, size and time.
    let checkpoint_message = match &attestation {
        Some(checkpoint) => Some(checkpoint_message_of(checkpoint).map_err(|e| {
            tracing::error!("persistence-challenge: checkpoint message: {e}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Stored checkpoint is malformed; cannot bind the answer to it.",
            )
        })?),
        None => None,
    };

    let key = anchoring::checkpoint_pq::local_signer().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "No checkpoint signing key is loaded; the node cannot sign an answer.",
        )
    })?;
    let public_key_hex = hex::encode(key.public_key_bytes());
    let (version, nonce, content_hash, shard_id) = (
        request.challenge_version,
        request.nonce.clone(),
        request.content_hash.clone(),
        request.shard_id.clone(),
    );
    // SLH-DSA-SHA2-256s signing takes hundreds of milliseconds: keep it off
    // the async workers.
    let signed = tokio::task::spawn_blocking(move || {
        let answer = PersistenceChallengeAnswerV2 {
            challenge_version: version,
            status,
            reason,
            nonce: &nonce,
            content_hash: &content_hash,
            shard_id: &shard_id,
            checkpoint_message,
            answered_at,
        };
        anchoring::checkpoint_pq::sign_persistence_answer(&key, &answer)
    })
    .await
    .map_err(|e| format!("signing task: {e}"))
    .and_then(|r| r)
    .map_err(|e| {
        tracing::error!("persistence-challenge: sign: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to sign the challenge answer.",
        )
    })?;

    Ok(ChallengeResponse {
        challenge_version: request.challenge_version,
        status: status.as_str(),
        reason: reason.map(|r| r.as_str()).unwrap_or(""),
        nonce: request.nonce.clone(),
        content_hash: request.content_hash.clone(),
        shard_id: request.shard_id.clone(),
        answered_at,
        checkpoint: checkpoint_summary,
        checkpoint_message: checkpoint_message.map(hex::encode),
        smt,
        answer_signature: AnswerSignature {
            suite: olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
            key_id: hex::encode(signed.key_id),
            public_key: public_key_hex,
            signature: hex::encode(&signed.signature),
        },
    })
}

/// `POST /federation/persistence-challenge` (ADR-0031 §4).
pub(crate) async fn persistence_challenge(
    State(state): State<AppState>,
    _rl: RateLimit,
    parts: Parts,
    body: Bytes,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let request = parse_challenge_request(&body)
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e.detail()))?;

    charge_challenge_budget(
        &state,
        origin_of(&parts),
        &request.shard_id,
        &request.content_hash,
    )?;

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let expected_value = hex_to_bytes32(&request.content_hash)?;
    let guard = FlightGuard::new(
        challenge_flight(&request.shard_id, &request.content_hash),
        &request.shard_id,
        &request.content_hash,
    );
    let answer = {
        let _flight = guard.flight().lock().await;
        answer_challenge(pool, &request, &expected_value).await
    };
    drop(guard);

    answer.map(Json)
}

/// Trust stage (ADR-0031 §4): the checkpoint's SLH-DSA signature verifies,
/// and its key is pinned with a window covering the checkpoint's timestamp.
fn attestation_trust(checkpoint: &own_checkpoint::OwnCheckpointRow) -> AttestationTrust {
    if let Err(e) = checkpoint.verify_own() {
        tracing::warn!("persistence-challenge: {e}");
        return AttestationTrust::Untrusted;
    }
    let key_id = match checkpoint.pq_signature.decode() {
        Ok(signature) => signature.key_id,
        Err(e) => {
            tracing::warn!("persistence-challenge: checkpoint {}: {e}", checkpoint.id);
            return AttestationTrust::Untrusted;
        }
    };
    match anchoring::checkpoint_pq::pinned_in_window(&key_id, checkpoint.checkpoint_timestamp) {
        Ok(true) => AttestationTrust::Trusted,
        Ok(false) => {
            tracing::debug!(
                "persistence-challenge: checkpoint {} key {} is not pinned in window",
                checkpoint.id,
                hex::encode(key_id)
            );
            AttestationTrust::Untrusted
        }
        Err(e) => {
            tracing::warn!("persistence-challenge: {e}");
            AttestationTrust::Untrusted
        }
    }
}

/// The checkpoint's own signed message (`checkpoint_pq_message`), which the
/// answer binds.
fn checkpoint_message_of(
    checkpoint: &own_checkpoint::OwnCheckpointRow,
) -> Result<[u8; 32], String> {
    let cp = checkpoint.checkpoint()?;
    let signature = checkpoint.pq_signature.decode()?;
    let d = cp.digests();
    Ok(olympus_crypto::checkpoint_pq::checkpoint_pq_message(
        olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
        &signature.key_id,
        &d.statement,
        &d.transition,
        &d.smt_root,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(version: u16, hash: &str, shard: &str, nonce: &str) -> Vec<u8> {
        let value = serde_json::json!({
            "challenge_version": version,
            "content_hash": hash,
            "shard_id": shard,
            "nonce": nonce,
        });
        olympus_crypto::canonical::canonicalize_bytes(value.to_string().as_bytes())
            .expect("canonicalize fixture")
    }

    fn hash() -> String {
        std::iter::repeat('a').take(64).collect()
    }

    fn nonce() -> String {
        (0..32).map(|i| char::from(b'a' + (i % 26) as u8)).collect()
    }

    #[test]
    fn canonical_request_is_accepted() {
        let hash = hash();
        let nonce = nonce();
        let parsed = parse_challenge_request(&req(CHALLENGE_VERSION, &hash, "files", &nonce))
            .expect("accepted");
        assert_eq!(parsed.challenge_version, CHALLENGE_VERSION);
        assert_eq!(parsed.content_hash, hash);
        assert_eq!(parsed.shard_id, "files");
        assert_eq!(parsed.nonce, nonce);
    }

    #[test]
    fn non_canonical_body_is_rejected_even_when_it_parses() {
        let hash = hash();
        let nonce = nonce();
        // Same logical value, wrong key order: valid JSON, not JCS.
        let body = format!(
            "{{\"nonce\":\"{nonce}\",\"content_hash\":\"{hash}\",\"shard_id\":\"files\",\"challenge_version\":1}}"
        );
        assert_eq!(
            parse_challenge_request(body.as_bytes()),
            Err(ChallengeRequestError::NotCanonical)
        );

        let spaced = format!(
            "{{ \"challenge_version\": 1, \"content_hash\": \"{hash}\", \"shard_id\": \"files\", \"nonce\": \"{nonce}\" }}"
        );
        assert_eq!(
            parse_challenge_request(spaced.as_bytes()),
            Err(ChallengeRequestError::NotCanonical)
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let hash = hash();
        let nonce = nonce();
        let value = serde_json::json!({
            "challenge_version": CHALLENGE_VERSION,
            "content_hash": hash,
            "shard_id": "files",
            "nonce": nonce,
            "extra": 1,
        });
        let bytes = olympus_crypto::canonical::canonicalize_bytes(value.to_string().as_bytes())
            .expect("canonical");
        assert!(matches!(
            parse_challenge_request(&bytes),
            Err(ChallengeRequestError::Malformed(_))
        ));
    }

    #[test]
    fn version_hash_shard_and_nonce_are_validated() {
        let hash = hash();
        let nonce = nonce();
        assert_eq!(
            parse_challenge_request(&req(1, &hash, "files", &nonce)),
            Err(ChallengeRequestError::UnsupportedVersion(1))
        );

        let upper = "a".repeat(64).to_ascii_uppercase();
        assert_eq!(
            parse_challenge_request(&req(CHALLENGE_VERSION, &upper, "files", &nonce)),
            Err(ChallengeRequestError::InvalidContentHash)
        );
        assert_eq!(
            parse_challenge_request(&req(CHALLENGE_VERSION, "abc", "files", &nonce)),
            Err(ChallengeRequestError::InvalidContentHash)
        );
        assert_eq!(
            parse_challenge_request(&req(CHALLENGE_VERSION, &hash, "bad shard", &nonce)),
            Err(ChallengeRequestError::InvalidShard)
        );
        assert_eq!(
            parse_challenge_request(&req(
                CHALLENGE_VERSION,
                &hash,
                "files",
                &"s".repeat(MIN_NONCE_BYTES - 1)
            )),
            Err(ChallengeRequestError::InvalidNonce)
        );
        let long = "a".repeat(MAX_NONCE_BYTES + 1);
        assert_eq!(
            parse_challenge_request(&req(CHALLENGE_VERSION, &hash, "files", &long)),
            Err(ChallengeRequestError::InvalidNonce)
        );
        // The error text promises ASCII; a multi-byte nonce must not pass.
        let mut unicode = std::iter::repeat('0')
            .take(MIN_NONCE_BYTES - 1)
            .collect::<String>();
        unicode.push(char::from_u32(0xE9).expect("valid test character"));
        assert_eq!(
            parse_challenge_request(&req(CHALLENGE_VERSION, &hash, "files", &unicode)),
            Err(ChallengeRequestError::InvalidNonce)
        );
    }

    #[test]
    fn classification_order_follows_the_adr() {
        // Row absence wins over everything, even an absent attestation.
        assert_eq!(
            classify_without_proof(RowPresence::Absent, AttestationTrust::Absent),
            Some((PersistenceChallengeStatus::NotFound, None))
        );
        // Attestation absence outranks trust and is never an accusation.
        assert_eq!(
            classify_without_proof(
                RowPresence::Present {
                    smt_committed: true
                },
                AttestationTrust::Absent
            ),
            Some((
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::NoAttestation)
            ))
        );
        // Untrusted outranks the fold: the answer must not depend on a proof
        // nobody else can check.
        assert_eq!(
            classify_without_proof(
                RowPresence::Present {
                    smt_committed: true
                },
                AttestationTrust::Untrusted
            ),
            Some((
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::UntrustedAttestation)
            ))
        );
        // Trusted rows continue to the proof stage.
        assert_eq!(
            classify_without_proof(
                RowPresence::Present {
                    smt_committed: false
                },
                AttestationTrust::Trusted
            ),
            None
        );
    }

    #[test]
    fn proof_stage_requires_both_fold_and_value() {
        assert_eq!(
            classify_proof(
                true,
                ProofShape::Existence {
                    folds: true,
                    value_matches: true
                }
            ),
            (PersistenceChallengeStatus::Proven, None)
        );
        // A leaf at the right key holding a different value names a different
        // record; it must not answer for the caller's hash.
        assert_eq!(
            classify_proof(
                true,
                ProofShape::Existence {
                    folds: true,
                    value_matches: false
                }
            ),
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::AwaitingCheckpoint)
            )
        );
        // The flag is consulted only on non-existence.
        assert_eq!(
            classify_proof(
                false,
                ProofShape::Existence {
                    folds: true,
                    value_matches: true
                }
            ),
            (PersistenceChallengeStatus::Proven, None)
        );
        assert_eq!(
            classify_proof(
                true,
                ProofShape::Existence {
                    folds: false,
                    value_matches: true
                }
            ),
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::AwaitingCheckpoint)
            )
        );
    }

    #[test]
    fn proof_stage_never_accuses_on_a_stale_or_missing_leaf() {
        assert_eq!(
            classify_proof(true, ProofShape::NonExistence { folds: true }),
            (PersistenceChallengeStatus::Unproven, None)
        );
        // Absence relative to a root the checkpoint does not sign is not
        // evidence of anything.
        assert_eq!(
            classify_proof(true, ProofShape::NonExistence { folds: false }),
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::AwaitingCheckpoint)
            )
        );
        assert_eq!(
            classify_proof(false, ProofShape::NonExistence { folds: true }),
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::SmtCommitPending)
            )
        );
    }

    #[test]
    fn existing_leaf_value_must_match_the_challenge() {
        let proof = Proof::Existence(olympus_crypto::smt::ExistenceProof {
            key: [1u8; 32],
            value_hash: [7u8; 32],
            shard_id: "files".to_owned(),
            parser_id: "fallback".to_owned(),
            canonical_parser_version: "v1".to_owned(),
            model_hash: "none".to_owned(),
            siblings: vec![[0u8; 32]; olympus_crypto::smt::SMT_DEPTH],
            root_hash: [0u8; 32],
        });
        assert!(existence_value_matches(&proof, &[7u8; 32]));
        assert!(!existence_value_matches(&proof, &[8u8; 32]));
        assert!(!existence_value_matches(
            &Proof::NonExistence(olympus_crypto::smt::NonExistenceProof {
                key: [1u8; 32],
                siblings: vec![[0u8; 32]; olympus_crypto::smt::SMT_DEPTH],
                root_hash: [0u8; 32],
            }),
            &[7u8; 32]
        ));
    }

    #[test]
    fn identical_challenges_share_one_flight() {
        let a = challenge_flight("files", "flight-test-hash");
        let b = challenge_flight("files", "flight-test-hash");
        let c = challenge_flight("files", "flight-test-other");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
        release_challenge_flight(&a, "files", "flight-test-hash");
        release_challenge_flight(&c, "files", "flight-test-other");
    }
}

#[cfg(test)]
mod wire_contract {
    use super::*;
    use olympus_crypto::checkpoint_pq::{
        checkpoint_pq_key_id, checkpoint_pq_message, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
    };
    use olympus_crypto::checkpoint_v6::CheckpointV6;
    use olympus_crypto::persistence_challenge_v2::{
        sign_persistence_challenge_v2, verify_persistence_challenge_v2,
    };
    use olympus_crypto::signature_envelope::SlhDsaSigningKey;
    use serde_json::Value;

    fn request() -> ChallengeRequest {
        let value = serde_json::json!({
            "challenge_version": CHALLENGE_VERSION,
            "content_hash": "a".repeat(64),
            "shard_id": "files",
            "nonce": (0..32).map(|i| char::from(b'a' + (i % 26) as u8)).collect::<String>(),
        });
        parse_challenge_request(
            &olympus_crypto::canonical::canonicalize_bytes(value.to_string().as_bytes())
                .expect("canonical"),
        )
        .expect("request")
    }

    fn signing_key() -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[3; 32], &[4; 32], &[5; 32])
    }

    fn other_key() -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[6; 32], &[7; 32], &[8; 32])
    }

    fn checkpoint() -> CheckpointV6 {
        CheckpointV6 {
            shard_id: "files".to_owned(),
            snapshot_root: [0x11; 32],
            size: 9,
            signed_at_unix: 1_700_000_000,
            prior_root: [0x22; 32],
            blake3_smt_root: [0x44; 32],
        }
    }

    fn checkpoint_summary(cp: &CheckpointV6, key_id: &[u8; 32]) -> CheckpointSummary {
        CheckpointSummary {
            checkpoint: crate::anchoring::own_checkpoint::CheckpointEvidence {
                checkpoint_id: "checkpoint-id".to_owned(),
                format_version: "3".to_owned(),
                shard_id: cp.shard_id.clone(),
                snapshot_root: hex::encode(cp.snapshot_root),
                size: cp.size.to_string(),
                signed_at_unix: cp.signed_at_unix.to_string(),
                prior_root: hex::encode(cp.prior_root),
                blake3_smt_root: hex::encode(cp.blake3_smt_root),
                pq_suite: CHECKPOINT_PQ_SUITE,
                key_id_hex: hex::encode(key_id),
                signature_hex: "e".repeat(64),
            },
            append_leaf: "f".repeat(64),
            append_path: serde_json::json!({"path_elements": [], "path_indices": []}),
            anchor_hash: "a".repeat(64),
            ed25519_pubkey_hex: None,
            ed25519_signature_hex: None,
        }
    }

    fn message_of(cp: &CheckpointV6, key_id: &[u8; 32]) -> [u8; 32] {
        let d = cp.digests();
        checkpoint_pq_message(
            CHECKPOINT_PQ_SUITE,
            key_id,
            &d.statement,
            &d.transition,
            &d.smt_root,
        )
    }

    fn status_of(value: &str) -> PersistenceChallengeStatus {
        match value {
            "proven" => PersistenceChallengeStatus::Proven,
            "pending" => PersistenceChallengeStatus::Pending,
            "unproven" => PersistenceChallengeStatus::Unproven,
            "not_found" => PersistenceChallengeStatus::NotFound,
            other => panic!("unknown status {other}"),
        }
    }

    fn reason_of(value: &str) -> Option<PersistenceChallengeReason> {
        match value {
            "" => None,
            "awaiting_checkpoint" => Some(PersistenceChallengeReason::AwaitingCheckpoint),
            "untrusted_attestation" => Some(PersistenceChallengeReason::UntrustedAttestation),
            "smt_commit_pending" => Some(PersistenceChallengeReason::SmtCommitPending),
            "no_attestation" => Some(PersistenceChallengeReason::NoAttestation),
            other => panic!("unknown reason {other}"),
        }
    }

    fn h32(v: &Value) -> [u8; 32] {
        hex_to_bytes32(v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))).expect("hex")
    }

    /// What a verifier does with the JSON alone: recompute the checkpoint
    /// message from the embedded checkpoint (it must equal
    /// `checkpointMessage`), rebuild the answer, and verify the signature under
    /// its own pinned key. Any digest input the wire omits makes this panic or
    /// fail verification.
    /// Verifies a wire answer, or names why it does not: `checkpoint_message_mismatch`
    /// when the summary does not recompute to `checkpointMessage`, else the
    /// crypto module's reason code.
    fn verify_from_wire(value: &Value, pinned: &[u8]) -> Result<(), &'static str> {
        let s = |v: &Value| {
            v.as_str()
                .unwrap_or_else(|| panic!("not a string: {v}"))
                .to_owned()
        };
        let checkpoint_message = value.get("checkpoint").filter(|c| !c.is_null()).map(|c| {
            let cp = CheckpointV6 {
                shard_id: s(&c["shardId"]),
                snapshot_root: h32(&c["snapshotRoot"]),
                size: s(&c["size"]).parse().expect("size"),
                signed_at_unix: s(&c["signedAtUnix"]).parse().expect("signedAtUnix"),
                prior_root: h32(&c["priorRoot"]),
                blake3_smt_root: h32(&c["blake3SmtRoot"]),
            };
            message_of(&cp, &h32(&c["keyIdHex"]))
        });
        if let Some(recomputed) = checkpoint_message {
            if recomputed != h32(&value["checkpointMessage"]) {
                return Err("checkpoint_message_mismatch");
            }
        }
        assert_eq!(
            checkpoint_message.is_none(),
            value["checkpointMessage"].is_null()
        );
        let (nonce, content_hash, shard_id) = (
            s(&value["nonce"]),
            s(&value["contentHash"]),
            s(&value["shardId"]),
        );
        let answer = PersistenceChallengeAnswerV2 {
            challenge_version: value["challengeVersion"].as_u64().expect("version") as u16,
            status: status_of(&s(&value["status"])),
            reason: reason_of(&s(&value["reason"])),
            nonce: &nonce,
            content_hash: &content_hash,
            shard_id: &shard_id,
            checkpoint_message,
            answered_at: value["answeredAt"].as_u64().expect("answeredAt"),
        };
        let sig = &value["answerSignature"];
        assert_eq!(sig["suite"], CHECKPOINT_PQ_SUITE);
        let signed = CheckpointPqSignature {
            key_id: h32(&sig["keyId"]),
            signature: hex::decode(s(&sig["signature"])).expect("hex signature"),
        };
        verify_persistence_challenge_v2(pinned, &answer, &signed).map_err(|e| e.code())
    }

    #[test]
    fn a_verifier_can_check_every_answer_from_the_wire_alone() {
        let request = request();
        let key = signing_key();
        let pk = key.public_key_bytes();
        let key_id = checkpoint_pq_key_id(&pk.clone().try_into().unwrap());
        let cp = checkpoint();
        let answered_at = 1_700_000_100u64;

        let cases = [
            // A denial still binds the checkpoint it is relative to.
            (PersistenceChallengeStatus::NotFound, None, true),
            (PersistenceChallengeStatus::Proven, None, true),
            (PersistenceChallengeStatus::Unproven, None, true),
            // No checkpoint at all: nothing checkpoint-shaped is signed.
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::NoAttestation),
                false,
            ),
        ];
        for (status, reason, has_checkpoint) in cases {
            let checkpoint_message = has_checkpoint.then(|| message_of(&cp, &key_id));
            let answer = PersistenceChallengeAnswerV2 {
                challenge_version: request.challenge_version,
                status,
                reason,
                nonce: &request.nonce,
                content_hash: &request.content_hash,
                shard_id: &request.shard_id,
                checkpoint_message,
                answered_at,
            };
            let signed = sign_persistence_challenge_v2(&key, &answer, &[6; 32]).expect("sign");
            let wire = ChallengeResponse {
                challenge_version: request.challenge_version,
                status: status.as_str(),
                reason: reason.map(|r| r.as_str()).unwrap_or(""),
                nonce: request.nonce.clone(),
                content_hash: request.content_hash.clone(),
                shard_id: request.shard_id.clone(),
                answered_at,
                checkpoint: has_checkpoint.then(|| checkpoint_summary(&cp, &key_id)),
                checkpoint_message: checkpoint_message.map(hex::encode),
                smt: None,
                answer_signature: AnswerSignature {
                    suite: CHECKPOINT_PQ_SUITE,
                    key_id: hex::encode(signed.key_id),
                    public_key: hex::encode(&pk),
                    signature: hex::encode(&signed.signature),
                },
            };
            let json = serde_json::to_value(&wire).expect("serialize");
            assert_eq!(verify_from_wire(&json, &pk), Ok(()));

            // Tampering with a bound field on the wire breaks verification.
            if has_checkpoint {
                // A summary that no longer matches the claimed message.
                let mut tampered = json.clone();
                tampered["checkpoint"]["priorRoot"] = Value::String("33".repeat(32));
                assert_eq!(
                    verify_from_wire(&tampered, &pk),
                    Err("checkpoint_message_mismatch")
                );
                // A consistent summary and message that the signature does
                // not cover: the signature check itself rejects it.
                let mut cp2 = cp.clone();
                cp2.prior_root = [0x33; 32];
                tampered["checkpointMessage"] =
                    Value::String(hex::encode(message_of(&cp2, &key_id)));
                assert_eq!(verify_from_wire(&tampered, &pk), Err("invalid_signature"));
            }
            // Any other signed field changed on the wire fails the signature.
            let mut tampered = json.clone();
            tampered["nonce"] = Value::String("another-nonce".into());
            assert_eq!(verify_from_wire(&tampered, &pk), Err("invalid_signature"));
            // An answer under a key other than the pinned one is refused by key ID.
            assert_eq!(
                verify_from_wire(&json, &other_key().public_key_bytes()),
                Err("key_id_mismatch")
            );
        }
    }
}
