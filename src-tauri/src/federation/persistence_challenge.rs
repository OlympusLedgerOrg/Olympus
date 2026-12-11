// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /federation/persistence-challenge` — ADR-0031 §4 (Option 1,
//! submitter-scoped). A caller who knows a `(content_hash, shard_id)` asks
//! whether the node's *signed* view of the ledger still contains that record,
//! and receives a BJJ-signed answer: `proven`, `pending` (with a reason),
//! `unproven`, or `not_found`.
//!
//! Three properties make the answer evidence rather than a claim:
//!
//! * the record key is rebuilt from the **stored row's** identity
//!   (`record_type`/`record_id`/`version`), never from caller input — dedup can
//!   return an identity that differs from the one a re-upload asked for;
//! * the proof must fold to the shard subtree root the latest
//!   `SmtRootAttestation` signs (ADR-0044), not to `proof.root_hash` (the tree's
//!   global root), and the attestation must verify under a trusted, in-window
//!   `CheckpointAuthority` key before the answer may say `proven` (format-3
//!   checkpoint PQ keys carry no validity window yet, so today every present
//!   record answers `pending/untrusted_attestation`; see `answer_challenge`).
//!   An existence
//!   proof must also carry the caller's `value_hash`, or a rewritten leaf at the
//!   same key would still answer `proven`;
//! * the whole answer — including a denial — is signed over a fresh nonce, so
//!   it cannot be replayed from before a deletion (ADR-0031 §4 "Answer").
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

use olympus_crypto::smt::{
    verify_existence_proof_against_shard_root, verify_nonexistence_proof_against_shard_root, Proof,
};
use olympus_crypto::{
    PersistenceChallengeAnswer, PersistenceChallengeCheckpoint, PersistenceChallengeReason,
    PersistenceChallengeReceipt, PersistenceChallengeStatus,
};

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

/// Version 2 answers carry format-3 checkpoint evidence (`checkpointId`,
/// `snapshotRoot`, string `size`, one SLH-DSA signature; ADR-0048 step 4).
/// Version 1 named the Poseidon/BJJ layout this node no longer produces, so a
/// v1 request is refused as unsupported rather than answered in the new
/// layout under the old number.
pub const CHALLENGE_VERSION: u16 = 2;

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

/// The BJJ signature over the answer digest, plus the authority public key so a
/// denial is verifiable even when `checkpoint` is `null` (a shard that has
/// never produced an attestation still has an authority key).
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnswerSignature {
    pub r8x: String,
    pub r8y: String,
    pub s: String,
    pub authority_pubkey_x: String,
    pub authority_pubkey_y: String,
}

/// The wire answer (ADR-0031 §4). `checkpoint` is the `CheckpointSummary`
/// object `GET /monitor/checkpoints/latest` serves and `receipt` is the object
/// `GET /ingest/records/{proof_id}` returns — both embedded verbatim (their own
/// field naming included), not re-shaped into a third envelope.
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
    pub answered_at: i64,
    pub checkpoint: Option<CheckpointSummary>,
    pub smt: Option<ChallengeSmt>,
    pub receipt: Option<crate::api::ingest::RecordProofResponse>,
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
    proof_id: String,
    record_type: String,
    record_id: String,
    version: i32,
    smt_committed: bool,
}

/// The answer itself, run under the per-pair flight lock so duplicates share
/// one `prove` walk.
async fn answer_challenge(
    state: &AppState,
    pool: &PgPool,
    request: &ChallengeRequest,
    expected_value: &[u8; 32],
) -> Result<ChallengeResponse, ApiError> {
    // Row lookup is scoped to the pair: dedup is per `(content_hash, shard_id)`
    // (migration 0038), so a hash alone can name records in two shards.
    let row = sqlx::query_as::<_, ChallengeRow>(
        "SELECT proof_id, record_type, record_id, version, smt_committed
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
    // Format-3 checkpoints sign the SMT root with their one SLH-DSA signature,
    // but `proven` also needs the signing key to be in its validity window at
    // the checkpoint's timestamp (ADR-0031 §4). Checkpoint PQ keys carry no
    // validity window yet (pins are bare keys; windows come with the wire-v5
    // trust work), so no attestation can be trusted for `proven` today: fail
    // closed to `pending/untrusted_attestation`, before any proof fold.
    let trust = match &attestation {
        Some(checkpoint) => {
            if let Err(e) = checkpoint.verify_own() {
                tracing::warn!("persistence-challenge: {e}");
            }
            AttestationTrust::Untrusted
        }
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

    // The receipt must be the object `GET /ingest/records/{id}` serves: same
    // snapshot-signature public key, and only rows whose Poseidon snapshot is
    // fully described (root, index, size) can enter the digest at all. Pre-0029
    // rows carry a root but no index/size, and embedding them would sign zeroes
    // the wire reports as null.
    let mut receipt = match &row {
        Some(row) => crate::api::ingest::proof_response_for_id(pool, &row.proof_id)
            .await
            .map_err(|e| {
                tracing::error!("persistence-challenge: receipt: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
            })?,
        None => None,
    };
    if let Some(receipt) = receipt.as_mut() {
        receipt.signature_public_key = crate::api::ingest::authority_public_key_json(state);
    }
    let receipt = receipt.filter(|receipt| {
        receipt.poseidon_root.is_some()
            && receipt.leaf_index.is_some()
            && receipt.snapshot_size.is_some()
    });

    let answered_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let checkpoint_id = attestation
        .as_ref()
        .map(|checkpoint| checkpoint.id.to_string());
    let (r8x, r8y, s, authority_x, authority_y) = {
        let key = crate::state::secret_bytes(&state.bjj_authority_key).ok_or_else(|| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "No BJJ authority key is loaded; the node cannot sign an answer.",
            )
        })?;
        let pubkey = state.bjj_authority_pubkey.as_ref().ok_or_else(|| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "No BJJ authority public key is loaded; the node cannot sign an answer.",
            )
        })?;

        let checkpoint_answer = match (&attestation, &checkpoint_id, attested_root_bytes) {
            (Some(checkpoint), Some(checkpoint_id), Some(root)) => {
                Some(PersistenceChallengeCheckpoint {
                    checkpoint_id,
                    ledger_root: &checkpoint.ledger_root,
                    tree_size: checkpoint.tree_size,
                    checkpoint_timestamp: checkpoint.checkpoint_timestamp,
                    blake3_smt_root: root,
                })
            }
            _ => None,
        };
        let receipt_answer = match &receipt {
            Some(receipt) => Some(PersistenceChallengeReceipt {
                poseidon_root: receipt.poseidon_root.as_deref().ok_or_else(|| {
                    err(StatusCode::INTERNAL_SERVER_ERROR, "Receipt lost its root.")
                })?,
                leaf_index: receipt.leaf_index.ok_or_else(|| {
                    err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Receipt lost its leaf index.",
                    )
                })?,
                snapshot_size: receipt.snapshot_size.ok_or_else(|| {
                    err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Receipt lost its snapshot size.",
                    )
                })?,
            }),
            None => None,
        };

        let answer = PersistenceChallengeAnswer {
            challenge_version: request.challenge_version,
            status,
            reason,
            nonce: &request.nonce,
            content_hash: &request.content_hash,
            shard_id: &request.shard_id,
            checkpoint: checkpoint_answer,
            receipt: receipt_answer,
            answered_at,
        };
        let (r8x, r8y, s) = sign_answer(key, &answer).map_err(|e| {
            tracing::error!("persistence-challenge: sign: {e}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to sign the challenge answer.",
            )
        })?;
        (
            r8x,
            r8y,
            s,
            crate::zk::proof::fr_to_decimal(&pubkey.x),
            crate::zk::proof::fr_to_decimal(&pubkey.y),
        )
    };

    Ok(ChallengeResponse {
        challenge_version: request.challenge_version,
        status: status.as_str(),
        reason: reason.map(|r| r.as_str()).unwrap_or(""),
        nonce: request.nonce.clone(),
        content_hash: request.content_hash.clone(),
        shard_id: request.shard_id.clone(),
        answered_at,
        checkpoint: checkpoint_summary,
        smt,
        receipt,
        answer_signature: AnswerSignature {
            r8x,
            r8y,
            s,
            authority_pubkey_x: authority_x,
            authority_pubkey_y: authority_y,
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
        answer_challenge(&state, pool, &request, &expected_value).await
    };
    drop(guard);

    answer.map(Json)
}

/// BJJ-EdDSA-sign a challenge answer (ADR-0031 §4), returning `(r8x, r8y, s)`
/// as canonical decimal `Fr` strings. The digest, including the nonce and
/// status, comes from `olympus_crypto::persistence_challenge_message`; it is
/// reduced modulo the Baby Jubjub prime-subgroup order `l` and mapped into
/// `Fr`, the same reduction SBT-open signing uses. The answer moves to an
/// SLH-DSA signature with the challenge's next version (ADR-0048).
fn sign_answer(
    bjj_key: &[u8; 32],
    answer: &PersistenceChallengeAnswer<'_>,
) -> Result<(String, String, String), String> {
    use ark_ff::PrimeField;
    let l: num_bigint::BigUint = crate::zk::witness::baby_jubjub::BABYJ_SUBGROUP_ORDER
        .parse()
        .expect("static decimal");
    let digest = olympus_crypto::persistence_challenge_message(answer);
    let reduced = num_bigint::BigUint::from_bytes_be(&digest) % l;
    let msg = ark_bn254::Fr::from_le_bytes_mod_order(&reduced.to_bytes_le());
    let sig = crate::zk::witness::baby_jubjub::sign(bjj_key, msg)
        .map_err(|e| format!("BJJ sign persistence challenge: {e}"))?;
    Ok((
        crate::zk::proof::fr_to_decimal(&sig.r8x),
        crate::zk::proof::fr_to_decimal(&sig.r8y),
        crate::zk::proof::fr_to_decimal(&sig.s),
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
    use serde_json::Value;

    fn hash() -> String {
        std::iter::repeat('a').take(64).collect()
    }

    fn nonce() -> String {
        (0..32).map(|i| char::from(b'a' + (i % 26) as u8)).collect()
    }

    fn leak(value: &str) -> &'static str {
        Box::leak(value.to_owned().into_boxed_str())
    }

    fn request() -> ChallengeRequest {
        let hash = hash();
        let nonce = nonce();
        let value = serde_json::json!({
            "challenge_version": CHALLENGE_VERSION,
            "content_hash": hash,
            "shard_id": "files",
            "nonce": nonce,
        });
        parse_challenge_request(
            &olympus_crypto::canonical::canonicalize_bytes(value.to_string().as_bytes())
                .expect("canonical"),
        )
        .expect("request")
    }

    fn checkpoint_summary(
        id: &str,
        ledger_root: &str,
        tree_size: i64,
        timestamp: i64,
    ) -> CheckpointSummary {
        CheckpointSummary {
            checkpoint: crate::anchoring::own_checkpoint::CheckpointEvidence {
                checkpoint_id: id.to_owned(),
                format_version: "3".to_owned(),
                shard_id: "files".to_owned(),
                snapshot_root: ledger_root.to_owned(),
                size: tree_size.to_string(),
                signed_at_unix: timestamp.to_string(),
                prior_root: "b".repeat(64),
                blake3_smt_root: "c".repeat(64),
                pq_suite: olympus_crypto::checkpoint_pq::CHECKPOINT_PQ_SUITE,
                key_id_hex: "d".repeat(64),
                signature_hex: "e".repeat(64),
            },
            append_leaf: "f".repeat(64),
            append_path: serde_json::json!({"path_elements": [], "path_indices": []}),
            anchor_hash: "a".repeat(64),
            ed25519_pubkey_hex: None,
            ed25519_signature_hex: None,
        }
    }

    fn answer(
        request: &ChallengeRequest,
        status: PersistenceChallengeStatus,
        reason: Option<PersistenceChallengeReason>,
        checkpoint: Option<(&str, &str, i64, i64, [u8; 32])>,
        receipt: Option<(&str, u64, u64)>,
        answered_at: i64,
    ) -> PersistenceChallengeAnswer<'static> {
        PersistenceChallengeAnswer {
            challenge_version: request.challenge_version,
            status,
            reason,
            nonce: leak(&request.nonce),
            content_hash: leak(&request.content_hash),
            shard_id: leak(&request.shard_id),
            checkpoint: checkpoint.map(|(id, ledger_root, tree_size, timestamp, root)| {
                PersistenceChallengeCheckpoint {
                    checkpoint_id: leak(id),
                    ledger_root: leak(ledger_root),
                    tree_size,
                    checkpoint_timestamp: timestamp,
                    blake3_smt_root: root,
                }
            }),
            receipt: receipt.map(|(poseidon_root, leaf_index, snapshot_size)| {
                PersistenceChallengeReceipt {
                    poseidon_root: leak(poseidon_root),
                    leaf_index,
                    snapshot_size,
                }
            }),
            answered_at,
        }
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

    /// Rebuild the signed inputs using **only** the JSON. Any digest input the
    /// wire omits makes this panic or produce a different digest — the property
    /// ADR-0031 §4 promises a verifier, and the reason a denial also needs the
    /// attested root (the checkpoint object does not carry it).
    fn answer_from_wire(value: &Value) -> PersistenceChallengeAnswer<'static> {
        let string = |v: &Value| {
            v.as_str()
                .unwrap_or_else(|| panic!("not a string: {v}"))
                .to_owned()
        };
        let checkpoint = value.get("checkpoint").filter(|c| !c.is_null()).map(|c| {
            PersistenceChallengeCheckpoint {
                checkpoint_id: leak(&string(&c["checkpointId"])),
                ledger_root: leak(&string(&c["snapshotRoot"])),
                tree_size: string(&c["size"]).parse().expect("size"),
                checkpoint_timestamp: string(&c["signedAtUnix"]).parse().expect("signedAtUnix"),
                blake3_smt_root: hex_to_bytes32(
                    value["smt"]["blake3SmtRoot"].as_str().expect("smt root"),
                )
                .expect("hex root"),
            }
        });
        let receipt =
            value
                .get("receipt")
                .filter(|r| !r.is_null())
                .map(|r| PersistenceChallengeReceipt {
                    // Verbatim `GET /ingest/records/{id}` shape: snake_case.
                    poseidon_root: leak(&string(&r["poseidon_root"])),
                    leaf_index: r["leaf_index"].as_u64().expect("leaf_index"),
                    snapshot_size: r["snapshot_size"].as_u64().expect("snapshot_size"),
                });
        PersistenceChallengeAnswer {
            challenge_version: value["challengeVersion"]
                .as_u64()
                .expect("challengeVersion") as u16,
            status: status_of(&string(&value["status"])),
            reason: reason_of(&string(&value["reason"])),
            nonce: leak(&string(&value["nonce"])),
            content_hash: leak(&string(&value["contentHash"])),
            shard_id: leak(&string(&value["shardId"])),
            checkpoint,
            receipt,
            answered_at: value["answeredAt"].as_i64().expect("answeredAt"),
        }
    }

    fn record_receipt(
        poseidon_root: &str,
        leaf_index: u64,
        snapshot_size: u64,
    ) -> crate::api::ingest::RecordProofResponse {
        crate::api::ingest::RecordProofResponse {
            proof_id: "proof".to_owned(),
            record_id: "record".to_owned(),
            shard_id: "files".to_owned(),
            record_type: "document".to_owned(),
            content_hash: hash(),
            original_root: None,
            merkle_root: "root".to_owned(),
            ledger_entry_hash: "entry".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            batch_id: None,
            poseidon_root: Some(poseidon_root.to_owned()),
            canonicalization: None,
            merkle_proof: serde_json::json!([]),
            signature: None,
            issuer: "issuer".to_owned(),
            signature_public_key: None,
            leaf_index: Some(leaf_index),
            snapshot_size: Some(snapshot_size),
            merkle_proof_valid: None,
            original_hash: None,
            is_redacted: false,
        }
    }

    fn response(
        request: &ChallengeRequest,
        status: &'static str,
        reason: &'static str,
        checkpoint: Option<CheckpointSummary>,
        smt: Option<ChallengeSmt>,
        receipt: Option<crate::api::ingest::RecordProofResponse>,
        answered_at: i64,
    ) -> ChallengeResponse {
        ChallengeResponse {
            challenge_version: request.challenge_version,
            status,
            reason,
            nonce: request.nonce.clone(),
            content_hash: request.content_hash.clone(),
            shard_id: request.shard_id.clone(),
            answered_at,
            checkpoint,
            smt,
            receipt,
            answer_signature: AnswerSignature {
                r8x: "1".to_owned(),
                r8y: "2".to_owned(),
                s: "3".to_owned(),
                authority_pubkey_x: "4".to_owned(),
                authority_pubkey_y: "5".to_owned(),
            },
        }
    }

    #[test]
    fn every_digest_input_is_recoverable_from_the_wire() {
        let request = request();
        let root = [0x44u8; 32];
        let checkpoint = (
            "checkpoint-id",
            "12345678901234567890",
            9i64,
            1_700_000_000i64,
            root,
        );
        let receipt = ("98765432109876543210", 42u64, 43u64);
        let answered_at = 1_700_000_100i64;

        let cases = [
            // A denial still carries the attested root + signature so the
            // signature over its digest can be checked.
            (
                PersistenceChallengeStatus::NotFound,
                None,
                Some(checkpoint),
                None,
                "not_found",
                "",
                true,
            ),
            (
                PersistenceChallengeStatus::Proven,
                None,
                Some(checkpoint),
                Some(receipt),
                "proven",
                "",
                true,
            ),
            (
                PersistenceChallengeStatus::Unproven,
                None,
                Some(checkpoint),
                None,
                "unproven",
                "",
                true,
            ),
            // No attestation at all: nothing root-shaped is signed.
            (
                PersistenceChallengeStatus::Pending,
                Some(PersistenceChallengeReason::NoAttestation),
                None,
                None,
                "pending",
                "no_attestation",
                false,
            ),
        ];

        for (status, reason, checkpoint_input, receipt_input, status_str, reason_str, has_smt) in
            cases
        {
            let answer = answer(
                &request,
                status,
                reason,
                checkpoint_input,
                receipt_input,
                answered_at,
            );
            let expected = olympus_crypto::persistence_challenge_message(&answer);

            let summary = checkpoint_input.map(|(id, ledger_root, tree_size, ts, _)| {
                checkpoint_summary(id, ledger_root, tree_size, ts)
            });
            let smt = checkpoint_input.map(|(id, ledger_root, tree_size, _, root)| ChallengeSmt {
                blake3_smt_root: hex::encode(root),
                proof: None,
                checkpoint_id: id.to_owned(),
                ledger_root: ledger_root.to_owned(),
                tree_size,
            });
            let wire_receipt = receipt_input.map(|(root, leaf_index, snapshot_size)| {
                record_receipt(root, leaf_index, snapshot_size)
            });
            let wire = response(
                &request,
                status_str,
                reason_str,
                summary,
                smt,
                wire_receipt,
                answered_at,
            );
            let json = serde_json::to_value(&wire).expect("serialize");
            assert_eq!(
                json["smt"].is_null(),
                !has_smt,
                "smt presence for {status_str}"
            );
            assert_eq!(
                olympus_crypto::persistence_challenge_message(&answer_from_wire(&json)),
                expected,
                "digest inputs must round-trip through the wire for {status_str}"
            );
        }
    }
}
