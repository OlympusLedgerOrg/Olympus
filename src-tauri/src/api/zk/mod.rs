//! Canonicalization proof HTTP routes (ADR-0040, recomposed by ADR-0045 step 5).
//!
//! POST /zk/verify  — verify a canonicalization receipt bound to a record
//!                    committed under a signed BLAKE3 SMT shard root
//! POST /zk/prove   — produce a canonicalization receipt for a JSON source
//!
//! No route here verifies or produces a Groth16 proof. Every Groth16
//! identifier these routes once served answers `410 Gone` with a pointer to
//! its replacement.
//!
//! The live statement, [`CANONICALIZATION_RECEIPT_INCLUSION_ID`], is: "this
//! private JSON canonicalizes to a record committed in a root Olympus signed".
//! It holds only when all four checks below pass. They are numbered as in
//! ADR-0045; `check_membership` compares the `value_hash` before folding the
//! proof, because the comparison is cheaper.
//!
//! 1. the succinct receipt verifies under the pinned guest image, and its
//!    journal decodes (ADR-0040);
//! 2. the caller's `sourceCommitment` equals the journal's;
//! 3. the BLAKE3 SMT existence proof folds to the shard root it names, and
//!    that root is covered by a stored format-3 checkpoint whose SLH-DSA
//!    signature verifies under a pinned (or this node's own) checkpoint key;
//! 4. the proved leaf's `value_hash` equals the journal's `canonical_digest`.
//!
//! Step 4 holds for a JSON record because `/ingest/files` commits the
//! canonical form of an upload declared JSON, so its `value_hash` is
//! `BLAKE3(canonical bytes)`. Uploads that claim to be redactions (those
//! whose `original_hash` resolves to a committed record in the shard) are exempt:
//! they commit their bytes as produced, so a
//! matching canonicalization receipt is not guaranteed for a redacted record.

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use olympus_crypto::canonical_proof::CanonicalizationClaim;
use olympus_crypto::smt::{verify_existence_proof_against_shard_root, Proof};
use serde::{Deserialize, Serialize};

use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;

/// Receipts checked at the same time, for local and onion callers together.
const CANONICALIZATION_VERIFY_SLOTS: usize = 2;
/// How many of those slots anonymous onion callers may hold or wait for. The
/// rest stay free for this node's own users.
#[cfg(feature = "federation")]
const MAX_CONCURRENT_PUBLIC_VERIFICATIONS: usize = 1;
#[cfg(feature = "federation")]
const _: () = assert!(MAX_CONCURRENT_PUBLIC_VERIFICATIONS < CANONICALIZATION_VERIFY_SLOTS);
#[cfg(feature = "federation")]
static PUBLIC_VERIFY_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_PUBLIC_VERIFICATIONS);

type ApiError = (StatusCode, Json<serde_json::Value>);

// A 16 MiB serialized receipt expands to about 21.4 MiB in base64. Keep this
// route below the server-wide body cap so JSON extraction cannot allocate the
// full global allowance before receipt-specific checks run.
const VERIFY_BODY_LIMIT: usize = 24 * 1024 * 1024;
const MAX_CIRCUIT_ID_BYTES: usize = 64;
const MAX_SOURCE_COMMITMENT_BYTES: usize = 64;
/// Shard identifiers are 1–128 characters at ingest (`sanitize_shard`).
const MAX_SHARD_ID_BYTES: usize = 128;
const MAX_CANONICALIZATION_RECEIPT_BASE64_BYTES: usize =
    olympus_crypto::canonical_proof::MAX_CANONICAL_RECEIPT_BYTES.div_ceil(3) * 4;
const CANONICALIZATION_VERIFY_QUEUE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);
static CANONICALIZATION_VERIFY_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(CANONICALIZATION_VERIFY_SLOTS);

#[cfg(feature = "zkvm-prover")]
const CANONICALIZATION_PROVE_QUEUE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(120);
#[cfg(feature = "zkvm-prover")]
static CANONICALIZATION_PROVE_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(1);

/// The canonicalization composite (ADR-0045 step 5): receipt plus a BLAKE3
/// SMT membership proof under a signed shard root. No Groth16 proof.
const CANONICALIZATION_RECEIPT_INCLUSION_ID: &str = "canonicalization_receipt_inclusion";

/// Retired identifiers, kept only to answer each with a precise 410.
const RETIRED_UNIFIED_CANONICALIZATION_SIGN_ID: &str =
    "unified_canonicalization_inclusion_root_sign";
const RETIRED_UNIFIED_CANONICALIZATION_ID: &str = "unified_canonicalization_inclusion_root";
const RETIRED_UNIFIED_SECTION_COMMITMENT_ID: &str = "unified_section_commitment_inclusion_root";
const RETIRED_NON_EXISTENCE_ID: &str = "non_existence";
const RETIRED_DOCUMENT_EXISTENCE_ID: &str = "document_existence";

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

/// The 410 for a retired identifier, or `None` for any other.
///
/// * `non_existence` (OLY-H2, then ADR-0045): absence from a *caller-supplied*
///   root that nothing bound to the signed ledger.
/// * `document_existence` (ADR-0045 step 4): the proof restated a path the
///   caller already held beside it.
/// * The three unified identifiers (ADR-0045 step 5): the Groth16 inclusion
///   proof against caller-chosen roots is replaced by a membership proof
///   under a root Olympus signs. `_sign` was retired earlier because no circuit
///   ever verified a checkpoint signature.
fn retired_identifier_error(circuit: &str) -> Option<ApiError> {
    let detail = match circuit {
        RETIRED_NON_EXISTENCE_ID => {
            "non_existence is retired (ADR-0045): its root was caller-supplied and \
             bound to no signed ledger checkpoint, so it was never an authenticated \
             absence claim. Use GET /monitor/proof/blake3/absence for anchored \
             absence (read/verify scope), or GET /monitor/proof/blake3/{content_hash} \
             for membership"
        }
        RETIRED_DOCUMENT_EXISTENCE_ID => {
            "document_existence is retired (ADR-0045): record existence is now the \
             signed snapshot path itself, verified offline with no Groth16 \
             proof. Fetch it from GET /monitor/proof/{content_hash} and verify it \
             against a trust anchor from GET /monitor/checkpoint-authorities"
        }
        RETIRED_UNIFIED_CANONICALIZATION_SIGN_ID
        | RETIRED_UNIFIED_CANONICALIZATION_ID
        | RETIRED_UNIFIED_SECTION_COMMITMENT_ID => {
            "the unified canonicalization circuits are retired (ADR-0045): a Groth16 \
             proof against caller-chosen roots is replaced by a membership proof \
             under a signed BLAKE3 SMT shard root. Use canonicalization_receipt_inclusion \
             with a canonicalizationReceipt, its sourceCommitment, and smtEvidence from \
             GET /monitor/proof/blake3/{content_hash}"
        }
        _ => return None,
    };
    Some(err(StatusCode::GONE, detail))
}

fn ensure_bounded(field: &'static str, actual: usize, maximum: usize) -> Result<(), ApiError> {
    if actual > maximum {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("{field} exceeds its verification limit"),
        ));
    }
    Ok(())
}

/// Refuse retired and unknown identifiers before any other field is read, so a
/// retired request answers 410 whatever else it carries. Never reflects the
/// caller's identifier back.
fn check_live_identifier(circuit: &str) -> Result<(), ApiError> {
    if circuit.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "circuit identifier must not be empty",
        ));
    }
    ensure_bounded("circuit identifier", circuit.len(), MAX_CIRCUIT_ID_BYTES)?;
    if let Some(gone) = retired_identifier_error(circuit) {
        return Err(gone);
    }
    if circuit != CANONICALIZATION_RECEIPT_INCLUSION_ID {
        return Err(err(StatusCode::BAD_REQUEST, "unknown circuit identifier"));
    }
    Ok(())
}

// ── POST /zk/verify ──────────────────────────────────────────────────────────

/// Unknown fields are ignored, so a retired request that still carries
/// `proofJson`/`publicSignals` parses and gets its 410.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyRequest {
    circuit: String,
    #[serde(default)]
    canonicalization_receipt: Option<String>,
    /// Canonical lowercase hex commitment to the private source bytes, so a
    /// valid receipt for some unrelated private JSON cannot satisfy the
    /// caller's statement.
    #[serde(default)]
    source_commitment: Option<String>,
    #[serde(default)]
    smt_evidence: Option<SmtEvidence>,
}

/// The membership evidence. Field names match
/// `GET /monitor/proof/blake3/{content_hash}`, so its response can be passed
/// verbatim. Its signature fields are deliberately not read: the attestation
/// is loaded from this node's own `own_checkpoints` by root, so its signing
/// window is checked against the stored checkpoint time rather than a
/// caller-supplied one.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmtEvidence {
    shard_id: String,
    proof: Proof,
    blake3_smt_root: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyResponse {
    valid: bool,
    circuit: String,
    /// Why `valid` is false. Absent when it is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// What the verdict is about. Present whenever the receipt verified, so a
    /// `valid` answer always names the guest image that authenticated the
    /// journal, the journal it authenticated and the signed root it was
    /// checked against, rather than a bare boolean. A `valid: false` verdict
    /// carries it too: the receipt held, and `detail` says which later step
    /// did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    binding: Option<VerdictBinding>,
}

/// The statement a verdict covers. Every field is lowercase hex except the
/// lengths, which are byte counts.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct VerdictBinding {
    /// RISC Zero image ID the receipt verified under: the one this node
    /// computes from its committed guest ELF and checks against the committed
    /// `olympus_canonicalization_guest.id`.
    image_id: String,
    journal: JournalBinding,
    /// The shard and signed BLAKE3 SMT root the membership step used.
    shard_id: String,
    blake3_smt_root: String,
}

/// The receipt-authenticated journal, decoded, and the digest that binds it.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct JournalBinding {
    /// Journal encoding and version (`CANONICAL_CLAIM_MAGIC`).
    encoding: &'static str,
    /// SHA-256 of the exact journal bytes: the journal digest the RISC Zero
    /// receipt claim commits to. Decoding is canonical, so re-encoding the
    /// decoded claim reproduces those bytes.
    digest: String,
    source_len: u64,
    canonical_len: u64,
    source_commitment: String,
    canonical_digest: String,
    content_hash: String,
}

fn verdict_binding(
    image_id: &str,
    claim: &CanonicalizationClaim,
    shard_id: &str,
    shard_root: &[u8; 32],
) -> VerdictBinding {
    use sha2::{Digest as _, Sha256};

    let journal = claim.encode();
    let digest: [u8; 32] = Sha256::digest(journal).into();
    VerdictBinding {
        image_id: image_id.to_owned(),
        journal: JournalBinding {
            encoding: "OLYCAN02",
            digest: hex::encode(digest),
            source_len: claim.source_len,
            canonical_len: claim.canonical_len,
            source_commitment: hex::encode(claim.source_commitment),
            canonical_digest: hex::encode(claim.canonical_digest),
            content_hash: hex::encode(claim.content_hash),
        },
        shard_id: shard_id.to_owned(),
        blake3_smt_root: hex::encode(shard_root),
    }
}

/// Why a well-formed composite did not verify. Each is a `valid: false`
/// verdict, not a request error: the request was understood and the statement
/// is false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InclusionFailure {
    /// The evidence proves absence, not membership.
    NotAnExistenceProof,
    /// The proof's leaf names a different shard than the evidence.
    ShardMismatch,
    /// Step 4: the committed record is not this document's canonical form.
    ValueHashMismatch,
    /// Step 3: the proof does not fold to the named shard root.
    ProofDoesNotFold,
    /// Step 3: this node holds no complete attestation for that root.
    RootNotAttested,
    /// Step 3: no trusted `CheckpointAuthority` key in window verifies it.
    AttestationUnverified,
}

impl InclusionFailure {
    fn detail(self) -> &'static str {
        match self {
            Self::NotAnExistenceProof => "smtEvidence.proof is a non-existence proof",
            Self::ShardMismatch => "smtEvidence.proof's leaf names a different shard",
            Self::ValueHashMismatch => {
                "the proved leaf's value_hash is not the receipt's canonical_digest"
            }
            Self::ProofDoesNotFold => "smtEvidence.proof does not fold to blake3SmtRoot",
            Self::RootNotAttested => {
                "blake3SmtRoot carries no SMT root attestation on this node for that shard"
            }
            Self::AttestationUnverified => {
                "the SMT root attestation does not verify under a trusted checkpoint authority"
            }
        }
    }
}

/// Steps 3 (fold) and 4 (equality) for a journal the receipt already
/// authenticated. Pure, so each refusal is testable without a receipt.
fn check_membership(
    claim: &CanonicalizationClaim,
    evidence: &SmtEvidence,
    shard_root: &[u8; 32],
) -> Result<(), InclusionFailure> {
    let Proof::Existence(proof) = &evidence.proof else {
        return Err(InclusionFailure::NotAnExistenceProof);
    };
    if proof.shard_id != evidence.shard_id {
        return Err(InclusionFailure::ShardMismatch);
    }
    if proof.value_hash != claim.canonical_digest {
        return Err(InclusionFailure::ValueHashMismatch);
    }
    if !verify_existence_proof_against_shard_root(proof, &evidence.shard_id, shard_root) {
        return Err(InclusionFailure::ProofDoesNotFold);
    }
    Ok(())
}

fn parse_root_hex(root: &str) -> Result<[u8; 32], ApiError> {
    let invalid = || {
        err(
            StatusCode::BAD_REQUEST,
            "smtEvidence.blake3SmtRoot must be 64 hexadecimal characters",
        )
    };
    if root.len() != 64 {
        return Err(invalid());
    }
    hex::decode(root)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(invalid)
}

/// Reject malformed or resource-heavy verification requests before acquiring a
/// verifier permit or dispatching a blocking worker.
fn validate_verify_request(req: &VerifyRequest) -> Result<(), ApiError> {
    check_live_identifier(&req.circuit)?;
    let receipt = req.canonicalization_receipt.as_deref().ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "canonicalizationReceipt is required",
        )
    })?;
    ensure_bounded(
        "canonicalizationReceipt",
        receipt.len(),
        MAX_CANONICALIZATION_RECEIPT_BASE64_BYTES,
    )?;
    let commitment = req
        .source_commitment
        .as_deref()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "sourceCommitment is required"))?;
    ensure_bounded(
        "sourceCommitment",
        commitment.len(),
        MAX_SOURCE_COMMITMENT_BYTES,
    )?;
    let evidence = req
        .smt_evidence
        .as_ref()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "smtEvidence is required"))?;
    ensure_bounded(
        "smtEvidence.shardId",
        evidence.shard_id.len(),
        MAX_SHARD_ID_BYTES,
    )?;
    if evidence.shard_id.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "smtEvidence.shardId must not be empty",
        ));
    }
    parse_root_hex(&evidence.blake3_smt_root)?;
    Ok(())
}

async fn verify(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    if !auth.has_scope("verify") && !auth.has_scope("read") && !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope: one of 'verify', 'read', or 'admin'",
        ));
    }
    verify_request(&state, req, None).await
}

/// Tor/public verification variant, with the same rate limit and timeout as
/// the authenticated route. It reads only attested roots, which the Monitor
/// API already publishes, and no node secret.
#[cfg(feature = "federation")]
async fn verify_public(
    State(state): State<AppState>,
    _rl: RateLimit,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let permit = PUBLIC_VERIFY_PERMITS.acquire().await.map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Public verification is unavailable.",
        )
    })?;
    verify_request(&state, req, Some(permit)).await
}

async fn verify_request(
    state: &AppState,
    req: VerifyRequest,
    public_permit: Option<tokio::sync::SemaphorePermit<'static>>,
) -> Result<Json<VerifyResponse>, ApiError> {
    validate_verify_request(&req)?;
    let VerifyRequest {
        circuit,
        canonicalization_receipt,
        source_commitment,
        smt_evidence,
    } = req;
    let (Some(receipt), Some(source_commitment), Some(evidence)) =
        (canonicalization_receipt, source_commitment, smt_evidence)
    else {
        unreachable!("validate_verify_request requires all three");
    };
    let shard_root = parse_root_hex(&evidence.blake3_smt_root)?;
    let pool = state
        .pool
        .clone()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let canonicalization_permit = tokio::time::timeout(
        CANONICALIZATION_VERIFY_QUEUE_TIMEOUT,
        CANONICALIZATION_VERIFY_PERMITS.acquire(),
    )
    .await
    .map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "canonicalization verifier queue exceeded its 30s budget",
        )
    })?
    .map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "canonicalization verifier is unavailable",
        )
    })?;

    // Steps 1, 2, 3 (fold) and 4, in the blocking worker. Both permits move in
    // with it, so dropping the async JoinHandle (for example when the Tor
    // request timeout expires) cannot release either while the receipt
    // verifier is still consuming CPU.
    let (evidence, membership, binding) = tokio::task::spawn_blocking(move || {
        let _public_permit = public_permit;
        let _canonicalization_permit = canonicalization_permit;
        let verified = crate::zk::canonicalization::verify_receipt_base64(&receipt)
            .map_err(map_canonicalization_receipt_error)?;
        // The image the receipt just verified under; cached, so not recomputed.
        let image_id = crate::zk::canonicalization::canonicalization_image_id()
            .map_err(map_canonicalization_receipt_error)?
            .to_string();
        verify_source_commitment(&source_commitment, &verified.claim.source_commitment)?;
        let membership = check_membership(&verified.claim, &evidence, &shard_root);
        let binding = verdict_binding(&image_id, &verified.claim, &evidence.shard_id, &shard_root);
        Ok::<_, ApiError>((evidence, membership, binding))
    })
    .await
    .map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "verification worker failed",
        )
    })??;

    // Step 3 (authentication): the root must be one this node signed.
    let outcome = match membership {
        Err(failure) => Err(failure),
        Ok(()) => authenticate_shard_root(state, &pool, &evidence.shard_id, &shard_root).await?,
    };
    Ok(Json(VerifyResponse {
        valid: outcome.is_ok(),
        circuit,
        detail: outcome.err().map(|f| f.detail().to_owned()),
        binding: Some(binding),
    }))
}

/// Load the newest checkpoint this node signed over `shard_root` and verify
/// its SLH-DSA signature under the pinned (or own) checkpoint key: the same
/// policy as `GET /monitor/proof/blake3/{content_hash}`.
async fn authenticate_shard_root(
    _state: &AppState,
    pool: &sqlx::PgPool,
    shard_id: &str,
    shard_root: &[u8; 32],
) -> Result<Result<(), InclusionFailure>, ApiError> {
    let root_hex = hex::encode(shard_root);
    let checkpoint = crate::anchoring::own_checkpoint::smt_attestation_for_shard_root(
        pool,
        crate::anchoring::CHECKPOINT_SCOPE_SHARD,
        shard_id,
        &root_hex,
    )
    .await
    .map_err(|e| {
        tracing::error!("zk verify: load checkpoint for SMT root: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
    })?;
    let Some(checkpoint) = checkpoint else {
        return Ok(Err(InclusionFailure::RootNotAttested));
    };
    Ok(match checkpoint.verify_own() {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::warn!("zk verify: {e}");
            Err(InclusionFailure::AttestationUnverified)
        }
    })
}

fn map_canonicalization_receipt_error(
    error: crate::zk::canonicalization::CanonicalizationReceiptError,
) -> ApiError {
    use crate::zk::canonicalization::CanonicalizationReceiptError;

    let status = match error {
        CanonicalizationReceiptError::PlaceholderArtifact
        | CanonicalizationReceiptError::InvalidGuestImage(_)
        | CanonicalizationReceiptError::GuestImageIdMismatch => StatusCode::SERVICE_UNAVAILABLE,
        CanonicalizationReceiptError::ReceiptTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        #[cfg(feature = "zkvm-prover")]
        CanonicalizationReceiptError::Proving(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    err(status, &format!("canonicalization receipt: {error}"))
}

fn verify_source_commitment(expected_hex: &str, actual: &[u8; 32]) -> Result<(), ApiError> {
    if expected_hex.len() != 64
        || !expected_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "sourceCommitment must be exactly 64 lowercase hexadecimal characters",
        ));
    }
    let decoded = hex::decode(expected_hex).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "sourceCommitment must be exactly 64 lowercase hexadecimal characters",
        )
    })?;
    if decoded.as_slice() != actual {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "sourceCommitment does not match the canonicalization receipt",
        ));
    }
    Ok(())
}

// ── POST /zk/prove ───────────────────────────────────────────────────────────

/// Unknown fields (the retired `keysDir`) are ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProveRequest {
    circuit: String,
    #[cfg_attr(not(feature = "zkvm-prover"), allow(dead_code))]
    #[serde(default)]
    witness: serde_json::Value,
}

/// A receipt only. The membership half of the statement is already public at
/// `GET /monitor/proof/blake3/{content_hash}`; nothing is proved about it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProveResponse {
    circuit: String,
    canonicalization_receipt: String,
    source_commitment: String,
    /// The `value_hash` a matching ledger record carries, and so the
    /// `content_hash` to fetch `smtEvidence` for.
    canonical_digest: String,
}

async fn prove(
    State(_state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    Json(req): Json<ProveRequest>,
) -> Result<Json<ProveResponse>, ApiError> {
    if !auth.has_scope("prove") && !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope: one of 'prove' or 'admin'",
        ));
    }
    // Refuse before any source is decoded or prover work is queued, so a
    // retired identifier answers 410 on every build.
    check_live_identifier(&req.circuit)?;
    prove_receipt(req).await.map(Json)
}

#[cfg(not(feature = "zkvm-prover"))]
async fn prove_receipt(_req: ProveRequest) -> Result<ProveResponse, ApiError> {
    Err(err(
        StatusCode::SERVICE_UNAVAILABLE,
        "local canonicalization proving requires a Linux/WSL2 build with the zkvm-prover \
         feature; verification remains available on every platform",
    ))
}

#[cfg(feature = "zkvm-prover")]
async fn prove_receipt(req: ProveRequest) -> Result<ProveResponse, ApiError> {
    // Defense in depth: the /zk/prove route is wrapped by a 300-second
    // `TimeoutLayer` in server/mod.rs; this returns 504 at the same budget.
    // It does not cancel the blocking worker, which is why the permit moves
    // into it (audit F-11).
    const PROVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

    let source = decode_canonicalization_source(&req.witness)?;
    // Reject a malformed source before starting the expensive zkVM prover.
    // This native claim is only a pre-check; the response is derived from,
    // and accepted only with, a verified receipt.
    let native_claim =
        olympus_crypto::canonical_proof::canonicalization_claim(&source).map_err(|error| {
            use olympus_crypto::canonical_proof::{
                CanonicalClaimError, ProveCanonicalizationError,
            };
            let status = match &error {
                ProveCanonicalizationError::Claim(
                    CanonicalClaimError::SourceTooLarge(_)
                    | CanonicalClaimError::CanonicalTooLarge(_),
                ) => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::BAD_REQUEST,
            };
            err(status, &format!("canonicalization source: {error}"))
        })?;

    // Queue at most one local canonicalization proof at a time.
    let permit = tokio::time::timeout(
        CANONICALIZATION_PROVE_QUEUE_TIMEOUT,
        CANONICALIZATION_PROVE_PERMITS.acquire(),
    )
    .await
    .map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "canonicalization prover queue exceeded its 120s budget",
        )
    })?
    .map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "canonicalization prover is unavailable",
        )
    })?;

    let circuit = req.circuit;
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (receipt, verified) = crate::zk::canonicalization::prove_source_base64(&source)
            .map_err(map_canonicalization_receipt_error)?;
        if verified.claim != native_claim {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "canonicalization guest journal disagrees with the host pre-check",
            ));
        }
        Ok(ProveResponse {
            circuit,
            canonicalization_receipt: receipt,
            source_commitment: hex::encode(verified.claim.source_commitment),
            canonical_digest: hex::encode(verified.claim.canonical_digest),
        })
    });
    match tokio::time::timeout(PROVE_TIMEOUT, worker).await {
        Ok(Ok(inner)) => inner,
        Ok(Err(e)) => Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("thread join: {e}"),
        )),
        Err(_elapsed) => Err(err(
            StatusCode::GATEWAY_TIMEOUT,
            &format!(
                "prove exceeded {}s budget — see audit F-11",
                PROVE_TIMEOUT.as_secs()
            ),
        )),
    }
}

#[cfg(feature = "zkvm-prover")]
fn decode_canonicalization_source(witness: &serde_json::Value) -> Result<Vec<u8>, ApiError> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use olympus_crypto::canonical_proof::MAX_CANONICAL_SOURCE_BYTES;

    let encoded = witness
        .get("sourceDocumentBase64")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "missing witness.sourceDocumentBase64 for canonicalization proof",
            )
        })?;
    let max_encoded = MAX_CANONICAL_SOURCE_BYTES.div_ceil(3) * 4;
    if encoded.len() > max_encoded {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "witness.sourceDocumentBase64 exceeds the canonicalization proof limit",
        ));
    }
    let source = BASE64.decode(encoded).map_err(|error| {
        err(
            StatusCode::BAD_REQUEST,
            &format!("witness.sourceDocumentBase64: {error}"),
        )
    })?;
    if source.len() > MAX_CANONICAL_SOURCE_BYTES {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "source document exceeds the canonicalization proof limit",
        ));
    }
    if BASE64.encode(&source) != encoded {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "witness.sourceDocumentBase64 is not canonical base64",
        ));
    }
    Ok(source)
}

// ── Router ───────────────────────────────────────────────────────────────────

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/zk/verify",
            post(verify).layer(DefaultBodyLimit::max(VERIFY_BODY_LIMIT)),
        )
        .route("/zk/prove", post(prove))
}

/// Verify-only subset safe to expose over the federation Tor onion service.
/// Excludes `/zk/prove` because local proving is deliberately not a remotely
/// reachable resource-intensive surface.
#[cfg(feature = "federation")]
pub fn public_router() -> Router<AppState> {
    Router::new().route(
        "/zk/verify",
        post(verify_public).layer(DefaultBodyLimit::max(VERIFY_BODY_LIMIT)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use olympus_crypto::smt::{shard_record_key, SparseMerkleTree};

    const SHARD: &str = "files";

    fn api_error_detail(error: &ApiError) -> &str {
        error
            .1
             .0
            .get("error")
            .and_then(serde_json::Value::as_str)
            .expect("API error detail")
    }

    /// A claim for a source whose canonical form is `canonical`, so its
    /// `canonical_digest` is `BLAKE3(canonical)`.
    fn claim_for(canonical: &[u8]) -> CanonicalizationClaim {
        olympus_crypto::canonical_proof::claim_from_canonical(b"{ \"source\": 1 }", canonical)
            .expect("claim")
    }

    /// A one-record tree committing `value_hash`, its existence evidence, and
    /// the shard root a format-3 checkpoint would sign.
    fn evidence_for(value_hash: [u8; 32]) -> (SmtEvidence, [u8; 32]) {
        let mut tree = SparseMerkleTree::new();
        let key = shard_record_key(SHARD, &olympus_crypto::record_key("file", "r1", 1));
        tree.update(key, value_hash, SHARD, "fallback@1.0.0", "v1", "none");
        let root = tree.shard_subtree_root(SHARD);
        let evidence = SmtEvidence {
            shard_id: SHARD.to_owned(),
            proof: tree.prove(&key),
            blake3_smt_root: hex::encode(root),
        };
        (evidence, root)
    }

    #[test]
    fn membership_holds_when_the_leaf_commits_the_canonical_digest() {
        let canonical = br#"{"a":1}"#;
        let claim = claim_for(canonical);
        let (evidence, root) = evidence_for(claim.canonical_digest);
        assert_eq!(check_membership(&claim, &evidence, &root), Ok(()));
    }

    #[test]
    fn verdict_binding_names_the_pinned_image_and_the_journal_it_verified() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../proofs/zkvm/canonicalization/receipt-fixture.json"
        )))
        .expect("receipt fixture");
        let pinned = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../proofs/zkvm/canonicalization/olympus_canonicalization_guest.id"
        ))
        .trim();
        let journal_hex = fixture["journal_hex"].as_str().expect("journal_hex");

        let verified = crate::zk::canonicalization::verify_receipt_base64(
            fixture["receipt"].as_str().expect("receipt"),
        )
        .expect("committed fixture verifies");
        let image_id = crate::zk::canonicalization::canonicalization_image_id()
            .expect("pinned image")
            .to_string();
        let (evidence, root) = evidence_for(verified.claim.canonical_digest);
        let binding = verdict_binding(&image_id, &verified.claim, &evidence.shard_id, &root);

        assert_eq!(binding.image_id, pinned);
        assert_eq!(
            Some(binding.image_id.as_str()),
            fixture["image_id"].as_str()
        );
        assert_eq!(hex::encode(verified.claim.encode()), journal_hex);
        // SHA-256 of the fixture's 128 journal bytes, computed outside Rust.
        assert_eq!(
            binding.journal.digest,
            "6c50b246301ef15584b22bea500cb0b203fc1d807ba73d080d0edb65103230b3"
        );
        assert_eq!(
            binding.journal.encoding.as_bytes(),
            olympus_crypto::canonical_proof::CANONICAL_CLAIM_MAGIC
        );
        assert_eq!(binding.journal.source_commitment, &journal_hex[48..112]);
        assert_eq!(binding.journal.canonical_digest, &journal_hex[112..176]);
        assert_eq!(binding.journal.content_hash, &journal_hex[192..256]);
        assert_eq!(binding.shard_id, SHARD);
        assert_eq!(binding.blake3_smt_root, evidence.blake3_smt_root);
    }

    #[test]
    fn a_verdict_serializes_its_binding_and_a_refusal_keeps_it() {
        let claim = claim_for(br#"{"a":1}"#);
        let (evidence, root) = evidence_for(claim.canonical_digest);
        let image_id = "43fba4e75c7ac2b3800c52eb959794bfb9d4dcea00a76592e049359b9dbd0d12";
        let response = VerifyResponse {
            valid: false,
            circuit: CANONICALIZATION_RECEIPT_INCLUSION_ID.to_owned(),
            detail: Some(InclusionFailure::RootNotAttested.detail().to_owned()),
            binding: Some(verdict_binding(image_id, &claim, SHARD, &root)),
        };
        let json = serde_json::to_value(&response).expect("serialize");
        assert_eq!(json["valid"], false);
        assert_eq!(json["binding"]["imageId"], image_id);
        assert_eq!(json["binding"]["shardId"], SHARD);
        assert_eq!(json["binding"]["blake3SmtRoot"], evidence.blake3_smt_root);
        let journal = &json["binding"]["journal"];
        assert_eq!(journal["encoding"], "OLYCAN02");
        assert_eq!(journal["sourceLen"], claim.source_len);
        assert_eq!(journal["canonicalLen"], claim.canonical_len);
        assert_eq!(
            journal["canonicalDigest"],
            hex::encode(claim.canonical_digest)
        );
        assert_eq!(
            journal["sourceCommitment"],
            hex::encode(claim.source_commitment)
        );
        assert_eq!(journal["contentHash"], hex::encode(claim.content_hash));
        assert_eq!(journal["digest"].as_str().map(str::len), Some(64));

        let bare = VerifyResponse {
            valid: false,
            circuit: CANONICALIZATION_RECEIPT_INCLUSION_ID.to_owned(),
            detail: None,
            binding: None,
        };
        let json = serde_json::to_value(&bare).expect("serialize");
        assert!(json.get("binding").is_none());
    }

    #[test]
    fn a_leaf_committing_the_raw_source_hash_is_refused() {
        // The pre-ADR-0045 ingest stored BLAKE3(raw bytes), which the journal
        // also carries as content_hash. Step 4 binds canonical_digest only.
        let claim = claim_for(br#"{"a":1}"#);
        assert_ne!(claim.content_hash, claim.canonical_digest);
        let (evidence, root) = evidence_for(claim.content_hash);
        assert_eq!(
            check_membership(&claim, &evidence, &root),
            Err(InclusionFailure::ValueHashMismatch)
        );
    }

    #[test]
    fn a_proof_that_does_not_fold_to_the_named_root_is_refused() {
        let claim = claim_for(br#"{"a":1}"#);
        let (evidence, mut root) = evidence_for(claim.canonical_digest);
        root[0] ^= 1;
        assert_eq!(
            check_membership(&claim, &evidence, &root),
            Err(InclusionFailure::ProofDoesNotFold)
        );

        // A mutated sibling fails the fold against the genuine root too.
        let (mut evidence, root) = evidence_for(claim.canonical_digest);
        if let Proof::Existence(p) = &mut evidence.proof {
            p.siblings[0][31] ^= 1;
        }
        assert_eq!(
            check_membership(&claim, &evidence, &root),
            Err(InclusionFailure::ProofDoesNotFold)
        );
    }

    #[test]
    fn evidence_relabelled_to_another_shard_is_refused() {
        let claim = claim_for(br#"{"a":1}"#);
        let (mut evidence, root) = evidence_for(claim.canonical_digest);
        evidence.shard_id = "other".to_owned();
        assert_eq!(
            check_membership(&claim, &evidence, &root),
            Err(InclusionFailure::ShardMismatch)
        );
    }

    #[test]
    fn a_non_existence_proof_is_not_membership() {
        let claim = claim_for(br#"{"a":1}"#);
        let tree = SparseMerkleTree::new();
        let key = shard_record_key(SHARD, &[7u8; 32]);
        let evidence = SmtEvidence {
            shard_id: SHARD.to_owned(),
            proof: tree.prove(&key),
            blake3_smt_root: hex::encode(tree.shard_subtree_root(SHARD)),
        };
        let root = tree.shard_subtree_root(SHARD);
        assert_eq!(
            check_membership(&claim, &evidence, &root),
            Err(InclusionFailure::NotAnExistenceProof)
        );
    }

    #[test]
    fn evidence_parses_from_the_monitor_blake3_response_shape() {
        let claim = claim_for(br#"{"a":1}"#);
        let (evidence, _) = evidence_for(claim.canonical_digest);
        // Serialize the way MonitorBlake3ProofResponse does, extra fields and all.
        let wire = serde_json::json!({
            "circuit": CANONICALIZATION_RECEIPT_INCLUSION_ID,
            "canonicalizationReceipt": "AAAA",
            "sourceCommitment": "00".repeat(32),
            "smtEvidence": {
                "contentHash": "ab".repeat(32),
                "shardId": evidence.shard_id,
                "proof": evidence.proof,
                "checkpointId": "1",
                "blake3SmtRoot": evidence.blake3_smt_root,
                "ledgerRoot": "0",
                "treeSize": 1,
                "signatureR8x": "1",
                "signatureR8y": "2",
                "signatureS": "3",
                "serverReportsValid": true,
            },
        });
        let req: VerifyRequest = serde_json::from_value(wire).expect("parses");
        assert!(validate_verify_request(&req).is_ok());
        assert!(matches!(
            req.smt_evidence.map(|e| e.proof),
            Some(Proof::Existence(_))
        ));
    }

    fn live_request() -> VerifyRequest {
        VerifyRequest {
            circuit: CANONICALIZATION_RECEIPT_INCLUSION_ID.to_owned(),
            canonicalization_receipt: Some("AAAA".to_owned()),
            source_commitment: Some("00".repeat(32)),
            smt_evidence: Some(evidence_for([1u8; 32]).0),
        }
    }

    #[test]
    fn preflight_requires_each_part_of_the_composite() {
        assert!(validate_verify_request(&live_request()).is_ok());
        for (strip, field) in [
            (0, "canonicalizationReceipt"),
            (1, "sourceCommitment"),
            (2, "smtEvidence"),
        ] {
            let mut req = live_request();
            match strip {
                0 => req.canonicalization_receipt = None,
                1 => req.source_commitment = None,
                _ => req.smt_evidence = None,
            }
            let error = validate_verify_request(&req).expect_err(field);
            assert_eq!(error.0, StatusCode::BAD_REQUEST);
            assert!(api_error_detail(&error).contains(field), "{field}");
        }

        // The unmodified request passes, so the root mutation alone is what
        // the next assertion rejects.
        assert!(validate_verify_request(&live_request()).is_ok());
        let mut req = live_request();
        req.smt_evidence.as_mut().unwrap().blake3_smt_root = "zz".repeat(32);
        let error = validate_verify_request(&req).expect_err("non-hex root");
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            api_error_detail(&error),
            "smtEvidence.blake3SmtRoot must be 64 hexadecimal characters"
        );
    }

    #[test]
    fn preflight_rejects_oversized_fields_before_dispatch() {
        let mut req = live_request();
        req.canonicalization_receipt =
            Some("A".repeat(MAX_CANONICALIZATION_RECEIPT_BASE64_BYTES + 1));
        assert_eq!(
            validate_verify_request(&req).unwrap_err().0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let mut req = live_request();
        req.source_commitment = Some("0".repeat(MAX_SOURCE_COMMITMENT_BYTES + 1));
        assert_eq!(
            validate_verify_request(&req).unwrap_err().0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn preflight_does_not_reflect_unknown_circuit_input() {
        let marker = "attacker-controlled-circuit-marker";
        let mut req = live_request();
        req.circuit = marker.to_owned();
        let error = validate_verify_request(&req).expect_err("unknown circuit must fail");
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert_eq!(api_error_detail(&error), "unknown circuit identifier");
        assert!(!api_error_detail(&error).contains(marker));
    }

    #[test]
    fn every_retired_identifier_answers_gone_with_its_replacement() {
        for (id, pointer) in [
            ("non_existence", "/monitor/proof/blake3/absence"),
            ("document_existence", "/monitor/proof/{content_hash}"),
            (
                "unified_canonicalization_inclusion_root_sign",
                "canonicalization_receipt_inclusion",
            ),
            (
                "unified_canonicalization_inclusion_root",
                "canonicalization_receipt_inclusion",
            ),
            (
                "unified_section_commitment_inclusion_root",
                "canonicalization_receipt_inclusion",
            ),
        ] {
            // Retired before any other field is looked at: this request has
            // none of the composite's parts.
            let req = VerifyRequest {
                circuit: id.to_owned(),
                canonicalization_receipt: None,
                source_commitment: None,
                smt_evidence: None,
            };
            let error = validate_verify_request(&req).expect_err(id);
            assert_eq!(error.0, StatusCode::GONE, "{id}");
            let detail = api_error_detail(&error);
            assert!(
                detail.contains("retired") && detail.contains(pointer),
                "{id}: {detail}"
            );
        }
    }

    #[tokio::test]
    async fn verify_answers_gone_for_a_retired_request_with_its_old_fields() {
        // A legacy Groth16 request body still parses (unknown fields are
        // ignored) and reaches the 410, never a verifier or the database.
        let req: VerifyRequest = serde_json::from_value(serde_json::json!({
            "circuit": "unified_section_commitment_inclusion_root",
            "proofJson": "{}",
            "publicSignals": ["7", "1", "2", "1", "0"],
        }))
        .expect("parses");
        let state = AppState::new(None);
        match verify_request(&state, req, None).await {
            Ok(_) => panic!("a retired circuit must never verify"),
            Err(error) => assert_eq!(error.0, StatusCode::GONE),
        }
    }

    #[test]
    fn prove_refuses_retired_identifiers_before_any_work() {
        for id in [
            "document_existence",
            "non_existence",
            "unified_canonicalization_inclusion_root",
            "unified_section_commitment_inclusion_root",
        ] {
            assert_eq!(
                check_live_identifier(id).expect_err(id).0,
                StatusCode::GONE,
                "{id}"
            );
        }
        assert!(check_live_identifier(CANONICALIZATION_RECEIPT_INCLUSION_ID).is_ok());
    }

    #[test]
    fn source_commitment_requires_exact_lowercase_hex_and_value() {
        let actual = [0xabu8; 32];
        let expected = hex::encode(actual);
        assert!(verify_source_commitment(&expected, &actual).is_ok());
        let malformed = "sourceCommitment must be exactly 64 lowercase hexadecimal characters";
        for (bad, why) in [
            (expected.to_uppercase(), malformed),
            (expected[..62].to_owned(), malformed),
            (
                "00".repeat(32),
                "sourceCommitment does not match the canonicalization receipt",
            ),
        ] {
            let e = verify_source_commitment(&bad, &actual).expect_err(why);
            assert_eq!(e.0, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(api_error_detail(&e), why, "{bad}");
        }
    }

    #[cfg(feature = "zkvm-prover")]
    #[test]
    fn source_document_base64_is_bounded_and_canonical() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

        let witness = serde_json::json!({ "sourceDocumentBase64": BASE64.encode(b"{}") });
        assert_eq!(decode_canonicalization_source(&witness).unwrap(), b"{}");

        let noncanonical = serde_json::json!({ "sourceDocumentBase64": "e30" });
        // Unpadded base64 is refused by the decoder, not by a later step.
        let e = decode_canonicalization_source(&noncanonical).expect_err("unpadded");
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        assert!(
            api_error_detail(&e).starts_with("witness.sourceDocumentBase64: "),
            "{}",
            api_error_detail(&e)
        );
    }
}
