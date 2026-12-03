//! Request parsing, answer taxonomy and wire shape for the persistence
//! challenge (ADR-0031 §4, Option 1, submitter-scoped).
//!
//! The request is parsed only from its JCS-canonical bytes, so the bytes that
//! were signed and the bytes that were received can never disagree. The status
//! order is fixed by the ADR — row, attestation presence, attestation trust,
//! proof fold, commit flag — and split in two so the first stage can answer
//! without a proof at all.
//!
//! The wire answer embeds the `CheckpointSummary` and `RecordProofResponse`
//! objects that the monitor and ingest endpoints already serve, and every input
//! of the signed digest is recoverable from it — including the attested SMT
//! root of a `not_found` denial, because the checkpoint object does not carry
//! that root. `smt` mirrors `checkpoint`: present whenever the shard has an
//! attestation, with `proof: null` when there is no leaf to prove.

use serde::Deserialize;

use olympus_crypto::smt::Proof;
use olympus_crypto::{PersistenceChallengeReason, PersistenceChallengeStatus};

use crate::api::ingest::sanitize_shard;
use crate::api::monitor::CheckpointSummary;

/// Shortest accepted `nonce`, in bytes. A nonce is the freshness anchor that
/// makes an archived proof useless; too short a value is guessable and lets a
/// node pre-compute answers, so the floor is not cosmetic.
pub const MIN_NONCE_BYTES: usize = 16;
/// Longest accepted `nonce`, in bytes — keeps the signed preimage bounded.
pub const MAX_NONCE_BYTES: usize = 128;

pub const CHALLENGE_VERSION: u16 = 1;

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
            Self::NotCanonical => "Request body is not RFC 8785 / JCS canonical \
                 (re-canonicalisation produced different bytes)."
                .to_owned(),
            Self::Malformed(detail) => format!("Malformed challenge request: {detail}"),
            Self::UnsupportedVersion(version) => {
                format!("Unsupported challenge_version {version}; this node implements 1.")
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
    /// and signature to be checkable, but there is no leaf to prove.
    pub proof: Option<Proof>,
    pub checkpoint_id: String,
    pub ledger_root: String,
    pub tree_size: i64,
    pub signature_r8x: String,
    pub signature_r8y: String,
    pub signature_s: String,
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

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn canonical_request_is_accepted() {
        let parsed = parse_challenge_request(&req(1, HASH, "files", NONCE)).expect("accepted");
        assert_eq!(parsed.challenge_version, 1);
        assert_eq!(parsed.content_hash, HASH);
        assert_eq!(parsed.shard_id, "files");
        assert_eq!(parsed.nonce, NONCE);
    }

    #[test]
    fn non_canonical_body_is_rejected_even_when_it_parses() {
        // Same logical value, wrong key order: valid JSON, not JCS.
        let body = format!(
            "{{\"nonce\":\"{NONCE}\",\"content_hash\":\"{HASH}\",\"shard_id\":\"files\",\"challenge_version\":1}}"
        );
        assert_eq!(
            parse_challenge_request(body.as_bytes()),
            Err(ChallengeRequestError::NotCanonical)
        );

        let spaced = format!(
            "{{ \"challenge_version\": 1, \"content_hash\": \"{HASH}\", \"shard_id\": \"files\", \"nonce\": \"{NONCE}\" }}"
        );
        assert_eq!(
            parse_challenge_request(spaced.as_bytes()),
            Err(ChallengeRequestError::NotCanonical)
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let value = serde_json::json!({
            "challenge_version": 1,
            "content_hash": HASH,
            "shard_id": "files",
            "nonce": NONCE,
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
        assert_eq!(
            parse_challenge_request(&req(2, HASH, "files", NONCE)),
            Err(ChallengeRequestError::UnsupportedVersion(2))
        );

        let upper = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            parse_challenge_request(&req(1, upper, "files", NONCE)),
            Err(ChallengeRequestError::InvalidContentHash)
        );
        assert_eq!(
            parse_challenge_request(&req(1, "abc", "files", NONCE)),
            Err(ChallengeRequestError::InvalidContentHash)
        );
        assert_eq!(
            parse_challenge_request(&req(1, HASH, "bad shard", NONCE)),
            Err(ChallengeRequestError::InvalidShard)
        );
        assert_eq!(
            parse_challenge_request(&req(1, HASH, "files", "short")),
            Err(ChallengeRequestError::InvalidNonce)
        );
        let long = "a".repeat(MAX_NONCE_BYTES + 1);
        assert_eq!(
            parse_challenge_request(&req(1, HASH, "files", &long)),
            Err(ChallengeRequestError::InvalidNonce)
        );
        // The error text promises ASCII; a multi-byte nonce must not pass.
        let unicode = "0123456789abcde\u{00e9}";
        assert_eq!(
            parse_challenge_request(&req(1, HASH, "files", unicode)),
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
}

#[cfg(test)]
mod wire_contract {
    use super::*;
    use olympus_crypto::{
        PersistenceChallengeAnswer, PersistenceChallengeCheckpoint, PersistenceChallengeReceipt,
    };
    use serde_json::Value;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn leak(value: &str) -> &'static str {
        Box::leak(value.to_owned().into_boxed_str())
    }

    fn request() -> ChallengeRequest {
        let value = serde_json::json!({
            "challenge_version": 1,
            "content_hash": HASH,
            "shard_id": "files",
            "nonce": NONCE,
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
            id: id.to_owned(),
            format_version: 2,
            checkpoint_scope: "shard".to_owned(),
            shard_id: "files".to_owned(),
            ledger_root: ledger_root.to_owned(),
            tree_size,
            checkpoint_timestamp: timestamp,
            authority_pubkey_hash: Some("hash".to_owned()),
            authority_pubkey_x: Some("1".to_owned()),
            authority_pubkey_y: Some("2".to_owned()),
            sig_r8x: Some("3".to_owned()),
            sig_r8y: Some("4".to_owned()),
            sig_s: Some("5".to_owned()),
            anchor_hash: "a".repeat(64),
            ed25519_pubkey_hex: None,
            ed25519_signature_hex: None,
            transition_original_root: None,
            transition_leaf: None,
            transition_path: None,
            transition_sig_r8x: None,
            transition_sig_r8y: None,
            transition_sig_s: None,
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
                checkpoint_id: leak(&string(&c["id"])),
                ledger_root: leak(&string(&c["ledgerRoot"])),
                tree_size: c["treeSize"].as_i64().expect("treeSize"),
                checkpoint_timestamp: c["checkpointTimestamp"]
                    .as_i64()
                    .expect("checkpointTimestamp"),
                blake3_smt_root: {
                    let raw =
                        hex::decode(value["smt"]["blake3SmtRoot"].as_str().expect("smt root"))
                            .expect("hex root");
                    <[u8; 32]>::try_from(raw.as_slice()).expect("32-byte root")
                },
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
            content_hash: HASH.to_owned(),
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
                signature_r8x: "3".to_owned(),
                signature_r8y: "4".to_owned(),
                signature_s: "5".to_owned(),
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
