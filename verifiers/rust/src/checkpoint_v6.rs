// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4 checkpoint statements (checkpoint bundle v6): an
//! independent Rust re-derivation of `olympus_crypto::checkpoint_v6`, sharing
//! no code with the producer.
//!
//! ```text
//! statement  = snapshot_tree::root_statement(shard_id, snapshot_root, size, signed_at_unix)
//! transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
//!                     || lp(snapshot_root) || u64be(size))
//! smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
//!                     || u64be(size) || lp(blake3_smt_root))
//! key_id     = BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || public_key)
//! pq_message = BLAKE3("OLY:CHECKPOINT:PQ:V1" || lp("slh-dsa-sha2-256s") || key_id
//!                     || statement || transition || smt_root)
//! anchor     = BLAKE3("OLY:CHECKPOINT_ANCHOR:V3" || pq_message || lp(signature))
//! ```
//!
//! One SLH-DSA-SHA2-256s signature (FIPS 205 context `OLY:CHECKPOINT:PQ:V1`)
//! over `pq_message` covers all three digests. The trusted public key always
//! comes from the caller's own pin, never from the artifact. Each failure's
//! [`CheckpointV6Error::code`] equals the producer crate's, and tree checks run
//! before the signature, so `verifiers/test_vectors/checkpoint_v6_vectors.json`
//! holds both to one rejection reason.

use crate::slh_dsa::{self, SlhDsaError};
use crate::snapshot_tree::{self, Hash32, SnapshotTreeError};

const TRANSITION_DOMAIN_V2: &[u8] = b"OLY:SNAPSHOT:PERSIST:V2";
const SMT_ROOT_DOMAIN_V2: &[u8] = b"OLY:SMT:ROOT:V2";
const ANCHOR_DOMAIN_V3: &[u8] = b"OLY:CHECKPOINT_ANCHOR:V3";
const PQ_DOMAIN_V1: &[u8] = b"OLY:CHECKPOINT:PQ:V1";
const PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:CHECKPOINT:PQ:KEY:V1";

/// The signature suite every v6 checkpoint uses.
pub const PQ_SUITE: &str = "slh-dsa-sha2-256s";

fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// Every field a v6 checkpoint signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointV6 {
    pub shard_id: String,
    pub snapshot_root: Hash32,
    pub size: u64,
    pub signed_at_unix: u64,
    /// Snapshot root at `size - 1`.
    pub prior_root: Hash32,
    /// The shard's parser-SMT subtree root at this checkpoint (ADR-0044).
    pub blake3_smt_root: Hash32,
}

/// The three digests a v6 checkpoint's signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    pub statement: Hash32,
    pub transition: Hash32,
    pub smt_root: Hash32,
}

/// `BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root) || lp(snapshot_root) || u64be(size))`.
pub fn transition_message(
    shard_id: &str,
    prior_root: &Hash32,
    snapshot_root: &Hash32,
    size: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(TRANSITION_DOMAIN_V2);
    h.update(&lp(shard_id.as_bytes()));
    h.update(&lp(prior_root));
    h.update(&lp(snapshot_root));
    h.update(&size.to_be_bytes());
    *h.finalize().as_bytes()
}

/// `BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root) || u64be(size) || lp(blake3_smt_root))`.
pub fn smt_root_message(
    shard_id: &str,
    snapshot_root: &Hash32,
    size: u64,
    blake3_smt_root: &Hash32,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(SMT_ROOT_DOMAIN_V2);
    h.update(&lp(shard_id.as_bytes()));
    h.update(&lp(snapshot_root));
    h.update(&size.to_be_bytes());
    h.update(&lp(blake3_smt_root));
    *h.finalize().as_bytes()
}

impl CheckpointV6 {
    pub fn digests(&self) -> Digests {
        Digests {
            statement: snapshot_tree::root_statement(
                &self.shard_id,
                &self.snapshot_root,
                self.size,
                self.signed_at_unix,
            ),
            transition: transition_message(
                &self.shard_id,
                &self.prior_root,
                &self.snapshot_root,
                self.size,
            ),
            smt_root: smt_root_message(
                &self.shard_id,
                &self.snapshot_root,
                self.size,
                &self.blake3_smt_root,
            ),
        }
    }
}

/// `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || public_key)`.
pub fn key_id(public_key: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(PQ_KEY_DOMAIN_V1);
    h.update(public_key);
    *h.finalize().as_bytes()
}

/// The 32-byte message the SLH-DSA signature signs.
pub fn pq_message(signer_key_id: &Hash32, d: &Digests) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(PQ_DOMAIN_V1);
    h.update(&lp(PQ_SUITE.as_bytes()));
    h.update(signer_key_id);
    h.update(&d.statement);
    h.update(&d.transition);
    h.update(&d.smt_root);
    *h.finalize().as_bytes()
}

/// External-anchor digest of a signed v6 checkpoint.
pub fn anchor_hash(checkpoint: &CheckpointV6, signer_key_id: &Hash32, signature: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(ANCHOR_DOMAIN_V3);
    h.update(&pq_message(signer_key_id, &checkpoint.digests()));
    h.update(&lp(signature));
    *h.finalize().as_bytes()
}

/// Why a v6 checkpoint or record was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointV6Error {
    #[error("checkpoint covers no records (size 0)")]
    EmptyCheckpoint,
    #[error("append path: {0}")]
    Append(SnapshotTreeError),
    #[error("record path: {0}")]
    Record(SnapshotTreeError),
    #[error("pinned public key is not a 64-byte SLH-DSA-SHA2-256s key")]
    MalformedPublicKey,
    #[error("the signature names a key other than the pinned one")]
    KeyIdMismatch,
    #[error("signature is not a 29,792-byte SLH-DSA-SHA2-256s signature")]
    MalformedSignature,
    #[error("SLH-DSA-SHA2-256s signature does not verify")]
    InvalidSignature,
}

impl CheckpointV6Error {
    /// Stable reason code, identical to the producer crate's:
    /// `empty_checkpoint`, or `append:`, `record:` or `signature:` followed by
    /// the reason.
    pub fn code(&self) -> String {
        match self {
            Self::EmptyCheckpoint => "empty_checkpoint".to_owned(),
            Self::Append(e) => format!("append:{}", e.code()),
            Self::Record(e) => format!("record:{}", e.code()),
            Self::MalformedPublicKey => "signature:malformed_public_key".to_owned(),
            Self::KeyIdMismatch => "signature:key_id_mismatch".to_owned(),
            Self::MalformedSignature => "signature:malformed_signature".to_owned(),
            Self::InvalidSignature => "signature:invalid_signature".to_owned(),
        }
    }
}

/// Verify only the checkpoint's SLH-DSA signature under `trusted_public_key`,
/// with no snapshot-tree evidence. For callers that hold other evidence
/// bound to the checkpoint's digests (such as a BLAKE3 SMT proof under its
/// `blake3_smt_root`). Error codes are the `signature:` codes of
/// [`verify_checkpoint`].
pub fn verify_signature(
    checkpoint: &CheckpointV6,
    trusted_public_key: &[u8],
    signer_key_id: &Hash32,
    signature: &[u8],
) -> Result<(), CheckpointV6Error> {
    check_signature(checkpoint, trusted_public_key, signer_key_id, signature)
}

/// Same order as the producer's `checkpoint_pq::verify_checkpoint_pq`: key
/// length, key ID, signature length, then FIPS 205 verification.
fn check_signature(
    checkpoint: &CheckpointV6,
    trusted_public_key: &[u8],
    signer_key_id: &Hash32,
    signature: &[u8],
) -> Result<(), CheckpointV6Error> {
    if trusted_public_key.len() != slh_dsa::PUBLIC_KEY_LEN {
        return Err(CheckpointV6Error::MalformedPublicKey);
    }
    if key_id(trusted_public_key) != *signer_key_id {
        return Err(CheckpointV6Error::KeyIdMismatch);
    }
    let message = pq_message(signer_key_id, &checkpoint.digests());
    slh_dsa::verify_sha2_256s(trusted_public_key, &message, PQ_DOMAIN_V1, signature).map_err(|e| {
        match e {
            SlhDsaError::PublicKeyLength(_) | SlhDsaError::PublicKey => {
                CheckpointV6Error::MalformedPublicKey
            }
            SlhDsaError::SignatureLength(_) | SlhDsaError::SignatureEncoding => {
                CheckpointV6Error::MalformedSignature
            }
            // The context is a 20-byte constant, so a context error cannot
            // occur; refuse rather than accept if it ever does.
            SlhDsaError::ContextLength(_) | SlhDsaError::Verification => {
                CheckpointV6Error::InvalidSignature
            }
        }
    })
}

/// Verify a checkpoint: `appended_leaf` with its path must turn `prior_root`
/// into `snapshot_root` at index `size - 1`, and the signature must verify
/// under `trusted_public_key`.
pub fn verify_checkpoint(
    checkpoint: &CheckpointV6,
    appended_leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    trusted_public_key: &[u8],
    signer_key_id: &Hash32,
    signature: &[u8],
) -> Result<(), CheckpointV6Error> {
    if checkpoint.size == 0 {
        return Err(CheckpointV6Error::EmptyCheckpoint);
    }
    snapshot_tree::verify_append(
        appended_leaf,
        siblings,
        bits,
        checkpoint.size - 1,
        checkpoint.size,
        &checkpoint.prior_root,
        &checkpoint.snapshot_root,
    )
    .map_err(CheckpointV6Error::Append)?;
    check_signature(checkpoint, trusted_public_key, signer_key_id, signature)
}

/// Verify a record: `record_leaf` must sit at `index` under the signed
/// `snapshot_root`, and the checkpoint signature must verify under
/// `trusted_public_key`.
#[allow(clippy::too_many_arguments)]
pub fn verify_record(
    checkpoint: &CheckpointV6,
    record_leaf: &Hash32,
    siblings: &[Hash32],
    bits: &[u8],
    index: u64,
    trusted_public_key: &[u8],
    signer_key_id: &Hash32,
    signature: &[u8],
) -> Result<(), CheckpointV6Error> {
    snapshot_tree::verify_inclusion(
        record_leaf,
        siblings,
        bits,
        index,
        checkpoint.size,
        &checkpoint.snapshot_root,
    )
    .map_err(CheckpointV6Error::Record)?;
    check_signature(checkpoint, trusted_public_key, signer_key_id, signature)
}
