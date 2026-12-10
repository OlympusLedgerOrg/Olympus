// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 4: the checkpoint statement set for checkpoint bundle v6 and
//! federation wire v5, where the snapshot tree is BLAKE3 and a checkpoint's
//! only signature is one SLH-DSA signature.
//!
//! A v6 checkpoint for `shard_id` asserts three things, each a BLAKE3 digest:
//!
//! ```text
//! statement  = snapshot_tree::root_statement(shard_id, snapshot_root, size, signed_at_unix)
//!            = BLAKE3("OLY:SNAP:ROOT:V3" || lp(shard_id) || lp(snapshot_root)
//!                     || u64be(size) || u64be(signed_at_unix))
//! transition = BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root)
//!                     || lp(snapshot_root) || u64be(size))
//! smt_root   = BLAKE3("OLY:SMT:ROOT:V2" || lp(shard_id) || lp(snapshot_root)
//!                     || u64be(size) || lp(blake3_smt_root))
//! ```
//!
//! `prior_root` is the snapshot root at `size - 1` (ADR-0031's append-only
//! transition), and `blake3_smt_root` is the shard's parser-SMT subtree root
//! at the same instant (ADR-0044). The single `OLY:CHECKPOINT:PQ:V1` signature
//! ([`crate::checkpoint_pq`]) covers all three, so neither attestation carries
//! a signature of its own. The V2 domains replace `OLY:SNAPSHOT:PERSIST:V1`
//! and `OLY:SMT:ROOT:V1`, which bound Poseidon roots; both now also bind
//! `shard_id`, and sizes are bare `u64be` per ADR-0048's framing rule.
//!
//! Two verification entry points (with the `slh-dsa` feature):
//!
//! - [`verify_checkpoint`] checks the append path from `prior_root` to
//!   `snapshot_root` and the signature: what a checkpoint consumer or
//!   federation peer needs.
//! - [`verify_record`] checks one record's inclusion path under the signed
//!   root and the signature: the standalone record bundle (ADR-0048 *Snapshot
//!   tree and record statement*). A record bundle needs no append path,
//!   because the signature already authenticates the transition digest.
//!
//! Trust is the caller's: both take the trusted public key, resolved from the
//! verifier's own pins, never from the artifact.
//!
//! [`anchor_hash`] is the digest a node submits to external timestamping
//! (RFC 3161, Rekor, OpenTimestamps) for a v6 checkpoint:
//!
//! ```text
//! anchor = BLAKE3("OLY:CHECKPOINT_ANCHOR:V3" || pq_message || lp(signature))
//! ```
//!
//! where `pq_message` is [`crate::checkpoint_pq::checkpoint_pq_message`] over
//! the key ID and the three digests above. It commits to the signed statement
//! and to the signature itself, as the V2 anchor committed to the BJJ
//! signature.

use crate::length_prefixed;
use crate::snapshot_tree::{self, Hash32};

/// External-anchor domain for v6 checkpoints.
pub const ANCHOR_DOMAIN_V3: &[u8] = b"OLY:CHECKPOINT_ANCHOR:V3";

/// Transition attestation domain for BLAKE3 snapshot roots.
pub const TRANSITION_DOMAIN_V2: &[u8] = b"OLY:SNAPSHOT:PERSIST:V2";
/// SMT-root attestation domain for BLAKE3 snapshot roots.
pub const SMT_ROOT_DOMAIN_V2: &[u8] = b"OLY:SMT:ROOT:V2";

/// `BLAKE3("OLY:SNAPSHOT:PERSIST:V2" || lp(shard_id) || lp(prior_root) || lp(snapshot_root) || u64be(size))`.
pub fn transition_message(
    shard_id: &str,
    prior_root: &Hash32,
    snapshot_root: &Hash32,
    size: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(TRANSITION_DOMAIN_V2);
    h.update(&length_prefixed(shard_id.as_bytes()));
    h.update(&length_prefixed(prior_root));
    h.update(&length_prefixed(snapshot_root));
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
    h.update(&length_prefixed(shard_id.as_bytes()));
    h.update(&length_prefixed(snapshot_root));
    h.update(&size.to_be_bytes());
    h.update(&length_prefixed(blake3_smt_root));
    *h.finalize().as_bytes()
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
    /// The shard's parser-SMT subtree root at this checkpoint.
    pub blake3_smt_root: Hash32,
}

/// The three digests a v6 checkpoint's signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointV6Digests {
    pub statement: Hash32,
    pub transition: Hash32,
    pub smt_root: Hash32,
}

impl CheckpointV6 {
    pub fn digests(&self) -> CheckpointV6Digests {
        CheckpointV6Digests {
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

#[cfg(feature = "slh-dsa")]
pub use verify::*;

#[cfg(feature = "slh-dsa")]
mod verify {
    use super::*;
    use crate::checkpoint_pq::{
        sign_checkpoint_pq, verify_checkpoint_pq, CheckpointPqDigests, CheckpointPqSignature,
        CheckpointPqVerificationError,
    };
    use crate::signature_envelope::{SlhDsaSigningError, SlhDsaSigningKey};
    use crate::snapshot_tree::SnapshotTreeError;

    impl From<CheckpointV6Digests> for CheckpointPqDigests {
        fn from(d: CheckpointV6Digests) -> Self {
            CheckpointPqDigests {
                statement: d.statement,
                transition: d.transition,
                smt_root: d.smt_root,
            }
        }
    }

    /// Why a v6 checkpoint or record was refused. The tree checks run before
    /// the signature, so a malformed path is reported as such rather than as a
    /// signature failure.
    #[derive(Debug, PartialEq, Eq, thiserror::Error)]
    pub enum CheckpointV6Error {
        #[error("checkpoint covers no records (size 0)")]
        EmptyCheckpoint,
        #[error("append path: {0}")]
        Append(SnapshotTreeError),
        #[error("record path: {0}")]
        Record(SnapshotTreeError),
        #[error("signature: {0}")]
        Signature(CheckpointPqVerificationError),
    }

    impl CheckpointV6Error {
        /// Stable reason code: `empty_checkpoint`, or `append:`, `record:` or
        /// `signature:` followed by the underlying reason.
        pub fn code(&self) -> String {
            match self {
                Self::EmptyCheckpoint => "empty_checkpoint".to_owned(),
                Self::Append(e) => format!("append:{}", e.code()),
                Self::Record(e) => format!("record:{}", e.code()),
                Self::Signature(e) => format!("signature:{}", signature_code(e)),
            }
        }
    }

    fn signature_code(e: &CheckpointPqVerificationError) -> &'static str {
        use CheckpointPqVerificationError::*;
        match e {
            MalformedPublicKey => "malformed_public_key",
            KeyIdMismatch => "key_id_mismatch",
            MalformedSignature => "malformed_signature",
            InvalidSignature => "invalid_signature",
        }
    }

    /// External-anchor digest for a signed v6 checkpoint (see the module docs).
    pub fn anchor_hash(checkpoint: &CheckpointV6, signature: &CheckpointPqSignature) -> Hash32 {
        let d = checkpoint.digests();
        let pq_message = crate::checkpoint_pq::checkpoint_pq_message(
            crate::checkpoint_pq::CHECKPOINT_PQ_SUITE,
            &signature.key_id,
            &d.statement,
            &d.transition,
            &d.smt_root,
        );
        let mut h = blake3::Hasher::new();
        h.update(ANCHOR_DOMAIN_V3);
        h.update(&pq_message);
        h.update(&length_prefixed(&signature.signature));
        *h.finalize().as_bytes()
    }

    /// Sign a v6 checkpoint. `randomizer` must be fresh OS randomness for
    /// every production signature (hedged FIPS 205 signing).
    pub fn sign_checkpoint(
        key: &SlhDsaSigningKey,
        checkpoint: &CheckpointV6,
        randomizer: &[u8; 32],
    ) -> Result<CheckpointPqSignature, SlhDsaSigningError> {
        sign_checkpoint_pq(key, &checkpoint.digests().into(), randomizer)
    }

    fn check_signature(
        checkpoint: &CheckpointV6,
        trusted_public_key: &[u8],
        signature: &CheckpointPqSignature,
    ) -> Result<(), CheckpointV6Error> {
        verify_checkpoint_pq(trusted_public_key, &checkpoint.digests().into(), signature)
            .map_err(CheckpointV6Error::Signature)
    }

    /// Verify a checkpoint: `appended_leaf` with its path must turn
    /// `prior_root` into `snapshot_root` at index `size - 1`, and the signature
    /// must verify under `trusted_public_key`.
    pub fn verify_checkpoint(
        checkpoint: &CheckpointV6,
        appended_leaf: &Hash32,
        siblings: &[Hash32],
        bits: &[u8],
        trusted_public_key: &[u8],
        signature: &CheckpointPqSignature,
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
        check_signature(checkpoint, trusted_public_key, signature)
    }

    /// Verify a record: `record_leaf` must sit at `index` under the signed
    /// `snapshot_root`, and the checkpoint signature must verify under
    /// `trusted_public_key`.
    pub fn verify_record(
        checkpoint: &CheckpointV6,
        record_leaf: &Hash32,
        siblings: &[Hash32],
        bits: &[u8],
        index: u64,
        trusted_public_key: &[u8],
        signature: &CheckpointPqSignature,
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
        check_signature(checkpoint, trusted_public_key, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp() -> CheckpointV6 {
        CheckpointV6 {
            shard_id: "files".to_owned(),
            snapshot_root: [1; 32],
            size: 3,
            signed_at_unix: 1_765_000_000,
            prior_root: [2; 32],
            blake3_smt_root: [3; 32],
        }
    }

    #[test]
    fn transition_preimage() {
        let mut pre = b"OLY:SNAPSHOT:PERSIST:V2".to_vec();
        for part in [&b"files"[..], &[2; 32], &[1; 32]] {
            pre.extend_from_slice(&(part.len() as u32).to_be_bytes());
            pre.extend_from_slice(part);
        }
        pre.extend_from_slice(&3u64.to_be_bytes());
        assert_eq!(cp().digests().transition, *blake3::hash(&pre).as_bytes());
    }

    #[test]
    fn smt_root_preimage() {
        let mut pre = b"OLY:SMT:ROOT:V2".to_vec();
        for part in [&b"files"[..], &[1; 32]] {
            pre.extend_from_slice(&(part.len() as u32).to_be_bytes());
            pre.extend_from_slice(part);
        }
        pre.extend_from_slice(&3u64.to_be_bytes());
        pre.extend_from_slice(&32u32.to_be_bytes());
        pre.extend_from_slice(&[3; 32]);
        assert_eq!(cp().digests().smt_root, *blake3::hash(&pre).as_bytes());
    }

    #[test]
    fn statement_is_the_snapshot_root_statement() {
        let c = cp();
        assert_eq!(
            c.digests().statement,
            snapshot_tree::root_statement("files", &[1; 32], 3, 1_765_000_000)
        );
    }

    /// Each field reaches the digest it should and only those.
    #[test]
    fn every_field_moves_exactly_its_digests() {
        let base = cp().digests();
        let changed = |f: fn(&mut CheckpointV6)| {
            let mut c = cp();
            f(&mut c);
            let d = c.digests();
            (
                d.statement != base.statement,
                d.transition != base.transition,
                d.smt_root != base.smt_root,
            )
        };
        assert_eq!(changed(|c| c.shard_id.push('x')), (true, true, true));
        assert_eq!(changed(|c| c.snapshot_root[0] ^= 1), (true, true, true));
        assert_eq!(changed(|c| c.size += 1), (true, true, true));
        assert_eq!(changed(|c| c.signed_at_unix += 1), (true, false, false));
        assert_eq!(changed(|c| c.prior_root[0] ^= 1), (false, true, false));
        assert_eq!(changed(|c| c.blake3_smt_root[0] ^= 1), (false, false, true));
    }

    #[test]
    fn v2_domains_differ_from_v1() {
        assert_ne!(TRANSITION_DOMAIN_V2, crate::SNAPSHOT_PERSIST_PREFIX);
        assert_ne!(SMT_ROOT_DOMAIN_V2, crate::SMT_ROOT_ATTEST_PREFIX);
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn anchor_hash_preimage_binds_message_and_signature() {
        use crate::checkpoint_pq::{
            checkpoint_pq_message, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
        };
        let c = cp();
        let sig = CheckpointPqSignature {
            key_id: [7; 32],
            signature: vec![9; 5],
        };
        let d = c.digests();
        let msg = checkpoint_pq_message(
            CHECKPOINT_PQ_SUITE,
            &[7; 32],
            &d.statement,
            &d.transition,
            &d.smt_root,
        );
        let mut pre = b"OLY:CHECKPOINT_ANCHOR:V3".to_vec();
        pre.extend_from_slice(&msg);
        pre.extend_from_slice(&5u32.to_be_bytes());
        pre.extend_from_slice(&[9; 5]);
        let base = anchor_hash(&c, &sig);
        assert_eq!(base, *blake3::hash(&pre).as_bytes());
        let mut other = sig.clone();
        other.signature[4] ^= 1;
        assert_ne!(anchor_hash(&c, &other), base);
        let mut other = sig.clone();
        other.key_id[0] ^= 1;
        assert_ne!(anchor_hash(&c, &other), base);
        let mut c2 = cp();
        c2.signed_at_unix += 1;
        assert_ne!(anchor_hash(&c2, &sig), base);
    }
}
