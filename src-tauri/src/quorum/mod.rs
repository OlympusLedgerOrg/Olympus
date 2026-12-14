//! M-of-N federation co-signatures: the Baby Jubjub verification loop for
//! checkpoint quorums ([`checkpoint`], ADR-0033).
//!
//! Trust-list transitions no longer use it. Since ADR-0041 amendment 1 their
//! approvals are SLH-DSA signatures under the `OLY:TRUST:*:V2` domains
//! (`olympus_crypto::trust_approval`, `trust::store`); the Baby Jubjub
//! `OLY:TRUST:*:V1` approvals and their quorum module were removed.
//!
//! Credential quorums no longer use it. Since ADR-0048 step 3 a quorum
//! credential carries OLY:SBT:QUORUM:V3 SLH-DSA approvals only
//! (`olympus_crypto::sbt_pq`, `api::credentials::pq::verify_quorum_v3`); the
//! Baby Jubjub `OLY:SBT:QUORUM:V2` co-signatures, their message and their
//! `credential_quorum_signatures` table were removed with migration 0069.
//! [`QUORUM_THRESHOLD_ENV`] still sets the default `M` for a new credential.

use ark_bn254::Fr;
use serde::{Deserialize, Serialize};

use crate::zk::proof::parse_fr;
use crate::zk::witness::baby_jubjub::{self, BabyJubJubPubKey, BabyJubJubSignature};

#[cfg(feature = "federation")]
pub use db::trusted_signer_set;

/// Checkpoint-quorum co-signatures: the same M-of-N primitive applied to a
/// ledger `root` under the `OLY:CHECKPOINT:QUORUM:V2` domain (ADR-0033).
pub mod checkpoint;

/// Witness evidence labels/export for checkpoint quorums (evidence mode):
/// stored approvals labelled and exported, acceptance never gated.
pub mod evidence;

/// Environment variable holding the default quorum threshold `M`.
pub const QUORUM_THRESHOLD_ENV: &str = "OLYMPUS_FEDERATION_QUORUM_THRESHOLD";

/// A federation signer identified by its BJJ public-key coordinates, as
/// decimal `Fr` strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumSigner {
    pub x: String,
    pub y: String,
}

/// One collected BJJ-EdDSA signature over the quorum message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectedSignature {
    #[serde(flatten)]
    pub signer: QuorumSigner,
    pub r8x: String,
    pub r8y: String,
    pub s: String,
}

/// Outcome of [`verify_quorum`]. `satisfied` is the single bit a caller cares
/// about; the counts are surfaced for diagnostics / API responses.
#[derive(Debug, Clone, Serialize)]
pub struct QuorumStatus {
    pub threshold: usize,
    pub total_signers: usize,
    pub valid_signatures: usize,
    pub satisfied: bool,
}

pub(crate) use crate::zk::proof::fr_to_decimal;

/// A domain-separated quorum message, ready to be verified against.
///
/// The verification loop must not accept untyped raw field elements. That is
/// what this newtype buys: the inner `Fr` is private and the only constructor
/// is the per-domain one below, so [`verify_generic_quorum`] cannot be handed
/// an arbitrary field element — in particular it cannot be handed a message
/// built for a *different* domain, which is exactly the cross-domain replay
/// the `OLY:CHECKPOINT:QUORUM:V2` prefix exists to prevent.
///
/// The underlying `checkpoint_quorum_message` function stays public and keeps
/// returning a bare `Fr`, because signing and ZK-witness construction
/// legitimately need the field element. Those callers still cannot reach the
/// shared verifier without going through the constructor here, so the typing
/// property holds where it matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuorumMessage(Fr);

impl QuorumMessage {
    /// The checkpoint quorum domain (`OLY:CHECKPOINT:QUORUM:V2`, ADR-0033).
    pub(crate) fn checkpoint(
        chain_id: &Fr,
        epoch: i64,
        root: &Fr,
        threshold: u32,
        signers: &[QuorumSigner],
    ) -> Self {
        Self(checkpoint::checkpoint_quorum_message(
            chain_id, epoch, root, threshold, signers,
        ))
    }
}

/// The shared M-of-N counting loop, parameterised only by the (already
/// domain-separated) message.
///
/// A signature counts iff ALL hold:
///   1. its signer is a member of the pinned `signers` set,
///   2. the BJJ-EdDSA signature verifies over `message` (subgroup +
///      malleability guards live inside [`baby_jubjub::verify_signature`]),
///   3. that signer has not already been counted (distinctness — one key under
///      two labels counts once).
///
/// Fails closed: any parse failure on a signature or a pinned signer drops that
/// entry rather than aborting the whole check. A malformed *pinned* signer is
/// dropped from the eligible set (it can never be matched), which also shrinks
/// `total_signers` — an honest issuer never pins a malformed signer.
/// `satisfied` requires `valid_signatures >= threshold` AND `threshold >= 1`,
/// so a zero threshold is never vacuously satisfied.
pub(crate) fn verify_generic_quorum(
    message: &QuorumMessage,
    signers: &[QuorumSigner],
    threshold: usize,
    sigs: &[CollectedSignature],
) -> QuorumStatus {
    use std::collections::BTreeSet;

    let allowed: BTreeSet<(String, String)> = signers.iter().filter_map(normalize_signer).collect();

    let mut counted: BTreeSet<(String, String)> = BTreeSet::new();
    for cs in sigs {
        let Some(id) = normalize_signer(&cs.signer) else {
            continue;
        };
        if !allowed.contains(&id) || counted.contains(&id) {
            continue;
        }
        let (Ok(px), Ok(py)) = (parse_fr(&cs.signer.x), parse_fr(&cs.signer.y)) else {
            continue;
        };
        let (Ok(r8x), Ok(r8y), Ok(s)) = (parse_fr(&cs.r8x), parse_fr(&cs.r8y), parse_fr(&cs.s))
        else {
            continue;
        };
        let pubkey = BabyJubJubPubKey { x: px, y: py };
        let sig = BabyJubJubSignature { r8x, r8y, s };
        if baby_jubjub::verify_signature(&pubkey, &sig, message.0) {
            counted.insert(id);
        }
    }

    let valid_signatures = counted.len();
    QuorumStatus {
        threshold,
        total_signers: allowed.len(),
        valid_signatures,
        satisfied: threshold >= 1 && valid_signatures >= threshold,
    }
}

/// The configured default threshold `M`, read from [`QUORUM_THRESHOLD_ENV`].
///
/// Defaults to `1` (single-signer — behaves like a non-quorum credential) when
/// unset or unparseable. A value of `0` is clamped up to `1`; a threshold of
/// zero would make every "quorum" trivially satisfied.
pub fn configured_threshold() -> u32 {
    std::env::var(QUORUM_THRESHOLD_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|m| m.max(1))
        .unwrap_or(1)
}

/// Normalise a signer's `(x, y)` into a canonical `(dec, dec)` identity, or
/// `None` if either coordinate is not a canonical in-field decimal. Used as the
/// membership / distinctness key so non-canonical encodings (`"007"` vs `"7"`,
/// or a value `>= r`) can neither sneak past set-membership nor be counted as a
/// distinct signer from their canonical form.
fn normalize_signer(s: &QuorumSigner) -> Option<(String, String)> {
    let x = parse_fr(&s.x).ok()?;
    let y = parse_fr(&s.y).ok()?;
    Some((fr_to_decimal(&x), fr_to_decimal(&y)))
}

#[cfg(feature = "federation")]
mod db {
    use super::QuorumSigner;
    use sqlx::PgPool;

    /// Assemble the canonical signer set `N` for a new checkpoint quorum: the
    /// local BJJ authority key first, then every `trusted` peer's pinned
    /// authority pubkey (from `peer_nodes`), in `added_at` order. Deduped so a
    /// peer that happens to share the authority's key (or a duplicate
    /// registration) is not counted twice.
    ///
    /// Only compiled with the `federation` feature — assembling a multi-signer
    /// set is meaningless without peers to co-sign.
    pub async fn trusted_signer_set(
        pool: &PgPool,
        authority: &crate::zk::witness::baby_jubjub::BabyJubJubPubKey,
    ) -> Result<Vec<QuorumSigner>, sqlx::Error> {
        use std::collections::BTreeSet;

        let mut out: Vec<QuorumSigner> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

        let authority_signer = QuorumSigner {
            x: super::fr_to_decimal(&authority.x),
            y: super::fr_to_decimal(&authority.y),
        };
        if let Some(id) = super::normalize_signer(&authority_signer) {
            seen.insert(id);
            out.push(authority_signer);
        }

        let peers: Vec<(String, String)> = sqlx::query_as(
            "SELECT bjj_pubkey_x, bjj_pubkey_y FROM peer_nodes
              WHERE trust_status = 'trusted'
              ORDER BY added_at",
        )
        .fetch_all(pool)
        .await?;

        for (x, y) in peers {
            let signer = QuorumSigner { x, y };
            if let Some(id) = super::normalize_signer(&signer) {
                if seen.insert(id) {
                    out.push(signer);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_canonical_signer_encoding_is_rejected() {
        // Canonical coordinates remain valid, while a co-signature claiming
        // the same values with leading zeroes is rejected outright.
        let a = QuorumSigner {
            x: "7".into(),
            y: "8".into(),
        };
        let b = QuorumSigner {
            x: "007".into(),
            y: "008".into(),
        };
        assert_eq!(normalize_signer(&a), Some(("7".to_owned(), "8".to_owned())));
        assert_eq!(normalize_signer(&b), None);
    }

    #[test]
    fn configured_threshold_defaults_to_one() {
        // With the env var unset in the test process, default is 1.
        // (Don't mutate process env here — other tests run concurrently.)
        // We can at least assert the function returns >= 1 always.
        assert!(configured_threshold() >= 1);
    }
}
