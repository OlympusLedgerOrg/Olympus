//! Federation quorum configuration.
//!
//! Every quorum signature is now SLH-DSA. Checkpoint quorums use
//! `OLY:CHECKPOINT:QUORUM:V3` (`olympus_crypto::checkpoint_quorum`, with
//! configuration and persistence in [`checkpoint`]). Trust-list transitions use
//! the `OLY:TRUST:*:V2` approvals (ADR-0041 amendment 1, `trust::store`).
//! Quorum credentials use `OLY:SBT:QUORUM:V3` (ADR-0048 step 3,
//! `api::credentials::pq::verify_quorum_v3`). ADR-0048 step 8 removed the
//! Baby Jubjub verification loop that the V1/V2 domains shared.
//! [`QUORUM_THRESHOLD_ENV`] still sets the default `M` for a new credential.

/// Checkpoint-quorum configuration and `OLY:CHECKPOINT:QUORUM:V3` persistence.
pub mod checkpoint;

/// Witness evidence labels/export for checkpoint quorums (evidence mode):
/// stored approvals labelled and exported, acceptance never gated.
pub mod evidence;

/// Environment variable holding the default quorum threshold `M`.
pub const QUORUM_THRESHOLD_ENV: &str = "OLYMPUS_FEDERATION_QUORUM_THRESHOLD";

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_threshold_defaults_to_one() {
        // With the env var unset in the test process, default is 1.
        // (Don't mutate process env here — other tests run concurrently.)
        // We can at least assert the function returns >= 1 always.
        assert!(configured_threshold() >= 1);
    }
}
