//! P2P federation over Tor hidden services.
//!
//! Each Olympus node exposes a `.onion` endpoint serving checkpoint data.
//! Peers exchange SLH-DSA-signed format-3 checkpoints (federation wire v7,
//! ADR-0048 step 4) and detect equivocation. A peer is identified by its
//! checkpoint SLH-DSA key ID, pinned at registration.
//!
//! # v0.9 state (audit H-F1)
//!
//! This module is **feature-gated** (`--features federation`). The default
//! ship and CI builds don't compile the Tor stack at all, so a vanilla build
//! never pretends to federate. To actually run federation:
//!
//!   1. Build with `--features federation`.
//!   2. Set `OLYMPUS_FEDERATION_ENABLED=1`, persist a BJJ authority key (the
//!      persistence challenge still signs with it) and set
//!      `OLYMPUS_CHECKPOINT_PQ_KEY_FILE` so there are checkpoints to gossip.
//!      [`crate::main`] then bootstraps the Tor hidden service via
//!      [`tor::start_hidden_service`] and spawns the [`gossip`] loop at
//!      startup; the loop routes peer push/pull over the embedded Tor client.
//!   3. Register peers via the admin API (`POST /federation/peers`).
//!
//! When the feature is compiled in but `OLYMPUS_FEDERATION_ENABLED` is unset,
//! the Tor bootstrap and gossip loop are skipped and the Tor-exposed routes
//! report `Federation not enabled`.
//!
//! # Security posture — open findings
//!
//! Future contributors touching peer registration, Tor bootstrap, gossip, or
//! checkpoint verification should keep these audit IDs in mind:
//! **H-7, H-8, H-10, H-11/M-5, H-12/F-3, H-5** — see
//! [docs/federation.md](../../../docs/federation.md) §1 "Security status"
//! and [docs/audits/2026-05-25-zk-anchoring-federation.md](../../../docs/audits/2026-05-25-zk-anchoring-federation.md)
//! for current status and mitigations. H-11/M-5 (null Groth16 proofs)
//! no longer applies: ADR-0045 retired the Groth16 proof, so checkpoints
//! carry none, and `verify::verify_and_store` instead requires the append
//! witness and the SLH-DSA signature, under the key pinned for the peer,
//! before it stores anything.
//!
//! See [docs/federation.md](../../../docs/federation.md) for the full
//! operator runbook.

pub mod api;
pub mod checkpoint;
pub mod checkpoint_cosign;
pub mod cosign;
pub mod cosign_policy;
pub mod equivocation;
pub mod gossip;
pub mod peer;
pub mod persistence_challenge;
pub mod smt_reconcile;
pub mod tor;
pub mod verify;

use serde::{Deserialize, Serialize};

/// Wire-format version for [`checkpoint::PeerCheckpoint`] (audit L-F1).
/// Bump when any field is added, removed, or its semantics change. The
/// verify path rejects non-matching versions instead of silently parsing
/// a different shape as the current one.
/// Wire v7 carries one format-3 checkpoint (BLAKE3 snapshot root, one
/// SLH-DSA-SHA2-256s signature, ADR-0048 step 4) plus optional
/// consistency-proof (Phase 3 PR-3) and witness-approval
/// (checkpoint-quorum PR-5) envelopes; wire v6 and older are refused
/// by name ([`checkpoint::WIRE_V6_REASON`],
/// [`checkpoint::WIRE_V5_REASON`], [`checkpoint::WIRE_V4_REASON`]).
/// Hard cutover, no negotiation (decisions D4/Q3): a proof-less or
/// approval-less peer is not quarantined-compatible, it must upgrade.
pub const PEER_CHECKPOINT_WIRE_VERSION: u8 = 7;

/// Federation configuration, loaded from environment or defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationConfig {
    pub enabled: bool,
    /// This node's .onion address (set after Tor bootstraps).
    pub onion_address: Option<String>,
    /// Gossip sync interval in seconds.
    pub sync_interval_secs: u64,
    /// Auto-block peers that equivocate.
    pub auto_block_equivocators: bool,
}

/// `OLYMPUS_FEDERATION_AUTO_BLOCK`: proven-equivocation auto-block is
/// default-on (decision D3, flipped in Phase 3 PR-3); only an explicit
/// false value opts out. An unrecognised value keeps the safe default
/// rather than silently disabling the block.
pub fn parse_auto_block(value: Option<&str>) -> bool {
    !value.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            enabled: std::env::var("OLYMPUS_FEDERATION_ENABLED")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            onion_address: None,
            sync_interval_secs: std::env::var("OLYMPUS_FEDERATION_SYNC_INTERVAL")
                .ok()
                .and_then(|v| v.parse().ok())
                .map(|v: u64| v.max(10))
                .unwrap_or(300),
            // Auto-block is default-on (decision D3), and only for
            // equivocation proven under the pinned key
            // (verify::Acceptance::ProvenEquivocation): verify_and_store
            // verifies the append witness and SLH-DSA signature under
            // the pinned key before classification, so a forged push
            // naming a peer's pubkey is rejected and can never block
            // that peer (the H-12 weaponisation defence). A bad or
            // missing consistency proof quarantines, never blocks.
            // Operators may opt out with
            // `OLYMPUS_FEDERATION_AUTO_BLOCK=0` (or `false`).
            auto_block_equivocators: parse_auto_block(
                std::env::var("OLYMPUS_FEDERATION_AUTO_BLOCK")
                    .ok()
                    .as_deref(),
            ),
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::parse_auto_block;

    #[test]
    fn auto_block_is_default_on_with_explicit_opt_out() {
        // D3 flip (Phase 3 PR-3): proven-only auto-block default-on.
        assert!(parse_auto_block(None));
        assert!(parse_auto_block(Some("")));
        assert!(parse_auto_block(Some("typo")));
        assert!(parse_auto_block(Some(" ON ")));
        assert!(parse_auto_block(Some("1")));
        assert!(parse_auto_block(Some("true")));
        assert!(!parse_auto_block(Some("0")));
        assert!(!parse_auto_block(Some("false")));
        assert!(!parse_auto_block(Some(" OFF ")));
        assert!(!parse_auto_block(Some("no")));
    }
}
