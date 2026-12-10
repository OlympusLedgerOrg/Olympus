//! P2P federation over Tor hidden services.
//!
//! Each Olympus node exposes a `.onion` endpoint serving checkpoint data.
//! Peers exchange SLH-DSA-signed format-3 checkpoints (federation wire v5,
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
/// Wire v5 carries one format-3 checkpoint (BLAKE3 snapshot root, one
/// SLH-DSA-SHA2-256s signature, ADR-0048 step 4); wire v4 and older are
/// refused by name ([`checkpoint::WIRE_V4_REASON`]).
pub const PEER_CHECKPOINT_WIRE_VERSION: u8 = 5;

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
            // Audit H-12 / F-3: default changed from `true` to `false`.
            // Auto-blocking on equivocation is weaponisable by anyone who
            // can push an inbound checkpoint with a peer's pubkey on the
            // envelope (the signature gate in verify::verify_and_store
            // catches it now, but the default should still be opt-in).
            // Operators who want auto-block must explicitly set
            // `OLYMPUS_FEDERATION_AUTO_BLOCK=1`.
            auto_block_equivocators: std::env::var("OLYMPUS_FEDERATION_AUTO_BLOCK")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
        }
    }
}
