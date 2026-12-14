// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Checkpoint-quorum witness evidence (checkpoint-quorum PR-4, evidence
//! mode): what this node can honestly say about the `OLY:CHECKPOINT:QUORUM:V3`
//! approvals stored for one of its own checkpoints.
//!
//! Configuring a threshold `M >= 2` (env or per-shard override) is evidence
//! mode by default: approvals are collected, stored, exported in bundle v8
//! and labelled, but acceptance never waits for them. A threshold of 1 is
//! `off`, named as disable. Required mode (PR-5, explicit opt-in) gates
//! peer-checkpoint acceptance in `federation::verify`; this module only
//! labels own-checkpoint evidence — monitor rows in required mode report
//! `pending_witness` until stored approvals reach the threshold, and the
//! bundle producer label stays in the verifier's closed status set
//! (`satisfied`/`unsatisfied`/`legacy_oversized_roster`), so a bundle
//! never claims `VALID_WITNESSED` from counters.
//!
//! Two surfaces, two strengths of claim:
//!
//! - [`witness_evidence`] (bundle export, admin-gated) re-verifies the
//!   stored approvals against this node's locally trusted witness set
//!   (trusted peers' pinned checkpoint keys plus this node) and may label
//!   the evidence `satisfied`. That label is a producer claim checked
//!   against the caller's own witness pin by the bundle verifiers; it is
//!   never a verdict by itself, and witness satisfaction never substitutes
//!   for consistency anchoring.
//! - [`witness_labels`] (monitor) reports stored evidence only — pin
//!   threshold, stored approval count, roster pin identity — without
//!   re-verifying signatures per request and without asserting
//!   satisfaction against a set the caller did not supply. The caller
//!   verifies from the bundle.
//!
//! A legacy pin over the roster cap is `legacy_oversized_roster`:
//! retained as evidence, never truncated, never satisfiable.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::checkpoint_quorum::{
    count_checkpoint_quorum_v3_approvals_unanchored, verify_checkpoint_quorum_v3,
    CheckpointPqPublicKey, CHECKPOINT_QUORUM_V3_MAX_ROSTER,
};

use super::checkpoint::{
    load_checkpoint_quorum_approvals_v3, load_checkpoint_quorum_pin_v3, operator_witnesses,
    CheckpointQuorumMode,
};
use crate::anchoring::own_checkpoint::OwnCheckpointRow;

/// Domain for the roster pin identity monitor and bundle verdicts name.
/// Not a signature domain: an identifier for the pinned
/// `(threshold, roster)` pair, recomputed identically by the verifiers.
pub const ROSTER_PIN_DOMAIN: &[u8] = b"OLY:CHECKPOINT:QUORUM:PIN:V1";

/// Identity of a pinned `(threshold, roster)`: BLAKE3 over the domain,
/// `u32be(threshold)` and each roster key length-prefixed, in the
/// canonical (sorted, deduplicated) order approvals sign over.
pub fn roster_pin_id(threshold: u32, roster: &[CheckpointPqPublicKey]) -> String {
    let mut members: Vec<CheckpointPqPublicKey> = roster.to_vec();
    members.sort();
    members.dedup();
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROSTER_PIN_DOMAIN);
    hasher.update(&threshold.to_be_bytes());
    for key in &members {
        hasher.update(&(key.len() as u32).to_be_bytes());
        hasher.update(key);
    }
    hex::encode(hasher.finalize().as_bytes())
}

/// Verified witness evidence for one own checkpoint, for bundle export.
#[derive(Debug, Clone)]
pub struct WitnessEvidence {
    /// `off` (threshold 1, no quorum configured), `unsatisfied`,
    /// `satisfied` (anchored against this node's trusted witness set), or
    /// `legacy_oversized_roster` (evidence only, never satisfiable).
    pub status: &'static str,
    /// The pinned threshold, or the configured threshold when no pin
    /// exists yet. `None` only when `off`.
    pub threshold: Option<u32>,
    pub roster: Vec<CheckpointPqPublicKey>,
    pub approvals: Vec<CheckpointPqSignature>,
    /// Approvals that verified and counted (0 for `off`/legacy).
    pub counted: usize,
    /// Counted non-origin approvals from the trusted witness set.
    pub trusted_counted: usize,
}

impl WitnessEvidence {
    fn off() -> Self {
        Self {
            status: "off",
            threshold: None,
            roster: Vec::new(),
            approvals: Vec::new(),
            counted: 0,
            trusted_counted: 0,
        }
    }
}

/// The resolved `(mode, threshold)` for a shard: per-shard overrides
/// win over env, unset mode derives from the threshold (Q2 default).
async fn configured_config(
    pool: &PgPool,
    shard_id: &str,
) -> Result<(CheckpointQuorumMode, u32), String> {
    crate::api::shards::resolved_checkpoint_quorum_config(pool, shard_id)
        .await
        .map_err(|e| format!("load shard quorum config: {e}"))
}

/// This node's trusted witness set for the producer label: the
/// operator-listed witnesses plus the local key when a list is
/// configured (required mode's trust set), else trusted peers' pinned
/// checkpoint keys plus the local key. Never the wire, never the bundle.
async fn trusted_witnesses(pool: &PgPool) -> Result<Vec<CheckpointPqPublicKey>, String> {
    let operator = operator_witnesses();
    if !operator.is_empty() {
        let mut keys = operator;
        // Same exclusion as the required-mode gate: a blocked or removed
        // witness's approval does not count here either.
        super::checkpoint::retain_unblocked_witnesses(pool, &mut keys)
            .await
            .map_err(|e| format!("blocked witness lookup: {e}"))?;
        if let Some(local) = crate::anchoring::checkpoint_pq::local_public_key() {
            keys.push(local);
        }
        keys.sort();
        keys.dedup();
        return Ok(keys);
    }
    let rows: Vec<(Option<String>,)> = sqlx::query_as(
        "SELECT pq_public_key_hex FROM peer_nodes
          WHERE trust_status = 'trusted' AND removed_at IS NULL
            AND pq_public_key_hex IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("list trusted witness keys: {e}"))?;
    let mut keys: Vec<CheckpointPqPublicKey> = rows
        .into_iter()
        .filter_map(|(hex_key,)| {
            hex_key.and_then(|h| {
                crate::anchoring::checkpoint_pq::decode_hex::<64>(&h, "peer checkpoint key").ok()
            })
        })
        .collect();
    if let Some(local) = crate::anchoring::checkpoint_pq::local_public_key() {
        keys.push(local);
    }
    keys.sort();
    keys.dedup();
    Ok(keys)
}

/// Witness evidence for bundle export: stored approvals re-verified
/// against the local trusted witness set. Acceptance is untouched —
/// evidence mode labels, it does not gate.
pub async fn witness_evidence(
    pool: &PgPool,
    row: &OwnCheckpointRow,
) -> Result<WitnessEvidence, String> {
    let (mode, configured) = configured_config(pool, &row.shard_id).await?;
    if mode == CheckpointQuorumMode::Off {
        return Ok(WitnessEvidence::off());
    }
    let Some(pin) = load_checkpoint_quorum_pin_v3(pool, row.id).await? else {
        let threshold = configured;
        if threshold < 2 {
            return Ok(WitnessEvidence::off());
        }
        // Quorum configured but collection has not pinned yet:
        // honestly unsatisfied, with the configured threshold named.
        return Ok(WitnessEvidence {
            status: "unsatisfied",
            threshold: Some(threshold),
            roster: Vec::new(),
            approvals: Vec::new(),
            counted: 0,
            trusted_counted: 0,
        });
    };
    if pin.roster.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
        // Legacy oversized pin: evidence only. Stored approvals are
        // bounded by the database trigger; a load error (more rows than
        // the cap) exports no approvals rather than truncating silently
        // into a satisfiable-looking set.
        let approvals = load_checkpoint_quorum_approvals_v3(pool, row.id)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    checkpoint = %row.id,
                    "witness evidence: legacy approvals not exportable: {e}"
                );
                Vec::new()
            });
        return Ok(WitnessEvidence {
            status: "legacy_oversized_roster",
            threshold: Some(pin.threshold),
            roster: pin.roster,
            approvals,
            counted: 0,
            trusted_counted: 0,
        });
    }
    let approvals = load_checkpoint_quorum_approvals_v3(pool, row.id).await?;
    let checkpoint = row.checkpoint()?;
    let origin_key_id = row.pq_signature.decode()?.key_id;
    let trusted = trusted_witnesses(pool).await?;
    let (status, counted, trusted_counted) = if trusted.is_empty() {
        // No trusted set to anchor against: count only, never satisfied.
        let count = count_checkpoint_quorum_v3_approvals_unanchored(
            &checkpoint,
            &origin_key_id,
            pin.threshold,
            &pin.roster,
            &approvals,
        )
        .map_err(|e| format!("pinned checkpoint quorum: {e}"))?;
        ("unsatisfied", count.valid_approvals, 0)
    } else {
        let outcome = verify_checkpoint_quorum_v3(
            &checkpoint,
            &origin_key_id,
            pin.threshold,
            &pin.roster,
            &approvals,
            &trusted,
        )
        .map_err(|e| format!("pinned checkpoint quorum: {e}"))?;
        (
            if outcome.accepts() {
                "satisfied"
            } else {
                "unsatisfied"
            },
            outcome.valid_approvals,
            outcome.trusted_counted,
        )
    };
    Ok(WitnessEvidence {
        status,
        threshold: Some(pin.threshold),
        roster: pin.roster,
        approvals,
        counted,
        trusted_counted,
    })
}

/// Stored-evidence witness label for monitor rows. Reports what is
/// stored; asserts no satisfaction — the caller verifies from the
/// bundle against its own witness pin.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessLabel {
    /// `off`, `unsatisfied`, `pending_witness` (required mode, stored
    /// approvals below threshold), `stored_threshold_met`, or
    /// `legacy_oversized_roster`.
    pub witness_status: &'static str,
    /// Stored approvals for the pin (not re-verified on this surface).
    pub counted: i64,
    pub threshold: Option<u32>,
    /// [`roster_pin_id`] of the pin, when one exists.
    pub roster_pin: Option<String>,
}

impl WitnessLabel {
    fn off() -> Self {
        Self {
            witness_status: "off",
            counted: 0,
            threshold: None,
            roster_pin: None,
        }
    }
}

/// Batched stored-evidence labels for monitor rows of one shard: one
/// query for pins and approval counts, no per-row signature work on an
/// unauthenticated surface.
pub async fn witness_labels(
    pool: &PgPool,
    shard_id: &str,
    checkpoint_ids: &[Uuid],
) -> Result<HashMap<Uuid, WitnessLabel>, String> {
    let (mode, configured) = configured_config(pool, shard_id).await?;
    let mut labels: HashMap<Uuid, WitnessLabel> = HashMap::new();
    if checkpoint_ids.is_empty() {
        return Ok(labels);
    }
    let rows: Vec<(Uuid, Option<i32>, Option<serde_json::Value>, i64)> = sqlx::query_as(
        "SELECT c.id, p.threshold, p.roster,
                (SELECT COUNT(*) FROM checkpoint_quorum_approvals_v3 a
                  WHERE a.checkpoint_id = c.id)
           FROM unnest($1::uuid[]) AS c(id)
           LEFT JOIN checkpoint_quorum_pins_v3 p ON p.checkpoint_id = c.id",
    )
    .bind(checkpoint_ids)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("load witness labels: {e}"))?;
    for (id, threshold, roster, stored) in rows {
        let label = match (threshold, roster) {
            (Some(threshold), Some(roster)) => {
                let threshold = u32::try_from(threshold).unwrap_or(0);
                let roster_keys: Vec<CheckpointPqPublicKey> = roster
                    .as_array()
                    .map(|entries| {
                        entries
                            .iter()
                            .filter_map(|v| {
                                v.as_str().and_then(|s| {
                                    crate::anchoring::checkpoint_pq::decode_hex::<64>(s, "roster")
                                        .ok()
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let roster_len = roster.as_array().map(|a| a.len()).unwrap_or(0);
                if roster_len > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
                    WitnessLabel {
                        witness_status: "legacy_oversized_roster",
                        counted: stored,
                        threshold: Some(threshold),
                        roster_pin: None,
                    }
                } else if mode == CheckpointQuorumMode::Off {
                    WitnessLabel::off()
                } else {
                    WitnessLabel {
                        witness_status: if stored >= i64::from(threshold) && threshold >= 2 {
                            "stored_threshold_met"
                        } else if mode == CheckpointQuorumMode::Required {
                            "pending_witness"
                        } else {
                            "unsatisfied"
                        },
                        counted: stored,
                        threshold: Some(threshold),
                        roster_pin: Some(roster_pin_id(threshold, &roster_keys)),
                    }
                }
            }
            _ if configured < 2 || mode == CheckpointQuorumMode::Off => WitnessLabel::off(),
            _ => WitnessLabel {
                witness_status: if mode == CheckpointQuorumMode::Required {
                    "pending_witness"
                } else {
                    "unsatisfied"
                },
                counted: 0,
                threshold: Some(configured),
                roster_pin: None,
            },
        };
        labels.insert(id, label);
    }
    Ok(labels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roster_pin_id_binds_threshold_and_roster() {
        let a = [1u8; 64];
        let b = [2u8; 64];
        let base = roster_pin_id(2, &[a, b]);
        assert_eq!(base, roster_pin_id(2, &[b, a, a]), "canonical order");
        assert_ne!(base, roster_pin_id(3, &[a, b]), "threshold bound");
        assert_ne!(base, roster_pin_id(2, &[a]), "roster bound");
        assert_eq!(base.len(), 64);
    }
}
