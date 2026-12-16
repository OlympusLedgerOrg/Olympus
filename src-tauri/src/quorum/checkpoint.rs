//! Checkpoint-quorum configuration and `OLY:CHECKPOINT:QUORUM:V3` persistence.
//!
//! Format-3 checkpoints (ADR-0048 step 4) are co-signed with SLH-DSA: the
//! `OLY:CHECKPOINT:QUORUM:V3` message, signing and counting live in
//! `olympus_crypto::checkpoint_quorum`. This file holds the quorum mode and
//! threshold configuration and the V3 persistence (`pin_*`/`store_*`/
//! `load_*_v3`, tables in migration 0071), which the federation producer
//! [`crate::federation::checkpoint_cosign`] calls. Those carry a
//! feature-conditional `#[allow(dead_code)]` because a default
//! (non-`federation`) build has no caller.
//!
//! ADR-0048 step 8 removed the Baby Jubjub `OLY:CHECKPOINT:QUORUM:V2` message,
//! signer and verifier (ADR-0033). Nothing produced or stored a V2
//! co-signature after step 4.

use sqlx::PgPool;
use uuid::Uuid;

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::checkpoint_quorum::{CheckpointPqPublicKey, CHECKPOINT_QUORUM_V3_MAX_ROSTER};

/// Environment variable holding the default checkpoint-quorum threshold `M`.
/// Distinct from [`super::QUORUM_THRESHOLD_ENV`] (`OLYMPUS_FEDERATION_QUORUM_THRESHOLD`,
/// which scopes SBT credential quorums) so an operator can run different
/// M-of-N policies for "how many institutions must co-sign a credential" vs.
/// "how many institutions must co-sign this node's checkpoint root".
pub const CHECKPOINT_QUORUM_THRESHOLD_ENV: &str = "OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD";

/// Validate an explicitly-set [`CHECKPOINT_QUORUM_THRESHOLD_ENV`] value.
///
/// `Some(reason)` means the value is present but unusable. Startup treats that
/// as fatal in every environment (see `run_preflight_checks`). This closes the
/// audit D-P2-1 fail-open: an unparseable value used to degrade an intended
/// M-of-N policy to 1-of-N with only a log line.
pub fn checkpoint_quorum_threshold_config_error() -> Option<String> {
    let raw = std::env::var(CHECKPOINT_QUORUM_THRESHOLD_ENV).ok();
    checkpoint_quorum_threshold_config_error_for(raw.as_deref())
}

fn checkpoint_quorum_threshold_config_error_for(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(format!(
            "{CHECKPOINT_QUORUM_THRESHOLD_ENV} is set but empty; unset it for the default of 1"
        ));
    }
    match trimmed.parse::<u32>() {
        Ok(m) if m >= 1 => None,
        Ok(_) => Some(format!(
            "{CHECKPOINT_QUORUM_THRESHOLD_ENV}={raw:?} must be at least 1"
        )),
        Err(_) => Some(format!(
            "{CHECKPOINT_QUORUM_THRESHOLD_ENV}={raw:?} is not a non-negative integer"
        )),
    }
}

/// Environment variable holding the explicit checkpoint-quorum mode:
/// `off`, `evidence` or `required` (checkpoint-quorum PR-5). Unset derives
/// the mode from the threshold, preserving the pre-PR-5 default exactly:
/// `M >= 2` is evidence, `M = 1` is off.
pub const CHECKPOINT_QUORUM_MODE_ENV: &str = "OLYMPUS_CHECKPOINT_QUORUM_MODE";

/// Environment variable holding the operator-listed witness public keys
/// for required mode (decision Q7): comma-separated 128-character
/// lowercase hex SLH-DSA checkpoint public keys. The trusted witness set
/// at acceptance is this list plus this node's local checkpoint key —
/// never the wire, never the roster a sender presents. Required mode
/// refuses to start without a non-empty list.
pub const CHECKPOINT_QUORUM_WITNESSES_ENV: &str = "OLYMPUS_CHECKPOINT_QUORUM_WITNESSES";

/// Upper bound on operator-listed witnesses. The roster cap is 16; a
/// longer list only widens which rosters can anchor, so this bounds
/// config size, not trust.
pub const MAX_OPERATOR_WITNESSES: usize = 64;

/// Checkpoint-quorum acceptance mode (plan §4). Three explicit modes,
/// configured, never inferred from wire data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointQuorumMode {
    /// No collection, no witness labels beyond `off`. The `M = 1`
    /// semantics, named as disable.
    Off,
    /// Collect, store, export and label approvals; acceptance never
    /// waits for quorum. The default when `M >= 2` is configured (Q2).
    Evidence,
    /// Opt-in: a consistency-anchored checkpoint whose quorum is not
    /// anchored-satisfied quarantines as `quarantined_pending_witness`
    /// and does not anchor, cosign or serve as latest until promotion.
    Required,
}

impl CheckpointQuorumMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Evidence => "evidence",
            Self::Required => "required",
        }
    }

    /// Parse a configured mode value (env or per-shard override).
    /// Case-insensitive, surrounding whitespace ignored; anything else
    /// is `None` so callers fail closed rather than guessing.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "evidence" => Some(Self::Evidence),
            "required" => Some(Self::Required),
            _ => None,
        }
    }
}

/// Parse the operator-listed witness keys. `Ok(vec![])` only when the
/// variable is unset; a set-but-empty or malformed value is an error,
/// never a silent empty trust set.
pub fn parse_operator_witnesses(raw: Option<&str>) -> Result<Vec<CheckpointPqPublicKey>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Err(format!(
            "{CHECKPOINT_QUORUM_WITNESSES_ENV} is set but empty; unset it or list \
             comma-separated 128-character lowercase hex witness public keys"
        ));
    }
    let entries: Vec<&str> = raw.split(',').map(str::trim).collect();
    if entries.len() > MAX_OPERATOR_WITNESSES {
        return Err(format!(
            "{CHECKPOINT_QUORUM_WITNESSES_ENV} lists {} witnesses, over the maximum of {}",
            entries.len(),
            MAX_OPERATOR_WITNESSES
        ));
    }
    let mut keys: Vec<CheckpointPqPublicKey> = Vec::new();
    for entry in entries {
        let key = crate::anchoring::checkpoint_pq::decode_hex::<64>(entry, "witness public key")
            .map_err(|e| format!("{CHECKPOINT_QUORUM_WITNESSES_ENV}: {e}"))?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.sort();
    Ok(keys)
}

/// The operator-listed witness keys from the environment. Startup
/// validation ([`checkpoint_quorum_config_error`]) refuses a malformed
/// list in every binary, so the error arm here is defensive: it logs
/// and yields an empty set, which required mode treats as unsatisfied
/// (fail closed), never as satisfied.
pub fn operator_witnesses() -> Vec<CheckpointPqPublicKey> {
    match parse_operator_witnesses(
        std::env::var(CHECKPOINT_QUORUM_WITNESSES_ENV)
            .ok()
            .as_deref(),
    ) {
        Ok(keys) => keys,
        Err(e) => {
            tracing::error!(
                "{e}; treating the witness list as empty (startup should have rejected this)"
            );
            Vec::new()
        }
    }
}

/// Drop operator-listed witness keys whose peer record says they must not
/// count: the key's active row is blocked, or the key was removed and has
/// no active row since. A key with no peer row at all stays (operator
/// witnesses need not be peers), and a historical removed row does not
/// exclude a key that was re-registered and is active again.
pub async fn retain_unblocked_witnesses<'e, E>(
    exec: E,
    keys: &mut Vec<CheckpointPqPublicKey>,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    if keys.is_empty() {
        return Ok(());
    }
    let keys_hex: Vec<String> = keys.iter().map(hex::encode).collect();
    let excluded: Vec<(String,)> = sqlx::query_as(
        "SELECT k FROM unnest($1::text[]) AS k
          WHERE EXISTS (SELECT 1 FROM peer_nodes
                         WHERE pq_public_key_hex = k AND removed_at IS NULL
                           AND trust_status = 'blocked')
             OR (EXISTS (SELECT 1 FROM peer_nodes
                          WHERE pq_public_key_hex = k AND removed_at IS NOT NULL)
                 AND NOT EXISTS (SELECT 1 FROM peer_nodes
                                  WHERE pq_public_key_hex = k AND removed_at IS NULL))",
    )
    .bind(&keys_hex)
    .fetch_all(exec)
    .await?;
    if !excluded.is_empty() {
        let excluded: std::collections::HashSet<String> =
            excluded.into_iter().map(|(h,)| h).collect();
        keys.retain(|key| !excluded.contains(&hex::encode(key)));
    }
    Ok(())
}

/// The explicitly configured mode, if any. A malformed value is refused
/// at startup; defensively it resolves to `None` (derive from
/// threshold) here rather than guessing a stronger or weaker mode.
pub fn configured_quorum_mode() -> Option<CheckpointQuorumMode> {
    std::env::var(CHECKPOINT_QUORUM_MODE_ENV)
        .ok()
        .and_then(|raw| CheckpointQuorumMode::parse(&raw))
}

/// Resolve the mode for one shard: per-shard override wins, then the
/// explicit env mode, then derivation from the resolved threshold
/// (`M >= 2` evidence, `M = 1` off) — the pre-PR-5 default, unchanged.
pub fn resolve_quorum_mode(
    shard_override: Option<CheckpointQuorumMode>,
    env_mode: Option<CheckpointQuorumMode>,
    threshold: u32,
) -> CheckpointQuorumMode {
    shard_override.or(env_mode).unwrap_or(if threshold >= 2 {
        CheckpointQuorumMode::Evidence
    } else {
        CheckpointQuorumMode::Off
    })
}

/// Why a resolved `(mode, threshold, witnesses)` combination cannot
/// run, if it cannot. Shared by startup validation, the per-shard
/// admin endpoints and acceptance (where an invalid required
/// combination quarantines pending witness instead of anchoring).
pub fn quorum_mode_config_error(
    mode: CheckpointQuorumMode,
    threshold: u32,
    witnesses_empty: bool,
) -> Option<String> {
    match mode {
        CheckpointQuorumMode::Off if threshold != 1 => Some(format!(
            "checkpoint quorum mode off requires threshold 1, got {threshold}"
        )),
        CheckpointQuorumMode::Evidence if threshold < 2 => Some(format!(
            "checkpoint quorum mode evidence requires a threshold of at least 2, got {threshold}"
        )),
        CheckpointQuorumMode::Required if threshold < 2 => Some(format!(
            "checkpoint quorum mode required requires a threshold of at least 2, got {threshold}"
        )),
        CheckpointQuorumMode::Required if threshold as usize > CHECKPOINT_QUORUM_V3_MAX_ROSTER => {
            Some(format!(
                "checkpoint quorum mode required allows a threshold of at most \
                 {CHECKPOINT_QUORUM_V3_MAX_ROSTER} (the largest roster), got {threshold}"
            ))
        }
        CheckpointQuorumMode::Required if witnesses_empty => Some(format!(
            "checkpoint quorum mode required requires operator-listed witnesses in \
             {CHECKPOINT_QUORUM_WITNESSES_ENV}"
        )),
        _ => None,
    }
}

/// Validate the whole checkpoint-quorum environment configuration:
/// threshold, explicit mode and witness list, including their
/// combination. `Some(reason)` is fatal at startup in every binary
/// (desktop and headless), exactly like a malformed threshold: a
/// config typo must never silently weaken or stall acceptance.
pub fn checkpoint_quorum_config_error() -> Option<String> {
    checkpoint_quorum_config_error_for(
        std::env::var(CHECKPOINT_QUORUM_MODE_ENV).ok().as_deref(),
        std::env::var(CHECKPOINT_QUORUM_THRESHOLD_ENV)
            .ok()
            .as_deref(),
        std::env::var(CHECKPOINT_QUORUM_WITNESSES_ENV)
            .ok()
            .as_deref(),
    )
}

fn checkpoint_quorum_config_error_for(
    mode_raw: Option<&str>,
    threshold_raw: Option<&str>,
    witnesses_raw: Option<&str>,
) -> Option<String> {
    if let Some(reason) = checkpoint_quorum_threshold_config_error_for(threshold_raw) {
        return Some(reason);
    }
    let witnesses = match parse_operator_witnesses(witnesses_raw) {
        Ok(keys) => keys,
        Err(reason) => return Some(reason),
    };
    let Some(mode_raw) = mode_raw else {
        // Unset mode derives from the threshold (evidence at M >= 2,
        // off at M = 1): always a valid combination, and the default
        // behaviour is unchanged.
        return None;
    };
    if mode_raw.trim().is_empty() {
        return Some(format!(
            "{CHECKPOINT_QUORUM_MODE_ENV} is set but empty; unset it to derive the mode \
             from the threshold, or set off, evidence or required"
        ));
    }
    let Some(mode) = CheckpointQuorumMode::parse(mode_raw) else {
        return Some(format!(
            "{CHECKPOINT_QUORUM_MODE_ENV}={mode_raw:?} must be off, evidence or required"
        ));
    };
    let threshold = threshold_raw
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .unwrap_or(1);
    quorum_mode_config_error(mode, threshold, witnesses.is_empty()).map(|reason| {
        format!(
            "{reason} (set {CHECKPOINT_QUORUM_THRESHOLD_ENV} and \
             {CHECKPOINT_QUORUM_WITNESSES_ENV} to match, or change \
             {CHECKPOINT_QUORUM_MODE_ENV})"
        )
    })
}

/// The configured default checkpoint-quorum threshold `M`, read from
/// [`CHECKPOINT_QUORUM_THRESHOLD_ENV`].
///
/// Defaults to `1` when unset, which means no checkpoint quorum: ADR-0048
/// requires `2 <= M <= N` for an `OLY:CHECKPOINT:QUORUM:V3` quorum, so the
/// collector does not run below 2. An explicitly-set value is validated by
/// [`checkpoint_quorum_threshold_config_error`] at startup, so the defensive
/// fallback below should be unreachable in a running app; it is kept so a
/// library caller cannot pin an unsatisfiable `0`.
pub fn configured_checkpoint_threshold() -> u32 {
    let Ok(raw) = std::env::var(CHECKPOINT_QUORUM_THRESHOLD_ENV) else {
        return 1;
    };
    match raw.trim().parse::<u32>() {
        Ok(m) => m.max(1),
        Err(_) => {
            // Startup refuses this configuration; reaching here means a caller
            // bypassed preflight. Fail to the weakest policy rather than panic.
            tracing::error!(
                "{CHECKPOINT_QUORUM_THRESHOLD_ENV}={raw:?} is not a valid non-negative integer; \
                 using 1 (startup should have rejected this)"
            );
            1
        }
    }
}

/// The quorum parameters every `OLY:CHECKPOINT:QUORUM:V3` approval of one
/// format-3 checkpoint binds (ADR-0048 step 4), pinned on the first
/// collection attempt in `checkpoint_quorum_pins_v3` (migration 0071).
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointQuorumPinV3 {
    pub threshold: u32,
    /// Canonical order: sorted and deduplicated, as the approval message
    /// hashes it.
    pub roster: Vec<CheckpointPqPublicKey>,
}

/// Pin `(threshold, roster)` for `checkpoint_id` unless a pin exists, and
/// return the pin that is in force. The first pin wins: approvals collected
/// in later rounds must sign the same message, so a roster that drifted since
/// (a peer added or removed) never replaces it. The caps core enforces
/// `2 <= M <= N <= 16` here and in the database (migration 0076); an existing
/// legacy pin over the cap is returned as stored and never truncated.
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
pub async fn pin_checkpoint_quorum_v3(
    pool: &PgPool,
    checkpoint_id: Uuid,
    threshold: u32,
    roster: &[CheckpointPqPublicKey],
) -> Result<CheckpointQuorumPinV3, String> {
    let canonical: std::collections::BTreeSet<CheckpointPqPublicKey> =
        roster.iter().copied().collect();
    if canonical.len() < 2
        || canonical.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER
        || threshold < 2
        || threshold as usize > canonical.len()
    {
        return Err(format!(
            "checkpoint quorum pin outside 2 <= M <= N <= {CHECKPOINT_QUORUM_V3_MAX_ROSTER}: \
             threshold {threshold}, roster {}",
            canonical.len()
        ));
    }
    let roster_json = serde_json::Value::Array(
        canonical
            .iter()
            .map(|k| serde_json::Value::String(hex::encode(k)))
            .collect(),
    );
    let threshold = i32::try_from(threshold).map_err(|_| "threshold out of range".to_owned())?;
    sqlx::query(
        "INSERT INTO checkpoint_quorum_pins_v3 (checkpoint_id, threshold, roster)
         VALUES ($1, $2, $3)
         ON CONFLICT (checkpoint_id) DO NOTHING",
    )
    .bind(checkpoint_id)
    .bind(threshold)
    .bind(roster_json)
    .execute(pool)
    .await
    .map_err(|e| format!("pin checkpoint quorum: {e}"))?;
    load_checkpoint_quorum_pin_v3(pool, checkpoint_id)
        .await?
        .ok_or_else(|| "checkpoint quorum pin vanished after insert".to_owned())
}

/// The pin for `checkpoint_id`, if any. A stored roster entry that does not
/// decode to a 64-byte key is an error, never skipped: dropping a member
/// would change the message every approval signed.
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
pub async fn load_checkpoint_quorum_pin_v3(
    pool: &PgPool,
    checkpoint_id: Uuid,
) -> Result<Option<CheckpointQuorumPinV3>, String> {
    let row: Option<(i32, serde_json::Value)> = sqlx::query_as(
        "SELECT threshold, roster FROM checkpoint_quorum_pins_v3 WHERE checkpoint_id = $1",
    )
    .bind(checkpoint_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("load checkpoint quorum pin: {e}"))?;
    let Some((threshold, roster)) = row else {
        return Ok(None);
    };
    let roster = roster
        .as_array()
        .ok_or_else(|| "pinned checkpoint quorum roster is not an array".to_owned())?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(|s| crate::anchoring::checkpoint_pq::decode_hex::<64>(s, "roster").ok())
                .ok_or_else(|| "pinned checkpoint quorum roster is corrupt".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(CheckpointQuorumPinV3 {
        threshold: u32::try_from(threshold)
            .map_err(|_| "pinned checkpoint quorum threshold is negative".to_owned())?,
        roster,
    }))
}

/// Persist approvals for a pinned checkpoint. Idempotent per signer key ID.
/// Callers store only approvals that verified under the pinned roster. More
/// approvals than the roster cap is refused before any row is written; the
/// database trigger (migration 0076) enforces the per-pin bound.
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
pub async fn store_checkpoint_quorum_approvals_v3(
    pool: &PgPool,
    checkpoint_id: Uuid,
    approvals: &[CheckpointPqSignature],
) -> Result<(), String> {
    if approvals.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
        return Err(format!(
            "checkpoint quorum presents {} approvals, over the maximum of {}",
            approvals.len(),
            CHECKPOINT_QUORUM_V3_MAX_ROSTER
        ));
    }
    for a in approvals {
        sqlx::query(
            "INSERT INTO checkpoint_quorum_approvals_v3
                 (checkpoint_id, signer_key_id_hex, signature_hex)
             VALUES ($1, $2, $3)
             ON CONFLICT (checkpoint_id, signer_key_id_hex) DO NOTHING",
        )
        .bind(checkpoint_id)
        .bind(hex::encode(a.key_id))
        .bind(hex::encode(&a.signature))
        .execute(pool)
        .await
        .map_err(|e| format!("store checkpoint quorum approval: {e}"))?;
    }
    Ok(())
}

/// Load the stored approvals for a checkpoint, capped at the roster maximum:
/// a seventeenth row is an error, never silently loaded or truncated.
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
pub async fn load_checkpoint_quorum_approvals_v3(
    pool: &PgPool,
    checkpoint_id: Uuid,
) -> Result<Vec<CheckpointPqSignature>, String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT signer_key_id_hex, signature_hex
           FROM checkpoint_quorum_approvals_v3
          WHERE checkpoint_id = $1
          ORDER BY signer_key_id_hex
          LIMIT $2",
    )
    .bind(checkpoint_id)
    .bind((CHECKPOINT_QUORUM_V3_MAX_ROSTER + 1) as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("load checkpoint quorum approvals: {e}"))?;
    if rows.len() > CHECKPOINT_QUORUM_V3_MAX_ROSTER {
        return Err(format!(
            "stored checkpoint quorum approvals exceed the maximum of {}",
            CHECKPOINT_QUORUM_V3_MAX_ROSTER
        ));
    }
    rows.into_iter()
        .map(|(key_id, signature)| {
            Ok(CheckpointPqSignature {
                key_id: crate::anchoring::checkpoint_pq::decode_hex::<32>(&key_id, "key_id")?,
                signature: hex::decode(&signature)
                    .map_err(|e| format!("stored approval signature: {e}"))?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_threshold_env_validation_rejects_typos_and_zero() {
        assert_eq!(checkpoint_quorum_threshold_config_error_for(None), None);
        assert_eq!(
            checkpoint_quorum_threshold_config_error_for(Some("2")),
            None
        );
        assert_eq!(
            checkpoint_quorum_threshold_config_error_for(Some(" 3 ")),
            None
        );

        for bad in ["0", "", "  ", "two", "-1", "2.5"] {
            assert!(
                checkpoint_quorum_threshold_config_error_for(Some(bad)).is_some(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn quorum_mode_config_validation() {
        use CheckpointQuorumMode::{Evidence, Off, Required};
        let witness = hex::encode([7u8; 64]);
        let err = |mode, threshold, witnesses| {
            checkpoint_quorum_config_error_for(mode, threshold, witnesses)
        };
        assert_eq!(err(None, None, None), None);
        assert_eq!(err(None, Some("1"), None), None);
        assert_eq!(err(None, Some("3"), None), None);
        assert_eq!(err(Some("off"), None, None), None);
        assert_eq!(err(Some("off"), Some("1"), None), None);
        assert_eq!(err(Some("evidence"), Some("2"), None), None);
        assert_eq!(err(Some("required"), Some("2"), Some(&witness)), None);
        assert_eq!(err(Some(" Required "), Some("2"), Some(&witness)), None);
        assert_eq!(err(Some("required"), Some("16"), Some(&witness)), None);
        for (mode, threshold, witnesses, reason) in [
            (
                Some("off"),
                Some("2"),
                None,
                "mode off requires threshold 1",
            ),
            (
                Some("evidence"),
                None,
                None,
                "evidence requires a threshold of at least 2",
            ),
            (
                Some("evidence"),
                Some("1"),
                None,
                "evidence requires a threshold of at least 2",
            ),
            (
                Some("required"),
                Some("1"),
                Some(witness.as_str()),
                "required requires a threshold of at least 2",
            ),
            (
                Some("required"),
                Some("17"),
                Some(witness.as_str()),
                "allows a threshold of at most 16",
            ),
            (
                Some("required"),
                Some("2"),
                None,
                "requires operator-listed witnesses",
            ),
            (Some("required"), Some("2"), Some(""), "is set but empty"),
            (
                Some("required"),
                Some("2"),
                Some("not-hex"),
                "lowercase hexadecimal",
            ),
            (
                Some("require"),
                Some("2"),
                Some(witness.as_str()),
                "must be off, evidence or required",
            ),
            (
                Some(""),
                Some("2"),
                None,
                "is set but empty; unset it to derive the mode",
            ),
            (None, Some("2"), Some("not-hex"), "lowercase hexadecimal"),
        ] {
            let got = err(mode, threshold, witnesses).unwrap_or_else(|| {
                panic!("mode {mode:?} threshold {threshold:?} witnesses {witnesses:?} must fail")
            });
            assert!(
                got.contains(reason),
                "mode {mode:?} threshold {threshold:?} witnesses {witnesses:?} \
                 failed for the wrong reason: {got}"
            );
        }
        assert_eq!(resolve_quorum_mode(None, None, 1), Off);
        assert_eq!(resolve_quorum_mode(None, None, 2), Evidence);
        assert_eq!(resolve_quorum_mode(None, Some(Required), 2), Required);
        assert_eq!(resolve_quorum_mode(Some(Off), Some(Required), 2), Off);
        let a = hex::encode([9u8; 64]);
        let b = hex::encode([3u8; 64]);
        assert_eq!(
            parse_operator_witnesses(Some(&format!("{a}, {b},{a}"))).unwrap(),
            vec![[3u8; 64], [9u8; 64]]
        );
        assert!(parse_operator_witnesses(None).unwrap().is_empty());
        assert!(parse_operator_witnesses(Some(""))
            .unwrap_err()
            .contains("is set but empty"));
        assert!(parse_operator_witnesses(Some(&hex::encode([1u8; 32])))
            .unwrap_err()
            .contains("must be 128 lowercase hexadecimal characters"));
    }
}
