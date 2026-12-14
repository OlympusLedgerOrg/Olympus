//! Checkpoint-quorum co-signatures: M-of-N over a checkpoint `(chain_id, epoch, root)`.
//!
//! Implements ADR-0033 (`OLY:CHECKPOINT:QUORUM:V2`) — the M-of-N root co-signing
//! chosen in ADR-0032. Where [`super::verify_quorum`] co-signs a credential
//! `commit_id`, this co-signs a **checkpoint** identified by:
//!   * `chain_id`  — the issuing ledger's identity (the node's
//!     `authority_pubkey_hash`, the only per-ledger identifier Olympus has);
//!   * `epoch`     — the checkpoint height (`tree_size`);
//!   * `root`      — the Poseidon `ledger_root`.
//!
//! N pinned federation signers each BJJ-EdDSA-sign the same domain-separated
//! message, and anyone holding the pinned `N` pubkeys can re-verify the M-of-N
//! quorum offline. It reuses the parent module's hardened machinery verbatim
//! (pinned signer set, member-only counting, dedup by normalized key, threshold
//! bound into the signed message, fail-closed); only the **domain tag** and the
//! **bound object** change.
//!
//! Binding `chain_id` + `epoch` (V2) — not just the root (V1, ADR-0033 Phase 1,
//! superseded here before any producer existed) — means a co-signature for one
//! ledger or height can never be replayed onto another.
//!
//! This deliberately does NOT replace the existing single-signer checkpoint
//! signature (`federation::verify::verify_checkpoint_signature`, where one
//! authority signs the bare `ledger_root`). It is the M-of-N extension a peer
//! set co-signs a checkpoint with — the disjoint domain tag keeps the two from
//! ever being confused.
//!
//! Format-3 checkpoints (ADR-0048 step 4) are co-signed with SLH-DSA instead:
//! the `OLY:CHECKPOINT:QUORUM:V3` message, signing and counting live in
//! `olympus_crypto::checkpoint_quorum`, and this file keeps only their
//! persistence (`pin_*`/`store_*`/`load_*_v3`, tables in migration 0071),
//! which the federation producer [`crate::federation::checkpoint_cosign`]
//! calls. Those carry a feature-conditional `#[allow(dead_code)]` because a
//! default (non-`federation`) build has no caller. The Baby Jubjub V2 message
//! and verifier above remain only as the trust-list domain-separation witness
//! in `super::trust`'s tests, and go with the rest of Baby Jubjub; nothing
//! produces or stores a V2 co-signature any more.

use ark_bn254::Fr;
use ark_ff::PrimeField;
use sqlx::PgPool;
use uuid::Uuid;

use super::{normalize_signer, CollectedSignature, QuorumSigner, QuorumStatus};
use crate::zk::proof::fr_to_decimal;
use crate::zk::witness::baby_jubjub::{self, BabyJubJubError, BabyJubJubPubKey};
use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::checkpoint_quorum::{CheckpointPqPublicKey, CHECKPOINT_QUORUM_V3_MAX_ROSTER};

/// Domain tag for checkpoint-quorum co-signatures.
///
/// Disjoint from the trust-list transition tags (`OLY:TRUST:*:V1`, ADR-0041)
/// that share this verifier. A signature minted
/// in one of those roles can never verify in another — the prefix enters the
/// BLAKE3 pre-image, so a different role yields a different message field
/// element. `V2` adds the `chain_id` + `epoch` binding over the `V1` (root-only)
/// Phase-1 format, which had no producer and minted no signatures.
pub const CHECKPOINT_QUORUM_PREFIX: &[u8] = b"OLY:CHECKPOINT:QUORUM:V2";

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

/// Derive the checkpoint-quorum co-sign message (a BN254 `Fr`) every signer
/// signs.
///
/// Binds the checkpoint identity `(chain_id, epoch, root)` **and** the pinned
/// quorum parameters — `threshold` plus the canonical signer set — so none of
/// them can change after the fact without invalidating every collected signature
/// (the same R3-01 binding the SBT quorum uses). `signers` is normalised and
/// sorted internally (malformed entries dropped, exactly as
/// [`verify_checkpoint_quorum`] builds its eligible set), so the digest does not
/// depend on signer ordering or on non-canonical decimal encodings.
///
/// Byte layout (length-prefixed BLAKE3):
///
/// ```text
/// msg = Fr_le( BLAKE3(
///     "OLY:CHECKPOINT:QUORUM:V2"
///   | u32_be(len(chain_id_dec)) || chain_id_dec
///   | i64_be(epoch)
///   | u32_be(len(root_dec)) || root_dec
///   | u32_be(threshold)
///   | u32_be(N) || for each canonical signer: u32_be(len(x))||x||u32_be(len(y))||y
/// ) )
/// ```
///
/// `chain_id_dec`/`root_dec` are `fr_to_decimal(..)` canonical decimals, so
/// `"007"`/`"7"` and any value `>= r` collapse to one representation. `epoch` is
/// a fixed 8-byte big-endian `i64` (the checkpoint `tree_size`). `threshold` is a
/// `u32` (M-of-N with N ≤ 8 leaves ample headroom) so the 4-byte field can never
/// silently truncate.
pub fn checkpoint_quorum_message(
    chain_id: &Fr,
    epoch: i64,
    root: &Fr,
    threshold: u32,
    signers: &[QuorumSigner],
) -> Fr {
    use std::collections::BTreeSet;

    let chain_dec = fr_to_decimal(chain_id);
    let root_dec = fr_to_decimal(root);
    let canonical: BTreeSet<(String, String)> =
        signers.iter().filter_map(normalize_signer).collect();

    let mut h = blake3::Hasher::new();
    h.update(CHECKPOINT_QUORUM_PREFIX);
    h.update(&(chain_dec.len() as u32).to_be_bytes());
    h.update(chain_dec.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(&(root_dec.len() as u32).to_be_bytes());
    h.update(root_dec.as_bytes());
    h.update(&threshold.to_be_bytes());
    h.update(&(canonical.len() as u32).to_be_bytes());
    for (x, y) in &canonical {
        h.update(&(x.len() as u32).to_be_bytes());
        h.update(x.as_bytes());
        h.update(&(y.len() as u32).to_be_bytes());
        h.update(y.as_bytes());
    }
    let digest = *h.finalize().as_bytes();
    Fr::from_le_bytes_mod_order(&digest)
}

/// Verify an M-of-N quorum over a checkpoint `(chain_id, epoch, root)` against
/// the pinned `signers`.
///
/// A signature counts toward the quorum iff ALL hold (identical rules to
/// [`super::verify_quorum`]):
///   1. its signer is a member of the pinned `signers` set,
///   2. the BJJ-EdDSA signature verifies over [`checkpoint_quorum_message`]
///      (which enforces subgroup + malleability guards inside
///      [`baby_jubjub::verify_signature`]),
///   3. the signer has not already been counted (distinctness — keyed on the
///      normalized pubkey, so one key under two labels counts once).
///
/// Fails closed: any parse failure on a signature or signer drops that entry
/// rather than aborting. `satisfied` requires `valid_signatures >= threshold`
/// AND `threshold >= 1` (a zero threshold is never vacuously satisfied).
pub fn verify_checkpoint_quorum(
    chain_id: &Fr,
    epoch: i64,
    root: &Fr,
    signers: &[QuorumSigner],
    threshold: u32,
    sigs: &[CollectedSignature],
) -> QuorumStatus {
    // WIRING PREREQUISITE (audit L-5): this primitive counts valid, distinct,
    // in-set co-signatures and reports `satisfied` for `valid >= threshold >= 1`
    // — 1-of-1 included, which is intentional and pinned by the domain-separation
    // test in `mod.rs`. Any *acceptance* policy — a minimum M/N, and above all the
    // issuer anchor the SBT quorum enforces (an approval under a trusted
    // issuer key, which is what stops a DB-tier signer-set graft) — must be applied by the future Phase-2
    // producer that wires this to a real acceptance path. This verifier has no
    // authority anchor of its own, so it must not be exposed on an acceptance
    // path without one; the degenerate-bounds check belongs there too, not here,
    // because this counting primitive legitimately serves any `threshold >= 1`.
    //
    // The message binds (chain_id, epoch, root) + threshold + the pinned set, so
    // a post-hoc tamper to any of them makes every stored signature verify
    // against a different message and drop out in the shared loop.
    super::verify_generic_quorum(
        &super::QuorumMessage::checkpoint(chain_id, epoch, root, threshold, signers),
        signers,
        threshold as usize,
        sigs,
    )
}

/// Build a [`QuorumSigner`] (canonical decimal pubkey coords) from a 32-byte BJJ
/// private key — the inverse of what [`verify_checkpoint_quorum`] normalises,
/// exposed for producers and the golden-vector generator.
pub fn signer_from_private(priv_key: &[u8; 32]) -> Result<QuorumSigner, BabyJubJubError> {
    let pk = BabyJubJubPubKey::from_private(priv_key)?;
    Ok(QuorumSigner {
        x: fr_to_decimal(&pk.x),
        y: fr_to_decimal(&pk.y),
    })
}

/// Co-sign a checkpoint `(chain_id, epoch, root)` under the pinned
/// `(threshold, signers)` with a BJJ private key, returning the wire-shaped
/// [`CollectedSignature`].
///
/// This is the signing primitive a Phase-2 checkpoint co-sign producer calls
/// (the checkpoint analogue of `federation::cosign` for SBT quorums); it also
/// generates the golden vectors. The result verifies through
/// [`verify_checkpoint_quorum`] for the same checkpoint identity + parameters.
pub fn cosign_checkpoint(
    priv_key: &[u8; 32],
    chain_id: &Fr,
    epoch: i64,
    root: &Fr,
    threshold: u32,
    signers: &[QuorumSigner],
) -> Result<CollectedSignature, BabyJubJubError> {
    let signer = signer_from_private(priv_key)?;
    let msg = checkpoint_quorum_message(chain_id, epoch, root, threshold, signers);
    let sig = baby_jubjub::sign(priv_key, msg)?;
    Ok(CollectedSignature {
        signer,
        r8x: fr_to_decimal(&sig.r8x),
        r8y: fr_to_decimal(&sig.r8y),
        s: fr_to_decimal(&sig.s),
    })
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
    use crate::zk::proof::parse_fr;

    fn signer_for(priv_key: &[u8; 32]) -> (QuorumSigner, [u8; 32]) {
        (signer_from_private(priv_key).expect("pubkey"), *priv_key)
    }

    fn cosign(
        priv_key: &[u8; 32],
        chain_id: &Fr,
        epoch: i64,
        root: &Fr,
        threshold: u32,
        signers: &[QuorumSigner],
    ) -> CollectedSignature {
        cosign_checkpoint(priv_key, chain_id, epoch, root, threshold, signers).expect("sign")
    }

    #[test]
    fn message_is_deterministic_and_binds_every_field() {
        let (s1, _) = signer_for(&[1u8; 32]);
        let (s2, _) = signer_for(&[2u8; 32]);
        let signers = vec![s1.clone(), s2.clone()];
        let cid = Fr::from(7u64);
        let epoch = 42i64;
        let root = Fr::from(123456u64);
        let m = |c: &Fr, e: i64, r: &Fr, t: u32, sg: &[QuorumSigner]| {
            checkpoint_quorum_message(c, e, r, t, sg)
        };

        assert_eq!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, epoch, &root, 2, &signers)
        );
        // chain_id is bound.
        assert_ne!(
            m(&cid, epoch, &root, 2, &signers),
            m(&Fr::from(8u64), epoch, &root, 2, &signers)
        );
        // epoch is bound.
        assert_ne!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, 43, &root, 2, &signers)
        );
        // root is bound.
        assert_ne!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, epoch, &Fr::from(123457u64), 2, &signers)
        );
        // threshold is bound.
        assert_ne!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, epoch, &root, 1, &signers)
        );
        // signer set is bound.
        assert_ne!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, epoch, &root, 2, &signers[..1])
        );
        // canonical ordering: signer order does NOT change the message.
        let reordered = vec![s2, s1];
        assert_eq!(
            m(&cid, epoch, &root, 2, &signers),
            m(&cid, epoch, &root, 2, &reordered)
        );
    }

    #[test]
    fn two_of_three_is_satisfied_by_two_valid_signatures() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let (s2, k2) = signer_for(&[2u8; 32]);
        let (s3, _k3) = signer_for(&[3u8; 32]);
        let signers = vec![s1.clone(), s2.clone(), s3.clone()];
        let (cid, epoch, root) = (Fr::from(7u64), 99i64, Fr::from(99u64));

        let sigs = vec![
            cosign(&k1, &cid, epoch, &root, 2, &signers),
            cosign(&k2, &cid, epoch, &root, 2, &signers),
        ];
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 2, &sigs);
        assert_eq!(status.total_signers, 3);
        assert_eq!(status.valid_signatures, 2);
        assert!(status.satisfied);
    }

    #[test]
    fn one_valid_signature_does_not_satisfy_two_of_three() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let (s2, _k2) = signer_for(&[2u8; 32]);
        let (s3, _k3) = signer_for(&[3u8; 32]);
        let signers = vec![s1.clone(), s2, s3];
        let (cid, epoch, root) = (Fr::from(7u64), 7i64, Fr::from(7u64));

        let sigs = vec![cosign(&k1, &cid, epoch, &root, 2, &signers)];
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 2, &sigs);
        assert_eq!(status.valid_signatures, 1);
        assert!(!status.satisfied);
    }

    #[test]
    fn signature_from_non_member_is_not_counted() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let (s2, _k2) = signer_for(&[2u8; 32]);
        let (_outsider, ko) = signer_for(&[99u8; 32]);
        let signers = vec![s1.clone(), s2];
        let (cid, epoch, root) = (Fr::from(7u64), 5i64, Fr::from(5u64));

        // cosign_checkpoint derives the signer pubkey from the key, so this
        // carries the outsider's identity — not in the pinned set.
        let sigs = vec![
            cosign(&k1, &cid, epoch, &root, 2, &signers),
            cosign(&ko, &cid, epoch, &root, 2, &signers),
        ];
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 2, &sigs);
        assert_eq!(status.valid_signatures, 1, "outsider sig must be ignored");
        assert!(!status.satisfied);
    }

    #[test]
    fn duplicate_signer_counts_once() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let (s2, _k2) = signer_for(&[2u8; 32]);
        let signers = vec![s1.clone(), s2];
        let (cid, epoch, root) = (Fr::from(7u64), 11i64, Fr::from(11u64));

        let sigs = vec![
            cosign(&k1, &cid, epoch, &root, 2, &signers),
            cosign(&k1, &cid, epoch, &root, 2, &signers),
        ];
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 2, &sigs);
        assert_eq!(status.valid_signatures, 1);
        assert!(!status.satisfied);
    }

    #[test]
    fn signature_over_wrong_identity_is_rejected() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let signers = vec![s1.clone()];
        let (cid, epoch, root) = (Fr::from(1u64), 1i64, Fr::from(1u64));

        // Signed over a different chain_id / epoch / root than verified.
        let wrong_chain = vec![cosign(&k1, &Fr::from(2u64), epoch, &root, 1, &signers)];
        let wrong_epoch = vec![cosign(&k1, &cid, 2, &root, 1, &signers)];
        let wrong_root = vec![cosign(&k1, &cid, epoch, &Fr::from(2u64), 1, &signers)];
        for sigs in [wrong_chain, wrong_epoch, wrong_root] {
            let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 1, &sigs);
            assert_eq!(status.valid_signatures, 0);
            assert!(!status.satisfied);
        }
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let signers = vec![s1.clone()];
        let (cid, epoch, root) = (Fr::from(7u64), 3i64, Fr::from(3u64));
        let mut sig = cosign(&k1, &cid, epoch, &root, 1, &signers);
        sig.s = "12345".to_owned();
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 1, &[sig]);
        assert_eq!(status.valid_signatures, 0);
        assert!(!status.satisfied);
    }

    #[test]
    fn zero_threshold_is_never_vacuously_satisfied() {
        let (s1, k1) = signer_for(&[1u8; 32]);
        let signers = vec![s1.clone()];
        let (cid, epoch, root) = (Fr::from(7u64), 8i64, Fr::from(8u64));
        let sigs = vec![cosign(&k1, &cid, epoch, &root, 0, &signers)];
        let status = verify_checkpoint_quorum(&cid, epoch, &root, &signers, 0, &sigs);
        assert!(!status.satisfied);
    }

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

    #[test]
    fn golden_vectors_match_committed_file() {
        // Pin the committed golden vector (consumed byte-for-byte by the JS
        // differential verifier, verifiers/javascript/test_checkpoint_quorum.js)
        // against this implementation. Regenerate after an intentional change:
        //   cargo run -p olympus-desktop --example gen_checkpoint_quorum_vectors
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../verifiers/test_vectors/checkpoint_quorum_vectors.json"
        );
        let raw = std::fs::read_to_string(path).expect("read golden vector");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse golden vector");
        assert_eq!(doc["domain"], "OLY:CHECKPOINT:QUORUM:V2");
        let cases = doc["cases"].as_array().expect("cases array");
        assert!(!cases.is_empty(), "vector must have cases");

        for c in cases {
            let name = c["name"].as_str().unwrap_or("<unnamed>");
            let chain_id = parse_fr(c["chain_id"].as_str().expect("chain_id")).expect("chain_id");
            let epoch = c["epoch"].as_i64().expect("epoch");
            let root = parse_fr(c["root"].as_str().expect("root")).expect("root parses");
            let threshold = u32::try_from(c["threshold"].as_u64().expect("threshold"))
                .expect("threshold fits u32");
            let signers: Vec<QuorumSigner> =
                serde_json::from_value(c["signers"].clone()).expect("signers");
            let cosigs: Vec<CollectedSignature> =
                serde_json::from_value(c["cosignatures"].clone()).expect("cosignatures");

            let status =
                verify_checkpoint_quorum(&chain_id, epoch, &root, &signers, threshold, &cosigs);
            let message = fr_to_decimal(&checkpoint_quorum_message(
                &chain_id, epoch, &root, threshold, &signers,
            ));

            assert_eq!(
                message,
                c["expected"]["message"].as_str().unwrap(),
                "{name}: message mismatch"
            );
            assert_eq!(
                status.satisfied,
                c["expected"]["satisfied"].as_bool().unwrap(),
                "{name}: satisfied mismatch"
            );
            assert_eq!(
                status.valid_signatures as u64,
                c["expected"]["valid_signatures"].as_u64().unwrap(),
                "{name}: valid_signatures mismatch"
            );
            assert_eq!(
                status.total_signers as u64,
                c["expected"]["total_signers"].as_u64().unwrap(),
                "{name}: total_signers mismatch"
            );
        }
    }
}
