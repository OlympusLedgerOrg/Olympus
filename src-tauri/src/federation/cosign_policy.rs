// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cosign responder policy (checkpoint-quorum package PR-3, Slice 5 L1).
//!
//! Both co-sign doors — checkpoint (`OLY:CHECKPOINT:QUORUM:V3`) and
//! credential (`OLY:SBT:QUORUM:V3`) — used to sign whatever roster and
//! threshold an authenticated requester presented, so a requester could
//! pad a roster with Sybil keys it controls or lower `M` below what the
//! responder operates at, and this node's approval would endorse
//! parameters it never agreed to. The responder now signs only a roster
//! it also trusts, at at least its own configured threshold:
//!
//!   * every roster member must be in the responder's locally trusted
//!     set (checkpoint: trusted peers' pinned checkpoint keys plus this
//!     node; credential: federation-authority pins plus this node) — an
//!     unknown member is refused by key ID, never silently dropped,
//!     because dropping it would change the message being signed;
//!   * `2 <= M <= R <= cap` and `M` not below the responder's
//!     configured minimum for the shard / credential quorum;
//!   * duplicate roster members are refused rather than deduplicated
//!     for the same reason: the approval binds the roster as presented.
//!
//! Signing is the expensive direction (SLH-DSA-SHA2-256s, ~0.6 s), so
//! both doors share one signing semaphore and a per-requester rate
//! budget, checked after the requester is authenticated and before any
//! signature is produced. Refusals carry explicit reason codes and are
//! logged with the roster hash; a refusal never yields a partial
//! signature. What co-signing endorses is then well-defined: this
//! statement, under this roster the responder also trusts, at at least
//! this threshold.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Concurrent co-sign signatures across both doors. Signing is
/// CPU-bound and slow; two in flight bounds the signing load a peer
/// set can impose without serialising honest collection rounds.
const MAX_CONCURRENT_COSIGN_SIGNATURES: usize = 2;
static COSIGN_SIGNING_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_COSIGN_SIGNATURES);
/// How long a co-sign request queues for a signing permit before it is
/// refused `503`, mirroring the Tor verify permits pattern (#2121).
const COSIGN_SIGNING_QUEUE_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-requester co-sign budget: signatures per minute, per door. An
/// honest collector asks once per checkpoint / credential; 20/min is
/// far above collection cadence and far below signing saturation.
const COSIGN_RATE_LIMIT_PER_MINUTE: usize = 20;
const COSIGN_RATE_WINDOW: Duration = Duration::from_secs(60);

/// A policy refusal: a stable reason code for the wire and a human
/// detail naming the offending member or bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CosignRefusal {
    pub code: &'static str,
    pub detail: String,
}

impl CosignRefusal {
    fn new(code: &'static str, detail: String) -> Self {
        Self { code, detail }
    }
}

/// Render a refusal as the wire error, logging it with the roster
/// hash. The `error` field keeps the existing shape; `reason` is the
/// stable code a collector can branch on.
pub(crate) fn refusal_response(
    status: axum::http::StatusCode,
    door: &str,
    roster: &[[u8; 64]],
    refusal: CosignRefusal,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    tracing::warn!(
        door,
        reason = refusal.code,
        roster_hash = %roster_hash(roster),
        "federation: co-sign refused: {}",
        refusal.detail
    );
    (
        status,
        axum::Json(serde_json::json!({
            "error": refusal.detail,
            "reason": refusal.code,
        })),
    )
}

/// Short hash of a roster for refusal logs: enough to correlate a
/// refusal with the request that caused it without logging every key.
pub(crate) fn roster_hash(roster: &[[u8; 64]]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:COSIGN:ROSTER:V1");
    for member in roster {
        hasher.update(member);
    }
    hex::encode(&hasher.finalize().as_bytes()[..8])
}

/// Check a presented roster and threshold against the responder's
/// trusted set and configured minimum. `name_member` renders a member
/// key as its key ID for the unknown-member refusal.
///
/// Check order is bounds, duplicates, unknown members, threshold
/// floor: shape refusals before trust refusals, so a malformed roster
/// is refused the same way whoever presents it.
pub(crate) fn check_cosign_roster_policy(
    roster: &[[u8; 64]],
    trusted: &BTreeSet<[u8; 64]>,
    threshold: u32,
    min_threshold: u32,
    max_roster: usize,
    name_member: impl Fn(&[u8; 64]) -> String,
) -> Result<(), CosignRefusal> {
    if roster.len() > max_roster {
        return Err(CosignRefusal::new(
            "roster_too_large",
            format!(
                "roster has {} members, over the maximum of {max_roster}",
                roster.len()
            ),
        ));
    }
    if threshold < 2 || threshold as usize > roster.len() {
        return Err(CosignRefusal::new(
            "threshold_out_of_range",
            format!(
                "threshold {threshold} is outside 2..={} for this roster",
                roster.len()
            ),
        ));
    }
    let mut seen: BTreeSet<&[u8; 64]> = BTreeSet::new();
    for member in roster {
        if !seen.insert(member) {
            return Err(CosignRefusal::new(
                "duplicate_roster_member",
                format!(
                    "roster member {} appears more than once",
                    name_member(member)
                ),
            ));
        }
        if !trusted.contains(member) {
            return Err(CosignRefusal::new(
                "unknown_roster_member",
                format!(
                    "roster member {} is not in this node's trusted set",
                    name_member(member)
                ),
            ));
        }
    }
    if threshold < min_threshold {
        return Err(CosignRefusal::new(
            "threshold_below_local_minimum",
            format!(
                "threshold {threshold} is below this node's configured minimum of {min_threshold}"
            ),
        ));
    }
    Ok(())
}

/// The responder's threshold floor: its configured minimum, but never
/// below the quorum floor of 2. A configured 1 means this node does
/// not collect its own quorum; it may still witness at `M >= 2`.
pub(crate) fn threshold_floor(configured: u32) -> u32 {
    configured.max(2)
}

type RateBuckets = Mutex<HashMap<String, VecDeque<Instant>>>;

fn rate_buckets() -> &'static RateBuckets {
    static BUCKETS: OnceLock<RateBuckets> = OnceLock::new();
    BUCKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Charge one co-sign signature against `requester`'s budget on
/// `door`. Called only after the requester is authenticated, so bucket
/// keys are trusted key IDs, never attacker-chosen strings.
pub(crate) fn check_cosign_rate(
    door: &str,
    requester_key_id_hex: &str,
) -> Result<(), CosignRefusal> {
    check_cosign_rate_at(
        rate_buckets(),
        door,
        requester_key_id_hex,
        Instant::now(),
        COSIGN_RATE_LIMIT_PER_MINUTE,
        COSIGN_RATE_WINDOW,
    )
}

fn check_cosign_rate_at(
    buckets: &RateBuckets,
    door: &str,
    requester_key_id_hex: &str,
    now: Instant,
    limit: usize,
    window: Duration,
) -> Result<(), CosignRefusal> {
    let mut buckets = buckets.lock().expect("cosign rate buckets poisoned");
    let bucket = buckets
        .entry(format!("{door}:{requester_key_id_hex}"))
        .or_default();
    while bucket
        .front()
        .is_some_and(|at| now.duration_since(*at) >= window)
    {
        bucket.pop_front();
    }
    if bucket.len() >= limit {
        return Err(CosignRefusal::new(
            "cosign_rate_limited",
            "co-sign rate budget for this requester is exhausted; retry shortly".to_owned(),
        ));
    }
    bucket.push_back(now);
    Ok(())
}

/// Acquire a signing permit, queueing up to the timeout. The permit is
/// held across the blocking sign so the bound is on signatures in
/// flight, not on requests admitted.
pub(crate) async fn acquire_cosign_signing_permit(
) -> Result<tokio::sync::SemaphorePermit<'static>, CosignRefusal> {
    acquire_permit(&COSIGN_SIGNING_PERMITS, COSIGN_SIGNING_QUEUE_TIMEOUT).await
}

async fn acquire_permit(
    permits: &'static tokio::sync::Semaphore,
    queue_timeout: Duration,
) -> Result<tokio::sync::SemaphorePermit<'static>, CosignRefusal> {
    tokio::time::timeout(queue_timeout, permits.acquire())
        .await
        .map_err(|_| {
            CosignRefusal::new(
                "cosign_signing_queue_full",
                "co-sign signing queue is full; retry shortly".to_owned(),
            )
        })?
        .map_err(|_| {
            CosignRefusal::new(
                "cosign_signing_unavailable",
                "co-sign signing is unavailable".to_owned(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted(members: &[u8]) -> BTreeSet<[u8; 64]> {
        members.iter().map(|seed| [*seed; 64]).collect()
    }

    fn roster(members: &[u8]) -> Vec<[u8; 64]> {
        members.iter().map(|seed| [*seed; 64]).collect()
    }

    fn name(member: &[u8; 64]) -> String {
        format!("key-{}", member[0])
    }

    #[test]
    fn trusted_roster_at_or_above_floor_passes() {
        assert_eq!(
            check_cosign_roster_policy(
                &roster(&[1, 2, 3]),
                &trusted(&[1, 2, 3, 4]),
                3,
                3,
                16,
                name
            ),
            Ok(())
        );
        // A responder configured at 1 (not collecting) still witnesses
        // at the quorum floor of 2.
        assert_eq!(threshold_floor(1), 2);
        assert_eq!(
            check_cosign_roster_policy(
                &roster(&[1, 2]),
                &trusted(&[1, 2]),
                2,
                threshold_floor(1),
                16,
                name
            ),
            Ok(())
        );
    }

    #[test]
    fn sybil_member_is_refused_by_name() {
        let refusal =
            check_cosign_roster_policy(&roster(&[1, 2, 9]), &trusted(&[1, 2, 3]), 2, 2, 16, name)
                .unwrap_err();
        assert_eq!(refusal.code, "unknown_roster_member");
        assert!(refusal.detail.contains("key-9"), "{}", refusal.detail);
    }

    #[test]
    fn lowered_threshold_is_refused() {
        // The responder operates this shard at M=3; a requester asking
        // it to endorse M=2 is refused even with a fully trusted roster.
        let refusal =
            check_cosign_roster_policy(&roster(&[1, 2, 3]), &trusted(&[1, 2, 3]), 2, 3, 16, name)
                .unwrap_err();
        assert_eq!(refusal.code, "threshold_below_local_minimum");
    }

    #[test]
    fn bounds_and_duplicates_are_refused_before_trust() {
        let big: Vec<u8> = (0..17).collect();
        assert_eq!(
            check_cosign_roster_policy(&roster(&big), &trusted(&big), 2, 2, 16, name)
                .unwrap_err()
                .code,
            "roster_too_large"
        );
        assert_eq!(
            check_cosign_roster_policy(&roster(&[1, 2]), &trusted(&[1, 2]), 1, 2, 16, name)
                .unwrap_err()
                .code,
            "threshold_out_of_range"
        );
        assert_eq!(
            check_cosign_roster_policy(&roster(&[1, 2]), &trusted(&[1, 2]), 3, 2, 16, name)
                .unwrap_err()
                .code,
            "threshold_out_of_range"
        );
        // Duplicate padding cannot inflate the roster, and is refused
        // even when the duplicated member is trusted.
        assert_eq!(
            check_cosign_roster_policy(&roster(&[1, 1, 2]), &trusted(&[1, 2]), 2, 2, 16, name)
                .unwrap_err()
                .code,
            "duplicate_roster_member"
        );
    }

    #[test]
    fn rate_budget_is_per_requester_and_windowed() {
        let buckets: RateBuckets = Mutex::new(HashMap::new());
        let start = Instant::now();
        for _ in 0..3 {
            assert!(check_cosign_rate_at(
                &buckets,
                "checkpoint",
                "aa",
                start,
                3,
                Duration::from_secs(60)
            )
            .is_ok());
        }
        let refusal = check_cosign_rate_at(
            &buckets,
            "checkpoint",
            "aa",
            start,
            3,
            Duration::from_secs(60),
        )
        .unwrap_err();
        assert_eq!(refusal.code, "cosign_rate_limited");
        // Another requester, and the other door, have their own budget.
        assert!(check_cosign_rate_at(
            &buckets,
            "checkpoint",
            "bb",
            start,
            3,
            Duration::from_secs(60)
        )
        .is_ok());
        assert!(check_cosign_rate_at(
            &buckets,
            "credential",
            "aa",
            start,
            3,
            Duration::from_secs(60)
        )
        .is_ok());
        // After the window the budget refills.
        assert!(check_cosign_rate_at(
            &buckets,
            "checkpoint",
            "aa",
            start + Duration::from_secs(61),
            3,
            Duration::from_secs(60)
        )
        .is_ok());
    }

    #[tokio::test]
    async fn signing_permit_queue_times_out_instead_of_piling_up() {
        static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let _held = acquire_permit(&PERMITS, Duration::from_secs(1))
            .await
            .expect("first permit");
        let refusal = acquire_permit(&PERMITS, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "cosign_signing_queue_full");
    }
}
