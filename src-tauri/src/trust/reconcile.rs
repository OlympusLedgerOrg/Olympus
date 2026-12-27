// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Startup reconciliation of the accepted trust chain (ADR-0041 §3/§4,
//! startup half of implementation-plan step 12; [`super::scheduler`] is the
//! mid-run half).
//!
//! On boot, before any trust-dependent service is exposed:
//!
//! 1. Reconstruct + fully re-verify the accepted chain from the immutable
//!    rows ([`super::store::load_accepted_chain`] — fails closed on gaps,
//!    equivocation, linkage breaks, decreasing signed `activation_at`, or
//!    authorization that no longer verifies).
//! 2. Walk the contiguous Accepted-but-not-Active successors **strictly in
//!    sequence order**, atomically activating each one whose signed
//!    `activation_at` has been reached and whose freshness/coverage checks
//!    still pass. The walk stops at the first not-yet-eligible successor
//!    (that is a normal state, not an error) or the first hard failure.
//! 3. Judge the resulting Active snapshot against the continuous §4
//!    freshness conditions. No fresh Active snapshot ⇒ a typed error the
//!    caller escalates (production: `exit(2)`; dev: `tracing::error!` +
//!    env-pinned credential trust, `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`,
//!    while checkpoints verify under no key).
//!
//! Step 2 is [`activate_due_successors`], which the mid-run activation
//! scheduler ([`super::scheduler`]) also runs, so a successor whose
//! `activation_at` arrives while the process is up is activated under the
//! same rules as at startup. The empty-chain case returns
//! [`TrustReconcileOutcome::NoAcceptedGenesis`] and changes nothing — the
//! env-pinned SLH-DSA trust list (`OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`)
//! stays authoritative until the genesis CLI
//! (later PR) can create accepted state at all.

use sqlx::PgPool;

use super::config::{snapshot_freshness_violation, TrustFreshnessConfig};
use super::resolver::SnapshotTrustResolver;
use super::store::{
    activate_transition, check_activation_due, load_accepted_chain, local_only_active_role,
    AcceptedChain, AcceptedLink, TrustTransitionError,
};

/// Outcome of a successful startup reconciliation.
#[derive(Debug)]
pub enum TrustReconcileOutcome {
    /// No accepted genesis exists. The snapshot machinery is inert; the
    /// caller keeps the env-pinned trust list completely unchanged.
    NoAcceptedGenesis,
    /// An accepted chain exists and reconciled to a fresh Active snapshot.
    ChainActive {
        /// Resolver over the Active snapshot.
        resolver: SnapshotTrustResolver,
        /// How many transitions this reconciliation activated.
        activated_now: usize,
        /// Accepted-but-not-yet-eligible successors left pending.
        pending_successors: usize,
    },
}

/// Resolve the startup trust state for a server binary: env-resolved
/// freshness config, wall-clock `now`, and outcome logging — everything
/// except the fatality decision, which stays with the caller (this crate's
/// library code never exits the process; both `main.rs`'s bring-up and the
/// headless `olympus-server` escalate an `Err` themselves, keeping the two
/// binaries' semantics identical by construction).
///
/// * `Ok(None)` — no accepted genesis; the env-pinned trust list continues
///   unchanged (logged at `info`).
/// * `Ok(Some(resolver))` — accepted chain reconciled to a fresh Active
///   snapshot (logged at `info` with sequence/digest), also published to
///   [`super::runtime`] for the verification sites.
/// * `Err(_)` — accepted state exists but no fresh Active snapshot could be
///   established; production callers must treat this as fatal (`exit(2)`).
///   Recorded in [`super::runtime`], so that checkpoint verification in a
///   development node that keeps running trusts nobody.
pub async fn startup_trust_resolver(
    pool: &PgPool,
    is_prod: bool,
) -> Result<Option<std::sync::Arc<SnapshotTrustResolver>>, TrustTransitionError> {
    let config = TrustFreshnessConfig::from_env();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let outcome = reconcile_at_startup(pool, &config, now, is_prod)
        .await
        .inspect_err(|_| super::runtime::mark_failed())?;
    match outcome {
        TrustReconcileOutcome::NoAcceptedGenesis => {
            tracing::info!(
                "trust: no accepted trust-list genesis exists; no trust-list \
                 snapshot is active (ADR-0041 genesis tooling has not been run)"
            );
            Ok(None)
        }
        TrustReconcileOutcome::ChainActive {
            resolver,
            activated_now,
            pending_successors,
        } => {
            tracing::info!(
                "trust: accepted trust chain reconciled — Active snapshot sequence {} \
                 (digest {}), {} transition(s) activated at startup, {} accepted \
                 successor(s) pending activation",
                resolver.snapshot_sequence(),
                hex::encode(resolver.snapshot_digest()),
                activated_now,
                pending_successors,
            );
            let resolver = std::sync::Arc::new(resolver);
            super::runtime::publish(std::sync::Arc::clone(&resolver)).await;
            Ok(Some(resolver))
        }
    }
}

/// Reconcile the accepted trust chain at startup. See the module docs.
///
/// `now` is the decision-time clock, injected for testability; callers pass
/// wall-clock seconds. Errors mean an accepted genesis EXISTS but no fresh
/// Active snapshot could be established — the caller decides fatality per
/// environment (the function itself never exits the process).
pub async fn reconcile_at_startup(
    pool: &PgPool,
    config: &TrustFreshnessConfig,
    now: i64,
    is_prod: bool,
) -> Result<TrustReconcileOutcome, TrustTransitionError> {
    let chain = load_accepted_chain(pool).await?;
    if chain.links.is_empty() {
        return Ok(TrustReconcileOutcome::NoAcceptedGenesis);
    }

    // Once accepted state exists, the freshness bounds become load-bearing:
    // running an unbounded trust list in production would disable the
    // rollback/staleness protection the chain is for (ADR-0041 §4).
    if is_prod {
        let errors = config.production_errors();
        if !errors.is_empty() {
            return Err(TrustTransitionError::MissingFreshnessConfig(errors));
        }
    }

    let activated_now = activate_due_successors(pool, config, now, is_prod).await?;

    let chain = load_accepted_chain(pool).await?;
    let pending_successors = chain.links.len() - chain.active_len();
    let active = judge_active(&chain, now, config, is_prod)?;
    Ok(TrustReconcileOutcome::ChainActive {
        resolver: SnapshotTrustResolver::new(
            active.snapshot.clone(),
            active.digest,
            config.clone(),
        ),
        activated_now,
        pending_successors,
    })
}

/// The chain's Active link, if a node may serve it at `now`.
fn judge_active<'chain>(
    chain: &'chain AcceptedChain,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> Result<&'chain AcceptedLink, TrustTransitionError> {
    let active = chain
        .active()
        .ok_or_else(|| TrustTransitionError::NoFreshActiveSnapshot {
            earliest_pending_activation: chain.links.first().map(|l| l.activation_at),
        })?;
    if let Some(violation) = snapshot_freshness_violation(&active.snapshot, now, config) {
        return Err(violation.into());
    }
    // ADR-0041 §2/§11: production refuses to serve an Active snapshot
    // governed by a local_only policy, independent of how it became
    // Active. `validate_transition`/`activate_transition` enforce
    // this at the moment of acceptance/activation, but neither runs
    // again for a link that was already Active before this boot (the
    // walk above only ever calls `activate_transition` on the first
    // non-activated link) — so a chain built under a laxer
    // environment (e.g. dev) and later booted as production must be
    // re-judged here, on the snapshot this boot is about to serve.
    if is_prod {
        if let Some(role) = local_only_active_role(&active.snapshot) {
            return Err(TrustTransitionError::LocalOnlyPolicyInProduction { role });
        }
    }
    Ok(active)
}

/// What [`reconcile_at_startup`] would do with a chain at one moment.
#[derive(Debug)]
pub(crate) struct StartupForecast {
    /// How many pending links it would activate: the contiguous due prefix.
    pub(crate) due: usize,
    /// Why the walk would stop at the next pending link, if one is left.
    pub(crate) stopped_by: Option<TrustTransitionError>,
    /// The sequence it would then serve, or why it would serve none.
    pub(crate) serves: Result<u64, TrustTransitionError>,
}

/// Predict startup reconciliation of a verified, non-empty `chain` without
/// writing anything. It walks the same links with the same two checks as the
/// real one, [`check_activation_due`] and [`judge_active`]. The production
/// requirement that both freshness limits are set is the caller's to report.
pub(crate) fn forecast_startup(
    chain: &AcceptedChain,
    now: i64,
    config: &TrustFreshnessConfig,
    is_prod: bool,
) -> StartupForecast {
    let mut after = chain.clone();
    let mut stopped_by = None;
    for link in after.links.iter_mut().skip(chain.active_len()) {
        if let Err(reason) = check_activation_due(link, now, config, is_prod) {
            stopped_by = Some(reason);
            break;
        }
        link.activated = true;
    }
    StartupForecast {
        due: after.active_len() - chain.active_len(),
        stopped_by,
        serves: judge_active(&after, now, config, is_prod).map(|l| l.sequence),
    }
}

/// Activate every Accepted successor that is due, strictly in sequence order,
/// one atomic activation per snapshot (ADR-0041 §3), and return how many were
/// activated. Each [`activate_transition`] re-loads and re-verifies the chain
/// under the advisory lock, so the walk is safe against concurrent writers.
///
/// The walk stops, without an error, at the first successor that is not
/// eligible yet or is disqualified by a fact about that successor alone (see
/// the comments below). An error means the chain itself no longer verifies.
/// Shared by startup reconciliation and the mid-run scheduler.
pub(crate) async fn activate_due_successors(
    pool: &PgPool,
    config: &TrustFreshnessConfig,
    now: i64,
    is_prod: bool,
) -> Result<usize, TrustTransitionError> {
    let mut activated_now = 0usize;
    loop {
        let chain = load_accepted_chain(pool).await?;
        let next_index = chain.active_len();
        let Some(link) = chain.links.get(next_index) else {
            break; // whole chain active
        };
        match activate_transition(pool, link.candidate_id, now, config, is_prod).await {
            Ok(()) => activated_now += 1,
            // Not yet eligible, or eligible but disqualified in a way that is
            // specific to THIS successor rather than to the chain itself:
            // stop walking, but do not fail the node. `trust_accepted_transitions`
            // is append-only with `UNIQUE(next_sequence)` (migration 0063), so
            // an already-accepted successor can never be re-slotted — treating
            // any of these as a hard error would permanently brick every future
            // boot on a predecessor that is otherwise fine, which is strictly
            // worse than just not advancing:
            //   - `ActivationTimeNotReached` / `SnapshotNotFresh` — the
            //     successor just hasn't come due, or has aged out; both can
            //     still resolve on a later boot as wall-clock advances.
            //   - `LocalOnlyPolicyInProduction` — the successor was accepted
            //     under a laxer environment (e.g. staged in dev) and is
            //     disqualified only now that this boot is production; it says
            //     nothing about the predecessor already Active.
            //   - `SnapshotInvalid` (`TrustListError::LifetimeTooLong`, the
            //     only variant reachable here — every other `validate()` check
            //     already passed at accept time and cannot un-pass against
            //     immutable stored bytes) — an operator tightened
            //     `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS` after this successor
            //     was accepted; again a fact about this row, not the chain.
            // Whether the resulting Active snapshot itself is acceptable is
            // the caller's judgement, independent of why the walk stopped.
            Err(TrustTransitionError::ActivationTimeNotReached { .. })
            | Err(TrustTransitionError::SnapshotNotFresh(_))
            | Err(TrustTransitionError::LocalOnlyPolicyInProduction { .. })
            | Err(TrustTransitionError::SnapshotInvalid(_)) => break,
            Err(other) => return Err(other),
        }
    }

    Ok(activated_now)
}
