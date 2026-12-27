// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Mid-run activation scheduler for the accepted trust chain (ADR-0041 §3/§4,
//! the runtime half of implementation-plan step 12).
//!
//! Startup reconciliation ([`super::reconcile`]) activates every successor
//! that is due when the process starts. This task keeps doing that while the
//! process runs. Every [`POLL_SECS`] it:
//!
//! 1. activates the Accepted successors whose signed `activation_at` has
//!    been reached, strictly in sequence order, through the same
//!    [`activate_due_successors`] walk startup uses, so the two cannot apply
//!    different activation rules;
//! 2. re-reads and re-verifies the accepted chain, and if its Active snapshot
//!    is newer than the one this process serves, publishes it to every
//!    verification site through [`super::runtime::publish`].
//!
//! Step 2 also picks up a successor that something other than this task
//! activated in the same database.
//!
//! **Failure handling.** If the chain stops verifying mid-run (a gap,
//! equivocation, or authorization that no longer verifies), or a production
//! node finds a newer Active snapshot that another writer activated with an
//! active role under a `local_only` policy, the task logs at `error` and
//! keeps serving the snapshot it last verified; it never adopts the state
//! that failed. Startup makes the same failure fatal in production,
//! so the next restart fails closed. The served snapshot keeps its own
//! fail-closed guard: once it is stale under the §4 bounds the resolver
//! refuses every decision, and this task logs that once per stale snapshot.
//!
//! The task runs only when startup reconciliation produced an Active snapshot.
//! A node with no accepted genesis has nothing to activate, and genesis is
//! installed before the server starts (`olympus-trust init-genesis`).

use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;

use super::config::TrustFreshnessConfig;
use super::reconcile::activate_due_successors;
use super::resolver::SnapshotTrustResolver;
use super::store::{load_accepted_chain, local_only_active_role, TrustTransitionError};

/// How often the scheduler looks for a due successor. A successor becomes
/// Active at most this long after its signed `activation_at`.
pub const POLL_SECS: u64 = 60;

/// What one scheduler pass found.
#[derive(Debug)]
pub enum TickOutcome {
    /// The accepted chain's Active snapshot is the one already served.
    Unchanged,
    /// The Active snapshot advanced past the served one. The caller publishes
    /// `resolver`.
    Advanced {
        /// Resolver over the new Active snapshot.
        resolver: SnapshotTrustResolver,
        /// How many transitions this pass activated. Zero when another
        /// writer activated the successor.
        activated_now: usize,
    },
}

/// One scheduler pass at decision time `now`, given the snapshot this process
/// currently serves.
///
/// Errors mean the accepted chain no longer verifies, or, in production, that
/// its newer Active snapshot has an active role under a `local_only` policy;
/// either way the caller keeps the served snapshot. A result is [`TickOutcome::Advanced`] only when the
/// verified chain's Active sequence is greater than `served`'s, so the served
/// snapshot never moves backwards.
pub async fn tick(
    pool: &PgPool,
    config: &TrustFreshnessConfig,
    now: i64,
    is_prod: bool,
    served: Option<&SnapshotTrustResolver>,
) -> Result<TickOutcome, TrustTransitionError> {
    let activated_now = activate_due_successors(pool, config, now, is_prod).await?;
    let chain = load_accepted_chain(pool).await?;
    let Some(active) = chain.active() else {
        return Ok(TickOutcome::Unchanged);
    };
    let served_sequence = served.map(SnapshotTrustResolver::snapshot_sequence);
    if served_sequence.is_some_and(|sequence| active.snapshot.sequence <= sequence) {
        return Ok(TickOutcome::Unchanged);
    }
    // ADR-0041 §2: production refuses an Active snapshot whose active role is
    // governed by a local_only policy. `activate_transition` checks this when
    // this node activates, but a successor another writer activated under
    // non-production rules reaches this point unchecked, as it would at
    // startup, where reconciliation applies the same refusal.
    if is_prod {
        if let Some(role) = local_only_active_role(&active.snapshot) {
            return Err(TrustTransitionError::LocalOnlyPolicyInProduction { role });
        }
    }
    Ok(TickOutcome::Advanced {
        resolver: SnapshotTrustResolver::new(
            active.snapshot.clone(),
            active.digest,
            config.clone(),
        ),
        activated_now,
    })
}

/// Start the scheduler. The first pass runs [`POLL_SECS`] after the call,
/// because startup reconciliation has just activated everything due.
pub fn spawn(pool: PgPool, is_prod: bool) -> JoinHandle<()> {
    let config = TrustFreshnessConfig::from_env();
    tracing::info!("trust: activation scheduler starting (poll every {POLL_SECS}s)");
    tokio::spawn(async move {
        let period = Duration::from_secs(POLL_SECS);
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Digest of the served snapshot whose staleness was last logged.
        let mut stale_logged: Option<[u8; 32]> = None;
        loop {
            interval.tick().await;
            run_pass(&pool, &config, is_prod, &mut stale_logged).await;
        }
    })
}

async fn run_pass(
    pool: &PgPool,
    config: &TrustFreshnessConfig,
    is_prod: bool,
    stale_logged: &mut Option<[u8; 32]>,
) {
    let served = super::runtime::active();
    let now = unix_now();
    match tick(pool, config, now, is_prod, served.as_deref()).await {
        Ok(TickOutcome::Advanced {
            resolver,
            activated_now,
        }) => {
            tracing::info!(
                "trust: Active snapshot advanced from sequence {} to {} (digest {}); \
                 {} transition(s) activated by this pass",
                served
                    .as_deref()
                    .map_or_else(|| "none".to_owned(), |r| r.snapshot_sequence().to_string()),
                resolver.snapshot_sequence(),
                hex::encode(resolver.snapshot_digest()),
                activated_now,
            );
            super::runtime::publish(std::sync::Arc::new(resolver)).await;
        }
        Ok(TickOutcome::Unchanged) => {
            let Some(served) = served else { return };
            match served.freshness_violation_at(now) {
                Some(violation) if *stale_logged != Some(served.snapshot_digest()) => {
                    tracing::error!(
                        "trust: the Active snapshot (sequence {}) is no longer fresh \
                         ({violation}) and no successor is due; every trust decision \
                         fails closed until a fresh successor is accepted and activated",
                        served.snapshot_sequence(),
                    );
                    *stale_logged = Some(served.snapshot_digest());
                }
                _ => {}
            }
        }
        Err(reason) => {
            tracing::error!(
                "trust: activation scheduler pass failed ({reason}); keeping the Active \
                 snapshot this process last verified (sequence {}). A restart in \
                 production refuses to start on this chain",
                served
                    .as_deref()
                    .map_or_else(|| "none".to_owned(), |r| r.snapshot_sequence().to_string()),
            );
        }
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
