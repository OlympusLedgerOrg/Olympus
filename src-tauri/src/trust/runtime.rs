// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The process's Active trust-list snapshot, for verification sites
//! (ADR-0041 step 6).
//!
//! Startup reconciliation publishes the resolver here once an accepted
//! genesis reconciles to a fresh Active snapshot
//! ([`super::reconcile::startup_trust_resolver`]). From then on the snapshot
//! is the only source of trust for the consumers that read it (ADR-0041 §8):
//! the static `OLYMPUS_*_PQ_TRUSTED_KEYS` pins no longer add keys, and this
//! node's own key counts only if the snapshot lists it.
//!
//! [`active`] returns `None` when no accepted genesis was reconciled: a node
//! that has never run `olympus-trust init-genesis`, or a development node
//! whose reconciliation failed (production exits instead). Credential
//! verification then keeps the static pins and this node's own key.
//! Checkpoint verification tells the two apart ([`active_unless_failed`]):
//! after a failed reconciliation it trusts nobody, as it does under a stale
//! snapshot, so a restart never brings the pins back.
//!
//! A lock rather than a `OnceLock`, because the activation scheduler
//! ([`super::scheduler`], step 12) replaces the snapshot mid-run when a
//! successor becomes Active.

use std::sync::{Arc, PoisonError, RwLock};

use super::SnapshotTrustResolver;

#[derive(Clone)]
enum State {
    /// No accepted genesis was found (or startup has not looked yet).
    PreGenesis,
    Active(Arc<SnapshotTrustResolver>),
    /// Accepted trust state exists, or could not be read, and startup could
    /// not establish a fresh Active snapshot from it.
    Failed,
}

static STATE: RwLock<State> = RwLock::new(State::PreGenesis);

fn set(state: State) {
    *STATE.write().unwrap_or_else(PoisonError::into_inner) = state;
}

fn get() -> State {
    STATE.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Publish `resolver` as the Active snapshot for every verification site.
pub fn install(resolver: Arc<SnapshotTrustResolver>) {
    set(State::Active(resolver));
}

/// Record that startup reconciliation failed, for a node that keeps running
/// (development only).
pub(super) fn mark_failed() {
    set(State::Failed);
}

/// The Active snapshot, or `None` when no accepted genesis was reconciled.
/// A stale snapshot is still returned: the resolver itself fails closed on
/// every decision once it is stale, so trust never falls back to the pins.
pub fn active() -> Option<Arc<SnapshotTrustResolver>> {
    active_of(get()).unwrap_or_default()
}

/// [`active`], but an error when startup reconciliation failed, for a
/// consumer that must not read that state as "before genesis".
pub fn active_unless_failed() -> Result<Option<Arc<SnapshotTrustResolver>>, String> {
    active_of(get())
}

fn active_of(state: State) -> Result<Option<Arc<SnapshotTrustResolver>>, String> {
    match state {
        State::PreGenesis => Ok(None),
        State::Active(resolver) => Ok(Some(resolver)),
        State::Failed => Err(
            "this node's accepted trust list could not be reconciled to a fresh Active \
             snapshot at startup, so no checkpoint key is trusted"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed reconciliation is never read as "before genesis". The states
    /// are passed in: installing one would change trust for other tests.
    #[test]
    fn a_failed_reconciliation_is_not_pre_genesis() {
        assert!(active_of(State::PreGenesis).unwrap().is_none());
        let e = active_of(State::Failed).unwrap_err();
        assert!(e.contains("no checkpoint key is trusted"), "{e}");
    }
}
