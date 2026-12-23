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
//! whose reconciliation failed (production exits instead). Consumers then
//! keep the static pins and this node's own key.
//!
//! A lock rather than a `OnceLock`, because the activation scheduler
//! ([`super::scheduler`], step 12) replaces the snapshot mid-run when a
//! successor becomes Active.

use std::sync::{Arc, PoisonError, RwLock};

use super::SnapshotTrustResolver;

static ACTIVE: RwLock<Option<Arc<SnapshotTrustResolver>>> = RwLock::new(None);

/// Publish `resolver` as the Active snapshot for every verification site.
pub fn install(resolver: Arc<SnapshotTrustResolver>) {
    *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = Some(resolver);
}

/// The Active snapshot, or `None` when no accepted genesis was reconciled.
/// A stale snapshot is still returned: the resolver itself fails closed on
/// every decision once it is stale, so trust never falls back to the pins.
pub fn active() -> Option<Arc<SnapshotTrustResolver>> {
    ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}
