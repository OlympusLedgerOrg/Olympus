// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0041 runtime trust-list state machine: persistence, reconciliation,
//! and the snapshot-backed trust resolver. Every stored snapshot is format 2
//! (ADR-0041 amendment 1: SLH-DSA keys and approvals). A format-1 row makes
//! reconciliation fail with an error that names it, which stops a production
//! start.
//!
//! # Step coverage (mirrors `olympus_crypto::trust_list`'s scope note)
//!
//! This module implements, of ADR-0041's implementation plan:
//!
//! * **step 8** — persistent accepted state, successor-uniqueness
//!   constraints, and append-only transition tables (migration `0063`;
//!   [`store`]);
//! * **step 5** — the snapshot-backed [`resolver::SnapshotTrustResolver`]
//!   (ADR-0041 §9's resolver contract over format-2 keys), including the continuous
//!   decision-time max-age check (security invariant 18), and amendment 1's
//!   step A3 lookup `issuer_for_key_id` for artifacts that name a signer only
//!   by key ID;
//! * **step 11 (subset)** — startup freshness, rollback, coverage,
//!   policy-profile, and equivocation checks ([`store`]'s validation +
//!   [`reconcile`]);
//! * **step 12** — [`reconcile::reconcile_at_startup`] atomically promotes
//!   contiguous Accepted snapshots whose signed `activation_at` has been
//!   reached, and [`scheduler`] keeps doing so every
//!   [`scheduler::POLL_SECS`] while the process runs, publishing each new
//!   Active snapshot to [`runtime`].
//!
//! * **step 7 (genesis boundary)** — [`genesis::install_genesis`], run by
//!   `olympus-trust init-genesis` against the embedded database, and
//!   [`import::import_pins`], which turns the legacy static pins into
//!   genesis issuer entries.
//! * **step 14 (offline half)** — [`offline`] and the `olympus-trust`
//!   binary's `inspect`, `sign` and `verify`, which need no database.
//! * **step 14 (database half, in part)** — [`report`] and `olympus-trust`'s
//!   `status`, `stage`, `accept` and `reconstruct`, which also work while the
//!   node runs.
//!   There is no activate command: [`reconcile`] and [`scheduler`] activate a
//!   due successor, and only after its signed `activation_at`.
//!
//! * **step 6** — [`runtime`] holds the Active snapshot for verification
//!   sites; credential issuers, revokers and quorum rosters, and checkpoint
//!   keys, resolve through it once a genesis is accepted.
//!
//! **Not implemented here** (later PRs): the database-side recovery command
//! (steps 9, 14), the startup half of bootstrap-key removal
//! after genesis (step 10), purpose-typed
//! `ActiveSigners` + signer-activation records (step 13), and operational
//! docs/exercises (steps 15–17).
//!
//! # Behavior before and after genesis
//!
//! A database holds an accepted genesis only after an operator has run
//! `olympus-trust init-genesis` against it. Until then, startup
//! reconciliation is a deliberate no-op: it logs at `info` and changes
//! nothing. Once an accepted genesis exists, the snapshot chain is
//! authoritative for reconciliation and activation, and from then on a
//! reconciliation failure is fatal in production (`exit(2)`), like the
//! other production startup gates. Credential verification then trusts the
//! Active snapshot alone ([`runtime`]): `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`
//! no longer adds keys (it still lists `cosign_credential_types`, which is
//! local co-signing policy), and this node's own credential key counts only
//! if the snapshot lists it. Checkpoints likewise verify only under a
//! `checkpoint_authority` entry whose window covers the checkpoint's signed
//! timestamp: `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` and this node's own
//! checkpoint key add nothing. Before genesis, both verify against their
//! pins and this node's own keys, as before.

pub mod config;
pub mod genesis;
pub mod import;
pub mod offline;
pub mod reconcile;
pub mod report;
pub mod resolver;
pub mod runtime;
pub mod scheduler;
pub mod store;

pub use config::{FreshnessLimit, TrustFreshnessConfig};
pub use reconcile::{reconcile_at_startup, TrustReconcileOutcome};
pub use resolver::{KeyIdClass, SnapshotTrustResolver};
pub use store::{
    accept_candidate, activate_transition, check_pending_can_activate, check_successor,
    load_accepted_chain, load_accepted_files, load_candidate, open_candidates, stage_candidate,
    validate_transition_offline, AcceptedChain, AcceptedLink, OfflineValidation, OpenCandidate,
    StagedCandidate, TrustTransitionError,
};
