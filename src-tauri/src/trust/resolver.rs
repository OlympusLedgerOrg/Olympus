// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Snapshot-backed trust resolver (ADR-0041 §9) with the continuous
//! decision-time staleness gate (security invariant 18).
//!
//! The resolver wraps one Active snapshot. **Every** trust decision first
//! re-evaluates the snapshot's freshness against the wall clock — not the
//! caller's `at` — and fails closed (no issuers, `false`) once the snapshot
//! is expired *or* older than `OLYMPUS_TRUST_LIST_MAX_AGE_SECS`, even while
//! `expires_at` is still in the future. Staleness is therefore not a
//! property checked once at load or activation: a resolver held in
//! `AppState` for days goes dark on its own the moment the bound is crossed.
//!
//! `at` remains the caller's decision-time clock for *issuer-window*
//! evaluation (`valid_from <= at < valid_until`), per §9: a consumer may
//! pass a cryptographically signed artifact timestamp there, but never an
//! unsigned one.
//!
//! Artifacts that name their signer only by key ID (checkpoints, SBTs) are
//! resolved with [`SnapshotTrustResolver::issuer_for_key_id`] (ADR-0041
//! amendment 1, A1.4): the caller verifies with the matched entry's key and
//! never with a key the artifact carries.
//!
//! Credential and checkpoint verification resolve through this type once a
//! genesis is accepted ([`super::runtime`]; see the module docs on
//! [`super`]).

use std::sync::Arc;

use olympus_crypto::checkpoint_pq::checkpoint_pq_key_id;
use olympus_crypto::sbt_pq::sbt_pq_key_id;
use olympus_crypto::trust_list::{
    PqPubKey, TrustListSnapshotV2, TrustRole, TrustedIssuerEntry, TRUST_PQ_PUBLIC_KEY_LEN,
    TRUST_PQ_SUITE,
};

use super::config::{snapshot_freshness_violation, FreshnessViolation, TrustFreshnessConfig};

/// The artifact class whose key-ID domain names a signer (ADR-0041 A1.1).
/// A closed set, so a caller cannot ask the resolver to hash keys under an
/// arbitrary domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyIdClass {
    /// `BLAKE3("OLY:SBT:PQ:KEY:V1" || pk)`: credential issuers, revokers and
    /// quorum roster members.
    Credential,
    /// `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || pk)`: checkpoint signers.
    Checkpoint,
}

impl KeyIdClass {
    fn key_id(self, public_key: &[u8; TRUST_PQ_PUBLIC_KEY_LEN]) -> [u8; 32] {
        match self {
            Self::Credential => sbt_pq_key_id(public_key),
            Self::Checkpoint => checkpoint_pq_key_id(public_key),
        }
    }
}

/// Shared wall-clock source. Injectable so staleness transitions are
/// testable without real waiting; production uses the system clock.
type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// The trust resolver (ADR-0041 §9) over one Active format-2 snapshot,
/// answering in post-quantum keys. Its methods keep the names and semantics
/// of the removed format-1 `TrustResolver` trait. Cheap to clone (the
/// snapshot is behind an `Arc`), so it can live in `AppState`.
#[derive(Clone)]
pub struct SnapshotTrustResolver {
    snapshot: Arc<TrustListSnapshotV2>,
    digest: [u8; 32],
    config: TrustFreshnessConfig,
    clock: Clock,
}

impl std::fmt::Debug for SnapshotTrustResolver {
    // Manual because `clock` is an opaque closure; identity fields are what
    // a log or test failure needs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotTrustResolver")
            .field("sequence", &self.snapshot.sequence)
            .field("digest", &hex::encode(self.digest))
            .finish_non_exhaustive()
    }
}

impl SnapshotTrustResolver {
    /// Wrap an Active snapshot with the operator's freshness bounds and the
    /// system clock. `digest` is the snapshot's canonical digest as verified
    /// by the chain loader — taken as a parameter (rather than recomputed)
    /// so the resolver reports exactly the digest the accepted chain proved.
    pub fn new(
        snapshot: TrustListSnapshotV2,
        digest: [u8; 32],
        config: TrustFreshnessConfig,
    ) -> Self {
        Self::with_clock(snapshot, digest, config, Arc::new(system_clock))
    }

    /// Test constructor with an injected clock.
    pub fn with_clock(
        snapshot: TrustListSnapshotV2,
        digest: [u8; 32],
        config: TrustFreshnessConfig,
        clock: Clock,
    ) -> Self {
        Self {
            snapshot: Arc::new(snapshot),
            digest,
            config,
            clock,
        }
    }

    /// The continuous §4 freshness gate, evaluated at the wall clock now.
    fn fresh_now(&self) -> bool {
        snapshot_freshness_violation(&self.snapshot, (self.clock)(), &self.config).is_none()
    }
}

impl SnapshotTrustResolver {
    /// True iff `pubkey` is granted `role` by the snapshot, its validity
    /// window covers `at` (`valid_from <= at < valid_until`), `role` is in
    /// `active_roles`, and the snapshot is fresh at the wall clock now.
    pub fn issuer_is_active_for(&self, pubkey: &PqPubKey, role: TrustRole, at: i64) -> bool {
        if !self.fresh_now() {
            return false;
        }
        // Roles not in `active_roles` grant no runtime authority even when
        // entries carry them for staged migration (ADR-0041 §1).
        if !self.snapshot.active_roles.contains(&role) {
            return false;
        }
        self.snapshot.entries.iter().any(|entry| {
            entry.pubkey == *pubkey
                && entry.roles.contains(&role)
                && entry.valid_from <= at
                && at < entry.valid_until
        })
    }

    /// Every entry granting `role` whose window covers `at`. Empty when
    /// `role` is not active or the snapshot is stale (fail closed).
    pub fn active_issuers_for(
        &self,
        role: TrustRole,
        at: i64,
    ) -> Vec<&TrustedIssuerEntry<PqPubKey>> {
        if !self.fresh_now() || !self.snapshot.active_roles.contains(&role) {
            return Vec::new();
        }
        self.snapshot
            .entries
            .iter()
            .filter(|entry| {
                entry.roles.contains(&role) && entry.valid_from <= at && at < entry.valid_until
            })
            .collect()
    }

    /// The entry granting `role` at `at` whose key has `key_id` under
    /// `class` (ADR-0041 A1.4), or `None`. The same freshness, active-role
    /// and validity-window gates as [`Self::active_issuers_for`] apply. The
    /// key ID is recomputed from each entry's own key, so the returned
    /// entry's `pubkey` is the only key a consumer may verify with.
    pub fn issuer_for_key_id(
        &self,
        class: KeyIdClass,
        key_id: &[u8; 32],
        role: TrustRole,
        at: i64,
    ) -> Option<&TrustedIssuerEntry<PqPubKey>> {
        self.active_issuers_for(role, at).into_iter().find(|entry| {
            // Parsing already rejects other suites and lengths; checked again
            // here so a malformed entry can never match.
            let Ok(public_key) =
                <&[u8; TRUST_PQ_PUBLIC_KEY_LEN]>::try_from(entry.pubkey.public_key.as_slice())
            else {
                return false;
            };
            entry.pubkey.suite == TRUST_PQ_SUITE && class.key_id(public_key) == *key_id
        })
    }

    /// Every entry granting `role`, whatever its window: what a consumer
    /// publishes as the keys it can verify under (a key whose window has
    /// closed still verifies what it signed inside it). Empty when `role` is
    /// not active or the snapshot is stale (fail closed).
    pub fn issuers_granted(&self, role: TrustRole) -> Vec<&TrustedIssuerEntry<PqPubKey>> {
        if !self.fresh_now() || !self.snapshot.active_roles.contains(&role) {
            return Vec::new();
        }
        self.snapshot
            .entries
            .iter()
            .filter(|entry| entry.roles.contains(&role))
            .collect()
    }

    /// Every entry's key, whatever its roles, window or the snapshot's
    /// freshness. Grants nothing: a consumer that enumerates keys must still
    /// ask [`Self::issuer_is_active_for`] before trusting one.
    pub fn entry_keys(&self) -> impl Iterator<Item = &PqPubKey> {
        self.snapshot.entries.iter().map(|entry| &entry.pubkey)
    }

    /// The snapshot's protocol sequence.
    pub fn snapshot_sequence(&self) -> u64 {
        self.snapshot.sequence
    }

    /// The snapshot's canonical digest, as the chain loader verified it.
    pub fn snapshot_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Why the snapshot fails the §4 freshness bounds at `now`, or `None`
    /// while it is fresh. Every decision method applies the same check at the
    /// wall clock; this lets the activation scheduler report staleness.
    pub fn freshness_violation_at(&self, now: i64) -> Option<FreshnessViolation> {
        snapshot_freshness_violation(&self.snapshot, now, &self.config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::config::FreshnessLimit;
    use olympus_crypto::trust_list::{
        snapshot_digest_v2, RotationPolicy, RotationPolicyProfile, TRUST_PQ_PUBLIC_KEY_LEN,
        TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicI64, Ordering};

    fn key(seed: u8) -> PqPubKey {
        let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
        pk[0] = 0x5A;
        pk[63] = seed;
        PqPubKey::slh_dsa_sha2_256s(pk)
    }

    /// Snapshot with CredentialAuthority active (issuer `key(1)`, window
    /// [100_100, 180_000)) and RealmAuthority granted on the entry but NOT
    /// active.
    fn snapshot() -> TrustListSnapshotV2 {
        let role = TrustRole::CredentialAuthority;
        TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 3,
            issued_at: 100_000,
            expires_at: 200_000,
            activation_at: 100_500,
            previous_snapshot_digest: Some([7u8; 32]),
            active_roles: BTreeSet::from([role]),
            entries: vec![olympus_crypto::trust_list::TrustedIssuerEntry {
                pubkey: key(1),
                roles: BTreeSet::from([role, TrustRole::RealmAuthority]),
                valid_from: 100_100,
                valid_until: 180_000,
            }],
            rotation_policies: BTreeMap::from([(
                role,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: vec![key(10), key(11)],
                    threshold: 2,
                },
            )]),
            recovery_keys: BTreeMap::from([(role, key(200))]),
        }
    }

    fn resolver_at(now: &'static AtomicI64, max_age: Option<i64>) -> SnapshotTrustResolver {
        let snap = snapshot();
        let digest = snapshot_digest_v2(&snap);
        SnapshotTrustResolver::with_clock(
            snap,
            digest,
            TrustFreshnessConfig {
                max_age: match max_age {
                    Some(s) => FreshnessLimit::Limited(s),
                    None => FreshnessLimit::Unset,
                },
                max_lifetime: FreshnessLimit::Unset,
            },
            Arc::new(|| now.load(Ordering::SeqCst)),
        )
    }

    #[test]
    fn resolves_roles_and_windows_while_fresh() {
        static NOW: AtomicI64 = AtomicI64::new(101_000);
        let resolver = resolver_at(&NOW, Some(50_000));

        let role = TrustRole::CredentialAuthority;
        assert!(resolver.issuer_is_active_for(&key(1), role, 101_000));
        // Outside the issuer window.
        assert!(!resolver.issuer_is_active_for(&key(1), role, 100_099));
        assert!(!resolver.issuer_is_active_for(&key(1), role, 180_000));
        // Unknown key.
        assert!(!resolver.issuer_is_active_for(&key(9), role, 101_000));
        // Granted-but-inactive role gives nothing (ADR-0041 §1).
        assert!(!resolver.issuer_is_active_for(&key(1), TrustRole::RealmAuthority, 101_000));
        assert!(resolver
            .active_issuers_for(TrustRole::RealmAuthority, 101_000)
            .is_empty());

        assert_eq!(
            resolver
                .active_issuers_for(role, 101_000)
                .into_iter()
                .map(|e| e.pubkey.clone())
                .collect::<Vec<_>>(),
            vec![key(1)]
        );
        assert_eq!(resolver.snapshot_sequence(), 3);
        assert_eq!(resolver.snapshot_digest(), snapshot_digest_v2(&snapshot()));
    }

    #[test]
    fn continuous_max_age_fails_closed_mid_lifetime() {
        // Security invariant 18: the SAME resolver instance answers before
        // the max-age boundary and goes dark after it — with expires_at
        // (200_000) still far in the future — purely because the wall clock
        // advanced.
        static NOW: AtomicI64 = AtomicI64::new(101_000);
        let resolver = resolver_at(&NOW, Some(50_000));
        let role = TrustRole::CredentialAuthority;

        assert!(resolver.issuer_is_active_for(&key(1), role, 101_000));
        assert!(!resolver.active_issuers_for(role, 101_000).is_empty());

        // Cross the max-age boundary: issued_at 100_000 + max_age 50_000.
        NOW.store(150_001, Ordering::SeqCst);
        assert!(
            !resolver.issuer_is_active_for(&key(1), role, 101_000),
            "stale snapshot must fail closed even for a historical `at`"
        );
        assert!(resolver.active_issuers_for(role, 101_000).is_empty());

        // Identity getters are not trust decisions and stay readable for
        // diagnostics.
        assert_eq!(resolver.snapshot_sequence(), 3);

        // Step back before the boundary: fresh again (the gate is a pure
        // function of the clock, holding no latched state).
        NOW.store(150_000, Ordering::SeqCst);
        assert!(resolver.issuer_is_active_for(&key(1), role, 101_000));
    }

    fn raw(seed: u8) -> [u8; TRUST_PQ_PUBLIC_KEY_LEN] {
        key(seed).public_key.try_into().unwrap()
    }

    #[test]
    fn issuer_for_key_id_matches_only_its_class_role_and_window() {
        static NOW: AtomicI64 = AtomicI64::new(101_000);
        let resolver = resolver_at(&NOW, Some(50_000));
        let role = TrustRole::CredentialAuthority;
        let credential_id = sbt_pq_key_id(&raw(1));
        let checkpoint_id = checkpoint_pq_key_id(&raw(1));
        assert_ne!(credential_id, checkpoint_id);

        let found = resolver
            .issuer_for_key_id(KeyIdClass::Credential, &credential_id, role, 101_000)
            .expect("the credential key ID names key(1)");
        assert_eq!(found.pubkey, key(1));

        // The same key under the other class's domain is a different ID.
        assert!(resolver
            .issuer_for_key_id(KeyIdClass::Credential, &checkpoint_id, role, 101_000)
            .is_none());
        assert!(resolver
            .issuer_for_key_id(KeyIdClass::Checkpoint, &credential_id, role, 101_000)
            .is_none());
        // Unknown key, outside the window, and a granted-but-inactive role.
        assert!(resolver
            .issuer_for_key_id(
                KeyIdClass::Credential,
                &sbt_pq_key_id(&raw(9)),
                role,
                101_000
            )
            .is_none());
        assert!(resolver
            .issuer_for_key_id(KeyIdClass::Credential, &credential_id, role, 180_000)
            .is_none());
        assert!(resolver
            .issuer_for_key_id(
                KeyIdClass::Credential,
                &credential_id,
                TrustRole::RealmAuthority,
                101_000
            )
            .is_none());
        // A routine policy signer is not an issuer.
        assert!(resolver
            .issuer_for_key_id(
                KeyIdClass::Credential,
                &sbt_pq_key_id(&raw(10)),
                role,
                101_000
            )
            .is_none());

        // Stale snapshot: fails closed like every other decision.
        NOW.store(150_001, Ordering::SeqCst);
        assert!(resolver
            .issuer_for_key_id(KeyIdClass::Credential, &credential_id, role, 101_000)
            .is_none());
    }

    #[test]
    fn issuer_for_key_id_resolves_checkpoint_key_ids() {
        static NOW: AtomicI64 = AtomicI64::new(101_000);
        let role = TrustRole::CheckpointAuthority;
        let mut snap = snapshot();
        snap.active_roles.insert(role);
        snap.entries[0].roles.insert(role);
        snap.rotation_policies.insert(
            role,
            snap.rotation_policies[&TrustRole::CredentialAuthority].clone(),
        );
        snap.recovery_keys.insert(role, key(201));
        let digest = snapshot_digest_v2(&snap);
        let resolver = SnapshotTrustResolver::with_clock(
            snap,
            digest,
            TrustFreshnessConfig {
                max_age: FreshnessLimit::Unset,
                max_lifetime: FreshnessLimit::Unset,
            },
            Arc::new(|| NOW.load(Ordering::SeqCst)),
        );
        let found = resolver
            .issuer_for_key_id(
                KeyIdClass::Checkpoint,
                &checkpoint_pq_key_id(&raw(1)),
                role,
                101_000,
            )
            .expect("checkpoint key ID names key(1)");
        assert_eq!(found.pubkey, key(1));
    }

    #[test]
    fn expiry_fails_closed_even_without_a_configured_max_age() {
        static NOW: AtomicI64 = AtomicI64::new(199_999);
        let resolver = resolver_at(&NOW, None);
        let role = TrustRole::CredentialAuthority;
        assert!(resolver.issuer_is_active_for(&key(1), role, 101_000));
        NOW.store(200_000, Ordering::SeqCst);
        assert!(!resolver.issuer_is_active_for(&key(1), role, 101_000));
    }

    #[test]
    fn issuers_granted_lists_every_window_of_an_active_role_while_fresh() {
        static NOW: AtomicI64 = AtomicI64::new(150_000);
        let resolver = resolver_at(&NOW, None);
        let role = TrustRole::CredentialAuthority;
        // Outside the entry's window, but still listed: a closed window
        // still verifies what was signed inside it.
        assert!(resolver.active_issuers_for(role, 190_000).is_empty());
        let granted = resolver.issuers_granted(role);
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0].pubkey, key(1));
        // Granted on the entry but not active: nothing.
        assert!(resolver
            .issuers_granted(TrustRole::RealmAuthority)
            .is_empty());
        // Not granted on any entry: nothing.
        assert!(resolver
            .issuers_granted(TrustRole::CheckpointAuthority)
            .is_empty());
        // Stale: nothing.
        NOW.store(200_000, Ordering::SeqCst);
        assert!(resolver.issuers_granted(role).is_empty());
    }
}
