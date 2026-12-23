// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0041 role-separated trust-list types + canonical encoders.
//!
//! Scope: the protocol data model, its machine-checkable invariants and the
//! normative deterministic encoders. The serde JSON *storage* shape for
//! snapshots and signed transition files is the sibling `trust_wire_v2`
//! module (feature `trust-list-wire`), and SLH-DSA approval signatures are
//! `trust_approval`. The desktop runtime consumes [`TrustRole`] for
//! role-scoped trusted-issuer resolution (`src-tauri`'s
//! `api::credentials::pq`) and persists, reconciles and resolves accepted
//! transition chains (`src-tauri`'s `trust` module, ADR §3/§4/§6/§9).
//!
//! ## Why the encoders live here
//!
//! ADR-0041 §1: "It uses one normative deterministic encoder with published
//! test vectors. Default Serde JSON output is not itself a protocol
//! encoding." Canonical encoding is a security-critical protocol surface —
//! every conforming implementation must compute identical digests (security
//! invariant 15) — so it belongs in `olympus-crypto` alongside the other
//! domain-separated message constructors, not in a consumer crate. This
//! module deliberately pulls **no new dependencies**: encoding is BLAKE3 over
//! length-prefixed bytes, and public keys are carried as bytes rather than a
//! signature type, so offline verifiers can reproduce a digest without an
//! SLH-DSA stack.
//!
//! ## Format
//!
//! Snapshots are format 2 (ADR-0041 amendment 1): SLH-DSA-SHA2-256s keys
//! ([`PqPubKey`]) under the `OLY:TRUST:*:V2` domains. Format 1, which carried
//! Baby Jubjub keys under the `…:V1` domains, has been removed (A1.7); the
//! desktop refuses a stored format-1 snapshot by its `format_version`. The
//! public functions keep their `_v2` names so that a reader never mistakes
//! one for the removed format-1 function of the same stem.
//!
//! ## Encoding rules
//!
//! Every field is wrapped in [`length_prefixed`] (ADR-0005 `lp`), including
//! fixed-width integers. Uniform framing means a later field addition cannot
//! retroactively make two different snapshots encode identically, and it
//! matches the framing the ADR spells out for the rotation and recovery
//! messages. Composite values (role sets, issuer lists, policies) are encoded
//! into a buffer that is itself `lp`-wrapped by its parent, so nesting is
//! unambiguous at every level.
//!
//! Optional values encode as `lp(<empty>)` when absent. This is unambiguous
//! because every present encoding is non-empty (a digest is 32 bytes; a
//! policy always carries at least its profile tag).

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::length_prefixed;

/// Derive the frozen `wire_tag` / `from_wire_tag` pair for a fieldless enum.
///
/// Listing each variant exactly once removes the drift surface where a new
/// variant gets a `wire_tag` arm but is silently unparseable (or vice versa).
/// `from_wire_tag` is fail-closed: an unknown tag is `None`, never a default.
macro_rules! wire_tagged {
    ($ty:ty, $( $variant:path => $tag:literal ),+ $(,)?) => {
        impl $ty {
            /// Stable wire tag (persisted; frozen).
            pub fn wire_tag(self) -> &'static str {
                match self { $( $variant => $tag, )+ }
            }
            /// Parse a persisted tag. Fail-closed on an unknown value.
            pub fn from_wire_tag(tag: &str) -> Option<Self> {
                match tag { $( $tag => Some($variant), )+ _ => None }
            }
        }
    };
}

/// Domain prefix for the V2 (post-quantum key) snapshot digest (ADR-0041
/// amendment 1, A1.2).
pub const TRUST_SNAPSHOT_V2_PREFIX: &[u8] = b"OLY:TRUST:SNAPSHOT:V2";
/// Domain prefix for a V2 routine rotation approval (amendment 1, A1.3). It is
/// also the FIPS 205 signing context of the approval.
pub const TRUST_ROTATE_V2_PREFIX: &[u8] = b"OLY:TRUST:ROTATE:V2";
/// Domain prefix for a V2 recovery approval (amendment 1, A1.3); also its
/// FIPS 205 signing context.
pub const TRUST_RECOVER_V2_PREFIX: &[u8] = b"OLY:TRUST:RECOVER:V2";
/// Domain prefix for a V2 genesis approval (amendment 1, A1.3); also its
/// FIPS 205 signing context.
pub const TRUST_GENESIS_V2_PREFIX: &[u8] = b"OLY:TRUST:GENESIS:V2";

/// The V2 (post-quantum key) snapshot format version (amendment 1, A1.2).
pub const TRUST_SNAPSHOT_FORMAT_VERSION_V2: u16 = 2;

/// Wire name of the only key suite a V2 trust list accepts (amendment 1).
pub const TRUST_PQ_SUITE: &str = "slh-dsa-sha2-256s";
/// Public-key length of [`TRUST_PQ_SUITE`], in bytes.
pub const TRUST_PQ_PUBLIC_KEY_LEN: usize = 64;
/// Length of one SLH-DSA-SHA2-256s approval signature (A1.6).
pub const TRUST_PQ_SIGNATURE_LEN: usize = 29_792;

// ── Roles ─────────────────────────────────────────────────────────────────

/// A trust role (ADR-0041 §1). Authority for one role never implies authority
/// for another (security invariant 1).
///
/// Discriminants are **explicit and frozen**: `Ord` derives from them and the
/// canonical encoding orders role sets by `Ord`, so reordering the variants
/// must not be able to silently change a digest. New roles append new codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TrustRole {
    CredentialAuthority = 1,
    RevocationAuthority = 2,
    CheckpointAuthority = 3,
    FederationAuthority = 4,
    CeremonyCoordinator = 5,
    /// Reserved for ADR-0042. Grants nothing until a consumer explicitly
    /// requests this role (ADR-0041 §1).
    RealmAuthority = 6,
}

impl TrustRole {
    /// Every defined protocol role, in canonical order.
    pub const ALL: [TrustRole; 6] = [
        TrustRole::CredentialAuthority,
        TrustRole::RevocationAuthority,
        TrustRole::CheckpointAuthority,
        TrustRole::FederationAuthority,
        TrustRole::CeremonyCoordinator,
        TrustRole::RealmAuthority,
    ];

    /// Stable wire tag. Frozen — it is covered by the snapshot digest.
    pub fn wire_tag(self) -> &'static str {
        match self {
            TrustRole::CredentialAuthority => "credential_authority",
            TrustRole::RevocationAuthority => "revocation_authority",
            TrustRole::CheckpointAuthority => "checkpoint_authority",
            TrustRole::FederationAuthority => "federation_authority",
            TrustRole::CeremonyCoordinator => "ceremony_coordinator",
            TrustRole::RealmAuthority => "realm_authority",
        }
    }

    /// Parse a wire tag. Fail-closed: an unknown tag is `None`, never a
    /// default role.
    pub fn from_wire_tag(tag: &str) -> Option<Self> {
        TrustRole::ALL.into_iter().find(|r| r.wire_tag() == tag)
    }
}

// ── Public keys ───────────────────────────────────────────────────────────

/// A post-quantum trust-list key (ADR-0041 amendment 1, A1.1).
///
/// The key is the identity: inside the trust list an issuer, policy signer
/// or recovery key is its [`enc_pq_key`] bytes. Fields are public so a parser
/// can build one from storage, which is why [`TrustListSnapshotV2::validate`]
/// re-checks the suite and length of every key rather than trusting a
/// constructor. An unknown suite is rejected, never mapped to a known one.
///
/// `Ord` is the byte order of [`enc_pq_key`], so entries and signers sort by
/// their canonical encodings as A1.2 requires, even before validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PqPubKey {
    /// Suite wire name; exactly [`TRUST_PQ_SUITE`].
    pub suite: String,
    /// Raw public key; exactly [`TRUST_PQ_PUBLIC_KEY_LEN`] bytes.
    pub public_key: Vec<u8>,
}

impl PqPubKey {
    /// A key under the only accepted suite, [`TRUST_PQ_SUITE`].
    pub fn slh_dsa_sha2_256s(public_key: [u8; TRUST_PQ_PUBLIC_KEY_LEN]) -> Self {
        Self {
            suite: TRUST_PQ_SUITE.to_owned(),
            public_key: public_key.to_vec(),
        }
    }

    /// The suite and length checks of A1.1. Inside a snapshot either failure
    /// surfaces as [`TrustListError::NonCanonicalPubKey`].
    pub fn check(&self) -> Result<(), PqKeyError> {
        if self.suite != TRUST_PQ_SUITE {
            return Err(PqKeyError::UnsupportedSuite);
        }
        if self.public_key.len() != TRUST_PQ_PUBLIC_KEY_LEN {
            return Err(PqKeyError::WrongLength {
                got: self.public_key.len(),
            });
        }
        Ok(())
    }
}

/// Why a [`PqPubKey`] fails the A1.1 checks.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqKeyError {
    #[error("unsupported key suite (only {TRUST_PQ_SUITE} is accepted)")]
    UnsupportedSuite,
    #[error("public key is {got} bytes (expected {TRUST_PQ_PUBLIC_KEY_LEN})")]
    WrongLength { got: usize },
}

impl Ord for PqPubKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        enc_pq_key(self).cmp(&enc_pq_key(other))
    }
}

impl PartialOrd for PqPubKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One signer's approval of a V2 trust transition (amendment 1, A1.3).
/// `signer` only says which policy key to try: a verifier counts it only if
/// that exact key is in the pinned policy. Signing and counting live in
/// `trust_approval`, behind the `slh-dsa` feature; the type is here so
/// storage can carry it without a signature stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustApprovalV2 {
    pub signer: PqPubKey,
    /// Raw SLH-DSA-SHA2-256s signature, 29,792 bytes.
    pub signature: Vec<u8>,
}

/// `enc_pq_key(k) = lp(suite) || lp(public_key)` (amendment 1, A1.1).
pub fn enc_pq_key(k: &PqPubKey) -> Vec<u8> {
    let mut out = enc_bytes(k.suite.as_bytes());
    out.extend_from_slice(&enc_bytes(&k.public_key));
    out
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::PqPubKey {}
}

/// A trust-list key type, which fixes the snapshot format it belongs to.
///
/// Sealed, and [`PqPubKey`] (format 2) is the only implementation since
/// format 1 was removed. The trait keeps a format's version, domains and key
/// framing together, so a later format gets its own domains by construction.
pub trait TrustKey: sealed::Sealed + Clone + Ord + Eq + std::hash::Hash + std::fmt::Debug {
    /// The `format_version` a snapshot over this key type must carry.
    const FORMAT_VERSION: u16;
    /// Snapshot digest domain.
    const SNAPSHOT_PREFIX: &'static [u8];
    /// Genesis approval domain.
    const GENESIS_PREFIX: &'static [u8];
    /// The key's canonical encoding, as framed inside the snapshot body.
    fn encode(&self) -> Vec<u8>;
    /// Reject a key whose encoding could break byte-wise identity.
    fn check(&self) -> Result<(), TrustListError>;
}

impl TrustKey for PqPubKey {
    const FORMAT_VERSION: u16 = TRUST_SNAPSHOT_FORMAT_VERSION_V2;
    const SNAPSHOT_PREFIX: &'static [u8] = TRUST_SNAPSHOT_V2_PREFIX;
    const GENESIS_PREFIX: &'static [u8] = TRUST_GENESIS_V2_PREFIX;
    fn encode(&self) -> Vec<u8> {
        enc_pq_key(self)
    }
    fn check(&self) -> Result<(), TrustListError> {
        PqPubKey::check(self).map_err(|_| TrustListError::NonCanonicalPubKey)
    }
}

// ── Policies ──────────────────────────────────────────────────────────────

/// Intended enforcement mode for a role's rotation policy (ADR-0041 §2).
///
/// The profile records intent; it "does not prove signer independence,
/// separate custody, or that two listed public keys are controlled by
/// different people or devices."
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RotationPolicyProfile {
    Production = 1,
    LocalOnly = 2,
}

impl RotationPolicyProfile {
    pub fn wire_tag(self) -> &'static str {
        match self {
            RotationPolicyProfile::Production => "production",
            RotationPolicyProfile::LocalOnly => "local_only",
        }
    }

    pub fn from_wire_tag(tag: &str) -> Option<Self> {
        match tag {
            "production" => Some(RotationPolicyProfile::Production),
            "local_only" => Some(RotationPolicyProfile::LocalOnly),
            _ => None,
        }
    }

    /// True when a node may only honour this profile in the separately named
    /// local-only deployment mode (ADR-0041 §2).
    pub fn requires_local_only_deployment(self) -> bool {
        matches!(self, RotationPolicyProfile::LocalOnly)
    }
}

/// An M-of-N approval policy for one role's routine rotations (ADR-0041 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationPolicy<K = PqPubKey> {
    pub profile: RotationPolicyProfile,
    pub signers: Vec<K>,
    pub threshold: u16,
}

/// Threshold approval policy for production genesis (ADR-0041 §8). Structurally
/// identical to [`RotationPolicy`] but a distinct type: it is supplied to
/// `init-genesis` and covered by a different domain-separated message, and
/// conflating the two would let a genesis approval be read as a rotation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisApprovalPolicy<K = PqPubKey> {
    pub profile: RotationPolicyProfile,
    pub signers: Vec<K>,
    pub threshold: u16,
}

fn validate_threshold_policy<K: TrustKey>(
    profile: RotationPolicyProfile,
    signers: &[K],
    threshold: u16,
) -> Result<(), TrustListError> {
    if signers.is_empty() {
        return Err(TrustListError::EmptySignerSet);
    }
    if !signers.windows(2).all(|w| w[0] < w[1]) {
        // Strict `<` rejects both unsorted and duplicate signers in one pass.
        return Err(TrustListError::SignersNotCanonicallyOrdered);
    }
    if threshold < 1 || usize::from(threshold) > signers.len() {
        return Err(TrustListError::ThresholdOutOfRange {
            threshold,
            signers: signers.len(),
        });
    }
    if profile == RotationPolicyProfile::Production && threshold < 2 {
        return Err(TrustListError::ProductionThresholdTooLow { threshold });
    }
    Ok(())
}

impl<K: TrustKey> RotationPolicy<K> {
    /// Machine-checkable policy validation (ADR-0041 §2).
    pub fn validate(&self) -> Result<(), TrustListError> {
        validate_threshold_policy(self.profile, &self.signers, self.threshold)
    }
}

impl<K: TrustKey> GenesisApprovalPolicy<K> {
    /// Same machine-checkable rules as a rotation policy (ADR-0041 §8).
    pub fn validate(&self) -> Result<(), TrustListError> {
        validate_threshold_policy(self.profile, &self.signers, self.threshold)
    }
}

// ── Issuers + snapshot ────────────────────────────────────────────────────

/// One trusted issuer with its explicit role grants and mandatory validity
/// window (ADR-0041 §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedIssuerEntry<K = PqPubKey> {
    pub pubkey: K,
    pub roles: BTreeSet<TrustRole>,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// A signed, versioned trust-list snapshot (ADR-0041 §1). The key type fixes
/// the format; [`TrustListSnapshotV2`] is the only one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustListSnapshot<K = PqPubKey> {
    pub format_version: u16,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub activation_at: i64,
    /// `None` only for genesis (`sequence == 1`).
    pub previous_snapshot_digest: Option<[u8; 32]>,
    pub active_roles: BTreeSet<TrustRole>,
    pub entries: Vec<TrustedIssuerEntry<K>>,
    pub rotation_policies: BTreeMap<TrustRole, RotationPolicy<K>>,
    pub recovery_keys: BTreeMap<TrustRole, K>,
}

/// A format-2 snapshot over post-quantum keys (ADR-0041 amendment 1, A1.2).
pub type TrustListSnapshotV2 = TrustListSnapshot<PqPubKey>;

/// A successor entry's window starts before the successor was issued, but
/// the predecessor did not already grant that key those active roles over
/// that stretch of history. Past coverage may only be carried forward or cut
/// back, never created (ADR-0041 Amendment 2). Its own type rather than a
/// [`TrustListError`] variant, so the existing enum stays as it was.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error(
    "issuer window reaches back before the snapshot's issuance, but the predecessor \
     did not already grant that key those active roles over that history"
)]
pub struct HistoryNotCarriedForward;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustListError {
    #[error("unsupported snapshot format_version {0} for this key type")]
    UnsupportedFormatVersion(u16),
    #[error("snapshot sequence must be >= 1")]
    ZeroSequence,
    #[error("genesis (sequence 1) must not name a previous snapshot digest")]
    GenesisHasPredecessor,
    #[error("non-genesis snapshot (sequence {0}) must name a previous snapshot digest")]
    MissingPredecessor(u64),
    #[error("snapshot timestamps must satisfy issued_at <= activation_at < expires_at")]
    TimestampsOutOfOrder,
    #[error("snapshot lifetime {lifetime}s exceeds the configured maximum {max}s")]
    LifetimeTooLong { lifetime: i64, max: i64 },
    #[error("issuer role set must be non-empty")]
    IssuerWithoutRoles,
    #[error(
        "issuer validity must satisfy valid_from < valid_until <= snapshot.expires_at, \
         and a genesis issuer must also start at or after snapshot.issued_at"
    )]
    IssuerWindowOutOfBounds,
    #[error("duplicate issuer public key with conflicting non-role metadata is ambiguous")]
    AmbiguousDuplicateIssuer,
    #[error("public key is not in canonical form: not a 64-byte slh-dsa-sha2-256s key")]
    NonCanonicalPubKey,
    #[error("active role {0} has no issuer whose validity window covers activation_at")]
    RoleNotCovered(&'static str),
    #[error("active role {0} has no rotation policy")]
    RoleMissingPolicy(&'static str),
    #[error("active role {0} has no recovery key")]
    RoleMissingRecoveryKey(&'static str),
    #[error("a role's recovery key must not be a member of that role's routine quorum")]
    RecoveryKeyInRoutineQuorum(&'static str),
    #[error("policy signer set must be non-empty")]
    EmptySignerSet,
    #[error("policy signers must be unique and canonically ordered")]
    SignersNotCanonicallyOrdered,
    #[error("threshold {threshold} out of range for {signers} signer(s)")]
    ThresholdOutOfRange { threshold: u16, signers: usize },
    #[error("production profile requires threshold >= 2 (got {threshold})")]
    ProductionThresholdTooLow { threshold: u16 },
}

impl<K: TrustKey> TrustListSnapshot<K> {
    /// Check that every window of `self` reaching back before
    /// `self.issued_at` was already granted by `prev`, its predecessor
    /// (ADR-0041 Amendment 2).
    ///
    /// For each entry whose `valid_from` is earlier than `self.issued_at`,
    /// the part of its window before that issuance, `[valid_from,
    /// min(valid_until, issued_at))`, must lie inside the predecessor's
    /// window for the same key. Its *effective* roles, those also in
    /// `self.active_roles`, must be among the roles the predecessor
    /// effectively granted that key, those also in `prev.active_roles`. A
    /// listed role that is not active grants nothing (ADR-0041 §1), so a
    /// staged role is not history: activating it later cannot reach back.
    /// Carrying a staged role forward while it stays inactive is fine.
    ///
    /// A successor can therefore keep or shorten history and drop keys, but
    /// never add a key, a role or a stretch of time to the past. By
    /// induction from genesis, which may not reach back at all, no snapshot
    /// grants a key for any time before some snapshot first granted it.
    pub fn check_history_carried_forward(
        &self,
        prev: &Self,
    ) -> Result<(), HistoryNotCarriedForward> {
        // A validated snapshot gives each key one window; duplicate rows
        // for a key only split its roles.
        let mut prior: BTreeMap<&K, (i64, i64, BTreeSet<TrustRole>)> = BTreeMap::new();
        for entry in &prev.entries {
            let slot = prior
                .entry(&entry.pubkey)
                .or_insert_with(|| (entry.valid_from, entry.valid_until, BTreeSet::new()));
            slot.2
                .extend(entry.roles.intersection(&prev.active_roles).copied());
        }
        for entry in &self.entries {
            if entry.valid_from >= self.issued_at {
                continue;
            }
            let past_end = entry.valid_until.min(self.issued_at);
            let carried = prior
                .get(&entry.pubkey)
                .is_some_and(|(from, until, granted)| {
                    *from <= entry.valid_from
                        && past_end <= *until
                        && entry
                            .roles
                            .intersection(&self.active_roles)
                            .all(|role| granted.contains(role))
                });
            if !carried {
                return Err(HistoryNotCarriedForward);
            }
        }
        Ok(())
    }

    /// Validate every machine-checkable snapshot invariant from ADR-0041 §1–2.
    ///
    /// `max_lifetime_secs` is the operator's
    /// `OLYMPUS_TRUST_LIST_MAX_LIFETIME_SECS`; `None` skips only that bound.
    /// Time-relative freshness (`now - issued_at <= MAX_AGE`) is deliberately
    /// **not** checked here — it is a continuous decision-time check
    /// (ADR-0041 §4, security invariant 18), not a property of the snapshot.
    pub fn validate(&self, max_lifetime_secs: Option<i64>) -> Result<(), TrustListError> {
        if self.format_version != K::FORMAT_VERSION {
            return Err(TrustListError::UnsupportedFormatVersion(
                self.format_version,
            ));
        }
        if self.sequence == 0 {
            return Err(TrustListError::ZeroSequence);
        }
        match (self.sequence, self.previous_snapshot_digest) {
            (1, Some(_)) => return Err(TrustListError::GenesisHasPredecessor),
            (s, None) if s > 1 => return Err(TrustListError::MissingPredecessor(s)),
            _ => {}
        }
        if !(self.issued_at <= self.activation_at && self.activation_at < self.expires_at) {
            return Err(TrustListError::TimestampsOutOfOrder);
        }
        if let Some(max) = max_lifetime_secs {
            let lifetime = self.expires_at.saturating_sub(self.issued_at);
            if lifetime > max {
                return Err(TrustListError::LifetimeTooLong { lifetime, max });
            }
        }

        // Key gate first: every later check in this function compares keys
        // BYTEWISE (duplicate merging, recovery-key membership), so a key of
        // the wrong suite or length would silently evade them.
        for entry in &self.entries {
            entry.pubkey.check()?;
        }
        for policy in self.rotation_policies.values() {
            for signer in &policy.signers {
                signer.check()?;
            }
        }
        for key in self.recovery_keys.values() {
            key.check()?;
        }

        for entry in &self.entries {
            if entry.roles.is_empty() {
                return Err(TrustListError::IssuerWithoutRoles);
            }
            // Only genesis is bound to start at its own issuance: a successor
            // may keep a key's past window so that artifacts it signed then
            // still verify (ADR-0041 Amendment 2). Whether that past window
            // was really granted before is a predecessor check:
            // `check_history_carried_forward`.
            let starts_ok = self.sequence > 1 || self.issued_at <= entry.valid_from;
            if !(starts_ok
                && entry.valid_from < entry.valid_until
                && entry.valid_until <= self.expires_at)
            {
                return Err(TrustListError::IssuerWindowOutOfBounds);
            }
        }

        // Duplicate public keys merge only when all non-role metadata is
        // identical; otherwise parsing fails as ambiguous (ADR-0041 §1).
        let mut by_key: BTreeMap<&K, (i64, i64)> = BTreeMap::new();
        for entry in &self.entries {
            let window = (entry.valid_from, entry.valid_until);
            match by_key.get(&entry.pubkey) {
                Some(seen) if *seen != window => {
                    return Err(TrustListError::AmbiguousDuplicateIssuer)
                }
                _ => {
                    by_key.insert(&entry.pubkey, window);
                }
            }
        }

        for role in &self.active_roles {
            let covered = self.entries.iter().any(|e| {
                e.roles.contains(role)
                    && e.valid_from <= self.activation_at
                    && self.activation_at < e.valid_until
            });
            if !covered {
                return Err(TrustListError::RoleNotCovered(role.wire_tag()));
            }
            let policy = self
                .rotation_policies
                .get(role)
                .ok_or(TrustListError::RoleMissingPolicy(role.wire_tag()))?;
            policy.validate()?;
            let recovery = self
                .recovery_keys
                .get(role)
                .ok_or(TrustListError::RoleMissingRecoveryKey(role.wire_tag()))?;
            // ADR-0041 §7: "Each role has one pinned offline recovery key that
            // is not a member of that role's routine quorum." Without this,
            // the routine quorum could invoke recovery (security invariant 12).
            //
            // Note this independence is deliberately scoped PER ROLE. Reusing
            // one recovery key across several roles is NOT rejected: ADR-0041
            // never requires global uniqueness, and cross-role isolation is
            // carried by security invariant 13 ("a role's recovery key cannot
            // modify another role's canonical effective projection"), which
            // `project_role` enforces structurally — a shared key still needs
            // a separate, separately-authorized recovery transition per role.
            // Operators who want custody separation should still use distinct
            // keys; that is policy, not a protocol invariant, so inventing a
            // stricter rule here than the ADR states would fail closed on
            // conforming snapshots.
            if policy.signers.contains(recovery) {
                return Err(TrustListError::RecoveryKeyInRoutineQuorum(role.wire_tag()));
            }
        }

        Ok(())
    }

    /// Issuers granting `role`, in canonical order, as the projection tuples
    /// ADR-0041 §7 defines: `(pubkey, valid_from, valid_until)` — deliberately
    /// **excluding** the issuer's full role set, so changing an unrelated
    /// role's grant on a shared entry does not perturb this role's projection.
    fn projected_issuers(&self, role: TrustRole) -> Vec<(K, i64, i64)> {
        let mut out: Vec<(K, i64, i64)> = self
            .entries
            .iter()
            .filter(|e| e.roles.contains(&role))
            .map(|e| (e.pubkey.clone(), e.valid_from, e.valid_until))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

// ── Canonical encoding ────────────────────────────────────────────────────

fn enc_u16(v: u16) -> Vec<u8> {
    length_prefixed(&v.to_be_bytes())
}
fn enc_u64(v: u64) -> Vec<u8> {
    length_prefixed(&v.to_be_bytes())
}
fn enc_i64(v: i64) -> Vec<u8> {
    length_prefixed(&v.to_be_bytes())
}
fn enc_bytes(v: &[u8]) -> Vec<u8> {
    length_prefixed(v)
}

/// Role order inside a canonical body: roles sort by their canonical
/// encoding `lp(wire_tag)` (A1.2), which puts the shorter `realm_authority`
/// first and orders the rest by tag. It is not the discriminant order of
/// [`TrustRole`].
fn ordered_roles(roles: impl IntoIterator<Item = TrustRole>) -> Vec<TrustRole> {
    let mut roles: Vec<TrustRole> = roles.into_iter().collect();
    roles.sort_by_cached_key(|role| enc_bytes(role.wire_tag().as_bytes()));
    roles
}

fn enc_roles(roles: &BTreeSet<TrustRole>) -> Vec<u8> {
    let mut out = enc_u64(roles.len() as u64);
    for role in ordered_roles(roles.iter().copied()) {
        out.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
    }
    out
}

fn enc_policy_fields<K: TrustKey>(
    profile: RotationPolicyProfile,
    signers: &[K],
    threshold: u16,
) -> Vec<u8> {
    let mut out = enc_bytes(profile.wire_tag().as_bytes());
    out.extend_from_slice(&enc_u64(signers.len() as u64));
    // Canonical (sorted) order, mirroring the issuer-entry treatment in
    // `canonical_snapshot_body`. `validate` separately REJECTS an unsorted
    // signer list, but these encoders are `pub` and do not call `validate`, so
    // normalising here is what makes the digest independent of an unsigned
    // property in every path — including a caller that digests before (or
    // without) validating. The count is emitted before dedup/sort so a
    // duplicate signer still changes the encoding rather than vanishing.
    let mut sorted: Vec<&K> = signers.iter().collect();
    sorted.sort_unstable();
    for signer in sorted {
        out.extend_from_slice(&enc_bytes(&signer.encode()));
    }
    out.extend_from_slice(&enc_u16(threshold));
    out
}

/// Canonical encoding of a [`GenesisApprovalPolicy`] (ADR-0041 §8's
/// `canonical_genesis_approval_policy`).
fn canonical_genesis_approval_policy_any<K: TrustKey>(
    policy: &GenesisApprovalPolicy<K>,
) -> Vec<u8> {
    enc_policy_fields(policy.profile, &policy.signers, policy.threshold)
}

fn enc_rotation_policy<K: TrustKey>(policy: &RotationPolicy<K>) -> Vec<u8> {
    enc_policy_fields(policy.profile, &policy.signers, policy.threshold)
}

fn enc_entry<K: TrustKey>(entry: &TrustedIssuerEntry<K>) -> Vec<u8> {
    let mut out = enc_bytes(&entry.pubkey.encode());
    out.extend_from_slice(&enc_bytes(&enc_roles(&entry.roles)));
    out.extend_from_slice(&enc_i64(entry.valid_from));
    out.extend_from_slice(&enc_i64(entry.valid_until));
    out
}

/// The normative `canonical_snapshot_body` (ADR-0041 §1).
///
/// Covers `activation_at`, `active_roles`, role-scoped policies, recovery
/// keys, and every issuer field. Issuer entries are emitted in canonical
/// (sorted) order rather than declaration order, so two snapshots that differ
/// only in entry ordering produce the same digest — ordering is not protocol
/// content, and requiring callers to pre-sort would make the digest depend on
/// an unsigned property.
fn canonical_snapshot_body_any<K: TrustKey>(snapshot: &TrustListSnapshot<K>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&enc_u16(snapshot.format_version));
    out.extend_from_slice(&enc_u64(snapshot.sequence));
    out.extend_from_slice(&enc_i64(snapshot.issued_at));
    out.extend_from_slice(&enc_i64(snapshot.expires_at));
    out.extend_from_slice(&enc_i64(snapshot.activation_at));
    out.extend_from_slice(&enc_bytes(
        snapshot
            .previous_snapshot_digest
            .as_ref()
            .map_or(&[][..], |d| &d[..]),
    ));
    out.extend_from_slice(&enc_bytes(&enc_roles(&snapshot.active_roles)));

    // Entries sort by their canonical encodings (A1.2).
    let mut encoded_entries: Vec<Vec<u8>> = snapshot.entries.iter().map(enc_entry).collect();
    encoded_entries.sort_unstable();
    let mut entries_buf = enc_u64(encoded_entries.len() as u64);
    for entry in &encoded_entries {
        entries_buf.extend_from_slice(&enc_bytes(entry));
    }
    out.extend_from_slice(&enc_bytes(&entries_buf));

    let mut policies_buf = enc_u64(snapshot.rotation_policies.len() as u64);
    for role in ordered_roles(snapshot.rotation_policies.keys().copied()) {
        policies_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
        policies_buf.extend_from_slice(&enc_bytes(&enc_rotation_policy(
            &snapshot.rotation_policies[&role],
        )));
    }
    out.extend_from_slice(&enc_bytes(&policies_buf));

    let mut recovery_buf = enc_u64(snapshot.recovery_keys.len() as u64);
    for role in ordered_roles(snapshot.recovery_keys.keys().copied()) {
        recovery_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
        recovery_buf.extend_from_slice(&enc_bytes(&snapshot.recovery_keys[&role].encode()));
    }
    out.extend_from_slice(&enc_bytes(&recovery_buf));

    out
}

/// The canonical snapshot digest (ADR-0041 §1, amendment 1 A1.2):
/// `BLAKE3("OLY:TRUST:SNAPSHOT:V2" || canonical_snapshot_body_v2)`.
fn snapshot_digest_any<K: TrustKey>(snapshot: &TrustListSnapshot<K>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(K::SNAPSHOT_PREFIX);
    hasher.update(&canonical_snapshot_body_any(snapshot));
    *hasher.finalize().as_bytes()
}

/// The canonical per-role projection `project(S, r)` (ADR-0041 §7).
///
/// Role-scoped recovery requires `project(previous, u) == project(recovery, u)`
/// for every unrelated role `u`. Implementations must compare these canonical
/// projections, **not** serialized whole-entry bytes.
fn project_role_any<K: TrustKey>(snapshot: &TrustListSnapshot<K>, role: TrustRole) -> Vec<u8> {
    let mut out = enc_bytes(&[u8::from(snapshot.active_roles.contains(&role))]);

    let issuers = snapshot.projected_issuers(role);
    let mut issuers_buf = enc_u64(issuers.len() as u64);
    for (pubkey, valid_from, valid_until) in &issuers {
        let mut tuple = enc_bytes(&pubkey.encode());
        tuple.extend_from_slice(&enc_i64(*valid_from));
        tuple.extend_from_slice(&enc_i64(*valid_until));
        issuers_buf.extend_from_slice(&enc_bytes(&tuple));
    }
    out.extend_from_slice(&enc_bytes(&issuers_buf));

    out.extend_from_slice(&enc_bytes(
        &snapshot
            .rotation_policies
            .get(&role)
            .map(enc_rotation_policy)
            .unwrap_or_default(),
    ));
    out.extend_from_slice(&enc_bytes(
        &snapshot
            .recovery_keys
            .get(&role)
            .map(TrustKey::encode)
            .unwrap_or_default(),
    ));
    out
}

/// The genesis approval message (ADR-0041 §8).
///
/// ```text
/// BLAKE3(
///   OLY:TRUST:GENESIS:V2 ||
///   lp(snapshot_digest) ||
///   lp(canonical_snapshot_body) ||
///   lp(canonical_genesis_approval_policy)
/// )
/// ```
///
/// Binding the full body *and* the approval policy is what makes an approval
/// non-replayable onto another payload, signer set, profile, or threshold.
fn genesis_approval_message_any<K: TrustKey>(
    snapshot: &TrustListSnapshot<K>,
    approval_policy: &GenesisApprovalPolicy<K>,
) -> [u8; 32] {
    // Reuse `snapshot_digest` rather than re-deriving it: a future change to
    // the snapshot digest construction must not need editing in two places on
    // a signing surface.
    let body = canonical_snapshot_body_any(snapshot);
    let digest = snapshot_digest_any(snapshot);
    let mut hasher = blake3::Hasher::new();
    hasher.update(K::GENESIS_PREFIX);
    hasher.update(&length_prefixed(&digest));
    hasher.update(&length_prefixed(&body));
    hasher.update(&length_prefixed(&canonical_genesis_approval_policy_any(
        approval_policy,
    )));
    *hasher.finalize().as_bytes()
}

/// Canonical encoding of a [`GenesisApprovalPolicy`] (ADR-0041 §8's
/// `canonical_genesis_approval_policy`, amendment 1 A1.3).
pub fn canonical_genesis_approval_policy_v2(policy: &GenesisApprovalPolicy<PqPubKey>) -> Vec<u8> {
    canonical_genesis_approval_policy_any(policy)
}

/// The normative `canonical_snapshot_body_v2` (ADR-0041 §1, amendment 1
/// A1.2), with every key framed as [`enc_pq_key`]. Issuer entries are
/// emitted in canonical (sorted) order, so entry ordering is not protocol
/// content.
pub fn canonical_snapshot_body_v2(snapshot: &TrustListSnapshotV2) -> Vec<u8> {
    canonical_snapshot_body_any(snapshot)
}

/// `BLAKE3("OLY:TRUST:SNAPSHOT:V2" || canonical_snapshot_body_v2)` (A1.2).
pub fn snapshot_digest_v2(snapshot: &TrustListSnapshotV2) -> [u8; 32] {
    snapshot_digest_any(snapshot)
}

/// The canonical per-role projection `project(S, r)` (ADR-0041 §7,
/// amendment 1 A1.2). Compare these projections, not whole-entry bytes.
pub fn project_role_v2(snapshot: &TrustListSnapshotV2, role: TrustRole) -> Vec<u8> {
    project_role_any(snapshot, role)
}

/// The format-2 genesis approval message: the §8 layout under
/// `OLY:TRUST:GENESIS:V2` (A1.3).
pub fn genesis_approval_message_v2(
    snapshot: &TrustListSnapshotV2,
    approval_policy: &GenesisApprovalPolicy<PqPubKey>,
) -> [u8; 32] {
    genesis_approval_message_any(snapshot, approval_policy)
}

/// The routine rotation approval message (ADR-0041 §5, amendment 1 A1.3).
///
/// ```text
/// BLAKE3(
///   OLY:TRUST:ROTATE:V2 ||
///   lp(previous_snapshot_digest) || lp(next_snapshot_digest) ||
///   lp(previous_sequence_be64) || lp(next_sequence_be64) ||
///   lp(activation_at_be64)
/// )
/// ```
///
/// Signatures bind the complete predecessor→successor transition (security
/// invariant 5), so an approval cannot be replayed onto a different successor
/// or a different activation time.
pub fn trust_rotation_message_v2(
    previous_snapshot_digest: &[u8; 32],
    next_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    activation_at: i64,
) -> [u8; 32] {
    rotation_message(
        TRUST_ROTATE_V2_PREFIX,
        previous_snapshot_digest,
        next_snapshot_digest,
        previous_sequence,
        next_sequence,
        activation_at,
    )
}

fn rotation_message(
    domain: &[u8],
    previous_snapshot_digest: &[u8; 32],
    next_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    activation_at: i64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&length_prefixed(previous_snapshot_digest));
    hasher.update(&length_prefixed(next_snapshot_digest));
    hasher.update(&enc_u64(previous_sequence));
    hasher.update(&enc_u64(next_sequence));
    hasher.update(&enc_i64(activation_at));
    *hasher.finalize().as_bytes()
}

/// Why a role's offline recovery key was used (ADR-0041 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RecoveryReason {
    QuorumCompromise = 1,
    QuorumUnavailable = 2,
    KeyLoss = 3,
    EmergencyRevocation = 4,
    OperatorDirectedTest = 5,
}

/// Reason codes are frozen — they are covered by the recovery message.
impl RecoveryReason {
    /// Every defined reason, for exhaustive iteration in tests/tooling.
    pub const ALL: [RecoveryReason; 5] = [
        RecoveryReason::QuorumCompromise,
        RecoveryReason::QuorumUnavailable,
        RecoveryReason::KeyLoss,
        RecoveryReason::EmergencyRevocation,
        RecoveryReason::OperatorDirectedTest,
    ];
}

wire_tagged!(RecoveryReason,
    RecoveryReason::QuorumCompromise => "quorum_compromise",
    RecoveryReason::QuorumUnavailable => "quorum_unavailable",
    RecoveryReason::KeyLoss => "key_loss",
    RecoveryReason::EmergencyRevocation => "emergency_revocation",
    RecoveryReason::OperatorDirectedTest => "operator_directed_test",
);

/// The offline role-scoped recovery approval message (ADR-0041 §5/§7,
/// amendment 1 A1.3).
///
/// ```text
/// BLAKE3(
///   OLY:TRUST:RECOVER:V2 ||
///   lp(role) || lp(previous_snapshot_digest) || lp(recovery_snapshot_digest) ||
///   lp(previous_sequence_be64) || lp(next_sequence_be64) ||
///   lp(reason_code) || lp(activation_at_be64)
/// )
/// ```
///
/// A separate domain from [`trust_rotation_message_v2`], so a routine-rotation
/// approval can never be replayed as a recovery (or vice versa) even over the
/// same transition.
pub fn trust_recovery_message_v2(
    role: TrustRole,
    previous_snapshot_digest: &[u8; 32],
    recovery_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    reason: RecoveryReason,
    activation_at: i64,
) -> [u8; 32] {
    recovery_message(
        TRUST_RECOVER_V2_PREFIX,
        role,
        previous_snapshot_digest,
        recovery_snapshot_digest,
        previous_sequence,
        next_sequence,
        reason,
        activation_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn recovery_message(
    domain: &[u8],
    role: TrustRole,
    previous_snapshot_digest: &[u8; 32],
    recovery_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    reason: RecoveryReason,
    activation_at: i64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&length_prefixed(role.wire_tag().as_bytes()));
    hasher.update(&length_prefixed(previous_snapshot_digest));
    hasher.update(&length_prefixed(recovery_snapshot_digest));
    hasher.update(&enc_u64(previous_sequence));
    hasher.update(&enc_u64(next_sequence));
    hasher.update(&length_prefixed(reason.wire_tag().as_bytes()));
    hasher.update(&enc_i64(activation_at));
    *hasher.finalize().as_bytes()
}

// ── Transition + signer lifecycle types ───────────────────────────────────

/// Lifecycle state of a trust transition (ADR-0041 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TrustTransitionState {
    /// Validated but advisory — does **not** reserve a sequence slot.
    Staged = 1,
    /// Durable monotonic commitment to the transition.
    Accepted = 2,
    /// Currently effective for trust decisions.
    Active = 3,
}

/// How a transition came about (ADR-0041 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TrustTransitionKind {
    Genesis = 1,
    Rotation = 2,
    Recovery = 3,
}

/// Append-only lifecycle events on an immutable candidate (ADR-0041 §6).
/// Candidates are never discarded, overwritten, or mutated; every outcome is
/// an appended event referencing the original candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TrustCandidateEventKind {
    Rejected = 1,
    Superseded = 2,
    Accepted = 3,
    Activated = 4,
}

wire_tagged!(TrustTransitionState,
    TrustTransitionState::Staged => "staged",
    TrustTransitionState::Accepted => "accepted",
    TrustTransitionState::Active => "active",
);
wire_tagged!(TrustTransitionKind,
    TrustTransitionKind::Genesis => "genesis",
    TrustTransitionKind::Rotation => "rotation",
    TrustTransitionKind::Recovery => "recovery",
);
wire_tagged!(TrustCandidateEventKind,
    TrustCandidateEventKind::Rejected => "rejected",
    TrustCandidateEventKind::Superseded => "superseded",
    TrustCandidateEventKind::Accepted => "accepted",
    TrustCandidateEventKind::Activated => "activated",
);

/// What a locally held private key is currently used for (ADR-0041 §10).
///
/// The trust list defines *who is authorized*; this defines *which authorized
/// private key this node uses*. Sequencing is independent per purpose — there
/// is no shared global signer-activation sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SigningPurpose {
    CredentialIssuance = 1,
    Revocation = 2,
    CheckpointSigning = 3,
    FederationCosigning = 4,
}

wire_tagged!(SigningPurpose,
    SigningPurpose::CredentialIssuance => "credential_issuance",
    SigningPurpose::Revocation => "revocation",
    SigningPurpose::CheckpointSigning => "checkpoint_signing",
    SigningPurpose::FederationCosigning => "federation_cosigning",
);

impl SigningPurpose {
    /// The trust role a key must hold to be activated for this purpose.
    pub fn required_trust_role(self) -> TrustRole {
        match self {
            SigningPurpose::CredentialIssuance => TrustRole::CredentialAuthority,
            SigningPurpose::Revocation => TrustRole::RevocationAuthority,
            SigningPurpose::CheckpointSigning => TrustRole::CheckpointAuthority,
            SigningPurpose::FederationCosigning => TrustRole::FederationAuthority,
        }
    }
}

/// One append-only local signer activation (ADR-0041 §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerActivationRecord {
    pub sequence: u64,
    pub purpose: SigningPurpose,
    pub previous_pubkey: Option<PqPubKey>,
    pub next_pubkey: PqPubKey,
    pub trust_snapshot_sequence: u64,
    pub trust_snapshot_digest: [u8; 32],
    pub activated_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic well-formed test key: the seed is the last byte, so
    /// keys sort by seed.
    fn key(seed: u8) -> PqPubKey {
        let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
        pk[0] = 0xA1;
        pk[TRUST_PQ_PUBLIC_KEY_LEN - 1] = seed;
        PqPubKey::slh_dsa_sha2_256s(pk)
    }

    fn roles(list: &[TrustRole]) -> BTreeSet<TrustRole> {
        list.iter().copied().collect()
    }

    /// A minimal valid single-role snapshot: production policy (2-of-2), a
    /// distinct recovery key, one covering issuer.
    fn snapshot() -> TrustListSnapshotV2 {
        let role = TrustRole::CredentialAuthority;
        TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at: 1_700_000_000,
            expires_at: 1_700_090_000,
            activation_at: 1_700_000_500,
            previous_snapshot_digest: None,
            active_roles: roles(&[role]),
            entries: vec![TrustedIssuerEntry {
                pubkey: key(1),
                roles: roles(&[role]),
                valid_from: 1_700_000_100,
                valid_until: 1_700_080_000,
            }],
            rotation_policies: BTreeMap::from([(
                role,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: {
                        let mut s = vec![key(10), key(11)];
                        s.sort_unstable();
                        s
                    },
                    threshold: 2,
                },
            )]),
            recovery_keys: BTreeMap::from([(role, key(200))]),
        }
    }

    // The wire format itself is pinned by `tests/trust_list_v2_vectors.rs`
    // against the shared vectors file. A change there is a protocol change:
    // it must move every conforming implementation together (security
    // invariant 15).

    #[test]
    fn role_and_reason_wire_tags_roundtrip() {
        for role in TrustRole::ALL {
            assert_eq!(TrustRole::from_wire_tag(role.wire_tag()), Some(role));
        }
        assert_eq!(TrustRole::from_wire_tag("not_a_role"), None);
        for reason in RecoveryReason::ALL {
            assert_eq!(
                RecoveryReason::from_wire_tag(reason.wire_tag()),
                Some(reason)
            );
        }
        for state in [
            TrustTransitionState::Staged,
            TrustTransitionState::Accepted,
            TrustTransitionState::Active,
        ] {
            assert_eq!(
                TrustTransitionState::from_wire_tag(state.wire_tag()),
                Some(state)
            );
        }
        assert_eq!(TrustTransitionState::from_wire_tag("bogus"), None);
        for kind in [
            TrustTransitionKind::Genesis,
            TrustTransitionKind::Rotation,
            TrustTransitionKind::Recovery,
        ] {
            assert_eq!(
                TrustTransitionKind::from_wire_tag(kind.wire_tag()),
                Some(kind)
            );
        }
        assert_eq!(TrustTransitionKind::from_wire_tag("bogus"), None);
        for event in [
            TrustCandidateEventKind::Rejected,
            TrustCandidateEventKind::Superseded,
            TrustCandidateEventKind::Accepted,
            TrustCandidateEventKind::Activated,
        ] {
            assert_eq!(
                TrustCandidateEventKind::from_wire_tag(event.wire_tag()),
                Some(event)
            );
        }
        assert_eq!(TrustCandidateEventKind::from_wire_tag("bogus"), None);
        assert_eq!(RecoveryReason::from_wire_tag("bogus"), None);
        assert_eq!(SigningPurpose::from_wire_tag("bogus"), None);
        for purpose in [
            SigningPurpose::CredentialIssuance,
            SigningPurpose::Revocation,
            SigningPurpose::CheckpointSigning,
            SigningPurpose::FederationCosigning,
        ] {
            assert_eq!(
                SigningPurpose::from_wire_tag(purpose.wire_tag()),
                Some(purpose)
            );
        }
        for profile in [
            RotationPolicyProfile::Production,
            RotationPolicyProfile::LocalOnly,
        ] {
            assert_eq!(
                RotationPolicyProfile::from_wire_tag(profile.wire_tag()),
                Some(profile)
            );
        }
        assert_eq!(RotationPolicyProfile::from_wire_tag("Production"), None);
        assert_eq!(RotationPolicyProfile::from_wire_tag("bogus"), None);
    }

    #[test]
    fn signing_purpose_maps_to_its_required_role() {
        assert_eq!(
            SigningPurpose::CredentialIssuance.required_trust_role(),
            TrustRole::CredentialAuthority
        );
        assert_eq!(
            SigningPurpose::Revocation.required_trust_role(),
            TrustRole::RevocationAuthority
        );
        assert_eq!(
            SigningPurpose::CheckpointSigning.required_trust_role(),
            TrustRole::CheckpointAuthority
        );
        assert_eq!(
            SigningPurpose::FederationCosigning.required_trust_role(),
            TrustRole::FederationAuthority
        );
    }

    // ── digest binds every field ──────────────────────────────────────────

    #[test]
    fn snapshot_digest_binds_every_envelope_field() {
        let base = snapshot_digest_v2(&snapshot());
        let mutate = |f: &dyn Fn(&mut TrustListSnapshotV2)| {
            let mut s = snapshot();
            f(&mut s);
            snapshot_digest_v2(&s)
        };
        assert_ne!(base, mutate(&|s| s.sequence = 2));
        assert_ne!(base, mutate(&|s| s.issued_at += 1));
        assert_ne!(base, mutate(&|s| s.expires_at += 1));
        assert_ne!(base, mutate(&|s| s.activation_at += 1));
        assert_ne!(
            base,
            mutate(&|s| s.previous_snapshot_digest = Some([7; 32]))
        );
        assert_ne!(
            base,
            mutate(&|s| {
                s.active_roles.insert(TrustRole::RealmAuthority);
            })
        );
        assert_ne!(base, mutate(&|s| s.entries[0].valid_until -= 1));
        assert_ne!(base, mutate(&|s| s.entries[0].pubkey = key(9)));
        assert_ne!(
            base,
            mutate(&|s| {
                s.entries[0].roles.insert(TrustRole::CeremonyCoordinator);
            })
        );
        assert_ne!(
            base,
            mutate(&|s| {
                s.rotation_policies
                    .get_mut(&TrustRole::CredentialAuthority)
                    .unwrap()
                    .threshold = 1;
            })
        );
        assert_ne!(
            base,
            mutate(&|s| {
                s.rotation_policies
                    .get_mut(&TrustRole::CredentialAuthority)
                    .unwrap()
                    .profile = RotationPolicyProfile::LocalOnly;
            })
        );
        assert_ne!(
            base,
            mutate(&|s| {
                s.recovery_keys
                    .insert(TrustRole::CredentialAuthority, key(9));
            })
        );
    }

    #[test]
    fn snapshot_digest_ignores_signer_declaration_order() {
        // Signer order is normalised by the encoder, exactly like issuer
        // entries — otherwise a permuted-but-identical signer set would digest
        // differently, and that digest is what a rotation approval binds.
        let role = TrustRole::CredentialAuthority;
        let a = snapshot();
        let mut b = a.clone();
        b.rotation_policies
            .get_mut(&role)
            .unwrap()
            .signers
            .reverse();
        assert_eq!(snapshot_digest_v2(&a), snapshot_digest_v2(&b));

        // Genesis approval policy is signed directly, so it needs the same
        // property.
        let policy = |signers: Vec<PqPubKey>| GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers,
            threshold: 2,
        };
        let mut ordered = vec![key(20), key(21)];
        ordered.sort_unstable();
        let mut reversed = ordered.clone();
        reversed.reverse();
        assert_eq!(
            canonical_genesis_approval_policy_v2(&policy(ordered)),
            canonical_genesis_approval_policy_v2(&policy(reversed))
        );
    }

    #[test]
    fn snapshot_digest_ignores_issuer_declaration_order() {
        // Entry ordering is not protocol content — the encoder sorts.
        let role = TrustRole::CredentialAuthority;
        let mut a = snapshot();
        a.entries.push(TrustedIssuerEntry {
            pubkey: key(2),
            roles: roles(&[role]),
            valid_from: 1_700_000_100,
            valid_until: 1_700_080_000,
        });
        let mut b = a.clone();
        b.entries.reverse();
        assert_eq!(snapshot_digest_v2(&a), snapshot_digest_v2(&b));
    }

    #[test]
    fn genesis_none_digest_differs_from_empty_like_predecessor() {
        // `None` must not collide with any present digest.
        let mut with_pred = snapshot();
        with_pred.previous_snapshot_digest = Some([0u8; 32]);
        assert_ne!(
            snapshot_digest_v2(&snapshot()),
            snapshot_digest_v2(&with_pred)
        );
    }

    // ── per-role projection (ADR-0041 §7) ─────────────────────────────────

    #[test]
    fn projection_is_stable_when_an_unrelated_role_changes_on_a_shared_entry() {
        // The load-bearing property: a shared entry gaining/losing an
        // unrelated role must NOT perturb this role's projection, or recovery
        // would falsely report an unrelated role as modified.
        let credential = TrustRole::CredentialAuthority;
        let before = snapshot();
        let mut after = snapshot();
        after.entries[0]
            .roles
            .insert(TrustRole::CheckpointAuthority);

        assert_eq!(
            project_role_v2(&before, credential),
            project_role_v2(&after, credential),
            "unrelated role grant must not change the credential projection"
        );
        // ...while the snapshot digest DOES change (it covers full role sets).
        assert_ne!(snapshot_digest_v2(&before), snapshot_digest_v2(&after));
    }

    #[test]
    fn projection_changes_when_the_role_itself_changes() {
        let role = TrustRole::CredentialAuthority;
        let base = project_role_v2(&snapshot(), role);

        let mut window = snapshot();
        window.entries[0].valid_until -= 1;
        assert_ne!(base, project_role_v2(&window, role));

        let mut policy = snapshot();
        policy.rotation_policies.get_mut(&role).unwrap().threshold = 1;
        assert_ne!(base, project_role_v2(&policy, role));

        let mut recovery = snapshot();
        recovery.recovery_keys.insert(role, key(201));
        assert_ne!(base, project_role_v2(&recovery, role));

        let mut deactivated = snapshot();
        deactivated.active_roles.remove(&role);
        assert_ne!(base, project_role_v2(&deactivated, role));

        let mut dropped = snapshot();
        dropped.entries[0].roles.remove(&role);
        assert_ne!(base, project_role_v2(&dropped, role));
    }

    #[test]
    fn projection_of_an_absent_role_is_stable_and_distinct() {
        let a = project_role_v2(&snapshot(), TrustRole::RealmAuthority);
        let b = project_role_v2(&snapshot(), TrustRole::FederationAuthority);
        assert_eq!(a, b, "two absent roles project identically (both empty)");
        assert_ne!(
            a,
            project_role_v2(&snapshot(), TrustRole::CredentialAuthority)
        );
    }

    // ── transition + genesis messages ─────────────────────────────────────

    #[test]
    fn recovery_message_is_domain_separated_from_rotation() {
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        let rotate = trust_rotation_message_v2(&prev, &next, 4, 5, 1_700_000_000);
        let recover = trust_recovery_message_v2(
            TrustRole::CredentialAuthority,
            &prev,
            &next,
            4,
            5,
            RecoveryReason::QuorumCompromise,
            1_700_000_000,
        );
        assert_ne!(
            rotate, recover,
            "a rotation approval must never verify as a recovery over the same transition"
        );
    }

    #[test]
    fn recovery_message_binds_role_and_reason() {
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        let msg = |role, reason| {
            trust_recovery_message_v2(role, &prev, &next, 4, 5, reason, 1_700_000_000)
        };
        let base = msg(
            TrustRole::CredentialAuthority,
            RecoveryReason::QuorumCompromise,
        );
        assert_ne!(
            base,
            msg(
                TrustRole::CheckpointAuthority,
                RecoveryReason::QuorumCompromise
            ),
            "a recovery approval for one role must not authorize another"
        );
        assert_ne!(
            base,
            msg(TrustRole::CredentialAuthority, RecoveryReason::KeyLoss)
        );
    }

    #[test]
    fn genesis_approval_binds_snapshot_body_and_approval_policy() {
        let policy = GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: {
                let mut s = vec![key(20), key(21)];
                s.sort_unstable();
                s
            },
            threshold: 2,
        };
        let base = genesis_approval_message_v2(&snapshot(), &policy);

        // A changed snapshot body invalidates the approval.
        let mut other_snapshot = snapshot();
        other_snapshot.activation_at += 1;
        assert_ne!(base, genesis_approval_message_v2(&other_snapshot, &policy));

        // ...as does a changed threshold, profile, or signer set.
        let mut lower = policy.clone();
        lower.threshold = 1;
        assert_ne!(base, genesis_approval_message_v2(&snapshot(), &lower));

        let mut profile = policy.clone();
        profile.profile = RotationPolicyProfile::LocalOnly;
        assert_ne!(base, genesis_approval_message_v2(&snapshot(), &profile));

        let mut signers = policy.clone();
        signers.signers = {
            let mut s = vec![key(20), key(99)];
            s.sort_unstable();
            s
        };
        assert_ne!(base, genesis_approval_message_v2(&snapshot(), &signers));
    }

    // ── snapshot validation (ADR-0041 §1–2) ───────────────────────────────

    #[test]
    fn valid_snapshot_passes() {
        assert_eq!(snapshot().validate(None), Ok(()));
        assert_eq!(snapshot().validate(Some(90_000)), Ok(()));
    }

    #[test]
    fn rejects_wrong_format_version() {
        let mut s = snapshot();
        s.format_version = 3;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::UnsupportedFormatVersion(3))
        );
    }

    #[test]
    fn genesis_predecessor_rules() {
        let mut s = snapshot();
        s.previous_snapshot_digest = Some([1; 32]);
        assert_eq!(s.validate(None), Err(TrustListError::GenesisHasPredecessor));

        let mut s = snapshot();
        s.sequence = 2;
        assert_eq!(s.validate(None), Err(TrustListError::MissingPredecessor(2)));

        let mut s = snapshot();
        s.sequence = 0;
        assert_eq!(s.validate(None), Err(TrustListError::ZeroSequence));

        // sequence 2 WITH a predecessor is fine.
        let mut s = snapshot();
        s.sequence = 2;
        s.previous_snapshot_digest = Some([1; 32]);
        assert_eq!(s.validate(None), Ok(()));
    }

    #[test]
    fn rejects_out_of_order_timestamps() {
        let mut s = snapshot();
        s.activation_at = s.expires_at;
        assert_eq!(s.validate(None), Err(TrustListError::TimestampsOutOfOrder));

        let mut s = snapshot();
        s.activation_at = s.issued_at - 1;
        assert_eq!(s.validate(None), Err(TrustListError::TimestampsOutOfOrder));
    }

    #[test]
    fn rejects_lifetime_over_the_configured_maximum() {
        let s = snapshot();
        let lifetime = s.expires_at - s.issued_at;
        assert!(matches!(
            s.validate(Some(lifetime - 1)),
            Err(TrustListError::LifetimeTooLong { .. })
        ));
        assert_eq!(s.validate(Some(lifetime)), Ok(()));
    }

    #[test]
    fn rejects_issuer_without_roles_or_outside_snapshot_bounds() {
        let mut s = snapshot();
        s.entries[0].roles.clear();
        assert_eq!(s.validate(None), Err(TrustListError::IssuerWithoutRoles));

        let mut s = snapshot();
        s.entries[0].valid_until = s.expires_at + 1;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::IssuerWindowOutOfBounds)
        );

        let mut s = snapshot();
        s.entries[0].valid_until = s.entries[0].valid_from;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::IssuerWindowOutOfBounds)
        );
    }

    /// A renewal of `snapshot()` issued after the genesis window opened,
    /// keeping the genesis entry's window as it was.
    fn renewal() -> TrustListSnapshotV2 {
        let genesis = snapshot();
        let mut next = snapshot();
        next.sequence = 2;
        next.previous_snapshot_digest = Some(snapshot_digest_v2(&genesis));
        next.issued_at = 1_700_050_000;
        next.activation_at = 1_700_050_000;
        next.expires_at = 1_700_140_000;
        next
    }

    #[test]
    fn only_genesis_must_start_at_its_own_issuance() {
        // Genesis may not reach back: there is no earlier history to carry.
        let mut genesis = snapshot();
        genesis.entries[0].valid_from = genesis.issued_at - 1;
        assert_eq!(
            genesis.validate(None),
            Err(TrustListError::IssuerWindowOutOfBounds)
        );

        // A successor may keep a window that opened before it was issued.
        let next = renewal();
        assert!(next.entries[0].valid_from < next.issued_at);
        assert_eq!(next.validate(None), Ok(()));
        assert_eq!(next.check_history_carried_forward(&snapshot()), Ok(()));

        // A retired key stays listed with a window closed before issuance.
        let mut retired = renewal();
        retired.entries[0].valid_until = retired.issued_at - 1;
        retired.entries.push(TrustedIssuerEntry {
            pubkey: key(2),
            roles: roles(&[TrustRole::CredentialAuthority]),
            valid_from: retired.issued_at,
            valid_until: retired.expires_at,
        });
        assert_eq!(retired.validate(None), Ok(()));
        assert_eq!(retired.check_history_carried_forward(&snapshot()), Ok(()));
    }

    #[test]
    fn a_successor_cannot_create_history() {
        let genesis = snapshot();
        let check = |next: &TrustListSnapshotV2| {
            assert_eq!(
                next.validate(None),
                Ok(()),
                "the snapshot alone is well formed"
            );
            next.check_history_carried_forward(&genesis)
        };

        // A key the predecessor never listed cannot appear in the past.
        let mut new_key = renewal();
        new_key.entries[0].pubkey = key(3);
        assert_eq!(check(&new_key), Err(HistoryNotCarriedForward));

        // Nor can a known key's past window open earlier...
        let mut earlier = renewal();
        earlier.entries[0].valid_from = genesis.entries[0].valid_from - 1;
        assert_eq!(check(&earlier), Err(HistoryNotCarriedForward));

        // ...or reopen after the predecessor closed it...
        let mut closed = genesis.clone();
        closed.entries[0].valid_until = 1_700_040_000;
        closed.entries.push(TrustedIssuerEntry {
            pubkey: key(2),
            roles: roles(&[TrustRole::CredentialAuthority]),
            valid_from: closed.issued_at,
            valid_until: closed.expires_at,
        });
        let mut reopened = renewal();
        reopened.entries.push(closed.entries[1].clone());
        reopened.entries[1].valid_until = reopened.expires_at;
        assert_eq!(reopened.validate(None), Ok(()));
        assert_eq!(
            reopened.check_history_carried_forward(&closed),
            Err(HistoryNotCarriedForward),
            "key(1) was closed at 1_700_040_000; the renewal extends its past to 1_700_050_000"
        );

        // ...or gain an active role it did not hold.
        let mut new_role = renewal();
        let other = TrustRole::RevocationAuthority;
        new_role.entries[0].roles.insert(other);
        new_role.active_roles.insert(other);
        let policy = new_role.rotation_policies[&TrustRole::CredentialAuthority].clone();
        new_role.rotation_policies.insert(other, policy);
        new_role.recovery_keys.insert(other, key(201));
        assert_eq!(check(&new_role), Err(HistoryNotCarriedForward));
        // Listing it without activating it grants nothing, so it is not history.
        let mut listed_only = renewal();
        listed_only.entries[0].roles.insert(other);
        assert_eq!(check(&listed_only), Ok(()));

        // A role the predecessor only staged (listed but not active)
        // granted nothing, so activating it cannot reach back...
        let mut staged = genesis.clone();
        staged.entries[0]
            .roles
            .insert(TrustRole::RevocationAuthority);
        staged.rotation_policies.insert(
            TrustRole::RevocationAuthority,
            staged.rotation_policies[&TrustRole::CredentialAuthority].clone(),
        );
        staged
            .recovery_keys
            .insert(TrustRole::RevocationAuthority, key(201));
        assert_eq!(staged.validate(None), Ok(()));
        let mut activated = renewal();
        activated.entries[0].roles = staged.entries[0].roles.clone();
        activated
            .active_roles
            .insert(TrustRole::RevocationAuthority);
        activated.rotation_policies = staged.rotation_policies.clone();
        activated.recovery_keys = staged.recovery_keys.clone();
        assert_eq!(activated.validate(None), Ok(()));
        assert_eq!(
            activated.check_history_carried_forward(&staged),
            Err(HistoryNotCarriedForward),
            "revocation_authority was only staged, so its past is not history"
        );
        // ...while carrying it forward still staged is fine.
        let mut still_staged = activated.clone();
        still_staged
            .active_roles
            .remove(&TrustRole::RevocationAuthority);
        assert_eq!(still_staged.validate(None), Ok(()));
        assert_eq!(still_staged.check_history_carried_forward(&staged), Ok(()));

        // A window that starts at the successor's issuance is not history,
        // so a brand-new key there is fine.
        let mut fresh = renewal();
        fresh.entries[0].pubkey = key(3);
        fresh.entries[0].valid_from = fresh.issued_at;
        assert_eq!(check(&fresh), Ok(()));
    }

    #[test]
    fn duplicate_key_merges_only_with_identical_metadata() {
        // Same key, same window, different roles → merges (allowed).
        let mut ok = snapshot();
        let mut twin = ok.entries[0].clone();
        twin.roles = roles(&[TrustRole::CeremonyCoordinator]);
        ok.entries.push(twin);
        assert_eq!(ok.validate(None), Ok(()));

        // Same key, DIFFERENT window → ambiguous.
        let mut bad = snapshot();
        let mut twin = bad.entries[0].clone();
        twin.valid_until -= 1;
        bad.entries.push(twin);
        assert_eq!(
            bad.validate(None),
            Err(TrustListError::AmbiguousDuplicateIssuer)
        );
    }

    #[test]
    fn rejects_active_role_without_coverage_policy_or_recovery_key() {
        // Active role whose only issuer's window misses activation_at.
        let mut s = snapshot();
        s.entries[0].valid_from = s.activation_at + 1;
        s.entries[0].valid_until = s.activation_at + 2;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::RoleNotCovered("credential_authority"))
        );

        let mut s = snapshot();
        s.rotation_policies.clear();
        assert_eq!(
            s.validate(None),
            Err(TrustListError::RoleMissingPolicy("credential_authority"))
        );

        let mut s = snapshot();
        s.recovery_keys.clear();
        assert_eq!(
            s.validate(None),
            Err(TrustListError::RoleMissingRecoveryKey(
                "credential_authority"
            ))
        );
    }

    #[test]
    fn role_coverage_window_is_half_open_at_activation_at() {
        // ADR-0041 §1 requires `valid_from <= activation_at < valid_until`.
        // Both bounds need pinning at the exact boundary, or a `<`/`<=` slip
        // would let an issuer whose authority ENDS at activation_at still be
        // treated as covering it.
        let mut expired_exactly_at_activation = snapshot();
        expired_exactly_at_activation.entries[0].valid_from =
            expired_exactly_at_activation.issued_at;
        expired_exactly_at_activation.entries[0].valid_until =
            expired_exactly_at_activation.activation_at;
        assert_eq!(
            expired_exactly_at_activation.validate(None),
            Err(TrustListError::RoleNotCovered("credential_authority")),
            "validity ending exactly at activation_at must NOT cover it"
        );

        // ...while starting exactly at activation_at DOES cover it.
        let mut starts_exactly_at_activation = snapshot();
        starts_exactly_at_activation.entries[0].valid_from =
            starts_exactly_at_activation.activation_at;
        assert_eq!(starts_exactly_at_activation.validate(None), Ok(()));
    }

    #[test]
    fn inactive_role_grants_nothing_and_needs_no_policy() {
        // Staged migration: an entry may name a role that is not active, and
        // that role needs no policy/recovery key (ADR-0041 §1).
        let mut s = snapshot();
        s.entries[0].roles.insert(TrustRole::RealmAuthority);
        assert_eq!(s.validate(None), Ok(()));
        assert!(!s.active_roles.contains(&TrustRole::RealmAuthority));
    }

    #[test]
    fn rejects_recovery_key_inside_the_routine_quorum() {
        // Security invariant 12: routine quorum members alone must not be
        // able to invoke recovery.
        let role = TrustRole::CredentialAuthority;
        let mut s = snapshot();
        let quorum_member = s.rotation_policies[&role].signers[0].clone();
        s.recovery_keys.insert(role, quorum_member);
        assert_eq!(
            s.validate(None),
            Err(TrustListError::RecoveryKeyInRoutineQuorum(
                "credential_authority"
            ))
        );
    }

    // ── policy validation (ADR-0041 §2) ───────────────────────────────────

    #[test]
    fn policy_rejects_bad_thresholds_and_signer_sets() {
        let two = {
            let mut s = vec![key(10), key(11)];
            s.sort_unstable();
            s
        };
        let policy = |profile, signers: Vec<PqPubKey>, threshold| RotationPolicy {
            profile,
            signers,
            threshold,
        };

        assert_eq!(
            policy(RotationPolicyProfile::Production, vec![], 1).validate(),
            Err(TrustListError::EmptySignerSet)
        );
        assert!(matches!(
            policy(RotationPolicyProfile::Production, two.clone(), 3).validate(),
            Err(TrustListError::ThresholdOutOfRange { .. })
        ));
        assert!(matches!(
            policy(RotationPolicyProfile::Production, two.clone(), 0).validate(),
            Err(TrustListError::ThresholdOutOfRange { .. })
        ));
        // Production demands >= 2 even though 1 is "in range".
        assert!(matches!(
            policy(RotationPolicyProfile::Production, two.clone(), 1).validate(),
            Err(TrustListError::ProductionThresholdTooLow { threshold: 1 })
        ));
        // LocalOnly may use 1.
        assert_eq!(
            policy(RotationPolicyProfile::LocalOnly, two.clone(), 1).validate(),
            Ok(())
        );

        // Unsorted and duplicate signer sets are both rejected.
        let mut unsorted = two.clone();
        unsorted.reverse();
        assert_eq!(
            policy(RotationPolicyProfile::Production, unsorted, 2).validate(),
            Err(TrustListError::SignersNotCanonicallyOrdered)
        );
        assert_eq!(
            policy(RotationPolicyProfile::Production, vec![key(10), key(10)], 2).validate(),
            Err(TrustListError::SignersNotCanonicallyOrdered)
        );
    }

    #[test]
    fn genesis_policy_uses_the_same_rules() {
        let policy = GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![key(20)],
            threshold: 1,
        };
        assert!(matches!(
            policy.validate(),
            Err(TrustListError::ProductionThresholdTooLow { threshold: 1 })
        ));
    }

    #[test]
    fn local_only_profile_is_flagged_as_deployment_restricted() {
        assert!(RotationPolicyProfile::LocalOnly.requires_local_only_deployment());
        assert!(!RotationPolicyProfile::Production.requires_local_only_deployment());
    }
}

/// ADR-0041 amendment 1 (A1.7): V2 keys, encoding and domain separation.
/// Byte-level agreement is pinned by `tests/trust_list_v2_vectors.rs`.
#[cfg(test)]
mod v2_tests {
    use super::*;

    fn pq(seed: u8) -> PqPubKey {
        let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
        pk[0] = 0x5A;
        pk[63] = seed;
        PqPubKey::slh_dsa_sha2_256s(pk)
    }

    fn roles(list: &[TrustRole]) -> BTreeSet<TrustRole> {
        list.iter().copied().collect()
    }

    fn snapshot() -> TrustListSnapshotV2 {
        let role = TrustRole::CredentialAuthority;
        TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at: 1_700_000_000,
            expires_at: 1_700_090_000,
            activation_at: 1_700_000_500,
            previous_snapshot_digest: None,
            active_roles: roles(&[role]),
            entries: vec![TrustedIssuerEntry {
                pubkey: pq(1),
                roles: roles(&[role]),
                valid_from: 1_700_000_100,
                valid_until: 1_700_080_000,
            }],
            rotation_policies: BTreeMap::from([(
                role,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: vec![pq(10), pq(11)],
                    threshold: 2,
                },
            )]),
            recovery_keys: BTreeMap::from([(role, pq(200))]),
        }
    }

    #[test]
    fn valid_snapshot_passes() {
        assert_eq!(snapshot().validate(None), Ok(()));
    }

    #[test]
    fn roles_order_by_encoding_not_by_enum() {
        use TrustRole::*;
        assert_eq!(
            ordered_roles(TrustRole::ALL),
            vec![
                RealmAuthority,
                CeremonyCoordinator,
                CheckpointAuthority,
                CredentialAuthority,
                FederationAuthority,
                RevocationAuthority,
            ]
        );
        assert_ne!(ordered_roles(TrustRole::ALL), TrustRole::ALL.to_vec());
    }

    /// A multi-role snapshot: every role-bearing part of the V2 body follows
    /// the encoding order, which differs from the enum order here.
    #[test]
    fn multi_role_body_uses_encoding_order_everywhere() {
        use TrustRole::*;
        let set = [CredentialAuthority, CheckpointAuthority, RealmAuthority];
        let want = [RealmAuthority, CheckpointAuthority, CredentialAuthority];
        let mut s = snapshot();
        s.active_roles = roles(&set);
        s.entries[0].roles = roles(&set);
        s.rotation_policies = set
            .iter()
            .enumerate()
            .map(|(i, &r)| {
                let base = 20 + 2 * i as u8;
                let policy = RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: vec![pq(base), pq(base + 1)],
                    threshold: 2,
                };
                (r, policy)
            })
            .collect();
        s.recovery_keys = set
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, pq(200 + i as u8)))
            .collect();
        assert_eq!(s.validate(None), Ok(()));
        let body = canonical_snapshot_body_v2(&s);
        let contains = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);

        let mut want_roles = enc_u64(want.len() as u64);
        for r in want {
            want_roles.extend_from_slice(&enc_bytes(r.wire_tag().as_bytes()));
        }
        // `active_roles`, then the issuer's role set.
        assert!(contains(&enc_bytes(&want_roles)));
        assert_eq!(enc_roles(&s.active_roles), want_roles);
        // The test only means something if enum order would differ.
        assert_ne!(s.active_roles.iter().copied().collect::<Vec<_>>(), want);

        let mut want_policies = enc_u64(want.len() as u64);
        let mut want_recovery = enc_u64(want.len() as u64);
        for r in want {
            want_policies.extend_from_slice(&enc_bytes(r.wire_tag().as_bytes()));
            want_policies
                .extend_from_slice(&enc_bytes(&enc_rotation_policy(&s.rotation_policies[&r])));
            want_recovery.extend_from_slice(&enc_bytes(r.wire_tag().as_bytes()));
            want_recovery.extend_from_slice(&enc_bytes(&s.recovery_keys[&r].encode()));
        }
        assert!(contains(&enc_bytes(&want_policies)));
        assert!(contains(&enc_bytes(&want_recovery)));
    }

    #[test]
    fn v2_entries_sort_by_their_canonical_encoding() {
        let mut s = snapshot();
        let mut second = s.entries[0].clone();
        second.pubkey = pq(0);
        s.entries.push(second);
        let mut encoded: Vec<Vec<u8>> = s.entries.iter().map(enc_entry).collect();
        encoded.sort_unstable();
        let mut want = enc_u64(2);
        for e in &encoded {
            want.extend_from_slice(&enc_bytes(e));
        }
        let body = canonical_snapshot_body_v2(&s);
        let needle = enc_bytes(&want);
        assert!(body.windows(needle.len()).any(|w| w == needle));
        // Declaration order does not change the body.
        s.entries.reverse();
        assert_eq!(canonical_snapshot_body_v2(&s), body);
    }

    #[test]
    fn enc_pq_key_is_lp_suite_then_lp_key() {
        let k = pq(7);
        let mut want = length_prefixed(TRUST_PQ_SUITE.as_bytes());
        want.extend_from_slice(&length_prefixed(&k.public_key));
        assert_eq!(enc_pq_key(&k), want);
        assert_eq!(TrustKey::encode(&k), want);
    }

    #[test]
    fn keys_sort_by_canonical_encoding() {
        // A longer suite name sorts after a shorter one by its length prefix,
        // not by its first byte: the order is the encoding's, as A1.2 says.
        let short = PqPubKey {
            suite: "z".into(),
            public_key: vec![0; TRUST_PQ_PUBLIC_KEY_LEN],
        };
        let long = pq(0);
        assert!(short < long);
        assert_eq!(enc_pq_key(&short) < enc_pq_key(&long), short < long);
        assert!(pq(1) < pq(2));
    }

    #[test]
    fn rejects_an_unknown_suite_anywhere() {
        let bad = PqPubKey {
            suite: "slh-dsa-sha2-256f".into(),
            public_key: vec![1; TRUST_PQ_PUBLIC_KEY_LEN],
        };
        assert_eq!(bad.check(), Err(PqKeyError::UnsupportedSuite));
        let mut s = snapshot();
        s.entries[0].pubkey = bad.clone();
        assert_eq!(s.validate(None), Err(TrustListError::NonCanonicalPubKey));

        let mut s = snapshot();
        s.rotation_policies
            .get_mut(&TrustRole::CredentialAuthority)
            .unwrap()
            .signers[1] = bad.clone();
        assert_eq!(s.validate(None), Err(TrustListError::NonCanonicalPubKey));

        let mut s = snapshot();
        s.recovery_keys.insert(TrustRole::CredentialAuthority, bad);
        assert_eq!(s.validate(None), Err(TrustListError::NonCanonicalPubKey));
    }

    #[test]
    fn rejects_a_wrong_length_key() {
        for len in [0, 32, 63, 65, 128] {
            let mut s = snapshot();
            s.entries[0].pubkey.public_key = vec![1; len];
            assert_eq!(
                s.entries[0].pubkey.check(),
                Err(PqKeyError::WrongLength { got: len }),
                "len {len}"
            );
            assert_eq!(
                s.validate(None),
                Err(TrustListError::NonCanonicalPubKey),
                "len {len}"
            );
        }
    }

    #[test]
    fn rejects_a_duplicate_entry_with_different_metadata() {
        let mut s = snapshot();
        let mut dup = s.entries[0].clone();
        dup.roles = roles(&[TrustRole::RevocationAuthority]);
        s.entries.push(dup.clone());
        // Same key and window, other roles: merges.
        assert_eq!(s.validate(None), Ok(()));
        s.entries.last_mut().unwrap().valid_until -= 1;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::AmbiguousDuplicateIssuer)
        );
    }

    #[test]
    fn rejects_a_repeated_policy_signer() {
        let mut s = snapshot();
        s.rotation_policies
            .get_mut(&TrustRole::CredentialAuthority)
            .unwrap()
            .signers = vec![pq(10), pq(10)];
        assert_eq!(
            s.validate(None),
            Err(TrustListError::SignersNotCanonicallyOrdered)
        );
    }

    #[test]
    fn rejects_a_recovery_key_that_is_a_routine_signer() {
        let mut s = snapshot();
        s.recovery_keys
            .insert(TrustRole::CredentialAuthority, pq(11));
        assert_eq!(
            s.validate(None),
            Err(TrustListError::RecoveryKeyInRoutineQuorum(
                "credential_authority"
            ))
        );
    }

    #[test]
    fn a_v2_snapshot_must_say_format_2() {
        let mut s = snapshot();
        s.format_version = 1;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::UnsupportedFormatVersion(1))
        );
    }

    #[test]
    fn messages_and_digest_follow_the_documented_layout() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        // The V2 domains are distinct from the removed V1 ones, so no
        // archived format-1 approval can verify over a format-2 transition.
        assert_ne!(TRUST_SNAPSHOT_V2_PREFIX, b"OLY:TRUST:SNAPSHOT:V1");
        assert_ne!(TRUST_ROTATE_V2_PREFIX, b"OLY:TRUST:ROTATE:V1");
        assert_ne!(TRUST_RECOVER_V2_PREFIX, b"OLY:TRUST:RECOVER:V1");
        assert_ne!(TRUST_GENESIS_V2_PREFIX, b"OLY:TRUST:GENESIS:V1");
        // The rotation message hashes its domain over the §5 layout.
        let mut h = blake3::Hasher::new();
        h.update(TRUST_ROTATE_V2_PREFIX);
        h.update(&length_prefixed(&a));
        h.update(&length_prefixed(&b));
        h.update(&length_prefixed(&1u64.to_be_bytes()));
        h.update(&length_prefixed(&2u64.to_be_bytes()));
        h.update(&length_prefixed(&5i64.to_be_bytes()));
        assert_eq!(
            *h.finalize().as_bytes(),
            trust_rotation_message_v2(&a, &b, 1, 2, 5)
        );

        let s = snapshot();
        let mut h = blake3::Hasher::new();
        h.update(TRUST_SNAPSHOT_V2_PREFIX);
        h.update(&canonical_snapshot_body_v2(&s));
        assert_eq!(*h.finalize().as_bytes(), snapshot_digest_v2(&s));
    }

    #[test]
    fn rotation_and_recovery_bind_every_field() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let base = trust_rotation_message_v2(&a, &b, 1, 2, 5);
        assert_ne!(base, trust_rotation_message_v2(&b, &a, 1, 2, 5));
        assert_ne!(base, trust_rotation_message_v2(&a, &b, 2, 2, 5));
        assert_ne!(base, trust_rotation_message_v2(&a, &b, 1, 3, 5));
        assert_ne!(base, trust_rotation_message_v2(&a, &b, 1, 2, 6));
        let r = TrustRole::CredentialAuthority;
        let k = RecoveryReason::KeyLoss;
        let base = trust_recovery_message_v2(r, &a, &b, 1, 2, k, 5);
        assert_ne!(
            base,
            trust_recovery_message_v2(TrustRole::CheckpointAuthority, &a, &b, 1, 2, k, 5)
        );
        assert_ne!(
            base,
            trust_recovery_message_v2(r, &a, &b, 1, 2, RecoveryReason::QuorumCompromise, 5)
        );
        assert_ne!(base, trust_recovery_message_v2(r, &a, &b, 1, 2, k, 6));
    }

    #[test]
    fn genesis_binds_the_approval_policy() {
        let s = snapshot();
        let p = |threshold| GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![pq(30), pq(31), pq(32)],
            threshold,
        };
        assert_ne!(
            genesis_approval_message_v2(&s, &p(2)),
            genesis_approval_message_v2(&s, &p(3))
        );
    }

    #[test]
    fn changing_another_roles_key_leaves_this_projection_alone() {
        let mut s = snapshot();
        s.active_roles.insert(TrustRole::CheckpointAuthority);
        s.entries.push(TrustedIssuerEntry {
            pubkey: pq(2),
            roles: roles(&[TrustRole::CheckpointAuthority]),
            valid_from: 1_700_000_100,
            valid_until: 1_700_080_000,
        });
        let cred = project_role_v2(&s, TrustRole::CredentialAuthority);
        let ckpt = project_role_v2(&s, TrustRole::CheckpointAuthority);
        s.entries[1].pubkey = pq(3);
        assert_eq!(project_role_v2(&s, TrustRole::CredentialAuthority), cred);
        assert_ne!(project_role_v2(&s, TrustRole::CheckpointAuthority), ckpt);
    }

    #[test]
    fn public_v2_wrappers_return_the_exact_pinned_layout() {
        // The integration vectors pin these bytes too. Asserting the exact
        // layout here kills a mutant that replaces a public wrapper with a
        // placeholder (`vec![]`, `vec![0]`, `vec![1]`, `[0; 32]`, `[1; 32]`)
        // in the crate's own unit tests as well.
        let s = snapshot();
        let mut want_body = Vec::new();
        want_body.extend_from_slice(&enc_u16(s.format_version));
        want_body.extend_from_slice(&enc_u64(s.sequence));
        want_body.extend_from_slice(&enc_i64(s.issued_at));
        want_body.extend_from_slice(&enc_i64(s.expires_at));
        want_body.extend_from_slice(&enc_i64(s.activation_at));
        want_body.extend_from_slice(&enc_bytes(&[]));
        want_body.extend_from_slice(&enc_bytes(&enc_roles(&s.active_roles)));
        let mut entries = vec![enc_entry(&s.entries[0])];
        entries.sort_unstable();
        let mut entries_buf = enc_u64(entries.len() as u64);
        for entry in &entries {
            entries_buf.extend_from_slice(&enc_bytes(entry));
        }
        want_body.extend_from_slice(&enc_bytes(&entries_buf));
        let mut policies_buf = enc_u64(s.rotation_policies.len() as u64);
        for role in ordered_roles(s.rotation_policies.keys().copied()) {
            policies_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
            policies_buf.extend_from_slice(&enc_bytes(&enc_rotation_policy(
                &s.rotation_policies[&role],
            )));
        }
        want_body.extend_from_slice(&enc_bytes(&policies_buf));
        let mut recovery_buf = enc_u64(s.recovery_keys.len() as u64);
        for role in ordered_roles(s.recovery_keys.keys().copied()) {
            recovery_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
            recovery_buf.extend_from_slice(&enc_bytes(&s.recovery_keys[&role].encode()));
        }
        want_body.extend_from_slice(&enc_bytes(&recovery_buf));
        assert!(!want_body.is_empty());
        assert_eq!(canonical_snapshot_body_v2(&s), want_body);

        let mut hasher = blake3::Hasher::new();
        hasher.update(TRUST_SNAPSHOT_V2_PREFIX);
        hasher.update(&want_body);
        assert_eq!(snapshot_digest_v2(&s), *hasher.finalize().as_bytes());

        let policy = GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![pq(11), pq(10)],
            threshold: 2,
        };
        let mut want_policy = enc_bytes(policy.profile.wire_tag().as_bytes());
        want_policy.extend_from_slice(&enc_u64(policy.signers.len() as u64));
        let mut signers = policy.signers.clone();
        signers.sort_unstable();
        for signer in &signers {
            want_policy.extend_from_slice(&enc_bytes(&enc_pq_key(signer)));
        }
        want_policy.extend_from_slice(&enc_u16(policy.threshold));
        assert_eq!(canonical_genesis_approval_policy_v2(&policy), want_policy);
    }
}
