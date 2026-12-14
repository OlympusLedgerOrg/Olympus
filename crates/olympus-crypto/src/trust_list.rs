// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0041 role-separated trust-list types + canonical encoders.
//!
//! Scope: steps 1–5 of the ADR's implementation plan (partially) — the
//! protocol data model, its machine-checkable invariants, the normative
//! deterministic encoders, the [`TrustResolver`] trait (step 5's API surface;
//! the snapshot-backed implementation lives in `src-tauri`'s `trust` module),
//! and — via the sibling `trust_wire` module (feature `trust-list-wire`) —
//! the serde JSON *storage* shape for snapshots and signed transition files.
//! The desktop runtime consumes [`TrustRole`] for role-scoped trusted-issuer
//! resolution (`src-tauri`'s `api::trusted_issuers`) and persists/reconciles
//! accepted transition chains (`src-tauri`'s `trust` module, ADR §3/§4/§6);
//! trust-domain quorum verification lives in `src-tauri`'s `quorum::trust`.
//! Snapshot state is **not** yet consulted by runtime trust decisions — the
//! genesis/recovery CLI, mid-run activation scheduling, `ActiveSigners`, and
//! consumer switchover (steps 6–7, 9–10, 12–14) are later steps, so until the
//! genesis CLI lands the legacy env-list path remains the live trust source.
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
//! curve or signature type, so offline verifiers can reproduce a digest
//! without an arkworks/BJJ or SLH-DSA stack.
//!
//! ## Formats
//!
//! Format 1 carries Baby Jubjub keys as canonical big-endian coordinate pairs
//! ([`TrustPubKey`]). Format 2 (ADR-0041 amendment 1) carries
//! SLH-DSA-SHA2-256s keys ([`PqPubKey`]) under the `…:V2` domains, with V1's
//! framing otherwise unchanged. The key type fixes the format through the
//! sealed [`TrustKey`] trait. One set of private generic encoders serves
//! both: the format-1 functions keep their names and signatures, and each has
//! a `_v2` twin, so V1's bytes and public API stay pinned. Amendment 1 deletes
//! format 1 once its consumers move to format 2.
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

/// Domain prefix for the canonical trust-list snapshot digest (ADR-0041 §1).
pub const TRUST_SNAPSHOT_V1_PREFIX: &[u8] = b"OLY:TRUST:SNAPSHOT:V1";
/// Domain prefix for a routine trust-rotation approval (ADR-0041 §5).
pub const TRUST_ROTATE_V1_PREFIX: &[u8] = b"OLY:TRUST:ROTATE:V1";
/// Domain prefix for an offline role-scoped recovery approval (ADR-0041 §5/§7).
pub const TRUST_RECOVER_V1_PREFIX: &[u8] = b"OLY:TRUST:RECOVER:V1";
/// Domain prefix for a genesis approval (ADR-0041 §8).
pub const TRUST_GENESIS_V1_PREFIX: &[u8] = b"OLY:TRUST:GENESIS:V1";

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

/// The V1 (Baby Jubjub key) snapshot format version.
pub const TRUST_SNAPSHOT_FORMAT_VERSION: u16 = 1;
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

/// The BN254 scalar-field modulus `r`, big-endian. Baby Jubjub point
/// coordinates are elements of this field, so a canonical coordinate encoding
/// is strictly less than it.
const BN254_FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// A Baby Jubjub public key as canonical 32-byte big-endian coordinates.
///
/// Carrying bytes rather than a curve point keeps this module dependency-free
/// and lets an offline verifier recompute a digest without a field
/// implementation.
///
/// **Canonicality matters for identity, not just tidiness.** Every key
/// comparison in this module is a byte comparison — duplicate-issuer merging,
/// the recovery-key-not-in-quorum check, and the digest itself. A coordinate
/// encoded as `v + r` instead of `v` denotes the same field element but
/// compares unequal, so a non-canonical encoding could smuggle a second
/// "distinct" entry for a key that is really already present.
/// [`TrustListSnapshotV1::validate`] therefore rejects any coordinate `>= r`.
///
/// Full **curve membership** (is this point actually on Baby Jubjub, and in
/// the prime-order subgroup?) is deliberately NOT checked here — it needs
/// field arithmetic this module intentionally avoids. That check remains the
/// consumer's job, where the curve stack already lives (`src-tauri`'s existing
/// BJJ validation). Range-canonicality is the part that is cheap and
/// dependency-free to enforce at this boundary, and it is the part that
/// affects digest agreement between conforming implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustPubKey {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl TrustPubKey {
    pub fn new(x: [u8; 32], y: [u8; 32]) -> Self {
        Self { x, y }
    }

    /// True when both coordinates are canonical field encodings (`< r`).
    ///
    /// Does **not** assert curve membership — see the type's docs.
    pub fn is_canonical(&self) -> bool {
        fn lt_modulus(v: &[u8; 32]) -> bool {
            // Big-endian lexicographic comparison IS numeric comparison for
            // equal-width big-endian integers.
            *v < BN254_FR_MODULUS_BE
        }
        lt_modulus(&self.x) && lt_modulus(&self.y)
    }
}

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
    impl Sealed for super::TrustPubKey {}
    impl Sealed for super::PqPubKey {}
}

/// A trust-list key type, which fixes the snapshot format it belongs to.
///
/// Sealed: [`TrustPubKey`] is format 1 and [`PqPubKey`] is format 2. Each
/// format has its own domains, so a V1 approval can never verify over a V2
/// transition, and the two encodings never share a digest.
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

impl TrustKey for TrustPubKey {
    const FORMAT_VERSION: u16 = TRUST_SNAPSHOT_FORMAT_VERSION;
    const SNAPSHOT_PREFIX: &'static [u8] = TRUST_SNAPSHOT_V1_PREFIX;
    const GENESIS_PREFIX: &'static [u8] = TRUST_GENESIS_V1_PREFIX;
    fn encode(&self) -> Vec<u8> {
        enc_pubkey(self)
    }
    fn check(&self) -> Result<(), TrustListError> {
        if self.is_canonical() {
            Ok(())
        } else {
            Err(TrustListError::NonCanonicalPubKey)
        }
    }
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
pub struct RotationPolicy<K = TrustPubKey> {
    pub profile: RotationPolicyProfile,
    pub signers: Vec<K>,
    pub threshold: u16,
}

/// Threshold approval policy for production genesis (ADR-0041 §8). Structurally
/// identical to [`RotationPolicy`] but a distinct type: it is supplied to
/// `init-genesis` and covered by a different domain-separated message, and
/// conflating the two would let a genesis approval be read as a rotation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisApprovalPolicy<K = TrustPubKey> {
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
pub struct TrustedIssuerEntry<K = TrustPubKey> {
    pub pubkey: K,
    pub roles: BTreeSet<TrustRole>,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// A signed, versioned trust-list snapshot (ADR-0041 §1). The key type fixes
/// the format: see [`TrustListSnapshotV1`] and [`TrustListSnapshotV2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustListSnapshot<K = TrustPubKey> {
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

/// A format-1 snapshot over Baby Jubjub keys (ADR-0041 §1): the same struct,
/// re-exported under its earlier name so existing imports keep working.
pub use self::TrustListSnapshot as TrustListSnapshotV1;
/// A format-2 snapshot over post-quantum keys (ADR-0041 amendment 1, A1.2).
pub type TrustListSnapshotV2 = TrustListSnapshot<PqPubKey>;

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
        "issuer validity must satisfy snapshot.issued_at <= valid_from < valid_until <= snapshot.expires_at"
    )]
    IssuerWindowOutOfBounds,
    #[error("duplicate issuer public key with conflicting non-role metadata is ambiguous")]
    AmbiguousDuplicateIssuer,
    #[error(
        "public key is not in canonical form: a format-1 coordinate >= the BN254 \
         modulus r, or a format-2 key that is not a 64-byte slh-dsa-sha2-256s key"
    )]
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
        // BYTEWISE (duplicate merging, recovery-key membership), so a
        // non-canonical V1 coordinate, or a V2 key of the wrong suite or
        // length, would silently evade them.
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
            if !(self.issued_at <= entry.valid_from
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

fn enc_pubkey(k: &TrustPubKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(&enc_bytes(&k.x));
    out.extend_from_slice(&enc_bytes(&k.y));
    out
}

/// Role order inside a canonical body. Format 1 keeps its frozen order, the
/// discriminant order of [`TrustRole`]. Format 2 sorts roles by their canonical
/// encoding `lp(wire_tag)` (A1.2), which puts the shorter `realm_authority`
/// first and orders the rest by tag.
fn ordered_roles<K: TrustKey>(roles: impl IntoIterator<Item = TrustRole>) -> Vec<TrustRole> {
    let mut roles: Vec<TrustRole> = roles.into_iter().collect();
    if K::FORMAT_VERSION == TRUST_SNAPSHOT_FORMAT_VERSION {
        roles.sort_unstable();
    } else {
        roles.sort_by_cached_key(|role| enc_bytes(role.wire_tag().as_bytes()));
    }
    roles
}

fn enc_roles<K: TrustKey>(roles: &BTreeSet<TrustRole>) -> Vec<u8> {
    let mut out = enc_u64(roles.len() as u64);
    for role in ordered_roles::<K>(roles.iter().copied()) {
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
    out.extend_from_slice(&enc_bytes(&enc_roles::<K>(&entry.roles)));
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
    out.extend_from_slice(&enc_bytes(&enc_roles::<K>(&snapshot.active_roles)));

    let encoded_entries: Vec<Vec<u8>> = if K::FORMAT_VERSION == TRUST_SNAPSHOT_FORMAT_VERSION {
        // Format 1's frozen entry order.
        let mut entries: Vec<&TrustedIssuerEntry<K>> = snapshot.entries.iter().collect();
        entries.sort_unstable_by(|a, b| {
            a.pubkey
                .cmp(&b.pubkey)
                .then(a.valid_from.cmp(&b.valid_from))
                .then(a.valid_until.cmp(&b.valid_until))
                .then_with(|| a.roles.iter().cmp(b.roles.iter()))
        });
        entries.into_iter().map(enc_entry).collect()
    } else {
        // Format 2 sorts entries by their canonical encodings (A1.2).
        let mut encoded: Vec<Vec<u8>> = snapshot.entries.iter().map(enc_entry).collect();
        encoded.sort_unstable();
        encoded
    };
    let mut entries_buf = enc_u64(encoded_entries.len() as u64);
    for entry in &encoded_entries {
        entries_buf.extend_from_slice(&enc_bytes(entry));
    }
    out.extend_from_slice(&enc_bytes(&entries_buf));

    let mut policies_buf = enc_u64(snapshot.rotation_policies.len() as u64);
    for role in ordered_roles::<K>(snapshot.rotation_policies.keys().copied()) {
        policies_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
        policies_buf.extend_from_slice(&enc_bytes(&enc_rotation_policy(
            &snapshot.rotation_policies[&role],
        )));
    }
    out.extend_from_slice(&enc_bytes(&policies_buf));

    let mut recovery_buf = enc_u64(snapshot.recovery_keys.len() as u64);
    for role in ordered_roles::<K>(snapshot.recovery_keys.keys().copied()) {
        recovery_buf.extend_from_slice(&enc_bytes(role.wire_tag().as_bytes()));
        recovery_buf.extend_from_slice(&enc_bytes(&snapshot.recovery_keys[&role].encode()));
    }
    out.extend_from_slice(&enc_bytes(&recovery_buf));

    out
}

/// The canonical snapshot digest (ADR-0041 §1):
/// `BLAKE3("OLY:TRUST:SNAPSHOT:V1" || canonical_snapshot_body)` for format 1
/// and `BLAKE3("OLY:TRUST:SNAPSHOT:V2" || canonical_snapshot_body_v2)` for
/// format 2 (amendment 1, A1.2).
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
///   OLY:TRUST:GENESIS:V1 ||
///   lp(snapshot_digest) ||
///   lp(canonical_snapshot_body) ||
///   lp(canonical_genesis_approval_policy)
/// )
/// ```
///
/// Binding the full body *and* the approval policy is what makes an approval
/// non-replayable onto another payload, signer set, profile, or threshold.
///
/// Format 2 uses the same layout under `OLY:TRUST:GENESIS:V2` (A1.3).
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

/// Canonical encoding of a format-1 [`GenesisApprovalPolicy`] (ADR-0041 §8's
/// `canonical_genesis_approval_policy`).
pub fn canonical_genesis_approval_policy(policy: &GenesisApprovalPolicy) -> Vec<u8> {
    canonical_genesis_approval_policy_any(policy)
}

/// [`canonical_genesis_approval_policy`] for a format-2 policy (A1.3).
pub fn canonical_genesis_approval_policy_v2(policy: &GenesisApprovalPolicy<PqPubKey>) -> Vec<u8> {
    canonical_genesis_approval_policy_any(policy)
}

/// The normative format-1 `canonical_snapshot_body` (ADR-0041 §1). Issuer
/// entries are emitted in canonical (sorted) order, so entry ordering is not
/// protocol content.
pub fn canonical_snapshot_body(snapshot: &TrustListSnapshotV1) -> Vec<u8> {
    canonical_snapshot_body_any(snapshot)
}

/// `canonical_snapshot_body_v2` (amendment 1, A1.2): the format-1 layout with
/// every key framed as `enc_pq_key`.
pub fn canonical_snapshot_body_v2(snapshot: &TrustListSnapshotV2) -> Vec<u8> {
    canonical_snapshot_body_any(snapshot)
}

/// `BLAKE3("OLY:TRUST:SNAPSHOT:V1" || canonical_snapshot_body)` (ADR-0041 §1).
pub fn snapshot_digest(snapshot: &TrustListSnapshotV1) -> [u8; 32] {
    snapshot_digest_any(snapshot)
}

/// `BLAKE3("OLY:TRUST:SNAPSHOT:V2" || canonical_snapshot_body_v2)` (A1.2).
pub fn snapshot_digest_v2(snapshot: &TrustListSnapshotV2) -> [u8; 32] {
    snapshot_digest_any(snapshot)
}

/// The canonical per-role projection `project(S, r)` of a format-1 snapshot
/// (ADR-0041 §7). Compare these projections, not whole-entry bytes.
pub fn project_role(snapshot: &TrustListSnapshotV1, role: TrustRole) -> Vec<u8> {
    project_role_any(snapshot, role)
}

/// [`project_role`] for a format-2 snapshot (A1.2).
pub fn project_role_v2(snapshot: &TrustListSnapshotV2, role: TrustRole) -> Vec<u8> {
    project_role_any(snapshot, role)
}

/// The format-1 genesis approval message (ADR-0041 §8).
pub fn genesis_approval_message(
    snapshot: &TrustListSnapshotV1,
    approval_policy: &GenesisApprovalPolicy,
) -> [u8; 32] {
    genesis_approval_message_any(snapshot, approval_policy)
}

/// The format-2 genesis approval message: the §8 layout under
/// `OLY:TRUST:GENESIS:V2` (A1.3).
pub fn genesis_approval_message_v2(
    snapshot: &TrustListSnapshotV2,
    approval_policy: &GenesisApprovalPolicy<PqPubKey>,
) -> [u8; 32] {
    genesis_approval_message_any(snapshot, approval_policy)
}

/// The routine rotation approval message (ADR-0041 §5).
///
/// ```text
/// BLAKE3(
///   OLY:TRUST:ROTATE:V1 ||
///   lp(previous_snapshot_digest) || lp(next_snapshot_digest) ||
///   lp(previous_sequence_be64) || lp(next_sequence_be64) ||
///   lp(activation_at_be64)
/// )
/// ```
///
/// Signatures bind the complete predecessor→successor transition (security
/// invariant 5), so an approval cannot be replayed onto a different successor
/// or a different activation time.
pub fn trust_rotation_message(
    previous_snapshot_digest: &[u8; 32],
    next_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    activation_at: i64,
) -> [u8; 32] {
    rotation_message(
        TRUST_ROTATE_V1_PREFIX,
        previous_snapshot_digest,
        next_snapshot_digest,
        previous_sequence,
        next_sequence,
        activation_at,
    )
}

/// The V2 rotation approval message: [`trust_rotation_message`]'s layout
/// under `OLY:TRUST:ROTATE:V2`, over V2 snapshot digests (amendment 1, A1.3).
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

/// The offline role-scoped recovery approval message (ADR-0041 §5/§7).
///
/// ```text
/// BLAKE3(
///   OLY:TRUST:RECOVER:V1 ||
///   lp(role) || lp(previous_snapshot_digest) || lp(recovery_snapshot_digest) ||
///   lp(previous_sequence_be64) || lp(next_sequence_be64) ||
///   lp(reason_code) || lp(activation_at_be64)
/// )
/// ```
///
/// A separate domain from [`trust_rotation_message`], so a routine-rotation
/// approval can never be replayed as a recovery (or vice versa) even over the
/// same transition.
pub fn trust_recovery_message(
    role: TrustRole,
    previous_snapshot_digest: &[u8; 32],
    recovery_snapshot_digest: &[u8; 32],
    previous_sequence: u64,
    next_sequence: u64,
    reason: RecoveryReason,
    activation_at: i64,
) -> [u8; 32] {
    recovery_message(
        TRUST_RECOVER_V1_PREFIX,
        role,
        previous_snapshot_digest,
        recovery_snapshot_digest,
        previous_sequence,
        next_sequence,
        reason,
        activation_at,
    )
}

/// The V2 recovery approval message: [`trust_recovery_message`]'s layout
/// under `OLY:TRUST:RECOVER:V2`, over V2 snapshot digests (amendment 1, A1.3).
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
    pub previous_pubkey: Option<TrustPubKey>,
    pub next_pubkey: TrustPubKey,
    pub trust_snapshot_sequence: u64,
    pub trust_snapshot_digest: [u8; 32],
    pub activated_at: i64,
}

// ── Runtime trust API (ADR-0041 §9) ───────────────────────────────────────

/// Role-aware runtime trust queries over the current Active snapshot
/// (ADR-0041 §9). Callers stop scanning a raw issuer `Vec` and instead ask
/// the resolver a per-role question, so a key trusted for one role can never
/// implicitly serve another (security invariant 1).
///
/// `at` is the **decision-time clock** unless a consumer's artifact format
/// cryptographically binds its own timestamp; unsigned artifact timestamps
/// must not be supplied as trust-decision time (ADR-0041 §9).
///
/// Implementations MUST fail closed on staleness (security invariant 18):
/// once the backing Active snapshot exceeds the operator's configured maximum
/// age — evaluated against the wall clock on **every** call, not once at load
/// — `issuer_is_active_for` must return `false` and `active_issuers_for` must
/// return no issuers, even while `expires_at` is still in the future. The
/// trait lives here, next to the types it quantifies over, so an offline
/// tool can implement it against a parsed snapshot without the desktop
/// crate; the snapshot-backed runtime implementation lives in `src-tauri`'s
/// `trust` module.
pub trait TrustResolver {
    /// True iff `pubkey` is granted `role` by the current snapshot and its
    /// declared validity window covers `at` (`valid_from <= at < valid_until`),
    /// `role` is in the snapshot's `active_roles`, and the snapshot itself is
    /// fresh at the decision-time wall clock.
    fn issuer_is_active_for(&self, pubkey: &TrustPubKey, role: TrustRole, at: i64) -> bool;

    /// Every issuer entry granting `role` whose validity window covers `at`,
    /// in canonical (entry) order. Empty when `role` is not active or the
    /// snapshot is stale (fail closed — never a partial answer).
    fn active_issuers_for(&self, role: TrustRole, at: i64) -> Vec<&TrustedIssuerEntry>;

    /// The current snapshot's protocol sequence.
    fn snapshot_sequence(&self) -> u64;

    /// The current snapshot's canonical digest ([`snapshot_digest`]).
    fn snapshot_digest(&self) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic CANONICAL test key: coordinates must be `< r`, so the
    /// seed goes in the low bytes rather than filling all 32 (`[0xC8; 32]`
    /// would exceed the BN254 modulus and be rejected by `validate`).
    fn key(seed: u8) -> TrustPubKey {
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x[30] = 0xA1;
        x[31] = seed;
        y[30] = 0xB2;
        y[31] = seed;
        TrustPubKey::new(x, y)
    }

    /// A syntactically well-formed but NON-canonical coordinate (`>= r`).
    fn non_canonical_key() -> TrustPubKey {
        TrustPubKey::new([0xFF; 32], [0xFF; 32])
    }

    fn roles(list: &[TrustRole]) -> BTreeSet<TrustRole> {
        list.iter().copied().collect()
    }

    /// A minimal valid single-role snapshot: production policy (2-of-2), a
    /// distinct recovery key, one covering issuer.
    fn snapshot() -> TrustListSnapshotV1 {
        let role = TrustRole::CredentialAuthority;
        TrustListSnapshotV1 {
            format_version: 1,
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

    // ── pinned vectors ────────────────────────────────────────────────────
    //
    // These pin the wire format. A change here is a protocol change: it must
    // move every conforming implementation together (security invariant 15).

    #[test]
    fn snapshot_digest_is_pinned() {
        assert_eq!(
            hex::encode(snapshot_digest(&snapshot())),
            "2f6d00eef00b0277fc444b06f29db45d9ec978523295c554a1fc10eb11c181d7"
        );
    }

    #[test]
    fn domain_prefixes_are_pinned() {
        assert_eq!(TRUST_SNAPSHOT_V1_PREFIX, b"OLY:TRUST:SNAPSHOT:V1");
        assert_eq!(TRUST_ROTATE_V1_PREFIX, b"OLY:TRUST:ROTATE:V1");
        assert_eq!(TRUST_RECOVER_V1_PREFIX, b"OLY:TRUST:RECOVER:V1");
        assert_eq!(TRUST_GENESIS_V1_PREFIX, b"OLY:TRUST:GENESIS:V1");
    }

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
        let base = snapshot_digest(&snapshot());
        let mutate = |f: &dyn Fn(&mut TrustListSnapshotV1)| {
            let mut s = snapshot();
            f(&mut s);
            snapshot_digest(&s)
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
        assert_eq!(snapshot_digest(&a), snapshot_digest(&b));

        // Genesis approval policy is signed directly, so it needs the same
        // property.
        let policy = |signers: Vec<TrustPubKey>| GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers,
            threshold: 2,
        };
        let mut ordered = vec![key(20), key(21)];
        ordered.sort_unstable();
        let mut reversed = ordered.clone();
        reversed.reverse();
        assert_eq!(
            canonical_genesis_approval_policy(&policy(ordered)),
            canonical_genesis_approval_policy(&policy(reversed))
        );
    }

    #[test]
    fn rejects_non_canonical_public_key_coordinates() {
        // A coordinate >= r denotes a field element that is already
        // representable canonically, so it would compare unequal to the very
        // key it denotes — evading duplicate-merge and recovery-key checks.
        assert!(key(1).is_canonical());
        assert!(!non_canonical_key().is_canonical());
        // BOTH coordinates must be canonical — pin each side independently, or
        // an `&&` -> `||` slip would accept a key with one bad coordinate.
        assert!(!TrustPubKey::new(non_canonical_key().x, key(1).y).is_canonical());
        assert!(!TrustPubKey::new(key(1).x, non_canonical_key().y).is_canonical());

        let mut issuer = snapshot();
        issuer.entries[0].pubkey = non_canonical_key();
        assert_eq!(
            issuer.validate(None),
            Err(TrustListError::NonCanonicalPubKey)
        );

        let mut signer = snapshot();
        signer
            .rotation_policies
            .get_mut(&TrustRole::CredentialAuthority)
            .unwrap()
            .signers[0] = non_canonical_key();
        assert_eq!(
            signer.validate(None),
            Err(TrustListError::NonCanonicalPubKey)
        );

        let mut recovery = snapshot();
        recovery
            .recovery_keys
            .insert(TrustRole::CredentialAuthority, non_canonical_key());
        assert_eq!(
            recovery.validate(None),
            Err(TrustListError::NonCanonicalPubKey)
        );

        // Exactly the modulus is out of range; modulus-1 is the largest legal
        // coordinate.
        let mut m = BN254_FR_MODULUS_BE;
        assert!(!TrustPubKey::new(m, m).is_canonical());
        m[31] -= 1;
        assert!(TrustPubKey::new(m, m).is_canonical());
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
        assert_eq!(snapshot_digest(&a), snapshot_digest(&b));
    }

    #[test]
    fn genesis_none_digest_differs_from_empty_like_predecessor() {
        // `None` must not collide with any present digest.
        let mut with_pred = snapshot();
        with_pred.previous_snapshot_digest = Some([0u8; 32]);
        assert_ne!(snapshot_digest(&snapshot()), snapshot_digest(&with_pred));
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
            project_role(&before, credential),
            project_role(&after, credential),
            "unrelated role grant must not change the credential projection"
        );
        // ...while the snapshot digest DOES change (it covers full role sets).
        assert_ne!(snapshot_digest(&before), snapshot_digest(&after));
    }

    #[test]
    fn projection_changes_when_the_role_itself_changes() {
        let role = TrustRole::CredentialAuthority;
        let base = project_role(&snapshot(), role);

        let mut window = snapshot();
        window.entries[0].valid_until -= 1;
        assert_ne!(base, project_role(&window, role));

        let mut policy = snapshot();
        policy.rotation_policies.get_mut(&role).unwrap().threshold = 1;
        assert_ne!(base, project_role(&policy, role));

        let mut recovery = snapshot();
        recovery.recovery_keys.insert(role, key(201));
        assert_ne!(base, project_role(&recovery, role));

        let mut deactivated = snapshot();
        deactivated.active_roles.remove(&role);
        assert_ne!(base, project_role(&deactivated, role));

        let mut dropped = snapshot();
        dropped.entries[0].roles.remove(&role);
        assert_ne!(base, project_role(&dropped, role));
    }

    #[test]
    fn projection_of_an_absent_role_is_stable_and_distinct() {
        let a = project_role(&snapshot(), TrustRole::RealmAuthority);
        let b = project_role(&snapshot(), TrustRole::FederationAuthority);
        assert_eq!(a, b, "two absent roles project identically (both empty)");
        assert_ne!(a, project_role(&snapshot(), TrustRole::CredentialAuthority));
    }

    // ── transition + genesis messages ─────────────────────────────────────

    #[test]
    fn rotation_message_is_pinned_and_binds_the_whole_transition() {
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        let base = trust_rotation_message(&prev, &next, 4, 5, 1_700_000_000);
        assert_eq!(
            hex::encode(base),
            "28c24a9f51411e98c62561d5a0c694231fa475972ec84ec43f86302ecc3428b4"
        );
        assert_ne!(
            base,
            trust_rotation_message(&[0x99; 32], &next, 4, 5, 1_700_000_000)
        );
        assert_ne!(
            base,
            trust_rotation_message(&prev, &[0x99; 32], 4, 5, 1_700_000_000)
        );
        assert_ne!(
            base,
            trust_rotation_message(&prev, &next, 3, 5, 1_700_000_000)
        );
        assert_ne!(
            base,
            trust_rotation_message(&prev, &next, 4, 6, 1_700_000_000)
        );
        assert_ne!(
            base,
            trust_rotation_message(&prev, &next, 4, 5, 1_700_000_001)
        );
    }

    /// Fixed inputs for the two message vectors below.
    fn pinned_transition() -> ([u8; 32], [u8; 32]) {
        ([0x11u8; 32], [0x22u8; 32])
    }

    #[test]
    fn recovery_message_is_pinned() {
        let (prev, next) = pinned_transition();
        assert_eq!(
            hex::encode(trust_recovery_message(
                TrustRole::CredentialAuthority,
                &prev,
                &next,
                4,
                5,
                RecoveryReason::QuorumCompromise,
                1_700_000_000,
            )),
            "a0eae9becf2edc3e63950fdae651cc854bf70bc0ec371081d93177f3baaf4d82"
        );
    }

    #[test]
    fn genesis_approval_message_is_pinned() {
        let policy = GenesisApprovalPolicy {
            profile: RotationPolicyProfile::Production,
            signers: {
                let mut s = vec![key(20), key(21)];
                s.sort_unstable();
                s
            },
            threshold: 2,
        };
        assert_eq!(
            hex::encode(genesis_approval_message(&snapshot(), &policy)),
            "24e98b63689abbbc8def97a853474794bb18e759101a84792c2c67953f7d96c7"
        );
    }

    #[test]
    fn recovery_message_is_domain_separated_from_rotation() {
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        let rotate = trust_rotation_message(&prev, &next, 4, 5, 1_700_000_000);
        let recover = trust_recovery_message(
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
        let msg =
            |role, reason| trust_recovery_message(role, &prev, &next, 4, 5, reason, 1_700_000_000);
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
        let base = genesis_approval_message(&snapshot(), &policy);

        // A changed snapshot body invalidates the approval.
        let mut other_snapshot = snapshot();
        other_snapshot.activation_at += 1;
        assert_ne!(base, genesis_approval_message(&other_snapshot, &policy));

        // ...as does a changed threshold, profile, or signer set.
        let mut lower = policy.clone();
        lower.threshold = 1;
        assert_ne!(base, genesis_approval_message(&snapshot(), &lower));

        let mut profile = policy.clone();
        profile.profile = RotationPolicyProfile::LocalOnly;
        assert_ne!(base, genesis_approval_message(&snapshot(), &profile));

        let mut signers = policy.clone();
        signers.signers = {
            let mut s = vec![key(20), key(99)];
            s.sort_unstable();
            s
        };
        assert_ne!(base, genesis_approval_message(&snapshot(), &signers));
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
        s.format_version = 2;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::UnsupportedFormatVersion(2))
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
        s.entries[0].valid_from = s.issued_at - 1;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::IssuerWindowOutOfBounds)
        );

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
        let quorum_member = s.rotation_policies[&role].signers[0];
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
        let policy = |profile, signers: Vec<TrustPubKey>, threshold| RotationPolicy {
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
    fn v2_orders_roles_by_encoding_and_v1_keeps_its_order() {
        use TrustRole::*;
        assert_eq!(
            ordered_roles::<PqPubKey>(TrustRole::ALL),
            vec![
                RealmAuthority,
                CeremonyCoordinator,
                CheckpointAuthority,
                CredentialAuthority,
                FederationAuthority,
                RevocationAuthority,
            ]
        );
        assert_eq!(
            ordered_roles::<TrustPubKey>(TrustRole::ALL),
            TrustRole::ALL.to_vec()
        );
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
        assert_eq!(enc_roles::<PqPubKey>(&s.active_roles), want_roles);
        assert_ne!(enc_roles::<TrustPubKey>(&s.active_roles), want_roles);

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
        s.format_version = TRUST_SNAPSHOT_FORMAT_VERSION;
        assert_eq!(
            s.validate(None),
            Err(TrustListError::UnsupportedFormatVersion(1))
        );
    }

    #[test]
    fn a_v1_snapshot_must_not_say_format_2() {
        let v1: TrustListSnapshotV1 = TrustListSnapshot {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at: 0,
            expires_at: 10,
            activation_at: 0,
            previous_snapshot_digest: None,
            active_roles: BTreeSet::new(),
            entries: vec![],
            rotation_policies: BTreeMap::new(),
            recovery_keys: BTreeMap::new(),
        };
        assert_eq!(
            v1.validate(None),
            Err(TrustListError::UnsupportedFormatVersion(2))
        );
    }

    #[test]
    fn v2_domains_differ_from_v1() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_ne!(
            trust_rotation_message(&a, &b, 1, 2, 5),
            trust_rotation_message_v2(&a, &b, 1, 2, 5)
        );
        assert_ne!(
            trust_recovery_message(
                TrustRole::CheckpointAuthority,
                &a,
                &b,
                1,
                2,
                RecoveryReason::KeyLoss,
                5
            ),
            trust_recovery_message_v2(
                TrustRole::CheckpointAuthority,
                &a,
                &b,
                1,
                2,
                RecoveryReason::KeyLoss,
                5
            )
        );
        // The V2 messages hash their own domain over V1's layout.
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
}
