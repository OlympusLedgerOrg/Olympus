// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Serde JSON **storage** form of V2 trust-list snapshots and signed
//! transition files (ADR-0041 amendment 1).
//!
//! The V1 storage rules carry over unchanged. JSON is storage
//! only and is never hashed or signed: the digest is always recomputed with
//! [`snapshot_digest_v2`](crate::trust_list::snapshot_digest_v2) over the
//! decoded snapshot, after [`TrustListSnapshotV2::validate`]. Bytes are
//! lowercase hex only, so one value has one spelling. Maps are arrays of
//! `{role, …}` objects, duplicates are errors, and unknown fields are
//! rejected.
//!
//! What changes from V1:
//!
//! * A key is `{"suite": "slh-dsa-sha2-256s", "public_key": <128 hex>}`. The
//!   parser rejects any other suite and any other length (A1.1), so no V2
//!   value holds a key the protocol would refuse.
//! * An approval is `{"signer": <key>, "signature": <59,584 hex>}`, one raw
//!   SLH-DSA-SHA2-256s signature. It decodes to
//!   [`TrustApprovalV2`], ready for `trust_approval`'s counting. Decoding a
//!   signature does not verify it.
//! * The transition file says `format_version: 2`. A V1 file, or a V1
//!   snapshot inside a V2 file, does not decode: there is no V1-to-V2 bridge.
//!
//! The V1 module is retired; this is the only trust-list storage form. The
//! wire version lives in `format_version` and the type names, not the module
//! name.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

use crate::trust_list::{
    GenesisApprovalPolicy, PqKeyError, PqPubKey, RecoveryReason, RotationPolicy,
    RotationPolicyProfile, TrustApprovalV2, TrustListSnapshotV2, TrustRole, TrustTransitionKind,
    TrustedIssuerEntry, TRUST_PQ_PUBLIC_KEY_LEN, TRUST_PQ_SIGNATURE_LEN, TRUST_PQ_SUITE,
};

/// The only transition-file format version this module encodes or decodes.
pub const TRUST_TRANSITION_FILE_FORMAT_VERSION_V2: u16 = 2;

/// Decode failures for the V2 storage form. Every variant rejects; nothing
/// is normalised or defaulted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustWireV2Error {
    #[error(
        "unsupported transition file format_version {0} \
         (expected {TRUST_TRANSITION_FILE_FORMAT_VERSION_V2})"
    )]
    UnsupportedFileFormatVersion(u16),
    #[error("{field} is not lowercase hex of exactly {len} bytes")]
    InvalidHex { field: &'static str, len: usize },
    #[error("{field}: {source}")]
    InvalidKey {
        field: &'static str,
        source: PqKeyError,
    },
    #[error("unknown trust role tag {0:?}")]
    UnknownRoleTag(String),
    #[error("duplicate trust role tag {0:?} (a duplicate would silently merge on decode)")]
    DuplicateRoleTag(String),
    #[error("unknown rotation policy profile tag {0:?}")]
    UnknownProfileTag(String),
    #[error("unknown transition kind tag {0:?}")]
    UnknownKindTag(String),
    #[error("unknown recovery reason tag {0:?}")]
    UnknownReasonTag(String),
    #[error("transition kind {kind:?} requires recovery_role and recovery_reason")]
    MissingRecoveryFields { kind: &'static str },
    #[error("transition kind {kind:?} must not carry recovery_role/recovery_reason")]
    UnexpectedRecoveryFields { kind: &'static str },
    #[error("genesis transition requires genesis_approval_policy")]
    MissingGenesisApprovalPolicy,
    #[error("transition kind {kind:?} must not carry genesis_approval_policy")]
    UnexpectedGenesisApprovalPolicy { kind: &'static str },
}

/// Strict decode: lowercase hex of exactly `len` bytes.
fn hex_decode(s: &str, len: usize, field: &'static str) -> Result<Vec<u8>, TrustWireV2Error> {
    let err = || TrustWireV2Error::InvalidHex { field, len };
    if s.len() != 2 * len
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(err());
    }
    hex::decode(s).map_err(|_| err())
}

fn hex32_decode(s: &str, field: &'static str) -> Result<[u8; 32], TrustWireV2Error> {
    let bytes = hex_decode(s, 32, field)?;
    Ok(bytes.try_into().expect("hex_decode checked the length"))
}

fn role_from_tag(tag: &str) -> Result<TrustRole, TrustWireV2Error> {
    TrustRole::from_wire_tag(tag).ok_or_else(|| TrustWireV2Error::UnknownRoleTag(tag.to_owned()))
}

fn roles_from_tags(tags: &[String]) -> Result<BTreeSet<TrustRole>, TrustWireV2Error> {
    let mut out = BTreeSet::new();
    for tag in tags {
        if !out.insert(role_from_tag(tag)?) {
            return Err(TrustWireV2Error::DuplicateRoleTag(tag.clone()));
        }
    }
    Ok(out)
}

fn roles_to_tags(roles: &BTreeSet<TrustRole>) -> Vec<String> {
    roles.iter().map(|r| r.wire_tag().to_owned()).collect()
}

/// A post-quantum key in storage form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqPubKeyWire {
    pub suite: String,
    /// 128-char lowercase hex.
    pub public_key: String,
}

impl PqPubKeyWire {
    pub fn from_key(key: &PqPubKey) -> Self {
        Self {
            suite: key.suite.clone(),
            public_key: hex::encode(&key.public_key),
        }
    }

    /// Decode and apply the A1.1 suite and length checks.
    pub fn try_into_key(&self, field: &'static str) -> Result<PqPubKey, TrustWireV2Error> {
        if self.suite != TRUST_PQ_SUITE {
            return Err(TrustWireV2Error::InvalidKey {
                field,
                source: PqKeyError::UnsupportedSuite,
            });
        }
        Ok(PqPubKey {
            suite: self.suite.clone(),
            public_key: hex_decode(&self.public_key, TRUST_PQ_PUBLIC_KEY_LEN, field)?,
        })
    }
}

/// One trusted issuer entry in storage form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuerEntryWireV2 {
    pub pubkey: PqPubKeyWire,
    pub roles: Vec<String>,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// An M-of-N approval policy in storage form, for role rotation policies and
/// the genesis approval policy alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdPolicyWireV2 {
    pub profile: String,
    pub signers: Vec<PqPubKeyWire>,
    pub threshold: u16,
}

impl ThresholdPolicyWireV2 {
    fn from_parts(profile: RotationPolicyProfile, signers: &[PqPubKey], threshold: u16) -> Self {
        Self {
            profile: profile.wire_tag().to_owned(),
            signers: signers.iter().map(PqPubKeyWire::from_key).collect(),
            threshold,
        }
    }

    fn try_into_parts(
        &self,
    ) -> Result<(RotationPolicyProfile, Vec<PqPubKey>, u16), TrustWireV2Error> {
        let profile = RotationPolicyProfile::from_wire_tag(&self.profile)
            .ok_or_else(|| TrustWireV2Error::UnknownProfileTag(self.profile.clone()))?;
        let signers = self
            .signers
            .iter()
            .map(|k| k.try_into_key("policy.signers"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((profile, signers, self.threshold))
    }

    pub fn from_rotation_policy(policy: &RotationPolicy<PqPubKey>) -> Self {
        Self::from_parts(policy.profile, &policy.signers, policy.threshold)
    }

    pub fn try_into_rotation_policy(&self) -> Result<RotationPolicy<PqPubKey>, TrustWireV2Error> {
        let (profile, signers, threshold) = self.try_into_parts()?;
        Ok(RotationPolicy {
            profile,
            signers,
            threshold,
        })
    }

    pub fn from_genesis_policy(policy: &GenesisApprovalPolicy<PqPubKey>) -> Self {
        Self::from_parts(policy.profile, &policy.signers, policy.threshold)
    }

    pub fn try_into_genesis_policy(
        &self,
    ) -> Result<GenesisApprovalPolicy<PqPubKey>, TrustWireV2Error> {
        let (profile, signers, threshold) = self.try_into_parts()?;
        Ok(GenesisApprovalPolicy {
            profile,
            signers,
            threshold,
        })
    }
}

/// A `role → rotation policy` binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePolicyWireV2 {
    pub role: String,
    pub policy: ThresholdPolicyWireV2,
}

/// A `role → recovery key` binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRecoveryKeyWireV2 {
    pub role: String,
    pub key: PqPubKeyWire,
}

/// Lossless storage form of [`TrustListSnapshotV2`]. Never hashed or signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSnapshotWireV2 {
    pub format_version: u16,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub activation_at: i64,
    /// 64-char lowercase hex; absent for genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_snapshot_digest: Option<String>,
    pub active_roles: Vec<String>,
    pub entries: Vec<TrustedIssuerEntryWireV2>,
    pub rotation_policies: Vec<RolePolicyWireV2>,
    pub recovery_keys: Vec<RoleRecoveryKeyWireV2>,
}

impl TrustSnapshotWireV2 {
    /// Encode a snapshot for storage. Every value has one storage spelling.
    pub fn from_snapshot(snapshot: &TrustListSnapshotV2) -> Self {
        Self {
            format_version: snapshot.format_version,
            sequence: snapshot.sequence,
            issued_at: snapshot.issued_at,
            expires_at: snapshot.expires_at,
            activation_at: snapshot.activation_at,
            previous_snapshot_digest: snapshot.previous_snapshot_digest.as_ref().map(hex::encode),
            active_roles: roles_to_tags(&snapshot.active_roles),
            entries: snapshot
                .entries
                .iter()
                .map(|e| TrustedIssuerEntryWireV2 {
                    pubkey: PqPubKeyWire::from_key(&e.pubkey),
                    roles: roles_to_tags(&e.roles),
                    valid_from: e.valid_from,
                    valid_until: e.valid_until,
                })
                .collect(),
            rotation_policies: snapshot
                .rotation_policies
                .iter()
                .map(|(role, policy)| RolePolicyWireV2 {
                    role: role.wire_tag().to_owned(),
                    policy: ThresholdPolicyWireV2::from_rotation_policy(policy),
                })
                .collect(),
            recovery_keys: snapshot
                .recovery_keys
                .iter()
                .map(|(role, key)| RoleRecoveryKeyWireV2 {
                    role: role.wire_tag().to_owned(),
                    key: PqPubKeyWire::from_key(key),
                })
                .collect(),
        }
    }

    /// Decode back to the protocol snapshot. Checks storage shape and keys
    /// only: the caller must still run [`TrustListSnapshotV2::validate`] and
    /// recompute the digest.
    pub fn try_into_snapshot(&self) -> Result<TrustListSnapshotV2, TrustWireV2Error> {
        let previous_snapshot_digest = self
            .previous_snapshot_digest
            .as_deref()
            .map(|s| hex32_decode(s, "previous_snapshot_digest"))
            .transpose()?;

        let mut rotation_policies = BTreeMap::new();
        for entry in &self.rotation_policies {
            let role = role_from_tag(&entry.role)?;
            if rotation_policies
                .insert(role, entry.policy.try_into_rotation_policy()?)
                .is_some()
            {
                return Err(TrustWireV2Error::DuplicateRoleTag(entry.role.clone()));
            }
        }
        let mut recovery_keys = BTreeMap::new();
        for entry in &self.recovery_keys {
            let role = role_from_tag(&entry.role)?;
            if recovery_keys
                .insert(role, entry.key.try_into_key("recovery_keys.key")?)
                .is_some()
            {
                return Err(TrustWireV2Error::DuplicateRoleTag(entry.role.clone()));
            }
        }

        Ok(TrustListSnapshotV2 {
            format_version: self.format_version,
            sequence: self.sequence,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            activation_at: self.activation_at,
            previous_snapshot_digest,
            active_roles: roles_from_tags(&self.active_roles)?,
            entries: self
                .entries
                .iter()
                .map(|e| {
                    Ok(TrustedIssuerEntry {
                        pubkey: e.pubkey.try_into_key("entries.pubkey")?,
                        roles: roles_from_tags(&e.roles)?,
                        valid_from: e.valid_from,
                        valid_until: e.valid_until,
                    })
                })
                .collect::<Result<Vec<_>, TrustWireV2Error>>()?,
            rotation_policies,
            recovery_keys,
        })
    }
}

/// One SLH-DSA approval in storage form. Decoding checks its shape, not the
/// signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustApprovalWireV2 {
    pub signer: PqPubKeyWire,
    /// Lowercase hex of the 29,792-byte signature.
    pub signature: String,
}

impl TrustApprovalWireV2 {
    pub fn from_approval(approval: &TrustApprovalV2) -> Self {
        Self {
            signer: PqPubKeyWire::from_key(&approval.signer),
            signature: hex::encode(&approval.signature),
        }
    }

    pub fn try_into_approval(&self) -> Result<TrustApprovalV2, TrustWireV2Error> {
        Ok(TrustApprovalV2 {
            signer: self.signer.try_into_key("approvals.signer")?,
            signature: hex_decode(
                &self.signature,
                TRUST_PQ_SIGNATURE_LEN,
                "approvals.signature",
            )?,
        })
    }
}

/// Storage form of a signed V2 transition file: a candidate snapshot plus the
/// approvals collected for it (ADR-0041 §5 to §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTransitionFileWireV2 {
    /// Always [`TRUST_TRANSITION_FILE_FORMAT_VERSION_V2`].
    pub format_version: u16,
    /// [`TrustTransitionKind`] wire tag.
    pub kind: String,
    pub snapshot: TrustSnapshotWireV2,
    pub approvals: Vec<TrustApprovalWireV2>,
    /// Recovery only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_role: Option<String>,
    /// Recovery only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_reason: Option<String>,
    /// Genesis only (ADR-0041 §8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_approval_policy: Option<ThresholdPolicyWireV2>,
}

/// A decoded, shape-checked V2 transition file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustTransitionFileV2 {
    pub kind: TrustTransitionKind,
    pub snapshot: TrustListSnapshotV2,
    pub approvals: Vec<TrustApprovalV2>,
    /// `Some` iff `kind == Recovery`.
    pub recovery: Option<(TrustRole, RecoveryReason)>,
    /// `Some` iff `kind == Genesis`.
    pub genesis_approval_policy: Option<GenesisApprovalPolicy<PqPubKey>>,
}

impl TrustTransitionFileWireV2 {
    pub fn from_file(file: &TrustTransitionFileV2) -> Self {
        Self {
            format_version: TRUST_TRANSITION_FILE_FORMAT_VERSION_V2,
            kind: file.kind.wire_tag().to_owned(),
            snapshot: TrustSnapshotWireV2::from_snapshot(&file.snapshot),
            approvals: file
                .approvals
                .iter()
                .map(TrustApprovalWireV2::from_approval)
                .collect(),
            recovery_role: file
                .recovery
                .as_ref()
                .map(|(role, _)| role.wire_tag().to_owned()),
            recovery_reason: file
                .recovery
                .as_ref()
                .map(|(_, reason)| reason.wire_tag().to_owned()),
            genesis_approval_policy: file
                .genesis_approval_policy
                .as_ref()
                .map(ThresholdPolicyWireV2::from_genesis_policy),
        }
    }

    /// Decode and enforce per-kind shape: recovery fields exactly on recovery
    /// files, the genesis approval policy exactly on genesis files.
    pub fn try_into_file(&self) -> Result<TrustTransitionFileV2, TrustWireV2Error> {
        if self.format_version != TRUST_TRANSITION_FILE_FORMAT_VERSION_V2 {
            return Err(TrustWireV2Error::UnsupportedFileFormatVersion(
                self.format_version,
            ));
        }
        let kind = TrustTransitionKind::from_wire_tag(&self.kind)
            .ok_or_else(|| TrustWireV2Error::UnknownKindTag(self.kind.clone()))?;
        let kind_tag = kind.wire_tag();

        let recovery = match (kind, &self.recovery_role, &self.recovery_reason) {
            (TrustTransitionKind::Recovery, Some(role), Some(reason)) => Some((
                role_from_tag(role)?,
                RecoveryReason::from_wire_tag(reason)
                    .ok_or_else(|| TrustWireV2Error::UnknownReasonTag(reason.clone()))?,
            )),
            (TrustTransitionKind::Recovery, _, _) => {
                return Err(TrustWireV2Error::MissingRecoveryFields { kind: kind_tag })
            }
            (_, None, None) => None,
            (_, _, _) => return Err(TrustWireV2Error::UnexpectedRecoveryFields { kind: kind_tag }),
        };
        let genesis_approval_policy = match (kind, &self.genesis_approval_policy) {
            (TrustTransitionKind::Genesis, Some(policy)) => Some(policy.try_into_genesis_policy()?),
            (TrustTransitionKind::Genesis, None) => {
                return Err(TrustWireV2Error::MissingGenesisApprovalPolicy)
            }
            (_, None) => None,
            (_, Some(_)) => {
                return Err(TrustWireV2Error::UnexpectedGenesisApprovalPolicy { kind: kind_tag })
            }
        };

        Ok(TrustTransitionFileV2 {
            kind,
            snapshot: self.snapshot.try_into_snapshot()?,
            approvals: self
                .approvals
                .iter()
                .map(TrustApprovalWireV2::try_into_approval)
                .collect::<Result<_, _>>()?,
            recovery,
            genesis_approval_policy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_list::{snapshot_digest_v2, TRUST_SNAPSHOT_FORMAT_VERSION_V2};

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
                roles: roles(&[role, TrustRole::CeremonyCoordinator]),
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

    fn approval(seed: u8) -> TrustApprovalV2 {
        TrustApprovalV2 {
            signer: pq(seed),
            signature: vec![seed; TRUST_PQ_SIGNATURE_LEN],
        }
    }

    fn file(kind: TrustTransitionKind) -> TrustTransitionFileV2 {
        TrustTransitionFileV2 {
            kind,
            snapshot: snapshot(),
            approvals: vec![approval(10), approval(11)],
            recovery: (kind == TrustTransitionKind::Recovery)
                .then_some((TrustRole::CredentialAuthority, RecoveryReason::KeyLoss)),
            genesis_approval_policy: (kind == TrustTransitionKind::Genesis).then(|| {
                GenesisApprovalPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: vec![pq(30), pq(31)],
                    threshold: 2,
                }
            }),
        }
    }

    fn json(file: &TrustTransitionFileV2) -> serde_json::Value {
        serde_json::to_value(TrustTransitionFileWireV2::from_file(file)).unwrap()
    }

    fn decode(v: serde_json::Value) -> Result<TrustTransitionFileV2, TrustWireV2Error> {
        serde_json::from_value::<TrustTransitionFileWireV2>(v)
            .unwrap()
            .try_into_file()
    }

    #[test]
    fn every_kind_round_trips_and_keeps_its_digest() {
        for kind in [
            TrustTransitionKind::Genesis,
            TrustTransitionKind::Rotation,
            TrustTransitionKind::Recovery,
        ] {
            let f = file(kind);
            let text = serde_json::to_string(&TrustTransitionFileWireV2::from_file(&f)).unwrap();
            let back = serde_json::from_str::<TrustTransitionFileWireV2>(&text)
                .unwrap()
                .try_into_file()
                .unwrap();
            assert_eq!(back, f);
            assert_eq!(back.snapshot.validate(None), Ok(()));
            assert_eq!(
                snapshot_digest_v2(&back.snapshot),
                snapshot_digest_v2(&f.snapshot)
            );
        }
    }

    #[test]
    fn keys_use_the_amendment_spelling() {
        let v = json(&file(TrustTransitionKind::Rotation));
        let key = &v["snapshot"]["entries"][0]["pubkey"];
        assert_eq!(key["suite"], "slh-dsa-sha2-256s");
        assert_eq!(key["public_key"].as_str().unwrap().len(), 128);
        assert_eq!(v["format_version"], 2);
        assert_eq!(
            v["approvals"][0]["signature"].as_str().unwrap().len(),
            2 * TRUST_PQ_SIGNATURE_LEN
        );
    }

    #[test]
    fn rejects_another_suite_or_length_anywhere() {
        let paths: [&[&str]; 4] = [
            &["snapshot", "entries", "0", "pubkey"],
            &[
                "snapshot",
                "rotation_policies",
                "0",
                "policy",
                "signers",
                "1",
            ],
            &["snapshot", "recovery_keys", "0", "key"],
            &["approvals", "1", "signer"],
        ];
        for path in paths {
            let set = |v: &mut serde_json::Value, field: &str, value: serde_json::Value| {
                let mut cur = &mut *v;
                for p in path {
                    cur = match p.parse::<usize>() {
                        Ok(i) => &mut cur[i],
                        Err(_) => &mut cur[*p],
                    };
                }
                cur[field] = value;
            };
            let base = json(&file(TrustTransitionKind::Rotation));

            let mut v = base.clone();
            set(&mut v, "suite", "slh-dsa-sha2-256f".into());
            assert!(
                matches!(
                    decode(v),
                    Err(TrustWireV2Error::InvalidKey {
                        source: PqKeyError::UnsupportedSuite,
                        ..
                    })
                ),
                "{path:?}"
            );

            for len in [0, 63, 65] {
                let mut v = base.clone();
                set(&mut v, "public_key", "ab".repeat(len).into());
                assert!(
                    matches!(decode(v), Err(TrustWireV2Error::InvalidHex { len: 64, .. })),
                    "{path:?} {len}"
                );
            }
        }
    }

    #[test]
    fn rejects_uppercase_or_wrong_length_hex() {
        let base = json(&file(TrustTransitionKind::Rotation));

        let mut v = base.clone();
        let upper = v["snapshot"]["entries"][0]["pubkey"]["public_key"]
            .as_str()
            .unwrap()
            .to_uppercase();
        v["snapshot"]["entries"][0]["pubkey"]["public_key"] = upper.into();
        assert!(matches!(
            decode(v),
            Err(TrustWireV2Error::InvalidHex { .. })
        ));

        let mut v = base.clone();
        let sig = v["approvals"][0]["signature"].as_str().unwrap().to_owned();
        v["approvals"][0]["signature"] = sig[2..].to_owned().into();
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::InvalidHex {
                field: "approvals.signature",
                len: TRUST_PQ_SIGNATURE_LEN
            })
        );

        let mut v = base;
        v["snapshot"]["previous_snapshot_digest"] = "AB".repeat(32).into();
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::InvalidHex {
                field: "previous_snapshot_digest",
                len: 32
            })
        );
    }

    #[test]
    fn rejects_unknown_fields_and_duplicate_roles() {
        let base = json(&file(TrustTransitionKind::Rotation));

        let mut v = base.clone();
        v["approvals"][0]["key_id"] = "00".into();
        assert!(serde_json::from_value::<TrustTransitionFileWireV2>(v).is_err());

        let mut v = base.clone();
        v["snapshot"]["active_roles"] =
            serde_json::json!(["credential_authority", "credential_authority"]);
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::DuplicateRoleTag(
                "credential_authority".into()
            ))
        );

        let mut v = base;
        let dup = v["snapshot"]["recovery_keys"][0].clone();
        v["snapshot"]["recovery_keys"]
            .as_array_mut()
            .unwrap()
            .push(dup);
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::DuplicateRoleTag(
                "credential_authority".into()
            ))
        );
    }

    #[test]
    fn kind_specific_fields_must_match_the_kind() {
        let mut v = json(&file(TrustTransitionKind::Rotation));
        v["recovery_role"] = "credential_authority".into();
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::UnexpectedRecoveryFields { kind: "rotation" })
        );

        let mut v = json(&file(TrustTransitionKind::Recovery));
        v.as_object_mut().unwrap().remove("recovery_reason");
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::MissingRecoveryFields { kind: "recovery" })
        );

        let mut v = json(&file(TrustTransitionKind::Genesis));
        v.as_object_mut().unwrap().remove("genesis_approval_policy");
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::MissingGenesisApprovalPolicy)
        );

        let mut v = json(&file(TrustTransitionKind::Rotation));
        v["genesis_approval_policy"] =
            json(&file(TrustTransitionKind::Genesis))["genesis_approval_policy"].clone();
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::UnexpectedGenesisApprovalPolicy { kind: "rotation" })
        );
    }

    #[test]
    fn a_v1_file_does_not_decode() {
        let mut v = json(&file(TrustTransitionKind::Rotation));
        v["format_version"] = 1.into();
        assert_eq!(
            decode(v),
            Err(TrustWireV2Error::UnsupportedFileFormatVersion(1))
        );

        // A V1 key spelling ({x, y}) is not a V2 key.
        let mut v = json(&file(TrustTransitionKind::Rotation));
        v["snapshot"]["entries"][0]["pubkey"] = serde_json::json!({
            "x": "00".repeat(32),
            "y": "00".repeat(32),
        });
        assert!(serde_json::from_value::<TrustTransitionFileWireV2>(v).is_err());

        // A V1 snapshot number decodes as storage but `validate` refuses it.
        let mut v = json(&file(TrustTransitionKind::Rotation));
        v["snapshot"]["format_version"] = 1.into();
        let f = decode(v).unwrap();
        assert_eq!(
            f.snapshot.validate(None),
            Err(crate::trust_list::TrustListError::UnsupportedFormatVersion(
                1
            ))
        );
    }
}
