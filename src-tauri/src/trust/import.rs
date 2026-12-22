// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0041 legacy pin import (implementation step 7): turn the static
//! `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` and `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`
//! pins into issuer entries of an unsigned genesis file, which then goes
//! through `olympus-trust inspect`, `sign` and `init-genesis` like any other.
//!
//! Rules, each enforced here:
//!
//! * **Pins parse exactly as verification parses them.** The same parsers
//!   run, so a pin whose label is not its key's ID, an unknown credential
//!   role, or `valid_from > valid_until` rejects the whole import.
//! * **Windows are materialised and bounded** (ADR-0041 §1: legacy entries
//!   may omit windows only as import input). A pin window is inclusive at
//!   both ends; a snapshot entry is `valid_from <= t < valid_until`, so the
//!   end becomes `valid_until + 1`. Each window is then clamped to the
//!   template's `[issued_at, expires_at]`, an open end taking that bound.
//!   Trust before genesis is dropped, not carried: the pre-v1 database is
//!   wiped at v1 (the greenfield disposition ADR-0030 records), so no
//!   pre-genesis artifact needs to keep verifying. A pin
//!   whose window ends before `issued_at` or starts at or after
//!   `expires_at` is dropped and reported.
//! * **Roles only narrow.** A checkpoint pin becomes `checkpoint_authority`;
//!   a credential pin keeps its roles. Roles the template does not activate
//!   are left out (an inactive role grants nothing, ADR-0041 §1), and a pin
//!   left with no active role is dropped. Both are reported. The importer
//!   never adds an active role, rotation policy or recovery key: those come
//!   from the template.
//! * **`cosign_credential_types` stays in the environment.** It is this
//!   node's local co-signing policy, not trust, and a snapshot has no field
//!   for it; the report names every pin that carries it.
//! * **No silent merge.** A key that appears twice (in both pin sets, or
//!   already in the template) is refused for the operator to resolve, and so
//!   is a label repeated inside one pin variable, which the map-based pin
//!   parsers would otherwise collapse to its last value without a report.
//! * **Template is an unsigned genesis file** (kind genesis, sequence 1, no
//!   previous snapshot digest, no approvals), since imported entries change
//!   the snapshot every approval signs, and installation refuses any other
//!   genesis shape. The result must pass snapshot
//!   validation; freshness is checked later by `verify` and staging.
//!
//! ADR-0041 §8 also requires that compatibility import is explicitly
//! enabled, warns prominently and is prohibited for the production ceremony.
//! Those are the job of the CLI command that calls this, added in a
//! separate PR; until it lands, nothing calls [`import_pins`] outside
//! tests. An accepted genesis makes a second import useless because
//! `init-genesis` refuses any node with an accepted chain. A production
//! refusal there would not be origin provenance: an imported file is an
//! ordinary V2 genesis file, and nothing at acceptance can tell it from one
//! written by hand.
//!
//! Importing does not move live trust. Until ADR-0041 step 6, verification
//! still reads the pin variables, so an imported genesis governs only
//! reconciliation and activation, and the pins must stay configured.

use std::collections::{BTreeMap, BTreeSet};

use olympus_crypto::trust_list::{
    PqPubKey, TrustListError, TrustRole, TrustTransitionKind, TrustedIssuerEntry,
};
use olympus_crypto::trust_wire_v2::TrustTransitionFileV2;

/// Which pin variable a pin came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinSource {
    Credential,
    Checkpoint,
}

impl PinSource {
    pub fn variable(self) -> &'static str {
        match self {
            PinSource::Credential => "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS",
            PinSource::Checkpoint => "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS",
        }
    }
}

/// What happened to one pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinOutcome {
    /// Added as an issuer entry with this window (`valid_until` exclusive).
    Imported {
        valid_from: i64,
        valid_until: i64,
        /// The pin started before `issued_at` or had no start.
        clamped_start: bool,
        /// The pin ended after `expires_at` or had no end.
        clamped_end: bool,
    },
    /// The pin's window does not overlap the snapshot's lifetime.
    DroppedOutsideLifetime,
    /// None of the pin's roles is active in the template.
    DroppedNoActiveRole,
}

/// One line of the import report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinReport {
    pub source: PinSource,
    /// The pin's label: the key ID of its key, lowercase hex.
    pub key_id: String,
    /// Roles the entry grants (empty when dropped).
    pub roles: BTreeSet<TrustRole>,
    /// Pin roles left out because the template does not activate them.
    pub inactive_roles: BTreeSet<TrustRole>,
    pub outcome: PinOutcome,
    /// Left in `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`; not imported.
    pub cosign_credential_types: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PinImport {
    pub file: TrustTransitionFileV2,
    pub report: Vec<PinReport>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PinImportError {
    #[error("the template is a {0} file; pin import needs an unsigned genesis file")]
    NotGenesis(&'static str),
    #[error(
        "the template's snapshot is sequence {sequence}{predecessor}; a genesis snapshot is \
         sequence 1 with no previous snapshot digest"
    )]
    NotGenesisSnapshot {
        sequence: u64,
        predecessor: &'static str,
    },
    #[error(
        "the template carries {0} approval(s); imported entries change the snapshot they sign, \
         so start from an unsigned template"
    )]
    TemplateSigned(usize),
    #[error("no pins to import")]
    NoPins,
    #[error("{variable}: {reason}")]
    InvalidPins {
        variable: &'static str,
        reason: String,
    },
    #[error(
        "pin {label} appears more than once in {variable}; only the last would be read, \
         so resolve the duplicate before importing"
    )]
    RepeatedLabel {
        variable: &'static str,
        label: String,
    },
    #[error(
        "public key {key_id} ({variable}) is already in the template or the other pin set; \
         resolve the duplicate before importing"
    )]
    DuplicateKey {
        variable: &'static str,
        key_id: String,
    },
    #[error("the imported snapshot is invalid: {0}")]
    Snapshot(#[from] TrustListError),
}

/// One parsed pin, source-neutral. The window is inclusive at both ends.
struct LegacyPin {
    source: PinSource,
    key_id: String,
    public_key: [u8; olympus_crypto::trust_list::TRUST_PQ_PUBLIC_KEY_LEN],
    roles: BTreeSet<TrustRole>,
    valid_from: Option<i64>,
    valid_until: Option<i64>,
    cosign_credential_types: Vec<String>,
}

/// The first label that occurs twice at the top level of a pin variable's
/// JSON object. Both pin parsers read into a map, where a repeated label
/// silently keeps only its last value; verification reads them the same way,
/// but an import must not drop a window or role set without a report. Input
/// that is not a JSON object is left for the real parser to refuse.
fn repeated_label(config: &str) -> Option<String> {
    use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
    struct FirstRepeat;
    impl<'de> Visitor<'de> for FirstRepeat {
        type Value = Option<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object of pins")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut seen = BTreeSet::new();
            let mut repeat = None;
            while let Some(label) = map.next_key::<String>()? {
                map.next_value::<IgnoredAny>()?;
                if repeat.is_none() && !seen.insert(label.clone()) {
                    repeat = Some(label);
                }
            }
            Ok(repeat)
        }
    }
    serde_json::Deserializer::from_str(config)
        .deserialize_map(FirstRepeat)
        .ok()
        .flatten()
}

fn refuse_repeated_label(config: &str, source: PinSource) -> Result<(), PinImportError> {
    match repeated_label(config) {
        Some(label) => Err(PinImportError::RepeatedLabel {
            variable: source.variable(),
            label,
        }),
        None => Ok(()),
    }
}

fn credential_pins(config: &str) -> Result<Vec<LegacyPin>, PinImportError> {
    refuse_repeated_label(config, PinSource::Credential)?;
    let pins = crate::api::credentials::pq::parse_pins_for_import(config).map_err(|reason| {
        PinImportError::InvalidPins {
            variable: PinSource::Credential.variable(),
            reason,
        }
    })?;
    Ok(pins
        .into_iter()
        .map(|pin| LegacyPin {
            source: PinSource::Credential,
            key_id: hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(&pin.public_key)),
            public_key: pin.public_key,
            roles: pin.roles.into_iter().collect(),
            valid_from: pin.valid_from,
            valid_until: pin.valid_until,
            cosign_credential_types: pin.cosign_credential_types,
        })
        .collect())
}

fn checkpoint_pins(config: &str) -> Result<Vec<LegacyPin>, PinImportError> {
    refuse_repeated_label(config, PinSource::Checkpoint)?;
    let pins =
        crate::anchoring::checkpoint_pq::parse_pins_for_import(config).map_err(|reason| {
            PinImportError::InvalidPins {
                variable: PinSource::Checkpoint.variable(),
                reason,
            }
        })?;
    Ok(pins
        .into_iter()
        .map(|(public_key, window)| LegacyPin {
            source: PinSource::Checkpoint,
            key_id: hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(
                &public_key,
            )),
            public_key,
            roles: BTreeSet::from([TrustRole::CheckpointAuthority]),
            valid_from: window.valid_from,
            valid_until: window.valid_until,
            cosign_credential_types: Vec::new(),
        })
        .collect())
}

/// The snapshot window for an inclusive pin window, clamped to
/// `[issued_at, expires_at]`; `None` when nothing of it is left.
fn bounded_window(
    pin_from: Option<i64>,
    pin_until: Option<i64>,
    issued_at: i64,
    expires_at: i64,
) -> Option<(i64, i64, bool, bool)> {
    let clamped_start = pin_from.is_none_or(|from| from < issued_at);
    let valid_from = pin_from.map_or(issued_at, |from| from.max(issued_at));
    // Inclusive -> exclusive. `i64::MAX` saturates: it is past any
    // `expires_at`, so the clamp below decides the end either way.
    let end = pin_until.map(|until| until.saturating_add(1));
    let clamped_end = end.is_none_or(|end| end > expires_at);
    let valid_until = end.map_or(expires_at, |end| end.min(expires_at));
    (valid_from < valid_until).then_some((valid_from, valid_until, clamped_start, clamped_end))
}

/// Import the given pin variables' values into `template`. `None` skips a
/// variable; a blank value imports nothing from it.
pub fn import_pins(
    template: &TrustTransitionFileV2,
    credential_config: Option<&str>,
    checkpoint_config: Option<&str>,
) -> Result<PinImport, PinImportError> {
    if template.kind != TrustTransitionKind::Genesis {
        return Err(PinImportError::NotGenesis(template.kind.wire_tag()));
    }
    if template.snapshot.sequence != 1 || template.snapshot.previous_snapshot_digest.is_some() {
        return Err(PinImportError::NotGenesisSnapshot {
            sequence: template.snapshot.sequence,
            predecessor: if template.snapshot.previous_snapshot_digest.is_some() {
                " with a previous snapshot digest"
            } else {
                ""
            },
        });
    }
    if !template.approvals.is_empty() {
        return Err(PinImportError::TemplateSigned(template.approvals.len()));
    }
    let mut pins = Vec::new();
    if let Some(config) = credential_config {
        pins.extend(credential_pins(config)?);
    }
    if let Some(config) = checkpoint_config {
        pins.extend(checkpoint_pins(config)?);
    }
    if pins.is_empty() {
        return Err(PinImportError::NoPins);
    }

    let mut file = template.clone();
    let snapshot = &mut file.snapshot;
    let mut seen: BTreeMap<PqPubKey, ()> = snapshot
        .entries
        .iter()
        .map(|entry| (entry.pubkey.clone(), ()))
        .collect();
    let mut report = Vec::with_capacity(pins.len());
    for pin in pins {
        let pubkey = PqPubKey::slh_dsa_sha2_256s(pin.public_key);
        if seen.insert(pubkey.clone(), ()).is_some() {
            return Err(PinImportError::DuplicateKey {
                variable: pin.source.variable(),
                key_id: pin.key_id,
            });
        }
        let (roles, inactive_roles): (BTreeSet<_>, BTreeSet<_>) = pin
            .roles
            .iter()
            .partition(|role| snapshot.active_roles.contains(role));
        let outcome = if roles.is_empty() {
            PinOutcome::DroppedNoActiveRole
        } else {
            match bounded_window(
                pin.valid_from,
                pin.valid_until,
                snapshot.issued_at,
                snapshot.expires_at,
            ) {
                None => PinOutcome::DroppedOutsideLifetime,
                Some((valid_from, valid_until, clamped_start, clamped_end)) => {
                    snapshot.entries.push(TrustedIssuerEntry {
                        pubkey,
                        roles: roles.clone(),
                        valid_from,
                        valid_until,
                    });
                    PinOutcome::Imported {
                        valid_from,
                        valid_until,
                        clamped_start,
                        clamped_end,
                    }
                }
            }
        };
        let imported = matches!(outcome, PinOutcome::Imported { .. });
        report.push(PinReport {
            source: pin.source,
            key_id: pin.key_id,
            roles: if imported { roles } else { BTreeSet::new() },
            inactive_roles,
            outcome,
            cosign_credential_types: pin.cosign_credential_types,
        });
    }
    snapshot.validate(None)?;
    Ok(PinImport { file, report })
}

#[cfg(test)]
mod tests {
    use super::*;
    use olympus_crypto::trust_list::{
        GenesisApprovalPolicy, RotationPolicy, RotationPolicyProfile, TrustListSnapshotV2,
        TRUST_PQ_PUBLIC_KEY_LEN, TRUST_SNAPSHOT_FORMAT_VERSION_V2,
    };

    const ISSUED: i64 = 1_800_000_000;
    const EXPIRES: i64 = ISSUED + 90_000;

    fn key(byte: u8) -> PqPubKey {
        PqPubKey::slh_dsa_sha2_256s([byte; TRUST_PQ_PUBLIC_KEY_LEN])
    }

    /// A template activating `roles`, each with its own policy and recovery
    /// key, and no issuers: coverage must come from the imported pins.
    fn template(roles: &[TrustRole]) -> TrustTransitionFileV2 {
        let policy = |base: u8| RotationPolicy {
            profile: RotationPolicyProfile::Production,
            signers: vec![key(base), key(base + 1)],
            threshold: 2,
        };
        TrustTransitionFileV2 {
            kind: TrustTransitionKind::Genesis,
            snapshot: TrustListSnapshotV2 {
                format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
                sequence: 1,
                issued_at: ISSUED,
                expires_at: EXPIRES,
                activation_at: ISSUED + 500,
                previous_snapshot_digest: None,
                active_roles: roles.iter().copied().collect(),
                entries: Vec::new(),
                rotation_policies: roles
                    .iter()
                    .enumerate()
                    .map(|(i, role)| (*role, policy(100 + 2 * i as u8)))
                    .collect(),
                recovery_keys: roles
                    .iter()
                    .enumerate()
                    .map(|(i, role)| (*role, key(200 + i as u8)))
                    .collect(),
            },
            approvals: Vec::new(),
            recovery: None,
            genesis_approval_policy: Some(GenesisApprovalPolicy {
                profile: RotationPolicyProfile::Production,
                signers: vec![key(90), key(91)],
                threshold: 2,
            }),
        }
    }

    fn credential_label(pk: &[u8; TRUST_PQ_PUBLIC_KEY_LEN]) -> String {
        hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(pk))
    }

    fn checkpoint_label(pk: &[u8; TRUST_PQ_PUBLIC_KEY_LEN]) -> String {
        hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(pk))
    }

    #[test]
    fn windows_are_made_exclusive_and_clamped_to_the_snapshot_lifetime() {
        let (a, b) = ([1u8; 64], [2u8; 64]);
        // `a`: open-ended plain-hex pin. `b`: starts before genesis and ends
        // (inclusive) inside the lifetime.
        let credential = serde_json::json!({
            credential_label(&a): hex::encode(a),
            credential_label(&b): {
                "public_key": hex::encode(b),
                "roles": ["credential_authority"],
                "valid_from": ISSUED - 10_000,
                "valid_until": ISSUED + 1_000,
            },
        })
        .to_string();
        let roles = [
            TrustRole::CredentialAuthority,
            TrustRole::RevocationAuthority,
        ];
        let out = import_pins(&template(&roles), Some(&credential), None).expect("imports");

        let by_key: BTreeMap<_, _> = out.report.iter().map(|r| (r.key_id.clone(), r)).collect();
        let ra = by_key[&credential_label(&a)];
        assert_eq!(
            ra.outcome,
            PinOutcome::Imported {
                valid_from: ISSUED,
                valid_until: EXPIRES,
                clamped_start: true,
                clamped_end: true,
            }
        );
        // A plain-hex pin holds all three credential roles; the template
        // does not activate federation_authority, so that role is left out.
        assert_eq!(ra.roles, BTreeSet::from(roles));
        assert_eq!(
            ra.inactive_roles,
            BTreeSet::from([TrustRole::FederationAuthority])
        );
        let rb = by_key[&credential_label(&b)];
        assert_eq!(
            rb.outcome,
            PinOutcome::Imported {
                valid_from: ISSUED,
                // Inclusive ISSUED + 1000 is exclusive ISSUED + 1001.
                valid_until: ISSUED + 1_001,
                clamped_start: true,
                clamped_end: false,
            }
        );
        // The entries in the file match the report.
        let entry = out
            .file
            .snapshot
            .entries
            .iter()
            .find(|e| e.pubkey == PqPubKey::slh_dsa_sha2_256s(b))
            .expect("entry for b");
        assert_eq!(
            (entry.valid_from, entry.valid_until),
            (ISSUED, ISSUED + 1_001)
        );
        assert_eq!(
            entry.roles,
            BTreeSet::from([TrustRole::CredentialAuthority])
        );
    }

    #[test]
    fn checkpoint_pins_become_checkpoint_authority_and_cosign_types_stay_behind() {
        let (c, k) = ([3u8; 64], [4u8; 64]);
        let credential = serde_json::json!({
            credential_label(&c): {
                "public_key": hex::encode(c),
                "roles": ["credential_authority"],
                "cosign_credential_types": ["press"],
            },
        })
        .to_string();
        let checkpoint = serde_json::json!({ checkpoint_label(&k): hex::encode(k) }).to_string();
        let roles = [
            TrustRole::CredentialAuthority,
            TrustRole::CheckpointAuthority,
        ];
        let out =
            import_pins(&template(&roles), Some(&credential), Some(&checkpoint)).expect("imports");

        let rk = out
            .report
            .iter()
            .find(|r| r.source == PinSource::Checkpoint)
            .expect("checkpoint pin");
        assert_eq!(rk.key_id, checkpoint_label(&k));
        assert_eq!(rk.roles, BTreeSet::from([TrustRole::CheckpointAuthority]));
        let rc = out
            .report
            .iter()
            .find(|r| r.source == PinSource::Credential)
            .expect("credential pin");
        assert_eq!(rc.cosign_credential_types, vec!["press".to_owned()]);
        // The snapshot carries no co-signing policy: same entry fields as a
        // pin without it.
        assert_eq!(out.file.snapshot.entries.len(), 2);
    }

    #[test]
    fn pins_outside_the_lifetime_or_without_an_active_role_are_dropped() {
        let (live, old, late, fed) = ([5u8; 64], [6u8; 64], [7u8; 64], [8u8; 64]);
        let pin = |pk: [u8; 64], roles: &[&str], from: Option<i64>, until: Option<i64>| {
            serde_json::json!({
                "public_key": hex::encode(pk),
                "roles": roles,
                "valid_from": from,
                "valid_until": until,
            })
        };
        let credential = serde_json::json!({
            credential_label(&live): pin(live, &["credential_authority"], None, None),
            // Ends (inclusive) one second before issued_at: nothing left.
            credential_label(&old): pin(old, &["credential_authority"], None, Some(ISSUED - 1)),
            // Starts at expires_at: the exclusive end leaves nothing.
            credential_label(&late): pin(late, &["credential_authority"], Some(EXPIRES), None),
            credential_label(&fed): pin(fed, &["federation_authority"], None, None),
        })
        .to_string();
        let out = import_pins(
            &template(&[TrustRole::CredentialAuthority]),
            Some(&credential),
            None,
        )
        .expect("imports");
        let outcome = |pk: &[u8; 64]| {
            out.report
                .iter()
                .find(|r| r.key_id == credential_label(pk))
                .map(|r| r.outcome.clone())
                .expect("reported")
        };
        assert!(matches!(outcome(&live), PinOutcome::Imported { .. }));
        assert_eq!(outcome(&old), PinOutcome::DroppedOutsideLifetime);
        assert_eq!(outcome(&late), PinOutcome::DroppedOutsideLifetime);
        assert_eq!(outcome(&fed), PinOutcome::DroppedNoActiveRole);
        assert_eq!(out.file.snapshot.entries.len(), 1);
    }

    #[test]
    fn a_mislabelled_pin_rejects_the_import() {
        let (a, b) = ([9u8; 64], [10u8; 64]);
        // `a`'s key under `b`'s key ID.
        let credential = serde_json::json!({ credential_label(&b): hex::encode(a) }).to_string();
        let err = import_pins(
            &template(&[TrustRole::CredentialAuthority]),
            Some(&credential),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(&err, PinImportError::InvalidPins { variable, reason }
                if *variable == "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS"
                    && reason.contains("not the key ID")),
            "{err}"
        );
        // A checkpoint key ID is a different hash: a credential label on a
        // checkpoint pin is refused too.
        let checkpoint = serde_json::json!({ credential_label(&a): hex::encode(a) }).to_string();
        let err = import_pins(
            &template(&[TrustRole::CheckpointAuthority]),
            None,
            Some(&checkpoint),
        )
        .unwrap_err();
        assert!(
            matches!(&err, PinImportError::InvalidPins { variable, reason }
                if *variable == "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS"
                    && reason.contains("not the key ID")),
            "{err}"
        );
    }

    #[test]
    fn duplicates_signed_templates_and_uncovered_roles_are_refused() {
        let k = [11u8; 64];
        let credential = serde_json::json!({ credential_label(&k): hex::encode(k) }).to_string();
        let checkpoint = serde_json::json!({ checkpoint_label(&k): hex::encode(k) }).to_string();
        let both = template(&[
            TrustRole::CredentialAuthority,
            TrustRole::CheckpointAuthority,
        ]);
        // The same key in both pin sets.
        assert!(matches!(
            import_pins(&both, Some(&credential), Some(&checkpoint)),
            Err(PinImportError::DuplicateKey { variable, .. })
                if variable == "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS"
        ));

        // A template that already signs something cannot take new entries.
        let mut signed = template(&[TrustRole::CredentialAuthority]);
        let signer = olympus_crypto::signature_envelope::SlhDsaSigningKey::from_seeds(
            &[1; 32], &[2; 32], &[3; 32],
        );
        signed.approvals.push(
            olympus_crypto::trust_approval::sign_trust_approval_v2(
                &signer,
                olympus_crypto::trust_approval::TrustApprovalKind::Genesis,
                &[0; 32],
                &[0x42; 32],
            )
            .expect("sign"),
        );
        assert_eq!(
            import_pins(&signed, Some(&credential), None).unwrap_err(),
            PinImportError::TemplateSigned(1)
        );

        // An active role no pin covers fails snapshot validation.
        let err = import_pins(&both, Some(&credential), None).unwrap_err();
        assert_eq!(
            err,
            PinImportError::Snapshot(TrustListError::RoleNotCovered("checkpoint_authority"))
        );

        // Nothing to import at all.
        assert_eq!(
            import_pins(&both, Some("  "), None).unwrap_err(),
            PinImportError::NoPins
        );
    }

    #[test]
    fn a_label_repeated_inside_one_pin_variable_is_refused() {
        let k = [12u8; 64];
        let checkpoint_only = template(&[TrustRole::CheckpointAuthority]);
        let (label, pk) = (checkpoint_label(&k), hex::encode(k));
        // Each value alone imports; the second narrows the window. A map
        // parse keeps only the second, so the first would vanish unreported.
        let once = format!(r#"{{"{label}": "{pk}"}}"#);
        assert!(import_pins(&checkpoint_only, None, Some(&once)).is_ok());
        let windowed = format!(
            r#"{{"public_key": "{pk}", "valid_until": {}}}"#,
            ISSUED + 1_000
        );
        assert!(import_pins(
            &checkpoint_only,
            None,
            Some(&format!(r#"{{"{label}": {windowed}}}"#))
        )
        .is_ok());
        let twice = format!(r#"{{"{label}": "{pk}", "{label}": {windowed}}}"#);
        assert_eq!(
            import_pins(&checkpoint_only, None, Some(&twice)).unwrap_err(),
            PinImportError::RepeatedLabel {
                variable: "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS",
                label: label.clone(),
            }
        );

        let credential_only = template(&[TrustRole::CredentialAuthority]);
        let label = credential_label(&k);
        let twice = format!(r#"{{"{label}": "{pk}", "{label}": "{pk}"}}"#);
        assert_eq!(
            import_pins(&credential_only, Some(&twice), None).unwrap_err(),
            PinImportError::RepeatedLabel {
                variable: "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS",
                label: label.clone(),
            }
        );

        // The same label spelt with JSON escapes is the same key once
        // decoded, so it is a repeat too; on its own it imports.
        let escaped: String = label
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect();
        let alone = format!(r#"{{"{escaped}": "{pk}"}}"#);
        assert!(import_pins(&credential_only, Some(&alone), None).is_ok());
        let spelt_twice = format!(r#"{{"{label}": "{pk}", "{escaped}": "{pk}"}}"#);
        assert_eq!(
            import_pins(&credential_only, Some(&spelt_twice), None).unwrap_err(),
            PinImportError::RepeatedLabel {
                variable: "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS",
                label,
            }
        );

        // Blank values still mean "no pins", not a parse error.
        assert_eq!(
            import_pins(&credential_only, Some(""), Some(" \n")).unwrap_err(),
            PinImportError::NoPins
        );
    }

    #[test]
    fn a_template_that_is_not_the_genesis_snapshot_is_refused() {
        let k = [13u8; 64];
        let pins = serde_json::json!({ credential_label(&k): hex::encode(k) }).to_string();
        let genesis = template(&[TrustRole::CredentialAuthority]);
        assert!(import_pins(&genesis, Some(&pins), None).is_ok());

        // Kind genesis but a later sequence: snapshot validation allows the
        // pair, installation does not, so the import must refuse it.
        let mut later = genesis.clone();
        later.snapshot.sequence = 2;
        later.snapshot.previous_snapshot_digest = Some([7; 32]);
        assert_eq!(
            import_pins(&later, Some(&pins), None).unwrap_err(),
            PinImportError::NotGenesisSnapshot {
                sequence: 2,
                predecessor: " with a previous snapshot digest",
            }
        );
        let mut orphan = genesis.clone();
        orphan.snapshot.previous_snapshot_digest = Some([7; 32]);
        assert!(matches!(
            import_pins(&orphan, Some(&pins), None).unwrap_err(),
            PinImportError::NotGenesisSnapshot { sequence: 1, .. }
        ));
        let mut unlinked = genesis;
        unlinked.snapshot.sequence = 3;
        assert_eq!(
            import_pins(&unlinked, Some(&pins), None).unwrap_err(),
            PinImportError::NotGenesisSnapshot {
                sequence: 3,
                predecessor: "",
            }
        );
    }
}
