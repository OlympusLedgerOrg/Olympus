// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! What an operator sees of a node's trust list (`olympus-trust status` and
//! `accept`, ADR-0041 step 14). Read-only: it describes a chain that
//! [`super::load_accepted_chain`] has already verified. What the database holds
//! (`active`, `pending`) is kept apart from what a node start would make of it,
//! which comes from [`super::reconcile::forecast_startup`].

use std::collections::{BTreeMap, BTreeSet};

use olympus_crypto::trust_list::{project_role_v2, PqPubKey, TrustListSnapshotV2, TrustRole};

use super::config::TrustFreshnessConfig;
use super::reconcile::forecast_startup;
use super::scheduler::POLL_SECS;
use super::store::{check_activation_due, AcceptedChain, AcceptedLink, TrustTransitionError};

/// The rules a command judges a trust list under.
#[derive(Debug, Clone)]
pub struct TrustRules {
    pub production: bool,
    pub freshness: TrustFreshnessConfig,
}

/// A report, and the reasons the node would not serve this list as it stands.
#[derive(Debug, Default)]
pub struct ChainReport {
    pub lines: Vec<String>,
    pub problems: Vec<String>,
}

/// Unix seconds, then the same instant as UTC.
pub fn timestamp(secs: i64) -> String {
    match crate::time_compat::from_unix(secs) {
        Some(at) => format!("{secs} ({})", crate::time_compat::utc_secs_z(at)),
        None => secs.to_string(),
    }
}

fn key(key: &PqPubKey) -> String {
    format!("{} {}", key.suite, hex::encode(&key.public_key))
}

fn window(valid_from: i64, valid_until: i64) -> String {
    format!(
        "valid {} until {}",
        timestamp(valid_from),
        timestamp(valid_until)
    )
}

fn describe_link(state: &str, link: &AcceptedLink, lines: &mut Vec<String>) {
    lines.push(format!(
        "{state}: sequence {} ({})",
        link.sequence,
        link.kind.wire_tag()
    ));
    lines.push(format!("  snapshot_digest: {}", hex::encode(link.digest)));
    for (name, at) in [
        ("issued_at", link.snapshot.issued_at),
        ("activation_at", link.activation_at),
        ("expires_at", link.snapshot.expires_at),
    ] {
        lines.push(format!("  {name}: {}", timestamp(at)));
    }
}

/// Every active role's policy, recovery key and issuers.
fn describe_roles(snapshot: &TrustListSnapshotV2, lines: &mut Vec<String>) {
    for role in &snapshot.active_roles {
        lines.push(format!("  role {}:", role.wire_tag()));
        if let Some(policy) = snapshot.rotation_policies.get(role) {
            lines.push(format!(
                "    policy: {} {} of {}",
                policy.profile.wire_tag(),
                policy.threshold,
                policy.signers.len()
            ));
            lines.extend(
                policy
                    .signers
                    .iter()
                    .map(|k| format!("      signer {}", key(k))),
            );
        }
        if let Some(recovery) = snapshot.recovery_keys.get(role) {
            lines.push(format!("    recovery key: {}", key(recovery)));
        }
        for entry in snapshot.entries.iter().filter(|e| e.roles.contains(role)) {
            lines.push(format!("    issuer {}", key(&entry.pubkey)));
            lines.push(format!(
                "      {}",
                window(entry.valid_from, entry.valid_until)
            ));
        }
    }
}

/// What accepting `next` over `current` changes, for the operator to read
/// before confirming: the times, then every role either snapshot mentions.
pub fn successor_changes(current: &TrustListSnapshotV2, next: &TrustListSnapshotV2) -> Vec<String> {
    let mut lines = vec![format!(
        "sequence: {} -> {}",
        current.sequence, next.sequence
    )];
    for (name, was, is) in [
        ("issued_at", current.issued_at, next.issued_at),
        ("activation_at", current.activation_at, next.activation_at),
        ("expires_at", current.expires_at, next.expires_at),
    ] {
        lines.push(format!("{name}: {} -> {}", timestamp(was), timestamp(is)));
    }
    for role in TrustRole::ALL {
        let mentioned = |s: &TrustListSnapshotV2| {
            s.active_roles.contains(&role)
                || s.rotation_policies.contains_key(&role)
                || s.recovery_keys.contains_key(&role)
                || s.entries.iter().any(|e| e.roles.contains(&role))
        };
        if !mentioned(current) && !mentioned(next) {
            continue;
        }
        // The projection approvals are counted by, so a change this summary
        // could not name still never reads as "unchanged".
        if project_role_v2(current, role) == project_role_v2(next, role) {
            lines.push(format!("role {}: unchanged", role.wire_tag()));
        } else {
            lines.push(format!("role {}: CHANGED", role.wire_tag()));
            role_changes(current, next, role, &mut lines);
        }
    }
    lines
}

fn role_changes(
    current: &TrustListSnapshotV2,
    next: &TrustListSnapshotV2,
    role: TrustRole,
    lines: &mut Vec<String>,
) {
    match (
        current.active_roles.contains(&role),
        next.active_roles.contains(&role),
    ) {
        (false, true) => lines.push("  role becomes active".to_owned()),
        (true, false) => lines.push("  role is no longer active: it grants nothing".to_owned()),
        _ => {}
    }

    let policy = |s: &TrustListSnapshotV2| {
        s.rotation_policies.get(&role).map(|p| {
            format!(
                "{} {} of {}",
                p.profile.wire_tag(),
                p.threshold,
                p.signers.len()
            )
        })
    };
    let or_none = |text: Option<String>| text.unwrap_or_else(|| "none".to_owned());
    if policy(current) != policy(next) {
        lines.push(format!(
            "  policy: {} -> {}",
            or_none(policy(current)),
            or_none(policy(next))
        ));
    }
    let signers = |s: &TrustListSnapshotV2| -> BTreeSet<String> {
        s.rotation_policies
            .get(&role)
            .map(|p| p.signers.iter().map(key).collect())
            .unwrap_or_default()
    };
    let (was, is) = (signers(current), signers(next));
    lines.extend(was.difference(&is).map(|k| format!("  - signer {k}")));
    lines.extend(is.difference(&was).map(|k| format!("  + signer {k}")));

    let recovery = |s: &TrustListSnapshotV2| s.recovery_keys.get(&role).map(key);
    if recovery(current) != recovery(next) {
        lines.push(format!(
            "  recovery key: {} -> {}",
            or_none(recovery(current)),
            or_none(recovery(next))
        ));
    }

    let issuers = |s: &TrustListSnapshotV2| -> BTreeMap<String, String> {
        s.entries
            .iter()
            .filter(|e| e.roles.contains(&role))
            .map(|e| (key(&e.pubkey), window(e.valid_from, e.valid_until)))
            .collect()
    };
    let (was, is) = (issuers(current), issuers(next));
    for (issuer, old) in &was {
        match is.get(issuer) {
            None => lines.push(format!("  - issuer {issuer}\n      was {old}")),
            Some(new) if new != old => {
                lines.push(format!("  ~ issuer {issuer}\n      {old}\n      -> {new}"))
            }
            Some(_) => {}
        }
    }
    for (issuer, new) in is.iter().filter(|(k, _)| !was.contains_key(*k)) {
        lines.push(format!("  + issuer {issuer}\n      {new}"));
    }
}

/// Describe `chain` at `now`.
pub fn chain_report(chain: &AcceptedChain, now: i64, rules: &TrustRules) -> ChainReport {
    let mut report = ChainReport::default();
    if chain.links.is_empty() {
        report.lines.push(
            "no accepted genesis: the static OLYMPUS_*_PQ_TRUSTED_KEYS pins decide trust"
                .to_owned(),
        );
        return report;
    }
    if rules.production {
        report.problems.extend(rules.freshness.production_errors());
    }
    report
        .lines
        .push(format!("accepted transitions: {}", chain.links.len()));
    if let Some(active) = chain.active() {
        describe_link("active", active, &mut report.lines);
        describe_roles(&active.snapshot, &mut report.lines);
    } else {
        report.lines.push("active: none".to_owned());
    }

    let mut forecast = forecast_startup(chain, now, &rules.freshness, rules.production);
    let pending = &chain.links[chain.active_len()..];
    for (index, link) in pending.iter().enumerate() {
        describe_link("pending", link, &mut report.lines);
        if index < forecast.due {
            report.lines.push(format!(
                "  due: activates at the next start, or within {POLL_SECS} s on a node that is \
                 already serving this list"
            ));
        } else if index > forecast.due {
            report.lines.push(format!(
                "  waits for sequence {} to activate first",
                pending[forecast.due].sequence
            ));
        } else {
            // Not due yet: judge it as of its own activation time, so a link
            // that will be refused then is reported now.
            let not_yet = matches!(
                forecast.stopped_by,
                Some(TrustTransitionError::ActivationTimeNotReached { .. })
            );
            let reason = if not_yet {
                report.lines.push("  waits for activation_at".to_owned());
                check_activation_due(link, link.activation_at, &rules.freshness, rules.production)
                    .err()
            } else {
                forecast.stopped_by.take()
            };
            if let Some(reason) = reason {
                report.problems.push(format!(
                    "pending sequence {} cannot activate: {reason}",
                    link.sequence
                ));
            }
        }
    }
    match forecast.serves {
        Ok(sequence) => report.lines.push(format!(
            "a node started now would serve sequence {sequence}"
        )),
        Err(reason) => report
            .problems
            .push(format!("a node started now would serve no list: {reason}")),
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::FreshnessLimit;
    use olympus_crypto::trust_list::{
        RotationPolicy, RotationPolicyProfile, TrustTransitionKind, TrustedIssuerEntry,
        TRUST_PQ_PUBLIC_KEY_LEN,
    };
    use uuid::Uuid;

    fn rules(production: bool) -> TrustRules {
        TrustRules {
            production,
            freshness: TrustFreshnessConfig {
                max_age: FreshnessLimit::Limited(1_000),
                max_lifetime: FreshnessLimit::Limited(5_000),
            },
        }
    }

    fn link(sequence: u64, activated: bool, profile: RotationPolicyProfile) -> AcceptedLink {
        let role = TrustRole::CredentialAuthority;
        let pubkey = |b: u8| PqPubKey::slh_dsa_sha2_256s([b; TRUST_PQ_PUBLIC_KEY_LEN]);
        let issued_at = 10_000 + sequence as i64 * 100;
        AcceptedLink {
            candidate_id: Uuid::nil(),
            kind: TrustTransitionKind::Rotation,
            sequence,
            digest: [sequence as u8; 32],
            previous_digest: None,
            activation_at: issued_at + 50,
            snapshot: TrustListSnapshotV2 {
                format_version: 2,
                sequence,
                issued_at,
                expires_at: issued_at + 5_000,
                activation_at: issued_at + 50,
                previous_snapshot_digest: (sequence > 1).then_some([sequence as u8 - 1; 32]),
                active_roles: BTreeSet::from([role]),
                entries: vec![TrustedIssuerEntry {
                    pubkey: pubkey(0xAB),
                    roles: BTreeSet::from([role]),
                    valid_from: issued_at,
                    valid_until: issued_at + 5_000,
                }],
                rotation_policies: BTreeMap::from([(
                    role,
                    RotationPolicy {
                        profile,
                        signers: vec![pubkey(1), pubkey(2)],
                        threshold: 2,
                    },
                )]),
                recovery_keys: BTreeMap::from([(role, pubkey(3))]),
            },
            activated,
        }
    }

    const PRODUCTION: RotationPolicyProfile = RotationPolicyProfile::Production;

    #[test]
    fn a_healthy_chain_names_its_issuers_and_its_due_successor() {
        let chain = AcceptedChain {
            links: vec![link(1, true, PRODUCTION), link(2, false, PRODUCTION)],
        };
        let report = chain_report(&chain, 10_249, &rules(true));
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        let text = report.lines.join("\n");
        assert!(text.contains("active: sequence 1 (rotation)"));
        assert!(text.contains("pending: sequence 2 (rotation)"));
        assert!(text.contains("policy: production 2 of 2"));
        assert!(text.contains(&"ab".repeat(TRUST_PQ_PUBLIC_KEY_LEN)));
        assert!(!text.contains("due:"), "not due one second early");
        let due = chain_report(&chain, 10_250, &rules(true));
        assert!(due.lines.iter().any(|l| l.contains("due:")));
    }

    /// The report's problems and its text, under production rules.
    fn judged(links: Vec<AcceptedLink>, now: i64) -> (Vec<String>, String) {
        let report = chain_report(&AcceptedChain { links }, now, &rules(true));
        (report.problems, report.lines.join("\n"))
    }

    #[test]
    fn a_due_genesis_is_not_active_yet_but_a_start_would_serve_it() {
        let genesis = || vec![link(1, false, PRODUCTION)];
        let (problems, text) = judged(genesis(), 10_150);
        assert!(problems.is_empty(), "{problems:?}");
        assert!(text.contains("active: none"), "{text}");
        assert!(text.contains("  due: "), "{text}");
        assert!(text.contains("would serve sequence 1"), "{text}");

        // One second earlier nothing is due, so a start would serve nothing.
        let (problems, text) = judged(genesis(), 10_149);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("would serve no list"), "{problems:?}");
        assert!(text.contains("waits for activation_at"), "{text}");
    }

    #[test]
    fn a_due_successor_replaces_a_stale_active_snapshot() {
        // Sequence 1 passed the maximum age at 11_101; sequence 2 has not.
        let links = vec![link(1, true, PRODUCTION), link(2, false, PRODUCTION)];
        let (problems, text) = judged(links, 11_101);
        assert!(problems.is_empty(), "{problems:?}");
        assert!(text.contains("active: sequence 1"), "{text}");
        assert!(text.contains("would serve sequence 2"), "{text}");
    }

    #[test]
    fn a_blocked_successor_holds_back_the_healthy_ones_behind_it() {
        // Sequence 2 is too old to activate at 11_201; sequence 3 is not, but
        // it can only follow 2, so nothing is due and stale 1 stays Active.
        let links = vec![
            link(1, true, PRODUCTION),
            link(2, false, PRODUCTION),
            link(3, false, PRODUCTION),
        ];
        let (problems, text) = judged(links, 11_201);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("pending sequence 2 cannot activate"));
        assert!(problems[0].contains("OLYMPUS_TRUST_LIST_MAX_AGE_SECS"));
        assert!(problems[1].contains("would serve no list"), "{problems:?}");
        assert!(text.contains("waits for sequence 2 to activate first"));
        assert!(!text.contains("due:"), "{text}");
    }

    #[test]
    fn each_reason_a_node_would_refuse_the_list_is_named() {
        let problem = |chain: Vec<AcceptedLink>, now, rules: &TrustRules| {
            let report = chain_report(&AcceptedChain { links: chain }, now, rules);
            assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
            report.problems[0].clone()
        };
        let active = || vec![link(1, true, PRODUCTION)];
        let stale = problem(active(), 11_101, &rules(true));
        assert!(stale.contains("OLYMPUS_TRUST_LIST_MAX_AGE_SECS"), "{stale}");

        let local = || {
            let mut links = active();
            links.push(link(2, false, RotationPolicyProfile::LocalOnly));
            links
        };
        let refused = problem(local(), 10_210, &rules(true));
        assert!(refused.contains("pending sequence 2 cannot activate"));
        assert!(refused.contains("local_only"), "{refused}");
        let relaxed = chain_report(&AcceptedChain { links: local() }, 10_210, &rules(false));
        assert!(relaxed.problems.is_empty(), "{:?}", relaxed.problems);

        let mut unset = rules(true);
        unset.freshness.max_age = FreshnessLimit::Unset;
        let missing = problem(active(), 10_110, &unset);
        assert!(missing.contains("is required in production"), "{missing}");
    }
    #[test]
    fn a_successor_names_every_change_and_every_unchanged_role() {
        let pubkey = |b: u8| PqPubKey::slh_dsa_sha2_256s([b; TRUST_PQ_PUBLIC_KEY_LEN]);
        let hex = |b: u8| hex::encode([b; TRUST_PQ_PUBLIC_KEY_LEN]);
        let credential = TrustRole::CredentialAuthority;
        let checkpoint = TrustRole::CheckpointAuthority;
        let mut current = link(1, true, PRODUCTION).snapshot;
        // A second role that only the predecessor's window change leaves alone.
        current.active_roles.insert(checkpoint);
        let policy = current.rotation_policies[&credential].clone();
        current.rotation_policies.insert(checkpoint, policy);
        current.recovery_keys.insert(checkpoint, pubkey(4));

        let same = successor_changes(&current, &current).join("\n");
        assert!(same.contains("role credential_authority: unchanged"));
        assert!(same.contains("role checkpoint_authority: unchanged"));
        assert!(!same.contains("CHANGED"), "{same}");
        assert!(!same.contains("revocation_authority"), "{same}");

        let mut next = current.clone();
        next.sequence = 2;
        next.entries[0].valid_until -= 1;
        next.entries.push(TrustedIssuerEntry {
            pubkey: pubkey(0xCD),
            ..next.entries[0].clone()
        });
        next.recovery_keys.insert(credential, pubkey(5));
        let policy = next.rotation_policies.get_mut(&credential).expect("policy");
        policy.signers = vec![pubkey(1), pubkey(6), pubkey(7)];
        next.active_roles.remove(&checkpoint);
        let text = successor_changes(&current, &next).join("\n");
        for expected in [
            "sequence: 1 -> 2".to_owned(),
            "role credential_authority: CHANGED".to_owned(),
            "policy: production 2 of 2 -> production 2 of 3".to_owned(),
            format!("- signer slh-dsa-sha2-256s {}", hex(2)),
            format!("+ signer slh-dsa-sha2-256s {}", hex(6)),
            format!("recovery key: slh-dsa-sha2-256s {}", hex(3)),
            format!("~ issuer slh-dsa-sha2-256s {}", hex(0xAB)),
            format!("+ issuer slh-dsa-sha2-256s {}", hex(0xCD)),
            "role checkpoint_authority: CHANGED".to_owned(),
            "role is no longer active".to_owned(),
        ] {
            assert!(text.contains(&expected), "missing {expected:?} in {text}");
        }
        assert!(!text.contains(&format!("signer slh-dsa-sha2-256s {}", hex(1))));

        next.entries.remove(0);
        let text = successor_changes(&current, &next).join("\n");
        assert!(text.contains(&format!("- issuer slh-dsa-sha2-256s {}", hex(0xAB))));
    }
}
