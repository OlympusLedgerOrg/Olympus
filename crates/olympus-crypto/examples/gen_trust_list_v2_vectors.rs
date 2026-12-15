// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate `verifiers/test_vectors/trust_list_v2_vectors.json`, the shared
//! fixture for the ADR-0041 amendment 1 (post-quantum keys) trust list:
//! the V2 snapshot body and digest, every role projection, and the genesis,
//! rotation and recovery approval messages.
//!
//! Run: `cargo run -p olympus-crypto --example gen_trust_list_v2_vectors --features trust-list`
//!
//! Keys are 64 bytes of BLAKE3 output over fixed labels: the digests only
//! frame public-key bytes, so no SLH-DSA key generation is needed and two runs
//! write an identical file. Each case carries its inputs in plain JSON so a
//! reader in another language rebuilds the snapshot without this crate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use olympus_crypto::trust_list::{
    canonical_genesis_approval_policy_v2, canonical_snapshot_body_v2, genesis_approval_message_v2,
    project_role_v2, snapshot_digest_v2, trust_recovery_message_v2, trust_rotation_message_v2,
    GenesisApprovalPolicy, PqPubKey, RecoveryReason, RotationPolicy, RotationPolicyProfile,
    TrustListSnapshotV2, TrustRole, TrustedIssuerEntry, TRUST_GENESIS_V2_PREFIX,
    TRUST_PQ_PUBLIC_KEY_LEN, TRUST_PQ_SUITE, TRUST_RECOVER_V2_PREFIX, TRUST_ROTATE_V2_PREFIX,
    TRUST_SNAPSHOT_FORMAT_VERSION_V2, TRUST_SNAPSHOT_V2_PREFIX,
};
use serde_json::{json, Value};

fn key(label: &str) -> PqPubKey {
    let mut pk = [0u8; TRUST_PQ_PUBLIC_KEY_LEN];
    blake3::Hasher::new()
        .update(b"olympus trust-list v2 vector key\0")
        .update(label.as_bytes())
        .finalize_xof()
        .fill(&mut pk);
    PqPubKey::slh_dsa_sha2_256s(pk)
}

fn sorted(mut v: Vec<PqPubKey>) -> Vec<PqPubKey> {
    v.sort();
    v
}

fn key_json(k: &PqPubKey) -> Value {
    json!({ "suite": k.suite, "public_key_hex": hex::encode(&k.public_key) })
}

/// Roles listed in the V2 canonical order (A1.2): by `lp(wire_tag)`, so by
/// tag length first, then by tag.
fn roles_json(roles: &BTreeSet<TrustRole>) -> Value {
    let mut tags: Vec<&str> = roles.iter().map(|r| r.wire_tag()).collect();
    tags.sort_by_key(|t| (t.len(), *t));
    json!(tags)
}

fn policy_json(profile: RotationPolicyProfile, signers: &[PqPubKey], threshold: u16) -> Value {
    json!({
        "profile": profile.wire_tag(),
        "signers": signers.iter().map(key_json).collect::<Vec<_>>(),
        "threshold": threshold,
    })
}

fn snapshot_json(s: &TrustListSnapshotV2) -> Value {
    json!({
        "format_version": s.format_version,
        "sequence": s.sequence,
        "issued_at": s.issued_at,
        "expires_at": s.expires_at,
        "activation_at": s.activation_at,
        "previous_snapshot_digest_hex": s.previous_snapshot_digest.map(hex::encode),
        "active_roles": roles_json(&s.active_roles),
        "entries": s.entries.iter().map(|e| json!({
            "pubkey": key_json(&e.pubkey),
            "roles": roles_json(&e.roles),
            "valid_from": e.valid_from,
            "valid_until": e.valid_until,
        })).collect::<Vec<_>>(),
        "rotation_policies": s.rotation_policies.iter().map(|(r, p)| {
            (r.wire_tag().to_owned(), policy_json(p.profile, &p.signers, p.threshold))
        }).collect::<BTreeMap<_, _>>(),
        "recovery_keys": s.recovery_keys.iter().map(|(r, k)| {
            (r.wire_tag().to_owned(), key_json(k))
        }).collect::<BTreeMap<_, _>>(),
    })
}

fn snapshot_outputs(s: &TrustListSnapshotV2) -> Value {
    s.validate(None).expect("vector snapshot must validate");
    json!({
        "canonical_body_hex": hex::encode(canonical_snapshot_body_v2(s)),
        "digest_hex": hex::encode(snapshot_digest_v2(s)),
        "projections_hex": TrustRole::ALL.iter().map(|r| {
            (r.wire_tag().to_owned(), hex::encode(project_role_v2(s, *r)))
        }).collect::<BTreeMap<_, _>>(),
    })
}

/// Two-role genesis: credential and checkpoint authority, a shared issuer for
/// both roles, a LocalOnly 1-of-1 checkpoint policy and a 2-of-3 production
/// credential policy, each with its own recovery key.
fn genesis() -> TrustListSnapshotV2 {
    let cred = TrustRole::CredentialAuthority;
    let ckpt = TrustRole::CheckpointAuthority;
    TrustListSnapshotV2 {
        format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
        sequence: 1,
        issued_at: 1_765_000_000,
        expires_at: 1_765_604_800,
        activation_at: 1_765_000_600,
        previous_snapshot_digest: None,
        active_roles: BTreeSet::from([cred, ckpt]),
        entries: vec![
            TrustedIssuerEntry {
                pubkey: key("issuer-a"),
                roles: BTreeSet::from([cred, ckpt]),
                valid_from: 1_765_000_000,
                valid_until: 1_765_600_000,
            },
            TrustedIssuerEntry {
                pubkey: key("issuer-b"),
                roles: BTreeSet::from([cred, TrustRole::RevocationAuthority]),
                valid_from: 1_765_000_300,
                valid_until: 1_765_500_000,
            },
        ],
        rotation_policies: BTreeMap::from([
            (
                cred,
                RotationPolicy {
                    profile: RotationPolicyProfile::Production,
                    signers: sorted(vec![key("cred-1"), key("cred-2"), key("cred-3")]),
                    threshold: 2,
                },
            ),
            (
                ckpt,
                RotationPolicy {
                    profile: RotationPolicyProfile::LocalOnly,
                    signers: vec![key("ckpt-1")],
                    threshold: 1,
                },
            ),
        ]),
        recovery_keys: BTreeMap::from([(cred, key("cred-recovery")), (ckpt, key("ckpt-recovery"))]),
    }
}

/// Sequence 2: issuer B's credential grant is replaced by issuer C.
fn successor(prev: &TrustListSnapshotV2) -> TrustListSnapshotV2 {
    let mut next = prev.clone();
    next.sequence = 2;
    next.issued_at = 1_765_100_000;
    next.activation_at = 1_765_100_600;
    next.expires_at = 1_765_704_800;
    next.previous_snapshot_digest = Some(snapshot_digest_v2(prev));
    next.entries = vec![
        TrustedIssuerEntry {
            pubkey: key("issuer-a"),
            roles: BTreeSet::from([
                TrustRole::CredentialAuthority,
                TrustRole::CheckpointAuthority,
            ]),
            valid_from: 1_765_100_000,
            valid_until: 1_765_700_000,
        },
        TrustedIssuerEntry {
            pubkey: key("issuer-c"),
            roles: BTreeSet::from([TrustRole::CredentialAuthority]),
            valid_from: 1_765_100_000,
            valid_until: 1_765_700_000,
        },
    ];
    next
}

fn main() {
    let g = genesis();
    let n = successor(&g);
    let g_digest = snapshot_digest_v2(&g);
    let n_digest = snapshot_digest_v2(&n);

    let genesis_policy = GenesisApprovalPolicy {
        profile: RotationPolicyProfile::Production,
        signers: sorted(vec![key("genesis-1"), key("genesis-2")]),
        threshold: 2,
    };
    let reason = RecoveryReason::KeyLoss;
    let role = TrustRole::CredentialAuthority;

    let doc = json!({
        "description": "ADR-0041 amendment 1 V2 trust-list vectors. Regenerate with \
            `cargo run -p olympus-crypto --example gen_trust_list_v2_vectors --features trust-list`.",
        "suite": TRUST_PQ_SUITE,
        "public_key_len": TRUST_PQ_PUBLIC_KEY_LEN,
        "domains": {
            "snapshot": String::from_utf8_lossy(TRUST_SNAPSHOT_V2_PREFIX),
            "genesis": String::from_utf8_lossy(TRUST_GENESIS_V2_PREFIX),
            "rotate": String::from_utf8_lossy(TRUST_ROTATE_V2_PREFIX),
            "recover": String::from_utf8_lossy(TRUST_RECOVER_V2_PREFIX),
        },
        "snapshots": [
            { "note": "genesis", "snapshot": snapshot_json(&g), "expected": snapshot_outputs(&g) },
            { "note": "successor", "snapshot": snapshot_json(&n), "expected": snapshot_outputs(&n) },
        ],
        "genesis_approval": {
            "snapshot_index": 0,
            "policy": policy_json(genesis_policy.profile, &genesis_policy.signers, genesis_policy.threshold),
            "canonical_policy_hex": hex::encode(canonical_genesis_approval_policy_v2(&genesis_policy)),
            "message_hex": hex::encode(genesis_approval_message_v2(&g, &genesis_policy)),
        },
        "rotation_approval": {
            "previous_snapshot_digest_hex": hex::encode(g_digest),
            "next_snapshot_digest_hex": hex::encode(n_digest),
            "previous_sequence": g.sequence,
            "next_sequence": n.sequence,
            "activation_at": n.activation_at,
            "message_hex": hex::encode(trust_rotation_message_v2(
                &g_digest, &n_digest, g.sequence, n.sequence, n.activation_at,
            )),
        },
        "recovery_approval": {
            "role": role.wire_tag(),
            "previous_snapshot_digest_hex": hex::encode(g_digest),
            "recovery_snapshot_digest_hex": hex::encode(n_digest),
            "previous_sequence": g.sequence,
            "next_sequence": n.sequence,
            "reason": reason.wire_tag(),
            "activation_at": n.activation_at,
            "message_hex": hex::encode(trust_recovery_message_v2(
                role, &g_digest, &n_digest, g.sequence, n.sequence, reason, n.activation_at,
            )),
        },
    });

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../verifiers/test_vectors/trust_list_v2_vectors.json");
    let mut text = serde_json::to_string_pretty(&doc).expect("serialize");
    text.push('\n');
    fs::write(&path, text).expect("write vectors");
    eprintln!("wrote {}", path.display());
}
