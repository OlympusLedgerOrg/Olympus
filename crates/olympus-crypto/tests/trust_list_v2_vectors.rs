// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The committed `trust_list_v2_vectors.json` must match the crate. Each case
//! is rebuilt from its plain-JSON inputs, the way a reader in another language
//! would, so this checks the encoders rather than the generator against
//! itself. A failure means the V2 encoding changed (regenerate the vectors in
//! the same PR and update every reader) or the file was edited by hand.

#![cfg(feature = "trust-list")]

use std::collections::{BTreeMap, BTreeSet};

use olympus_crypto::trust_list::{
    canonical_genesis_approval_policy_v2, canonical_snapshot_body_v2, genesis_approval_message_v2,
    project_role_v2, snapshot_digest_v2, trust_recovery_message_v2, trust_rotation_message_v2,
    GenesisApprovalPolicy, PqPubKey, RecoveryReason, RotationPolicy, RotationPolicyProfile,
    TrustListSnapshotV2, TrustRole, TrustedIssuerEntry, TRUST_GENESIS_V2_PREFIX,
    TRUST_PQ_PUBLIC_KEY_LEN, TRUST_PQ_SUITE, TRUST_RECOVER_V2_PREFIX, TRUST_ROTATE_V2_PREFIX,
    TRUST_SNAPSHOT_V2_PREFIX,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../verifiers/test_vectors/trust_list_v2_vectors.json"
    ))
    .unwrap()
}

fn digest(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn key(v: &Value) -> PqPubKey {
    PqPubKey {
        suite: v["suite"].as_str().unwrap().to_owned(),
        public_key: hex::decode(v["public_key_hex"].as_str().unwrap()).unwrap(),
    }
}

fn role(v: &Value) -> TrustRole {
    TrustRole::from_wire_tag(v.as_str().unwrap()).unwrap()
}

fn roles(v: &Value) -> BTreeSet<TrustRole> {
    v.as_array().unwrap().iter().map(role).collect()
}

fn policy_parts(v: &Value) -> (RotationPolicyProfile, Vec<PqPubKey>, u16) {
    (
        RotationPolicyProfile::from_wire_tag(v["profile"].as_str().unwrap()).unwrap(),
        v["signers"].as_array().unwrap().iter().map(key).collect(),
        v["threshold"].as_u64().unwrap().try_into().unwrap(),
    )
}

fn snapshot(v: &Value) -> TrustListSnapshotV2 {
    TrustListSnapshotV2 {
        format_version: v["format_version"].as_u64().unwrap().try_into().unwrap(),
        sequence: v["sequence"].as_u64().unwrap(),
        issued_at: v["issued_at"].as_i64().unwrap(),
        expires_at: v["expires_at"].as_i64().unwrap(),
        activation_at: v["activation_at"].as_i64().unwrap(),
        previous_snapshot_digest: v["previous_snapshot_digest_hex"]
            .as_str()
            .map(|_| digest(&v["previous_snapshot_digest_hex"])),
        active_roles: roles(&v["active_roles"]),
        entries: v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| TrustedIssuerEntry {
                pubkey: key(&e["pubkey"]),
                roles: roles(&e["roles"]),
                valid_from: e["valid_from"].as_i64().unwrap(),
                valid_until: e["valid_until"].as_i64().unwrap(),
            })
            .collect(),
        rotation_policies: v["rotation_policies"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(r, p)| {
                let (profile, signers, threshold) = policy_parts(p);
                (
                    TrustRole::from_wire_tag(r).unwrap(),
                    RotationPolicy {
                        profile,
                        signers,
                        threshold,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>(),
        recovery_keys: v["recovery_keys"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(r, k)| (TrustRole::from_wire_tag(r).unwrap(), key(k)))
            .collect(),
    }
}

#[test]
fn constants_match() {
    let v = vectors();
    assert_eq!(v["suite"], TRUST_PQ_SUITE);
    assert_eq!(v["public_key_len"], TRUST_PQ_PUBLIC_KEY_LEN);
    let d = &v["domains"];
    assert_eq!(
        d["snapshot"].as_str().unwrap().as_bytes(),
        TRUST_SNAPSHOT_V2_PREFIX
    );
    assert_eq!(
        d["genesis"].as_str().unwrap().as_bytes(),
        TRUST_GENESIS_V2_PREFIX
    );
    assert_eq!(
        d["rotate"].as_str().unwrap().as_bytes(),
        TRUST_ROTATE_V2_PREFIX
    );
    assert_eq!(
        d["recover"].as_str().unwrap().as_bytes(),
        TRUST_RECOVER_V2_PREFIX
    );
}

#[test]
fn snapshots_reproduce() {
    let v = vectors();
    let cases = v["snapshots"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let note = c["note"].as_str().unwrap();
        let s = snapshot(&c["snapshot"]);
        s.validate(None).unwrap_or_else(|e| panic!("{note}: {e}"));
        let want = &c["expected"];
        assert_eq!(
            hex::encode(canonical_snapshot_body_v2(&s)),
            want["canonical_body_hex"].as_str().unwrap(),
            "{note} body"
        );
        assert_eq!(
            hex::encode(snapshot_digest_v2(&s)),
            want["digest_hex"].as_str().unwrap(),
            "{note} digest"
        );
        let projections = want["projections_hex"].as_object().unwrap();
        assert_eq!(projections.len(), TrustRole::ALL.len(), "{note}");
        for r in TrustRole::ALL {
            assert_eq!(
                hex::encode(project_role_v2(&s, r)),
                projections[r.wire_tag()].as_str().unwrap(),
                "{note} projection {}",
                r.wire_tag()
            );
        }
    }
    // The successor names the genesis digest, so the chain is checked too.
    let genesis = snapshot(&cases[0]["snapshot"]);
    let next = snapshot(&cases[1]["snapshot"]);
    assert_eq!(
        next.previous_snapshot_digest,
        Some(snapshot_digest_v2(&genesis))
    );
}

#[test]
fn approval_messages_reproduce() {
    let v = vectors();
    let snaps = v["snapshots"].as_array().unwrap();

    let g = &v["genesis_approval"];
    let s = snapshot(&snaps[g["snapshot_index"].as_u64().unwrap() as usize]["snapshot"]);
    let (profile, signers, threshold) = policy_parts(&g["policy"]);
    let policy = GenesisApprovalPolicy {
        profile,
        signers,
        threshold,
    };
    assert_eq!(
        hex::encode(canonical_genesis_approval_policy_v2(&policy)),
        g["canonical_policy_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(genesis_approval_message_v2(&s, &policy)),
        g["message_hex"].as_str().unwrap()
    );

    let r = &v["rotation_approval"];
    assert_eq!(
        hex::encode(trust_rotation_message_v2(
            &digest(&r["previous_snapshot_digest_hex"]),
            &digest(&r["next_snapshot_digest_hex"]),
            r["previous_sequence"].as_u64().unwrap(),
            r["next_sequence"].as_u64().unwrap(),
            r["activation_at"].as_i64().unwrap(),
        )),
        r["message_hex"].as_str().unwrap()
    );

    let c = &v["recovery_approval"];
    assert_eq!(
        hex::encode(trust_recovery_message_v2(
            role(&c["role"]),
            &digest(&c["previous_snapshot_digest_hex"]),
            &digest(&c["recovery_snapshot_digest_hex"]),
            c["previous_sequence"].as_u64().unwrap(),
            c["next_sequence"].as_u64().unwrap(),
            RecoveryReason::from_wire_tag(c["reason"].as_str().unwrap()).unwrap(),
            c["activation_at"].as_i64().unwrap(),
        )),
        c["message_hex"].as_str().unwrap()
    );
}
