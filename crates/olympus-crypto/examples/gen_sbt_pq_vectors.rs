// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Regenerate `verifiers/test_vectors/sbt_pq_v2.json` (ADR-0048 step 3):
//!
//! ```text
//! cargo run --release -p olympus-crypto --features slh-dsa \
//!     --example gen_sbt_pq_vectors > verifiers/test_vectors/sbt_pq_v2.json
//! ```
//!
//! Keys come from fixed FIPS 205 seeds and signatures from a fixed hedging
//! randomizer, so the output is byte-identical on every run.

use olympus_crypto::length_prefixed;
use olympus_crypto::sbt_pq::{
    sbt_pq_issue_message, sbt_pq_key_id, sbt_pq_revoke_message, sbt_quorum_v3_message,
    sign_sbt_issue, sign_sbt_quorum_v3, sign_sbt_revoke, SbtPqPublicKey, SbtQuorumPolicy,
    SBT_PQ_ISSUE_DOMAIN_V2, SBT_PQ_REVOKE_DOMAIN_V2, SBT_PQ_SUITE, SBT_QUORUM_V3_DOMAIN,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use serde_json::json;

const ISSUER_SEED: u8 = 7;
const MEMBER_SEEDS: [u8; 3] = [10, 20, 30];
const THRESHOLD: u32 = 2;
const REVOKED_AT_UNIX: i64 = 1_765_000_000;

fn key(seed: u8) -> SlhDsaSigningKey {
    SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
}

fn public(key: &SlhDsaSigningKey) -> SbtPqPublicKey {
    key.public_key_bytes().try_into().expect("64-byte key")
}

fn main() {
    let commit_id = *blake3::hash(b"olympus sbt_pq_v2 example commit_id").as_bytes();
    let randomizer = [0x5a; 32];
    let issuer = key(ISSUER_SEED);
    let issuer_public = public(&issuer);
    let key_id = sbt_pq_key_id(&issuer_public);
    let suite = length_prefixed(SBT_PQ_SUITE.as_bytes());

    // Audit M8: the V2 statements bind the quorum policy. `issue` is the
    // explicitly-signed non-quorum policy; `issue_quorum` and `revoke`
    // bind the required policy over the member roster below.
    let members: Vec<SlhDsaSigningKey> = MEMBER_SEEDS.iter().map(|s| key(*s)).collect();
    let roster: Vec<SbtPqPublicKey> = members.iter().map(public).collect();
    let mut canonical = roster.clone();
    canonical.sort();
    canonical.dedup();
    let quorum_policy = SbtQuorumPolicy::Required {
        threshold: THRESHOLD,
        roster: roster.clone(),
    };
    let policy_tail = |policy: &SbtQuorumPolicy| -> Vec<u8> {
        match policy {
            SbtQuorumPolicy::NotRequired => [
                vec![0u8],
                0u32.to_be_bytes().to_vec(),
                0u32.to_be_bytes().to_vec(),
            ]
            .concat(),
            SbtQuorumPolicy::Required { threshold, .. } => {
                let mut tail = [
                    vec![1u8],
                    threshold.to_be_bytes().to_vec(),
                    (canonical.len() as u32).to_be_bytes().to_vec(),
                ]
                .concat();
                for member in &canonical {
                    tail.extend_from_slice(&suite);
                    tail.extend_from_slice(&length_prefixed(member));
                }
                tail
            }
        }
    };

    let issue_preimage = [
        SBT_PQ_ISSUE_DOMAIN_V2,
        &suite,
        &key_id,
        &commit_id,
        &policy_tail(&SbtQuorumPolicy::NotRequired),
    ]
    .concat();
    let issue_digest = sbt_pq_issue_message(
        SBT_PQ_SUITE,
        &key_id,
        &commit_id,
        &SbtQuorumPolicy::NotRequired,
    )
    .expect("non-quorum policy");
    assert_eq!(*blake3::hash(&issue_preimage).as_bytes(), issue_digest);
    let issued = sign_sbt_issue(
        &issuer,
        &commit_id,
        &SbtQuorumPolicy::NotRequired,
        &randomizer,
    )
    .expect("sign issue");

    let issue_quorum_preimage = [
        SBT_PQ_ISSUE_DOMAIN_V2,
        &suite,
        &key_id,
        &commit_id,
        &policy_tail(&quorum_policy),
    ]
    .concat();
    let issue_quorum_digest =
        sbt_pq_issue_message(SBT_PQ_SUITE, &key_id, &commit_id, &quorum_policy)
            .expect("quorum policy");
    assert_eq!(
        *blake3::hash(&issue_quorum_preimage).as_bytes(),
        issue_quorum_digest
    );
    let issued_quorum = sign_sbt_issue(&issuer, &commit_id, &quorum_policy, &randomizer)
        .expect("sign issue quorum");

    let revoke_preimage = [
        SBT_PQ_REVOKE_DOMAIN_V2,
        &suite,
        &key_id,
        &commit_id,
        &REVOKED_AT_UNIX.to_be_bytes(),
        &policy_tail(&quorum_policy),
    ]
    .concat();
    let revoke_digest = sbt_pq_revoke_message(
        SBT_PQ_SUITE,
        &key_id,
        &commit_id,
        REVOKED_AT_UNIX,
        &quorum_policy,
    )
    .expect("quorum policy");
    assert_eq!(*blake3::hash(&revoke_preimage).as_bytes(), revoke_digest);
    let revoked = sign_sbt_revoke(
        &issuer,
        &commit_id,
        REVOKED_AT_UNIX,
        &quorum_policy,
        &randomizer,
    )
    .expect("sign revoke");

    let mut quorum_preimage = [
        SBT_QUORUM_V3_DOMAIN,
        &length_prefixed(&commit_id),
        &THRESHOLD.to_be_bytes(),
        &(canonical.len() as u32).to_be_bytes(),
    ]
    .concat();
    for member in &canonical {
        quorum_preimage.extend_from_slice(&suite);
        quorum_preimage.extend_from_slice(&length_prefixed(member));
    }
    let quorum_digest =
        sbt_quorum_v3_message(&commit_id, THRESHOLD, &roster).expect("bounded quorum");
    assert_eq!(*blake3::hash(&quorum_preimage).as_bytes(), quorum_digest);
    let approvals: Vec<_> = members
        .iter()
        .take(THRESHOLD as usize)
        .map(|member| {
            let signed = sign_sbt_quorum_v3(member, &commit_id, THRESHOLD, &roster, &randomizer)
                .expect("sign approval");
            json!({
                "key_id_hex": hex::encode(signed.key_id),
                "signature_hex": hex::encode(signed.signature),
            })
        })
        .collect();

    let vector = json!({
        "description": "ADR-0048 step 3 SLH-DSA-SHA2-256s credential signatures. Keys use \
            FIPS 205 slh_keygen_internal(seed, seed + 1, seed + 2) with each byte repeated 32 \
            times; signatures are hedged with randomizer_hex. Regenerate with \
            `cargo run --release -p olympus-crypto --features slh-dsa --example gen_sbt_pq_vectors`.",
        "suite": SBT_PQ_SUITE,
        "issuer_seed": ISSUER_SEED,
        "issuer_public_key_hex": hex::encode(issuer_public),
        "issuer_key_id_hex": hex::encode(key_id),
        "commit_id_hex": hex::encode(commit_id),
        "randomizer_hex": hex::encode(randomizer),
        "issue": {
            "context": String::from_utf8_lossy(SBT_PQ_ISSUE_DOMAIN_V2),
            "quorum_required": false,
            "preimage_hex": hex::encode(&issue_preimage),
            "digest_hex": hex::encode(issue_digest),
            "key_id_hex": hex::encode(issued.key_id),
            "signature_hex": hex::encode(&issued.signature),
        },
        "issue_quorum": {
            "context": String::from_utf8_lossy(SBT_PQ_ISSUE_DOMAIN_V2),
            "quorum_required": true,
            "threshold": THRESHOLD,
            "canonical_roster_hex": canonical.iter().map(hex::encode).collect::<Vec<_>>(),
            "preimage_hex": hex::encode(&issue_quorum_preimage),
            "digest_hex": hex::encode(issue_quorum_digest),
            "key_id_hex": hex::encode(issued_quorum.key_id),
            "signature_hex": hex::encode(&issued_quorum.signature),
        },
        "revoke": {
            "context": String::from_utf8_lossy(SBT_PQ_REVOKE_DOMAIN_V2),
            "quorum_required": true,
            "threshold": THRESHOLD,
            "canonical_roster_hex": canonical.iter().map(hex::encode).collect::<Vec<_>>(),
            "revoked_at_unix": REVOKED_AT_UNIX,
            "preimage_hex": hex::encode(&revoke_preimage),
            "digest_hex": hex::encode(revoke_digest),
            "key_id_hex": hex::encode(revoked.key_id),
            "signature_hex": hex::encode(&revoked.signature),
        },
        "quorum": {
            "context": String::from_utf8_lossy(SBT_QUORUM_V3_DOMAIN),
            "threshold": THRESHOLD,
            "member_seeds": MEMBER_SEEDS,
            "canonical_roster_hex": canonical.iter().map(hex::encode).collect::<Vec<_>>(),
            "preimage_hex": hex::encode(&quorum_preimage),
            "digest_hex": hex::encode(quorum_digest),
            "approvals": approvals,
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&vector).expect("serialize")
    );
}
