// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Regenerate `verifiers/test_vectors/sbt_revocation_epoch_v1.json` (ADR-0052):
//!
//! ```text
//! cargo run --release -p olympus-crypto --features revocation-anchor \
//!     --example gen_revocation_epoch_vectors \
//!     > /tmp/sbt_revocation_epoch_v1.json \
//!   && mv /tmp/sbt_revocation_epoch_v1.json \
//!     verifiers/test_vectors/sbt_revocation_epoch_v1.json
//! ```
//!
//! Writing to a temporary file first keeps a failed build or run from
//! truncating the committed fixture.
//!
//! Keys come from fixed FIPS 205 seeds and signatures from a fixed hedging
//! randomizer, so the output is byte-identical on every run.

use olympus_crypto::revocation_epoch::{
    build_revocation_set, genesis_epoch, prove_revocation, revocation_epoch_digest,
    revocation_set_root, sign_revocation_epoch, RevocationEpoch, REVOCATION_EPOCH_DOMAIN_V1,
    REVOCATION_LEAF_MODEL_HASH, REVOCATION_LEAF_PARSER_ID, REVOCATION_LEAF_PARSER_VERSION,
    REVOCATION_SHARD_ID,
};
use olympus_crypto::sbt_pq::{
    sbt_pq_key_id, sbt_pq_revoke_message, SbtPqPublicKey, SbtQuorumPolicy, SBT_PQ_SUITE,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::smt::Proof;
use serde_json::json;

const ISSUED_AT_UNIX: i64 = 1_765_000_000;

fn proof_json(proof: &Proof) -> serde_json::Value {
    match proof {
        Proof::Existence(p) => json!({
            "kind": "existence",
            "leaf_position_hex": hex::encode(p.key),
            "value_hash_hex": hex::encode(p.value_hash),
            "shard_id": p.shard_id,
            "parser_id": p.parser_id,
            "canonical_parser_version": p.canonical_parser_version,
            "model_hash": p.model_hash,
            "siblings_hex": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
            "root_hash_hex": hex::encode(p.root_hash),
        }),
        Proof::NonExistence(p) => json!({
            "kind": "non_existence",
            "leaf_position_hex": hex::encode(p.key),
            "siblings_hex": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
            "root_hash_hex": hex::encode(p.root_hash),
        }),
    }
}

fn epoch_json(
    epoch: &RevocationEpoch,
    key: &SlhDsaSigningKey,
    key_id: &[u8; 32],
) -> serde_json::Value {
    let signed = sign_revocation_epoch(key, epoch, &[0x5a; 32]).expect("sign epoch");
    json!({
        "epoch": epoch.epoch,
        "prev_epoch_digest_hex": hex::encode(epoch.prev_epoch_digest),
        "set_root_hex": hex::encode(epoch.set_root),
        "revoked_count": epoch.revoked_count,
        "issued_at_unix": epoch.issued_at_unix,
        "digest_hex": hex::encode(revocation_epoch_digest(epoch, key_id)),
        "key_id_hex": hex::encode(signed.key_id),
        "signature_hex": hex::encode(&signed.signature),
    })
}

fn main() {
    let issuer = SlhDsaSigningKey::from_seeds(&[7u8; 32], &[8u8; 32], &[9u8; 32]);
    let issuer_public: SbtPqPublicKey = issuer.public_key_bytes().try_into().expect("64-byte key");
    let key_id = sbt_pq_key_id(&issuer_public);

    let revoked_commit = *blake3::hash(b"olympus revocation epoch revoked commit").as_bytes();
    let live_commit = *blake3::hash(b"olympus revocation epoch live commit").as_bytes();
    let revoke_digest = sbt_pq_revoke_message(
        SBT_PQ_SUITE,
        &key_id,
        &revoked_commit,
        ISSUED_AT_UNIX,
        &SbtQuorumPolicy::NotRequired,
    )
    .expect("revoke digest");
    let records = [(revoked_commit, revoke_digest)];

    let genesis = genesis_epoch(ISSUED_AT_UNIX);
    let genesis_digest = revocation_epoch_digest(&genesis, &key_id);
    let epoch1 = RevocationEpoch {
        epoch: 1,
        prev_epoch_digest: genesis_digest,
        set_root: revocation_set_root(&records).expect("set root"),
        revoked_count: 1,
        issued_at_unix: ISSUED_AT_UNIX,
    };
    let tree = build_revocation_set(&records).expect("set tree");
    // Epoch 2: a second revocation, so archive-entry ancestry (a gap
    // between a pinned anchor and the head) has a signed chain to verify.
    let revoked_commit2 = *blake3::hash(b"olympus revocation epoch revoked commit 2").as_bytes();
    let revoke_digest2 = sbt_pq_revoke_message(
        SBT_PQ_SUITE,
        &key_id,
        &revoked_commit2,
        ISSUED_AT_UNIX,
        &SbtQuorumPolicy::NotRequired,
    )
    .expect("revoke digest 2");
    let records2 = [records[0], (revoked_commit2, revoke_digest2)];
    let epoch1_digest = revocation_epoch_digest(&epoch1, &key_id);
    let epoch2 = RevocationEpoch {
        epoch: 2,
        prev_epoch_digest: epoch1_digest,
        set_root: revocation_set_root(&records2).expect("set root 2"),
        revoked_count: 2,
        issued_at_unix: ISSUED_AT_UNIX,
    };

    let out = json!({
        "suite": SBT_PQ_SUITE,
        "context": String::from_utf8_lossy(REVOCATION_EPOCH_DOMAIN_V1),
        "shard_id": REVOCATION_SHARD_ID,
        "leaf_parser_id": REVOCATION_LEAF_PARSER_ID,
        "leaf_parser_version": REVOCATION_LEAF_PARSER_VERSION,
        "leaf_model_hash": REVOCATION_LEAF_MODEL_HASH,
        "issuer_public_key_hex": hex::encode(issuer_public),
        "issuer_key_id_hex": hex::encode(key_id),
        "revoked_commit_id_hex": hex::encode(revoked_commit),
        "live_commit_id_hex": hex::encode(live_commit),
        "revoke_digest_hex": hex::encode(revoke_digest),
        "genesis": epoch_json(&genesis, &issuer, &key_id),
        "epoch1": epoch_json(&epoch1, &issuer, &key_id),
        "epoch2": epoch_json(&epoch2, &issuer, &key_id),
        "membership_proof": proof_json(&prove_revocation(&tree, &revoked_commit)),
        "absence_proof": proof_json(&prove_revocation(&tree, &live_commit)),
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
