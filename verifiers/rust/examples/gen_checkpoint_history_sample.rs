// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Write `verifiers/samples/checkpoint-history/`: a made-up published history of
//! three checkpoints, its signer's key, and a Bitcoin headers file.
//!
//! Run: `cargo run --release --example gen_checkpoint_history_sample`
//!
//! Everything is fixed, so two runs write identical files. The key is public
//! test data. The block is made up too: its header was mined for this sample at
//! the easiest target mainnet ever allowed. That it passes is the point: only
//! where a headers file comes from makes it worth trusting.

use std::fs;
use std::path::Path;

use olympus_verifier::checkpoint_v6::{anchor_hash, key_id, pq_message, CheckpointV6, PQ_SUITE};
use olympus_verifier::snapshot_tree::{
    consistency_digest, empty_hashes, leaf_hash, node_hash, Hash32, SNAPSHOT_DEPTH,
};
use risc0_zkvm::sha::rust_crypto::{Digest as _, Sha256};
use serde_json::json;
use slh_dsa::{Sha2_256s, SigningKey};

const SHARD: &str = "files";
const BLOCK_HEIGHT: u8 = 100; // One byte, so it is its own varint.
const BLOCK_TIME: u32 = 1_797_800_000;
const BLOCK_BITS: u32 = 0x1d00_ffff;
/// Mined for this sample. It changes when any earlier byte does.
const BLOCK_NONCE: u32 = 2_576_711_004;

fn hash(label: &str) -> Hash32 {
    blake3::hash(label.as_bytes()).into()
}

fn sha256(parts: &[&[u8]]) -> Hash32 {
    Sha256::digest(parts.concat()).into()
}

/// The root over `leaves`, and the path of the last one.
fn tree(leaves: &[Hash32]) -> (Hash32, Vec<Hash32>, Vec<u8>) {
    let empty = empty_hashes();
    let (mut level, mut index) = (leaves.to_vec(), leaves.len() - 1);
    let (mut siblings, mut bits) = (Vec::new(), Vec::new());
    for pad in empty.iter().take(SNAPSHOT_DEPTH) {
        siblings.push(*level.get(index ^ 1).unwrap_or(pad));
        bits.push((index & 1) as u8);
        index /= 2;
        level = level
            .chunks(2)
            .map(|pair| node_hash(&pair[0], pair.get(1).unwrap_or(pad)))
            .collect();
    }
    (level[0], siblings, bits)
}

/// A detached receipt: SHA-256 of the digest between `before` and `after` is the
/// Merkle root of the block at `height`.
fn receipt(digest: &Hash32, before: &[u8], after: &[u8], height: u8) -> Vec<u8> {
    let mut out = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94".to_vec();
    out.extend([0x01, 0x08]);
    out.extend(digest);
    for (operation, argument) in [(0xf1, before), (0xf0, after)] {
        if !argument.is_empty() {
            out.extend([operation, argument.len() as u8]);
            out.extend(argument);
        }
    }
    out.extend([0x08, 0x00]);
    out.extend([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
    out.extend([0x01, height]);
    out
}

fn main() {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../samples/checkpoint-history");
    let checkpoints = sample.join("checkpoints");
    fs::create_dir_all(&checkpoints).unwrap();
    let write = |path: &Path, bytes: &[u8]| fs::write(path, bytes).unwrap();
    let write_json = |path: &Path, value: serde_json::Value| {
        write(path, format!("{value:#}\n").as_bytes());
    };

    let signer = SigningKey::<Sha2_256s>::slh_keygen_internal(&[71; 32], &[72; 32], &[73; 32]);
    let public_key = signer.as_ref().to_bytes();
    let signer_id = key_id(&public_key);
    write(
        &sample.join("checkpoint-public-key.hex"),
        format!("{}\n", hex::encode(public_key)).as_bytes(),
    );

    let leaves: Vec<Hash32> = (0..5)
        .map(|i| {
            leaf_hash(
                &hash(&format!("content-{i}")),
                &hash(&format!("original-{i}")),
            )
        })
        .collect();
    let mut anchors = Vec::new();
    for (sequence, size) in [(1, 1), (2, 2), (3, 5)] {
        let (root, siblings, bits) = tree(&leaves[..size]);
        let checkpoint = CheckpointV6 {
            shard_id: SHARD.into(),
            snapshot_root: root,
            size: size as u64,
            signed_at_unix: 1_797_700_000 + 3600 * sequence,
            prior_root: if size == 1 {
                empty_hashes()[SNAPSHOT_DEPTH]
            } else {
                tree(&leaves[..size - 1]).0
            },
            blake3_smt_root: hash(&format!("smt-{size}")),
        };
        let message = pq_message(&signer_id, &checkpoint.digests());
        let signature = signer
            .try_sign_with_context(&message, b"OLY:CHECKPOINT:PQ:V1", Some(&[74; 32]))
            .unwrap()
            .to_bytes();
        let anchor = anchor_hash(&checkpoint, &signer_id, &signature);
        anchors.push(anchor);
        write_json(
            &checkpoints.join(format!("{sequence:020}.json")),
            json!({
                "checkpointId": format!("00000000-0000-4000-8000-{sequence:012}"),
                "formatVersion": "3",
                "shardId": SHARD,
                "snapshotRoot": hex::encode(root),
                "size": size.to_string(),
                "signedAtUnix": checkpoint.signed_at_unix.to_string(),
                "priorRoot": hex::encode(checkpoint.prior_root),
                "blake3SmtRoot": hex::encode(checkpoint.blake3_smt_root),
                "pqSuite": PQ_SUITE,
                "keyIdHex": hex::encode(signer_id),
                "signatureHex": hex::encode(signature),
                "appendLeaf": hex::encode(leaves[size - 1]),
                "appendPath": {
                    "path_elements": siblings.iter().map(hex::encode).collect::<Vec<_>>(),
                    "path_indices": bits,
                },
                "anchorHash": hex::encode(anchor),
                "anchoring": "unanchored",
            }),
        );
    }

    // Records 2 to 5 were skipped, so entry 3 proves that it extends entry 2:
    // the subtree over records 1-2, then those over 3-4 and 5.
    let nodes = [
        node_hash(&leaves[0], &leaves[1]),
        node_hash(&leaves[2], &leaves[3]),
        leaves[4],
    ];
    let digest = consistency_digest(SHARD, 2, &tree(&leaves[..2]).0, 5, &tree(&leaves).0, &nodes);
    write_json(
        &checkpoints.join(format!("{:020}.consistency.json", 3)),
        json!({
            "prior_size": 2,
            "nodes": nodes.map(hex::encode),
            "digest": hex::encode(digest),
        }),
    );

    // Entries 1 and 2 share the block below. Entry 3 names the next one, whose
    // header the sample leaves out.
    for (sequence, before, after, height) in [
        (1, &[][..], &anchors[1][..], BLOCK_HEIGHT),
        (2, &anchors[0][..], &[][..], BLOCK_HEIGHT),
        (3, &[][..], &[0x5a][..], BLOCK_HEIGHT + 1),
    ] {
        write(
            &checkpoints.join(format!("{sequence:020}.ots")),
            &receipt(&anchors[sequence - 1], before, after, height),
        );
    }

    let mut header = 1_u32.to_le_bytes().to_vec();
    header.extend([0; 32]);
    header.extend(sha256(&[&anchors[0], &anchors[1]]));
    header.extend(BLOCK_TIME.to_le_bytes());
    header.extend(BLOCK_BITS.to_le_bytes());
    header.extend(BLOCK_NONCE.to_le_bytes());
    let mut block_hash = sha256(&[&sha256(&[&header])]);
    block_hash.reverse();
    write_json(
        &sample.join("bitcoin-headers.json"),
        json!({
            "schema_version": 1,
            "network": "bitcoin-mainnet",
            "headers": [{
                "height": BLOCK_HEIGHT,
                "header_hex": hex::encode(header),
                "block_hash_hex": hex::encode(block_hash),
            }],
        }),
    );
}
