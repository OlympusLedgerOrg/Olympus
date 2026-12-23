// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! One checkpoint as `GET /monitor/checkpoints` serves it, which is also the
//! JSON file of a published archive entry.

use crate::checkpoint_bundle::AnchorPin;
use crate::{checkpoint_v6, slh_dsa, snapshot_tree};

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MonitorEntry {
    format_version: String,
    shard_id: String,
    snapshot_root: String,
    size: String,
    signed_at_unix: String,
    prior_root: String,
    blake3_smt_root: String,
    pq_suite: String,
    key_id_hex: String,
    signature_hex: String,
    append_leaf: String,
    append_path: MonitorPath,
    anchor_hash: String,
}

#[derive(serde::Deserialize)]
struct MonitorPath {
    path_elements: Vec<String>,
    path_indices: Vec<u8>,
}

pub fn monitor_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("{field}: expected {} lowercase hex digits", N * 2));
    }
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("{field}: {e}"))?;
    Ok(out)
}

fn monitor_decimal(s: &str, field: &str) -> Result<u64, String> {
    let n = s.parse::<u64>().map_err(|_| format!("invalid {field}"))?;
    if n.to_string() != s {
        return Err(format!("noncanonical {field}"));
    }
    Ok(n)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MonitorConsistency {
    prior_size: u64,
    nodes: Vec<String>,
    digest: String,
}

/// A checkpoint whose signature and append witness verified.
pub struct Authenticated {
    pub checkpoint: checkpoint_v6::CheckpointV6,
    /// Recomputed, and equal to the one the entry states. This is what an
    /// OpenTimestamps receipt for the checkpoint stamps.
    pub anchor_hash: [u8; 32],
}

/// Authenticate the signed statement and its append witness under the pinned
/// key. This says nothing about any other checkpoint: see [`verify_gap`].
pub fn authenticate(json: &str, pin: &str) -> Result<Authenticated, String> {
    let key = monitor_hex::<{ slh_dsa::PUBLIC_KEY_LEN }>(pin, "pinned public key")?;
    let wire: MonitorEntry = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if wire.format_version != "3" || wire.pq_suite != checkpoint_v6::PQ_SUITE {
        return Err("unsupported monitor checkpoint format or signature suite".into());
    }
    if wire.shard_id.is_empty()
        || wire.shard_id.len() > 128
        || !wire
            .shard_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
    {
        return Err("invalid shardId".into());
    }
    if wire.append_path.path_elements.len() != snapshot_tree::SNAPSHOT_DEPTH
        || wire.append_path.path_indices.len() != snapshot_tree::SNAPSHOT_DEPTH
        || wire.append_path.path_indices.iter().any(|&b| b > 1)
    {
        return Err("invalid appendPath".into());
    }
    let cp = checkpoint_v6::CheckpointV6 {
        shard_id: wire.shard_id,
        snapshot_root: monitor_hex(&wire.snapshot_root, "snapshotRoot")?,
        size: monitor_decimal(&wire.size, "size")?,
        signed_at_unix: monitor_decimal(&wire.signed_at_unix, "signedAtUnix")?,
        prior_root: monitor_hex(&wire.prior_root, "priorRoot")?,
        blake3_smt_root: monitor_hex(&wire.blake3_smt_root, "blake3SmtRoot")?,
    };
    let key_id = monitor_hex(&wire.key_id_hex, "keyIdHex")?;
    let sig = monitor_hex::<{ slh_dsa::SIGNATURE_LEN }>(&wire.signature_hex, "signatureHex")?;
    let siblings = wire
        .append_path
        .path_elements
        .iter()
        .map(|s| monitor_hex(s, "appendPath element"))
        .collect::<Result<Vec<_>, _>>()?;
    let digest = checkpoint_v6::anchor_hash(&cp, &key_id, &sig);
    if digest != monitor_hex::<32>(&wire.anchor_hash, "anchorHash")? {
        return Err("anchorHash does not match signed checkpoint".into());
    }
    checkpoint_v6::verify_checkpoint(
        &cp,
        &monitor_hex(&wire.append_leaf, "appendLeaf")?,
        &siblings,
        &wire.append_path.path_indices,
        &key,
        &key_id,
        &sig,
    )
    .map_err(|e| e.to_string())?;
    Ok(Authenticated {
        checkpoint: cp,
        anchor_hash: digest,
    })
}

/// Check a consistency envelope: `cp` extends the caller's own `anchor`.
pub fn verify_gap(
    cp: &checkpoint_v6::CheckpointV6,
    anchor: &AnchorPin,
    proof: &str,
) -> Result<(), String> {
    let envelope: MonitorConsistency =
        serde_json::from_str(proof).map_err(|e| format!("invalid consistency envelope: {e}"))?;
    if envelope.prior_size != anchor.size || anchor.size >= cp.size {
        return Err("consistency proof must extend the pinned anchor size".into());
    }
    if envelope.nodes.len() > 2 * snapshot_tree::SNAPSHOT_DEPTH {
        return Err("consistency proof contains too many nodes".into());
    }
    let nodes = envelope
        .nodes
        .iter()
        .map(|s| monitor_hex(s, "consistency node"))
        .collect::<Result<Vec<_>, _>>()?;
    snapshot_tree::verify_consistency(
        &cp.shard_id,
        anchor.size,
        &anchor.root,
        cp.size,
        &cp.snapshot_root,
        &nodes,
        &monitor_hex(&envelope.digest, "consistency digest")?,
    )
    .map_err(|e| format!("consistency verification failed: {}: {e}", e.code()))
}

/// [`authenticate`], then [`verify_gap`] if a gap is given. Returns the anchor
/// hash.
pub fn verify_monitor_checkpoint(
    json: &str,
    pin: &str,
    gap: Option<(AnchorPin, &str)>,
) -> Result<[u8; 32], String> {
    let entry = authenticate(json, pin)?;
    if let Some((anchor, proof)) = gap {
        verify_gap(&entry.checkpoint, &anchor, proof)?;
    }
    Ok(entry.anchor_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../test_vectors/checkpoint_v6_vectors.json"
        ))
        .unwrap()
    }

    fn monitor_entry(vectors: &serde_json::Value) -> serde_json::Value {
        let base = &vectors["base"];
        let digest = vectors["digests"]["anchor_hash"].as_str().unwrap();
        serde_json::json!({
            "formatVersion": "3",
            "shardId": base["shard_id"],
            "snapshotRoot": base["snapshot_root"],
            "size": base["size"].as_u64().unwrap().to_string(),
            "signedAtUnix": base["signed_at_unix"].as_u64().unwrap().to_string(),
            "priorRoot": base["prior_root"],
            "blake3SmtRoot": base["blake3_smt_root"],
            "pqSuite": checkpoint_v6::PQ_SUITE,
            "keyIdHex": base["key_id"],
            "signatureHex": base["signature"],
            "appendLeaf": base["append_leaf"],
            "appendPath": {
                "path_elements": base["append_siblings"],
                "path_indices": base["append_bits"],
            },
            "anchorHash": digest,
            "anchoring": "unanchored",
        })
    }

    #[test]
    fn authenticates_exact_monitor_shape_and_refuses_wrong_evidence() {
        let vectors = fixture();
        let pin = vectors["base"]["trusted_public_key"].as_str().unwrap();
        let digest = vectors["digests"]["anchor_hash"].as_str().unwrap();
        let valid = monitor_entry(&vectors);
        assert_eq!(
            hex::encode(verify_monitor_checkpoint(&valid.to_string(), pin, None).unwrap()),
            digest
        );
        assert_eq!(
            verify_monitor_checkpoint(&valid.to_string(), &"11".repeat(64), None).unwrap_err(),
            "the signature names a key other than the pinned one"
        );
        for (field, value, expected) in [
            (
                "anchorHash",
                serde_json::json!("00".repeat(32)),
                "anchorHash does not match signed checkpoint",
            ),
            (
                "appendLeaf",
                serde_json::json!("00".repeat(32)),
                "append path: path folds to a root that differs from the signed root",
            ),
            ("size", serde_json::json!("05"), "noncanonical size"),
        ] {
            let mut changed = valid.clone();
            changed[field] = value;
            assert_eq!(
                verify_monitor_checkpoint(&changed.to_string(), pin, None).unwrap_err(),
                expected,
                "{field}"
            );
        }
    }

    #[test]
    fn checks_gap_from_independent_anchor_to_signed_target() {
        let vectors = fixture();
        let cp = &vectors["base"];
        let pin = cp["trusted_public_key"].as_str().unwrap();
        assert_eq!(cp["size"].as_u64(), Some(5));
        let entry = monitor_entry(&vectors).to_string();

        // Size five is covered by [0,4) at depth two and the final leaf.
        let nodes = [
            monitor_hex(cp["append_siblings"][2].as_str().unwrap(), "frontier").unwrap(),
            monitor_hex(cp["append_leaf"].as_str().unwrap(), "leaf").unwrap(),
        ];
        let anchor = AnchorPin {
            size: 0,
            root: snapshot_tree::empty_hashes()[snapshot_tree::SNAPSHOT_DEPTH],
        };
        let digest = snapshot_tree::consistency_digest(
            cp["shard_id"].as_str().unwrap(),
            anchor.size,
            &anchor.root,
            5,
            &monitor_hex(cp["snapshot_root"].as_str().unwrap(), "root").unwrap(),
            &nodes,
        );
        let mut proof = serde_json::json!({"prior_size": 0, "nodes": nodes.map(hex::encode), "digest": hex::encode(digest)});
        assert_eq!(
            hex::encode(
                verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string()))).unwrap()
            ),
            vectors["digests"]["anchor_hash"].as_str().unwrap(),
        );
        let wrong = AnchorPin {
            root: [1; 32],
            ..anchor
        };
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((wrong, &proof.to_string())))
                .unwrap_err()
                .contains("consistency_digest_mismatch")
        );
        proof["prior_size"] = 1.into();
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string())))
                .unwrap_err()
                .contains("pinned anchor size")
        );
        proof["prior_size"] = 0.into();
        proof["nodes"][0] = "00".repeat(32).into();
        assert!(
            verify_monitor_checkpoint(&entry, pin, Some((anchor, &proof.to_string())))
                .unwrap_err()
                .contains("consistency_digest_mismatch")
        );
    }
}
