// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::path::Path;

use olympus_crypto::checkpoint_pq::{
    sign_checkpoint_pq, CheckpointPqDigests, CheckpointPqSignature,
};
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_SIGNATURE_LEN, SLH_DSA_SHA2_256S_SIGNING_KEY_LEN,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointPqWire {
    pub key_id_hex: String,
    pub signature_hex: String,
}

impl CheckpointPqWire {
    pub(crate) fn decode(&self) -> Result<CheckpointPqSignature, String> {
        Ok(CheckpointPqSignature {
            key_id: decode_hex(&self.key_id_hex, "checkpoint PQ key ID")?,
            signature: decode_hex::<SLH_DSA_SHA2_256S_SIGNATURE_LEN>(
                &self.signature_hex,
                "checkpoint PQ signature",
            )?
            .to_vec(),
        })
    }
}

pub(crate) fn decode_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{field} must be {} lowercase hexadecimal characters",
            2 * N
        ));
    }
    let mut bytes = [0u8; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| format!("invalid {field}"))?;
    Ok(bytes)
}

pub fn load_signing_key(path: &Path) -> Result<SlhDsaSigningKey, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open checkpoint signing key: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("inspect checkpoint signing key: {e}"))?
        .is_file()
    {
        return Err("checkpoint signing key must be a regular file".into());
    }
    let mut bytes = Zeroizing::new([0u8; SLH_DSA_SHA2_256S_SIGNING_KEY_LEN]);
    file.read_exact(bytes.as_mut())
        .map_err(|e| format!("read 128-byte checkpoint signing key: {e}"))?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file
        .read(extra.as_mut())
        .map_err(|e| format!("read checkpoint signing key: {e}"))?
        != 0
    {
        return Err("checkpoint signing key must be exactly 128 bytes".into());
    }
    SlhDsaSigningKey::from_bytes(bytes.as_ref()).map_err(|e| e.to_string())
}

pub(crate) fn sign(
    key: &SlhDsaSigningKey,
    digests: &CheckpointPqDigests,
) -> Result<CheckpointPqWire, String> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("checkpoint signing randomness: {e}"))?;
    let signed = sign_checkpoint_pq(key, digests, &randomizer).map_err(|e| e.to_string())?;
    Ok(CheckpointPqWire {
        key_id_hex: hex::encode(signed.key_id),
        signature_hex: hex::encode(signed.signature),
    })
}

pub(crate) fn digests(
    shard_id: &str,
    ledger_root: &str,
    tree_size: i64,
    timestamp: i64,
    authority_hash: &str,
    previous_root_hex: &str,
    smt_root_hex: &str,
) -> Result<CheckpointPqDigests, String> {
    let root = crate::zk::proof::parse_fr(ledger_root).map_err(|e| e.to_string())?;
    let authority = crate::zk::proof::parse_fr(authority_hash).map_err(|e| e.to_string())?;
    let root_bytes = decode_hex(&crate::zk::chunk::fr_to_hex(root), "checkpoint ledger root")?;
    let previous = decode_hex(previous_root_hex, "checkpoint previous root")?;
    let smt = decode_hex(smt_root_hex, "checkpoint SMT root")?;
    Ok(CheckpointPqDigests {
        statement: super::checkpoint_statement_digest_v2(
            super::CHECKPOINT_SCOPE_SHARD,
            shard_id,
            &root,
            tree_size,
            timestamp,
            &authority,
        ),
        transition: olympus_crypto::persist_message(&previous, &root_bytes, tree_size),
        smt_root: olympus_crypto::smt_root_attest_message(
            shard_id.as_bytes(),
            &root_bytes,
            tree_size,
            &smt,
        ),
    })
}

/// Resolve an operator pin for this checkpoint's authenticated BJJ authority.
pub(crate) fn verify(
    authority_hash: &str,
    digests: &CheckpointPqDigests,
    signature: &CheckpointPqWire,
) -> Result<(), String> {
    let config = std::env::var("OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS")
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS is not configured")?;
    let keys: std::collections::HashMap<String, String> = serde_json::from_str(&config)
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be a JSON object")?;
    let key = keys
        .get(authority_hash)
        .ok_or("missing independently pinned checkpoint PQ key")?;
    let key = decode_hex::<64>(key, "pinned checkpoint PQ key")?;
    olympus_crypto::checkpoint_pq::verify_checkpoint_pq(&key, digests, &signature.decode()?)
        .map_err(|e| e.to_string())
}
