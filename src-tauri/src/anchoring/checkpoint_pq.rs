// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::path::Path;

use olympus_crypto::checkpoint_pq::{
    sign_checkpoint_pq, CheckpointPqDigests, CheckpointPqSignature,
};
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
    SLH_DSA_SHA2_256S_SIGNING_KEY_LEN,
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

/// The local node's own checkpoint PQ public key, published by the producer.
///
/// Own-checkpoint emission and bundle export verify rows this node produced. An
/// operator who pins only *remote* authorities must still be able to re-emit and
/// export its own evidence, so those two paths may verify under this key instead
/// of requiring a self-pin. Peer checkpoints never use it: their authority must
/// be pinned in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`.
static LOCAL_PUBLIC_KEY: std::sync::OnceLock<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]> =
    std::sync::OnceLock::new();

/// Publish the local signing key's public half for [`verify_own`].
///
/// Called by the anchor cron when it loads `OLYMPUS_CHECKPOINT_PQ_KEY_FILE`.
/// Registering it up front keeps key import (which runs a sign/verify probe) out
/// of the request paths that export or re-emit a checkpoint.
pub(crate) fn register_local_key(key: &SlhDsaSigningKey) {
    if let Ok(bytes) = <[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>::try_from(key.public_key_bytes()) {
        let _ = LOCAL_PUBLIC_KEY.set(bytes);
    }
}

/// Resolve an operator pin for this checkpoint's authenticated BJJ authority.
fn pinned_key(authority_hash: &str) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let config = std::env::var("OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS")
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS is not configured")?;
    let keys: std::collections::HashMap<String, String> = serde_json::from_str(&config)
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be a JSON object")?;
    let key = keys
        .get(authority_hash)
        .ok_or("missing independently pinned checkpoint PQ key")?;
    decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(key, "pinned checkpoint PQ key")
}

/// Verify a checkpoint PQ leg against the operator's independent pin.
///
/// Fail-closed: an unpinned authority is an error, never a fallback to the key
/// the row itself carries. Peer checkpoints always take this path, which is why
/// it exists only in a federation build; own-checkpoint emission and export use
/// [`verify_own`].
#[cfg(feature = "federation")]
pub(crate) fn verify(
    authority_hash: &str,
    digests: &CheckpointPqDigests,
    signature: &CheckpointPqWire,
) -> Result<(), String> {
    let key = pinned_key(authority_hash)?;
    olympus_crypto::checkpoint_pq::verify_checkpoint_pq(&key, digests, &signature.decode()?)
        .map_err(|e| e.to_string())
}

/// Verify the PQ leg of a checkpoint this node produced itself (own-checkpoint
/// emission and bundle export).
///
/// The independent pin wins whenever one is configured, exactly as for a peer.
/// When the authority is *not* pinned, a row whose PQ key ID is the locally
/// loaded key's ID is verified under that key; a row naming any other key still
/// fails with the pin error, so this never becomes a general "trust the key the
/// row attached" path.
pub(crate) fn verify_own(
    authority_hash: &str,
    digests: &CheckpointPqDigests,
    signature: &CheckpointPqWire,
) -> Result<(), String> {
    let pin_error = match pinned_key(authority_hash) {
        Ok(key) => {
            return olympus_crypto::checkpoint_pq::verify_checkpoint_pq(
                &key,
                digests,
                &signature.decode()?,
            )
            .map_err(|e| e.to_string());
        }
        Err(error) => error,
    };
    let local = LOCAL_PUBLIC_KEY
        .get()
        .ok_or_else(|| format!("{pin_error}; no local checkpoint PQ key is loaded either"))?;
    let decoded = signature.decode()?;
    if decoded.key_id != olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(local) {
        return Err(pin_error);
    }
    olympus_crypto::checkpoint_pq::verify_checkpoint_pq(local, digests, &decoded)
        .map_err(|e| e.to_string())
}
