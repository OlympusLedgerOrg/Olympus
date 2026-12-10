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
    load_signing_key_file(path, "checkpoint")
}

/// Load a persistent 128-byte raw FIPS 205 SHA2-256s private key. `purpose`
/// names the key in errors ("checkpoint", "credential").
pub(crate) fn load_signing_key_file(
    path: &Path,
    purpose: &str,
) -> Result<SlhDsaSigningKey, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {purpose} signing key: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("inspect {purpose} signing key: {e}"))?
        .is_file()
    {
        return Err(format!("{purpose} signing key must be a regular file"));
    }
    let mut bytes = Zeroizing::new([0u8; SLH_DSA_SHA2_256S_SIGNING_KEY_LEN]);
    file.read_exact(bytes.as_mut())
        .map_err(|e| format!("read 128-byte {purpose} signing key: {e}"))?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file
        .read(extra.as_mut())
        .map_err(|e| format!("read {purpose} signing key: {e}"))?
        != 0
    {
        return Err(format!("{purpose} signing key must be exactly 128 bytes"));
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

/// Read `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`.
///
/// A missing variable is `None`. A value that is not valid UTF-8 is an error:
/// treating it as unset would let a broken configuration reach the local-key
/// fallback in [`verify_own`].
fn pin_config() -> Result<Option<String>, String> {
    pin_config_from(std::env::var("OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS"))
}

fn pin_config_from(result: Result<String, std::env::VarError>) -> Result<Option<String>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be valid UTF-8".to_owned())
        }
    }
}

/// Result of resolving an operator pin for one authenticated BJJ authority.
enum PinLookup {
    /// A valid pin for this authority.
    Pinned([u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
    /// No pin: the variable is unset/blank, or this authority is absent.
    Absent(String),
}

/// Resolve `authority_hash` from the raw pin configuration.
///
/// `config` is the value of `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`; `None` (or a
/// blank value) means the variable is unset. Only a missing variable or a
/// missing authority counts as "not pinned": malformed JSON and a malformed
/// hex pin are configuration errors, so they never become a local-key fallback.
fn lookup_pin(config: Option<&str>, authority_hash: &str) -> Result<PinLookup, String> {
    let config = config.map(str::trim).filter(|value| !value.is_empty());
    let Some(config) = config else {
        return Ok(PinLookup::Absent(
            "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS is not configured".to_owned(),
        ));
    };
    let keys: std::collections::HashMap<String, String> = serde_json::from_str(config)
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be a JSON object")?;
    let Some(key) = keys.get(authority_hash) else {
        return Ok(PinLookup::Absent(
            "missing independently pinned checkpoint PQ key".to_owned(),
        ));
    };
    decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(key, "pinned checkpoint PQ key")
        .map(PinLookup::Pinned)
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
    let config = pin_config()?;
    let key = match lookup_pin(config.as_deref(), authority_hash)? {
        PinLookup::Pinned(key) => key,
        PinLookup::Absent(error) => return Err(error),
    };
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
/// row attached" path. Malformed pin configuration fails on both paths.
pub(crate) fn verify_own(
    authority_hash: &str,
    digests: &CheckpointPqDigests,
    signature: &CheckpointPqWire,
) -> Result<(), String> {
    let config = pin_config()?;
    verify_own_with_config(config.as_deref(), authority_hash, digests, signature)
}

/// [`verify_own`] with the pin configuration passed in, so the local-key
/// fallback can be tested without mutating the process environment.
fn verify_own_with_config(
    config: Option<&str>,
    authority_hash: &str,
    digests: &CheckpointPqDigests,
    signature: &CheckpointPqWire,
) -> Result<(), String> {
    let pin_error = match lookup_pin(config, authority_hash)? {
        PinLookup::Pinned(key) => {
            return olympus_crypto::checkpoint_pq::verify_checkpoint_pq(
                &key,
                digests,
                &signature.decode()?,
            )
            .map_err(|e| e.to_string());
        }
        PinLookup::Absent(error) => error,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The deterministic checkpoint signing fixture shared with the integration
    /// tests (src-tauri/tests/common/checkpoint_pq_key.rs).
    const TEST_KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707074869ea27fd42842bc5d1de568bd07f86555d6c04e203b81462b72c60f78613ab";
    const TEST_AUTHORITY: &str = "test-authority";

    /// One signed own-checkpoint, built once: key import runs a sign/verify
    /// probe and SLH-DSA signing is slow.
    fn own_checkpoint() -> &'static (CheckpointPqDigests, CheckpointPqWire) {
        static FIXTURE: std::sync::OnceLock<(CheckpointPqDigests, CheckpointPqWire)> =
            std::sync::OnceLock::new();
        FIXTURE.get_or_init(|| {
            let bytes = hex::decode(TEST_KEY_HEX).expect("128-byte test key");
            let key = SlhDsaSigningKey::from_bytes(&bytes).expect("decode the test key");
            register_local_key(&key);
            let digests = CheckpointPqDigests {
                statement: [1; 32],
                transition: [2; 32],
                smt_root: [3; 32],
            };
            let wire = sign(&key, &digests).expect("sign the test checkpoint");
            (digests, wire)
        })
    }

    /// An absent pin (unset or blank) still verifies an own checkpoint under
    /// the locally loaded key.
    #[test]
    fn absent_pin_falls_back_to_the_local_key() {
        let (digests, wire) = own_checkpoint();
        verify_own_with_config(None, TEST_AUTHORITY, digests, wire)
            .expect("unpinned own checkpoint verifies under the local key");
        verify_own_with_config(Some("   "), TEST_AUTHORITY, digests, wire)
            .expect("a blank variable counts as unset");
    }

    /// Malformed pin configuration fails instead of falling back to the local
    /// key: only an *absent* pin may fall back (PR #1970 review).
    #[test]
    fn malformed_pin_config_never_falls_back_to_the_local_key() {
        let (digests, wire) = own_checkpoint();
        let json = verify_own_with_config(Some("{not json"), TEST_AUTHORITY, digests, wire)
            .expect_err("malformed JSON must fail");
        assert!(json.contains("must be a JSON object"), "{json}");
        let pin = verify_own_with_config(
            Some(r#"{"test-authority":"zz"}"#),
            TEST_AUTHORITY,
            digests,
            wire,
        )
        .expect_err("a malformed pin must fail");
        assert!(pin.contains("pinned checkpoint PQ key"), "{pin}");
    }

    /// A non-UTF-8 value is a broken configuration, never an absent pin.
    #[test]
    fn non_unicode_pin_config_is_an_error_not_an_absent_pin() {
        assert!(pin_config_from(Err(std::env::VarError::NotPresent))
            .expect("a missing variable is not an error")
            .is_none());
        let error = pin_config_from(Err(std::env::VarError::NotUnicode(
            std::ffi::OsString::from("x"),
        )))
        .expect_err("a non-UTF-8 value must fail");
        assert!(error.contains("valid UTF-8"), "{error}");
    }

    /// A valid pin resolves; a missing authority is the only absent case.
    #[test]
    fn lookup_pin_treats_only_missing_entries_as_unpinned() {
        let config = format!(r#"{{"{TEST_AUTHORITY}":"{}"}}"#, "0a".repeat(64));
        match lookup_pin(Some(&config), TEST_AUTHORITY).expect("valid pin parses") {
            PinLookup::Pinned(key) => assert_eq!(key, [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
            PinLookup::Absent(error) => panic!("expected a pin, got {error}"),
        }
        match lookup_pin(Some(&config), "someone-else").expect("a missing entry is not an error") {
            PinLookup::Absent(error) => {
                assert!(error.contains("missing independently pinned"), "{error}")
            }
            PinLookup::Pinned(_) => panic!("an absent authority must not resolve a pin"),
        }
    }
}
