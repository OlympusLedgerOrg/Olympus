// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::path::Path;

#[cfg(feature = "federation")]
use olympus_crypto::checkpoint_pq::CheckpointPqDigests;
use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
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

/// Sign a v6 checkpoint (ADR-0048) with fresh OS randomness (hedged FIPS 205).
pub(crate) fn sign_v6(
    key: &SlhDsaSigningKey,
    checkpoint: &olympus_crypto::checkpoint_v6::CheckpointV6,
) -> Result<CheckpointPqSignature, String> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("checkpoint signing randomness: {e}"))?;
    olympus_crypto::checkpoint_v6::sign_checkpoint(key, checkpoint, &randomizer)
        .map_err(|e| e.to_string())
}

/// Federation wire v4's PQ digests (Poseidon root, BJJ authority). Only peer
/// checkpoints still arriving on wire v4 use this, until wire v5 (ADR-0048).
#[cfg(feature = "federation")]
pub(crate) fn digests_v2(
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

/// Result of resolving an operator pin.
enum PinLookup {
    /// A valid pin.
    Pinned([u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
    /// No pin: the variable is unset/blank, or no entry matches.
    Absent(String),
}

/// One operator pin: its free-form label and the pinned public key.
type Pin = (String, [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]);

/// The raw pin map: label -> public key hex. `None` (or a blank value) means
/// unset. `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` is a JSON object whose values
/// are pinned SLH-DSA public keys in hex; a key's label is free-form
/// (operators have used the BJJ authority hash, which federation wire v4
/// still looks up).
fn raw_pins(
    config: Option<&str>,
) -> Result<Option<std::collections::BTreeMap<String, String>>, String> {
    let Some(config) = config.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    serde_json::from_str(config)
        .map(Some)
        .map_err(|_| "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be a JSON object".to_owned())
}

/// Parse and decode every pin (lookup by key ID has to see them all). Every
/// value must decode: a malformed pin is a configuration error, never an
/// absent pin, so it can never become a local-key fallback.
fn parse_pins(config: Option<&str>) -> Result<Option<Vec<Pin>>, String> {
    let Some(keys) = raw_pins(config)? else {
        return Ok(None);
    };
    keys.into_iter()
        .map(|(label, key)| {
            decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(&key, "pinned checkpoint PQ key")
                .map(|key| (label, key))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

const UNCONFIGURED: &str = "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS is not configured";

/// Resolve the pin labelled `authority_hash` (federation wire v4 only).
#[cfg(any(test, feature = "federation"))]
fn lookup_pin(config: Option<&str>, authority_hash: &str) -> Result<PinLookup, String> {
    let Some(pins) = raw_pins(config)? else {
        return Ok(PinLookup::Absent(UNCONFIGURED.to_owned()));
    };
    // Decode only the entry asked for, so one malformed pin fails its own
    // peer rather than every wire-v4 peer.
    let Some(key) = pins.get(authority_hash) else {
        return Ok(PinLookup::Absent(
            "missing independently pinned checkpoint PQ key".to_owned(),
        ));
    };
    decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(key, "pinned checkpoint PQ key")
        .map(PinLookup::Pinned)
}

/// Resolve the pinned key whose key ID is `key_id` (v6 checkpoints, which
/// name their signer only by key ID).
fn lookup_pin_by_key_id(config: Option<&str>, key_id: &[u8; 32]) -> Result<PinLookup, String> {
    let Some(pins) = parse_pins(config)? else {
        return Ok(PinLookup::Absent(UNCONFIGURED.to_owned()));
    };
    Ok(pins
        .into_iter()
        .find(|(_, key)| olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(key) == *key_id)
        .map_or_else(
            || {
                PinLookup::Absent(format!(
                    "checkpoint PQ key {} is not pinned in OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS",
                    hex::encode(key_id)
                ))
            },
            |(_, key)| PinLookup::Pinned(key),
        ))
}

/// The trusted public key for a v6 checkpoint this node produced itself.
///
/// A matching pin wins. Without one, the locally loaded key is used only when
/// `key_id` is its ID, so this never becomes "trust the key the row names".
/// Malformed pin configuration fails on both paths.
pub(crate) fn trusted_key_for_own(
    key_id: &[u8; 32],
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    trusted_key_for_own_with_config(pin_config()?.as_deref(), LOCAL_PUBLIC_KEY.get(), key_id)
}

fn trusted_key_for_own_with_config(
    config: Option<&str>,
    local: Option<&[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>,
    key_id: &[u8; 32],
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let pin_error = match lookup_pin_by_key_id(config, key_id)? {
        PinLookup::Pinned(key) => return Ok(key),
        PinLookup::Absent(error) => error,
    };
    match local {
        Some(local) if olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(local) == *key_id => {
            Ok(*local)
        }
        Some(_) => Err(pin_error),
        None => Err(format!(
            "{pin_error}; no local checkpoint PQ key is loaded either"
        )),
    }
}

/// Verify a wire-v4 peer checkpoint's PQ leg against the pin labelled with its
/// BJJ authority hash. Fail-closed: an unpinned authority is an error.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The deterministic checkpoint signing fixture shared with the integration
    /// tests (src-tauri/tests/common/checkpoint_pq_key.rs).
    const TEST_KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707074869ea27fd42842bc5d1de568bd07f86555d6c04e203b81462b72c60f78613ab";

    fn test_public_key() -> [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] {
        let bytes = hex::decode(TEST_KEY_HEX).expect("128-byte test key");
        SlhDsaSigningKey::from_bytes(&bytes)
            .expect("decode the test key")
            .public_key_bytes()
            .try_into()
            .unwrap()
    }

    fn key_id(pk: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]) -> [u8; 32] {
        olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(pk)
    }

    /// An absent pin (unset or blank) still resolves an own checkpoint's key
    /// to the locally loaded key, and only when the key IDs match.
    #[test]
    fn absent_pin_falls_back_to_the_local_key_only_for_its_id() {
        let pk = test_public_key();
        let id = key_id(&pk);
        assert_eq!(
            trusted_key_for_own_with_config(None, Some(&pk), &id).unwrap(),
            pk
        );
        assert_eq!(
            trusted_key_for_own_with_config(Some("   "), Some(&pk), &id).unwrap(),
            pk
        );
        let other = trusted_key_for_own_with_config(None, Some(&pk), &[9; 32])
            .expect_err("another key ID must not resolve to the local key");
        assert!(other.contains("not configured"), "{other}");
        let none = trusted_key_for_own_with_config(None, None, &id).expect_err("no key at all");
        assert!(none.contains("no local checkpoint PQ key"), "{none}");
    }

    /// Malformed pin configuration fails instead of falling back (PR #1970).
    #[test]
    fn malformed_pin_config_never_falls_back_to_the_local_key() {
        let pk = test_public_key();
        let id = key_id(&pk);
        let json = trusted_key_for_own_with_config(Some("{not json"), Some(&pk), &id)
            .expect_err("malformed JSON must fail");
        assert!(json.contains("must be a JSON object"), "{json}");
        let pin = trusted_key_for_own_with_config(Some(r#"{"a":"zz"}"#), Some(&pk), &id)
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

    /// A pin resolves by key ID whatever its label, and wins over the local key.
    #[test]
    fn pins_resolve_by_key_id() {
        let pinned = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let config = format!(r#"{{"any-label":"{}"}}"#, hex::encode(pinned));
        let local = test_public_key();
        assert_eq!(
            trusted_key_for_own_with_config(Some(&config), Some(&local), &key_id(&pinned)).unwrap(),
            pinned
        );
        match lookup_pin_by_key_id(Some(&config), &key_id(&local)).unwrap() {
            PinLookup::Absent(e) => assert!(e.contains("is not pinned"), "{e}"),
            PinLookup::Pinned(_) => panic!("an unpinned key ID must not resolve"),
        }
    }

    /// Wire v4 still looks pins up by label.
    #[test]
    fn lookup_pin_treats_only_missing_labels_as_unpinned() {
        let config = format!(r#"{{"test-authority":"{}"}}"#, "0a".repeat(64));
        match lookup_pin(Some(&config), "test-authority").expect("valid pin parses") {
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

    /// A malformed pin fails only the peer it belongs to.
    #[test]
    fn lookup_pin_isolates_a_malformed_entry() {
        let config = format!(
            r#"{{"good":"{}","broken":"not-hex"}}"#,
            "0a".repeat(SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN)
        );
        assert!(matches!(
            lookup_pin(Some(&config), "good"),
            Ok(PinLookup::Pinned(_))
        ));
        let err = lookup_pin(Some(&config), "broken")
            .err()
            .expect("the malformed entry itself is an error");
        assert!(err.contains("pinned checkpoint PQ key"), "{err}");
        // Lookup by key ID must see every pin, so there it stays fail-closed.
        assert!(lookup_pin_by_key_id(Some(&config), &[0; 32]).is_err());
    }

    /// `sign_v6` output verifies under the key it was made with.
    #[test]
    fn sign_v6_round_trips() {
        let key = SlhDsaSigningKey::from_bytes(&hex::decode(TEST_KEY_HEX).unwrap()).unwrap();
        let cp = olympus_crypto::checkpoint_v6::CheckpointV6 {
            shard_id: "files".into(),
            snapshot_root: [1; 32],
            size: 1,
            signed_at_unix: 1,
            prior_root: [2; 32],
            blake3_smt_root: [3; 32],
        };
        let sig = sign_v6(&key, &cp).unwrap();
        olympus_crypto::checkpoint_pq::verify_checkpoint_pq(
            &test_public_key(),
            &cp.digests().into(),
            &sig,
        )
        .unwrap();
    }
}
