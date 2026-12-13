// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::path::Path;

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
    SLH_DSA_SHA2_256S_SIGNING_KEY_LEN,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// The loaded checkpoint signing key, for federation checkpoint co-signing.
static LOCAL_SIGNER: std::sync::OnceLock<std::sync::Arc<SlhDsaSigningKey>> =
    std::sync::OnceLock::new();

/// Publish the loaded checkpoint signing key: its public half for
/// [`verify_own`] (see [`register_local_key`]) and the key itself for
/// federation co-signing, which approves peers' checkpoints with this node's
/// checkpoint key (`OLY:CHECKPOINT:QUORUM:V3`, ADR-0048 step 4). The anchor
/// cron already holds the key for the process's lifetime; this shares it.
pub(crate) fn register_local_signer(key: std::sync::Arc<SlhDsaSigningKey>) {
    register_local_key(&key);
    let _ = LOCAL_SIGNER.set(key);
}

/// The checkpoint signing key, once the anchor cron has loaded it.
#[cfg(feature = "federation")]
pub(crate) fn local_signer() -> Option<std::sync::Arc<SlhDsaSigningKey>> {
    LOCAL_SIGNER.get().cloned()
}

/// Sign an `OLY:CHECKPOINT:QUORUM:V3` approval with fresh OS randomness
/// (hedged FIPS 205).
#[cfg(feature = "federation")]
pub(crate) fn sign_quorum_v3(
    key: &SlhDsaSigningKey,
    checkpoint: &olympus_crypto::checkpoint_v6::CheckpointV6,
    origin_key_id: &[u8; 32],
    threshold: u32,
    roster: &[[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]],
) -> Result<CheckpointPqSignature, String> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("checkpoint quorum signing randomness: {e}"))?;
    olympus_crypto::checkpoint_quorum::sign_checkpoint_quorum_v3(
        key,
        checkpoint,
        origin_key_id,
        threshold,
        roster,
        &randomizer,
    )
    .map_err(|e| e.to_string())
}

/// The local checkpoint public key, once the anchor cron has loaded it.
/// Federation publishes it so peers can pin this node (wire v5), and bundle
/// export counts it as a trusted witness.
pub(crate) fn local_public_key() -> Option<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]> {
    LOCAL_PUBLIC_KEY.get().copied()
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
// The window is read only by the federation-gated persistence challenge.
#[cfg_attr(not(feature = "federation"), allow(dead_code))]
enum PinLookup {
    /// A valid pin and its validity window.
    Pinned([u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], PinWindow),
    /// No pin: the variable is unset/blank, or no entry matches.
    Absent(String),
}

/// One operator pin: its label (the key ID of its key, in lowercase hex), the
/// pinned public key, and its optional validity window.
type Pin = (String, [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], PinWindow);

/// A pin's validity window in Unix seconds, both ends inclusive and optional.
/// Only the persistence challenge consults it (ADR-0031 §4: `proven` needs a
/// pinned key in its window at the checkpoint time); every other reader
/// resolves the key by ID alone, as before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PinWindow {
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
}

impl PinWindow {
    /// Whether `at` lies inside the window; an open end is unbounded.
    #[cfg_attr(not(feature = "federation"), allow(dead_code))]
    pub(crate) fn covers(&self, at: i64) -> bool {
        self.valid_from.is_none_or(|from| at >= from)
            && self.valid_until.is_none_or(|until| at <= until)
    }
}

/// A pin value: the bare public key hex, or an object that adds a window.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RawPin {
    Key(String),
    Windowed(RawWindowedPin),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindowedPin {
    public_key: String,
    #[serde(default)]
    valid_from: Option<i64>,
    #[serde(default)]
    valid_until: Option<i64>,
}

/// The raw pin map: key ID hex -> public key hex or `{"public_key",
/// "valid_from", "valid_until"}`. `None` (or a blank value) means unset.
/// `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` is a JSON object whose values are
/// pinned SLH-DSA public keys in hex, optionally with a validity window, each
/// under its own key ID (ADR-0041's pin-file rule, shared with
/// `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`).
fn raw_pins(
    config: Option<&str>,
) -> Result<Option<std::collections::BTreeMap<String, RawPin>>, String> {
    let Some(config) = config.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    serde_json::from_str(config).map(Some).map_err(|_| {
        "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS must be a JSON object whose values are a \
         public key in hex or {\"public_key\", \"valid_from\", \"valid_until\"}"
            .to_owned()
    })
}

/// Parse and decode every pin (lookup by key ID has to see them all). Every
/// value must decode: a malformed pin is a configuration error, never an
/// absent pin, so it can never become a local-key fallback.
fn parse_pins(config: Option<&str>) -> Result<Option<Vec<Pin>>, String> {
    let Some(keys) = raw_pins(config)? else {
        return Ok(None);
    };
    keys.into_iter()
        .map(|(label, raw)| {
            let (key, window) = match raw {
                RawPin::Key(key) => (key, PinWindow::default()),
                RawPin::Windowed(pin) => (
                    pin.public_key,
                    PinWindow {
                        valid_from: pin.valid_from,
                        valid_until: pin.valid_until,
                    },
                ),
            };
            if let (Some(from), Some(until)) = (window.valid_from, window.valid_until) {
                if from > until {
                    return Err(format!(
                        "pinned checkpoint PQ key {label}: valid_from is after valid_until"
                    ));
                }
            }
            let key =
                decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(&key, "pinned checkpoint PQ key")?;
            // The label names the key, so an operator reading the pin list
            // sees the same identifier that checkpoints, peers and logs use.
            if label != hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&key)) {
                return Err(format!(
                    "pinned checkpoint PQ key {label}: the label is not the key ID of its \
                     public key"
                ));
            }
            Ok((label, key, window))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

const UNCONFIGURED: &str = "OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS is not configured";

/// Resolve the pinned key whose key ID is `key_id` (v6 checkpoints, which
/// name their signer only by key ID).
fn lookup_pin_by_key_id(config: Option<&str>, key_id: &[u8; 32]) -> Result<PinLookup, String> {
    let Some(pins) = parse_pins(config)? else {
        return Ok(PinLookup::Absent(UNCONFIGURED.to_owned()));
    };
    Ok(pins
        .into_iter()
        .find(|(_, key, _)| olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(key) == *key_id)
        .map_or_else(
            || {
                PinLookup::Absent(format!(
                    "checkpoint PQ key {} is not pinned in OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS",
                    hex::encode(key_id)
                ))
            },
            |(_, key, window)| PinLookup::Pinned(key, window),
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
        PinLookup::Pinned(key, _) => return Ok(key),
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

/// Whether `key_id` is pinned in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` with a
/// validity window covering `at` (ADR-0031 §4's "trusted, in-window" key).
/// The locally loaded key does not count: an unpinned key is not one a third
/// party has been told to accept. Malformed configuration is an error.
#[cfg(feature = "federation")]
pub(crate) fn pinned_in_window(key_id: &[u8; 32], at: i64) -> Result<bool, String> {
    pinned_in_window_with_config(pin_config()?.as_deref(), key_id, at)
}

#[cfg(feature = "federation")]
fn pinned_in_window_with_config(
    config: Option<&str>,
    key_id: &[u8; 32],
    at: i64,
) -> Result<bool, String> {
    Ok(match lookup_pin_by_key_id(config, key_id)? {
        PinLookup::Pinned(_, window) => window.covers(at),
        PinLookup::Absent(_) => false,
    })
}

/// Sign an `OLY:PERSISTENCE:CHALLENGE:V2` answer with fresh OS randomness
/// (hedged FIPS 205).
#[cfg(feature = "federation")]
pub(crate) fn sign_persistence_answer(
    key: &SlhDsaSigningKey,
    answer: &olympus_crypto::persistence_challenge_v2::PersistenceChallengeAnswerV2<'_>,
) -> Result<CheckpointPqSignature, String> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("persistence answer signing randomness: {e}"))?;
    olympus_crypto::persistence_challenge_v2::sign_persistence_challenge_v2(
        key,
        answer,
        &randomizer,
    )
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

    /// The label a pin must carry: its key's ID in lowercase hex.
    fn label(key: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]) -> String {
        hex::encode(key_id(key))
    }

    /// A pin resolves by key ID, and wins over the local key.
    #[test]
    fn pins_resolve_by_key_id() {
        let pinned = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let config = format!(r#"{{"{}":"{}"}}"#, label(&pinned), hex::encode(pinned));
        let local = test_public_key();
        assert_eq!(
            trusted_key_for_own_with_config(Some(&config), Some(&local), &key_id(&pinned)).unwrap(),
            pinned
        );
        match lookup_pin_by_key_id(Some(&config), &key_id(&local)).unwrap() {
            PinLookup::Absent(e) => assert!(e.contains("is not pinned"), "{e}"),
            PinLookup::Pinned(..) => panic!("an unpinned key ID must not resolve"),
        }
    }

    /// One malformed pin fails every lookup: lookup by key ID has to see
    /// them all, so a broken entry can never read as "not pinned".
    #[test]
    fn a_malformed_pin_fails_lookup_by_key_id() {
        let good = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let config = format!(
            r#"{{"{}":"{}","broken":"not-hex"}}"#,
            label(&good),
            hex::encode(good)
        );
        let err = lookup_pin_by_key_id(Some(&config), &key_id(&good))
            .err()
            .expect("the malformed entry is an error");
        assert_eq!(
            err,
            format!(
                "pinned checkpoint PQ key must be {} lowercase hexadecimal characters",
                2 * SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN
            )
        );
    }

    /// A pin's label must be its key's ID: another key's ID, a free-form
    /// name or uppercase hex is a configuration error, even for a lookup of
    /// some other key, so a mislabelled list never half-loads.
    #[test]
    fn a_pin_label_must_be_its_key_id() {
        let a = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let b = [0x0b; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        for wrong in [
            label(&b),
            "checkpoint-signer".to_owned(),
            label(&a).to_uppercase(),
        ] {
            let config = format!(r#"{{"{wrong}":"{}"}}"#, hex::encode(a));
            for lookup in [key_id(&a), key_id(&b)] {
                let err = lookup_pin_by_key_id(Some(&config), &lookup)
                    .err()
                    .expect("a mislabelled pin is an error");
                assert_eq!(
                    err,
                    format!(
                        "pinned checkpoint PQ key {wrong}: the label is not the key ID of its \
                         public key"
                    )
                );
            }
        }
        // Positive control: the same key under its own ID resolves.
        let config = format!(r#"{{"{}":"{}"}}"#, label(&a), hex::encode(a));
        assert!(matches!(
            lookup_pin_by_key_id(Some(&config), &key_id(&a)).unwrap(),
            PinLookup::Pinned(key, _) if key == a
        ));
    }

    /// A pin may carry a validity window; a bare key is unbounded. Only a
    /// pinned key counts, and an inverted or unknown-field window is refused.
    #[cfg(feature = "federation")]
    #[test]
    fn pin_windows_bound_the_persistence_trust_check() {
        let a = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let b = [0x0b; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let config = format!(
            r#"{{"{}":"{}","{}":{{"public_key":"{}","valid_from":100,"valid_until":200}}}}"#,
            label(&a),
            hex::encode(a),
            label(&b),
            hex::encode(b)
        );
        let at = |id: &[u8; 32], t| pinned_in_window_with_config(Some(&config), id, t).unwrap();
        assert!(at(&key_id(&a), i64::MIN) && at(&key_id(&a), i64::MAX));
        assert!(!at(&key_id(&b), 99));
        assert!(at(&key_id(&b), 100) && at(&key_id(&b), 200));
        assert!(!at(&key_id(&b), 201));
        // Unpinned (including the local key): never in window.
        assert!(!at(&key_id(&test_public_key()), 150));
        assert!(!pinned_in_window_with_config(None, &key_id(&a), 150).unwrap());
        // Windowed pins still resolve for every other reader.
        assert_eq!(
            trusted_key_for_own_with_config(Some(&config), None, &key_id(&b)).unwrap(),
            b
        );

        let inverted = format!(
            r#"{{"{}":{{"public_key":"{}","valid_from":2,"valid_until":1}}}}"#,
            label(&b),
            hex::encode(b)
        );
        let e = pinned_in_window_with_config(Some(&inverted), &key_id(&b), 1).unwrap_err();
        assert!(e.contains("valid_from is after valid_until"), "{e}");
        let unknown = format!(
            r#"{{"{}":{{"public_key":"{}","roles":[]}}}}"#,
            label(&b),
            hex::encode(b)
        );
        let e = pinned_in_window_with_config(Some(&unknown), &key_id(&b), 1).unwrap_err();
        assert!(e.contains("must be a JSON object"), "{e}");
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
