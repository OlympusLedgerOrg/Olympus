// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use olympus_crypto::checkpoint_pq::CheckpointPqSignature;
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
    SLH_DSA_SHA2_256S_SIGNING_KEY_LEN,
};
use olympus_crypto::trust_list::TrustRole;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::trust::{KeyIdClass, SnapshotTrustResolver};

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

/// Load an offline ADR-0041 trust-list signing key (`olympus-pq-keygen
/// --purpose trust`) for `olympus-trust sign`. Same file checks as every
/// other PQ key file; the node itself never loads one.
pub fn load_trust_signing_key(path: &Path) -> Result<SlhDsaSigningKey, String> {
    load_signing_key_file(path, "trust")
}

/// One loaded PQ role's identity, for cross-role distinctness. Holds no
/// secret material: the file-object identity, a domain-separated
/// fingerprint of the file bytes, and the public key. The path is
/// deliberately not retained: a path string is not an identity, and
/// canonicalising it after the read would reintroduce the path race the
/// validated handle exists to close.
#[derive(Clone)]
struct LoadedPqRole {
    file_identity: super::safe_file::SecretFileIdentity,
    file_fingerprint: [u8; 32],
    public_key: Vec<u8>,
}

/// Process-global role registry. Semantics, all fail-closed:
///
/// * Registration is atomic under the mutex; file reading/validation
///   happens before the lock, so concurrent loaders race only at
///   registration and exactly one identity per role is ever recorded.
/// * The first identity registered for a role wins for the process
///   lifetime. Reloading the identical key succeeds; a different key
///   for the same role refuses (rotation is restart + re-pin), whichever
///   load order the roles arrive in.
/// * A key whose file object, bytes, or public key matches the other
///   role refuses, in either load order.
/// * A poisoned lock refuses every subsequent load rather than guessing.
///
/// Tests use isolated `PqRoleRegistry` instances; only production loads
/// touch the global.
#[derive(Default)]
struct PqRoleRegistry {
    roles: HashMap<&'static str, LoadedPqRole>,
}

impl PqRoleRegistry {
    fn check(
        &self,
        purpose: &'static str,
        file_identity: Option<super::safe_file::SecretFileIdentity>,
        file_fingerprint: &[u8; 32],
        public_key: &[u8],
    ) -> Result<(), String> {
        for (other_purpose, other) in &self.roles {
            if *other_purpose == purpose {
                if file_fingerprint != &other.file_fingerprint || public_key != other.public_key {
                    return Err(format!(
                        "{purpose} PQ key already loaded with a different identity in this                          process; restart to rotate"
                    ));
                }
                continue;
            }
            if file_identity == Some(other.file_identity)
                || file_fingerprint == &other.file_fingerprint
                || public_key == other.public_key
            {
                return Err(format!(
                    "{purpose} and {other_purpose} PQ roles must not share a key file or key:                      generate a distinct key per role with olympus-pq-keygen"
                ));
            }
        }
        Ok(())
    }

    fn register(&mut self, purpose: &'static str, loaded: LoadedPqRole) -> Result<(), String> {
        self.check(
            purpose,
            Some(loaded.file_identity),
            &loaded.file_fingerprint,
            &loaded.public_key,
        )?;
        self.roles.entry(purpose).or_insert(loaded);
        Ok(())
    }
}

static LOADED_PQ_ROLES: Mutex<Option<PqRoleRegistry>> = Mutex::new(None);

/// The PQ signing roles, each with its own key file and key-ID domain.
const PQ_PURPOSES: [&str; 4] = ["checkpoint", "credential", "redaction", "trust"];

fn check_purpose(purpose: &str) -> Result<(), String> {
    if PQ_PURPOSES.contains(&purpose) {
        Ok(())
    } else {
        Err(format!(
            "purpose must be \"checkpoint\", \"credential\", \"redaction\" or \"trust\", \
             got {purpose:?}"
        ))
    }
}

/// Load a persistent 128-byte raw FIPS 205 SHA2-256s private key. `purpose`
/// names the role ("checkpoint", "credential", "redaction").
///
/// ADR-0043 Phase 0: the file is read through
/// `safe_file::read_secret_file_exact` — no symlink/reparse/hard-link,
/// exact length, owner-only permissions (Unix mode/owner, Windows DACL),
/// one validated handle, zeroizing buffer. A failing file is a named
/// refusal with remediation; nothing is auto-chmodded or silently
/// accepted. The same path, file object, bytes, or public key under the
/// other PQ role refuses, as does key material embedding another role's
/// configured 32-byte secret (ingest/blind; the retired
/// `OLYMPUS_ANCHOR_SIGN_KEY` is ignored entirely and not checked).
pub(crate) fn load_signing_key_file(
    path: &Path,
    purpose: &'static str,
) -> Result<SlhDsaSigningKey, String> {
    load_signing_key_file_registered(path, purpose, None)
}

fn load_signing_key_file_registered(
    path: &Path,
    purpose: &'static str,
    registry: Option<&Mutex<PqRoleRegistry>>,
) -> Result<SlhDsaSigningKey, String> {
    check_purpose(purpose)?;
    let (bytes, file_identity) =
        super::safe_file::read_secret_file_exact::<SLH_DSA_SHA2_256S_SIGNING_KEY_LEN>(path)
            .map_err(|e| {
                format!(
                    "{purpose} signing key file {} refused: {e}. Provision it with \
                     olympus-pq-keygen, or fix the file's ownership/permissions; \
                     Olympus never auto-chmods secret files",
                    path.display()
                )
            })?;
    let (key, identity) = validate_signing_key(purpose, bytes.as_ref(), file_identity)?;
    register_signing_role(purpose, identity, registry)?;
    Ok(key)
}

fn validate_signing_key(
    purpose: &'static str,
    bytes: &[u8],
    file_identity: super::safe_file::SecretFileIdentity,
) -> Result<(SlhDsaSigningKey, LoadedPqRole), String> {
    reject_cross_role_secret(purpose, bytes)?;
    let key = SlhDsaSigningKey::from_bytes(bytes).map_err(|e| e.to_string())?;
    let loaded = LoadedPqRole {
        file_identity,
        file_fingerprint: pq_file_fingerprint(bytes),
        public_key: key.public_key_bytes(),
    };
    Ok((key, loaded))
}

fn register_signing_role(
    purpose: &'static str,
    loaded: LoadedPqRole,
    registry: Option<&Mutex<PqRoleRegistry>>,
) -> Result<(), String> {
    with_pq_role_registry(registry, |state| state.register(purpose, loaded))
}

fn with_pq_role_registry<T>(
    registry: Option<&Mutex<PqRoleRegistry>>,
    action: impl FnOnce(&mut PqRoleRegistry) -> Result<T, String>,
) -> Result<T, String> {
    match registry {
        Some(registry) => {
            let mut state = registry
                .lock()
                .map_err(|_| "PQ role registry lock poisoned".to_owned())?;
            action(&mut state)
        }
        None => {
            let mut state = LOADED_PQ_ROLES
                .lock()
                .map_err(|_| "PQ role registry lock poisoned".to_owned())?;
            action(state.get_or_insert_with(PqRoleRegistry::default))
        }
    }
}

/// In-process distinctness fingerprint only — never persisted, signed, or
/// compared across implementations, so it is not a registered protocol
/// domain. The tag follows the `OLY:` namespace and the existing
/// `OLY:REDACTION:BLIND-SECRET:FINGERPRINT:V1` precedent, and cannot
/// collide with a signing domain because the output is never accepted as
/// a signature or key ID anywhere.
fn pq_file_fingerprint(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"OLY:PQ:KEY-FILE:FINGERPRINT:V1");
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
    let fingerprint = *hasher.finalize().as_bytes();
    hasher.reset();
    fingerprint
}

/// Refuse PQ key material that embeds another role's 32-byte secret as
/// one of its four 32-byte quarters (seed/prf/pk-seed/root).
///
/// Coverage limit, stated plainly: only secrets configured through these
/// environment variables are visible here. The development seed (database
/// only), or ingest/blind secrets reached by derivation from it, are not
/// compared — Phase 1 custody closes that. A
/// variable that is present but malformed or non-UTF-8 fails closed
/// instead of silently contributing nothing. Environment strings and
/// decoded secrets are held in zeroizing containers and dropped before
/// return; the environment itself remains readable via `/proc` to the
/// same user, which zeroization here does not change.
fn reject_cross_role_secret(purpose: &str, bytes: &[u8]) -> Result<(), String> {
    let mut others: Vec<(&'static str, Zeroizing<[u8; 32]>)> = Vec::new();
    for (name, var) in [
        ("ingest signing", "OLYMPUS_INGEST_SIGNING_KEY"),
        ("redaction blind", "OLYMPUS_REDACTION_BLIND_SECRET"),
    ] {
        match std::env::var(var) {
            Ok(value) if value.trim().is_empty() => {}
            Ok(value) => {
                let value = Zeroizing::new(value);
                let secret = decode_hex_zeroizing::<32>(value.trim(), var).map_err(|_| {
                    format!(
                        "{var} is set but is not 32-byte hex; refusing to load the \
                         {purpose} PQ key without the cross-role check"
                    )
                })?;
                others.push((name, secret));
            }
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "{var} is set but is not valid UTF-8; refusing to load the \
                     {purpose} PQ key without the cross-role check"
                ));
            }
        }
    }
    reject_cross_role_secret_against(purpose, bytes, &others)
}

fn decode_hex_zeroizing<const N: usize>(
    s: &str,
    field: &str,
) -> Result<Zeroizing<[u8; N]>, String> {
    let mut bytes = Zeroizing::new([0u8; N]);
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || (b'A'..=b'F').contains(&b))
    {
        return Err(format!("{field} must be {} hexadecimal characters", 2 * N));
    }
    hex::decode_to_slice(s, bytes.as_mut()).map_err(|_| format!("invalid {field}"))?;
    Ok(bytes)
}

fn reject_cross_role_secret_against(
    purpose: &str,
    bytes: &[u8],
    others: &[(&str, Zeroizing<[u8; 32]>)],
) -> Result<(), String> {
    for quarter in bytes.chunks_exact(32) {
        for (name, secret) in others {
            // Plain equality: no constant-time claim is made. Both values
            // are already in this process's memory and the only output is
            // the accept/refuse decision the caller asked for.
            if quarter == secret.as_ref() {
                return Err(format!(
                    "{purpose} PQ key material embeds the {name} secret: \
                     generate an independent PQ key with olympus-pq-keygen"
                ));
            }
        }
    }
    Ok(())
}

/// Generate a fresh SLH-DSA-SHA2-256s key file for `purpose`
/// ("checkpoint", "credential" or "redaction") at `path`, refusing to
/// overwrite.
///
/// Three independent 32-byte seeds come from the OS CSPRNG and go through
/// FIPS 205 `slh_keygen_internal` (`SlhDsaSigningKey::from_seeds`); the
/// file is the 128-byte encoding `SK.seed || SK.prf || PK.seed || PK.root`
/// written owner-only via `safe_file::create_secret_file`, then re-read
/// through the same audited file handle before registering its role. Returns
/// `(public_key_hex, key_id_hex)` for pinning; the private bytes are
/// never printed or returned.
pub fn generate_signing_key_file(
    path: &Path,
    purpose: &'static str,
) -> Result<(String, String), String> {
    generate_signing_key_file_registered(path, purpose, None)
}

fn generate_signing_key_file_registered(
    path: &Path,
    purpose: &'static str,
    registry: Option<&Mutex<PqRoleRegistry>>,
) -> Result<(String, String), String> {
    check_purpose(purpose)?;
    let mut seeds = Zeroizing::new([0u8; 96]);
    rand::rngs::OsRng
        .try_fill_bytes(seeds.as_mut())
        .map_err(|e| format!("PQ key generation randomness: {e}"))?;
    let seed = |i: usize| -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&seeds[32 * i..32 * (i + 1)]);
        out
    };
    let key = SlhDsaSigningKey::from_seeds(&seed(0), &seed(1), &seed(2));
    let public_key = key.public_key_bytes();
    if public_key.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN {
        return Err("generated PQ public key has unexpected length".to_owned());
    }
    // FIPS 205 encoding: SK.seed || SK.prf || PK.seed || PK.root, where
    // the public key is PK.seed || PK.root.
    let mut encoded = Zeroizing::new([0u8; SLH_DSA_SHA2_256S_SIGNING_KEY_LEN]);
    encoded[..96].copy_from_slice(seeds.as_ref());
    encoded[96..].copy_from_slice(&public_key[32..]);
    // Private/public consistency before anything touches disk:
    // `from_bytes` recomputes nothing itself but runs a deterministic
    // sign/verify probe, so an encoded PK.root inconsistent with the
    // seeds is refused here rather than at first use.
    let encoded_key = SlhDsaSigningKey::from_bytes(encoded.as_ref())
        .map_err(|_| "generated PQ key failed its sign/verify self-test".to_owned())?;
    if encoded_key.public_key_bytes() != public_key {
        return Err("generated PQ key encoding is inconsistent with its public key".to_owned());
    }
    drop(encoded_key);
    let public_key_array: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| "generated PQ public key has unexpected length".to_owned())?;
    // A trust-list signer (ADR-0041) is named by its key itself, not by an
    // artifact key ID, so it has none.
    let key_id_hex = match purpose {
        "checkpoint" => hex::encode(olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(
            &public_key_array,
        )),
        "redaction" => hex::encode(olympus_crypto::redaction::redaction_pq_key_id(
            &public_key_array,
        )),
        "trust" => String::new(),
        _ => hex::encode(olympus_crypto::sbt_pq::sbt_pq_key_id(&public_key_array)),
    };
    let encoded_bytes: &[u8; SLH_DSA_SHA2_256S_SIGNING_KEY_LEN] = &encoded;
    reject_cross_role_secret(purpose, encoded_bytes)?;
    let fingerprint = pq_file_fingerprint(encoded_bytes);
    with_pq_role_registry(registry, |state| {
        // Reject a known role conflict before creating any output. Keep the
        // registry lock until the verified file identity has been registered.
        state.check(purpose, None, &fingerprint, &public_key)?;
        super::safe_file::create_secret_file(path, encoded_bytes, |persisted, identity| {
            let (_, loaded) = validate_signing_key(purpose, persisted, identity)?;
            if persisted != encoded_bytes || loaded.public_key != public_key {
                return Err("generated PQ key changed during write/readback".to_owned());
            }
            // Publish only after permissions, durability, and exact readback all passed.
            state.register(purpose, loaded)
        })
        .map_err(|e| {
            format!(
                "provision {purpose} signing key file {}: {e}",
                path.display()
            )
        })
    })?;
    Ok((hex::encode(public_key), key_id_hex))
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
#[derive(Debug)]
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
/// Every reader holds a checkpoint to it at the checkpoint's own timestamp:
/// a pinned key signs and verifies only inside its window (audit A5-P2-2), and
/// the persistence challenge answers `proven` only there (ADR-0031 §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PinWindow {
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
}

impl PinWindow {
    /// Whether `at` lies inside the window; an open end is unbounded.
    pub(crate) fn covers(&self, at: i64) -> bool {
        self.valid_from.is_none_or(|from| at >= from)
            && self.valid_until.is_none_or(|until| at <= until)
    }

    /// The window for an error message, both ends inclusive.
    fn describe(&self) -> String {
        let end = |bound: Option<i64>| bound.map_or_else(|| "open".to_owned(), |t| t.to_string());
        format!(
            "valid_from {}, valid_until {}",
            end(self.valid_from),
            end(self.valid_until)
        )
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

/// Every pin in a `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` value, parsed and
/// checked exactly as verification parses it (label = key ID, window order),
/// for ADR-0041 genesis import. A blank value is an empty set.
pub(crate) fn parse_pins_for_import(
    config: &str,
) -> Result<Vec<([u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], PinWindow)>, String> {
    Ok(parse_pins(Some(config))?
        .unwrap_or_default()
        .into_iter()
        .map(|(_, key, window)| (key, window))
        .collect())
}

/// Where an accepted checkpoint key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySource {
    /// `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`, before genesis.
    Pinned,
    /// The locally loaded key, unpinned, before genesis. No window.
    Local,
    /// A `checkpoint_authority` entry of the Active trust-list snapshot,
    /// after genesis (ADR-0041 step 6).
    TrustList,
}

/// One checkpoint key this node accepts, as `GET /monitor/checkpoint-authorities`
/// publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcceptedCheckpointKey {
    pub public_key: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
    pub source: KeySource,
    /// Both ends inclusive. A trust-list window, which ends before its
    /// `valid_until`, is served with `valid_until - 1`.
    pub window: PinWindow,
}

/// Every checkpoint key [`trusted_checkpoint_key`] can resolve. Before
/// genesis: each operator pin (in key ID order, with its window), then the
/// locally loaded key when no pin already names it; malformed pin
/// configuration is an error, exactly as it is for verification. After
/// genesis: the Active snapshot's `checkpoint_authority` entries alone, with
/// their windows, and none while the snapshot is stale or after a failed
/// startup reconciliation.
pub(crate) fn accepted_keys() -> Result<Vec<AcceptedCheckpointKey>, String> {
    match crate::trust::runtime::active_unless_failed() {
        Ok(snapshot) => accepted_keys_from(snapshot.as_deref(), pin_config),
        Err(_) => Ok(Vec::new()),
    }
}

fn accepted_keys_from(
    snapshot: Option<&SnapshotTrustResolver>,
    pins: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<Vec<AcceptedCheckpointKey>, String> {
    match snapshot {
        Some(resolver) => Ok(accepted_keys_from_snapshot(resolver)),
        None => accepted_keys_with_config(pins()?.as_deref(), LOCAL_PUBLIC_KEY.get()),
    }
}

fn accepted_keys_from_snapshot(resolver: &SnapshotTrustResolver) -> Vec<AcceptedCheckpointKey> {
    resolver
        .issuers_granted(TrustRole::CheckpointAuthority)
        .into_iter()
        .filter_map(|entry| {
            let public_key = <[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>::try_from(
                entry.pubkey.public_key.as_slice(),
            )
            .ok()?;
            Some(AcceptedCheckpointKey {
                public_key,
                source: KeySource::TrustList,
                window: PinWindow {
                    valid_from: Some(entry.valid_from),
                    valid_until: Some(entry.valid_until.saturating_sub(1)),
                },
            })
        })
        .collect()
}

fn accepted_keys_with_config(
    config: Option<&str>,
    local: Option<&[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>,
) -> Result<Vec<AcceptedCheckpointKey>, String> {
    let mut keys: Vec<AcceptedCheckpointKey> = parse_pins(config)?
        .unwrap_or_default()
        .into_iter()
        .map(|(_, public_key, window)| AcceptedCheckpointKey {
            public_key,
            source: KeySource::Pinned,
            window,
        })
        .collect();
    if let Some(local) = local {
        if !keys.iter().any(|k| k.public_key == *local) {
            keys.push(AcceptedCheckpointKey {
                public_key: *local,
                source: KeySource::Local,
                window: PinWindow::default(),
            });
        }
    }
    Ok(keys)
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

/// The trusted public key for a v6 checkpoint this node produced itself,
/// signed at `signed_at` (its `checkpoint_timestamp`). Never the key the row
/// names: the key is resolved by key ID from the trust source.
///
/// Before genesis: a matching pin wins, but only when its validity window
/// covers `signed_at` (audit A5-P2-2). A pin whose window does not is a
/// refusal, never a fall-through to the local key, so a retired key stops
/// signing and its out-of-window rows stop verifying even while it is still
/// the loaded one. Without a matching pin, the locally loaded key is used
/// only when `key_id` is its ID. Malformed pin configuration fails on both
/// paths.
///
/// After genesis (ADR-0041 step 6, §8): only a `checkpoint_authority` entry
/// of the Active snapshot whose window covers `signed_at`, and only while
/// the snapshot is fresh. The pins and the local key add nothing, and a
/// failed startup reconciliation is an error, never "before genesis".
pub(crate) fn trusted_checkpoint_key(
    key_id: &[u8; 32],
    signed_at: i64,
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    trusted_checkpoint_key_from(
        crate::trust::runtime::active_unless_failed()?.as_deref(),
        pin_config,
        LOCAL_PUBLIC_KEY.get(),
        key_id,
        signed_at,
    )
}

fn trusted_checkpoint_key_from(
    snapshot: Option<&SnapshotTrustResolver>,
    pins: impl FnOnce() -> Result<Option<String>, String>,
    local: Option<&[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>,
    key_id: &[u8; 32],
    signed_at: i64,
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    match snapshot {
        Some(resolver) => snapshot_checkpoint_key(resolver, key_id, signed_at),
        None => trusted_key_for_own_with_config(pins()?.as_deref(), local, key_id, signed_at),
    }
}

fn snapshot_checkpoint_key(
    resolver: &SnapshotTrustResolver,
    key_id: &[u8; 32],
    signed_at: i64,
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    resolver
        .issuer_for_key_id(
            KeyIdClass::Checkpoint,
            key_id,
            TrustRole::CheckpointAuthority,
            signed_at,
        )
        .and_then(|entry| {
            <[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>::try_from(entry.pubkey.public_key.as_slice())
                .ok()
        })
        .ok_or_else(|| {
            format!(
                "the trust-list snapshot does not grant checkpoint PQ key {} the \
                 checkpoint_authority role at {signed_at} (role, validity window or snapshot \
                 freshness)",
                hex::encode(key_id)
            )
        })
}

fn trusted_key_for_own_with_config(
    config: Option<&str>,
    local: Option<&[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]>,
    key_id: &[u8; 32],
    signed_at: i64,
) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let pin_error = match lookup_pin_by_key_id(config, key_id)? {
        PinLookup::Pinned(key, window) if window.covers(signed_at) => return Ok(key),
        PinLookup::Pinned(_, window) => {
            return Err(format!(
                "checkpoint PQ key {} is pinned in OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS with a \
                 validity window ({}) that does not cover {signed_at}",
                hex::encode(key_id),
                window.describe()
            ))
        }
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

/// Whether `key_id` is trusted with a validity window covering `at`
/// (ADR-0031 §4's "trusted, in-window" key). Before genesis: pinned in
/// `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`; the locally loaded key does not
/// count, because an unpinned key is not one a third party has been told to
/// accept, and malformed configuration is an error. After genesis: granted
/// `checkpoint_authority` at `at` by the fresh Active snapshot, which is what
/// third parties are told to accept.
#[cfg(feature = "federation")]
pub(crate) fn trusted_in_window(key_id: &[u8; 32], at: i64) -> Result<bool, String> {
    trusted_in_window_from(
        crate::trust::runtime::active_unless_failed()?.as_deref(),
        pin_config,
        key_id,
        at,
    )
}

#[cfg(feature = "federation")]
fn trusted_in_window_from(
    snapshot: Option<&SnapshotTrustResolver>,
    pins: impl FnOnce() -> Result<Option<String>, String>,
    key_id: &[u8; 32],
    at: i64,
) -> Result<bool, String> {
    match snapshot {
        Some(resolver) => Ok(snapshot_checkpoint_key(resolver, key_id, at).is_ok()),
        None => pinned_in_window_with_config(pins()?.as_deref(), key_id, at),
    }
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
    answer: &olympus_crypto::persistence_challenge::PersistenceChallengeAnswerV2<'_>,
) -> Result<CheckpointPqSignature, String> {
    let mut randomizer = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(randomizer.as_mut())
        .map_err(|e| format!("persistence answer signing randomness: {e}"))?;
    olympus_crypto::persistence_challenge::sign_persistence_challenge_v2(key, answer, &randomizer)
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
            trusted_key_for_own_with_config(None, Some(&pk), &id, 0).unwrap(),
            pk
        );
        assert_eq!(
            trusted_key_for_own_with_config(Some("   "), Some(&pk), &id, 0).unwrap(),
            pk
        );
        let other = trusted_key_for_own_with_config(None, Some(&pk), &[9; 32], 0)
            .expect_err("another key ID must not resolve to the local key");
        assert!(other.contains("not configured"), "{other}");
        let none = trusted_key_for_own_with_config(None, None, &id, 0).expect_err("no key at all");
        assert!(none.contains("no local checkpoint PQ key"), "{none}");
    }

    /// A pinned key resolves only inside its validity window (audit A5-P2-2):
    /// both ends are inclusive, an open end is unbounded, and outside the
    /// window the lookup fails instead of falling back to the local key, even
    /// when the local key is the pinned one, so a retired key that is still
    /// loaded neither signs nor verifies past its `valid_until`.
    #[test]
    fn a_pinned_key_resolves_only_inside_its_window() {
        let pk = test_public_key();
        let id = key_id(&pk);
        let windowed = |window: &str| {
            format!(
                r#"{{"{}":{{"public_key":"{}"{window}}}}}"#,
                label(&pk),
                hex::encode(pk)
            )
        };
        let bounded = windowed(r#","valid_from":100,"valid_until":200"#);
        for at in [100, 150, 200] {
            assert_eq!(
                trusted_key_for_own_with_config(Some(&bounded), Some(&pk), &id, at).unwrap(),
                pk,
                "inside the window at {at}"
            );
        }
        for at in [99, 201, i64::MAX] {
            let e = trusted_key_for_own_with_config(Some(&bounded), Some(&pk), &id, at)
                .expect_err("outside the window must not resolve, not even to the local key");
            assert!(
                e.contains("validity window (valid_from 100, valid_until 200)")
                    && e.contains(&format!("does not cover {at}")),
                "{e}"
            );
        }
        // Through the public entry point's pre-genesis path, with the pins read.
        let e =
            trusted_checkpoint_key_from(None, || Ok(Some(bounded.clone())), Some(&pk), &id, 201)
                .expect_err("expired pin");
        assert!(e.contains("does not cover 201"), "{e}");
        // Open ends: only the given bound applies.
        let until = windowed(r#","valid_until":200"#);
        assert!(trusted_key_for_own_with_config(Some(&until), None, &id, i64::MIN).is_ok());
        let e = trusted_key_for_own_with_config(Some(&until), None, &id, 201).unwrap_err();
        assert!(e.contains("valid_from open, valid_until 200"), "{e}");
        let from = windowed(r#","valid_from":100"#);
        assert!(trusted_key_for_own_with_config(Some(&from), None, &id, i64::MAX).is_ok());
        assert!(trusted_key_for_own_with_config(Some(&from), None, &id, 99).is_err());
        // A bare pin has no window at all.
        let bare = format!(r#"{{"{}":"{}"}}"#, label(&pk), hex::encode(pk));
        for at in [i64::MIN, 0, i64::MAX] {
            assert!(trusted_key_for_own_with_config(Some(&bare), None, &id, at).is_ok());
        }
    }

    /// Malformed pin configuration fails instead of falling back (PR #1970).
    #[test]
    fn malformed_pin_config_never_falls_back_to_the_local_key() {
        let pk = test_public_key();
        let id = key_id(&pk);
        let json = trusted_key_for_own_with_config(Some("{not json"), Some(&pk), &id, 0)
            .expect_err("malformed JSON must fail");
        assert!(json.contains("must be a JSON object"), "{json}");
        let pin = trusted_key_for_own_with_config(Some(r#"{"a":"zz"}"#), Some(&pk), &id, 0)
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
            trusted_key_for_own_with_config(Some(&config), Some(&local), &key_id(&pinned), 0)
                .unwrap(),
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
            .expect_err("the malformed entry is an error");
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
                    .expect_err("a mislabelled pin is an error");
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

    /// The published key set is every pin with its window, then the local key
    /// unless a pin already names it; a malformed pin list is an error, never
    /// a shorter list.
    #[test]
    fn accepted_keys_are_the_pins_then_an_unpinned_local_key() {
        let a = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let b = [0x0b; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let local = [0x0c; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let config = format!(
            r#"{{"{}":"{}","{}":{{"public_key":"{}","valid_from":5,"valid_until":9}}}}"#,
            label(&a),
            hex::encode(a),
            label(&b),
            hex::encode(b)
        );
        let mut pins = vec![
            AcceptedCheckpointKey {
                public_key: a,
                source: KeySource::Pinned,
                window: PinWindow::default(),
            },
            AcceptedCheckpointKey {
                public_key: b,
                source: KeySource::Pinned,
                window: PinWindow {
                    valid_from: Some(5),
                    valid_until: Some(9),
                },
            },
        ];
        pins.sort_by_key(|k| label(&k.public_key));

        let with_local = accepted_keys_with_config(Some(&config), Some(&local)).unwrap();
        let mut expected = pins.clone();
        expected.push(AcceptedCheckpointKey {
            public_key: local,
            source: KeySource::Local,
            window: PinWindow::default(),
        });
        assert_eq!(with_local, expected);

        // A local key that is also pinned is listed once, as the pin.
        assert_eq!(
            accepted_keys_with_config(Some(&config), Some(&a)).unwrap(),
            pins
        );
        assert_eq!(accepted_keys_with_config(None, None).unwrap(), Vec::new());
        assert_eq!(
            accepted_keys_with_config(None, Some(&local)).unwrap(),
            vec![AcceptedCheckpointKey {
                public_key: local,
                source: KeySource::Local,
                window: PinWindow::default(),
            }]
        );
        let mislabelled = format!(r#"{{"{}":"{}"}}"#, label(&b), hex::encode(a));
        assert_eq!(
            accepted_keys_with_config(Some(&mislabelled), Some(&local))
                .expect_err("a mislabelled pin fails the whole set"),
            format!(
                "pinned checkpoint PQ key {}: the label is not the key ID of its public key",
                label(&b)
            )
        );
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
        // The own-checkpoint key resolution holds to the same window.
        assert_eq!(
            trusted_key_for_own_with_config(Some(&config), None, &key_id(&b), 150).unwrap(),
            b
        );
        assert!(trusted_key_for_own_with_config(Some(&config), None, &key_id(&b), 201).is_err());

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
    #[test]
    fn generated_key_file_loads_and_refuses_other_role_and_clobber() {
        // Isolated registry: this test must not poison (or depend on) the
        // process-global role identities other tests observe.
        let registry = Mutex::new(PqRoleRegistry::default());
        let directory = tempfile::tempdir().expect("temp dir");
        // Canonicalise: macOS tempdirs sit under the /var symlink, and
        // secret paths refuse intermediate links by design.
        let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
        let path = base.join("checkpoint.key");
        let (public_key_hex, key_id_hex) =
            generate_signing_key_file_registered(&path, "checkpoint", Some(&registry))
                .expect("keygen");
        assert_eq!(public_key_hex.len(), 128);
        assert_eq!(key_id_hex.len(), 64);
        // No clobber.
        assert!(
            generate_signing_key_file_registered(&path, "checkpoint", Some(&registry)).is_err()
        );
        let unused_path = base.join("another-checkpoint.key");
        let error =
            generate_signing_key_file_registered(&unused_path, "checkpoint", Some(&registry))
                .expect_err("already registered checkpoint role refuses");
        assert!(error.contains("already loaded"), "{error}");
        assert!(
            !unused_path.exists(),
            "known conflict must not create output"
        );
        // Same file under the other role refuses (path/identity/bytes).
        let error = match load_signing_key_file_registered(&path, "credential", Some(&registry)) {
            Ok(_) => panic!("same file both roles must refuse"),
            Err(error) => error,
        };
        assert!(error.contains("must not share"), "{error}");
        // A distinct credential key loads fine.
        let other = base.join("credential.key");
        generate_signing_key_file_registered(&other, "credential", Some(&registry))
            .expect("credential keygen");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
            let error = match load_signing_key_file_registered(&path, "checkpoint", Some(&registry))
            {
                Ok(_) => panic!("world-readable must refuse"),
                Err(error) => error,
            };
            assert!(error.contains("chmod 600"), "{error}");
            assert!(error.contains("never auto-chmods"), "{error}");
        }
    }

    fn loaded_role(file: u64, fingerprint: u8, public: u8) -> LoadedPqRole {
        LoadedPqRole {
            file_identity: super::super::safe_file::SecretFileIdentity {
                volume: 1,
                file: [file as u8; 16],
            },
            file_fingerprint: [fingerprint; 32],
            public_key: vec![public; 64],
        }
    }

    /// Registry semantics in both load orders: identical reload succeeds,
    /// a different key for the same role refuses, and any identity
    /// overlap across roles refuses whichever role registered first.
    #[test]
    fn role_registry_is_order_independent_and_fail_closed() {
        for first in ["checkpoint", "credential"] {
            let second = if first == "checkpoint" {
                "credential"
            } else {
                "checkpoint"
            };
            let mut registry = PqRoleRegistry::default();
            registry
                .register(first, loaded_role(1, 1, 1))
                .expect("first role");
            registry
                .register(first, loaded_role(1, 1, 1))
                .expect("identical reload");
            assert!(
                registry.register(first, loaded_role(2, 2, 2)).is_err(),
                "same-role identity swap must refuse ({first} first)"
            );
            for overlap in [
                loaded_role(1, 9, 9), // same file object
                loaded_role(9, 1, 9), // same bytes
                loaded_role(9, 9, 1), // same public key
            ] {
                assert!(
                    registry.register(second, overlap).is_err(),
                    "cross-role overlap must refuse ({first} first)"
                );
            }
            registry
                .register(second, loaded_role(2, 2, 2))
                .expect("distinct second role");
        }
    }

    /// Concurrent registration of conflicting identities for one role:
    /// exactly one wins, every loser refuses, and the recorded identity
    /// is the winner's.
    #[test]
    fn role_registry_concurrent_conflict_has_exactly_one_winner() {
        let registry = std::sync::Arc::new(Mutex::new(PqRoleRegistry::default()));
        let mut handles = Vec::new();
        for i in 0..8_u8 {
            let registry = std::sync::Arc::clone(&registry);
            handles.push(std::thread::spawn(move || {
                registry
                    .lock()
                    .expect("registry lock")
                    .register("checkpoint", loaded_role(u64::from(i), i, i))
                    .is_ok()
            }));
        }
        let winners = handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(winners, 1, "exactly one concurrent identity may register");
    }

    #[test]
    fn cross_role_secret_embedding_refuses() {
        let mut bytes = [3_u8; 128];
        bytes[32..64].copy_from_slice(&[9_u8; 32]);
        let error = reject_cross_role_secret_against(
            "checkpoint",
            &bytes,
            &[("ingest signing", Zeroizing::new([9_u8; 32]))],
        )
        .expect_err("embedded ingest secret must refuse");
        assert!(error.contains("ingest signing"), "{error}");
        reject_cross_role_secret_against(
            "checkpoint",
            &bytes,
            &[("ingest signing", Zeroizing::new([8_u8; 32]))],
        )
        .expect("unrelated secret passes");
    }

    // ── After genesis: the Active snapshot is the only trust source ──────

    /// A fresh-at-`now` resolver over a snapshot (lifetime [0, 1_000))
    /// whose `checkpoint_authority` and `credential_authority` roles are
    /// active, listing `entries` as
    /// (key, roles, valid_from, valid_until).
    fn snapshot_resolver(
        entries: &[(
            [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
            &[TrustRole],
            i64,
            i64,
        )],
        now: i64,
    ) -> SnapshotTrustResolver {
        use olympus_crypto::trust_list::{
            snapshot_digest_v2, PqPubKey, TrustListSnapshotV2, TrustedIssuerEntry,
            TRUST_SNAPSHOT_FORMAT_VERSION_V2,
        };
        use std::collections::{BTreeMap, BTreeSet};
        let snapshot = TrustListSnapshotV2 {
            format_version: TRUST_SNAPSHOT_FORMAT_VERSION_V2,
            sequence: 1,
            issued_at: 0,
            expires_at: 1_000,
            activation_at: 0,
            previous_snapshot_digest: None,
            // Another role is active too, so a test can show it never leaks
            // into checkpoint trust.
            active_roles: BTreeSet::from([
                TrustRole::CheckpointAuthority,
                TrustRole::CredentialAuthority,
            ]),
            entries: entries
                .iter()
                .map(|(key, roles, valid_from, valid_until)| TrustedIssuerEntry {
                    pubkey: PqPubKey::slh_dsa_sha2_256s(*key),
                    roles: roles.iter().copied().collect(),
                    valid_from: *valid_from,
                    valid_until: *valid_until,
                })
                .collect(),
            rotation_policies: BTreeMap::new(),
            recovery_keys: BTreeMap::new(),
        };
        let digest = snapshot_digest_v2(&snapshot);
        SnapshotTrustResolver::with_clock(
            snapshot,
            digest,
            crate::trust::TrustFreshnessConfig {
                max_age: crate::trust::FreshnessLimit::Unset,
                max_lifetime: crate::trust::FreshnessLimit::Unset,
            },
            std::sync::Arc::new(move || now),
        )
    }

    const CHECKPOINT: &[TrustRole] = &[TrustRole::CheckpointAuthority];

    /// The pin source after genesis: reading it at all is the bug.
    fn unread_pins() -> Result<Option<String>, String> {
        panic!("the pins were read after genesis")
    }

    #[test]
    fn after_genesis_checkpoint_keys_resolve_only_through_the_snapshot() {
        let listed = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let local = [0x0c; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let resolver = snapshot_resolver(&[(listed, CHECKPOINT, 100, 200)], 50);
        let resolve = |key: &[u8; 64], at| {
            trusted_checkpoint_key_from(
                Some(&resolver),
                unread_pins,
                Some(&local),
                &key_id(key),
                at,
            )
        };

        // Before genesis, the local key resolves by its ID (pins unset).
        assert_eq!(
            trusted_checkpoint_key_from(None, || Ok(None), Some(&local), &key_id(&local), 0)
                .unwrap(),
            local
        );
        // After genesis, only a listed key inside its window: the end is
        // exclusive, as the snapshot defines it.
        assert_eq!(resolve(&listed, 100).unwrap(), listed);
        assert_eq!(resolve(&listed, 199).unwrap(), listed);
        for at in [99, 200] {
            let e = resolve(&listed, at).unwrap_err();
            assert!(e.contains("does not grant"), "{at}: {e}");
        }
        // The local key is not listed, so it no longer verifies.
        let e = resolve(&local, 150).unwrap_err();
        assert!(e.contains("does not grant"), "{e}");
    }

    #[test]
    fn after_genesis_the_role_and_freshness_gate_checkpoint_keys() {
        let key = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        // Listed, but for another role only.
        let other_role =
            snapshot_resolver(&[(key, &[TrustRole::CredentialAuthority], 0, 1_000)], 50);
        let e =
            trusted_checkpoint_key_from(Some(&other_role), unread_pins, None, &key_id(&key), 50)
                .unwrap_err();
        assert!(e.contains("does not grant"), "{e}");
        // An expired snapshot trusts nobody, and never falls back to pins.
        let expired = snapshot_resolver(&[(key, CHECKPOINT, 0, 1_000)], 1_000);
        let e = trusted_checkpoint_key_from(Some(&expired), unread_pins, None, &key_id(&key), 50)
            .unwrap_err();
        assert!(e.contains("does not grant"), "{e}");
        assert_eq!(
            accepted_keys_from(Some(&expired), unread_pins).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn after_genesis_accepted_keys_are_the_snapshots_with_inclusive_windows() {
        let a = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let b = [0x0b; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let resolver = snapshot_resolver(
            &[
                (a, CHECKPOINT, 100, 200),
                // Its window has closed, but it still verifies what it
                // signed inside it, so it is still published.
                (b, CHECKPOINT, 0, 40),
                ([0x0e; 64], &[TrustRole::CredentialAuthority], 0, 1_000),
            ],
            50,
        );
        assert_eq!(
            accepted_keys_from(Some(&resolver), unread_pins).unwrap(),
            vec![
                AcceptedCheckpointKey {
                    public_key: a,
                    source: KeySource::TrustList,
                    window: PinWindow {
                        valid_from: Some(100),
                        valid_until: Some(199),
                    },
                },
                AcceptedCheckpointKey {
                    public_key: b,
                    source: KeySource::TrustList,
                    window: PinWindow {
                        valid_from: Some(0),
                        valid_until: Some(39),
                    },
                },
            ]
        );
    }

    #[cfg(feature = "federation")]
    #[test]
    fn after_genesis_persistence_trust_is_the_snapshot_grant() {
        let key = [0x0a; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let resolver = snapshot_resolver(&[(key, CHECKPOINT, 100, 200)], 50);
        let at =
            |t| trusted_in_window_from(Some(&resolver), unread_pins, &key_id(&key), t).unwrap();
        assert!(!at(99) && at(100) && at(199) && !at(200));
        // Before genesis: the pin decides.
        let pinned = format!(r#"{{"{}":"{}"}}"#, label(&key), hex::encode(key));
        assert!(!trusted_in_window_from(None, || Ok(None), &key_id(&key), 150).unwrap());
        assert!(trusted_in_window_from(None, || Ok(Some(pinned)), &key_id(&key), 150).unwrap());
    }
}
