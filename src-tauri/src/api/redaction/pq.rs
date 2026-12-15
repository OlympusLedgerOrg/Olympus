// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 5: the SLH-DSA-SHA2-256s redaction issuer key that signs V5
//! bundles (`olympus_crypto::redaction_v5`).
//!
//! The key is its own role, separate from the checkpoint and credential keys
//! and from the Ed25519 ingest key that signs V4 bundles. Its key ID is
//! `BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public_key)`.
//!
//! `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS` pins the keys this node vouches for,
//! current and retired, as a JSON object keyed by key ID (lowercase hex) with
//! the 128-hex-character public key as the value. A label that is not its
//! key's ID is a configuration error. This node's own key is always included.

use olympus_crypto::redaction_v5::{redaction_pq_key_id, RedactionPqPublicKey};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use zeroize::Zeroizing;

use crate::anchoring::checkpoint_pq::decode_hex;

/// Path to the persistent 128-byte FIPS 205 redaction signing key.
pub(crate) const KEY_FILE_ENV: &str = "OLYMPUS_REDACTION_PQ_KEY_FILE";
/// Static pins for redaction issuer keys, current and retired.
pub(crate) const TRUSTED_KEYS_ENV: &str = "OLYMPUS_REDACTION_PQ_TRUSTED_KEYS";
const DEV_KEY_DOMAIN: &[u8] = b"OLY:REDACTION:PQ:DEV:V1";

/// Resolve the redaction signing key once at startup.
///
/// 1. `OLYMPUS_REDACTION_PQ_KEY_FILE`: an operator-provisioned key file,
///    created with `olympus-pq-keygen --purpose redaction`.
/// 2. **Development only**: a key derived from the persisted BJJ authority
///    key under its own BLAKE3 domain, so a fresh checkout can sign without
///    setup.
///
/// Production without a key file returns `Ok(None)`. Key import is slow, so
/// call this off the async runtime.
pub(crate) fn resolve_signing_key(
    bjj_authority_key: Option<&[u8; 32]>,
) -> Result<Option<SlhDsaSigningKey>, String> {
    if let Some(path) = std::env::var_os(KEY_FILE_ENV) {
        return crate::anchoring::checkpoint_pq::load_signing_key_file(
            std::path::Path::new(&path),
            "redaction",
        )
        .map(Some);
    }
    if !crate::env::allows_development_fallbacks() {
        return Ok(None);
    }
    Ok(bjj_authority_key.map(derive_dev_key))
}

/// The development redaction key: FIPS 205 seeds from a domain-separated
/// BLAKE3 XOF over the BJJ authority key. Never used in production.
fn derive_dev_key(bjj_authority_key: &[u8; 32]) -> SlhDsaSigningKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEV_KEY_DOMAIN);
    hasher.update(bjj_authority_key);
    let mut seeds = Zeroizing::new([0u8; 96]);
    hasher.finalize_xof().fill(seeds.as_mut());
    let seed = |i: usize| -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&seeds[32 * i..32 * (i + 1)]);
        out
    };
    SlhDsaSigningKey::from_seeds(&seed(0), &seed(1), &seed(2))
}

/// The public half of a signing key, with its key ID.
pub(crate) fn public_key_of(key: &SlhDsaSigningKey) -> Option<(RedactionPqPublicKey, [u8; 32])> {
    let public_key = RedactionPqPublicKey::try_from(key.public_key_bytes()).ok()?;
    Some((public_key, redaction_pq_key_id(&public_key)))
}

/// Read and parse `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS`, then add `local`.
/// Returned sorted by key ID, without duplicates.
pub(crate) fn trusted_keys(
    local: Option<&RedactionPqPublicKey>,
) -> Result<Vec<([u8; 32], RedactionPqPublicKey)>, String> {
    let config = match std::env::var(TRUSTED_KEYS_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{TRUSTED_KEYS_ENV} must be valid UTF-8"))
        }
    };
    parse_trusted_keys(config.as_deref(), local)
}

fn parse_trusted_keys(
    config: Option<&str>,
    local: Option<&RedactionPqPublicKey>,
) -> Result<Vec<([u8; 32], RedactionPqPublicKey)>, String> {
    let mut keys = std::collections::BTreeMap::new();
    if let Some(config) = config.map(str::trim).filter(|c| !c.is_empty()) {
        let object: serde_json::Map<String, serde_json::Value> = serde_json::from_str(config)
            .map_err(|e| format!("{TRUSTED_KEYS_ENV} must be a JSON object: {e}"))?;
        for (label, value) in object {
            let key_id: [u8; 32] = decode_hex(&label, "redaction PQ key ID")?;
            let public_key: RedactionPqPublicKey = decode_hex(
                value.as_str().ok_or_else(|| {
                    format!("{TRUSTED_KEYS_ENV} value for {label} must be a string")
                })?,
                "redaction PQ public key",
            )?;
            if redaction_pq_key_id(&public_key) != key_id {
                return Err(format!(
                    "{TRUSTED_KEYS_ENV} label {label} is not the key ID of its public key"
                ));
            }
            keys.insert(key_id, public_key);
        }
    }
    if let Some(local) = local {
        keys.insert(redaction_pq_key_id(local), *local);
    }
    Ok(keys.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SlhDsaSigningKey {
        SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
    }

    #[test]
    fn dev_key_is_stable_and_bound_to_its_domain() {
        let a = derive_dev_key(&[7; 32]);
        assert_eq!(
            a.public_key_bytes(),
            derive_dev_key(&[7; 32]).public_key_bytes()
        );
        assert_ne!(
            a.public_key_bytes(),
            derive_dev_key(&[8; 32]).public_key_bytes()
        );
    }

    #[test]
    fn pins_must_be_labelled_by_their_key_id_and_include_the_local_key() {
        let (pinned, pinned_id) = public_key_of(&key(3)).unwrap();
        let (local, local_id) = public_key_of(&key(9)).unwrap();
        let config = format!(
            r#"{{"{}": "{}"}}"#,
            hex::encode(pinned_id),
            hex::encode(pinned)
        );
        let keys = parse_trusted_keys(Some(&config), Some(&local)).unwrap();
        let mut expect = vec![(pinned_id, pinned), (local_id, local)];
        expect.sort();
        assert_eq!(keys, expect);

        assert_eq!(parse_trusted_keys(None, None).unwrap(), vec![]);
        assert_eq!(parse_trusted_keys(Some("  "), None).unwrap(), vec![]);

        let mislabelled = format!(
            r#"{{"{}": "{}"}}"#,
            hex::encode(local_id),
            hex::encode(pinned)
        );
        assert!(parse_trusted_keys(Some(&mislabelled), None)
            .unwrap_err()
            .contains("is not the key ID"));
        assert!(parse_trusted_keys(Some("[]"), None).is_err());
        let not_a_string = format!(r#"{{"{}": 1}}"#, hex::encode(pinned_id));
        assert!(parse_trusted_keys(Some(&not_a_string), None).is_err());
        let upper = format!(
            r#"{{"{}": "{}"}}"#,
            hex::encode(pinned_id),
            hex::encode(pinned).to_uppercase()
        );
        assert!(parse_trusted_keys(Some(&upper), None).is_err());
    }
}
