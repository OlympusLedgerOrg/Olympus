// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 3: the SLH-DSA-SHA2-256s leg of credential signatures.
//!
//! Every credential carries a Baby Jubjub issuer signature *and* an SLH-DSA
//! one (`olympus_crypto::sbt_pq`), and a revocation carries both too. A
//! verifier requires both legs, as ADR-0046 does for checkpoints.
//!
//! The issuer's SLH-DSA key is resolved from
//! `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` (a JSON object mapping the issuer's
//! BJJ `"x:y"` decimal coordinates to its 128-hex-character public key). This
//! is the static pinned key set ADR-0048 allows until the ADR-0041 amendment
//! gives trusted issuers a post-quantum key. When an issuer is not pinned, a
//! credential this node issued still verifies under its own loaded key, the
//! same local fallback `anchoring::checkpoint_pq::verify_own` uses; a
//! credential naming any other key fails.

use std::sync::{Arc, OnceLock};

use olympus_crypto::sbt_pq::{self, SbtPqPublicKey, SbtPqSignature};
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::anchoring::checkpoint_pq::decode_hex;
use crate::zk::proof::fr_to_decimal;
use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

/// Path to the persistent 128-byte FIPS 205 credential signing key.
pub(crate) const KEY_FILE_ENV: &str = "OLYMPUS_CREDENTIAL_PQ_KEY_FILE";
/// Static pins for credential issuers' SLH-DSA public keys.
pub(crate) const TRUSTED_KEYS_ENV: &str = "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS";
const DEV_KEY_DOMAIN: &[u8] = b"OLY:SBT:PQ:DEV:V1";

/// The stored and served form of one SLH-DSA credential signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialPqWire {
    pub key_id_hex: String,
    pub signature_hex: String,
}

impl CredentialPqWire {
    fn decode(&self) -> Result<SbtPqSignature, String> {
        Ok(SbtPqSignature {
            key_id: decode_hex(&self.key_id_hex, "credential PQ key ID")?,
            signature: decode_hex::<SLH_DSA_SHA2_256S_SIGNATURE_LEN>(
                &self.signature_hex,
                "credential PQ signature",
            )?
            .to_vec(),
        })
    }

    fn encode(signed: SbtPqSignature) -> Self {
        Self {
            key_id_hex: hex::encode(signed.key_id),
            signature_hex: hex::encode(signed.signature),
        }
    }
}

/// Resolve the credential signing key once at startup.
///
/// 1. `OLYMPUS_CREDENTIAL_PQ_KEY_FILE`: an operator-provisioned key file.
/// 2. **Development only**: a key derived from the persisted BJJ authority key
///    under its own BLAKE3 domain, so it is as persistent as that key and a
///    fresh checkout can issue credentials without setup.
///
/// Production without a key file returns `Ok(None)`: issuance and revocation
/// then answer 503 rather than sign with a key nobody provisioned. Key
/// derivation and import are slow, so call this off the async runtime.
pub(crate) fn resolve_signing_key(
    bjj_authority_key: &[u8; 32],
) -> Result<Option<SlhDsaSigningKey>, String> {
    if let Some(path) = std::env::var_os(KEY_FILE_ENV) {
        return crate::anchoring::checkpoint_pq::load_signing_key_file(
            std::path::Path::new(&path),
            "credential",
        )
        .map(Some);
    }
    if crate::env::is_production() {
        return Ok(None);
    }
    Ok(Some(derive_dev_key(bjj_authority_key)))
}

/// The development credential key: FIPS 205 seeds from a domain-separated
/// BLAKE3 XOF over the BJJ authority key. Never used in production, where a
/// compromise of one key must not yield the other.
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

/// This node's BJJ issuer identity and the public half of its SLH-DSA key.
struct LocalIssuer {
    x_dec: String,
    y_dec: String,
    public_key: SbtPqPublicKey,
}

static LOCAL_ISSUER: OnceLock<LocalIssuer> = OnceLock::new();

/// Publish the local issuer's keys for the unpinned fallback in [`trusted_key`].
pub(crate) fn register_local_key(bjj_pubkey: &BabyJubJubPubKey, key: &SlhDsaSigningKey) {
    if let Ok(public_key) = SbtPqPublicKey::try_from(key.public_key_bytes()) {
        let _ = LOCAL_ISSUER.set(LocalIssuer {
            x_dec: fr_to_decimal(&bjj_pubkey.x),
            y_dec: fr_to_decimal(&bjj_pubkey.y),
            public_key,
        });
    }
}

async fn sign_with(
    key: Arc<SlhDsaSigningKey>,
    sign: impl FnOnce(&SlhDsaSigningKey, &[u8; 32]) -> Result<SbtPqSignature, String> + Send + 'static,
) -> Result<CredentialPqWire, String> {
    tokio::task::spawn_blocking(move || {
        let mut randomizer = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(randomizer.as_mut())
            .map_err(|e| format!("credential signing randomness: {e}"))?;
        sign(&key, &randomizer).map(CredentialPqWire::encode)
    })
    .await
    .map_err(|e| format!("credential signing task: {e}"))?
}

/// Sign a credential's `commit_id` as its issuer.
pub(crate) async fn sign_issue(
    key: Arc<SlhDsaSigningKey>,
    commit_id: [u8; 32],
) -> Result<CredentialPqWire, String> {
    sign_with(key, move |key, randomizer| {
        sbt_pq::sign_sbt_issue(key, &commit_id, randomizer).map_err(|e| e.to_string())
    })
    .await
}

/// Sign the revocation of `commit_id` at `revoked_at_unix`.
pub(crate) async fn sign_revoke(
    key: Arc<SlhDsaSigningKey>,
    commit_id: [u8; 32],
    revoked_at_unix: i64,
) -> Result<CredentialPqWire, String> {
    sign_with(key, move |key, randomizer| {
        sbt_pq::sign_sbt_revoke(key, &commit_id, revoked_at_unix, randomizer)
            .map_err(|e| e.to_string())
    })
    .await
}

/// Read `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`. A value that is not UTF-8 is an
/// error, never an absent pin that could reach the local fallback.
fn pin_config() -> Result<Option<String>, String> {
    match std::env::var(TRUSTED_KEYS_ENV) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{TRUSTED_KEYS_ENV} must be valid UTF-8"))
        }
    }
}

/// Resolve the SLH-DSA key trusted for the BJJ issuer `(x_dec, y_dec)`.
///
/// A pin wins whenever one exists. With no pin for this issuer, only this
/// node's own key is accepted, and only for this node's own BJJ identity and a
/// signature that names that key. Malformed configuration is an error on both
/// paths, so it never becomes a fallback.
fn trusted_key(
    config: Option<&str>,
    x_dec: &str,
    y_dec: &str,
    key_id: &[u8; 32],
) -> Result<SbtPqPublicKey, String> {
    if let Some(config) = config.map(str::trim).filter(|value| !value.is_empty()) {
        let pins: std::collections::HashMap<String, String> = serde_json::from_str(config)
            .map_err(|_| format!("{TRUSTED_KEYS_ENV} must be a JSON object"))?;
        if let Some(pin) = pins.get(&format!("{x_dec}:{y_dec}")) {
            return decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(pin, "pinned credential PQ key");
        }
    }
    match LOCAL_ISSUER.get() {
        Some(local)
            if local.x_dec == x_dec
                && local.y_dec == y_dec
                && sbt_pq::sbt_pq_key_id(&local.public_key) == *key_id =>
        {
            Ok(local.public_key)
        }
        _ => Err("no pinned SLH-DSA key for this credential issuer".to_owned()),
    }
}

/// Which signature a stored SLH-DSA leg claims to be.
pub(crate) enum Statement {
    Issue,
    Revoke { revoked_at_unix: i64 },
}

/// Verify a stored SLH-DSA leg for the BJJ issuer `(x_dec, y_dec)`. A missing
/// or malformed signature, an unpinned issuer, or a failed check is `false`.
pub(crate) fn verify(
    x_dec: &str,
    y_dec: &str,
    commit_id_hex: &str,
    statement: Statement,
    wire: Option<&CredentialPqWire>,
) -> bool {
    match verify_with_config(
        pin_config().as_ref().map(Option::as_deref),
        x_dec,
        y_dec,
        commit_id_hex,
        statement,
        wire,
    ) {
        Ok(()) => true,
        Err(reason) => {
            tracing::debug!("credential SLH-DSA leg rejected: {reason}");
            false
        }
    }
}

fn verify_with_config(
    config: Result<Option<&str>, &String>,
    x_dec: &str,
    y_dec: &str,
    commit_id_hex: &str,
    statement: Statement,
    wire: Option<&CredentialPqWire>,
) -> Result<(), String> {
    let config = config.map_err(Clone::clone)?;
    let signed = wire
        .ok_or("credential has no SLH-DSA signature")?
        .decode()?;
    let commit_id = decode_hex::<32>(commit_id_hex, "credential commit_id")?;
    let key = trusted_key(config, x_dec, y_dec, &signed.key_id)?;
    match statement {
        Statement::Issue => sbt_pq::verify_sbt_issue(&key, &commit_id, &signed),
        Statement::Revoke { revoked_at_unix } => {
            sbt_pq::verify_sbt_revoke(&key, &commit_id, revoked_at_unix, &signed)
        }
    }
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &str = "11";
    const Y: &str = "22";
    const COMMIT_ID: [u8; 32] = [7; 32];

    /// One key, registered as this node's, and one issue + revoke signature.
    /// Built once: SLH-DSA-SHA2-256s signing is slow.
    fn fixture() -> &'static (SbtPqPublicKey, CredentialPqWire, CredentialPqWire) {
        static FIXTURE: OnceLock<(SbtPqPublicKey, CredentialPqWire, CredentialPqWire)> =
            OnceLock::new();
        FIXTURE.get_or_init(|| {
            let key = derive_dev_key(&[3; 32]);
            let _ = LOCAL_ISSUER.set(LocalIssuer {
                x_dec: X.into(),
                y_dec: Y.into(),
                public_key: key.public_key_bytes().try_into().unwrap(),
            });
            let issued = sbt_pq::sign_sbt_issue(&key, &COMMIT_ID, &[1; 32]).unwrap();
            let revoked = sbt_pq::sign_sbt_revoke(&key, &COMMIT_ID, 99, &[1; 32]).unwrap();
            (
                key.public_key_bytes().try_into().unwrap(),
                CredentialPqWire::encode(issued),
                CredentialPqWire::encode(revoked),
            )
        })
    }

    fn check(
        config: Option<&str>,
        x: &str,
        statement: Statement,
        wire: Option<&CredentialPqWire>,
    ) -> Result<(), String> {
        verify_with_config(Ok(config), x, Y, &hex::encode(COMMIT_ID), statement, wire)
    }

    #[test]
    fn dev_key_is_stable_and_bound_to_the_authority_key() {
        let a = derive_dev_key(&[3; 32]).public_key_bytes();
        assert_eq!(a, derive_dev_key(&[3; 32]).public_key_bytes());
        assert_ne!(a, derive_dev_key(&[4; 32]).public_key_bytes());
    }

    #[test]
    fn local_issuer_verifies_without_a_pin_and_only_for_its_own_identity() {
        let (_, issued, revoked) = fixture();
        check(None, X, Statement::Issue, Some(issued)).unwrap();
        check(
            None,
            X,
            Statement::Revoke {
                revoked_at_unix: 99,
            },
            Some(revoked),
        )
        .unwrap();
        // Another BJJ issuer cannot borrow the local key.
        let other = check(None, "12", Statement::Issue, Some(issued)).unwrap_err();
        assert!(other.contains("no pinned SLH-DSA key"), "{other}");
        // Each leg is bound to its own statement and time: the key resolves,
        // and the signature itself fails over the other statement's digest.
        let replayed = check(None, X, Statement::Issue, Some(revoked)).unwrap_err();
        assert!(replayed.contains("verification failed"), "{replayed}");
        let moved = check(
            None,
            X,
            Statement::Revoke {
                revoked_at_unix: 100,
            },
            Some(revoked),
        )
        .unwrap_err();
        assert!(moved.contains("verification failed"), "{moved}");
        let missing = check(None, X, Statement::Issue, None).unwrap_err();
        assert!(missing.contains("no SLH-DSA signature"), "{missing}");
    }

    #[test]
    fn a_pin_wins_over_the_local_key_and_bad_config_never_falls_back() {
        let (public, issued, _) = fixture();
        let pinned = format!(r#"{{"{X}:{Y}":"{}"}}"#, hex::encode(public));
        check(Some(&pinned), X, Statement::Issue, Some(issued)).unwrap();
        // A pin to another key rejects this signature by key ID.
        let other = format!(r#"{{"{X}:{Y}":"{}"}}"#, "0a".repeat(64));
        let err = check(Some(&other), X, Statement::Issue, Some(issued)).unwrap_err();
        assert!(err.contains("key ID"), "{err}");
        // A pin for a remote issuer verifies that issuer's credential.
        let remote = format!(r#"{{"12:{Y}":"{}"}}"#, hex::encode(public));
        check(Some(&remote), "12", Statement::Issue, Some(issued)).unwrap();
        let bad = check(Some("{not json"), X, Statement::Issue, Some(issued)).unwrap_err();
        assert!(bad.contains("JSON object"), "{bad}");
        // A config error is reported as-is, before any key lookup could fall
        // back to the local key.
        let err = String::from("must be valid UTF-8");
        let unreadable = verify_with_config(
            Err(&err),
            X,
            Y,
            &hex::encode(COMMIT_ID),
            Statement::Issue,
            Some(issued),
        )
        .unwrap_err();
        assert_eq!(unreadable, err);
    }

    #[test]
    fn a_tampered_signature_or_commit_id_is_rejected() {
        let (_, issued, _) = fixture();
        let mut tampered = issued.clone();
        tampered.signature_hex.replace_range(0..2, "ff");
        if tampered == *issued {
            tampered.signature_hex.replace_range(0..2, "00");
        }
        let flipped = check(None, X, Statement::Issue, Some(&tampered)).unwrap_err();
        assert!(flipped.contains("verification failed"), "{flipped}");
        let wrong_commit = verify_with_config(
            Ok(None),
            X,
            Y,
            &hex::encode([8; 32]),
            Statement::Issue,
            Some(issued),
        )
        .unwrap_err();
        assert!(
            wrong_commit.contains("verification failed"),
            "{wrong_commit}"
        );
    }
}
