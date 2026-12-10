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

// ── OLY:SBT:QUORUM:V3 (ADR-0048 Quorum approvals) ─────────────────────────

/// The SLH-DSA key a quorum signer contributes to the roster: this node's own
/// key for its own BJJ identity, otherwise the operator's pin for that peer.
/// A signer with neither cannot be on a V3 roster, so issuance fails closed.
pub(crate) fn roster_key_for_signer(x_dec: &str, y_dec: &str) -> Result<SbtPqPublicKey, String> {
    roster_key_with_config(pin_config()?.as_deref(), x_dec, y_dec)
}

fn roster_key_with_config(
    config: Option<&str>,
    x_dec: &str,
    y_dec: &str,
) -> Result<SbtPqPublicKey, String> {
    if let Some(local) = LOCAL_ISSUER.get() {
        if local.x_dec == x_dec && local.y_dec == y_dec {
            return Ok(local.public_key);
        }
    }
    if let Some(config) = config.map(str::trim).filter(|value| !value.is_empty()) {
        let pins: std::collections::HashMap<String, String> = serde_json::from_str(config)
            .map_err(|_| format!("{TRUSTED_KEYS_ENV} must be a JSON object"))?;
        if let Some(pin) = pins.get(&format!("{x_dec}:{y_dec}")) {
            return decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(pin, "pinned credential PQ key");
        }
    }
    Err(format!(
        "quorum signer {x_dec}:{y_dec} has no SLH-DSA key pinned in {TRUSTED_KEYS_ENV}"
    ))
}

/// The roster as stored on the credential row: lowercase hex public keys.
pub(crate) fn roster_to_json(roster: &[SbtPqPublicKey]) -> serde_json::Value {
    serde_json::Value::Array(
        roster
            .iter()
            .map(|key| serde_json::Value::String(hex::encode(key)))
            .collect(),
    )
}

fn roster_from_json(value: &serde_json::Value) -> Option<Vec<SbtPqPublicKey>> {
    value
        .as_array()?
        .iter()
        .map(|key| decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(key.as_str()?, "roster key").ok())
        .collect()
}

fn approvals_from_json(value: &serde_json::Value) -> Option<Vec<SbtPqSignature>> {
    serde_json::from_value::<Vec<CredentialPqWire>>(value.clone())
        .ok()?
        .iter()
        .map(|wire| wire.decode().ok())
        .collect()
}

/// Sign this node's OLY:SBT:QUORUM:V3 approval.
pub(crate) async fn sign_quorum_v3(
    key: Arc<SlhDsaSigningKey>,
    commit_id: [u8; 32],
    threshold: u32,
    roster: Vec<SbtPqPublicKey>,
) -> Result<CredentialPqWire, String> {
    sign_with(key, move |key, randomizer| {
        sbt_pq::sign_sbt_quorum_v3(key, &commit_id, threshold, &roster, randomizer)
            .map_err(|e| e.to_string())
    })
    .await
}

/// Verify one approval against one roster member, as the issuer collects them.
#[cfg(any(feature = "federation", test))]
pub(crate) fn approval_verifies(
    commit_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    member: &SbtPqPublicKey,
    approval: &CredentialPqWire,
) -> Result<(), &'static str> {
    let signed = approval
        .decode()
        .map_err(|_| "approval is not a well-formed SLH-DSA signature")?;
    if signed.key_id != sbt_pq::sbt_pq_key_id(member) {
        return Err("approval key ID is not this member's");
    }
    match sbt_pq::verify_sbt_quorum_v3(commit_id, threshold, roster, &[signed]) {
        Ok(outcome) if outcome.valid_approvals == 1 => Ok(()),
        Ok(_) => Err("approval does not verify over this roster and threshold"),
        Err(_) => Err("roster or threshold is outside the quorum bounds"),
    }
}

/// Count stored V3 approvals over the stored roster and threshold.
pub(crate) fn count_quorum_v3(
    commit_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    approvals: &[CredentialPqWire],
) -> Option<sbt_pq::SbtQuorumV3Outcome> {
    let approvals: Vec<SbtPqSignature> = approvals
        .iter()
        .filter_map(|wire| wire.decode().ok())
        .collect();
    sbt_pq::verify_sbt_quorum_v3(commit_id, threshold, roster, &approvals).ok()
}

/// The V3 half of a quorum credential's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuorumV3Status {
    pub threshold: u32,
    pub roster_size: usize,
    pub valid_approvals: usize,
    /// At least `threshold` distinct roster members approved.
    pub satisfied: bool,
    /// The issuer's own approval verifies under its trusted SLH-DSA key and
    /// that key is on the roster: the issuer attested to this exact roster
    /// and threshold, so a database write cannot graft on another roster.
    pub issuer_anchored: bool,
    /// Why the stored V3 data does not satisfy the quorum, if it doesn't.
    pub rejection: Option<&'static str>,
}

const NO_V3_DATA: &str = "V3 roster or approvals are missing or malformed";
const V3_OUT_OF_BOUNDS: &str = "V3 roster or threshold is outside the quorum bounds";
const V3_BELOW_THRESHOLD: &str = "fewer than threshold distinct roster members approved";
const V3_NOT_ANCHORED: &str = "no approval verifies under the issuer's trusted key on the roster";
const V3_ROSTER_SIZE: &str = "V3 roster does not hold one key per pinned BJJ signer";

impl QuorumV3Status {
    /// Why the credential is refused, or `None` when it is satisfied,
    /// anchored, and the roster has one key per pinned BJJ signer.
    pub fn rejection_for(&self, bjj_signer_count: usize) -> Option<&'static str> {
        self.rejection
            .or((self.roster_size != bjj_signer_count).then_some(V3_ROSTER_SIZE))
    }

    /// Satisfied, anchored, and the roster has one key per pinned BJJ signer.
    pub fn accepts(&self, bjj_signer_count: usize) -> bool {
        self.rejection_for(bjj_signer_count).is_none()
    }
}

/// Verify the stored V3 roster and approvals of a quorum credential. Every
/// input comes from the pinned credential row. Missing, malformed or
/// out-of-bound data reports an unsatisfied, unanchored status.
pub(crate) fn verify_quorum_v3(
    issuer_x: &str,
    issuer_y: &str,
    commit_id_hex: &str,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
) -> QuorumV3Status {
    verify_quorum_v3_with_config(
        pin_config().ok().flatten().as_deref(),
        issuer_x,
        issuer_y,
        commit_id_hex,
        threshold,
        roster,
        approvals,
    )
}

fn verify_quorum_v3_with_config(
    config: Option<&str>,
    issuer_x: &str,
    issuer_y: &str,
    commit_id_hex: &str,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
) -> QuorumV3Status {
    let threshold_u32 = u32::try_from(threshold).unwrap_or(0);
    let failed = |roster_size, reason| QuorumV3Status {
        threshold: threshold_u32,
        roster_size,
        valid_approvals: 0,
        satisfied: false,
        issuer_anchored: false,
        rejection: Some(reason),
    };
    let (Some(roster), Some(approvals), Ok(commit_id)) = (
        roster.and_then(roster_from_json),
        approvals.and_then(approvals_from_json),
        decode_hex::<32>(commit_id_hex, "credential commit_id"),
    ) else {
        return failed(0, NO_V3_DATA);
    };
    let mut canonical = roster.clone();
    canonical.sort();
    canonical.dedup();
    let Ok(outcome) = sbt_pq::verify_sbt_quorum_v3(&commit_id, threshold_u32, &roster, &approvals)
    else {
        return failed(canonical.len(), V3_OUT_OF_BOUNDS);
    };
    let issuer_anchored = approvals.iter().any(|approval| {
        trusted_key(config, issuer_x, issuer_y, &approval.key_id).is_ok_and(|key| {
            canonical.contains(&key)
                && sbt_pq::verify_sbt_quorum_v3(
                    &commit_id,
                    threshold_u32,
                    &roster,
                    std::slice::from_ref(approval),
                )
                .is_ok_and(|one| one.valid_approvals == 1)
        })
    });
    let rejection = if !outcome.satisfied() {
        Some(V3_BELOW_THRESHOLD)
    } else if !issuer_anchored {
        Some(V3_NOT_ANCHORED)
    } else {
        None
    };
    QuorumV3Status {
        threshold: threshold_u32,
        roster_size: outcome.roster_size,
        valid_approvals: outcome.valid_approvals,
        satisfied: outcome.satisfied(),
        issuer_anchored,
        rejection,
    }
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

    /// The local issuer and one peer, a 2-of-2 roster, and both approvals.
    #[allow(clippy::type_complexity)]
    fn quorum_fixture() -> &'static (Vec<SbtPqPublicKey>, CredentialPqWire, CredentialPqWire) {
        static FIXTURE: OnceLock<(Vec<SbtPqPublicKey>, CredentialPqWire, CredentialPqWire)> =
            OnceLock::new();
        FIXTURE.get_or_init(|| {
            let (local_public, _, _) = fixture();
            let local = derive_dev_key(&[3; 32]);
            let peer = derive_dev_key(&[4; 32]);
            let roster = vec![*local_public, peer.public_key_bytes().try_into().unwrap()];
            let sign = |key: &SlhDsaSigningKey| {
                CredentialPqWire::encode(
                    sbt_pq::sign_sbt_quorum_v3(key, &COMMIT_ID, 2, &roster, &[2; 32]).unwrap(),
                )
            };
            let issuer_approval = sign(&local);
            let peer_approval = sign(&peer);
            (roster, issuer_approval, peer_approval)
        })
    }

    fn v3(
        threshold: i32,
        roster: &[SbtPqPublicKey],
        approvals: &[&CredentialPqWire],
    ) -> QuorumV3Status {
        verify_quorum_v3_with_config(
            None,
            X,
            Y,
            &hex::encode(COMMIT_ID),
            threshold,
            Some(&roster_to_json(roster)),
            Some(&serde_json::to_value(approvals).unwrap()),
        )
    }

    #[test]
    fn quorum_v3_requires_threshold_anchoring_and_a_full_roster() {
        let (roster, issuer, peer) = quorum_fixture();
        let ok = v3(2, roster, &[issuer, peer]);
        assert_eq!(ok.valid_approvals, 2);
        assert!(ok.satisfied && ok.issuer_anchored);
        assert_eq!(ok.rejection_for(2), None);
        // One roster key per pinned BJJ signer: a 3-signer row with a
        // 2-key roster is refused.
        assert_eq!(ok.rejection_for(3), Some(V3_ROSTER_SIZE));

        // The peer alone is below threshold and does not anchor the roster.
        let peer_only = v3(2, roster, &[peer, peer]);
        assert_eq!(peer_only.valid_approvals, 1);
        assert!(!peer_only.satisfied && !peer_only.issuer_anchored);
        assert_eq!(peer_only.rejection, Some(V3_BELOW_THRESHOLD));

        // A stored roster or threshold changed after approval invalidates
        // every approval, so nothing counts and nothing anchors.
        let mut swapped = roster.clone();
        swapped[1] = derive_dev_key(&[5; 32])
            .public_key_bytes()
            .try_into()
            .unwrap();
        let grafted = v3(2, &swapped, &[issuer, peer]);
        assert_eq!(grafted.valid_approvals, 0);
        assert!(!grafted.issuer_anchored);
        assert_eq!(grafted.rejection, Some(V3_BELOW_THRESHOLD));
        // Threshold 1 is outside ADR-0048's bound: refused outright.
        let lowered = v3(1, roster, &[issuer, peer]);
        assert!(!lowered.satisfied && !lowered.issuer_anchored);
        assert_eq!(lowered.rejection, Some(V3_OUT_OF_BOUNDS));

        // Missing columns (a quorum row written before migration 0067).
        let missing =
            verify_quorum_v3_with_config(None, X, Y, &hex::encode(COMMIT_ID), 2, None, None);
        assert_eq!(missing.rejection_for(2), Some(NO_V3_DATA));
    }

    #[test]
    fn roster_keys_come_from_the_local_key_or_a_pin_and_approvals_bind_their_member() {
        let (roster, issuer, peer) = quorum_fixture();
        assert_eq!(roster_key_with_config(None, X, Y).unwrap(), roster[0]);
        let err = roster_key_with_config(None, "12", Y).unwrap_err();
        assert!(err.contains("no SLH-DSA key pinned"), "{err}");
        let pins = format!(r#"{{"12:{Y}":"{}"}}"#, hex::encode(roster[1]));
        assert_eq!(
            roster_key_with_config(Some(&pins), "12", Y).unwrap(),
            roster[1]
        );

        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, roster, &roster[1], peer),
            Ok(())
        );
        // The issuer's approval is not the peer's, even though it is valid.
        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, roster, &roster[1], issuer),
            Err("approval key ID is not this member's")
        );
        // A valid approval checked against a different roster (still in
        // bounds) fails the signature, not the key-ID or bounds check.
        let mut wider = roster.clone();
        wider.push(
            derive_dev_key(&[6; 32])
                .public_key_bytes()
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, &wider, &roster[1], peer),
            Err("approval does not verify over this roster and threshold")
        );
        assert_eq!(
            approval_verifies(&COMMIT_ID, 3, roster, &roster[1], peer),
            Err("roster or threshold is outside the quorum bounds")
        );
    }
}
