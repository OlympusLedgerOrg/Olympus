// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0048 step 3: credential signatures are SLH-DSA-SHA2-256s only.
//!
//! An issuer is identified by its `OLY:SBT:PQ:KEY:V1` key ID and nothing else
//! (no Baby Jubjub key). Issuance, revocation and quorum approvals are each one
//! SLH-DSA signature (`olympus_crypto::sbt_pq`); the V2 issue/revoke
//! statements also bind the credential's quorum policy (audit M8), so
//! the stored threshold/roster cannot be nulled or altered after the
//! fact without breaking the issuer signature.
//!
//! Trusted keys come from `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`, a JSON object
//! keyed by key ID (lowercase hex). A value is either the 128-hex-character
//! public key, which grants every credential role with no time window, or an
//! object `{"public_key", "roles", "valid_from", "valid_until",
//! "cosign_credential_types"}` that limits the ADR-0041 roles and the window
//! and lists the credential types this node will co-sign at that key's
//! request (none by default). A label that is not its key's ID is a
//! configuration error. This node's own key is trusted for every credential
//! role.
//!
//! That is the trust source only until this node accepts an ADR-0041
//! genesis (step 6, §8). Once one is accepted, the Active trust-list
//! snapshot ([`crate::trust::runtime`]) is the only source: a key is trusted
//! for a role at a time only if the snapshot grants it, through
//! [`SnapshotTrustResolver::issuer_is_active_for`], and a stale snapshot
//! trusts nobody. The pins then add no keys, and this node's own key counts
//! only if the snapshot lists it. The pins still supply
//! `cosign_credential_types`, which is local co-signing policy, not trust.
//!
//! Claimed time (audit Slice 3 H2, split adopted 2026-12-12): a validity
//! window checked only at signer-claimed `issued_at` lets a retired or
//! compromised key whose pin is retained for historical verification sign
//! *new* credentials backdated into its window. So fresh acceptance —
//! scope grants, co-signing, quorum acceptance at issuance — additionally
//! requires the window to cover *now* and rejects future `issued_at`;
//! co-signing, which happens during issuance, also requires `issued_at`
//! near now. Historical verification against a retained closed-window pin
//! stays possible but is labelled claimed-time / UNANCHORED-TIME, never
//! plain VALID. Pin removal on compromise remains the operator rule.

use std::sync::{Arc, OnceLock};

use olympus_crypto::sbt_pq::{self, SbtPqPublicKey, SbtPqSignature, SbtQuorumPolicy};
use olympus_crypto::signature_envelope::{
    SlhDsaSigningKey, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use olympus_crypto::trust_list::{PqPubKey, TrustRole, TRUST_PQ_SUITE};

use crate::anchoring::checkpoint_pq::decode_hex;
use crate::trust::SnapshotTrustResolver;

/// Path to the persistent 128-byte FIPS 205 credential signing key.
pub(crate) const KEY_FILE_ENV: &str = "OLYMPUS_CREDENTIAL_PQ_KEY_FILE";
/// Static pins for credential issuers' SLH-DSA public keys.
pub(crate) const TRUSTED_KEYS_ENV: &str = "OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS";
const DEV_KEY_DOMAIN: &[u8] = b"OLY:SBT:PQ:DEV:V1";

/// How far ahead of this node's clock a claimed `issued_at` may lie before
/// fresh acceptance refuses it as future-dated (Slice 3 H2). Five minutes
/// covers ordinary clock skew between issuer and verifier.
pub(crate) const MAX_FUTURE_SKEW_SECS: i64 = 300;
/// How old a claimed `issued_at` may be when a peer is asked to co-sign
/// during issuance (Slice 3 H2). Co-signing is part of issuance, so the
/// credential being approved must be freshly issued; one hour covers
/// approval-collection retries over Tor without letting a backdated
/// credential collect fresh approvals.
#[cfg(any(feature = "federation", test))]
pub(crate) const COSIGN_MAX_ISSUED_AGE_SECS: i64 = 3600;

/// The time anchor every credential verdict carries: signing time is
/// signer-claimed, with no trusted-time evidence, so a historical verdict
/// is UNANCHORED-TIME and must never be presented as plain VALID.
pub(crate) const TIME_ANCHOR_CLAIMED: &str = "claimed-time";

/// Refuse a claimed time that lies in the future beyond clock skew.
fn reject_future(claimed_unix: i64, now_unix: i64) -> Result<(), String> {
    if claimed_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(format!(
            "claimed issued_at {claimed_unix} is in the future (now {now_unix}, \
             allowed skew {MAX_FUTURE_SKEW_SECS}s)"
        ));
    }
    Ok(())
}

/// The stored and served form of one SLH-DSA credential signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialPqWire {
    pub key_id_hex: String,
    pub signature_hex: String,
}

impl CredentialPqWire {
    pub(crate) fn decode(&self) -> Result<SbtPqSignature, String> {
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
/// 2. **Development only**: a key derived from the persisted development seed
///    (`node_dev_seed`) under its own BLAKE3 domain, so it is as persistent as
///    the seed and a fresh checkout can issue credentials without setup.
///
/// Production without a key file returns `Ok(None)`: issuance and revocation
/// then answer 503 rather than sign with a key nobody provisioned. Key
/// derivation and import are slow, so call this off the async runtime.
pub(crate) fn resolve_signing_key(
    dev_seed: Option<&[u8; 32]>,
) -> Result<Option<SlhDsaSigningKey>, String> {
    if let Some(path) = std::env::var_os(KEY_FILE_ENV) {
        return crate::anchoring::checkpoint_pq::load_signing_key_file(
            std::path::Path::new(&path),
            "credential",
        )
        .map(Some);
    }
    if !crate::env::allows_development_fallbacks() {
        // Production and preview: no key file means issuance/revocation
        // answer 503, never a seed-derived development substitute.
        return Ok(None);
    }
    Ok(dev_seed.map(derive_dev_key))
}

/// The development credential key: FIPS 205 seeds from a domain-separated
/// BLAKE3 XOF over the development seed. Never used in production, where a
/// compromise of one key must not yield the other.
fn derive_dev_key(dev_seed: &[u8; 32]) -> SlhDsaSigningKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEV_KEY_DOMAIN);
    hasher.update(dev_seed);
    let mut seeds = Zeroizing::new([0u8; 96]);
    hasher.finalize_xof().fill(seeds.as_mut());
    let seed = |i: usize| -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&seeds[32 * i..32 * (i + 1)]);
        out
    };
    SlhDsaSigningKey::from_seeds(&seed(0), &seed(1), &seed(2))
}

/// The public half of this node's credential key, trusted for every role.
static LOCAL_KEY: OnceLock<SbtPqPublicKey> = OnceLock::new();

/// Publish this node's public key for [`trusted_key`] and the quorum roster.
pub(crate) fn register_local_key(key: &SlhDsaSigningKey) {
    if let Ok(public_key) = SbtPqPublicKey::try_from(key.public_key_bytes()) {
        let _ = LOCAL_KEY.set(public_key);
    }
}

/// This node's credential key ID, if a key is loaded.
pub(crate) fn local_key_id() -> Option<[u8; 32]> {
    LOCAL_KEY.get().map(sbt_pq::sbt_pq_key_id)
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

/// Stable rejection: some but not all quorum columns are present, so the
/// row's policy cannot be reconstructed (audit M8). Never fall back to
/// treating such a row as non-quorum.
pub(crate) const POLICY_PARTIAL: &str = "quorum_policy_partial";
/// Stable rejection: the stored roster is not an array of SLH-DSA keys.
pub(crate) const POLICY_ROSTER_MALFORMED: &str = "quorum_policy_roster_malformed";
/// Stable rejection: threshold/roster outside `2 <= M <= N <= 10`.
pub(crate) const POLICY_OUT_OF_BOUNDS: &str = "quorum_policy_out_of_bounds";

/// Reconstruct the quorum policy a credential row claims, for checking
/// against the policy its V2 issuer/revoker signature binds (audit M8).
///
/// All three quorum columns NULL is the explicitly-signed non-quorum
/// policy. A threshold plus a well-formed roster is the required policy
/// (approvals are evidence for it, not part of it, so their absence is a
/// quorum-satisfaction failure, not a policy failure). Every other shape
/// — threshold without roster, roster/approvals without threshold — is
/// refused by name rather than silently read as non-quorum, which is
/// what let a database write downgrade a quorum credential.
pub(crate) fn policy_from_columns(
    threshold: Option<i32>,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
) -> Result<SbtQuorumPolicy, &'static str> {
    match (threshold, roster, approvals) {
        (None, None, None) => Ok(SbtQuorumPolicy::NotRequired),
        (Some(threshold), Some(roster), _) => {
            let roster = roster_from_json(roster).ok_or(POLICY_ROSTER_MALFORMED)?;
            let threshold = u32::try_from(threshold).map_err(|_| POLICY_OUT_OF_BOUNDS)?;
            let policy = SbtQuorumPolicy::Required { threshold, roster };
            policy.validate().map_err(|_| POLICY_OUT_OF_BOUNDS)?;
            Ok(policy)
        }
        _ => Err(POLICY_PARTIAL),
    }
}

/// Sign a credential's `commit_id` and quorum `policy` as its issuer
/// (OLY:SBT:PQ:ISSUE:V2, audit M8).
pub(crate) async fn sign_issue(
    key: Arc<SlhDsaSigningKey>,
    commit_id: [u8; 32],
    policy: SbtQuorumPolicy,
) -> Result<CredentialPqWire, String> {
    sign_with(key, move |key, randomizer| {
        sbt_pq::sign_sbt_issue(key, &commit_id, &policy, randomizer).map_err(|e| e.to_string())
    })
    .await
}

/// Sign the revocation of `commit_id` at `revoked_at_unix`, binding the
/// same quorum `policy` issuance bound (OLY:SBT:PQ:REVOKE:V2).
pub(crate) async fn sign_revoke(
    key: Arc<SlhDsaSigningKey>,
    commit_id: [u8; 32],
    revoked_at_unix: i64,
    policy: SbtQuorumPolicy,
) -> Result<CredentialPqWire, String> {
    sign_with(key, move |key, randomizer| {
        sbt_pq::sign_sbt_revoke(key, &commit_id, revoked_at_unix, &policy, randomizer)
            .map_err(|e| e.to_string())
    })
    .await
}

/// Read `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`. A value that is not UTF-8 is an
/// error, never an absent pin set.
fn pin_config() -> Result<Option<String>, String> {
    match std::env::var(TRUSTED_KEYS_ENV) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{TRUSTED_KEYS_ENV} must be valid UTF-8"))
        }
    }
}

/// The ADR-0041 roles a credential key can hold.
const CREDENTIAL_ROLES: [TrustRole; 3] = [
    TrustRole::CredentialAuthority,
    TrustRole::RevocationAuthority,
    TrustRole::FederationAuthority,
];

/// Where credential trust comes from (ADR-0041 step 6, §8).
#[derive(Clone, Copy)]
struct Source<'a> {
    /// `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`. Without a snapshot: the trusted
    /// keys, with this node's own. With one: only `cosign_credential_types`,
    /// which is local co-signing policy.
    pins: Option<&'a str>,
    /// The Active snapshot, once a genesis is accepted: the only source of
    /// trust.
    snapshot: Option<&'a Arc<SnapshotTrustResolver>>,
}

impl<'a> Source<'a> {
    /// No accepted genesis: the pins and this node's own key.
    #[cfg(test)]
    fn pins(pins: Option<&'a str>) -> Self {
        Self {
            pins,
            snapshot: None,
        }
    }
}

/// The owned inputs of a [`Source`], read once per decision.
struct TrustConfig {
    pins: Option<String>,
    snapshot: Option<Arc<SnapshotTrustResolver>>,
}

impl TrustConfig {
    fn load() -> Result<Self, String> {
        Ok(Self {
            pins: pin_config()?,
            snapshot: crate::trust::runtime::active(),
        })
    }

    fn source(&self) -> Source<'_> {
        Source {
            pins: self.pins.as_deref(),
            snapshot: self.snapshot.as_ref(),
        }
    }
}

/// One trusted credential key.
#[derive(Clone, Debug)]
struct TrustedKey {
    public_key: SbtPqPublicKey,
    grant: Grant,
}

/// What decides whether a [`TrustedKey`] holds a role at a time.
#[derive(Clone, Debug)]
enum Grant {
    /// A pin, or this node's own key before genesis. The window is
    /// inclusive at both ends, as the pin file defines it.
    Pinned {
        roles: Vec<TrustRole>,
        valid_from: Option<i64>,
        valid_until: Option<i64>,
    },
    /// An entry of the Active snapshot: the resolver decides, with its
    /// active-role, window (`valid_from <= at < valid_until`) and
    /// continuous freshness checks.
    Snapshot(Arc<SnapshotTrustResolver>),
}

impl TrustedKey {
    fn local(public_key: SbtPqPublicKey) -> Self {
        Self {
            public_key,
            grant: Grant::Pinned {
                roles: CREDENTIAL_ROLES.to_vec(),
                valid_from: None,
                valid_until: None,
            },
        }
    }

    fn pinned(pin: CredentialPinForImport) -> Self {
        Self {
            public_key: pin.public_key,
            grant: Grant::Pinned {
                roles: pin.roles,
                valid_from: pin.valid_from,
                valid_until: pin.valid_until,
            },
        }
    }

    /// `Ok` when this key holds `role` at `at` (Unix seconds).
    fn authorizes(&self, role: TrustRole, at: i64) -> Result<(), String> {
        match &self.grant {
            Grant::Pinned {
                roles,
                valid_from,
                valid_until,
            } => {
                if !roles.contains(&role) {
                    return Err(format!(
                        "credential key does not hold the {} role",
                        role.wire_tag()
                    ));
                }
                if valid_from.is_some_and(|from| at < from)
                    || valid_until.is_some_and(|until| at > until)
                {
                    return Err("credential key is outside its validity window".to_owned());
                }
                Ok(())
            }
            Grant::Snapshot(resolver) => {
                let pubkey = PqPubKey::slh_dsa_sha2_256s(self.public_key);
                if resolver.issuer_is_active_for(&pubkey, role, at) {
                    Ok(())
                } else {
                    Err(format!(
                        "the trust-list snapshot does not grant this credential key the {} \
                         role at {at} (role, validity window or snapshot freshness)",
                        role.wire_tag()
                    ))
                }
            }
        }
    }

    /// Fresh acceptance (Slice 3 H2): `role` at the claimed time *and* at
    /// `now_unix`, with the claimed time not future-dated. A credential
    /// backdated into a since-closed window passes the claimed-time check
    /// and fails this one, so retaining the pin for historical
    /// verification grants nothing live. An old credential issued under a
    /// key whose window still covers now keeps passing: presentation is
    /// not issuance, and expiry is the credential's own signed field.
    fn authorizes_fresh(
        &self,
        role: TrustRole,
        claimed_unix: i64,
        now_unix: i64,
    ) -> Result<(), String> {
        reject_future(claimed_unix, now_unix)?;
        self.authorizes(role, claimed_unix)?;
        self.authorizes(role, now_unix).map_err(|_| {
            "credential key validity window does not cover now; \
             fresh acceptance refused (historical verification is claimed-time only)"
                .to_owned()
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PinValue {
    PublicKey(String),
    Scoped(ScopedPin),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedPin {
    public_key: String,
    roles: Vec<String>,
    #[serde(default)]
    valid_from: Option<i64>,
    #[serde(default)]
    valid_until: Option<i64>,
    #[serde(default)]
    cosign_credential_types: Vec<String>,
}

/// Parse the pin set. Every entry is checked, so one bad entry rejects the
/// whole configuration rather than silently dropping a key.
fn parse_pins(config: Option<&str>) -> Result<Vec<CredentialPinForImport>, String> {
    let Some(config) = config.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let pins: std::collections::BTreeMap<String, PinValue> = serde_json::from_str(config)
        .map_err(|e| format!("{TRUSTED_KEYS_ENV} must be a JSON object of key ID to key: {e}"))?;
    pins.into_iter()
        .map(|(label, value)| {
            let (pk_hex, roles, valid_from, valid_until, cosign_credential_types) = match value {
                PinValue::PublicKey(pk) => (pk, CREDENTIAL_ROLES.to_vec(), None, None, Vec::new()),
                PinValue::Scoped(pin) => {
                    let roles = pin
                        .roles
                        .iter()
                        .map(|tag| {
                            TrustRole::from_wire_tag(tag)
                                .filter(|role| CREDENTIAL_ROLES.contains(role))
                                .ok_or_else(|| {
                                    format!("{TRUSTED_KEYS_ENV}: {tag:?} is not a credential role")
                                })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    if roles.is_empty() {
                        return Err(format!("{TRUSTED_KEYS_ENV}: {label} grants no roles"));
                    }
                    if let (Some(from), Some(until)) = (pin.valid_from, pin.valid_until) {
                        if from > until {
                            return Err(format!(
                                "{TRUSTED_KEYS_ENV}: {label} has valid_from after valid_until"
                            ));
                        }
                    }
                    (
                        pin.public_key,
                        roles,
                        pin.valid_from,
                        pin.valid_until,
                        pin.cosign_credential_types,
                    )
                }
            };
            let public_key = decode_hex::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(
                &pk_hex,
                "pinned credential PQ key",
            )?;
            if hex::encode(sbt_pq::sbt_pq_key_id(&public_key)) != label {
                return Err(format!(
                    "{TRUSTED_KEYS_ENV}: label {label} is not the key ID of its public key"
                ));
            }
            Ok(CredentialPinForImport {
                public_key,
                roles,
                valid_from,
                valid_until,
                cosign_credential_types,
            })
        })
        .collect()
}

/// One pin of `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS`, for ADR-0041 genesis
/// import. Windows are inclusive at both ends, as the pin file defines them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CredentialPinForImport {
    pub public_key: SbtPqPublicKey,
    pub roles: Vec<TrustRole>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub cosign_credential_types: Vec<String>,
}

/// Every pin in a `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` value, parsed and
/// checked exactly as verification parses it (label = key ID, credential
/// roles only, window order). A blank value is an empty set.
pub(crate) fn parse_pins_for_import(config: &str) -> Result<Vec<CredentialPinForImport>, String> {
    parse_pins(Some(config))
}

/// Every candidate credential key. Before genesis: this node's own, then the
/// pins; a pin for this node's own key replaces the unrestricted local
/// entry, so an operator can narrow it. After genesis: every key the Active
/// snapshot lists, each authorized only by the snapshot, and nothing else.
fn trusted_keys(source: Source<'_>) -> Result<Vec<TrustedKey>, String> {
    match source.snapshot {
        None => {
            let pins = parse_pins(source.pins)?;
            let mut keys = Vec::with_capacity(pins.len() + 1);
            if let Some(local) = LOCAL_KEY.get() {
                if !pins.iter().any(|pin| pin.public_key == *local) {
                    keys.push(TrustedKey::local(*local));
                }
            }
            keys.extend(pins.into_iter().map(TrustedKey::pinned));
            Ok(keys)
        }
        Some(resolver) => Ok(resolver
            .entry_keys()
            .filter(|key| key.suite == TRUST_PQ_SUITE)
            .filter_map(|key| SbtPqPublicKey::try_from(key.public_key.as_slice()).ok())
            .map(|public_key| TrustedKey {
                public_key,
                grant: Grant::Snapshot(Arc::clone(resolver)),
            })
            .collect()),
    }
}

/// The `cosign_credential_types` the pins list for `public_key`: local
/// co-signing policy, read from the pins before and after genesis. A key
/// with no pin lists none.
#[cfg(any(feature = "federation", test))]
fn cosign_credential_types(
    source: Source<'_>,
    public_key: &SbtPqPublicKey,
) -> Result<Vec<String>, String> {
    Ok(parse_pins(source.pins)?
        .into_iter()
        .find(|pin| pin.public_key == *public_key)
        .map(|pin| pin.cosign_credential_types)
        .unwrap_or_default())
}

/// Resolve the trusted key named by `key_id` and check it holds `role` at
/// `at`. The key always comes from configuration, never from the credential.
fn trusted_key(
    source: Source<'_>,
    key_id: &[u8; 32],
    role: TrustRole,
    at: i64,
) -> Result<SbtPqPublicKey, String> {
    trusted_entry(source, key_id, role, at).map(|key| key.public_key)
}

fn trusted_entry(
    source: Source<'_>,
    key_id: &[u8; 32],
    role: TrustRole,
    at: i64,
) -> Result<TrustedKey, String> {
    let key = trusted_keys(source)?
        .into_iter()
        .find(|key| sbt_pq::sbt_pq_key_id(&key.public_key) == *key_id)
        .ok_or_else(|| "no trusted SLH-DSA key has this credential's key ID".to_owned())?;
    key.authorizes(role, at)?;
    Ok(key)
}

/// [`trusted_entry`] under the fresh-acceptance rule (Slice 3 H2): the
/// window must cover the claimed time and now, and the claimed time must
/// not be future-dated.
fn trusted_entry_fresh(
    source: Source<'_>,
    key_id: &[u8; 32],
    role: TrustRole,
    claimed_unix: i64,
    now_unix: i64,
) -> Result<TrustedKey, String> {
    let key = trusted_keys(source)?
        .into_iter()
        .find(|key| sbt_pq::sbt_pq_key_id(&key.public_key) == *key_id)
        .ok_or_else(|| "no trusted SLH-DSA key has this credential's key ID".to_owned())?;
    key.authorizes_fresh(role, claimed_unix, now_unix)?;
    Ok(key)
}

/// Whether this node co-signs a `credential_type` quorum requested by the key
/// that made `requester_approval`: the key must be pinned, hold
/// `CredentialAuthority` at `issued_at_unix` *and now* (fresh acceptance,
/// Slice 3 H2), `issued_at_unix` must be near now — co-signing is part of
/// issuance — and the key must list the type under
/// `cosign_credential_types`. Fails closed: an unlisted type, a bare pin, or
/// this node's own unpinned key is refused. The approval's signature is
/// checked separately ([`approval_verifies`]).
#[cfg(feature = "federation")]
pub(crate) fn may_request_cosign(
    requester_approval: &CredentialPqWire,
    credential_type: &str,
    issued_at_unix: i64,
    now_unix: i64,
) -> Result<(), String> {
    may_request_cosign_with_source(
        TrustConfig::load()?.source(),
        requester_approval,
        credential_type,
        issued_at_unix,
        now_unix,
    )
}

#[cfg(any(feature = "federation", test))]
fn may_request_cosign_with_source(
    source: Source<'_>,
    requester_approval: &CredentialPqWire,
    credential_type: &str,
    issued_at_unix: i64,
    now_unix: i64,
) -> Result<(), String> {
    if issued_at_unix < now_unix.saturating_sub(COSIGN_MAX_ISSUED_AGE_SECS) {
        return Err(format!(
            "requester credential issued_at {issued_at_unix} is not fresh \
             (now {now_unix}, co-signing requires issuance within \
             {COSIGN_MAX_ISSUED_AGE_SECS}s)"
        ));
    }
    let signed = requester_approval.decode()?;
    let key = trusted_entry_fresh(
        source,
        &signed.key_id,
        TrustRole::CredentialAuthority,
        issued_at_unix,
        now_unix,
    )
    .map_err(|e| format!("requester is not trusted: {e}"))?;
    if !cosign_credential_types(source, &key.public_key)?
        .iter()
        .any(|allowed| allowed == credential_type)
    {
        return Err(format!(
            "requester is not authorised to co-sign {credential_type} credentials"
        ));
    }
    Ok(())
}

/// Which signature a stored SLH-DSA signature claims to be.
pub(crate) enum Statement {
    /// An issuer signature over the quorum policy reconstructed from the
    /// row, checked against `CredentialAuthority` at issuance.
    Issue {
        issued_at_unix: i64,
        policy: SbtQuorumPolicy,
    },
    /// A revocation over the same policy, checked against
    /// `RevocationAuthority` at revocation.
    Revoke {
        revoked_at_unix: i64,
        policy: SbtQuorumPolicy,
    },
}

/// Verify a stored credential signature. A missing or malformed signature, an
/// untrusted or out-of-role key, or a failed check is `false`.
pub(crate) fn verify(
    commit_id_hex: &str,
    statement: Statement,
    wire: Option<&CredentialPqWire>,
) -> bool {
    let config = TrustConfig::load();
    match verify_with_source(
        config.as_ref().map(TrustConfig::source),
        commit_id_hex,
        statement,
        wire,
    ) {
        Ok(()) => true,
        Err(reason) => {
            tracing::debug!("credential SLH-DSA signature rejected: {reason}");
            false
        }
    }
}

/// Resolve a pinned public key trusted for `RevocationAuthority` at `at`
/// (ADR-0052 epoch signer). Key comes from configuration/local key, never
/// from the epoch row.
pub(crate) fn trusted_public_key(key_id: &[u8; 32], at: i64) -> Option<SbtPqPublicKey> {
    let config = TrustConfig::load().ok()?;
    trusted_key(config.source(), key_id, TrustRole::RevocationAuthority, at).ok()
}

/// `Ok` when this node may sign a new credential with `public_key` at
/// `now_unix`: the trust source grants the key `CredentialAuthority` with the
/// same fresh-acceptance check scope grants apply ([`verify_fresh_issue`]).
/// Producers check this before signing, so a credential its own consumers
/// would refuse (after genesis, a key the snapshot does not list) is never
/// minted and acknowledged.
pub(crate) fn may_issue_with(public_key: &SbtPqPublicKey, now_unix: i64) -> Result<(), String> {
    may_issue_with_source(TrustConfig::load()?.source(), public_key, now_unix)
}

/// Identity of the Active snapshot a decision was made under: its sequence
/// and digest, or `None` before genesis. Two tokens differ exactly when a
/// successor (or the genesis) was published between the decisions.
pub(crate) type SnapshotToken = Option<(u64, [u8; 32])>;

pub(crate) fn snapshot_token(snapshot: Option<&Arc<SnapshotTrustResolver>>) -> SnapshotToken {
    snapshot.map(|resolver| (resolver.snapshot_sequence(), resolver.snapshot_digest()))
}

/// The token of the snapshot this process currently serves.
pub(crate) fn served_snapshot_token() -> SnapshotToken {
    snapshot_token(crate::trust::runtime::active().as_ref())
}

/// Re-check issuance at commit time (#2512). `at_check` is the token of
/// the snapshot [`may_issue_with`] was decided under; if a successor has
/// been published since, the key must still be granted
/// `CredentialAuthority` by the snapshot served now, or issuance refuses
/// instead of acknowledging a credential scope checks would reject. The
/// caller holds [`crate::trust::runtime::pin_served_snapshot`] across this
/// check and the commit, so no successor can be published in between.
pub(crate) fn revalidate_issue(
    at_check: SnapshotToken,
    public_key: &SbtPqPublicKey,
    now_unix: i64,
) -> Result<(), String> {
    let config = TrustConfig::load()?;
    revalidate_issue_with_source(at_check, config.source(), public_key, now_unix)
}

fn revalidate_issue_with_source(
    at_check: SnapshotToken,
    source: Source<'_>,
    public_key: &SbtPqPublicKey,
    now_unix: i64,
) -> Result<(), String> {
    if snapshot_token(source.snapshot) == at_check {
        return Ok(());
    }
    may_issue_with_source(source, public_key, now_unix).map_err(|e| {
        format!("trust list changed during issuance and {e}; credential not issued, retry")
    })
}

fn may_issue_with_source(
    source: Source<'_>,
    public_key: &SbtPqPublicKey,
    now_unix: i64,
) -> Result<(), String> {
    trusted_entry_fresh(
        source,
        &sbt_pq::sbt_pq_key_id(public_key),
        TrustRole::CredentialAuthority,
        now_unix,
        now_unix,
    )
    .map(|_| ())
    .map_err(|e| format!("this node's credential key may not issue: {e}"))
}

/// Whether the issuer signature's key ID names a key trusted for
/// `CredentialAuthority` at `issued_at_unix`. Trust only: the signature itself
/// is checked by [`verify`].
pub(crate) fn key_trusted_to_issue(wire: Option<&CredentialPqWire>, issued_at_unix: i64) -> bool {
    let Some(signed) = wire.and_then(|wire| wire.decode().ok()) else {
        return false;
    };
    TrustConfig::load().is_ok_and(|config| {
        trusted_key(
            config.source(),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            issued_at_unix,
        )
        .is_ok()
    })
}

/// Fresh acceptance of an issuer signature (Slice 3 H2): the signature
/// verifies under a key trusted for `CredentialAuthority` at `issued_at`
/// *and now*, and `issued_at` is not future-dated. Scope grants use this,
/// never [`verify`]: a credential backdated into a since-closed window
/// verifies historically and grants nothing.
pub(crate) fn verify_fresh_issue(
    commit_id_hex: &str,
    issued_at_unix: i64,
    now_unix: i64,
    policy: &SbtQuorumPolicy,
    wire: Option<&CredentialPqWire>,
) -> bool {
    let result = (|| -> Result<(), String> {
        let config = TrustConfig::load()?;
        let signed = wire
            .ok_or("credential has no SLH-DSA signature")?
            .decode()?;
        let commit_id = decode_hex::<32>(commit_id_hex, "credential commit_id")?;
        let key = trusted_entry_fresh(
            config.source(),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            issued_at_unix,
            now_unix,
        )?;
        sbt_pq::verify_sbt_issue(&key.public_key, &commit_id, policy, &signed)
            .map_err(|e| e.to_string())
    })();
    match result {
        Ok(()) => true,
        Err(reason) => {
            tracing::debug!("credential fresh acceptance refused: {reason}");
            false
        }
    }
}

/// Whether the issuer signature's key is trusted for
/// `CredentialAuthority` with a window covering `now_unix` — the
/// fresh-acceptance half of the H2 split, reported on historical
/// verdicts so a closed-window credential is visibly claimed-time only.
pub(crate) fn key_window_covers_now(wire: Option<&CredentialPqWire>, now_unix: i64) -> bool {
    let Some(signed) = wire.and_then(|wire| wire.decode().ok()) else {
        return false;
    };
    TrustConfig::load().is_ok_and(|config| {
        trusted_key(
            config.source(),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            now_unix,
        )
        .is_ok()
    })
}

fn verify_with_source(
    source: Result<Source<'_>, &String>,
    commit_id_hex: &str,
    statement: Statement,
    wire: Option<&CredentialPqWire>,
) -> Result<(), String> {
    let source = source.map_err(Clone::clone)?;
    let signed = wire
        .ok_or("credential has no SLH-DSA signature")?
        .decode()?;
    let commit_id = decode_hex::<32>(commit_id_hex, "credential commit_id")?;
    match statement {
        Statement::Issue {
            issued_at_unix,
            policy,
        } => {
            let key = trusted_key(
                source,
                &signed.key_id,
                TrustRole::CredentialAuthority,
                issued_at_unix,
            )?;
            sbt_pq::verify_sbt_issue(&key, &commit_id, &policy, &signed)
        }
        Statement::Revoke {
            revoked_at_unix,
            policy,
        } => {
            let key = trusted_key(
                source,
                &signed.key_id,
                TrustRole::RevocationAuthority,
                revoked_at_unix,
            )?;
            sbt_pq::verify_sbt_revoke(&key, &commit_id, revoked_at_unix, &policy, &signed)
        }
    }
    .map_err(|e| e.to_string())
}

// ── OLY:SBT:QUORUM:V3 (ADR-0048 Quorum approvals) ─────────────────────────

/// The roster for a new quorum credential: every key trusted for
/// `FederationAuthority` now, sorted and deduped. Before genesis this node's
/// own key is included; after genesis only if the snapshot grants it.
pub(crate) fn federation_roster(now: i64) -> Result<Vec<SbtPqPublicKey>, String> {
    federation_roster_with_source(TrustConfig::load()?.source(), now)
}

fn federation_roster_with_source(
    source: Source<'_>,
    now: i64,
) -> Result<Vec<SbtPqPublicKey>, String> {
    let mut roster: Vec<SbtPqPublicKey> = trusted_keys(source)?
        .into_iter()
        .filter(|key| key.authorizes(TrustRole::FederationAuthority, now).is_ok())
        .map(|key| key.public_key)
        .collect();
    roster.sort();
    roster.dedup();
    Ok(roster)
}

/// The keys this node, answering a co-sign request, accepts on a quorum
/// roster at `at`: the [`federation_roster`], plus its own key
/// (`own_key`) before genesis. After genesis its own key is included only
/// if the snapshot grants it `FederationAuthority`, so a node the trust list
/// does not make a federation member never approves.
#[cfg(feature = "federation")]
pub(crate) fn cosign_responder_roster(
    own_key: &SbtPqPublicKey,
    at: i64,
) -> Result<Vec<SbtPqPublicKey>, String> {
    cosign_responder_roster_with_source(TrustConfig::load()?.source(), own_key, at)
}

#[cfg(any(feature = "federation", test))]
fn cosign_responder_roster_with_source(
    source: Source<'_>,
    own_key: &SbtPqPublicKey,
    at: i64,
) -> Result<Vec<SbtPqPublicKey>, String> {
    let mut roster = federation_roster_with_source(source, at)?;
    if source.snapshot.is_none() && !roster.contains(own_key) {
        roster.push(*own_key);
        roster.sort();
    }
    Ok(roster)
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

pub(crate) fn roster_from_json(value: &serde_json::Value) -> Option<Vec<SbtPqPublicKey>> {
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

/// Verify one approval as the issuer collects them: its key ID must name a
/// roster member, and it must verify over this roster and threshold.
#[cfg(any(feature = "federation", test))]
pub(crate) fn approval_verifies(
    commit_id: &[u8; 32],
    threshold: u32,
    roster: &[SbtPqPublicKey],
    approval: &CredentialPqWire,
) -> Result<(), &'static str> {
    let signed = approval
        .decode()
        .map_err(|_| "approval is not a well-formed SLH-DSA signature")?;
    if !roster
        .iter()
        .any(|member| sbt_pq::sbt_pq_key_id(member) == signed.key_id)
    {
        return Err("approval key ID is not a roster member's");
    }
    // A single-approval collection check, not a credential verdict: the
    // unanchored count is the right surface here. Acceptance goes through
    // verify_quorum_v3_with_source below, which requires the anchor.
    match sbt_pq::count_sbt_quorum_v3_approvals_unanchored(commit_id, threshold, roster, &[signed])
    {
        Ok(count) if count.valid_approvals == 1 => Ok(()),
        Ok(_) => Err("approval does not verify over this roster and threshold"),
        Err(_) => Err("roster or threshold is outside the quorum bounds"),
    }
}

/// A quorum credential's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuorumV3Status {
    pub threshold: u32,
    pub roster_size: usize,
    pub valid_approvals: usize,
    /// At least `threshold` distinct roster members approved.
    pub satisfied: bool,
    /// An approval on the roster verifies under a key trusted for
    /// `CredentialAuthority` at issuance: the issuer attested to this exact
    /// roster and threshold, so a database write cannot graft on another.
    pub issuer_anchored: bool,
    /// Why the stored quorum is refused, if it is.
    pub rejection: Option<&'static str>,
}

const NO_V3_DATA: &str = "quorum roster or approvals are missing or malformed";
const V3_OUT_OF_BOUNDS: &str = "quorum roster or threshold is outside the quorum bounds";
const V3_BELOW_THRESHOLD: &str = "fewer than threshold distinct roster members approved";
const V3_NOT_ANCHORED: &str = "no approval verifies under a trusted issuer key on the roster";
const V3_FUTURE_ISSUED: &str = "credential issued_at is in the future; fresh acceptance refused";

impl QuorumV3Status {
    /// Satisfied and anchored.
    pub fn accepts(&self) -> bool {
        self.rejection.is_none()
    }
}

/// Verify the stored roster and approvals of a quorum credential. Every
/// input comes from the pinned credential row. Missing, malformed or
/// out-of-bound data reports an unsatisfied, unanchored status. This is
/// the historical check: the issuer anchor is judged at claimed
/// `issued_at` (Slice 3 H2). Fresh acceptance uses
/// [`verify_quorum_v3_fresh`].
pub(crate) fn verify_quorum_v3(
    commit_id_hex: &str,
    issued_at_unix: i64,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
) -> QuorumV3Status {
    verify_quorum_v3_at(
        commit_id_hex,
        issued_at_unix,
        threshold,
        roster,
        approvals,
        None,
    )
}

/// Fresh acceptance of a quorum credential (Slice 3 H2): as
/// [`verify_quorum_v3`], but the issuer anchor must hold
/// `CredentialAuthority` at `issued_at` *and now*, and a future-dated
/// `issued_at` is refused. Scope grants and issuance acceptance use this.
pub(crate) fn verify_quorum_v3_fresh(
    commit_id_hex: &str,
    issued_at_unix: i64,
    now_unix: i64,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
) -> QuorumV3Status {
    verify_quorum_v3_at(
        commit_id_hex,
        issued_at_unix,
        threshold,
        roster,
        approvals,
        Some(now_unix),
    )
}

fn verify_quorum_v3_at(
    commit_id_hex: &str,
    issued_at_unix: i64,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
    fresh_now_unix: Option<i64>,
) -> QuorumV3Status {
    let config = TrustConfig::load();
    let source = match &config {
        Ok(config) => config.source(),
        Err(e) => {
            tracing::debug!("credential quorum: {e}");
            return QuorumV3Status {
                threshold: u32::try_from(threshold).unwrap_or(0),
                roster_size: 0,
                valid_approvals: 0,
                satisfied: false,
                issuer_anchored: false,
                rejection: Some(NO_V3_DATA),
            };
        }
    };
    verify_quorum_v3_with_source(
        source,
        commit_id_hex,
        issued_at_unix,
        threshold,
        roster,
        approvals,
        fresh_now_unix,
    )
}

fn verify_quorum_v3_with_source(
    source: Source<'_>,
    commit_id_hex: &str,
    issued_at_unix: i64,
    threshold: i32,
    roster: Option<&serde_json::Value>,
    approvals: Option<&serde_json::Value>,
    fresh_now_unix: Option<i64>,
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
    if let Some(now_unix) = fresh_now_unix {
        if reject_future(issued_at_unix, now_unix).is_err() {
            return failed(canonical.len(), V3_FUTURE_ISSUED);
        }
    }
    // The trusted-issuer set: every key holding CredentialAuthority at
    // issuance — and, for fresh acceptance, now as well (Slice 3 H2) —
    // resolved from the trust source, never from the row. A pin
    // configuration that does not parse, or a stale snapshot, trusts nobody.
    let trusted_issuers: Vec<SbtPqPublicKey> = trusted_keys(source)
        .map(|keys| {
            keys.into_iter()
                .filter(|key| match fresh_now_unix {
                    Some(now_unix) => key
                        .authorizes_fresh(TrustRole::CredentialAuthority, issued_at_unix, now_unix)
                        .is_ok(),
                    None => key
                        .authorizes(TrustRole::CredentialAuthority, issued_at_unix)
                        .is_ok(),
                })
                .map(|key| key.public_key)
                .collect()
        })
        .unwrap_or_default();
    // With a trust set, the anchored verdict; without one, the count alone
    // for status reporting, anchored false — acceptance still fails closed
    // through the rejection below.
    let (valid_approvals, roster_size, issuer_anchored) = if trusted_issuers.is_empty() {
        match sbt_pq::count_sbt_quorum_v3_approvals_unanchored(
            &commit_id,
            threshold_u32,
            &roster,
            &approvals,
        ) {
            Ok(count) => (count.valid_approvals, count.roster_size, false),
            Err(_) => return failed(canonical.len(), V3_OUT_OF_BOUNDS),
        }
    } else {
        match sbt_pq::verify_sbt_quorum_v3(
            &commit_id,
            threshold_u32,
            &roster,
            &approvals,
            &trusted_issuers,
        ) {
            Ok(outcome) => (
                outcome.valid_approvals,
                outcome.roster_size,
                outcome.issuer_anchored,
            ),
            Err(_) => return failed(canonical.len(), V3_OUT_OF_BOUNDS),
        }
    };
    let satisfied = valid_approvals >= threshold_u32 as usize;
    let rejection = if !satisfied {
        Some(V3_BELOW_THRESHOLD)
    } else if !issuer_anchored {
        Some(V3_NOT_ANCHORED)
    } else {
        None
    };
    QuorumV3Status {
        threshold: threshold_u32,
        roster_size,
        valid_approvals,
        satisfied,
        issuer_anchored,
        rejection,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT_ID: [u8; 32] = [7; 32];
    const ISSUED_AT: i64 = 50;

    fn public(key: &SlhDsaSigningKey) -> SbtPqPublicKey {
        key.public_key_bytes().try_into().unwrap()
    }

    fn key_id_hex(public_key: &SbtPqPublicKey) -> String {
        hex::encode(sbt_pq::sbt_pq_key_id(public_key))
    }

    /// One key, registered as this node's, and one issue + revoke signature.
    /// Built once: SLH-DSA-SHA2-256s signing is slow.
    fn fixture() -> &'static (SbtPqPublicKey, CredentialPqWire, CredentialPqWire) {
        static FIXTURE: OnceLock<(SbtPqPublicKey, CredentialPqWire, CredentialPqWire)> =
            OnceLock::new();
        FIXTURE.get_or_init(|| {
            let key = derive_dev_key(&[3; 32]);
            register_local_key(&key);
            let issued =
                sbt_pq::sign_sbt_issue(&key, &COMMIT_ID, &SbtQuorumPolicy::NotRequired, &[1; 32])
                    .unwrap();
            let revoked = sbt_pq::sign_sbt_revoke(
                &key,
                &COMMIT_ID,
                99,
                &SbtQuorumPolicy::NotRequired,
                &[1; 32],
            )
            .unwrap();
            (
                public(&key),
                CredentialPqWire::encode(issued),
                CredentialPqWire::encode(revoked),
            )
        })
    }

    /// A second, unregistered key and its issue signature.
    fn remote_fixture() -> &'static (SbtPqPublicKey, CredentialPqWire) {
        static FIXTURE: OnceLock<(SbtPqPublicKey, CredentialPqWire)> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let key = derive_dev_key(&[4; 32]);
            let issued =
                sbt_pq::sign_sbt_issue(&key, &COMMIT_ID, &SbtQuorumPolicy::NotRequired, &[1; 32])
                    .unwrap();
            (public(&key), CredentialPqWire::encode(issued))
        })
    }

    fn issue() -> Statement {
        Statement::Issue {
            issued_at_unix: ISSUED_AT,
            policy: SbtQuorumPolicy::NotRequired,
        }
    }

    fn revoke_at(revoked_at_unix: i64) -> Statement {
        Statement::Revoke {
            revoked_at_unix,
            policy: SbtQuorumPolicy::NotRequired,
        }
    }

    fn check(
        config: Option<&str>,
        statement: Statement,
        wire: Option<&CredentialPqWire>,
    ) -> Result<(), String> {
        verify_with_source(
            Ok(Source::pins(config)),
            &hex::encode(COMMIT_ID),
            statement,
            wire,
        )
    }

    #[test]
    fn dev_key_is_stable_and_bound_to_the_seed() {
        let a = derive_dev_key(&[3; 32]).public_key_bytes();
        assert_eq!(a, derive_dev_key(&[3; 32]).public_key_bytes());
        assert_ne!(a, derive_dev_key(&[4; 32]).public_key_bytes());
    }

    #[test]
    fn the_local_key_verifies_without_a_pin_and_an_unknown_key_id_does_not() {
        let (local, issued, revoked) = fixture();
        assert_eq!(local_key_id(), Some(sbt_pq::sbt_pq_key_id(local)));
        check(None, issue(), Some(issued)).unwrap();
        check(None, revoke_at(99), Some(revoked)).unwrap();
        // A key nobody pinned is refused by key ID before any signature check.
        let (_, remote_issued) = remote_fixture();
        let unknown = check(None, issue(), Some(remote_issued)).unwrap_err();
        assert!(unknown.contains("no trusted SLH-DSA key"), "{unknown}");
        // Each signature is bound to its own statement and time: the key
        // resolves, and the signature fails over the other digest.
        let replayed = check(None, issue(), Some(revoked)).unwrap_err();
        assert!(replayed.contains("verification failed"), "{replayed}");
        let moved = check(None, revoke_at(100), Some(revoked)).unwrap_err();
        assert!(moved.contains("verification failed"), "{moved}");
        let missing = check(None, issue(), None).unwrap_err();
        assert!(missing.contains("no SLH-DSA signature"), "{missing}");
    }

    #[test]
    fn a_pin_trusts_a_remote_key_by_key_id_and_bad_config_never_falls_back() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        let pinned = format!(r#"{{"{}":"{}"}}"#, key_id_hex(remote), hex::encode(remote));
        check(Some(&pinned), issue(), Some(remote_issued)).unwrap();
        // A label that is not the key's ID rejects the whole configuration.
        let mislabelled = format!(r#"{{"{}":"{}"}}"#, "ab".repeat(32), hex::encode(remote));
        let err = check(Some(&mislabelled), issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("is not the key ID of its public key"), "{err}");
        let bad = check(Some("{not json"), issue(), Some(remote_issued)).unwrap_err();
        assert!(bad.contains("JSON object"), "{bad}");
        // A config error is reported as-is, before any key lookup could fall
        // back to the local key.
        let (_, issued, _) = fixture();
        let err = String::from("must be valid UTF-8");
        let unreadable =
            verify_with_source(Err(&err), &hex::encode(COMMIT_ID), issue(), Some(issued))
                .unwrap_err();
        assert_eq!(unreadable, err);
    }

    #[test]
    fn a_scoped_pin_limits_roles_and_the_validity_window() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        let scoped = |roles: &str, window: &str| {
            format!(
                r#"{{"{}":{{"public_key":"{}","roles":[{roles}]{window}}}}}"#,
                key_id_hex(remote),
                hex::encode(remote)
            )
        };
        let revoker = scoped(r#""revocation_authority""#, "");
        let err = check(Some(&revoker), issue(), Some(remote_issued)).unwrap_err();
        assert!(
            err.contains("does not hold the credential_authority role"),
            "{err}"
        );

        let issuer = r#""credential_authority""#;
        check(
            Some(&scoped(issuer, r#","valid_from":10,"valid_until":60"#)),
            issue(),
            Some(remote_issued),
        )
        .unwrap();
        let expired = scoped(issuer, r#","valid_until":49"#);
        let err = check(Some(&expired), issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("outside its validity window"), "{err}");

        let checkpoint = scoped(r#""checkpoint_authority""#, "");
        let err = check(Some(&checkpoint), issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("is not a credential role"), "{err}");
        let none = scoped("", "");
        let err = check(Some(&none), issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("grants no roles"), "{err}");
        let inverted = scoped(issuer, r#","valid_from":60,"valid_until":10"#);
        let err = check(Some(&inverted), issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("valid_from after valid_until"), "{err}");
    }

    #[test]
    fn cosign_requests_need_a_pinned_issuer_listing_the_type() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        let pin = |types: &str| {
            format!(
                r#"{{"{}":{{"public_key":"{}","roles":["credential_authority"],"cosign_credential_types":[{types}]}}}}"#,
                key_id_hex(remote),
                hex::encode(remote)
            )
        };
        let press = pin(r#""press_credential""#);
        may_request_cosign_with_source(
            Source::pins(Some(&press)),
            remote_issued,
            "press_credential",
            ISSUED_AT,
            ISSUED_AT,
        )
        .unwrap();
        let err = may_request_cosign_with_source(
            Source::pins(Some(&press)),
            remote_issued,
            "authority_sbt",
            ISSUED_AT,
            ISSUED_AT,
        )
        .unwrap_err();
        assert!(
            err.contains("not authorised to co-sign authority_sbt"),
            "{err}"
        );
        // A bare pin trusts the key but lists no types.
        let bare = format!(r#"{{"{}":"{}"}}"#, key_id_hex(remote), hex::encode(remote));
        let err = may_request_cosign_with_source(
            Source::pins(Some(&bare)),
            remote_issued,
            "press_credential",
            ISSUED_AT,
            ISSUED_AT,
        )
        .unwrap_err();
        assert!(err.contains("not authorised to co-sign"), "{err}");
        // An unpinned key is not trusted at all.
        let err = may_request_cosign_with_source(
            Source::pins(None),
            remote_issued,
            "press_credential",
            ISSUED_AT,
            ISSUED_AT,
        )
        .unwrap_err();
        assert!(err.contains("requester is not trusted"), "{err}");
    }

    #[test]
    fn a_tampered_signature_or_commit_id_is_rejected() {
        let (_, issued, _) = fixture();
        let mut tampered = issued.clone();
        tampered.signature_hex.replace_range(0..2, "ff");
        if tampered == *issued {
            tampered.signature_hex.replace_range(0..2, "00");
        }
        let flipped = check(None, issue(), Some(&tampered)).unwrap_err();
        assert!(flipped.contains("verification failed"), "{flipped}");
        let wrong_commit = verify_with_source(
            Ok(Source::pins(None)),
            &hex::encode([8; 32]),
            issue(),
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
            fixture();
            let local = derive_dev_key(&[3; 32]);
            let peer = derive_dev_key(&[4; 32]);
            let mut roster = vec![public(&local), public(&peer)];
            roster.sort();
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
        verify_quorum_v3_with_source(
            Source::pins(None),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            threshold,
            Some(&roster_to_json(roster)),
            Some(&serde_json::to_value(approvals).unwrap()),
            None,
        )
    }

    #[test]
    fn quorum_v3_requires_threshold_and_an_issuer_anchor() {
        let (roster, issuer, peer) = quorum_fixture();
        let ok = v3(2, roster, &[issuer, peer]);
        assert_eq!(ok.valid_approvals, 2);
        assert!(ok.satisfied && ok.issuer_anchored && ok.accepts());

        // The peer alone is below threshold, and the peer is not trusted as
        // an issuer, so nothing anchors the roster either.
        let peer_only = v3(2, roster, &[peer, peer]);
        assert_eq!(peer_only.valid_approvals, 1);
        assert!(!peer_only.satisfied && !peer_only.issuer_anchored);
        assert_eq!(peer_only.rejection, Some(V3_BELOW_THRESHOLD));

        // A stored roster changed after approval invalidates every approval,
        // so nothing counts and nothing anchors.
        let mut swapped = roster.clone();
        let issuer_key = sbt_pq::sbt_pq_key_id(&fixture().0);
        let other = roster
            .iter()
            .position(|key| sbt_pq::sbt_pq_key_id(key) != issuer_key)
            .unwrap();
        swapped[other] = public(&derive_dev_key(&[5; 32]));
        let grafted = v3(2, &swapped, &[issuer, peer]);
        assert_eq!(grafted.valid_approvals, 0);
        assert!(!grafted.issuer_anchored);
        assert_eq!(grafted.rejection, Some(V3_BELOW_THRESHOLD));
        // Threshold 1 is outside ADR-0048's bound: refused outright.
        let lowered = v3(1, roster, &[issuer, peer]);
        assert!(!lowered.satisfied && !lowered.issuer_anchored);
        assert_eq!(lowered.rejection, Some(V3_OUT_OF_BOUNDS));

        // Missing columns.
        let missing = verify_quorum_v3_with_source(
            Source::pins(None),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            2,
            None,
            None,
            None,
        );
        assert_eq!(missing.rejection, Some(NO_V3_DATA));
    }

    #[test]
    fn quorum_v3_is_unanchored_when_the_issuer_key_is_not_trusted_at_issuance() {
        let (roster, issuer, peer) = quorum_fixture();
        let local = fixture().0;
        // Narrow the local key to revocation only: the approvals still count,
        // but no approval comes from a key trusted to issue.
        let pins = format!(
            r#"{{"{}":{{"public_key":"{}","roles":["revocation_authority"]}}}}"#,
            key_id_hex(&local),
            hex::encode(local)
        );
        let status = verify_quorum_v3_with_source(
            Source::pins(Some(&pins)),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            2,
            Some(&roster_to_json(roster)),
            Some(&serde_json::to_value([issuer, peer]).unwrap()),
            None,
        );
        assert!(status.satisfied && !status.issuer_anchored);
        assert_eq!(status.rejection, Some(V3_NOT_ANCHORED));
    }

    /// Slice 3 H2 / corpus N31: a credential backdated into a retained
    /// closed window verifies historically (claimed-time) and is refused
    /// by every fresh path; removing the pin refuses it entirely.
    #[test]
    fn backdated_into_a_closed_window_is_historical_only_never_fresh() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        // Window [10, 60] covers ISSUED_AT (50); "now" is long after it.
        let pin = format!(
            r#"{{"{}":{{"public_key":"{}","roles":["credential_authority"],"cosign_credential_types":["press_credential"],"valid_from":10,"valid_until":60}}}}"#,
            key_id_hex(remote),
            hex::encode(remote)
        );
        let now = 1_000_000;
        // Historical: claimed-time check passes against the retained pin.
        check(Some(&pin), issue(), Some(remote_issued)).unwrap();
        // Fresh: window does not cover now, so scope-grade acceptance and
        // co-signing both refuse, each naming why.
        let signed = remote_issued.decode().unwrap();
        let err = trusted_entry_fresh(
            Source::pins(Some(&pin)),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            ISSUED_AT,
            now,
        )
        .unwrap_err();
        assert!(err.contains("does not cover now"), "{err}");
        let err = may_request_cosign_with_source(
            Source::pins(Some(&pin)),
            remote_issued,
            "press_credential",
            ISSUED_AT,
            now,
        )
        .unwrap_err();
        assert!(err.contains("not fresh"), "{err}");
        // Pin removed: historical verification refuses too.
        let err = check(None, issue(), Some(remote_issued)).unwrap_err();
        assert!(err.contains("no trusted SLH-DSA key"), "{err}");
    }

    #[test]
    fn fresh_acceptance_rejects_future_issued_at_beyond_skew() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        let pin = format!(r#"{{"{}":"{}"}}"#, key_id_hex(remote), hex::encode(remote));
        let signed = remote_issued.decode().unwrap();
        // Within skew: fresh acceptance passes.
        trusted_entry_fresh(
            Source::pins(Some(&pin)),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            ISSUED_AT,
            ISSUED_AT - MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
        // Beyond skew: future-dated, refused by name.
        let err = trusted_entry_fresh(
            Source::pins(Some(&pin)),
            &signed.key_id,
            TrustRole::CredentialAuthority,
            ISSUED_AT,
            ISSUED_AT - MAX_FUTURE_SKEW_SECS - 1,
        )
        .unwrap_err();
        assert!(err.contains("in the future"), "{err}");
        // Quorum fresh acceptance refuses a future issued_at outright.
        let (roster, issuer, peer) = quorum_fixture();
        let status = verify_quorum_v3_with_source(
            Source::pins(None),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            2,
            Some(&roster_to_json(roster)),
            Some(&serde_json::to_value([issuer, peer]).unwrap()),
            Some(ISSUED_AT - MAX_FUTURE_SKEW_SECS - 1),
        );
        assert!(!status.accepts());
        assert_eq!(status.rejection, Some(V3_FUTURE_ISSUED));
    }

    /// Audit M8: policy reconstruction refuses partial quorum columns by
    /// name, and a signature bound to one policy never verifies under
    /// another — the downgrade (null the quorum columns) and the graft
    /// (add them) both fail.
    #[test]
    fn quorum_policy_reconstruction_and_binding_fail_closed() {
        let (local, issued, _) = fixture();
        let peer = public(&derive_dev_key(&[4; 32]));
        let roster_json = roster_to_json(&[*local, peer]);
        let approvals_json = serde_json::json!([]);

        // Genuine shapes.
        assert_eq!(
            policy_from_columns(None, None, None),
            Ok(SbtQuorumPolicy::NotRequired)
        );
        let required = policy_from_columns(Some(2), Some(&roster_json), Some(&approvals_json))
            .expect("genuine quorum policy");
        assert!(required.quorum_required());
        // Approvals absent is still the required policy (evidence missing,
        // not policy missing).
        assert_eq!(
            policy_from_columns(Some(2), Some(&roster_json), None),
            Ok(required.clone())
        );

        // Partial shapes are refused by name, never read as non-quorum:
        // threshold nulled but roster/approvals left, roster nulled but
        // threshold left, approvals grafted onto a non-quorum row.
        for (threshold, roster, approvals) in [
            (None, Some(&roster_json), Some(&approvals_json)),
            (None, Some(&roster_json), None),
            (None, None, Some(&approvals_json)),
            (Some(2), None, Some(&approvals_json)),
            (Some(2), None, None),
        ] {
            assert_eq!(
                policy_from_columns(threshold, roster, approvals),
                Err(POLICY_PARTIAL),
                "partial policy ({threshold:?}, roster={}, approvals={}) must be refused",
                roster.is_some(),
                approvals.is_some()
            );
        }
        // Malformed roster and out-of-bounds threshold, each by name.
        assert_eq!(
            policy_from_columns(Some(2), Some(&serde_json::json!(["zz"])), None),
            Err(POLICY_ROSTER_MALFORMED)
        );
        assert_eq!(
            policy_from_columns(Some(1), Some(&roster_json), None),
            Err(POLICY_OUT_OF_BOUNDS)
        );
        assert_eq!(
            policy_from_columns(Some(3), Some(&roster_json), None),
            Err(POLICY_OUT_OF_BOUNDS)
        );

        // The non-quorum fixture signature does not verify under the
        // required policy (graft), with the signature-failure reason.
        let grafted = check(
            None,
            Statement::Issue {
                issued_at_unix: ISSUED_AT,
                policy: required,
            },
            Some(issued),
        )
        .unwrap_err();
        assert!(grafted.contains("verification failed"), "{grafted}");
    }

    #[test]
    fn quorum_fresh_acceptance_requires_the_anchor_window_to_cover_now() {
        let (roster, issuer, peer) = quorum_fixture();
        let local = fixture().0;
        // Issuer window covers ISSUED_AT (50) but closed long before now.
        let pins = format!(
            r#"{{"{}":{{"public_key":"{}","roles":["credential_authority"],"valid_from":10,"valid_until":60}}}}"#,
            key_id_hex(&local),
            hex::encode(local)
        );
        let approvals = serde_json::to_value([issuer, peer]).unwrap();
        let roster_json = roster_to_json(roster);
        // Historical: anchored at claimed time.
        let historical = verify_quorum_v3_with_source(
            Source::pins(Some(&pins)),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            2,
            Some(&roster_json),
            Some(&approvals),
            None,
        );
        assert!(historical.accepts(), "{historical:?}");
        // Fresh: approvals still count, nothing anchors — refused.
        let fresh = verify_quorum_v3_with_source(
            Source::pins(Some(&pins)),
            &hex::encode(COMMIT_ID),
            ISSUED_AT,
            2,
            Some(&roster_json),
            Some(&approvals),
            Some(1_000_000),
        );
        assert!(fresh.satisfied && !fresh.issuer_anchored);
        assert_eq!(fresh.rejection, Some(V3_NOT_ANCHORED));
    }

    #[test]
    fn the_federation_roster_is_every_key_holding_the_role_now() {
        let (local, _, _) = fixture();
        let (remote, _) = remote_fixture();
        assert_eq!(
            federation_roster_with_source(Source::pins(None), 0).unwrap(),
            vec![*local]
        );
        let pins = format!(
            r#"{{"{}":{{"public_key":"{}","roles":["federation_authority"],"valid_until":100}}}}"#,
            key_id_hex(remote),
            hex::encode(remote)
        );
        let mut both = vec![*local, *remote];
        both.sort();
        assert_eq!(
            federation_roster_with_source(Source::pins(Some(&pins)), 100).unwrap(),
            both
        );
        // Past its window the peer drops off the roster.
        assert_eq!(
            federation_roster_with_source(Source::pins(Some(&pins)), 101).unwrap(),
            vec![*local]
        );
    }

    #[test]
    fn approvals_must_come_from_a_roster_member_and_verify_over_its_roster() {
        let (roster, issuer, peer) = quorum_fixture();
        assert_eq!(approval_verifies(&COMMIT_ID, 2, roster, peer), Ok(()));
        assert_eq!(approval_verifies(&COMMIT_ID, 2, roster, issuer), Ok(()));
        // A roster that leaves the signer out refuses it by key ID.
        let peer_id = peer.decode().unwrap().key_id;
        let without_peer: Vec<SbtPqPublicKey> = roster
            .iter()
            .copied()
            .filter(|key| sbt_pq::sbt_pq_key_id(key) != peer_id)
            .chain([public(&derive_dev_key(&[6; 32]))])
            .collect();
        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, &without_peer, peer),
            Err("approval key ID is not a roster member's")
        );
        // A valid approval checked against a different roster (still in
        // bounds) fails the signature, not the key-ID or bounds check.
        let mut wider = roster.clone();
        wider.push(public(&derive_dev_key(&[6; 32])));
        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, &wider, peer),
            Err("approval does not verify over this roster and threshold")
        );
        assert_eq!(
            approval_verifies(&COMMIT_ID, 3, roster, peer),
            Err("roster or threshold is outside the quorum bounds")
        );
        let mut garbled = peer.clone();
        garbled.signature_hex.truncate(10);
        assert_eq!(
            approval_verifies(&COMMIT_ID, 2, roster, &garbled),
            Err("approval is not a well-formed SLH-DSA signature")
        );
    }

    // ── After genesis: the Active snapshot is the only trust source ──────

    /// A resolver over a snapshot whose credential roles are all active,
    /// listing `entries` as (key, roles, valid_from, valid_until), with the
    /// wall clock fixed at `now`. Lifetime [0, 1_000).
    fn snapshot_resolver(
        entries: &[(SbtPqPublicKey, &[TrustRole], i64, i64)],
        now: i64,
    ) -> Arc<SnapshotTrustResolver> {
        use olympus_crypto::trust_list::{
            snapshot_digest_v2, TrustListSnapshotV2, TrustedIssuerEntry,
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
            active_roles: BTreeSet::from(CREDENTIAL_ROLES),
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
        Arc::new(SnapshotTrustResolver::with_clock(
            snapshot,
            digest,
            crate::trust::TrustFreshnessConfig {
                max_age: crate::trust::FreshnessLimit::Unset,
                max_lifetime: crate::trust::FreshnessLimit::Unset,
            },
            Arc::new(move || now),
        ))
    }

    fn after_genesis<'a>(
        pins: Option<&'a str>,
        resolver: &'a Arc<SnapshotTrustResolver>,
    ) -> Source<'a> {
        Source {
            pins,
            snapshot: Some(resolver),
        }
    }

    fn check_after_genesis(
        pins: Option<&str>,
        resolver: &Arc<SnapshotTrustResolver>,
        statement: Statement,
        wire: &CredentialPqWire,
    ) -> Result<(), String> {
        verify_with_source(
            Ok(after_genesis(pins, resolver)),
            &hex::encode(COMMIT_ID),
            statement,
            Some(wire),
        )
    }

    #[test]
    fn after_genesis_pins_and_the_own_key_add_no_trust() {
        let (local, issued, _) = fixture();
        let (remote, remote_issued) = remote_fixture();
        let bare =
            |key: &SbtPqPublicKey| format!(r#"{{"{}":"{}"}}"#, key_id_hex(key), hex::encode(key));
        // The snapshot lists only another key.
        let resolver = snapshot_resolver(&[([9; 64], &CREDENTIAL_ROLES, 0, 1_000)], 60);

        // This node's own key: trusted before genesis without a pin ...
        check(None, issue(), Some(issued)).unwrap();
        // ... and not after, pinned or not.
        let err = check_after_genesis(None, &resolver, issue(), issued).unwrap_err();
        assert!(err.contains("no trusted SLH-DSA key"), "{err}");
        let err = check_after_genesis(Some(&bare(local)), &resolver, issue(), issued).unwrap_err();
        assert!(err.contains("no trusted SLH-DSA key"), "{err}");

        // A pinned remote key: trusted before genesis, not after.
        check(Some(&bare(remote)), issue(), Some(remote_issued)).unwrap();
        let err = check_after_genesis(Some(&bare(remote)), &resolver, issue(), remote_issued)
            .unwrap_err();
        assert!(err.contains("no trusted SLH-DSA key"), "{err}");

        // Listed by the snapshot, the own key verifies again.
        let listed =
            snapshot_resolver(&[(*local, &[TrustRole::CredentialAuthority], 0, 1_000)], 60);
        check_after_genesis(None, &listed, issue(), issued).unwrap();
    }

    #[test]
    fn after_genesis_the_snapshot_decides_role_window_and_freshness() {
        let (local, issued, revoked) = fixture();
        let issuer_only =
            snapshot_resolver(&[(*local, &[TrustRole::CredentialAuthority], 0, 1_000)], 60);
        check_after_genesis(None, &issuer_only, issue(), issued).unwrap();
        // A bare pin would grant every role; the snapshot grants only one.
        let err = check_after_genesis(None, &issuer_only, revoke_at(99), revoked).unwrap_err();
        assert!(err.contains("does not grant"), "{err}");

        // The window ends before its `valid_until` (exclusive, as the
        // snapshot defines it): revoked at 99 needs a window past 99.
        let revoker = |valid_until| {
            snapshot_resolver(
                &[(*local, &[TrustRole::RevocationAuthority], 0, valid_until)],
                60,
            )
        };
        check_after_genesis(None, &revoker(100), revoke_at(99), revoked).unwrap();
        let err = check_after_genesis(None, &revoker(99), revoke_at(99), revoked).unwrap_err();
        assert!(err.contains("does not grant"), "{err}");

        // An expired snapshot trusts nobody, and never falls back to pins.
        let pinned = format!(r#"{{"{}":"{}"}}"#, key_id_hex(local), hex::encode(local));
        let expired = snapshot_resolver(
            &[(*local, &[TrustRole::CredentialAuthority], 0, 1_000)],
            1_000,
        );
        let err = check_after_genesis(Some(&pinned), &expired, issue(), issued).unwrap_err();
        assert!(err.contains("does not grant"), "{err}");
    }

    #[test]
    fn after_genesis_cosign_needs_the_snapshot_grant_and_a_pinned_type() {
        fixture();
        let (remote, remote_issued) = remote_fixture();
        let press = format!(
            r#"{{"{}":{{"public_key":"{}","roles":["credential_authority"],"cosign_credential_types":["press_credential"]}}}}"#,
            key_id_hex(remote),
            hex::encode(remote)
        );
        let granted = snapshot_resolver(
            &[(*remote, &[TrustRole::CredentialAuthority], 0, 1_000)],
            ISSUED_AT,
        );
        let cosign = |pins: Option<&str>, resolver| {
            may_request_cosign_with_source(
                after_genesis(pins, resolver),
                remote_issued,
                "press_credential",
                ISSUED_AT,
                ISSUED_AT,
            )
        };
        cosign(Some(&press), &granted).unwrap();
        // The type list is still the pin's: no pin, no co-signing.
        let err = cosign(None, &granted).unwrap_err();
        assert!(err.contains("not authorised to co-sign"), "{err}");
        // The pin alone no longer makes the requester trusted.
        let absent = snapshot_resolver(&[], ISSUED_AT);
        let err = cosign(Some(&press), &absent).unwrap_err();
        assert!(err.contains("requester is not trusted"), "{err}");
    }

    #[test]
    fn after_genesis_the_federation_roster_is_the_snapshots() {
        let (local, _, _) = fixture();
        let member = [9; 64];
        let resolver = snapshot_resolver(
            &[
                (*local, &[TrustRole::CredentialAuthority], 0, 1_000),
                (member, &[TrustRole::FederationAuthority], 0, 1_000),
            ],
            60,
        );
        // Before genesis the own key is a roster member; after, only the
        // snapshot's FederationAuthority keys are.
        assert_eq!(
            federation_roster_with_source(Source::pins(None), 60).unwrap(),
            vec![*local]
        );
        assert_eq!(
            federation_roster_with_source(after_genesis(None, &resolver), 60).unwrap(),
            vec![member]
        );
    }

    #[test]
    fn a_loaded_snapshot_becomes_the_source() {
        let resolver = snapshot_resolver(&[], 60);
        let before = TrustConfig {
            pins: Some("{}".to_owned()),
            snapshot: None,
        };
        assert!(before.source().snapshot.is_none());
        assert_eq!(before.source().pins, Some("{}"));
        let after = TrustConfig {
            pins: Some("{}".to_owned()),
            snapshot: Some(Arc::clone(&resolver)),
        };
        assert!(after
            .source()
            .snapshot
            .is_some_and(|active| Arc::ptr_eq(active, &resolver)));
        assert_eq!(after.source().pins, Some("{}"));
    }

    #[test]
    fn issuing_needs_a_fresh_credential_authority_grant_for_the_signing_key() {
        let (local, _, _) = fixture();
        // Before genesis the local key issues.
        may_issue_with_source(Source::pins(None), local, 60).unwrap();
        // After genesis an unlisted local key does not ...
        let unlisted = snapshot_resolver(&[([9; 64], &CREDENTIAL_ROLES, 0, 1_000)], 60);
        let e = may_issue_with_source(after_genesis(None, &unlisted), local, 60).unwrap_err();
        assert!(e.contains("may not issue"), "{e}");
        // ... nor one listed for another role, or outside its window now.
        let revoker =
            snapshot_resolver(&[(*local, &[TrustRole::RevocationAuthority], 0, 1_000)], 60);
        assert!(may_issue_with_source(after_genesis(None, &revoker), local, 60).is_err());
        let closed = snapshot_resolver(&[(*local, &[TrustRole::CredentialAuthority], 0, 60)], 60);
        assert!(may_issue_with_source(after_genesis(None, &closed), local, 60).is_err());
        // Listed for the role with the window covering now: it issues.
        let issuer =
            snapshot_resolver(&[(*local, &[TrustRole::CredentialAuthority], 0, 1_000)], 60);
        may_issue_with_source(after_genesis(None, &issuer), local, 60).unwrap();
    }

    #[test]
    fn rotation_between_check_and_commit_is_revalidated() {
        // #2512: the successor is published after the issuance check and
        // before the row commits. Revalidation against the snapshot served
        // at commit must refuse by name when it drops the issuer, and must
        // not break issuance when it keeps the issuer.
        let (local, _, _) = fixture();
        let at_check =
            snapshot_resolver(&[(*local, &[TrustRole::CredentialAuthority], 0, 1_000)], 60);
        may_issue_with_source(after_genesis(None, &at_check), local, 60).unwrap();
        let token = snapshot_token(Some(&at_check));

        let dropped = snapshot_resolver(&[([9; 64], &CREDENTIAL_ROLES, 0, 1_000)], 60);
        let e = revalidate_issue_with_source(token, after_genesis(None, &dropped), local, 60)
            .unwrap_err();
        assert!(e.contains("trust list changed during issuance"), "{e}");
        assert!(e.contains("may not issue"), "{e}");

        // A successor that keeps the issuer: issuance proceeds.
        let kept = snapshot_resolver(
            &[
                (*local, &[TrustRole::CredentialAuthority], 0, 1_000),
                ([9; 64], &CREDENTIAL_ROLES, 0, 1_000),
            ],
            60,
        );
        revalidate_issue_with_source(token, after_genesis(None, &kept), local, 60).unwrap();

        // No rotation: the snapshot at commit is the one checked.
        revalidate_issue_with_source(token, after_genesis(None, &at_check), local, 60).unwrap();
    }

    #[test]
    fn the_cosign_responder_counts_itself_only_if_the_snapshot_lists_it() {
        let (local, _, _) = fixture();
        let member = [9; 64];
        let own = [8; 64];
        // Before genesis the responder's own key is always on its roster,
        // even unpinned.
        let before = cosign_responder_roster_with_source(Source::pins(None), &own, 60).unwrap();
        assert!(
            before.contains(&own) && before.contains(local),
            "{before:?}"
        );
        // After genesis it is not, unless the snapshot grants it the role.
        let without =
            snapshot_resolver(&[(member, &[TrustRole::FederationAuthority], 0, 1_000)], 60);
        assert_eq!(
            cosign_responder_roster_with_source(after_genesis(None, &without), &own, 60).unwrap(),
            vec![member]
        );
        let with = snapshot_resolver(
            &[
                (member, &[TrustRole::FederationAuthority], 0, 1_000),
                (own, &[TrustRole::FederationAuthority], 0, 1_000),
            ],
            60,
        );
        let mut expected = vec![member, own];
        expected.sort();
        assert_eq!(
            cosign_responder_roster_with_source(after_genesis(None, &with), &own, 60).unwrap(),
            expected
        );
    }
}
