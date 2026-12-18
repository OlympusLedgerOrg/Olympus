// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Checkpoint bundle verification (schema v9 only): the Rust leg of
//! the bundle verdicts the JS (`verifiers/javascript/verify.js`) and Python
//! (`olympus_manifest.checkpoint_bundle`) verifiers implement identically
//! (Phase 3 PR-5, decisions D8 + §10).
//!
//! VALID requires the caller's pinned SLH-DSA key, the caller's pinned
//! anchor (size + root), a carried consistency anchor exactly matching
//! that pin, and a proof folding from the pinned anchor to the signed
//! root. Cryptography that verifies without anchoring is UNANCHORED,
//! never VALID. Schema v9 is v8 minus the `ed25519` block (ADR-0048
//! step 5 item 2) and carries a witness block (checkpoint-quorum
//! approvals, or `null` when quorum is off); anchored plus
//! witness-satisfied against the caller's own witness pin earns
//! VALID_WITNESSED, and witness satisfaction never substitutes for
//! consistency anchoring. Superseded v8/v7/v6 bundles are refused by
//! name as UNANCHORED (`superseded_schema_v8` / `_v7` / `_v6`, CLI
//! exit 3), never verified under the superseded rules and never VALID;
//! an `ed25519` block injected into a v9 bundle is an unknown field
//! (MALFORMED, exit 2). The carried anchor and roster are
//! evidence, not trust. `signed_at_unix` is
//! signer-claimed time (Slice 3 H2); no verdict here shows the key was
//! authorised at that time.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::checkpoint_quorum_v3::{self, Approval};
use crate::checkpoint_v6::{self, CheckpointV6};
use crate::snapshot_tree::{self, Hash32};

/// The only bundle schema this verifier accepts: v8 minus the
/// `ed25519` block, with a witness block.
pub const BUNDLE_SCHEMA_V9: &str = "olympus-checkpoint-bundle/v9";
/// Superseded schema: refused by name as UNANCHORED, never VALID.
pub const BUNDLE_SCHEMA_V8: &str = "olympus-checkpoint-bundle/v8";
/// Superseded schema: refused by name as UNANCHORED, never VALID.
pub const BUNDLE_SCHEMA_V7: &str = "olympus-checkpoint-bundle/v7";
/// Superseded schema: refused by name as UNANCHORED, never VALID.
pub const BUNDLE_SCHEMA_V6: &str = "olympus-checkpoint-bundle/v6";

/// An anchor the caller pinned out of band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorPin {
    pub size: u64,
    pub root: Hash32,
}

/// Caller-supplied witness pin and requirement. `pin` is the caller's
/// own non-empty trusted-witness set (SLH-DSA public keys, obtained out of band);
/// without it no bundle is witness-satisfied — the carried roster is
/// evidence, never trust. `require` makes an anchored but
/// witness-unsatisfied bundle WITNESS_UNSATISFIED instead of VALID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WitnessOptions {
    pub pin: Option<Vec<[u8; 64]>>,
    pub require: bool,
}

/// The verdict for a bundle whose cryptography was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleVerdict {
    /// Anchored: proof folds from the pinned anchor to the signed root.
    Valid { anchor: AnchorPin },
    /// Anchored and witness-satisfied against the caller's witness pin:
    /// both anchors are named — the consistency anchor and the roster
    /// pin identity ([`roster_pin_id`]) at `threshold`, with
    /// `trusted_counted` counted non-origin trusted witnesses.
    ValidWitnessed {
        anchor: AnchorPin,
        roster_pin: String,
        threshold: u32,
        trusted_counted: usize,
    },
    /// Anchored, but the caller required a satisfied witness and it is
    /// not. `reason` is `witness_required_no_pin` (no witness pin
    /// supplied) or `witness_required_unsatisfied`.
    WitnessUnsatisfied { reason: &'static str },
    /// Anchoring absent, or a superseded schema refused by name
    /// (cryptography not checked). `reason` is one of `no_anchor_pin`,
    /// `no_consistency_proof`, `superseded_schema_v8`,
    /// `superseded_schema_v7`, `superseded_schema_v6`.
    Unanchored { reason: &'static str },
}

/// Domain of the roster pin identity verdicts name. Not a signature
/// domain: an identifier for a pinned `(threshold, roster)` pair.
pub const ROSTER_PIN_DOMAIN: &[u8] = b"OLY:CHECKPOINT:QUORUM:PIN:V1";

/// Identity of a `(threshold, roster)` pair: BLAKE3 over
/// [`ROSTER_PIN_DOMAIN`], `u32be(threshold)` and each roster key
/// length-prefixed (`u32be(len) || key`), keys in canonical (sorted,
/// deduplicated) order — identical to the producer's monitor/bundle
/// roster pin.
pub fn roster_pin_id(threshold: u32, roster: &[[u8; 64]]) -> String {
    let members: BTreeSet<&[u8; 64]> = roster.iter().collect();
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROSTER_PIN_DOMAIN);
    hasher.update(&threshold.to_be_bytes());
    for key in members {
        hasher.update(&(key.len() as u32).to_be_bytes());
        hasher.update(key);
    }
    hex::encode(hasher.finalize().as_bytes())
}

/// Why a bundle did not reach a verdict.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// Cannot be checked at all (CLI exit 2).
    #[error("MALFORMED: {0}")]
    Malformed(String),
    /// A check failed (CLI exit 1). The message carries the stable
    /// reason code the other runtimes print.
    #[error("INVALID {0}")]
    Invalid(String),
}

fn malformed(msg: impl Into<String>) -> BundleError {
    BundleError::Malformed(msg.into())
}

fn invalid(msg: impl Into<String>) -> BundleError {
    BundleError::Invalid(msg.into())
}

/// A JSON value parsed with duplicate object keys refused at any depth.
///
/// `serde_json::Value` is last-wins, so a superseded bundle stating a key
/// twice (unknown or nested, not just `schema`) would refuse by name as
/// UNANCHORED here while the JS `parseBundleJson` and Python
/// `parse_bundle_json` legs refuse the same bytes as MALFORMED. A bundle
/// is evidence: its bytes must mean one thing in every runtime, so the
/// duplicate check runs before the schema probe, exactly as in those legs.
/// Escaped spellings of a key decode before comparison, so
/// `"extra"`/`"extr\u0061"` is a duplicate.
struct StrictJson(serde_json::Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<StrictJson, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(|n| StrictJson(serde_json::Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::String(v)))
            }

            fn visit_unit<E>(self) -> Result<StrictJson, E> {
                Ok(StrictJson(serde_json::Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<StrictJson, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<StrictJson>()? {
                    items.push(item.0);
                }
                Ok(StrictJson(serde_json::Value::Array(items)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<StrictJson, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    let value = map.next_value::<StrictJson>()?;
                    object.insert(key, value.0);
                }
                Ok(StrictJson(serde_json::Value::Object(object)))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundle {
    #[allow(dead_code)] // checked by the probe parse before this strict parse
    schema: String,
    #[serde(default)]
    anchoring: Option<String>,
    checkpoint: RawCheckpoint,
    append: RawAppend,
    digests: RawDigests,
    pq_signature: RawPqSignature,
    anchor_hash: RawAnchorHash,
    #[serde(default)]
    consistency: Option<RawConsistency>,
    #[serde(default)]
    witness: Option<RawWitness>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWitness {
    threshold: String,
    roster: Vec<String>,
    approvals: Vec<RawWitnessApproval>,
    witness_status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWitnessApproval {
    key_id_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheckpoint {
    id: String,
    format_version: String,
    checkpoint_scope: String,
    shard_id: String,
    snapshot_root: String,
    size: String,
    signed_at_unix: String,
    prior_root: String,
    blake3_smt_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppend {
    append_leaf: String,
    append_siblings: Vec<String>,
    append_bits: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDigests {
    statement: String,
    transition: String,
    smt_root: String,
    #[allow(dead_code)]
    doc: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPqSignature {
    suite: String,
    key_id_hex: String,
    signature_hex: String,
    #[allow(dead_code)]
    doc: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAnchorHash {
    algorithm: String,
    domain: String,
    value_hex: String,
    #[allow(dead_code)]
    recompute_doc: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConsistency {
    anchor_size: String,
    anchor_root: String,
    nodes: Vec<String>,
    digest: String,
}

fn lower_hex(value: &str, name: &str, chars: usize) -> Result<Vec<u8>, BundleError> {
    if value.len() != chars
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(malformed(format!(
            "{name} must be {chars} lowercase hexadecimal characters"
        )));
    }
    Ok(hex::decode(value).expect("validated lowercase hex"))
}

fn hash32(value: &str, name: &str) -> Result<Hash32, BundleError> {
    Ok(lower_hex(value, name, 64)?
        .try_into()
        .expect("64 hex chars decode to 32 bytes"))
}

fn u64_string(value: &str, name: &str) -> Result<u64, BundleError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value.len() == 1 || !value.starts_with('0'));
    if !canonical {
        return Err(malformed(format!(
            "{name} must be a canonical decimal string of an unsigned 64-bit integer"
        )));
    }
    value.parse::<u64>().map_err(|_| {
        malformed(format!(
            "{name} must be a canonical decimal string of an unsigned 64-bit integer"
        ))
    })
}

fn valid_shard_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

/// Parse `--anchor <size>:<64 lowercase hex>`; `None` on any deviation.
pub fn parse_anchor_pin(value: &str) -> Option<AnchorPin> {
    let (size, root) = value.split_once(':')?;
    Some(AnchorPin {
        size: u64_string(size, "anchor size").ok()?,
        root: hash32(root, "anchor root").ok()?,
    })
}

/// Parsed witness evidence, after shape/cap/label checks. Counting
/// happens only after the checkpoint cryptography verifies.
enum WitnessEvidence {
    /// v9 `witness: null`: quorum off at the producer.
    Off,
    /// Roster over the cap: evidence only, never satisfiable, never
    /// truncated into a satisfiable set.
    Legacy {
        threshold: u32,
        roster_size: usize,
        roster_pin: String,
    },
    Block {
        threshold: u32,
        roster: Vec<[u8; 64]>,
        approvals: Vec<Approval>,
        producer_satisfied: bool,
    },
}

fn parse_witness_block(raw: &RawWitness) -> Result<WitnessEvidence, BundleError> {
    if raw.approvals.len() > checkpoint_quorum_v3::MAX_ROSTER {
        return Err(malformed(format!(
            "too_many_approvals: witness.approvals must hold at most {} entries",
            checkpoint_quorum_v3::MAX_ROSTER
        )));
    }
    let threshold_u64 = u64_string(&raw.threshold, "witness.threshold")?;
    let threshold = u32::try_from(threshold_u64)
        .map_err(|_| malformed("witness.threshold must fit an unsigned 32-bit integer"))?;
    if threshold < 2 {
        return Err(malformed(
            "witness.threshold must be at least 2 (a threshold of 1 is quorum off,              carried as witness: null)",
        ));
    }
    let mut roster = Vec::with_capacity(raw.roster.len());
    for (i, key) in raw.roster.iter().enumerate() {
        let bytes = lower_hex(key, &format!("witness.roster[{i}]"), 128)?;
        roster.push(bytes.try_into().expect("128 hex chars decode to 64 bytes"));
    }
    // Canonical order, as the producer emits and approvals sign over:
    // strictly increasing, so sorted and deduplicated.
    if roster.windows(2).any(|pair| pair[1] <= pair[0]) {
        return Err(malformed(
            "witness.roster must be sorted and deduplicated (canonical order)",
        ));
    }
    let roster_size = roster.len();
    let mut approvals = Vec::with_capacity(raw.approvals.len());
    for (i, approval) in raw.approvals.iter().enumerate() {
        approvals.push(Approval {
            key_id: hash32(
                &approval.key_id_hex,
                &format!("witness.approvals[{i}].key_id_hex"),
            )?,
            signature: lower_hex(
                &approval.signature_hex,
                &format!("witness.approvals[{i}].signature_hex"),
                2 * crate::slh_dsa::SIGNATURE_LEN,
            )?,
        });
    }
    // Label rules: the producer label vocabulary inside a block is
    // satisfied / unsatisfied / legacy_oversized_roster, and the legacy
    // label holds exactly when the distinct roster is over the cap.
    let legacy = roster_size > checkpoint_quorum_v3::MAX_ROSTER;
    match raw.witness_status.as_str() {
        "legacy_oversized_roster" if legacy => {}
        "satisfied" | "unsatisfied" if !legacy => {}
        "legacy_oversized_roster" | "satisfied" | "unsatisfied" => {
            return Err(malformed(format!(
                "witness.witness_status {:?} disagrees with a distinct roster of                  {roster_size} (legacy_oversized_roster holds exactly over the                  {}-member cap)",
                raw.witness_status,
                checkpoint_quorum_v3::MAX_ROSTER
            )))
        }
        _ => {
            return Err(malformed(
                "witness.witness_status must be \"satisfied\", \"unsatisfied\" or                  \"legacy_oversized_roster\"",
            ))
        }
    }
    // An empty roster is evidence mode with no pin yet: nothing is carried
    // and nothing can satisfy, so only the unsatisfied label fits.
    if roster_size == 0 && raw.witness_status != "unsatisfied" {
        return Err(malformed(
            "an empty witness roster is only unsatisfied evidence with no approvals",
        ));
    }
    if roster_size > 0 && threshold as usize > roster_size {
        return Err(malformed(format!(
            "threshold_out_of_range: witness.threshold {threshold} exceeds the              distinct roster of {roster_size}"
        )));
    }
    if approvals.len() > roster_size {
        return Err(malformed(format!(
            "too_many_approvals: {} approvals for a distinct roster of {roster_size}",
            approvals.len()
        )));
    }
    if legacy {
        return Ok(WitnessEvidence::Legacy {
            threshold,
            roster_size,
            roster_pin: roster_pin_id(threshold, &roster),
        });
    }
    Ok(WitnessEvidence::Block {
        threshold,
        roster,
        approvals,
        producer_satisfied: raw.witness_status == "satisfied",
    })
}

/// Verify bundle JSON under the caller's pinned SLH-DSA public key,
/// optional pinned anchor and witness options. Returns the verdict, the
/// lines the CLI prints (identical in substance to the JS/Python legs)
/// and the witness status: `superseded` (v8/v7/v6 refused by name),
/// `off` (v9 `witness: null`), `legacy_oversized_roster`, `satisfied`,
/// `unsatisfied`, or `unanchored` (enough approvals count but the caller
/// supplied no witness pin). Witness and consistency status are independent.
pub fn verify_bundle_json(
    text: &str,
    pinned_public_key: &[u8],
    anchor_pin: Option<AnchorPin>,
    witness_options: WitnessOptions,
) -> Result<(BundleVerdict, Vec<String>, &'static str), BundleError> {
    if witness_options.pin.as_ref().is_some_and(Vec::is_empty) {
        return Err(malformed("witness pin must contain at least one key"));
    }
    // Duplicate keys first (MALFORMED at any depth, matching the JS and
    // Python legs), then schema, so pre-BLAKE3 bundles are refused by name
    // even though their shape would also fail the strict parse below.
    let probe: serde_json::Value = serde_json::from_str::<StrictJson>(text)
        .map(|strict| strict.0)
        .map_err(|e| malformed(format!("bundle JSON: {e}")))?;
    let schema = probe.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if let Some(old) = schema
        .strip_prefix("olympus-checkpoint-bundle/v")
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| (1..=5).contains(n))
    {
        let _ = old;
        return Err(malformed(format!(
            "{schema} predates the BLAKE3 snapshot tree (ADR-0048 step 4): it binds a \
             Poseidon root and Baby Jubjub signatures, which this verifier no longer checks"
        )));
    }
    // Hard cutover (pre-v1, no dual-acceptance window): superseded
    // schemas are refused by name as UNANCHORED, exit 3 class. Their
    // cryptography is not checked under the superseded rules, so the
    // verdict must not claim a valid signature — and never VALID.
    let superseded_reason = match schema {
        BUNDLE_SCHEMA_V8 => Some("superseded_schema_v8"),
        BUNDLE_SCHEMA_V7 => Some("superseded_schema_v7"),
        BUNDLE_SCHEMA_V6 => Some("superseded_schema_v6"),
        _ => None,
    };
    if let Some(reason) = superseded_reason {
        // Duplicate keys (schema, unknown, or nested) already refused as
        // MALFORMED by the StrictJson probe above.
        let lines = vec![format!(
            "UNANCHORED (superseded schema {schema}: refused by name, not verified \
             under superseded rules; witness superseded; {reason})"
        )];
        return Ok((BundleVerdict::Unanchored { reason }, lines, "superseded"));
    }
    if schema != BUNDLE_SCHEMA_V9 {
        return Err(malformed(format!("unsupported bundle schema: {schema:?}")));
    }
    // Exact top-level keys, as in the JS leg: v9 carries a witness
    // block or explicit null and no `ed25519` block — an injected one
    // is an unknown field, refused here by name in the key list.
    let expected_keys: &[&str] = &[
        "schema",
        "anchoring",
        "checkpoint",
        "append",
        "digests",
        "pq_signature",
        "anchor_hash",
        "consistency",
        "witness",
    ];
    let present_keys: BTreeSet<&str> = probe
        .as_object()
        .map(|object| object.keys().map(String::as_str).collect())
        .unwrap_or_default();
    if present_keys != expected_keys.iter().copied().collect::<BTreeSet<_>>() {
        return Err(malformed(format!(
            "bundle must have exactly the keys {}; got {}",
            expected_keys.join(", "),
            present_keys.into_iter().collect::<Vec<_>>().join(", ")
        )));
    }
    // Strict derive parse: duplicate fields and unknown fields refuse.
    let raw: RawBundle =
        serde_json::from_str(text).map_err(|e| malformed(format!("bundle shape: {e}")))?;
    match raw.anchoring.as_deref() {
        Some("anchored") if raw.consistency.is_some() => {}
        Some("unanchored") if raw.consistency.is_none() => {}
        Some("anchored") | Some("unanchored") => {
            return Err(malformed(
                "anchoring label disagrees with the consistency block's presence",
            ))
        }
        _ => {
            return Err(malformed(
                "anchoring must be \"anchored\" or \"unanchored\"",
            ))
        }
    }

    let c = &raw.checkpoint;
    if c.format_version != "3" {
        return Err(malformed("checkpoint.format_version must be \"3\""));
    }
    if c.checkpoint_scope != "shard" {
        return Err(malformed("checkpoint.checkpoint_scope must be \"shard\""));
    }
    if !valid_shard_id(&c.shard_id) {
        return Err(malformed(
            "checkpoint.shard_id is not a valid shard identifier",
        ));
    }
    let checkpoint = CheckpointV6 {
        shard_id: c.shard_id.clone(),
        snapshot_root: hash32(&c.snapshot_root, "checkpoint.snapshot_root")?,
        size: u64_string(&c.size, "checkpoint.size")?,
        signed_at_unix: u64_string(&c.signed_at_unix, "checkpoint.signed_at_unix")?,
        prior_root: hash32(&c.prior_root, "checkpoint.prior_root")?,
        blake3_smt_root: hash32(&c.blake3_smt_root, "checkpoint.blake3_smt_root")?,
    };
    let _ = &c.id;

    if raw.append.append_siblings.len() != snapshot_tree::SNAPSHOT_DEPTH
        || raw.append.append_bits.len() != snapshot_tree::SNAPSHOT_DEPTH
        || raw.append.append_bits.iter().any(|b| *b > 1)
    {
        return Err(malformed(format!(
            "append path must hold {} siblings and bits, each bit 0 or 1",
            snapshot_tree::SNAPSHOT_DEPTH
        )));
    }
    let append_leaf = hash32(&raw.append.append_leaf, "append.append_leaf")?;
    let mut siblings = Vec::with_capacity(snapshot_tree::SNAPSHOT_DEPTH);
    for (i, s) in raw.append.append_siblings.iter().enumerate() {
        siblings.push(hash32(s, &format!("append.append_siblings[{i}]"))?);
    }

    let stated = [
        (
            "statement",
            hash32(&raw.digests.statement, "digests.statement")?,
        ),
        (
            "transition",
            hash32(&raw.digests.transition, "digests.transition")?,
        ),
        (
            "smt_root",
            hash32(&raw.digests.smt_root, "digests.smt_root")?,
        ),
    ];
    if raw.pq_signature.suite != checkpoint_v6::PQ_SUITE {
        return Err(malformed(format!(
            "pq_signature.suite must be {:?}",
            checkpoint_v6::PQ_SUITE
        )));
    }
    let key_id = hash32(&raw.pq_signature.key_id_hex, "pq_signature.key_id_hex")?;
    let signature = lower_hex(
        &raw.pq_signature.signature_hex,
        "pq_signature.signature_hex",
        2 * crate::slh_dsa::SIGNATURE_LEN,
    )?;
    if raw.anchor_hash.algorithm != "BLAKE3" || raw.anchor_hash.domain != "OLY:CHECKPOINT_ANCHOR:V3"
    {
        return Err(malformed(
            "anchor_hash must be algorithm \"BLAKE3\", domain \"OLY:CHECKPOINT_ANCHOR:V3\"",
        ));
    }
    let stated_anchor = hash32(&raw.anchor_hash.value_hex, "anchor_hash.value_hex")?;

    let consistency = match &raw.consistency {
        None => None,
        Some(k) => {
            if k.nodes.len() > 2 * snapshot_tree::SNAPSHOT_DEPTH {
                return Err(malformed(format!(
                    "consistency.nodes must hold at most {} entries",
                    2 * snapshot_tree::SNAPSHOT_DEPTH
                )));
            }
            let mut nodes = Vec::with_capacity(k.nodes.len());
            for (i, n) in k.nodes.iter().enumerate() {
                nodes.push(hash32(n, &format!("consistency.nodes[{i}]"))?);
            }
            Some((
                u64_string(&k.anchor_size, "consistency.anchor_size")?,
                hash32(&k.anchor_root, "consistency.anchor_root")?,
                nodes,
                hash32(&k.digest, "consistency.digest")?,
            ))
        }
    };

    // Witness shape/caps/labels parse with the rest of the shape; the
    // approvals are counted only after the checkpoint verifies below.
    let witness = match &raw.witness {
        None => WitnessEvidence::Off,
        Some(block) => parse_witness_block(block)?,
    };

    let mut lines = Vec::new();
    // 1. Stated digests are a convenience; recompute and compare.
    let digests = checkpoint.digests();
    for ((name, want), got) in
        stated
            .iter()
            .zip([digests.statement, digests.transition, digests.smt_root])
    {
        if *want != got {
            return Err(invalid(format!(
                "[1/5 digests] digests.{name} is not the digest of the checkpoint fields"
            )));
        }
    }
    lines.push(format!(
        "OK   [1/5 digests]    statement {}",
        hex::encode(digests.statement)
    ));
    // 2. Append path + SLH-DSA under the caller's pin.
    checkpoint_v6::verify_checkpoint(
        &checkpoint,
        &append_leaf,
        &siblings,
        &raw.append.append_bits,
        pinned_public_key,
        &key_id,
        &signature,
    )
    .map_err(|e| invalid(format!("[2/5 checkpoint] {}: {e}", e.code())))?;
    lines.push(format!(
        "OK   [2/5 checkpoint] append path and SLH-DSA-SHA2-256s signature under the pinned key {}",
        hex::encode(key_id)
    ));
    // 3. External-anchor digest.
    let anchor = checkpoint_v6::anchor_hash(&checkpoint, &key_id, &signature);
    if anchor != stated_anchor {
        return Err(invalid(format!(
            "[3/5 anchor] recomputed {}, bundle states {}",
            hex::encode(anchor),
            hex::encode(stated_anchor)
        )));
    }
    lines.push(format!(
        "OK   [3/5 anchor]     BLAKE3 {}",
        hex::encode(anchor)
    ));
    lines.push(format!(
        "shard {}, size {}, root {}, signed_at_unix {} (claimed-time)",
        checkpoint.shard_id,
        checkpoint.size,
        hex::encode(checkpoint.snapshot_root),
        checkpoint.signed_at_unix
    ));

    // 4. Anchoring against the caller's pin, never the carried anchor.
    // A carried anchor that is not the pin, or a proof that does not
    // fold, is INVALID; absent proof/pin is UNANCHORED, decided before
    // the witness ladder below (satisfaction never substitutes).
    let anchored: Result<AnchorPin, &'static str> = match consistency {
        None => Err("no_consistency_proof"),
        Some((anchor_size, anchor_root, nodes, digest)) => match anchor_pin {
            None => Err("no_anchor_pin"),
            Some(pin) => {
                if pin.size != anchor_size || pin.root != anchor_root {
                    return Err(invalid(format!(
                        "[4/5 consistency] anchor_mismatch: carried anchor size {anchor_size} \
                         root {} is not the pinned anchor size {} root {}",
                        hex::encode(anchor_root),
                        pin.size,
                        hex::encode(pin.root)
                    )));
                }
                snapshot_tree::verify_consistency(
                    &checkpoint.shard_id,
                    pin.size,
                    &pin.root,
                    checkpoint.size,
                    &checkpoint.snapshot_root,
                    &nodes,
                    &digest,
                )
                .map_err(|e| invalid(format!("[4/5 consistency] {}: {e}", e.code())))?;
                lines.push(format!(
                    "OK   [4/5 consistency] proof folds from pinned anchor size {} root {}",
                    pin.size,
                    hex::encode(pin.root)
                ));
                Ok(pin)
            }
        },
    };

    // 5. Witness evidence against the caller's pin, never the carried
    // roster. With a pin, the anchored quorum verifier decides
    // satisfaction (origin counted, a counted non-origin trusted
    // witness, roster a subset of trusted + origin, threshold met);
    // without one, approvals are only counted — enough to catch a
    // producer "satisfied" label the count contradicts, which is
    // INVALID however the bundle anchors.
    let pin_supplied = witness_options.pin.is_some();
    let mut satisfied: Option<(String, u32, usize)> = None;
    let (witness_status, witness_line): (&'static str, String) = match &witness {
        WitnessEvidence::Off => (
            "off",
            "witness off (quorum not configured; witness: null)".to_owned(),
        ),
        WitnessEvidence::Legacy {
            threshold,
            roster_size,
            roster_pin,
        } => (
            "legacy_oversized_roster",
            format!(
                "witness legacy_oversized_roster (roster of {roster_size} over the cap of \
                 {}, threshold {threshold}, carried as evidence, never satisfiable; roster pin {roster_pin})",
                checkpoint_quorum_v3::MAX_ROSTER
            ),
        ),
        WitnessEvidence::Block {
            threshold,
            roster,
            approvals,
            producer_satisfied,
        } => {
            let roster_pin = roster_pin_id(*threshold, roster);
            if roster.is_empty() {
                // Evidence mode configured, no pin collected yet: honestly
                // unsatisfied, nothing to count.
                (
                    "unsatisfied",
                    format!(
                        "witness unsatisfied (evidence mode configured at threshold \
                         {threshold}, no roster pinned yet; roster pin {roster_pin})"
                    ),
                )
            } else {
                // Bare count first: it alone decides whether a producer
                // "satisfied" label overstates the carried approvals.
                let counted = checkpoint_quorum_v3::count_quorum_v3_approvals_unanchored(
                    &checkpoint,
                    &key_id,
                    *threshold,
                    roster,
                    approvals,
                )
                .map_err(|e| invalid(format!("[5/5 witness] {}: {e}", e.code())))?
                .valid_approvals;
                if *producer_satisfied && counted < *threshold as usize {
                    return Err(invalid(format!(
                        "[5/5 witness] witness_status_mismatch: producer claims satisfied \
                         but only {counted} of {threshold} approvals count"
                    )));
                }
                match witness_options.pin.as_ref() {
                    None if counted >= *threshold as usize => (
                        "unanchored",
                        format!(
                            "witness unanchored (counted {counted}/{threshold} approvals, \
                             producer status {}, but no witness pin supplied; roster pin \
                             {roster_pin})",
                            if *producer_satisfied {
                                "satisfied"
                            } else {
                                "unsatisfied"
                            }
                        ),
                    ),
                    None => (
                        "unsatisfied",
                        format!(
                            "witness unsatisfied (counted {counted}/{threshold} approvals; \
                             roster pin {roster_pin})"
                        ),
                    ),
                    Some(pin) => {
                        let outcome = checkpoint_quorum_v3::verify_quorum_v3(
                            &checkpoint,
                            &key_id,
                            *threshold,
                            roster,
                            approvals,
                            pin,
                        )
                        .map_err(|e| invalid(format!("[5/5 witness] {}: {e}", e.code())))?;
                        if outcome.accepts() {
                            satisfied =
                                Some((roster_pin.clone(), *threshold, outcome.trusted_counted));
                            (
                                "satisfied",
                                format!(
                                    "OK   [5/5 witness] satisfied against the caller's \
                                     witness pin: counted {}/{threshold} approvals, {} \
                                     trusted witness(es) counted; roster pin {roster_pin}",
                                    outcome.valid_approvals, outcome.trusted_counted
                                ),
                            )
                        } else {
                            let why = outcome
                                .rejection
                                .map(|rejection| rejection.code())
                                .unwrap_or("threshold_not_met");
                            (
                                "unsatisfied",
                                format!(
                                    "witness unsatisfied against the caller's witness pin \
                                     ({why}: counted {}/{threshold} approvals, {} trusted \
                                     witness(es) counted; roster pin {roster_pin})",
                                    outcome.valid_approvals, outcome.trusted_counted
                                ),
                            )
                        }
                    }
                }
            }
        }
    };
    lines.push(witness_line);

    // Verdict ladder: unanchored first, then anchored + satisfied,
    // then anchored + required-but-unsatisfied, else plain VALID.
    let pin = match anchored {
        Err(reason) => {
            let note = match reason {
                "no_consistency_proof" => "bundle carries no consistency proof",
                _ => "no anchor pin supplied",
            };
            lines.push(format!(
                "UNANCHORED (signature valid; {note}; witness {witness_status}; {reason})"
            ));
            return Ok((BundleVerdict::Unanchored { reason }, lines, witness_status));
        }
        Ok(pin) => pin,
    };
    if let Some((roster_pin, threshold, trusted_counted)) = satisfied {
        lines.push(format!(
            "VALID_WITNESSED (anchored: signer {}, shard {}, anchor size {} root {}; \
             witness: roster pin {}, threshold {}, trusted counted {})",
            hex::encode(key_id),
            checkpoint.shard_id,
            pin.size,
            hex::encode(pin.root),
            roster_pin,
            threshold,
            trusted_counted
        ));
        return Ok((
            BundleVerdict::ValidWitnessed {
                anchor: pin,
                roster_pin,
                threshold,
                trusted_counted,
            },
            lines,
            witness_status,
        ));
    }
    if witness_options.require {
        let reason = if pin_supplied {
            "witness_required_unsatisfied"
        } else {
            "witness_required_no_pin"
        };
        lines.push(format!(
            "WITNESS_UNSATISFIED (anchored: signer {}, shard {}, anchor size {} root {}; \
             witness {witness_status}; {reason})",
            hex::encode(key_id),
            checkpoint.shard_id,
            pin.size,
            hex::encode(pin.root)
        ));
        return Ok((
            BundleVerdict::WitnessUnsatisfied { reason },
            lines,
            witness_status,
        ));
    }
    lines.push(format!(
        "VALID (anchored: signer {}, shard {}, anchor size {} root {}; witness \
         {witness_status})",
        hex::encode(key_id),
        checkpoint.shard_id,
        pin.size,
        hex::encode(pin.root)
    ));
    Ok((BundleVerdict::Valid { anchor: pin }, lines, witness_status))
}
