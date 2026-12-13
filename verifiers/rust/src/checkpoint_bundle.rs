// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Checkpoint bundle verification (schema v7, legacy v6): the Rust leg of
//! the bundle verdicts the JS (`verifiers/javascript/verify.js`) and Python
//! (`olympus_manifest.checkpoint_bundle`) verifiers implement identically
//! (Phase 3 PR-5, decisions D8 + §10).
//!
//! VALID requires the caller's pinned SLH-DSA key, the caller's pinned
//! anchor (size + root), a carried consistency anchor exactly matching
//! that pin, and a proof folding from the pinned anchor to the signed
//! root. Cryptography that verifies without anchoring is UNANCHORED —
//! including every legacy v6 bundle, which carries no proof — never
//! VALID. The carried anchor is evidence, not trust. `signed_at_unix` is
//! signer-claimed time (Slice 3 H2); no verdict here shows the key was
//! authorised at that time.

use serde::Deserialize;

use crate::checkpoint_v6::{self, CheckpointV6};
use crate::snapshot_tree::{self, Hash32};

/// The bundle schema this verifier anchors.
pub const BUNDLE_SCHEMA_V7: &str = "olympus-checkpoint-bundle/v7";
/// Legacy schema: verifies as UNANCHORED, never VALID.
pub const BUNDLE_SCHEMA_V6: &str = "olympus-checkpoint-bundle/v6";

/// An anchor the caller pinned out of band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorPin {
    pub size: u64,
    pub root: Hash32,
}

/// The verdict for a bundle whose cryptography was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleVerdict {
    /// Anchored: proof folds from the pinned anchor to the signed root.
    Valid { anchor: AnchorPin },
    /// Cryptography verifies; anchoring absent. `reason` is one of
    /// `no_anchor_pin`, `no_consistency_proof`,
    /// `legacy_v6_no_consistency_proof`.
    Unanchored { reason: &'static str },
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
    ed25519: RawEd25519,
    anchor_hash: RawAnchorHash,
    #[serde(default)]
    consistency: Option<RawConsistency>,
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
struct RawEd25519 {
    #[allow(dead_code)]
    scheme: String,
    pubkey_hex: String,
    signature_hex: String,
    message_hex: String,
    #[allow(dead_code)]
    message_doc: String,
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

/// Verify bundle JSON under the caller's pinned SLH-DSA public key and
/// optional pinned anchor. Returns the verdict plus the lines the CLI
/// prints, identical in substance to the JS/Python legs.
pub fn verify_bundle_json(
    text: &str,
    pinned_public_key: &[u8],
    anchor_pin: Option<AnchorPin>,
) -> Result<(BundleVerdict, Vec<String>), BundleError> {
    // Schema first, so pre-BLAKE3 bundles are refused by name even though
    // their shape would also fail the strict parse below.
    let probe: serde_json::Value =
        serde_json::from_str(text).map_err(|e| malformed(format!("bundle JSON: {e}")))?;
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
    if schema != BUNDLE_SCHEMA_V7 && schema != BUNDLE_SCHEMA_V6 {
        return Err(malformed(format!("unsupported bundle schema: {schema:?}")));
    }
    let legacy = schema == BUNDLE_SCHEMA_V6;
    // Strict derive parse: duplicate fields and unknown fields refuse.
    let raw: RawBundle =
        serde_json::from_str(text).map_err(|e| malformed(format!("bundle shape: {e}")))?;
    if legacy && (raw.anchoring.is_some() || raw.consistency.is_some()) {
        return Err(malformed(
            "legacy v6 bundle must not carry anchoring/consistency fields",
        ));
    }
    if !legacy {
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
    let ed_pubkey = hash32(&raw.ed25519.pubkey_hex, "ed25519.pubkey_hex")?;
    let ed_signature = lower_hex(&raw.ed25519.signature_hex, "ed25519.signature_hex", 128)?;
    let ed_message = hash32(&raw.ed25519.message_hex, "ed25519.message_hex")?;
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
    // 4. Ed25519 over the anchor digest, strict; bundle-named key.
    if ed_message != anchor {
        return Err(invalid(
            "[4/5 Ed25519] ed25519.message_hex is not the anchor digest",
        ));
    }
    let ed_ok = ed25519_dalek::VerifyingKey::from_bytes(&ed_pubkey)
        .and_then(|vk| {
            let sig: [u8; 64] = ed_signature
                .clone()
                .try_into()
                .expect("128 hex chars decode to 64 bytes");
            vk.verify_strict(&anchor, &ed25519_dalek::Signature::from_bytes(&sig))
        })
        .is_ok();
    if !ed_ok {
        return Err(invalid(
            "[4/5 Ed25519] signature does not verify over the anchor digest",
        ));
    }
    lines.push(format!(
        "OK   [4/5 Ed25519]    signer {}",
        hex::encode(ed_pubkey)
    ));
    lines.push(format!(
        "shard {}, size {}, root {}, signed_at_unix {} (claimed-time)",
        checkpoint.shard_id,
        checkpoint.size,
        hex::encode(checkpoint.snapshot_root),
        checkpoint.signed_at_unix
    ));

    // 5. Anchoring against the caller's pin, never the carried anchor.
    let Some((anchor_size, anchor_root, nodes, digest)) = consistency else {
        let (reason, line) = if legacy {
            (
                "legacy_v6_no_consistency_proof",
                "UNANCHORED (signature valid; legacy v6 bundle carries no consistency proof)",
            )
        } else {
            (
                "no_consistency_proof",
                "UNANCHORED (signature valid; bundle carries no consistency proof)",
            )
        };
        lines.push(line.to_owned());
        return Ok((BundleVerdict::Unanchored { reason }, lines));
    };
    let Some(pin) = anchor_pin else {
        lines.push("UNANCHORED (signature valid; no anchor pin supplied)".to_owned());
        return Ok((
            BundleVerdict::Unanchored {
                reason: "no_anchor_pin",
            },
            lines,
        ));
    };
    if pin.size != anchor_size || pin.root != anchor_root {
        return Err(invalid(format!(
            "[5/5 consistency] anchor_mismatch: carried anchor size {anchor_size} root {} \
             is not the pinned anchor size {} root {}",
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
    .map_err(|e| invalid(format!("[5/5 consistency] {}: {e}", e.code())))?;
    lines.push(format!(
        "OK   [5/5 consistency] proof folds from pinned anchor size {} root {}",
        pin.size,
        hex::encode(pin.root)
    ));
    lines.push(format!(
        "VALID (anchored: signer {}, shard {}, anchor size {} root {})",
        hex::encode(key_id),
        checkpoint.shard_id,
        pin.size,
        hex::encode(pin.root)
    ));
    Ok((BundleVerdict::Valid { anchor: pin }, lines))
}
