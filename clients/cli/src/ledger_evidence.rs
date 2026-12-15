// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline check of a record's ledger evidence: the JSON body of
//! `GET /ingest/records/hash/{hash}/inclusion` (the same object as
//! `GET /monitor/proof/{hash}`), which `olympus fetch` saves.
//!
//! The evidence is the record's BLAKE3 snapshot-tree path under the newest
//! format-3 checkpoint covering it, plus that checkpoint's signed fields and
//! its one SLH-DSA-SHA2-256s signature (ADR-0048 step 4). Everything is
//! recomputed here: the leaf from `contentHash` and `originalRoot`, the fold to
//! the checkpoint root, and the signature under a public key the caller pinned
//! out of band. Nothing the evidence says about its own validity
//! (`serverReportsValid`) is read.

use olympus_crypto::checkpoint_pq::{
    checkpoint_pq_key_id, CheckpointPqSignature, CHECKPOINT_PQ_SUITE,
};
use olympus_crypto::checkpoint_v6::{verify_record, CheckpointV6};
use olympus_crypto::signature_envelope::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN;
use olympus_crypto::snapshot_tree::{leaf_hash, Hash32};
use serde_json::Value;

/// The only checkpoint format record evidence comes in since ADR-0048 step 4.
const FORMAT_VERSION: &str = "3";

/// What a verified record's evidence establishes.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedRecord {
    pub content_hash: String,
    pub shard_id: String,
    pub index: u64,
    pub size: u64,
    pub signed_at_unix: u64,
    pub key_id_hex: String,
}

/// Parse a pinned checkpoint public key: 64 bytes of lowercase hex.
pub fn parse_pinned_key(hex_key: &str) -> Result<[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN], String> {
    let bytes = strict_hex(hex_key, "--pq-public-key")?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "--pq-public-key must be {SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN} bytes \
             ({} hex characters), got {} bytes",
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN * 2,
            b.len()
        )
    })
}

/// Lowercase hex only: the server emits lowercase, and accepting another
/// spelling would let two byte-identical files differ in text.
fn strict_hex(s: &str, what: &str) -> Result<Vec<u8>, String> {
    if s.is_empty()
        || !s.len().is_multiple_of(2)
        || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{what} must be non-empty lowercase hex"));
    }
    hex::decode(s).map_err(|e| format!("{what}: {e}"))
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("evidence field {key} is missing or not a string"))
}

fn hash_field(v: &Value, key: &str) -> Result<Hash32, String> {
    strict_hex(str_field(v, key)?, key)?
        .try_into()
        .map_err(|_| format!("evidence field {key} must be 32 bytes"))
}

/// Decimal string (the server sends `u64`s as strings so a JavaScript reader
/// never rounds them).
fn u64_field(v: &Value, key: &str) -> Result<u64, String> {
    let s = str_field(v, key)?;
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(format!(
            "evidence field {key} must be a canonical decimal string"
        ));
    }
    s.parse()
        .map_err(|_| format!("evidence field {key} does not fit in u64"))
}

/// Verify `evidence` under `pinned_key`. The checks, in order: the checkpoint
/// is format 3 under the SLH-DSA suite; every field decodes strictly; the leaf
/// recomputed from `contentHash` and `originalRoot` equals `recordLeaf`; the
/// checkpoint's signer key ID is the pinned key's; then
/// `checkpoint_v6::verify_record` (path shape, fold to the signed root,
/// signature). A refusal names the first check that failed.
pub fn verify_evidence(
    evidence: &Value,
    pinned_key: &[u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN],
) -> Result<VerifiedRecord, String> {
    if !evidence.is_object() {
        return Err("evidence must be a JSON object".into());
    }
    let cp = evidence
        .get("checkpoint")
        .filter(|c| c.is_object())
        .ok_or("evidence has no checkpoint object")?;
    let format = str_field(cp, "formatVersion")?;
    if format != FORMAT_VERSION {
        return Err(format!(
            "checkpoint format {format} is not supported; record evidence is format {FORMAT_VERSION}"
        ));
    }
    let suite = str_field(cp, "pqSuite")?;
    if suite != CHECKPOINT_PQ_SUITE {
        return Err(format!(
            "checkpoint suite {suite} is not supported; expected {CHECKPOINT_PQ_SUITE}"
        ));
    }

    let content_hash_hex = str_field(evidence, "contentHash")?;
    let content_hash = hash_field(evidence, "contentHash")?;
    let original_root = hash_field(evidence, "originalRoot")?;
    let leaf = leaf_hash(&content_hash, &original_root);
    if hash_field(evidence, "recordLeaf")? != leaf {
        return Err("recordLeaf is not OLY:SNAP:LEAF:V1 over contentHash and originalRoot".into());
    }
    let siblings = evidence
        .get("recordSiblings")
        .and_then(Value::as_array)
        .ok_or("evidence field recordSiblings must be an array")?
        .iter()
        .map(|s| {
            s.as_str()
                .ok_or_else(|| "recordSiblings entries must be strings".to_owned())
                .and_then(|s| strict_hex(s, "recordSiblings entry"))
                .and_then(|b| {
                    <Hash32>::try_from(b)
                        .map_err(|_| "recordSiblings entries must be 32 bytes".to_owned())
                })
        })
        .collect::<Result<Vec<Hash32>, String>>()?;
    let bits = evidence
        .get("recordBits")
        .and_then(Value::as_array)
        .ok_or("evidence field recordBits must be an array")?
        .iter()
        .map(|b| match b.as_u64() {
            Some(bit @ (0 | 1)) => Ok(bit as u8),
            _ => Err("recordBits entries must be 0 or 1".to_owned()),
        })
        .collect::<Result<Vec<u8>, String>>()?;
    let index = u64_field(evidence, "recordIndex")?;

    let checkpoint = CheckpointV6 {
        shard_id: str_field(cp, "shardId")?.to_owned(),
        snapshot_root: hash_field(cp, "snapshotRoot")?,
        size: u64_field(cp, "size")?,
        signed_at_unix: u64_field(cp, "signedAtUnix")?,
        prior_root: hash_field(cp, "priorRoot")?,
        blake3_smt_root: hash_field(cp, "blake3SmtRoot")?,
    };
    if let Some(shard) = evidence.get("shardId") {
        if shard.as_str() != Some(checkpoint.shard_id.as_str()) {
            return Err("evidence shardId differs from the checkpoint's".into());
        }
    }
    let key_id = hash_field(cp, "keyIdHex")?;
    let pinned_key_id = checkpoint_pq_key_id(pinned_key);
    if key_id != pinned_key_id {
        return Err(format!(
            "the checkpoint was signed by key {}, not the pinned key {}",
            hex::encode(key_id),
            hex::encode(pinned_key_id)
        ));
    }
    let signature = CheckpointPqSignature {
        key_id,
        signature: strict_hex(str_field(cp, "signatureHex")?, "signatureHex")?,
    };
    verify_record(
        &checkpoint,
        &leaf,
        &siblings,
        &bits,
        index,
        pinned_key,
        &signature,
    )
    .map_err(|e| format!("evidence refused: {}", e.code()))?;

    Ok(VerifiedRecord {
        content_hash: content_hash_hex.to_owned(),
        shard_id: checkpoint.shard_id,
        index,
        size: checkpoint.size,
        signed_at_unix: checkpoint.signed_at_unix,
        key_id_hex: hex::encode(key_id),
    })
}
