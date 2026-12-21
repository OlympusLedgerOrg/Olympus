// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `verify-record`: check one record's existence evidence offline, the JSON
//! body of `GET /monitor/proof/{content_hash}` (`MonitorProofResponse` in
//! `src-tauri/src/api/monitor/proof.rs`). Mirrors
//! `verifiers/javascript/verify_record.js`, check for check:
//!
//! 1. document: (only with a document) `BLAKE3(document) == contentHash`.
//! 2. leaf: `snapshot_tree::leaf_hash(contentHash, originalRoot) ==
//!    recordLeaf`; the served leaf is recomputed, never trusted.
//! 3. inclusion and 4. signature: `checkpoint_v6::verify_record` under the
//!    caller's pinned key.
//! 5. checkpoint: (only with a pin) the checkpoint's size and root equal the
//!    caller's `<size>:<root>` pin.
//!
//! Success is `INCLUDED_AS_OF`, naming the checkpoint, never plain VALID: a
//! signed checkpoint proves the node committed to the record in that tree,
//! not that the tree is the one everyone else was shown. A reader ties it to
//! history they trust by verifying that checkpoint's bundle and pinning its
//! size and root. `serverReportsValid` and `anchoring` are server hints:
//! type-checked, otherwise ignored.

use serde::Deserialize;

use crate::checkpoint_bundle::AnchorPin;
use crate::checkpoint_v6::{self, CheckpointV6, CheckpointV6Error};
use crate::slh_dsa;
use crate::snapshot_tree::{self, Hash32, SNAPSHOT_DEPTH};

const FORMAT_VERSION: &str = "3";

/// Why evidence was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// The evidence or an argument is not well-formed (exit 2).
    Malformed(String),
    /// A check failed (exit 1); `code` is stable across implementations.
    Invalid { code: String, message: String },
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "MALFORMED: {m}"),
            Self::Invalid { code, message } => write!(f, "INVALID {code}: {message}"),
        }
    }
}

fn malformed(m: impl Into<String>) -> RecordError {
    RecordError::Malformed(m.into())
}

fn invalid(code: impl Into<String>, message: impl Into<String>) -> RecordError {
    RecordError::Invalid {
        code: code.into(),
        message: message.into(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEvidence {
    content_hash: String,
    #[allow(dead_code)]
    proof_id: String,
    shard_id: String,
    original_root: String,
    record_leaf: String,
    record_index: String,
    record_siblings: Vec<String>,
    record_bits: Vec<u8>,
    checkpoint: WireCheckpoint,
    #[allow(dead_code)]
    server_reports_valid: bool,
    #[allow(dead_code)]
    anchoring: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireCheckpoint {
    #[allow(dead_code)]
    checkpoint_id: String,
    format_version: String,
    shard_id: String,
    snapshot_root: String,
    size: String,
    signed_at_unix: String,
    prior_root: String,
    blake3_smt_root: String,
    pq_suite: String,
    key_id_hex: String,
    signature_hex: String,
}

fn lower_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N], RecordError> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(malformed(format!(
            "{field} must be {} lowercase hexadecimal characters",
            N * 2
        )));
    }
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| malformed(format!("{field}: {e}")))?;
    Ok(out)
}

fn u64_decimal(s: &str, field: &str) -> Result<u64, RecordError> {
    match s.parse::<u64>() {
        Ok(n) if n.to_string() == s => Ok(n),
        _ => Err(malformed(format!(
            "{field} must be a canonical decimal string of an unsigned 64-bit integer"
        ))),
    }
}

/// Same rule as the monitor-checkpoint parser: 1-128 ASCII alphanumerics or `:._-`.
fn shard_id(s: &str, field: &str) -> Result<(), RecordError> {
    if s.is_empty()
        || s.len() > 128
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
    {
        return Err(malformed(format!(
            "{field} must be 1-128 characters of A-Z a-z 0-9 : . _ -"
        )));
    }
    Ok(())
}

/// The successful result: the output lines, the last being the verdict.
#[derive(Debug)]
pub struct Included {
    pub lines: Vec<String>,
}

/// Verify `json` (the evidence body) under `pinned_public_key`.
pub fn verify_record_evidence(
    json: &str,
    pinned_public_key: &[u8; slh_dsa::PUBLIC_KEY_LEN],
    document: Option<&[u8]>,
    checkpoint_pin: Option<AnchorPin>,
) -> Result<Included, RecordError> {
    let wire: WireEvidence =
        serde_json::from_str(json).map_err(|e| malformed(format!("evidence: {e}")))?;
    let c = &wire.checkpoint;
    if c.format_version != FORMAT_VERSION {
        return Err(malformed(format!(
            "checkpoint.formatVersion must be \"{FORMAT_VERSION}\""
        )));
    }
    if c.pq_suite != checkpoint_v6::PQ_SUITE {
        return Err(malformed(format!(
            "checkpoint.pqSuite must be \"{}\"",
            checkpoint_v6::PQ_SUITE
        )));
    }
    shard_id(&wire.shard_id, "shardId")?;
    shard_id(&c.shard_id, "checkpoint.shardId")?;
    if c.shard_id != wire.shard_id {
        return Err(malformed("checkpoint.shardId must equal shardId"));
    }
    if wire.record_siblings.len() != SNAPSHOT_DEPTH {
        return Err(malformed(format!(
            "recordSiblings must be an array of {SNAPSHOT_DEPTH} hashes"
        )));
    }
    if wire.record_bits.len() != SNAPSHOT_DEPTH || wire.record_bits.iter().any(|&b| b > 1) {
        return Err(malformed(format!(
            "recordBits must be an array of {SNAPSHOT_DEPTH} values, each 0 or 1"
        )));
    }
    let content_hash: Hash32 = lower_hex(&wire.content_hash, "contentHash")?;
    let original_root: Hash32 = lower_hex(&wire.original_root, "originalRoot")?;
    let record_leaf: Hash32 = lower_hex(&wire.record_leaf, "recordLeaf")?;
    let record_index = u64_decimal(&wire.record_index, "recordIndex")?;
    let siblings = wire
        .record_siblings
        .iter()
        .enumerate()
        .map(|(i, s)| lower_hex::<32>(s, &format!("recordSiblings[{i}]")))
        .collect::<Result<Vec<_>, _>>()?;
    let cp = CheckpointV6 {
        shard_id: c.shard_id.clone(),
        snapshot_root: lower_hex(&c.snapshot_root, "checkpoint.snapshotRoot")?,
        size: u64_decimal(&c.size, "checkpoint.size")?,
        signed_at_unix: u64_decimal(&c.signed_at_unix, "checkpoint.signedAtUnix")?,
        prior_root: lower_hex(&c.prior_root, "checkpoint.priorRoot")?,
        blake3_smt_root: lower_hex(&c.blake3_smt_root, "checkpoint.blake3SmtRoot")?,
    };
    let key_id: Hash32 = lower_hex(&c.key_id_hex, "checkpoint.keyIdHex")?;
    let signature =
        lower_hex::<{ slh_dsa::SIGNATURE_LEN }>(&c.signature_hex, "checkpoint.signatureHex")?;

    let mut lines = Vec::new();
    match document {
        Some(bytes) => {
            let got: Hash32 = blake3::hash(bytes).into();
            if got != content_hash {
                return Err(invalid(
                    "document_mismatch",
                    format!(
                        "[1/5 document] BLAKE3 of the document is {}, the evidence is for {}",
                        hex::encode(got),
                        wire.content_hash
                    ),
                ));
            }
            lines.push(format!("OK   [1/5 document]   BLAKE3 {}", wire.content_hash));
        }
        None => lines.push(format!(
            "--   [1/5 document]   not checked (no --document); the evidence is for content hash {}",
            wire.content_hash
        )),
    }

    let leaf = snapshot_tree::leaf_hash(&content_hash, &original_root);
    if leaf != record_leaf {
        return Err(invalid(
            "record_leaf_mismatch",
            "[2/5 leaf] recordLeaf is not the leaf hash of contentHash and originalRoot",
        ));
    }
    lines.push(format!("OK   [2/5 leaf]       {}", hex::encode(leaf)));

    checkpoint_v6::verify_record(
        &cp,
        &leaf,
        &siblings,
        &wire.record_bits,
        record_index,
        pinned_public_key,
        &key_id,
        &signature,
    )
    .map_err(|e| {
        let step = match e {
            CheckpointV6Error::Record(_) => "[3/5 inclusion]",
            _ => "[4/5 signature]",
        };
        invalid(e.code(), format!("{step} {e}"))
    })?;
    lines.push(format!(
        "OK   [3/5 inclusion]  index {record_index} under root {}",
        c.snapshot_root
    ));
    lines.push(format!(
        "OK   [4/5 signature]  SLH-DSA-SHA2-256s under the pinned key {}",
        c.key_id_hex
    ));

    match checkpoint_pin {
        Some(pin) => {
            if pin.size != cp.size || pin.root != cp.snapshot_root {
                return Err(invalid(
                    "checkpoint_mismatch",
                    format!(
                        "[5/5 checkpoint] the evidence's checkpoint is size {} root {}, not the pinned size {} root {}",
                        cp.size,
                        c.snapshot_root,
                        pin.size,
                        hex::encode(pin.root)
                    ),
                ));
            }
            lines.push("OK   [5/5 checkpoint] matches the pinned checkpoint".to_owned());
        }
        None => lines.push("--   [5/5 checkpoint] not pinned (no --checkpoint)".to_owned()),
    }

    lines.push(format!(
        "INCLUDED_AS_OF (shard {}, checkpoint size {} root {}, signed_at_unix {} (claimed-time); document {}; checkpoint {})",
        cp.shard_id,
        cp.size,
        c.snapshot_root,
        cp.signed_at_unix,
        if document.is_some() { "matches" } else { "not checked" },
        if checkpoint_pin.is_some() { "pinned" } else { "not pinned" },
    ));
    Ok(Included { lines })
}
