// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline reader of a published checkpoint history: a local copy of the
//! `olympus-checkpoints` archive. `docs/reference/checkpoint-history.md` is the format.
//!
//! It shows that one signer's published checkpoints form one append-only line
//! per shard. It cannot show that the signer published every checkpoint, or that
//! someone else was given the same copy: for that, compare copies, or check that
//! the last checkpoint you saw before is still in the new one.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::bitcoin_time::{self, BitcoinClaim};
use crate::checkpoint_bundle::{parse_anchor_pin, AnchorPin};
use crate::monitor_checkpoint;

const MAX_ENTRY_BYTES: usize = 512 * 1024;
const MAX_CONSISTENCY_BYTES: usize = 8 * 1024;

/// A checkpoint by shard, size and root, written `<shard>:<size>:<root>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    pub shard: String,
    pub size: u64,
    pub root: [u8; 32],
}

impl Position {
    /// A shard name may hold colons itself, so the size and root split off from
    /// the right.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let (shard, _size) = text
            .rsplit_once(':')
            .and_then(|(rest, _root)| rest.rsplit_once(':'))
            .ok_or("expected <shard>:<size>:<root>")?;
        if shard.is_empty() {
            return Err("the shard is empty");
        }
        let pin = parse_anchor_pin(&text[shard.len() + 1..])
            .ok_or("the size is not a plain decimal, or the root is not 64 lowercase hex")?;
        Ok(Self {
            shard: shard.to_owned(),
            size: pin.size,
            root: pin.root,
        })
    }
}

/// One published checkpoint that verified.
#[derive(Debug)]
pub struct Entry {
    pub sequence: u64,
    pub position: Position,
    /// Unix time, by the signer's own clock.
    pub signed_at_unix: u64,
    /// The digest the receipt stamps.
    pub anchor_hash: [u8; 32],
    /// What the receipt claims. Not checked until compared with headers.
    pub bitcoin: Vec<BitcoinClaim>,
}

/// Where a checkpoint stands in a history.
#[derive(Debug)]
pub enum Lookup<'a> {
    Published(&'a Entry),
    /// The same shard and size with another root: the signer signed two
    /// histories.
    Conflict(&'a Entry),
    /// Neither shown nor contradicted.
    NotPublished,
}

/// Verify the whole history in `directory`, the root of the archive copy.
/// `starts` names the checkpoint each shard's first entry must extend; a shard
/// without one is accepted from its first entry on.
pub fn read_history(
    directory: &Path,
    pq_public_key: &str,
    starts: &[Position],
) -> Result<Vec<Entry>, String> {
    let mut heads = BTreeMap::new();
    for start in starts {
        let pin = AnchorPin {
            size: start.size,
            root: start.root,
        };
        if heads.insert(start.shard.clone(), pin).is_some() {
            return Err(format!("two start positions for shard {}", start.shard));
        }
    }
    let directory = directory.join("checkpoints");
    let with_gap = list(&directory)?;
    let mut entries = Vec::new();
    for (sequence, has_gap) in (1..).zip(with_gap) {
        let entry = read_entry(&directory, sequence, has_gap, pq_public_key, &mut heads)
            .map_err(|reason| format!("entry {sequence}: {reason}"))?;
        entries.push(entry);
    }
    Ok(entries)
}

pub fn find<'a>(entries: &'a [Entry], wanted: &Position) -> Lookup<'a> {
    let at_size = entries
        .iter()
        .find(|entry| entry.position.shard == wanted.shard && entry.position.size == wanted.size);
    match at_size {
        Some(entry) if entry.position.root == wanted.root => Lookup::Published(entry),
        Some(entry) => Lookup::Conflict(entry),
        None => Lookup::NotPublished,
    }
}

fn name(sequence: u64, suffix: &str) -> String {
    format!("{sequence:020}.{suffix}")
}

/// Check that the directory holds entries 1, 2, … and nothing else. Returns, for
/// each, whether it has a consistency proof.
fn list(directory: &Path) -> Result<Vec<bool>, String> {
    let unreadable = |e: std::io::Error| format!("{}: {e}", directory.display());
    let mut names = BTreeSet::new();
    for item in fs::read_dir(directory).map_err(unreadable)? {
        let file = item.map_err(unreadable)?.file_name();
        names.insert(file.into_string().map_err(|_| "a file name is not UTF-8")?);
    }
    let mut with_gap = Vec::new();
    let mut sequence = 1;
    while names.remove(&name(sequence, "json")) {
        if !names.remove(&name(sequence, "ots")) {
            return Err(format!("entry {sequence} has no receipt"));
        }
        with_gap.push(names.remove(&name(sequence, "consistency.json")));
        sequence += 1;
    }
    if let Some(stray) = names.first() {
        return Err(format!(
            "{stray:?} does not belong: entries run from 1 to {} without a gap",
            sequence - 1
        ));
    }
    if with_gap.is_empty() {
        return Err("the history has no entries".into());
    }
    Ok(with_gap)
}

fn read(directory: &Path, sequence: u64, suffix: &str, cap: usize) -> Result<Vec<u8>, String> {
    let path = directory.join(name(sequence, suffix));
    let failed = |e: std::io::Error| format!("{suffix}: {e}");
    if !fs::symlink_metadata(&path).map_err(failed)?.is_file() {
        return Err(format!("{suffix}: not a regular file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|file| file.take(cap as u64 + 1).read_to_end(&mut bytes))
        .map_err(failed)?;
    if bytes.len() > cap {
        return Err(format!("{suffix}: more than {cap} bytes"));
    }
    Ok(bytes)
}

fn text(bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| "not UTF-8".into())
}

fn read_entry(
    directory: &Path,
    sequence: u64,
    has_gap: bool,
    pq_public_key: &str,
    heads: &mut BTreeMap<String, AnchorPin>,
) -> Result<Entry, String> {
    let json = text(read(directory, sequence, "json", MAX_ENTRY_BYTES)?)?;
    let signed = monitor_checkpoint::authenticate(&json, pq_public_key)?;
    let checkpoint = signed.checkpoint;
    if let Some(head) = heads.get(&checkpoint.shard_id) {
        if checkpoint.size <= head.size {
            return Err("it does not advance its shard".into());
        }
        let adjacent = checkpoint.size == head.size + 1;
        if adjacent && checkpoint.prior_root != head.root {
            return Err("it does not extend the checkpoint before it".into());
        }
        if adjacent == has_gap {
            return Err(
                "a consistency proof must be there exactly when records were skipped".into(),
            );
        }
        if has_gap {
            let proof = read(
                directory,
                sequence,
                "consistency.json",
                MAX_CONSISTENCY_BYTES,
            )?;
            monitor_checkpoint::verify_gap(&checkpoint, head, &text(proof)?)?;
        }
    }
    let receipt = read(directory, sequence, "ots", bitcoin_time::MAX_RECEIPT_BYTES)?;
    let bitcoin = bitcoin_time::parse_receipt(&receipt, &signed.anchor_hash)?;
    let (size, root) = (checkpoint.size, checkpoint.snapshot_root);
    heads.insert(checkpoint.shard_id.clone(), AnchorPin { size, root });
    Ok(Entry {
        sequence,
        position: Position {
            shard: checkpoint.shard_id,
            size,
            root,
        },
        signed_at_unix: checkpoint.signed_at_unix,
        anchor_hash: signed.anchor_hash,
        bitcoin,
    })
}
