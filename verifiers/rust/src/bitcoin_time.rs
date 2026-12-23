// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! An outside upper bound on when a digest existed: an OpenTimestamps receipt
//! checked against Bitcoin block headers the caller trusts.
//!
//! The headers file is the one a node reads through
//! `OLYMPUS_ANCHOR_OTS_BITCOIN_HEADERS`. Each header must hash to the block hash
//! beside it and meet the target it states, which catches a damaged file. It
//! does **not** show that a header is on Bitcoin's main chain: the target is the
//! header's own claim, and an easy one costs nothing to meet. That trust comes
//! from where the caller got the file, never from this check.

use std::collections::BTreeMap;

use num_bigint::BigUint;
use risc0_zkvm::sha::rust_crypto::{Digest as _, Sha256};

/// Largest receipt the archive accepts (`check_archive.py` in `olympus-checkpoints`).
pub const MAX_RECEIPT_BYTES: usize = 1024 * 1024;
/// Largest headers file, as in the node.
pub const MAX_HEADERS_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 50_000;

const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
/// Format version 1, then the tag saying the stamped digest is a SHA-256-sized
/// file hash. Olympus stamps its 32-byte anchor hash directly.
const HEADER_TAIL: &[u8] = &[0x01, 0x08];
const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
/// The reference client's limits on one path and one message.
const MAX_DEPTH: usize = 256;
const MAX_MESSAGE_BYTES: usize = 4096;
/// All messages of one receipt together. Each step copies its message, so a
/// small receipt could otherwise expand without bound.
const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// A claim that `merkle_root` is that of the Bitcoin block at `height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinClaim {
    pub height: u64,
    pub merkle_root: [u8; 32],
}

/// Read a detached receipt (`.ots`) that must stamp `digest`. Returns its
/// Bitcoin claims, of which there is at least one: a receipt that is still
/// pending at a calendar proves nothing.
pub fn parse_receipt(bytes: &[u8], digest: &[u8; 32]) -> Result<Vec<BitcoinClaim>, String> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err("the receipt is too large".into());
    }
    let rest = bytes
        .strip_prefix(MAGIC)
        .and_then(|rest| rest.strip_prefix(HEADER_TAIL))
        .ok_or("not a detached OpenTimestamps receipt of a 32-byte digest")?;
    let tree = rest
        .strip_prefix(digest)
        .ok_or("the receipt stamps another digest than this checkpoint's anchor hash")?;
    let mut walk = Walk {
        rest: tree,
        budget: MAX_EXPANDED_BYTES,
        claims: Vec::new(),
    };
    walk.timestamp(digest, 0)?;
    if !walk.rest.is_empty() {
        return Err("the receipt has bytes after its end".into());
    }
    if walk.claims.is_empty() {
        return Err("the receipt holds no Bitcoin attestation".into());
    }
    Ok(walk.claims)
}

struct Walk<'a> {
    rest: &'a [u8],
    budget: usize,
    claims: Vec<BitcoinClaim>,
}

impl<'a> Walk<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let (taken, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or("the receipt is cut short")?;
        self.rest = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0;
        for shift in (0..63).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("the receipt has an oversized number".into())
    }

    fn varbytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.varint()?).map_err(|_| "the receipt is cut short")?;
        self.take(len)
    }

    /// One node: any number of `0xff`-marked items, then a last one.
    fn timestamp(&mut self, message: &[u8], depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("the receipt nests too deeply".into());
        }
        loop {
            let tag = self.byte()?;
            let more = tag == 0xff;
            let tag = if more { self.byte()? } else { tag };
            self.item(tag, message, depth)?;
            if !more {
                return Ok(());
            }
        }
    }

    fn item(&mut self, tag: u8, message: &[u8], depth: usize) -> Result<(), String> {
        let next = match tag {
            0x00 => return self.attestation(message),
            0x08 => Sha256::digest(message).to_vec(),
            0xf0 => [message, self.varbytes()?].concat(),
            0xf1 => [self.varbytes()?, message].concat(),
            _ => return Err(format!("the receipt has unknown operation 0x{tag:02x}")),
        };
        if next.len() > MAX_MESSAGE_BYTES {
            return Err("the receipt builds an oversized message".into());
        }
        self.budget = self
            .budget
            .checked_sub(next.len())
            .ok_or("the receipt expands to more than its limit")?;
        self.timestamp(&next, depth + 1)
    }

    fn attestation(&mut self, message: &[u8]) -> Result<(), String> {
        let tag = self.take(8)?;
        let payload = self.varbytes()?;
        if tag != BITCOIN_TAG {
            return Ok(()); // Pending at a calendar, or a chain not used here.
        }
        let outer = std::mem::replace(&mut self.rest, payload);
        let height = self.varint()?;
        if !self.rest.is_empty() {
            return Err("a Bitcoin attestation has bytes after its height".into());
        }
        self.rest = outer;
        self.claims.push(BitcoinClaim {
            height,
            merkle_root: message
                .try_into()
                .map_err(|_| "a Bitcoin attestation is not over 32 bytes")?,
        });
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHeaders {
    schema_version: u8,
    network: String,
    headers: Vec<WireHeader>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHeader {
    height: u64,
    header_hex: String,
    block_hash_hex: String,
}

/// A block an attestation matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub height: u64,
    pub hash_hex: String,
    /// Unix time the miner set. It can be off by up to about two hours.
    pub time: u32,
}

/// What the caller's headers say about a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeVerdict {
    /// The digest existed when this block was mined.
    Verified(Block),
    /// No header for any height the receipt names, so nothing was checked.
    NotCovered(Vec<u64>),
    /// A header for a named height is there, and none of them matches.
    Mismatch(u64),
}

/// Bitcoin mainnet headers the caller vouches for, by height.
pub struct TrustedHeaders(BTreeMap<u64, ([u8; 32], Block)>);

impl TrustedHeaders {
    pub fn parse(json: &str) -> Result<Self, String> {
        let wire: WireHeaders =
            serde_json::from_str(json).map_err(|e| format!("Bitcoin headers: {e}"))?;
        if wire.schema_version != 1 || wire.network != "bitcoin-mainnet" {
            return Err("Bitcoin headers: expected schema_version 1 for bitcoin-mainnet".into());
        }
        if wire.headers.is_empty() || wire.headers.len() > MAX_HEADERS {
            return Err(format!("Bitcoin headers: expected 1 to {MAX_HEADERS}"));
        }
        let mut headers = BTreeMap::new();
        for entry in wire.headers {
            let height = entry.height;
            if headers
                .last_key_value()
                .is_some_and(|(last, _)| height <= *last)
            {
                return Err("Bitcoin headers: heights must increase".into());
            }
            let header = check_header(entry)
                .map_err(|reason| format!("Bitcoin header {height}: {reason}"))?;
            headers.insert(height, header);
        }
        Ok(Self(headers))
    }

    pub fn check(&self, claims: &[BitcoinClaim]) -> TimeVerdict {
        let mut mismatch = None;
        for claim in claims {
            match self.0.get(&claim.height) {
                Some((root, block)) if *root == claim.merkle_root => {
                    return TimeVerdict::Verified(block.clone());
                }
                Some(_) => mismatch = Some(claim.height),
                None => {}
            }
        }
        mismatch.map_or_else(
            || TimeVerdict::NotCovered(claims.iter().map(|claim| claim.height).collect()),
            TimeVerdict::Mismatch,
        )
    }
}

fn check_header(entry: WireHeader) -> Result<([u8; 32], Block), String> {
    let header: [u8; 80] =
        lower_hex(&entry.header_hex).ok_or("header_hex must be 160 lowercase hex digits")?;
    let mut hash: [u8; 32] = Sha256::digest(Sha256::digest(header)).into();
    let value = BigUint::from_bytes_le(&hash);
    hash.reverse();
    if hex::encode(hash) != entry.block_hash_hex {
        return Err("it does not hash to block_hash_hex".into());
    }
    let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| header[at + i]));
    if target(word(72)).is_none_or(|target| value > target) {
        return Err("it does not meet a valid mainnet proof-of-work target".into());
    }
    let mut merkle_root = [0; 32];
    merkle_root.copy_from_slice(&header[36..68]);
    Ok((
        merkle_root,
        Block {
            height: entry.height,
            hash_hex: entry.block_hash_hex,
            time: word(68),
        },
    ))
}

/// Decode `nBits`. `None` if it is negative, zero or easier than mainnet allows.
fn target(bits: u32) -> Option<BigUint> {
    let (exponent, mantissa) = (bits >> 24, bits & 0x007f_ffff);
    if bits & 0x0080_0000 != 0 || mantissa == 0 {
        return None;
    }
    let target = if exponent <= 3 {
        BigUint::from(mantissa >> (8 * (3 - exponent)))
    } else {
        BigUint::from(mantissa) << (8 * (exponent - 3))
    };
    (target <= BigUint::from(0xffff_u32) << 208).then_some(target)
}

fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0; N];
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}
