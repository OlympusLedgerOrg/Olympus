// SPDX-License-Identifier: Apache-2.0

//! Bounded OpenTimestamps `Timestamp` tree parser and merger.
//!
//! Calendar `/timestamp/<commitment>` responses are serialized Timestamp
//! subtrees rooted at `<commitment>`. They are not complete receipts rooted at
//! the originally submitted digest. A correct upgrade parses that subtree with
//! the pending commitment as its initial message, requires a Bitcoin
//! attestation, then merges the subtree into the matching pending node.

use sha2::{Digest, Sha256};

use super::ots_format::{OtsParseError, MAX_RECEIPT_BYTES};

/// Operations allowed on one path, the same limit as the OpenTimestamps
/// reference client. A real path goes through a calendar's tree, a Bitcoin
/// transaction and its block's Merkle tree, which takes 70 to 90 of them.
const MAX_DEPTH: usize = 256;
const MAX_MESSAGE_BYTES: usize = 4096;
/// Total size of the messages one receipt may expand to. Every step keeps its
/// own copy of the message, so a 64 KiB receipt could otherwise expand to more
/// than 100 MiB. Real receipts use a few kilobytes.
const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
const PENDING_TAG: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];
const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BitcoinAttestation {
    pub block_height: u64,
    pub merkle_root: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Timestamp {
    msg: Vec<u8>,
    items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Attestation {
        tag: [u8; 8],
        payload: Vec<u8>,
    },
    Operation {
        op: Operation,
        child: Box<Timestamp>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Operation {
    Sha256,
    Append(Vec<u8>),
    Prepend(Vec<u8>),
}

pub(super) fn extract_pending_commitment(
    receipt: &[u8],
    initial_msg: &[u8],
    calendar_url: &str,
) -> Result<Vec<u8>, OtsParseError> {
    let tree = parse_tree(receipt, initial_msg)?;
    let target = calendar_url.trim_end_matches('/').as_bytes();
    find_pending(&tree, target)?
        .cloned()
        .ok_or_else(|| OtsParseError::UrlNotFound {
            url: calendar_url.to_owned(),
        })
}

/// Public calendar operators whose servers a pending receipt may name, as in
/// the OpenTimestamps reference client's default whitelist.
const PUBLIC_CALENDAR_SUFFIXES: [&str; 3] = [
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
    ".calendar.catallaxy.com",
];

/// The calendar to ask for the upgrade of a receipt submitted to
/// `submitted_url`.
///
/// That is `submitted_url` when the receipt names it. A pool address such as
/// `https://a.pool.opentimestamps.org` instead hands the digest to a calendar
/// with its own address, which is the one the receipt names. The receipt is
/// remote input, so that address is used only if it belongs to a public
/// calendar operator; anything else could aim this node's requests elsewhere.
pub(super) fn upgrade_calendar(
    receipt: &[u8],
    initial_msg: &[u8],
    submitted_url: &str,
) -> Result<String, OtsParseError> {
    let tree = parse_tree(receipt, initial_msg)?;
    let submitted = submitted_url.trim_end_matches('/');
    if find_pending(&tree, submitted.as_bytes())?.is_some() {
        return Ok(submitted.to_owned());
    }
    find_public_calendar(&tree)?.ok_or_else(|| OtsParseError::UrlNotFound {
        url: submitted_url.to_owned(),
    })
}

fn find_public_calendar(node: &Timestamp) -> Result<Option<String>, OtsParseError> {
    for item in &node.items {
        let found = match item {
            Item::Attestation { tag, payload } if *tag == PENDING_TAG => {
                std::str::from_utf8(pending_url(payload)?)
                    .ok()
                    .filter(|url| is_public_calendar(url))
                    .map(str::to_owned)
            }
            Item::Attestation { .. } => None,
            Item::Operation { child, .. } => find_public_calendar(child)?,
        };
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// Exactly `https://<host>` under a listed operator: the character set leaves
/// no room for a port, user info, path, query or fragment.
fn is_public_calendar(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|host| {
        host.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            && PUBLIC_CALENDAR_SUFFIXES.iter().any(|suffix| {
                host.strip_suffix(suffix)
                    .is_some_and(|name| !name.is_empty())
            })
    })
}

pub(super) fn require_bitcoin_after(
    receipt: &[u8],
    initial_msg: &[u8],
    required_ancestor: &[u8],
) -> Result<BitcoinAttestation, OtsParseError> {
    let tree = parse_tree(receipt, initial_msg)?;
    find_bitcoin(&tree, required_ancestor, false)?.ok_or(OtsParseError::MissingBitcoinAttestation)
}

/// Every Bitcoin attestation in a receipt, at least one, in receipt order.
/// Like the offline verifier, refuses the receipt if any of them is malformed.
pub(super) fn bitcoin_attestations(
    receipt: &[u8],
    initial_msg: &[u8],
) -> Result<Vec<BitcoinAttestation>, OtsParseError> {
    let tree = parse_tree(receipt, initial_msg)?;
    let mut found = Vec::new();
    collect_bitcoin(&tree, &mut found)?;
    if found.is_empty() {
        return Err(OtsParseError::MissingBitcoinAttestation);
    }
    Ok(found)
}

fn collect_bitcoin(
    node: &Timestamp,
    found: &mut Vec<BitcoinAttestation>,
) -> Result<(), OtsParseError> {
    for item in &node.items {
        match item {
            Item::Attestation { tag, payload } if *tag == BITCOIN_TAG => {
                found.push(bitcoin_attestation(&node.msg, payload)?);
            }
            Item::Attestation { .. } => {}
            Item::Operation { child, .. } => collect_bitcoin(child, found)?,
        }
    }
    Ok(())
}

fn bitcoin_attestation(msg: &[u8], payload: &[u8]) -> Result<BitcoinAttestation, OtsParseError> {
    let merkle_root = msg.try_into().map_err(|_| OtsParseError::Malformed {
        detail: format!(
            "Bitcoin attestation message is {} bytes, expected 32",
            msg.len()
        ),
    })?;
    Ok(BitcoinAttestation {
        block_height: parse_bitcoin_height(payload)?,
        merkle_root,
    })
}

/// Merge a calendar response into the original pending receipt and serialize a
/// complete Timestamp body rooted at `original_hash`.
pub(super) fn merge_calendar_upgrade(
    pending_receipt: &[u8],
    original_hash: &[u8],
    calendar_url: &str,
    calendar_response: &[u8],
) -> Result<(Vec<u8>, BitcoinAttestation), OtsParseError> {
    let mut pending = parse_tree(pending_receipt, original_hash)?;
    let target_url = calendar_url.trim_end_matches('/').as_bytes();
    let commitment = find_pending(&pending, target_url)?
        .cloned()
        .ok_or_else(|| OtsParseError::UrlNotFound {
            url: calendar_url.to_owned(),
        })?;

    // The wire response omits its root message. Supplying the commitment here
    // is the protocol binding performed by the reference client's
    // `Timestamp.deserialize(..., commitment)` before `sub_stamp.merge(...)`.
    let upgrade = parse_tree(calendar_response, &commitment)?;
    let bitcoin = find_bitcoin(&upgrade, &commitment, true)?
        .ok_or(OtsParseError::MissingBitcoinAttestation)?;

    let mut upgrade_items = Some(upgrade.items);
    if !merge_at_pending(&mut pending, target_url, &commitment, &mut upgrade_items)? {
        return Err(OtsParseError::Malformed {
            detail: "matching pending node disappeared during merge".to_owned(),
        });
    }

    let mut merged = Vec::new();
    serialize_timestamp(&pending, &mut merged)?;
    if merged.len() > MAX_RECEIPT_BYTES {
        return Err(OtsParseError::AttestationTooLong { len: merged.len() });
    }

    // Defense in depth: round-trip the exact bytes that will be persisted and
    // prove the Bitcoin branch is still reachable from the original digest.
    let reparsed = parse_tree(&merged, original_hash)?;
    let reparsed_bitcoin = find_bitcoin(&reparsed, &commitment, false)?
        .ok_or(OtsParseError::MissingBitcoinAttestation)?;
    if reparsed_bitcoin != bitcoin {
        return Err(OtsParseError::Malformed {
            detail: "Bitcoin attestation changed during receipt merge".to_owned(),
        });
    }
    Ok((merged, bitcoin))
}

fn parse_tree(bytes: &[u8], initial_msg: &[u8]) -> Result<Timestamp, OtsParseError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(OtsParseError::AttestationTooLong { len: bytes.len() });
    }
    if initial_msg.len() > MAX_MESSAGE_BYTES {
        return Err(OtsParseError::MessageTooLong {
            len: initial_msg.len(),
        });
    }
    let mut cursor = Cursor::new(bytes);
    let mut budget = MAX_EXPANDED_BYTES;
    let tree = parse_timestamp(&mut cursor, initial_msg.to_vec(), 0, &mut budget)?;
    if !cursor.is_eof() {
        return Err(OtsParseError::Malformed {
            detail: format!("trailing data at offset {}", cursor.pos),
        });
    }
    Ok(tree)
}

fn parse_timestamp(
    cursor: &mut Cursor<'_>,
    msg: Vec<u8>,
    depth: usize,
    budget: &mut usize,
) -> Result<Timestamp, OtsParseError> {
    if depth > MAX_DEPTH {
        return Err(OtsParseError::DepthExceeded {
            max: MAX_DEPTH,
            offset: cursor.pos,
        });
    }
    let mut items = Vec::new();
    let mut tag = cursor.read_u8()?;
    while tag == 0xff {
        let item_tag = cursor.read_u8()?;
        items.push(parse_item(cursor, &msg, item_tag, depth, budget)?);
        tag = cursor.read_u8()?;
    }
    items.push(parse_item(cursor, &msg, tag, depth, budget)?);
    Ok(Timestamp { msg, items })
}

fn parse_item(
    cursor: &mut Cursor<'_>,
    msg: &[u8],
    tag: u8,
    depth: usize,
    budget: &mut usize,
) -> Result<Item, OtsParseError> {
    if tag == 0x00 {
        let tag: [u8; 8] =
            cursor
                .read_bytes(8)?
                .try_into()
                .map_err(|_| OtsParseError::Malformed {
                    detail: "attestation tag is not 8 bytes".to_owned(),
                })?;
        let payload_len = cursor.read_varint()?;
        if payload_len > MAX_RECEIPT_BYTES {
            return Err(OtsParseError::AttestationTooLong { len: payload_len });
        }
        let payload = cursor.read_bytes(payload_len)?.to_vec();
        return Ok(Item::Attestation { tag, payload });
    }

    let op = match tag {
        0x08 => Operation::Sha256,
        0xf0 | 0xf1 => {
            let arg_len = cursor.read_varint()?;
            if arg_len > MAX_MESSAGE_BYTES {
                return Err(OtsParseError::MessageTooLong { len: arg_len });
            }
            let arg = cursor.read_bytes(arg_len)?.to_vec();
            if tag == 0xf0 {
                Operation::Append(arg)
            } else {
                Operation::Prepend(arg)
            }
        }
        _ => {
            return Err(OtsParseError::UnknownOpTag {
                tag,
                offset: cursor.pos.saturating_sub(1),
            });
        }
    };
    let child_msg = apply_operation(&op, msg)?;
    *budget = budget
        .checked_sub(child_msg.len())
        .ok_or_else(|| OtsParseError::Malformed {
            detail: format!("receipt expands to more than {MAX_EXPANDED_BYTES} bytes"),
        })?;
    let child = parse_timestamp(cursor, child_msg, depth + 1, budget)?;
    Ok(Item::Operation {
        op,
        child: Box::new(child),
    })
}

fn apply_operation(op: &Operation, msg: &[u8]) -> Result<Vec<u8>, OtsParseError> {
    let result = match op {
        Operation::Sha256 => Sha256::digest(msg).to_vec(),
        Operation::Append(arg) => {
            let len = msg
                .len()
                .checked_add(arg.len())
                .ok_or(OtsParseError::MessageTooLong { len: usize::MAX })?;
            if len > MAX_MESSAGE_BYTES {
                return Err(OtsParseError::MessageTooLong { len });
            }
            let mut combined = Vec::with_capacity(len);
            combined.extend_from_slice(msg);
            combined.extend_from_slice(arg);
            combined
        }
        Operation::Prepend(arg) => {
            let len = msg
                .len()
                .checked_add(arg.len())
                .ok_or(OtsParseError::MessageTooLong { len: usize::MAX })?;
            if len > MAX_MESSAGE_BYTES {
                return Err(OtsParseError::MessageTooLong { len });
            }
            let mut combined = Vec::with_capacity(len);
            combined.extend_from_slice(arg);
            combined.extend_from_slice(msg);
            combined
        }
    };
    Ok(result)
}

fn pending_url(payload: &[u8]) -> Result<&[u8], OtsParseError> {
    let mut cursor = Cursor::new(payload);
    let len = cursor.read_varint()?;
    let url = cursor.read_bytes(len)?;
    if !cursor.is_eof() {
        return Err(OtsParseError::Malformed {
            detail: "pending-attestation URI payload has trailing bytes".to_owned(),
        });
    }
    Ok(trim_slashes(url))
}

fn find_pending<'a>(
    node: &'a Timestamp,
    target_url: &[u8],
) -> Result<Option<&'a Vec<u8>>, OtsParseError> {
    for item in &node.items {
        if let Item::Attestation { tag, payload } = item {
            if *tag == PENDING_TAG && pending_url(payload)? == target_url {
                return Ok(Some(&node.msg));
            }
        }
    }
    for item in &node.items {
        if let Item::Operation { child, .. } = item {
            if let Some(found) = find_pending(child, target_url)? {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn parse_bitcoin_height(payload: &[u8]) -> Result<u64, OtsParseError> {
    let mut cursor = Cursor::new(payload);
    let height = cursor
        .read_varint()
        .map_err(|_| OtsParseError::InvalidBitcoinAttestation { len: payload.len() })?;
    if !cursor.is_eof() {
        return Err(OtsParseError::InvalidBitcoinAttestation { len: payload.len() });
    }
    Ok(height as u64)
}

fn find_bitcoin(
    node: &Timestamp,
    required_ancestor: &[u8],
    ancestor_reached: bool,
) -> Result<Option<BitcoinAttestation>, OtsParseError> {
    let reached = ancestor_reached || node.msg == required_ancestor;
    for item in &node.items {
        if let Item::Attestation { tag, payload } = item {
            if *tag == BITCOIN_TAG && reached {
                return bitcoin_attestation(&node.msg, payload).map(Some);
            }
        }
    }
    for item in &node.items {
        if let Item::Operation { child, .. } = item {
            if let Some(found) = find_bitcoin(child, required_ancestor, reached)? {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn merge_at_pending(
    node: &mut Timestamp,
    target_url: &[u8],
    commitment: &[u8],
    upgrade_items: &mut Option<Vec<Item>>,
) -> Result<bool, OtsParseError> {
    let mut has_matching_pending = false;
    if node.msg == commitment {
        for item in &node.items {
            if let Item::Attestation { tag, payload } = item {
                if *tag == PENDING_TAG && pending_url(payload)? == target_url {
                    has_matching_pending = true;
                    break;
                }
            }
        }
    }
    if has_matching_pending {
        let items = upgrade_items
            .take()
            .ok_or_else(|| OtsParseError::Malformed {
                detail: "calendar upgrade matched more than one pending node".to_owned(),
            })?;
        merge_items(node, items)?;
        return Ok(true);
    }
    for item in &mut node.items {
        if let Item::Operation { child, .. } = item {
            if merge_at_pending(child, target_url, commitment, upgrade_items)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Merge a Timestamp subtree without duplicating an operation branch. OTS
/// upgrades may repeat the pending receipt's operations while adding an
/// attestation deeper in the same branch, so matching operations must be
/// merged recursively rather than appended as parallel copies.
fn merge_items(node: &mut Timestamp, incoming: Vec<Item>) -> Result<(), OtsParseError> {
    for item in incoming {
        match item {
            Item::Operation { op, child } => {
                if let Some(Item::Operation {
                    child: existing, ..
                }) = node.items.iter_mut().find(|candidate| {
                    matches!(candidate, Item::Operation { op: existing_op, .. } if *existing_op == op)
                }) {
                    if existing.msg != child.msg {
                        return Err(OtsParseError::Malformed {
                            detail: "matching OTS operation produced a different child message"
                                .to_owned(),
                        });
                    }
                    merge_items(existing, child.items)?;
                } else {
                    node.items.push(Item::Operation { op, child });
                }
            }
            attestation @ Item::Attestation { .. } => {
                if !node.items.contains(&attestation) {
                    node.items.push(attestation);
                }
            }
        }
    }
    Ok(())
}

fn serialize_timestamp(node: &Timestamp, output: &mut Vec<u8>) -> Result<(), OtsParseError> {
    if node.items.is_empty() {
        return Err(OtsParseError::Malformed {
            detail: "cannot serialize an empty Timestamp node".to_owned(),
        });
    }
    for (index, item) in node.items.iter().enumerate() {
        if index + 1 < node.items.len() {
            output.push(0xff);
        }
        serialize_item(item, output)?;
    }
    Ok(())
}

fn serialize_item(item: &Item, output: &mut Vec<u8>) -> Result<(), OtsParseError> {
    match item {
        Item::Attestation { tag, payload } => {
            output.push(0x00);
            output.extend_from_slice(tag);
            write_varint(output, payload.len());
            output.extend_from_slice(payload);
        }
        Item::Operation { op, child } => {
            match op {
                Operation::Sha256 => output.push(0x08),
                Operation::Append(arg) => {
                    output.push(0xf0);
                    write_varint(output, arg.len());
                    output.extend_from_slice(arg);
                }
                Operation::Prepend(arg) => {
                    output.push(0xf1);
                    write_varint(output, arg.len());
                    output.extend_from_slice(arg);
                }
            }
            serialize_timestamp(child, output)?;
        }
    }
    Ok(())
}

fn trim_slashes(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b'/')
        .map_or(0, |index| index + 1);
    &bytes[..end]
}

fn write_varint(output: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_u8(&mut self) -> Result<u8, OtsParseError> {
        let byte = *self.bytes.get(self.pos).ok_or(OtsParseError::Truncated {
            offset: self.pos,
            expected: 1,
        })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], OtsParseError> {
        let end = self.pos.checked_add(len).ok_or(OtsParseError::Truncated {
            offset: self.pos,
            expected: len,
        })?;
        let bytes = self
            .bytes
            .get(self.pos..end)
            .ok_or(OtsParseError::Truncated {
                offset: self.pos,
                expected: len,
            })?;
        self.pos = end;
        Ok(bytes)
    }

    fn read_varint(&mut self) -> Result<usize, OtsParseError> {
        let start = self.pos;
        let mut value = 0u64;
        for shift in (0..=63).step_by(7) {
            let byte = u64::from(self.read_u8()?);
            if shift == 63 && byte > 1 {
                return Err(OtsParseError::VarintTooLong { offset: start });
            }
            value |= (byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return usize::try_from(value)
                    .map_err(|_| OtsParseError::VarintTooLong { offset: start });
            }
        }
        Err(OtsParseError::VarintTooLong { offset: start })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(url: &str, suffix: &[u8]) -> Vec<u8> {
        let mut out = vec![0xf0];
        write_varint(&mut out, suffix.len());
        out.extend_from_slice(suffix);
        out.push(0x00);
        out.extend_from_slice(&PENDING_TAG);
        let mut payload = Vec::new();
        write_varint(&mut payload, url.len());
        payload.extend_from_slice(url.as_bytes());
        write_varint(&mut out, payload.len());
        out.extend_from_slice(&payload);
        out
    }

    fn bitcoin_upgrade(height: usize) -> Vec<u8> {
        let mut out = vec![0x08, 0x00];
        out.extend_from_slice(&BITCOIN_TAG);
        let mut payload = Vec::new();
        write_varint(&mut payload, height);
        write_varint(&mut out, payload.len());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn a_small_receipt_cannot_expand_without_bound() {
        // One long message, then chains of empty appends: two bytes a step,
        // and each step copies the whole message.
        let mut receipt = vec![0xf0];
        write_varint(&mut receipt, MAX_MESSAGE_BYTES - 32);
        receipt.resize(receipt.len() + MAX_MESSAGE_BYTES - 32, 0x42);
        let chain = |out: &mut Vec<u8>| {
            for _ in 0..MAX_DEPTH - 1 {
                out.extend_from_slice(&[0xf0, 0x00]);
            }
            out.push(0x00);
            out.extend_from_slice(&BITCOIN_TAG);
            out.extend_from_slice(&[0x01, 0x01]);
        };
        let one = {
            let mut out = receipt.clone();
            chain(&mut out);
            out
        };
        assert!(parse_tree(&one, &[0; 32]).is_ok(), "control: one chain");
        for _ in 0..8 {
            receipt.push(0xff);
            chain(&mut receipt);
        }
        chain(&mut receipt);
        assert!(receipt.len() <= MAX_RECEIPT_BYTES);
        let refused = parse_tree(&receipt, &[0; 32]).map(|_| ()).unwrap_err();
        assert!(refused.to_string().contains("expands to more"), "{refused}");
    }

    #[test]
    fn merges_commitment_rooted_upgrade_and_round_trips() {
        let initial = [0x42; 32];
        let url = "https://calendar.test";
        let pending = pending(url, b"unhashed-suffix");
        let commitment = extract_pending_commitment(&pending, &initial, url).unwrap();
        assert_eq!(
            commitment.len(),
            47,
            "pending commitments need not be 32 bytes"
        );

        let upgrade = bitcoin_upgrade(840_000);
        let (merged, bitcoin) = merge_calendar_upgrade(&pending, &initial, url, &upgrade).unwrap();
        assert_eq!(bitcoin.block_height, 840_000);
        let reparsed = require_bitcoin_after(&merged, &initial, &commitment).unwrap();
        assert_eq!(reparsed, bitcoin);
    }

    #[test]
    fn pending_only_calendar_response_is_not_an_upgrade() {
        let initial = [0x42; 32];
        let url = "https://calendar.test";
        let pending = pending(url, b"suffix");
        assert!(matches!(
            merge_calendar_upgrade(&pending, &initial, url, &pending),
            Err(OtsParseError::MissingBitcoinAttestation) | Err(OtsParseError::UrlNotFound { .. })
        ));
    }

    /// Receipts of the first two checkpoints in the public
    /// `OlympusLedgerOrg/olympus-checkpoints` archive, exactly as published:
    /// (detached proof, calendar whose upgrade it holds, height, Merkle root).
    const ARCHIVED: [(&str, &str, u64, &str); 2] = [
        (
            include_str!("test_fixtures/ots_archived_checkpoint_1.hex"),
            "https://btc.calendar.catallaxy.com",
            980_847,
            "1be6bb274dfaa7f6e5f64370cd976889cb4d4b40407431a663bce504346440f9",
        ),
        (
            include_str!("test_fixtures/ots_archived_checkpoint_2.hex"),
            "https://alice.btc.calendar.opentimestamps.org",
            980_866,
            "d6a1da8440840068b03f248e4755b86983ccda581957d7c32a04f6583c160764",
        ),
    ];

    /// Splits a detached proof into the digest it stamps and the bare
    /// Timestamp tree, which is the form the node stores.
    fn archived(hex_text: &str) -> ([u8; 32], Vec<u8>) {
        let compact: String = hex_text.split_ascii_whitespace().collect();
        let bytes = hex::decode(compact).unwrap();
        // 31 magic bytes, version 1, the SHA-256 tag, then the digest.
        assert_eq!(bytes[31..33], [0x01, 0x08]);
        (bytes[33..65].try_into().unwrap(), bytes[65..].to_vec())
    }

    /// Undoes an upgrade: takes everything but attestations off the node that is
    /// pending at `url`, which is what the calendar's response had added.
    fn take_upgrade(node: &mut Timestamp, url: &[u8]) -> Option<Timestamp> {
        let pending_here = node.items.iter().any(|item| {
            matches!(item, Item::Attestation { tag, payload }
                if *tag == PENDING_TAG && pending_url(payload).unwrap() == url)
        });
        if pending_here {
            let (attestations, items) = std::mem::take(&mut node.items)
                .into_iter()
                .partition(|item| matches!(item, Item::Attestation { .. }));
            node.items = attestations;
            let msg = node.msg.clone();
            return Some(Timestamp { msg, items });
        }
        node.items.iter_mut().find_map(|item| match item {
            Item::Operation { child, .. } => take_upgrade(child, url),
            Item::Attestation { .. } => None,
        })
    }

    /// Pool addresses hand a digest to a calendar with another address. These
    /// are the pairs three live receipts showed on 2026-12-24; matching only
    /// the submitted address left every one of them pending forever.
    #[test]
    fn a_pool_receipt_upgrades_at_the_calendar_it_names() {
        for (pool, calendar) in [
            (
                "https://a.pool.opentimestamps.org",
                "https://alice.btc.calendar.opentimestamps.org",
            ),
            (
                "https://b.pool.opentimestamps.org",
                "https://bob.btc.calendar.opentimestamps.org",
            ),
            (
                "https://a.pool.eternitywall.com",
                "https://finney.calendar.eternitywall.com",
            ),
        ] {
            let receipt = pending(calendar, b"nonce");
            let named = upgrade_calendar(&receipt, &[7; 32], pool).unwrap();
            assert_eq!(named, calendar);
            let (_, bitcoin) =
                merge_calendar_upgrade(&receipt, &[7; 32], &named, &bitcoin_upgrade(850_000))
                    .unwrap();
            assert_eq!(bitcoin.block_height, 850_000);
        }
    }

    #[test]
    fn a_receipt_naming_the_submitted_calendar_keeps_it() {
        // An operator's own calendar needs no listing.
        let own = "http://127.0.0.1:14788";
        let receipt = pending(own, b"nonce");
        assert_eq!(
            upgrade_calendar(&receipt, &[7; 32], &format!("{own}/")).unwrap(),
            own
        );
    }

    #[test]
    fn a_receipt_cannot_redirect_the_upgrade_to_an_unlisted_address() {
        for url in [
            "https://evil.example",
            "http://alice.btc.calendar.opentimestamps.org",
            "http://127.0.0.1:5432",
            "https://evil.example/.calendar.opentimestamps.org",
            "https://evil.example#.calendar.opentimestamps.org",
            "https://evil.example?.calendar.opentimestamps.org",
            "https://alice.calendar.opentimestamps.org@evil.example",
            "https://user@alice.calendar.opentimestamps.org",
            "https://alice.calendar.opentimestamps.org:8443",
            "https://alice.calendar.opentimestamps.org.evil.example",
            "https://evilcalendar.opentimestamps.org",
            "https://.calendar.opentimestamps.org",
        ] {
            let receipt = pending(url, b"nonce");
            assert!(
                matches!(
                    upgrade_calendar(&receipt, &[7; 32], "https://a.pool.opentimestamps.org"),
                    Err(OtsParseError::UrlNotFound { .. })
                ),
                "{url} must be refused"
            );
        }
    }

    #[test]
    fn every_bitcoin_attestation_is_read() {
        // Two branches from the digest, each ending in its own attestation.
        let mut receipt = vec![0xff];
        receipt.extend_from_slice(&bitcoin_upgrade(850_001));
        receipt.extend_from_slice(&[0xf0, 1, b'x']);
        receipt.extend_from_slice(&bitcoin_upgrade(850_000));
        let digest = [7u8; 32];
        let root = |msg: &[u8]| -> [u8; 32] { Sha256::digest(msg).into() };
        let found = bitcoin_attestations(&receipt, &digest).unwrap();
        assert_eq!(
            found,
            [
                BitcoinAttestation {
                    block_height: 850_001,
                    merkle_root: root(&digest),
                },
                BitcoinAttestation {
                    block_height: 850_000,
                    merkle_root: root(&[&digest[..], b"x"].concat()),
                },
            ]
        );
        assert!(matches!(
            bitcoin_attestations(&pending("https://x.test", b"n"), &digest),
            Err(OtsParseError::MissingBitcoinAttestation)
        ));
    }

    #[test]
    fn real_bitcoin_receipts_parse_and_upgrade() {
        for (hex_text, url, height, merkle_root) in ARCHIVED {
            let (digest, receipt) = archived(hex_text);
            let expected = BitcoinAttestation {
                block_height: height,
                merkle_root: hex::decode(merkle_root).unwrap().try_into().unwrap(),
            };
            let found = require_bitcoin_after(&receipt, &digest, &digest).unwrap();
            assert_eq!(found, expected);

            // The same receipt as the upgrade cron meets it: a pending receipt
            // and, later, the calendar's answer.
            let mut tree = parse_tree(&receipt, &digest).unwrap();
            let upgrade = take_upgrade(&mut tree, url.as_bytes()).unwrap();
            let (mut pending, mut response) = (Vec::new(), Vec::new());
            serialize_timestamp(&tree, &mut pending).unwrap();
            serialize_timestamp(&upgrade, &mut response).unwrap();
            let (_, merged) = merge_calendar_upgrade(&pending, &digest, url, &response).unwrap();
            assert_eq!(merged, expected);
        }
    }

    #[test]
    fn a_receipt_past_the_depth_limit_is_refused() {
        let chain = |steps: usize| {
            let mut out = [0xf0, 0x00].repeat(steps);
            out.push(0x00);
            out.extend_from_slice(&BITCOIN_TAG);
            out.extend_from_slice(&[0x01, 0x01]);
            out
        };
        assert!(parse_tree(&chain(MAX_DEPTH), &[0; 32]).is_ok());
        assert!(matches!(
            parse_tree(&chain(MAX_DEPTH + 1), &[0; 32]),
            Err(OtsParseError::DepthExceeded { max: MAX_DEPTH, .. })
        ));
    }
}
