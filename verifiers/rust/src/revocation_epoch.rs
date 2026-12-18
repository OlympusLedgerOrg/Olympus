// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! ADR-0052 revocation-epoch archive entries: independent re-derivation of
//! the epoch statement digest and strict verification of one published
//! entry (`olympus-revocation-epoch-archive-entry/v1`).
//!
//! An archive entry is the externally published form of a signed epoch
//! head plus the signed intermediate epochs (`ancestry`, ascending, each
//! exactly one epoch after the previous) between a reader's pinned anchor
//! and that head, so a reader whose pin trails the head by more than one
//! epoch can still chain to it and refuse a fork. The OpenTimestamps proof
//! in the archive timestamps the recomputed head `epochDigest` this module
//! returns; freshness itself is the caller's pin, never the entry's claim.
//!
//! Trust input is never taken from the artifact: every ancestry and head
//! signature verifies against the caller's pinned key, and each epoch's
//! `keyId` must name that key. One pinned key covers the whole entry, so
//! an ancestry signed under a rotated-out authority key refuses here; the
//! reader re-pins at the rotation head first (ADR-0052 signer withdrawal).

use crate::slh_dsa;

/// Digest domain and FIPS 205 context of a revocation-epoch statement.
/// Must match `olympus_crypto::revocation_epoch::REVOCATION_EPOCH_DOMAIN_V1`.
pub const REVOCATION_EPOCH_DOMAIN_V1: &[u8] = b"OLY:SBT:REVOCATION-EPOCH:V1";
/// Key-ID domain of the credential authority. Must match
/// `olympus_crypto::sbt_pq`'s `SBT_PQ_KEY_DOMAIN_V1`.
const SBT_PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:SBT:PQ:KEY:V1";
/// The only signature suite an epoch statement accepts.
const SBT_PQ_SUITE: &[u8] = b"slh-dsa-sha2-256s";
/// Wire schema of a published archive entry.
pub const ARCHIVE_ENTRY_SCHEMA_V1: &str = "olympus-revocation-epoch-archive-entry/v1";
/// Most intermediate epochs one entry may carry. Bounds an entry at
/// roughly 33 SLH-DSA signatures (~2 MiB of hex); a reader further behind
/// re-pins from a newer published entry instead.
pub const MAX_ARCHIVE_ANCESTRY: usize = 32;

/// A reader's pinned epoch: the newest epoch it has accepted, named by
/// number and digest. An entry head below it is a rollback; a different
/// digest at it is a fork. Both refuse by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationAnchor {
    pub epoch: u64,
    pub epoch_digest: [u8; 32],
}

/// Parse an `--anchor "<epoch>:<64 lowercase hex digest>"` pin.
pub fn parse_anchor_pin(value: &str) -> Option<RevocationAnchor> {
    let (epoch, digest) = value.split_once(':')?;
    Some(RevocationAnchor {
        epoch: canonical_u64(epoch)?,
        epoch_digest: lower_hex::<32>(digest)?,
    })
}

/// `BLAKE3("OLY:SBT:PQ:KEY:V1" || public_key)`: the key ID an epoch names.
pub fn sbt_pq_key_id(public_key: &[u8; slh_dsa::PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SBT_PQ_KEY_DOMAIN_V1);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// One signed epoch statement, as the archive entry carries it.
struct EpochStatement {
    epoch: u64,
    prev_epoch_digest: [u8; 32],
    set_root: [u8; 32],
    revoked_count: u64,
    issued_at_unix: i64,
    key_id: [u8; 32],
    signature: Vec<u8>,
    epoch_digest: [u8; 32],
}

/// The epoch statement digest a signature covers:
/// `BLAKE3(domain || lp(suite) || key_id || u64be(epoch)
///         || prev_epoch_digest || set_root || u64be(revoked_count)
///         || i64be(issued_at_unix))`.
fn epoch_digest(statement: &EpochStatement) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REVOCATION_EPOCH_DOMAIN_V1);
    hasher.update(&(SBT_PQ_SUITE.len() as u32).to_be_bytes());
    hasher.update(SBT_PQ_SUITE);
    hasher.update(&statement.key_id);
    hasher.update(&statement.epoch.to_be_bytes());
    hasher.update(&statement.prev_epoch_digest);
    hasher.update(&statement.set_root);
    hasher.update(&statement.revoked_count.to_be_bytes());
    hasher.update(&statement.issued_at_unix.to_be_bytes());
    *hasher.finalize().as_bytes()
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEpoch {
    epoch: String,
    prev_epoch_digest: String,
    set_root: String,
    revoked_count: String,
    issued_at_unix: String,
    key_id: String,
    signature: String,
    epoch_digest: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEntry {
    schema: String,
    epoch: String,
    prev_epoch_digest: String,
    set_root: String,
    revoked_count: String,
    issued_at_unix: String,
    key_id: String,
    signature: String,
    epoch_digest: String,
    ancestry: Vec<WireEpoch>,
}

fn lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out).ok()?;
    Some(out)
}

/// Canonical decimal: no sign, no leading zeros except `0` itself, and in
/// range. `parse` alone accepts `+1` and `01`; the round-trip rejects them.
fn canonical_u64(value: &str) -> Option<u64> {
    let parsed: u64 = value.parse().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

fn canonical_i64(value: &str) -> Option<i64> {
    let parsed: i64 = value.parse().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

fn statement(wire: &WireEpoch, what: &str) -> Result<EpochStatement, String> {
    let field = |name: &str| format!("revocation_epoch_archive_entry_malformed: {what} {name}");
    Ok(EpochStatement {
        epoch: canonical_u64(&wire.epoch).ok_or_else(|| field("epoch"))?,
        prev_epoch_digest: lower_hex(&wire.prev_epoch_digest)
            .ok_or_else(|| field("prevEpochDigest"))?,
        set_root: lower_hex(&wire.set_root).ok_or_else(|| field("setRoot"))?,
        revoked_count: canonical_u64(&wire.revoked_count).ok_or_else(|| field("revokedCount"))?,
        issued_at_unix: canonical_i64(&wire.issued_at_unix).ok_or_else(|| field("issuedAtUnix"))?,
        key_id: lower_hex(&wire.key_id).ok_or_else(|| field("keyId"))?,
        signature: {
            if wire.signature.len() != slh_dsa::SIGNATURE_LEN * 2 {
                return Err(field("signature"));
            }
            let mut signature = vec![0u8; slh_dsa::SIGNATURE_LEN];
            if !wire
                .signature
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                || hex::decode_to_slice(&wire.signature, &mut signature).is_err()
            {
                return Err(field("signature"));
            }
            signature
        },
        epoch_digest: lower_hex(&wire.epoch_digest).ok_or_else(|| field("epochDigest"))?,
    })
}

/// Verify one published archive entry against the caller's pinned key and,
/// when given, pinned anchor. Returns the recomputed head epoch digest —
/// the value an external timestamp must cover — on success only.
///
/// Strict shape: duplicate and unknown JSON fields refuse (serde), decimal
/// fields are canonical strings, hex is lowercase at exact lengths, and
/// ancestry is capped at [`MAX_ARCHIVE_ANCESTRY`]. Every ancestry and head
/// signature verifies under the pinned key and every stated digest
/// recomputes. With an anchor, ancestry must be exactly the epochs
/// strictly between anchor and head, chaining prev-digests from the anchor
/// to the head; a head at the anchor epoch must name the anchor digest
/// with empty ancestry, and a head below it is a rollback. Without an
/// anchor the ancestry must chain internally to the head, and a genesis
/// epoch 0, when present, must carry the zero prev digest.
pub fn verify_archive_entry(
    json: &str,
    pinned_public_key: &[u8; slh_dsa::PUBLIC_KEY_LEN],
    anchor: Option<RevocationAnchor>,
) -> Result<[u8; 32], String> {
    let wire: WireEntry = serde_json::from_str(json)
        .map_err(|e| format!("revocation_epoch_archive_entry_malformed: {e}"))?;
    if wire.schema != ARCHIVE_ENTRY_SCHEMA_V1 {
        return Err("revocation_epoch_archive_entry_schema_unsupported".into());
    }
    if wire.ancestry.len() > MAX_ARCHIVE_ANCESTRY {
        return Err("revocation_epoch_archive_ancestry_too_large".into());
    }
    let head_wire = WireEpoch {
        epoch: wire.epoch,
        prev_epoch_digest: wire.prev_epoch_digest,
        set_root: wire.set_root,
        revoked_count: wire.revoked_count,
        issued_at_unix: wire.issued_at_unix,
        key_id: wire.key_id,
        signature: wire.signature,
        epoch_digest: wire.epoch_digest,
    };
    let head = statement(&head_wire, "head")?;
    let mut chain: Vec<EpochStatement> = Vec::with_capacity(wire.ancestry.len() + 1);
    for (index, ancestor) in wire.ancestry.iter().enumerate() {
        chain.push(statement(ancestor, &format!("ancestry[{index}]"))?);
    }
    chain.push(head);

    // Authenticate every statement before trusting any link between them.
    let pinned_key_id = sbt_pq_key_id(pinned_public_key);
    for statement in &chain {
        if statement.key_id != pinned_key_id {
            return Err(
                "revocation_epoch_signature_invalid: keyId names a key other \
                        than the pinned one"
                    .into(),
            );
        }
        let digest = epoch_digest(statement);
        if digest != statement.epoch_digest {
            return Err("revocation_epoch_digest_mismatch".into());
        }
        slh_dsa::verify_sha2_256s(
            pinned_public_key,
            &digest,
            REVOCATION_EPOCH_DOMAIN_V1,
            &statement.signature,
        )
        .map_err(|_| "revocation_epoch_signature_invalid".to_owned())?;
    }

    // Chain: ancestry ascending by one, each prev naming its predecessor,
    // the head prev naming the last ancestor (or the anchor, below).
    for pair in chain.windows(2) {
        if pair[0].epoch == u64::MAX || pair[1].epoch != pair[0].epoch + 1 {
            return Err("revocation_epoch_ancestry_not_contiguous".into());
        }
        if pair[1].prev_epoch_digest != pair[0].epoch_digest {
            return Err("revocation_epoch_ancestry_prev_digest_mismatch".into());
        }
    }
    let head = chain.last().expect("head pushed");
    match anchor {
        Some(anchor) if head.epoch < anchor.epoch => {
            Err("revocation_epoch_rollback_below_pin".into())
        }
        Some(anchor) if head.epoch == anchor.epoch => {
            if chain.len() != 1 {
                return Err("revocation_epoch_ancestry_not_contiguous".into());
            }
            if head.epoch_digest != anchor.epoch_digest {
                return Err("revocation_epoch_equivocation_at_pin".into());
            }
            Ok(head.epoch_digest)
        }
        Some(anchor) => {
            // Ancestry is exactly the epochs strictly between anchor and
            // head: a missing intermediate is a skipped epoch, an extra
            // one is not between them at all.
            let expected = head.epoch - anchor.epoch - 1;
            if chain.len() as u64 - 1 != expected {
                return Err("revocation_epoch_ancestry_not_contiguous".into());
            }
            if chain[0].prev_epoch_digest != anchor.epoch_digest {
                return Err("revocation_epoch_ancestry_prev_digest_mismatch".into());
            }
            Ok(head.epoch_digest)
        }
        None => {
            if chain[0].epoch == 0 && chain[0].prev_epoch_digest != [0u8; 32] {
                return Err("revocation_epoch_genesis_prev_digest_nonzero".into());
            }
            Ok(head.epoch_digest)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../test_vectors/revocation_epoch_archive_entry_v1.json"
        ))
        .unwrap()
    }

    fn pin(vectors: &serde_json::Value) -> [u8; slh_dsa::PUBLIC_KEY_LEN] {
        lower_hex(vectors["issuer_public_key_hex"].as_str().unwrap()).unwrap()
    }

    fn anchor(epoch: u64, entry: &serde_json::Value) -> RevocationAnchor {
        RevocationAnchor {
            epoch,
            epoch_digest: lower_hex(entry["epochDigest"].as_str().unwrap()).unwrap(),
        }
    }

    #[test]
    fn adjacent_and_gap_entries_chain_from_the_anchor() {
        let vectors = fixture();
        let key = pin(&vectors);
        let genesis = &vectors["genesis_entry"];
        let adjacent = &vectors["adjacent_entry"];
        let gap = &vectors["gap_entry"];

        // Adjacent: head epoch 1, empty ancestry, anchor genesis.
        let digest =
            verify_archive_entry(&adjacent.to_string(), &key, Some(anchor(0, genesis))).unwrap();
        assert_eq!(
            hex::encode(digest),
            adjacent["epochDigest"].as_str().unwrap()
        );
        // Gap: head epoch 2, ancestry [epoch 1], anchor genesis.
        let digest =
            verify_archive_entry(&gap.to_string(), &key, Some(anchor(0, genesis))).unwrap();
        assert_eq!(hex::encode(digest), gap["epochDigest"].as_str().unwrap());
        // Head at the anchor epoch, digest equal, empty ancestry.
        let digest =
            verify_archive_entry(&adjacent.to_string(), &key, Some(anchor(1, adjacent))).unwrap();
        assert_eq!(
            hex::encode(digest),
            adjacent["epochDigest"].as_str().unwrap()
        );
        // No anchor: ancestry chains internally; genesis prev is zero.
        verify_archive_entry(&genesis.to_string(), &key, None).unwrap();
        verify_archive_entry(&gap.to_string(), &key, None).unwrap();
        // Anchor pin parsing is canonical too.
        assert_eq!(
            parse_anchor_pin(&format!("0:{}", genesis["epochDigest"].as_str().unwrap())),
            Some(anchor(0, genesis))
        );
        assert_eq!(
            parse_anchor_pin(&format!("00:{}", genesis["epochDigest"].as_str().unwrap())),
            None
        );
    }

    #[test]
    fn fork_rollback_and_wrong_anchor_refuse_by_name() {
        let vectors = fixture();
        let key = pin(&vectors);
        let genesis = &vectors["genesis_entry"];
        let adjacent = &vectors["adjacent_entry"];
        let gap = &vectors["gap_entry"];

        // Fork: same epoch as the anchor, different digest.
        let fork = RevocationAnchor {
            epoch: 1,
            epoch_digest: [9u8; 32],
        };
        assert_eq!(
            verify_archive_entry(&adjacent.to_string(), &key, Some(fork)).unwrap_err(),
            "revocation_epoch_equivocation_at_pin"
        );
        // Rollback: head below the anchor epoch.
        assert_eq!(
            verify_archive_entry(&adjacent.to_string(), &key, Some(anchor(2, gap))).unwrap_err(),
            "revocation_epoch_rollback_below_pin"
        );
        // Wrong prior anchor digest: the chain does not start at the pin.
        let wrong = RevocationAnchor {
            epoch: 0,
            epoch_digest: [9u8; 32],
        };
        assert_eq!(
            verify_archive_entry(&gap.to_string(), &key, Some(wrong)).unwrap_err(),
            "revocation_epoch_ancestry_prev_digest_mismatch"
        );
        // Skipped ancestry: epoch 2 head with no intermediate, anchor 0.
        let mut skipped = gap.clone();
        skipped["ancestry"] = serde_json::json!([]);
        assert_eq!(
            verify_archive_entry(&skipped.to_string(), &key, Some(anchor(0, genesis))).unwrap_err(),
            "revocation_epoch_ancestry_not_contiguous"
        );
        // Extra ancestry at the anchor epoch refuses too.
        assert_eq!(
            verify_archive_entry(&gap.to_string(), &key, Some(anchor(2, gap))).unwrap_err(),
            "revocation_epoch_ancestry_not_contiguous"
        );
    }

    #[test]
    fn strict_shape_and_tampering_refuse_by_name() {
        let vectors = fixture();
        let key = pin(&vectors);
        let adjacent = vectors["adjacent_entry"].clone();

        // Duplicate key (serde struct field) and unknown field.
        let text = adjacent.to_string();
        let duplicated = text.replacen("\"epoch\":\"1\"", "\"epoch\":\"1\",\"epoch\":\"1\"", 1);
        assert!(verify_archive_entry(&duplicated, &key, None)
            .unwrap_err()
            .contains("duplicate field"),);
        let mut unknown = adjacent.clone();
        unknown["extra"] = serde_json::json!(true);
        assert!(verify_archive_entry(&unknown.to_string(), &key, None)
            .unwrap_err()
            .contains("unknown field"),);
        let mut unknown_ancestor = vectors["gap_entry"].clone();
        unknown_ancestor["ancestry"][0]["schema"] = serde_json::json!("x");
        assert!(
            verify_archive_entry(&unknown_ancestor.to_string(), &key, None)
                .unwrap_err()
                .contains("unknown field"),
        );
        // Noncanonical decimals and uppercase hex.
        for (field, value) in [
            ("epoch", "01"),
            ("revokedCount", "+1"),
            ("issuedAtUnix", "-0"),
            ("epoch", "18446744073709551616"),
        ] {
            let mut changed = adjacent.clone();
            changed[field] = serde_json::json!(value);
            assert!(
                verify_archive_entry(&changed.to_string(), &key, None)
                    .unwrap_err()
                    .contains("revocation_epoch_archive_entry_malformed"),
                "{field}={value}"
            );
        }
        let mut upper = adjacent.clone();
        upper["setRoot"] = serde_json::json!(adjacent["setRoot"].as_str().unwrap().to_uppercase());
        assert!(verify_archive_entry(&upper.to_string(), &key, None)
            .unwrap_err()
            .contains("setRoot"));
        // Tampered signature and tampered stated digest.
        let mut bad_sig = adjacent.clone();
        let mut sig = adjacent["signature"].as_str().unwrap().to_owned();
        sig.replace_range(0..2, if &sig[0..2] == "00" { "01" } else { "00" });
        bad_sig["signature"] = serde_json::json!(sig);
        assert_eq!(
            verify_archive_entry(&bad_sig.to_string(), &key, None).unwrap_err(),
            "revocation_epoch_signature_invalid"
        );
        let mut bad_digest = adjacent.clone();
        bad_digest["epochDigest"] = serde_json::json!("00".repeat(32));
        assert_eq!(
            verify_archive_entry(&bad_digest.to_string(), &key, None).unwrap_err(),
            "revocation_epoch_digest_mismatch"
        );
        // Wrong pinned key: keyId names another key.
        assert!(
            verify_archive_entry(&adjacent.to_string(), &[7u8; 64], None)
                .unwrap_err()
                .contains("revocation_epoch_signature_invalid")
        );
        // Oversized ancestry refuses before any signature work.
        let mut oversized = vectors["gap_entry"].clone();
        let ancestor = oversized["ancestry"][0].clone();
        oversized["ancestry"] = serde_json::Value::Array(vec![ancestor; MAX_ARCHIVE_ANCESTRY + 1]);
        assert_eq!(
            verify_archive_entry(&oversized.to_string(), &key, None).unwrap_err(),
            "revocation_epoch_archive_ancestry_too_large"
        );
    }
}
