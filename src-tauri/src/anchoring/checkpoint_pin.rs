// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The newest state this node's checkpoint key signed for each shard, kept
//! outside the database.
//!
//! The producer already refuses to sign over a checkpoint in its own
//! database. Restoring an older backup rolls that checkpoint back too, so the
//! restored node would sign a second history over sizes it already published.
//! Two such statements under one key are proof of equivocation and cannot be
//! withdrawn. The pin survives the restore, so the producer refuses instead.
//!
//! Pins are per signing key: a successor key starts without any, which is how
//! an operator deliberately continues from a backup that cannot be made
//! current. There is no switch that lowers a pin.

use std::path::{Path, PathBuf};

use olympus_crypto::snapshot_tree::Hash32;

use super::checkpoint_pq::decode_hex;
use super::pin_file;

const WHAT: &str = "checkpoint signing pin";
const VERSION: &str = "v1";

/// The database holds fewer records than this key already signed.
pub const ROLLBACK_REASON: &str = "checkpoint_rollback_below_signing_pin";
/// The database holds other records than this key already signed.
pub const CONFLICT_REASON: &str = "checkpoint_conflicts_with_signing_pin";
/// What an operator can do about either.
const REMEDY: &str =
    "The database looks older than the last checkpoint this key signed. Restore a \
     newer database, or continue under a successor checkpoint key; see \
     docs/guides/backup-restore.md. Do not delete the pin";

/// What one checkpoint signature commits a shard to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningPin {
    pub(crate) size: u64,
    pub(crate) snapshot_root: Hash32,
    pub(crate) smt_root: Hash32,
}

/// Desktop app-data first, then `OLYMPUS_DATA_DIR`, then the headless default:
/// the same places as the retained revocation pin.
pub(crate) fn directory() -> PathBuf {
    if let Some(dir) = std::env::var_os("OLYMPUS_CHECKPOINT_PIN_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    super::provisioning::retained_pin_dir()
}

/// One file per (key, shard). The shard is hashed because shard IDs differing
/// only in case would share a name on Windows and macOS.
fn file(dir: &Path, key_id: &Hash32, shard_id: &str) -> PathBuf {
    dir.join(format!(
        "checkpoint-{}-{}.pin",
        &hex::encode(key_id)[..16],
        &blake3::hash(shard_id.as_bytes()).to_hex()[..32],
    ))
}

fn encode(key_id: &Hash32, shard_id: &str, pin: &SigningPin) -> String {
    format!(
        "{VERSION} {} {shard_id} {} {} {}",
        hex::encode(key_id),
        pin.size,
        hex::encode(pin.snapshot_root),
        hex::encode(pin.smt_root),
    )
}

/// Anything but the exact line [`encode`] writes for this key and shard is
/// corrupt, and corrupt is never "no pin".
fn decode(text: &str, key_id: &Hash32, shard_id: &str) -> Result<SigningPin, String> {
    let corrupt = |field: &str| format!("{WHAT} corrupt: {field}");
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [version, key, shard, size, snapshot_root, smt_root] = fields[..] else {
        return Err(corrupt("field count"));
    };
    if version != VERSION {
        return Err(corrupt("version"));
    }
    if key != hex::encode(key_id) || shard != shard_id {
        return Err(corrupt("names another key or shard"));
    }
    Ok(SigningPin {
        size: size
            .parse()
            .ok()
            .filter(|size| *size > 0)
            .ok_or_else(|| corrupt("size"))?,
        snapshot_root: decode_hex::<32>(snapshot_root, "pin snapshot root")?,
        smt_root: decode_hex::<32>(smt_root, "pin SMT root")?,
    })
}

/// The pin for this key and shard. A missing file or directory is `None`; a
/// corrupt or unprotected one is an error. Reading creates nothing.
pub(crate) fn read(
    dir: &Path,
    key_id: &Hash32,
    shard_id: &str,
) -> Result<Option<SigningPin>, String> {
    let path = file(dir, key_id, shard_id);
    if !pin_file::validate_parent(&path, WHAT)? {
        return Ok(None);
    }
    pin_file::read(&path, WHAT)?
        .map(|text| decode(&text, key_id, shard_id))
        .transpose()
}

/// Record that this key is about to sign `next`. `base` is the pin `next` was
/// checked against: if another process moved it since, nothing is recorded.
pub(crate) fn advance(
    dir: &Path,
    key_id: &Hash32,
    shard_id: &str,
    base: Option<SigningPin>,
    next: SigningPin,
) -> Result<(), String> {
    pin_file::update(&file(dir, key_id, shard_id), WHAT, |text| {
        let current = text.map(|t| decode(t, key_id, shard_id)).transpose()?;
        if current != base {
            return Err(format!("{WHAT} for shard {shard_id} changed; not signing"));
        }
        match current {
            Some(pin) if pin == next => Ok(None),
            Some(pin) if pin.size > next.size => Err(rollback(shard_id, &pin, next.size)),
            Some(pin) if pin.size == next.size => Err(conflict(shard_id, &pin)),
            _ => Ok(Some(encode(key_id, shard_id, &next))),
        }
    })
}

pub(crate) fn rollback(shard_id: &str, pin: &SigningPin, records: u64) -> String {
    format!(
        "{ROLLBACK_REASON}: shard {shard_id} was already signed at size {}, but this database \
         holds {records} records. {REMEDY}",
        pin.size
    )
}

pub(crate) fn conflict(shard_id: &str, pin: &SigningPin) -> String {
    format!(
        "{CONFLICT_REASON}: the first {} records of shard {shard_id} are not the ones already \
         signed. {REMEDY}",
        pin.size
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Hash32 = [1; 32];

    fn pin(size: u64, root: u8) -> SigningPin {
        SigningPin {
            size,
            snapshot_root: [root; 32],
            smt_root: [root; 32],
        }
    }

    #[test]
    fn a_pin_line_reads_back_only_for_its_own_key_and_shard() {
        let line = encode(&KEY, "files", &pin(3, 7));
        assert_eq!(decode(&line, &KEY, "files").unwrap(), pin(3, 7));
        for (text, key, shard) in [
            (line.clone(), [2; 32], "files"),
            (line.clone(), KEY, "Files"),
            (format!("{line} extra"), KEY, "files"),
            (line.replace("v1 ", "v2 "), KEY, "files"),
            (line.replace(" 3 ", " 0 "), KEY, "files"),
            (line[..line.len() - 1].to_owned(), KEY, "files"),
            (String::new(), KEY, "files"),
        ] {
            assert!(decode(&text, &key, shard).is_err(), "{text:?}");
        }
    }

    /// A successor key must start clean, and no two shards may share a file.
    #[test]
    fn every_key_and_shard_has_its_own_file() {
        let dir = Path::new("keys");
        let own = file(dir, &KEY, "files");
        assert_ne!(own, file(dir, &[2; 32], "files"));
        let folded = |p: PathBuf| p.to_string_lossy().to_lowercase();
        assert_ne!(folded(own), folded(file(dir, &KEY, "FILES")));
    }

    #[cfg(unix)]
    #[test]
    fn a_pin_only_moves_forward_from_the_state_it_was_checked_against() {
        let base = tempfile::tempdir().expect("temporary pin directory");
        let dir = base.path().join("keys");
        assert_eq!(read(&dir, &KEY, "files").unwrap(), None);
        assert!(!dir.exists(), "reading creates nothing");

        advance(&dir, &KEY, "files", None, pin(2, 2)).unwrap();
        advance(&dir, &KEY, "files", Some(pin(2, 2)), pin(2, 2)).expect("same state again");
        advance(&dir, &KEY, "files", Some(pin(2, 2)), pin(3, 3)).unwrap();

        let refused = |base, next| advance(&dir, &KEY, "files", base, next).unwrap_err();
        assert!(refused(Some(pin(2, 2)), pin(4, 4)).contains("changed; not signing"));
        assert!(refused(None, pin(4, 4)).contains("changed; not signing"));
        assert!(refused(Some(pin(3, 3)), pin(2, 2)).starts_with(ROLLBACK_REASON));
        assert!(refused(Some(pin(3, 3)), pin(3, 4)).starts_with(CONFLICT_REASON));
        assert_eq!(read(&dir, &KEY, "files").unwrap(), Some(pin(3, 3)));

        std::fs::write(file(&dir, &KEY, "files"), "").unwrap();
        assert!(read(&dir, &KEY, "files").unwrap_err().contains("corrupt"));
        assert!(advance(&dir, &KEY, "files", None, pin(4, 4)).is_err());
    }
}
