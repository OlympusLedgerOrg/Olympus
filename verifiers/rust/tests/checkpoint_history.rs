// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The published-history reader against `verifiers/samples/checkpoint-history/`
//! (made up, see `examples/gen_checkpoint_history_sample.rs`).

use std::fs;
use std::path::{Path, PathBuf};

use olympus_verifier::bitcoin_time::{TimeVerdict, TrustedHeaders};
use olympus_verifier::checkpoint_history::{find, read_history, Entry, Lookup, Position};

fn sample() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../samples/checkpoint-history")
}

fn key() -> String {
    let text = fs::read_to_string(sample().join("checkpoint-public-key.hex")).unwrap();
    text.trim().to_owned()
}

fn file(sequence: u64, suffix: &str) -> String {
    format!("checkpoints/{sequence:020}.{suffix}")
}

/// A copy of the sample for one test to damage.
struct Copy(PathBuf);

impl Copy {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("history-{name}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("checkpoints")).unwrap();
        for item in fs::read_dir(sample().join("checkpoints")).unwrap() {
            let from = item.unwrap();
            fs::copy(from.path(), root.join("checkpoints").join(from.file_name())).unwrap();
        }
        Self(root)
    }

    fn rename(&self, from: &str, to: &str) {
        fs::rename(self.0.join(from), self.0.join(to)).unwrap();
    }

    fn remove(&self, name: &str) {
        fs::remove_file(self.0.join(name)).unwrap();
    }

    fn edit(&self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let mut bytes = fs::read(self.0.join(name)).unwrap();
        change(&mut bytes);
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn refused(&self, starts: &[Position]) -> String {
        read_history(&self.0, &key(), starts).unwrap_err()
    }
}

fn entries() -> Vec<Entry> {
    read_history(&sample(), &key(), &[]).unwrap()
}

#[test]
fn the_sample_history_holds() {
    let entries = entries();
    let sizes: Vec<_> = entries
        .iter()
        .map(|e| (e.sequence, e.position.size))
        .collect();
    assert_eq!(sizes, [(1, 1), (2, 2), (3, 5)]);

    let second = entries[1].position.clone();
    assert!(matches!(find(&entries, &second), Lookup::Published(e) if e.sequence == 2));
    let forked = Position {
        root: [7; 32],
        ..second.clone()
    };
    assert!(matches!(find(&entries, &forked), Lookup::Conflict(e) if e.sequence == 2));
    for absent in [
        Position {
            size: 3,
            ..second.clone()
        },
        Position {
            shard: "other".into(),
            ..second
        },
    ] {
        assert!(matches!(find(&entries, &absent), Lookup::NotPublished));
    }
}

#[test]
fn a_start_position_has_to_be_extended() {
    let entries = entries();
    // Entry 1 is the first record, so what came before is the empty tree.
    let mut empty = [0; 32];
    let prior = "49e01a3c575daea5d1c78f2a756c3201a3cd1d7ea0927929a6c8f8cdcccf299c";
    hex::decode_to_slice(prior, &mut empty).unwrap();
    let start = Position {
        shard: "files".into(),
        size: 0,
        root: empty,
    };
    assert!(read_history(&sample(), &key(), std::slice::from_ref(&start)).is_ok());

    let copy = Copy::new("start");
    let wrong = Position {
        root: [7; 32],
        ..start.clone()
    };
    assert!(copy
        .refused(&[wrong])
        .contains("entry 1: it does not extend"));
    let ahead = entries[0].position.clone();
    assert!(copy
        .refused(&[ahead])
        .contains("entry 1: it does not advance"));
    assert!(copy
        .refused(&[start.clone(), start])
        .contains("two start positions"));
}

#[test]
fn another_signer_is_refused() {
    let refused = read_history(&sample(), &"11".repeat(64), &[]).unwrap_err();
    assert!(
        refused.contains("names a key other than the pinned one"),
        "{refused}"
    );
}

#[test]
fn missing_stray_and_reordered_files_are_refused() {
    let copy = Copy::new("missing");
    copy.remove(&file(2, "json"));
    assert!(copy.refused(&[]).contains("does not belong"));

    let copy = Copy::new("receipt");
    copy.remove(&file(2, "ots"));
    assert_eq!(copy.refused(&[]), "entry 2 has no receipt");

    let copy = Copy::new("stray");
    fs::write(copy.0.join("checkpoints/notes.txt"), "x").unwrap();
    assert!(copy.refused(&[]).contains("\"notes.txt\" does not belong"));

    let copy = Copy::new("swapped");
    for suffix in ["json", "ots"] {
        copy.rename(&file(1, suffix), "checkpoints/held");
        copy.rename(&file(2, suffix), &file(1, suffix));
        copy.rename("checkpoints/held", &file(2, suffix));
    }
    assert!(copy.refused(&[]).contains("entry 2: it does not advance"));

    let copy = Copy::new("empty");
    fs::remove_dir_all(copy.0.join("checkpoints")).unwrap();
    fs::create_dir(copy.0.join("checkpoints")).unwrap();
    assert!(copy.refused(&[]).contains("no entries"));
}

#[test]
fn a_gap_needs_its_proof_and_only_a_gap_has_one() {
    let copy = Copy::new("no-proof");
    copy.remove(&file(3, "consistency.json"));
    assert!(copy
        .refused(&[])
        .contains("entry 3: a consistency proof must be there"));

    let copy = Copy::new("extra-proof");
    fs::copy(
        copy.0.join(file(3, "consistency.json")),
        copy.0.join(file(2, "consistency.json")),
    )
    .unwrap();
    assert!(copy
        .refused(&[])
        .contains("entry 2: a consistency proof must be there"));

    let copy = Copy::new("bad-proof");
    copy.edit(&file(3, "consistency.json"), |bytes| {
        let at = bytes.windows(5).position(|w| w == b"nodes").unwrap() + 20;
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    });
    assert!(copy
        .refused(&[])
        .contains("entry 3: consistency verification failed"));
}

#[test]
fn a_changed_checkpoint_or_receipt_is_refused() {
    let copy = Copy::new("json");
    copy.edit(&file(2, "json"), |bytes| {
        let text = String::from_utf8(bytes.clone()).unwrap();
        *bytes = text.replace("1797707200", "1797707201").into_bytes();
    });
    assert!(copy
        .refused(&[])
        .contains("entry 2: anchorHash does not match"));

    let copy = Copy::new("other-receipt");
    fs::copy(copy.0.join(file(1, "ots")), copy.0.join(file(2, "ots"))).unwrap();
    assert!(copy
        .refused(&[])
        .contains("entry 2: the receipt stamps another digest"));
}

#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let copy = Copy::new("link");
    copy.remove(&file(1, "json"));
    std::os::unix::fs::symlink(sample().join(file(1, "json")), copy.0.join(file(1, "json")))
        .unwrap();
    assert!(copy
        .refused(&[])
        .contains("entry 1: json: not a regular file"));
}

#[test]
fn a_position_splits_from_the_right() {
    let root = "ab".repeat(32);
    let position = Position::parse(&format!("org:files:7:{root}")).unwrap();
    assert_eq!((position.shard.as_str(), position.size), ("org:files", 7));
    let malformed = "the size is not a plain decimal, or the root is not 64 lowercase hex";
    for (bad, reason) in [
        (format!("7:{root}"), "expected <shard>:<size>:<root>"),
        (format!(":7:{root}"), "the shard is empty"),
        (format!("files:07:{root}"), malformed),
        (format!("files:7:{}", root.to_uppercase()), malformed),
    ] {
        assert_eq!(Position::parse(&bad), Err(reason), "{bad}");
    }
}

fn sample_headers() -> String {
    fs::read_to_string(sample().join("bitcoin-headers.json")).unwrap()
}

#[test]
fn the_sample_headers_date_the_entries_they_cover() {
    let headers = TrustedHeaders::parse(&sample_headers()).unwrap();
    let entries = entries();
    for entry in &entries[..2] {
        let verdict = headers.check(&entry.bitcoin);
        assert!(matches!(verdict, TimeVerdict::Verified(b) if b.height == 100));
    }
    assert_eq!(
        headers.check(&entries[2].bitcoin),
        TimeVerdict::NotCovered(vec![101])
    );
}
