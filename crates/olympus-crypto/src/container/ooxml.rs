// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The canonical **Stored** (uncompressed) ZIP package codec for OOXML
//! redaction artifacts (ADR-0026 / ADR-0034).
//!
//! See the [module docs](super) for why this is shared. Redacted `.docx` /
//! `.xlsx` / `.pptx` artifacts are repackaged with no compression so the signed
//! `ooxml-part` spans address the raw payload bytes directly: a verifier slices
//! `artifact[offset..offset + length]` and reconstructs the leaf over
//! `lp(label) || payload` with no ZIP parsing at all.
//!
//! Both halves live here — the writer and the span reader — because the spans a
//! producer *signs* are derived by reading back what the writer produced. Split
//! across crates, those two could drift into disagreement, which is the failure
//! this module exists to prevent.

use std::collections::HashMap;
use std::io::{Cursor, Write};

/// A canonical-ZIP operation failed.
#[derive(Debug, thiserror::Error)]
#[error("canonical zip: {0}")]
pub struct ContainerError(String);

impl ContainerError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Re-emit `parts` as a canonical **Stored** ZIP: order as supplied, no
/// compression, and metadata pinned to a fixed 1980-01-01 epoch. Deterministic —
/// the same parts always produce the same bytes, in every feature configuration.
pub fn write_canonical_stored_zip(parts: &[(String, Vec<u8>)]) -> Result<Vec<u8>, ContainerError> {
    use zip::write::SimpleFileOptions;

    // Reject duplicates before writing anything. A ZIP may physically carry two
    // entries with one name, but `stored_data_spans` keys by name, so the second
    // would silently displace the first and a signed span could then address the
    // wrong payload. There is no unambiguous mapping to produce here, so refuse.
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(parts.len());
    for (name, _) in parts {
        if !seen.insert(name.as_str()) {
            return Err(ContainerError::new(format!("duplicate part name {name}")));
        }
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            // `DateTime::default()` is a fixed 1980-01-01 (`mtime = 0`,
            // `mdate = 33`) — NOT `default_for_write()`, whose behaviour depends
            // on whether the `zip` crate's `time` feature happens to be enabled
            // somewhere in the dependency graph: with it, it returns the current
            // wall-clock time. See `canonical_profile_is_pinned_and_feature_independent`.
            .last_modified_time(zip::DateTime::default())
            .unix_permissions(0o644);
        for (name, payload) in parts {
            zw.start_file(name.as_str(), opts)
                .map_err(|e| ContainerError::new(format!("start entry {name}: {e}")))?;
            zw.write_all(payload)
                .map_err(|e| ContainerError::new(format!("write entry {name}: {e}")))?;
        }
        zw.finish()
            .map_err(|e| ContainerError::new(format!("finish zip: {e}")))?;
    }
    Ok(cursor.into_inner())
}

/// Read each entry's raw payload span out of a produced package, keyed by part
/// name: `name -> (data_offset, data_length)`.
///
/// `data_offset` addresses the local-file **data**, past that entry's local
/// header, file name, and extra field — the offset an `ooxml-part` segment
/// commits to. Deriving spans this way means what a producer signs is a property
/// of the artifact's actual bytes rather than of the writer's bookkeeping.
pub fn stored_data_spans(artifact: &[u8]) -> Result<HashMap<String, (u64, u64)>, ContainerError> {
    // Duplicate names must be caught from the RAW local headers, not from
    // `ZipArchive`: the crate keys entries by name and silently collapses a
    // duplicate, so by the time we iterate it, two entries have already become
    // one and the surviving span addresses the *later* payload while the earlier
    // bytes sit unreferenced. Checking here means an ambiguous package fails
    // closed instead of producing a confident, wrong span.
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    let mut cursor = 0usize;
    while cursor + 30 <= artifact.len() && &artifact[cursor..cursor + 4] == b"PK\x03\x04" {
        let le16 = |off: usize| u16::from_le_bytes([artifact[off], artifact[off + 1]]) as usize;
        let le32 = |off: usize| {
            u32::from_le_bytes([
                artifact[off],
                artifact[off + 1],
                artifact[off + 2],
                artifact[off + 3],
            ]) as usize
        };
        // Validate the canonical profile BEFORE trusting any size field.
        // Two ways a non-canonical entry breaks this walk:
        //   * a data descriptor (flag bit 3) writes zero into the local
        //     compressed/uncompressed size fields, so the cursor would advance to
        //     the middle of the payload, the `PK\x03\x04` test would fail, and the
        //     scan would stop early — silently missing every later entry, including
        //     any duplicate name;
        //   * a Deflated entry stores compressed bytes, but `stored_data_spans`
        //     reports `f.size()` (the *uncompressed* length) for the span, so the
        //     span would over-run the actual data.
        // Neither is representable in a canonical package, so refuse rather than
        // derive a span that is quietly wrong.
        let flags = le16(cursor + 6);
        let method = le16(cursor + 8);
        let compressed = le32(cursor + 18);
        let uncompressed = le32(cursor + 22);
        let name_len = le16(cursor + 26);
        let extra_len = le16(cursor + 28);
        if flags & !0x0800 != 0 {
            return Err(ContainerError::new(format!(
                "non-canonical zip entry: general-purpose flags {flags:#06x} \
                 (only the UTF-8 name bit is permitted)"
            )));
        }
        if method != 0 {
            return Err(ContainerError::new(format!(
                "non-canonical zip entry: compression method {method} (Stored required)"
            )));
        }
        if compressed != uncompressed {
            return Err(ContainerError::new(format!(
                "non-canonical zip entry: compressed {compressed} != uncompressed {uncompressed}"
            )));
        }
        let name_end = cursor
            .checked_add(30)
            .and_then(|x| x.checked_add(name_len))
            .filter(|&e| e <= artifact.len())
            .ok_or_else(|| ContainerError::new("local file header past end of produced zip"))?;
        let name = &artifact[cursor + 30..name_end];
        if !seen.insert(name) {
            return Err(ContainerError::new(format!(
                "duplicate part name {}",
                String::from_utf8_lossy(name)
            )));
        }
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|x| x.checked_add(compressed))
            .ok_or_else(|| ContainerError::new("zip entry length overflows the artifact"))?;
    }

    let mut archive = zip::ZipArchive::new(Cursor::new(artifact))
        .map_err(|e| ContainerError::new(format!("re-read canonical zip: {e}")))?;
    let mut out = HashMap::with_capacity(archive.len());
    for i in 0..archive.len() {
        let f = archive
            .by_index(i)
            .map_err(|e| ContainerError::new(format!("re-read entry {i}: {e}")))?;
        let name = f
            .name()
            .map_err(|e| ContainerError::new(format!("re-read entry {i}: {e}")))?
            .to_string();
        let size = f.size();
        let hs = f.header_start() as usize;
        drop(f);
        // Need bytes [hs+26, hs+30) for the two LE u16 length fields.
        let after_fixed = hs
            .checked_add(30)
            .filter(|&e| e <= artifact.len())
            .ok_or_else(|| ContainerError::new("local file header past end of produced zip"))?;
        let name_len = u16::from_le_bytes([artifact[hs + 26], artifact[hs + 27]]) as u64;
        let extra_len = u16::from_le_bytes([artifact[hs + 28], artifact[hs + 29]]) as u64;
        let data_offset = after_fixed as u64 + name_len + extra_len;
        // The raw-header scan above is what actually catches duplicates; this is
        // a cheap backstop in case a future `zip` version stops collapsing them.
        if out.insert(name.clone(), (data_offset, size)).is_some() {
            return Err(ContainerError::new(format!("duplicate part name {name}")));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts() -> Vec<(String, Vec<u8>)> {
        vec![
            ("[Content_Types].xml".to_string(), b"<Types/>".to_vec()),
            ("word/document.xml".to_string(), b"<w:document/>".to_vec()),
            ("word/media/image1.png".to_string(), vec![0x89, 0x50, 0x4e]),
        ]
    }

    /// Minimal Stored-ZIP local-header walk, deliberately independent of the
    /// `zip` crate so it can disagree with [`stored_data_spans`].
    fn independent_spans(zip_bytes: &[u8]) -> Vec<(String, u64, u64)> {
        let mut out = Vec::new();
        let mut i = 0usize;
        let u16_at = |off: usize| u16::from_le_bytes([zip_bytes[off], zip_bytes[off + 1]]) as usize;
        let u32_at = |off: usize| {
            u32::from_le_bytes([
                zip_bytes[off],
                zip_bytes[off + 1],
                zip_bytes[off + 2],
                zip_bytes[off + 3],
            ]) as usize
        };
        while i + 30 <= zip_bytes.len() && &zip_bytes[i..i + 4] == b"PK\x03\x04" {
            let compressed = u32_at(i + 18);
            let name_len = u16_at(i + 26);
            let extra_len = u16_at(i + 28);
            let name = String::from_utf8_lossy(&zip_bytes[i + 30..i + 30 + name_len]).into_owned();
            let data_offset = i + 30 + name_len + extra_len;
            out.push((name, data_offset as u64, compressed as u64));
            i = data_offset + compressed;
        }
        out
    }

    /// The whole point of the Stored repackage: a signed span must slice the raw
    /// payload straight out of the artifact, with no ZIP parsing and no
    /// decompression.
    #[test]
    fn spans_slice_raw_payloads_out_of_the_package() {
        let parts = parts();
        let artifact = write_canonical_stored_zip(&parts).expect("write");
        let spans = stored_data_spans(&artifact).expect("spans");

        assert_eq!(spans.len(), parts.len());
        for (name, payload) in &parts {
            let &(offset, length) = spans.get(name).expect("part present");
            let slice = &artifact[offset as usize..(offset + length) as usize];
            assert_eq!(slice, payload.as_slice(), "payload for {name}");
        }
    }

    /// [`stored_data_spans`] must agree with an independent header walk — if the
    /// `zip` crate's `header_start` ever shifted meaning, this catches it rather
    /// than silently re-pointing every signed span.
    #[test]
    fn spans_agree_with_an_independent_header_walk() {
        let artifact = write_canonical_stored_zip(&parts()).expect("write");
        let via_crate = stored_data_spans(&artifact).expect("spans");

        let independent = independent_spans(&artifact);
        assert_eq!(independent.len(), via_crate.len());
        for (name, offset, length) in independent {
            assert_eq!(
                via_crate.get(&name).copied(),
                Some((offset, length)),
                "disagreement on {name}"
            );
        }
    }

    /// The canonical local-header profile both offline verifiers enforce:
    /// `version_needed ∈ {10, 20}`, no flags beyond UTF-8, Stored, `mtime == 0`,
    /// `mdate ∈ {0, 33}`, `comp == uncomp`, no extra field.
    ///
    /// The timestamp fields are the load-bearing part. `zip`'s
    /// `DateTime::default_for_write()` returns the **current wall-clock time**
    /// when the crate's `time` feature is active anywhere in the graph, and
    /// 1980-01-01 when it is not — so a writer using it emits a different
    /// artifact depending on an unrelated feature flag, is not reproducible, and
    /// stamps the redaction time into the artifact. Both offline verifiers reject
    /// `mtime != 0` as `non-canonical ooxml zip entry`, so in a graph that
    /// enables `time` every genuine `ooxml-part` bundle becomes unverifiable
    /// offline. That is not hypothetical: it was the shipping behaviour until
    /// this writer pinned `DateTime::default()`.
    ///
    /// **This test alone would not have caught that**, and it is worth being
    /// precise about why: this crate's own build resolves `zip` *without* `time`,
    /// so `default_for_write()` returns 1980 here and the assertions below pass
    /// either way. What catches the feature-dependent regression is
    /// `ooxml_part_bundle_from_real_producer_is_accepted_by_offline_verifier` in
    /// `src-tauri`, which builds under the union of the workspace's features —
    /// the configuration that actually ships. This test pins the *shape* of the
    /// profile; that gate pins it in the graph where it can break.
    #[test]
    fn canonical_profile_is_pinned_and_feature_independent() {
        let artifact = write_canonical_stored_zip(&parts()).expect("write");
        let mut i = 0usize;
        let mut entries = 0usize;
        while i + 30 <= artifact.len() && &artifact[i..i + 4] == b"PK\x03\x04" {
            let u16_at = |off: usize| u16::from_le_bytes([artifact[off], artifact[off + 1]]);
            let u32_at = |off: usize| {
                u32::from_le_bytes([
                    artifact[off],
                    artifact[off + 1],
                    artifact[off + 2],
                    artifact[off + 3],
                ])
            };
            let version = u16_at(i + 4);
            let flags = u16_at(i + 6);
            let method = u16_at(i + 8);
            let mtime = u16_at(i + 10);
            let mdate = u16_at(i + 12);
            let comp = u32_at(i + 18);
            let uncomp = u32_at(i + 22);
            let name_len = u16_at(i + 26) as usize;
            let extra_len = u16_at(i + 28) as usize;

            assert!(matches!(version, 10 | 20), "version_needed {version}");
            assert_eq!(flags & !0x0800, 0, "unexpected general-purpose flags");
            assert_eq!(method, 0, "entry must be Stored");
            assert_eq!(mtime, 0, "mtime must be the pinned 1980-01-01 epoch");
            assert!(
                matches!(mdate, 0 | 33),
                "mdate {mdate} outside the canonical set"
            );
            assert_eq!(comp, uncomp, "Stored entries must not be compressed");
            assert_eq!(extra_len, 0, "no extra field in the canonical profile");

            i = i + 30 + name_len + extra_len + comp as usize;
            entries += 1;
        }
        assert_eq!(entries, parts().len(), "walked every local header");
    }

    /// Two entries under one name have no unambiguous span: `stored_data_spans`
    /// keys by name, so the second would displace the first and a signed segment
    /// could end up addressing the wrong payload. Refuse to write it.
    #[test]
    fn duplicate_part_names_are_rejected_by_the_writer() {
        let parts = vec![
            ("word/document.xml".to_string(), b"first".to_vec()),
            ("word/document.xml".to_string(), b"second".to_vec()),
        ];
        let err = write_canonical_stored_zip(&parts).expect_err("duplicate must be refused");
        assert!(
            err.to_string()
                .contains("duplicate part name word/document.xml"),
            "unexpected error: {err}"
        );
    }

    /// The reader refuses them too, so a package produced *elsewhere* cannot
    /// smuggle an ambiguous mapping past the span derivation.
    ///
    /// The fixture is a structurally valid duplicate: two equal-length names in a
    /// real package, with the second renamed to match the first in both its local
    /// header and its central-directory record. Equal lengths keep every offset
    /// and the EOCD intact, so the archive still parses — which is exactly the
    /// case a length-changing hand-splice would fail to exercise.
    #[test]
    fn duplicate_part_names_are_rejected_by_the_span_reader() {
        let artifact = write_canonical_stored_zip(&[
            ("a.bin".to_string(), b"first".to_vec()),
            ("b.bin".to_string(), b"second".to_vec()),
        ])
        .expect("write");

        let mut duplicated = artifact.clone();
        let needle = b"b.bin";
        let mut renamed = 0usize;
        let mut i = 0usize;
        while i + needle.len() <= duplicated.len() {
            if &duplicated[i..i + needle.len()] == needle {
                duplicated[i..i + needle.len()].copy_from_slice(b"a.bin");
                renamed += 1;
                i += needle.len();
            } else {
                i += 1;
            }
        }
        // Local header + central directory record.
        assert_eq!(renamed, 2, "expected to rename both name records");
        assert_eq!(
            duplicated.len(),
            artifact.len(),
            "rename must not move any offset"
        );

        let err = stored_data_spans(&duplicated).expect_err("duplicate must be refused");
        assert!(
            err.to_string().contains("duplicate part name a.bin"),
            "unexpected error: {err}"
        );
    }

    /// Build a single local file header with caller-chosen profile fields, so a
    /// test can present a non-canonical entry the writer would never produce.
    fn local_header(
        name: &str,
        payload: &[u8],
        flags: u16,
        method: u16,
        sizes: (u32, u32),
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mtime
        out.extend_from_slice(&0u16.to_le_bytes()); // mdate
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&sizes.0.to_le_bytes()); // compressed
        out.extend_from_slice(&sizes.1.to_le_bytes()); // uncompressed
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A data descriptor (flag bit 3) zeroes the local size fields. Trusting them
    /// would advance the cursor into the middle of the payload, end the scan
    /// early, and silently skip every later entry — including a duplicate name.
    /// Reject the entry instead of deriving spans from sizes that are not there.
    #[test]
    fn data_descriptor_entries_are_rejected() {
        let artifact = local_header("a.bin", b"first payload", 0x08, 0, (0, 0));
        let err = stored_data_spans(&artifact).expect_err("descriptor entry must be refused");
        assert!(
            err.to_string().contains("general-purpose flags"),
            "unexpected error: {err}"
        );
    }

    /// A Deflated entry stores compressed bytes, but the span reader reports the
    /// *uncompressed* length — so the span would over-run the real data. The
    /// canonical package is Stored-only; refuse anything else.
    #[test]
    fn deflated_entries_are_rejected() {
        let artifact = local_header("a.bin", b"\x01\x02\x03", 0, 8, (3, 100));
        let err = stored_data_spans(&artifact).expect_err("deflated entry must be refused");
        assert!(
            err.to_string().contains("compression method 8"),
            "unexpected error: {err}"
        );
    }

    /// Even at method 0, a size mismatch means the entry is not what it claims.
    #[test]
    fn size_mismatch_entries_are_rejected() {
        let artifact = local_header("a.bin", b"abc", 0, 0, (3, 99));
        let err = stored_data_spans(&artifact).expect_err("size mismatch must be refused");
        assert!(
            err.to_string().contains("compressed 3 != uncompressed 99"),
            "unexpected error: {err}"
        );
    }

    /// A non-ASCII part name sets the UTF-8 flag (`0x0800`), the one permitted
    /// flag bit, which lives in the flags field's *high* byte. The reader must
    /// take that byte as part of the flags, not of the adjacent method field,
    /// and accept the entry.
    #[test]
    fn utf8_flagged_part_names_are_accepted() {
        let name = "word/média/图.png";
        let payload = b"pixels".to_vec();
        let artifact =
            write_canonical_stored_zip(&[(name.to_string(), payload.clone())]).expect("write");
        assert_eq!(
            u16::from_le_bytes([artifact[6], artifact[7]]),
            0x0800,
            "fixture must actually carry the UTF-8 flag"
        );

        let spans = stored_data_spans(&artifact).expect("UTF-8 names are canonical");
        let &(offset, length) = spans.get(name).expect("part present");
        assert_eq!(
            &artifact[offset as usize..(offset + length) as usize],
            payload.as_slice()
        );
    }

    /// A local header may carry an extra field between the name and the data;
    /// the span must start past it. The canonical writer never emits one, so
    /// splice it in and shift the central-directory offset to match.
    #[test]
    fn spans_start_past_a_local_extra_field() {
        let name = "a.txt";
        let payload = b"payload".to_vec();
        let mut artifact =
            write_canonical_stored_zip(&[(name.to_string(), payload.clone())]).expect("write");
        assert_eq!(&artifact[28..30], &[0, 0], "fixture starts with no extra");

        // One empty extra record: private-use id 0xCAFE, length 0.
        let extra = [0xFE, 0xCA, 0x00, 0x00];
        let eocd = artifact
            .windows(4)
            .rposition(|w| w == b"PK")
            .expect("end of central directory");
        let cd_offset = u32::from_le_bytes(artifact[eocd + 16..eocd + 20].try_into().unwrap());
        artifact[eocd + 16..eocd + 20]
            .copy_from_slice(&(cd_offset + extra.len() as u32).to_le_bytes());
        artifact[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        let data = 30 + name.len();
        artifact.splice(data..data, extra);

        let spans = stored_data_spans(&artifact).expect("extra field is parseable");
        let &(offset, length) = spans.get(name).expect("part present");
        assert_eq!(offset as usize, data + extra.len());
        assert_eq!(
            &artifact[offset as usize..(offset + length) as usize],
            payload.as_slice()
        );
    }

    /// Determinism is what makes re-ingest reproduce the same commitment.
    #[test]
    fn output_is_byte_deterministic() {
        let a = write_canonical_stored_zip(&parts()).expect("write");
        let b = write_canonical_stored_zip(&parts()).expect("write");
        assert_eq!(a, b);
    }

    /// Emptied parts (how `ooxml-part` redaction destroys a payload) keep their
    /// entry and get a zero-length span rather than vanishing from the package.
    #[test]
    fn emptied_parts_keep_their_entry_with_a_zero_length_span() {
        let mut parts = parts();
        parts[1].1.clear();
        let artifact = write_canonical_stored_zip(&parts).expect("write");
        let spans = stored_data_spans(&artifact).expect("spans");

        assert_eq!(spans.len(), 3);
        assert_eq!(spans.get("word/document.xml").map(|s| s.1), Some(0));
        assert_eq!(independent_spans(&artifact).len(), 3);
    }

    /// Stored means stored: a payload must appear verbatim in the package, or the
    /// no-parsing verifier contract silently breaks.
    #[test]
    fn payloads_are_not_compressed() {
        let payload = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec();
        let artifact =
            write_canonical_stored_zip(&[("a.bin".to_string(), payload.clone())]).expect("write");
        assert!(
            artifact
                .windows(payload.len())
                .any(|w| w == payload.as_slice()),
            "payload should appear verbatim in a Stored package"
        );
    }
}
