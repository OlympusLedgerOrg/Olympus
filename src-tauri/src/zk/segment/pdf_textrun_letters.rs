// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Letters that only a redacted word uses, in a font that holds only used letters
//! (threat model T4b).
//!
//! A PDF usually embeds a *subset* of a font: the letters the document shows and no
//! others. The font is copied into the artifact unchanged, so a letter that only the
//! hidden word used is still in it, with no visible text to explain it.
//!
//! The comparison is on character codes, not letters, so it also works for a font
//! that does not say which letters its codes stand for.
//!
//! Not covered: a subset that is not marked as one (the `ABCDEF+` name prefix, or a
//! Type 3 font), and text whose font is not known.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::fonts::FontTable;
use super::leaks::decode_string_at;
use super::{show_string_groups, ContentObj};

/// The redacted words that use a letter no visible text in the same subset font
/// uses. Arguments as for [`super::leaks::redacted_text_leaks`].
pub(super) fn words_with_unshared_letters(
    objs: &[ContentObj],
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    remaining: &mut usize,
) -> BTreeSet<u32> {
    let mut fonts = FontTable::new(bodies);
    let mut visible: HashSet<(usize, Vec<u8>)> = HashSet::new();
    let mut hidden: Vec<((usize, Vec<u8>), u32)> = Vec::new();
    let mut base = 0u32;
    for co in objs {
        for group in show_string_groups(&co.content) {
            let Some(name) = group.font.map(|(start, end)| &co.content[start..end]) else {
                continue;
            };
            for (start, end, kind) in group.strings {
                let from = start + 1;
                let Some(content) = co.content.get(from..end.saturating_sub(1)) else {
                    continue;
                };
                let bytes = decode_string_at(content, kind);
                for (font, code, at) in fonts.subset_codes(co.obj_id, name, &bytes, remaining) {
                    let word = co
                        .word_at(from + at)
                        .map(|index| base + index as u32)
                        .filter(|id| redacted.contains(id));
                    match word {
                        Some(id) => hidden.push(((font, code), id)),
                        None => {
                            visible.insert((font, code));
                        }
                    }
                }
            }
        }
        base += co.words.len() as u32;
    }
    hidden
        .into_iter()
        .filter(|(code, _)| !visible.contains(code))
        .map(|(_, id)| id)
        .collect()
}
