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

use super::fonts::{FontTable, SubsetCode};
use super::leaks::decode_string_at;
use super::{show_string_groups, ContentObj};

/// Fonts and codes the check may read. A document at the segment cap (65,536) whose
/// words are whole lines of a hundred letters needs 13 million, in two passes.
const MAX_WORK: usize = 1 << 24;

/// The redacted words that use a letter no visible text in the same subset font
/// uses. Arguments as for [`super::leaks::redacted_text_leaks`].
///
/// `None` when the document needs more than [`MAX_WORK`]: the caller refuses it, as
/// a check that stopped halfway would not have found what is left.
pub(super) fn words_with_unshared_letters(
    objs: &[ContentObj],
    bodies: &BTreeMap<u32, (u16, Vec<u8>)>,
    redacted: &HashSet<u32>,
    remaining: &mut usize,
) -> Option<BTreeSet<u32>> {
    let mut fonts = FontTable::new(bodies);
    let mut work = MAX_WORK;
    // First the codes of the hidden words, then which of them visible text uses too.
    let mut hidden: Vec<(SubsetCode, u32)> = Vec::new();
    for_each_code(objs, &mut fonts, remaining, &mut work, |code, word| {
        hidden.extend(word.filter(|id| redacted.contains(id)).map(|id| (code, id)));
    })?;
    hidden.sort_unstable();
    hidden.dedup();
    if hidden.is_empty() {
        return Some(BTreeSet::new());
    }
    let mut codes: Vec<SubsetCode> = hidden.iter().map(|&(code, _)| code).collect();
    codes.dedup();
    let mut is_visible = vec![false; codes.len()];
    for_each_code(objs, &mut fonts, remaining, &mut work, |code, word| {
        if word.is_none_or(|id| !redacted.contains(&id)) {
            if let Ok(at) = codes.binary_search(&code) {
                is_visible[at] = true;
            }
        }
    })?;
    Some(
        hidden
            .into_iter()
            .filter(|(code, _)| codes.binary_search(code).is_ok_and(|at| !is_visible[at]))
            .map(|(_, id)| id)
            .collect(),
    )
}

/// Call `visit` with every subset-font code the document shows and the word it is in.
fn for_each_code(
    objs: &[ContentObj],
    fonts: &mut FontTable<'_>,
    remaining: &mut usize,
    work: &mut usize,
    mut visit: impl FnMut(SubsetCode, Option<u32>),
) -> Option<()> {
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
                for (code, at) in fonts.subset_codes(co.obj_id, name, &bytes, remaining, work)? {
                    visit(code, co.word_at(from + at).map(|index| base + index as u32));
                }
            }
        }
        base += co.words.len() as u32;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::super::content_objects;
    use super::*;

    /// `pages` pages that share one content stream of `strings` strings, each page with
    /// a subset font of its own.
    fn shared_content(pages: u32, strings: usize) -> BTreeMap<u32, (u16, Vec<u8>)> {
        let kids: String = (0..pages).map(|i| format!("{} 0 R ", 10 + i)).collect();
        let text: String = (0..strings).map(|i| format!("(w{i}) Tj ")).collect();
        let content = format!("BT /F1 12 Tf {text} ET");
        let page = b"<< /Type /Page /Parent 2 0 R /Contents 3 0 R \
                     /Resources << /Font << /F1 << /Type /Font /Subtype /Type3 >> >> >> >>";
        let mut bodies = BTreeMap::from([
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (
                2,
                format!("<< /Type /Pages /Kids [{kids}] /Count {pages} >>").into_bytes(),
            ),
            (
                3,
                format!(
                    "<< /Length {} >>\nstream\n{content}\nendstream",
                    content.len()
                )
                .into_bytes(),
            ),
        ]);
        bodies.extend((0..pages).map(|i| (10 + i, page.to_vec())));
        bodies
            .into_iter()
            .map(|(id, body)| (id, (0, body)))
            .collect()
    }

    #[test]
    fn work_is_bounded_when_many_pages_share_one_text() {
        let check = |pages, strings| {
            let bodies = shared_content(pages, strings);
            let mut remaining = 1 << 26;
            let objs = content_objects(&bodies, &mut remaining);
            words_with_unshared_letters(&objs, &bodies, &HashSet::from([0]), &mut remaining)
        };
        // `w0` shares its letters with `w1` and `w10`, in every page's font.
        assert_eq!(check(20, 20), Some(BTreeSet::new()));
        // 2000 fonts for each of 2000 strings.
        assert_eq!(check(2000, 2000), None);
    }
}
